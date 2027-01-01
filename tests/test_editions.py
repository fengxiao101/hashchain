"""Rules that change at a height. Software that knows of the change and
software that does not, on one network, before, at and after it. The older
one must never go on as if nothing were; nor may anybody with a block or two
of their own make it stop."""

import os
import tempfile
import unittest
from dataclasses import replace
from unittest import mock

from hashchain import chain as chain_module
from hashchain import light, wallet
from hashchain.chain import Chain, Edition, Header, Invalid, Newer, Params, address, mine
from hashchain.light import LightClient
from hashchain.node import Node, stopwatch
from hashchain.encoding import Reader
from .helpers import cli, patched
from tests.helpers import Clock, Key, forge, key, side_block
from tests.test_always import fast_signatures, signed
from tests.test_fourteenth_review import SECRET, Lab

AT = 6  # the first block of the new rules
OLD = Params(name="editions", difficulty_bits=4)
NEW = None  # made in setUpModule: it needs the edition


def setUpModule():
    global NEW, REAL
    REAL = chain_module.EDITIONS[4]
    patch = mock.patch.dict(
        chain_module.EDITIONS, {e: Edition(retired=frozenset({1})) for e in (4, 5)}
    )
    patch.start()
    unittest.addModuleCleanup(patch.stop)
    NEW = replace(OLD, changes=((AT, 4),))


def blocks(node, count, miner=bytes(32), txs=()):
    made = []
    for _ in range(count):
        made.append(mine(node.chain.build_block(miner, txs), 0, 10**7))
        node.submit_block(made[-1], relay=False)
    return made


class Rules(unittest.TestCase):
    def test_the_network_stays_the_same(self):
        self.assertEqual(OLD.chain_id, NEW.chain_id)
        self.assertEqual([NEW.edition_at(h) for h in (0, AT - 1, AT, 10**9)], [3, 3, 4, 4])
        for bad in (((5, 6),), ((0, 4),), ((5, 3),), ((5, 4), (5, 4)), ((9, 4), (5, 4))):
            with self.assertRaises(ValueError, msg=bad):
                replace(OLD, changes=bad)
        with mock.patch.dict(chain_module.CHANGES, {"editions": ((AT, 4),)}):
            self.assertEqual(Params(name="editions", difficulty_bits=4), NEW)

    def test_each_height_has_its_edition(self):
        chain = Chain(NEW, Clock())
        for _ in range(AT + 2):
            height = chain.height + 1
            for wrong in {3, 4, 5} - {NEW.edition_at(height)}:
                block = side_block(chain, chain.tip, bytes(32))
                block = mine(replace(block, header=replace(block.header, edition=wrong)), 0, 10**7)
                with self.assertRaises(Newer if wrong == 5 else Invalid) as caught:
                    chain.add_block(block)
                self.assertEqual(type(caught.exception), Newer if wrong == 5 else Invalid)
            block = mine(chain.build_block(bytes(32)), 0, 10**7)
            self.assertEqual(Header.read(Reader(block.header.encode())), block.header)
            self.assertTrue(chain.add_block(block))
        self.assertEqual([chain.headers[h].edition for h in chain.main], [3] * AT + [4] * 3)

    def test_newer_only_with_its_work_done(self):
        """The mark alone is worth nothing: every other rule comes first."""
        chain = Chain(OLD, Clock())
        for overrides, solve in (
            ({}, False),
            ({"target": 2**250}, True),
            ({"timestamp": 0}, True),
            ({"height": 7}, True),
        ):
            block = forge(chain, edition=9, solve=solve, **overrides)
            while not solve and int.from_bytes(block.hash, "big") <= block.header.target:
                block = replace(block, header=replace(block.header, nonce=block.header.nonce + 1))
            with self.assertRaises(Invalid) as caught:
                chain.add_block(block)
            self.assertNotIsInstance(caught.exception, Newer)

    def test_a_kind_of_key_is_given_up(self):
        old, other = key("ed-old"), Key("ed-other", 2)
        chain = Chain(NEW, Clock())
        for who in (old, other):
            chain.add_block(mine(chain.build_block(who.addr), 0, 10**7))
        while chain.height < AT - 2:
            chain.add_block(mine(chain.build_block(bytes(32)), 0, 10**7))
        pay = old.pay(other.addr, 1000, 0, params=NEW)
        # the last that takes it
        chain.add_block(mine(chain.build_block(bytes(32), [pay]), 0, 10**7))
        self.assertEqual(chain.account(old.addr)[1], 1)
        late, fine = old.pay(other.addr, 1000, 1, params=NEW), other.pay(
            old.addr, 1000, 0, params=NEW
        )
        built = chain.build_block(bytes(32), [late, fine])
        self.assertEqual(built.txs, (fine,))
        with self.assertRaisesRegex(Invalid, "no longer counts"):
            chain.add_block(forge(chain, [late], edition=4))
        self.assertTrue(chain.add_block(mine(built, 0, 10**7)))

    def test_members_of_a_shared_account(self):
        """Two of three, one with a key of the kind given up: the two others
        still open it, and that one no longer counts."""
        from hashchain.chain import MULTI_SUITE, Tx, encode_multi_sig, encode_policy
        from hashchain import sig

        members = [key("ed-old"), Key("ed-b", 2), Key("ed-c", 2)]
        policy = encode_policy(2, [(m.suite, m.pub) for m in members])
        chain = Chain(NEW, Clock())
        for i in range(AT):
            chain.add_block(
                mine(
                    chain.build_block(address(MULTI_SUITE, policy) if not i else bytes(32)),
                    0,
                    10**7,
                )
            )
        order = {
            m.pub: i
            for i, (_, pub) in enumerate(chain_module.parse_policy(policy)[1])
            for m in members
            if m.pub == pub
        }
        tx = Tx(NEW.chain_id, MULTI_SUITE, policy, 0, 1, ((members[0].addr, 5),))

        def by(*signers):
            return replace(
                tx,
                sig=encode_multi_sig(
                    {order[m.pub]: sig.sign(m.file, tx.signing_message()) for m in signers}
                ),
            )

        self.assertEqual(chain.build_block(bytes(32), [by(members[0], members[1])]).txs, ())
        self.assertEqual(len(chain.build_block(bytes(32), [by(members[1], members[2])]).txs), 1)


class Two(unittest.TestCase):
    """One node of an old release, one of a new one, over real sockets."""

    def setUp(self):
        self.clock = Clock()
        self.new = self.start(NEW)
        self.old = self.start(OLD, self.new)

    def start(self, params, peer=None, **more):
        n = Node(params, clock=self.clock, peers=[peer.url] if peer else [], **more)
        n._sync_loop = lambda peer: None  # this test says when
        n.url = f"http://127.0.0.1:{n.start()}"
        self.addCleanup(n.stop)
        return n

    def status(self, node):
        return node.handle_get("/status")[1]

    def test_through_the_change(self):
        blocks(self.new, AT - 1)
        self.old._sync_round(self.new.url)
        self.assertEqual(self.old.chain.tip, self.new.chain.tip)
        self.assertEqual(
            (self.status(self.old)["outdated"], self.status(self.old)["newer"]), (None, 0)
        )
        self.assertEqual(
            (self.status(self.new)["rules"], self.status(self.new)["next_rules_at"]), (4, None)
        )
        blocks(self.new, 2)
        self.old._sync_round(self.new.url)
        self.assertEqual(self.status(self.old)["newer"], 0)  # not yet clearly ahead
        blocks(self.new, 1)
        self.old._sync_round(self.new.url)
        said = self.status(self.old)
        self.assertEqual((said["newer"], said["unseen"], said["height"]), (AT, 3, AT - 1))
        self.assertIn(f"from block {AT} on others follow later rules", said["outdated"])
        self.assertIsNone(said["clock_error"])
        self.assertNotIn(self.new.url, self.old._rests)  # nor is the peer at fault
        # The old one mines on, and falls behind; it goes on saying so.
        blocks(self.old, 2)
        blocks(self.new, 4)
        self.old._sync_round(self.new.url)
        self.assertEqual(self.status(self.old)["newer"], AT)
        # To those who know the change, its branch is nothing.
        self.new._sync_round(self.old.url)
        self.assertEqual(
            [self.new.chain.headers[h].edition for h in self.new.chain.main][AT:], [4] * 7
        )

    def test_a_few_marked_blocks_do_not_end_a_chain(self):
        """Somebody with a share of the mining is ahead by five now and then.
        If every miner stopped at that, nobody would ever outgrow those five:
        all stood still for good, long after they had gone."""
        blocks(self.new, AT + 4)
        self.old._sync_round(self.new.url)
        self.assertEqual(self.status(self.old)["newer"], AT)  # payments wait meanwhile
        real, mined = self.old.mine_one, []

        def one(miner):
            mined.append(real(miner))
            self.clock.now += 5
            self.old._running = len(mined) < 9

        def nap(seconds):  # (stopped for good, it would sleep here for ever)
            self.assertFalse(self.status(self.old)["mining_error"])
            self.clock.now += 1

        with (
            mock.patch.object(self.old, "mine_one", one),
            mock.patch("hashchain.node.time.sleep", nap),
        ):
            self.old._mine_loop(bytes(32))
        self.assertGreater(self.old.chain.total_work, self.new.chain.total_work)
        self.assertEqual(
            (self.status(self.old)["newer"], self.status(self.old)["outdated"]), (0, None)
        )

    def test_it_does_not_mine_there(self):
        blocks(self.new, AT - 1 + light.STOP_BY)
        self.old._sync_round(self.new.url)
        naps = []

        def nap(seconds):
            naps.append(seconds)
            self.old._running = False

        with mock.patch("hashchain.node.time.sleep", nap):
            self.old._mine_loop(bytes(32))
        self.assertEqual((naps, self.old.chain.height), ([1], AT - 1))
        self.assertIn("not mining", self.status(self.old)["mining_error"])

    def test_after_a_long_time_alone(self):
        """The old release mined on by itself for longer than two replies of
        headers are. Only the first of those were weighed, and it was told
        nothing."""
        with (
            mock.patch.object(light, "MAX_HEADERS_PER_REPLY", 5),
            mock.patch("hashchain.node.MAX_HEADERS_PER_REPLY", 5),
        ):
            blocks(self.old, AT + 40)
            for h in self.old.chain.main[1:AT]:
                self.new.submit_block(self.old.chain.blocks[h], relay=False)
            blocks(self.new, 30)
            self.assertLess(self.new.chain.total_work, self.old.chain.total_work)
            self.old._sync_round(self.new.url)
            self.assertEqual(self.old.newer(), 0)
            while self.new.chain.total_work < 2 * self.old.chain.total_work:
                blocks(self.new, 1)
            self.old._rests.clear()
            self.old._sync_round(self.new.url)
            self.assertEqual(self.old.newer(), AT)
            client = LightClient(OLD, self.clock)
            for node in self.old, self.new:
                client.sync(
                    lambda height: [
                        bytes.fromhex(h)
                        for h in node.handle_get(f"/headers/from/{height}")[1]["headers"]
                    ]
                )
            self.assertEqual((client.height, client.newer), (AT + 40, AT))
            # Split off further back than a wallet remembers: weighed whole.
            view = wallet.open_view(
                OLD, wallet.Nodes([self.old.url]), allow_stale=True, say=lambda text: None
            )
            with mock.patch.object(light, "KEEP", 20), patched(wallet, "LightClient") as made:
                made.load.return_value = view
                made.load_part.return_value = None
                made.side_effect = LightClient
                view._set(
                    view.headers[-20:], sum(light.work_of(h.target) for h in view.headers[1:-19])
                )
                self.assertEqual(view.total_work, self.old.chain.total_work)
                view = wallet.open_view(
                    OLD,
                    wallet.Nodes([self.old.url, self.new.url]),
                    allow_stale=True,
                    say=lambda text: None,
                )
            self.assertEqual(view.newer, AT)

    def test_one_block_counts_once(self):
        """A node that shows the same marked block over and over, to look as
        if there were a month's work in it."""
        blocks(self.new, AT)
        self.old._sync_round(self.new.url)
        marked = self.new.chain.headers[self.new.chain.tip]
        asked = []

        def more(height):
            asked.append(height)
            return [marked] * 500

        got = light.count_unseen(OLD, [marked] * 500, 500, self.old.chain._header, more, 10**9)
        self.assertEqual((got, asked), ((1, light.work_of(marked.target), AT), []))
        good = blocks(self.new, 1)[0].header
        got = light.count_unseen(OLD, [marked, good], 500, self.old.chain._header, more, 10**9)
        self.assertEqual(
            (got[0], got[1], asked),
            (2, light.work_of(marked.target) + light.work_of(good.target), [AT + 2]),
        )

    def test_dead_payments_leave_the_pool(self):
        fast_signatures(self)
        n = Node(NEW, clock=self.clock)
        self.addCleanup(n.stop)
        who = address(1, (7).to_bytes(32, "big"))
        blocks(n, AT - 2, miner=who)
        for i in range(3):
            n.submit_tx(signed(NEW, 7, i, 900, [(who, 5)]))
        blocks(n, 1)
        self.assertEqual(len(n.pool), 0)  # the next block is of the new rules
        with self.assertRaisesRegex(Invalid, "no longer counts"):
            n.submit_tx(signed(NEW, 7, 0, 900, [(who, 6)]))

    def test_a_block_of_ones_own_stops_nobody(self):
        """A lone attacker marks blocks as of later rules. One or two of them
        are no reason to stop, and more are outgrown."""
        blocks(self.new, 3)
        self.old._sync_round(self.new.url)
        liar = Node(replace(NEW, changes=((4, 4),)), clock=self.clock)
        self.addCleanup(liar.stop)
        liar.url = f"http://127.0.0.1:{liar.start()}"
        for h in self.new.chain.main[1:]:
            liar.submit_block(self.new.chain.blocks[h], relay=False)
        blocks(liar, 2)
        self.old._sync_round(liar.url)
        self.assertEqual(self.old.newer(), 0)
        blocks(liar, 2)
        self.old._sync_round(liar.url)
        self.assertEqual(self.old.newer(), 4)  # as much work as it takes to undo so many blocks
        self.old.submit_block(blocks(self.new, 1)[0], relay=False)
        blocks(self.new, 1)
        self.old._sync_round(self.new.url)
        self.assertEqual((self.old.newer(), self.old.chain.height), (0, 5))

    def test_pushed_blocks(self):
        """One of later rules is no strike against who sent it, and makes the
        node look at once."""
        blocks(self.new, AT - 1)
        self.old._sync_round(self.new.url)
        block = blocks(self.new, 1)[0]
        strays = self.old._strays
        code, said = self.old.handle_post(
            "/block", {"block": block.encode().hex()}, source="192.0.2.1"
        )
        self.assertEqual((code, self.old._strays, self.old._strikes), (400, strays + 1, {}))
        self.assertIn("later rules", said["error"])
        # Nor is one with payments in a form that this one cannot read.
        with self.assertRaises(ValueError):
            self.old.handle_post(
                "/block", {"block": block.encode().hex() + "01"}, source="192.0.2.1"
            )
        self.assertEqual(self.old._strikes, {})

    def test_updated_too_late(self):
        """The operator went on for a while with the old release. The new one
        must leave those blocks out, throw nothing away, and catch up."""
        with tempfile.TemporaryDirectory() as folder:
            n = Node(OLD, folder, clock=self.clock)
            blocks(n, AT + 3)
            n.stop()
            for h in n.chain.main[1:AT]:
                self.new.submit_block(n.chain.blocks[h], relay=False)
            blocks(self.new, 2)
            size = os.path.getsize(os.path.join(folder, "blocks.dat"))
            again = self.start(NEW, self.new, datadir=folder)
            self.assertEqual(
                (again.chain.height, len(again.other_rules), again._store.skipped), (AT - 1, 4, 4)
            )
            self.assertEqual(os.path.getsize(os.path.join(folder, "blocks.dat")), size)
            again._sync_round(self.new.url)
            self.assertEqual(again.chain.tip, self.new.chain.tip)
            again.stop()
            # And back to the old release: it keeps what it can judge.
            back = self.start(OLD, datadir=folder)
            self.assertEqual({back.chain.headers[h].edition for h in back.chain.main}, {3})


class LightOnes(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.new = Node(NEW, clock=self.clock)
        self.addCleanup(self.new.stop)

    def fetch(self, node):
        return lambda height: [
            bytes.fromhex(h) for h in node.handle_get(f"/headers/from/{height}")[1]["headers"]
        ]

    def test_it_sees_that_others_have_gone_on(self):
        client = LightClient(OLD, self.clock)
        blocks(self.new, AT + 1)
        client.sync(self.fetch(self.new))
        self.assertEqual((client.height, client.newer, client.unseen), (AT - 1, 0, 2))
        blocks(self.new, 2)
        client.sync(self.fetch(self.new))
        self.assertEqual((client.height, client.newer, client.unseen), (AT - 1, AT, 4))
        knows = LightClient(NEW, self.clock)
        knows.sync(self.fetch(self.new))
        self.assertEqual((knows.height, knows.newer), (AT + 3, 0))

    def test_what_an_older_release_remembered(self):
        old = Node(OLD, clock=self.clock)
        self.addCleanup(old.stop)
        blocks(old, AT + 5)
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "view")
            client = LightClient(OLD, self.clock)
            client.sync(self.fetch(old))
            client.save(path)
            kept = LightClient.load(NEW, path, self.clock)
            self.assertEqual(kept.height, AT - 1)
            self.assertEqual(LightClient.load(OLD, path, self.clock).height, AT + 5)
            for h in old.chain.main[1:AT]:
                self.new.submit_block(old.chain.blocks[h], relay=False)
            blocks(self.new, 2)  # with less work than was remembered
            self.assertTrue(kept.sync(self.fetch(self.new)))
            self.assertEqual(kept.height, AT + 1)
            # Nothing of it left: begin afresh.
            with mock.patch.object(light, "KEEP", 3):
                short = LightClient(OLD, self.clock)
                short.sync(self.fetch(old))
                short._set(short.headers[-3:], short.total_work)
                short.save(path + "2")
            self.assertIsNone(LightClient.load(NEW, path + "2", self.clock))


class Commands(Lab):
    """What people see and what they are kept from."""

    def setUp(self):
        patch = mock.patch.dict(chain_module.EDITIONS, {4: REAL})  # commands begin with it
        patch.start()
        self.addCleanup(patch.stop)
        super().setUp()
        self.block([], self.addr("me"), 3)
        self.later = replace(self.P, changes=((self.chain.height + 1, 5),))
        self.ahead = Node(self.later, clock=self.clock)
        for h in self.chain.main[1:]:
            self.ahead.submit_block(self.chain.blocks[h], relay=False)

    def go_on(self, count):
        """The second node is of the new release; others mine with it."""
        self.now[0] += 10 * count
        blocks(self.ahead, count)
        self.nodes[1] = self.ahead

    def pay(self, *more):
        return self.run_it(
            "send",
            self.key("me"),
            cli.format_address(self.addr("you")),
            1000,
            "--wait",
            0,
            *more,
            stranger=True,
        )

    def test_an_old_wallet_sends_nothing(self):
        self.go_on(4)
        out, stop = self.pay()
        self.assertIn("Get the newer release", stop or out)
        self.assertEqual(sum(len(n.pool) for n in self.nodes), 0)

    def test_nor_if_only_the_own_node_knows(self):
        """The wallet asks nobody else. Its own node has seen the others."""
        self.go_on(4)
        own = self.nodes[0]
        own._beyond["x"] = (
            self.ahead.chain.total_work,
            self.ahead.chain.height,
            0.0,
            self.ahead.chain.height - 3,
        )
        client = wallet.open_view(
            self.P,
            wallet.Nodes(["http://n0"]),
            [wallet.same_url("http://n0")],
            say=lambda text: None,
        )
        self.assertEqual(client.newer, self.ahead.chain.height - 3)
        with self.assertRaisesRegex(wallet.Stop, "later rules"):
            wallet.need_vouched(client, "this")
        wallet.need_vouched(client, "this", out=True)  # the secret is out: go on

    def test_the_own_node_goes_first(self):
        """A stranger with two blocks of their own marks them. No matter."""
        self.go_on(2)
        self.assertIsNone(self.pay()[1])

    def test_a_claim_whose_secret_is_out_goes_on(self):
        """Both nodes lost it, and others have gone on by later rules. To
        stop now would give the coin back to whoever locked it."""
        for shown, more in ((True, ()), (False, ("--force",)), (False, ())):
            with self.subTest(shown=shown, more=more):
                self.nodes[1] = Node(self.P, clock=self.clock)
                for h in self.chain.main[1:]:
                    self.nodes[1].submit_block(self.chain.blocks[h], relay=False)
                self.nodes[0]._beyond.clear()
                self.lock(30)
                claim = "claim", self.key("me"), self.escrow.hex(), SECRET.hex(), "--wait", 0
                if shown:
                    self.assertIsNone(self.run_it(*claim)[1])
                    for n in self.nodes:
                        n.pool.clear()
                self.nodes[0]._beyond["x"] = (
                    self.chain.total_work * 9,
                    self.chain.height + 9,
                    stopwatch(),
                    self.chain.height + 1,
                )
                out, stop = self.run_it(*claim, *more)
                if shown or more:
                    self.assertIsNone(stop, out)
                    self.assertEqual(len(self.nodes[0].pool), 1)
                    self.block()
                else:
                    self.assertIn("Get the newer release", stop)
                    self.assertIn("The secret was NOT sent", stop)
                    self.assertEqual(len(self.nodes[0].pool), 0)
                if os.path.exists(self.key("me") + ".sent"):
                    os.unlink(self.key("me") + ".sent")

    def test_keys_that_will_not_count(self):
        changed = replace(self.P, changes=((self.chain.height + 8641, 5),))
        with patched(cli, "_params", lambda args: changed):
            out, stop = self.pay()
        self.assertIsNone(stop, out)
        self.assertRegex(
            out,
            r"WARNING: from block \d+ on, keys of this kind no longer count: 8640 blocks from now, "
            "about 1 days",
        )


if __name__ == "__main__":
    unittest.main()
