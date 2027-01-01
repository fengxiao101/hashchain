"""Parts that were each looked at alone, together: notaries and a change of
rules; notaries and what the wallet calls dead; notaries and vaults; notaries
and a damaged disk. (A reviewer who was told to look at nothing else found
all of these.)"""

import hashlib
import json
import os
import random
import tempfile
import threading
import time
import unittest
from dataclasses import replace
from unittest import mock

from hashchain import chain as chain_module
from hashchain import wallet
from hashchain.chain import ASK, LOCK, REFUND, VAULT, ZERO_HASH, Chain, Edition, escrow_key, mine
from hashchain.encoding import H
from hashchain.node import Node
from hashchain.notary import EVERY, VOTES_KEPT, Book, Notaries, TooLate, circle_of
from hashchain.state import vault_key
from .helpers import cli, patched
from tests.helpers import PARAMS, extend, forge, fresh_wallet, key
from tests.test_anchor import Steady, build
from tests.test_notary import HONEST, THIEF, WALLET, addresses, says
from tests.test_wallet import BASE, run

AT = 12
NAMED = ["--notary", *" --notary ".join(cli.format_address(key(n).addr) for n in "abcd").split()]


def grow(chain, count, miner, begin, end, txs=()):
    for i in range(1, count + 1):
        chain._clock = lambda at=begin + (end - begin) * i // count: at
        chain.add_block(mine(chain.build_block(miner, txs), 0, 10**7))


def copy(chain, params=WALLET, upto=None) -> Chain:
    other = Chain(params)
    for h in chain.main[1 : None if upto is None else upto + 1]:
        other.add_block(chain.blocks[h])
    return other


def votes(chain, source, target, names="abc") -> list:
    return [
        says(
            x,
            (source, chain.main[source]),
            (target, chain.main[target]),
            chain.params.chain_id,
            rules=chain.params.edition_at(target),
        )
        for x in names
    ]


class Case(unittest.TestCase):
    def setUp(self):
        fresh_wallet()
        catch_up = patched(cli, "CATCH_UP", 0)
        catch_up.start()
        self.addCleanup(catch_up.stop)

    def node(self, chain, params=WALLET, notaries=True, start=True, **more) -> Node:
        n = Node(
            params,
            notaries=Notaries(params.chain_id, addresses("abcd")) if notaries else None,
            **more,
        )
        for h in chain.main[1:] if chain else ():
            n.chain.add_block(chain.blocks[h])
        self.addCleanup(n.stop)
        if start:
            n.url = f"http://127.0.0.1:{n.start()}"
        return n

    def command(self, *argv):
        out, code = run(*NAMED, *argv, trust=False)
        return out + str(code or "")

    def mine_on(self, n, count=1, txs=None):
        n.chain._clock = time.time
        for _ in range(count):
            self.assertTrue(
                n.submit_block(
                    mine(
                        n.chain.build_block(THIEF, n.pool.payments() if txs is None else txs),
                        0,
                        10**7,
                    )
                )
            )


class RulesTests(Case):
    """Votes for blocks made by rules that others have left."""

    def setUp(self):
        super().setUp()
        for what in (mock.patch.dict(chain_module.EDITIONS, {5: Edition(vaults=True)}),):
            what.start()
            self.addCleanup(what.stop)
        self.new_params, now = replace(WALLET, changes=((AT, 5),)), int(time.time())
        self.old = Chain(WALLET)
        grow(self.old, AT - 1, HONEST, now - 500, now - 400)
        self.new = copy(self.old, self.new_params)
        self.now = now

    def test_only_votes_by_the_same_rules_count(self):
        rules = lambda height: 5 if height >= AT else 4
        block = lambda h, who=HONEST: (h, who)
        for order in (1, -1):
            old, new = (
                Notaries(WALLET.chain_id, addresses("abcd"), None, r)
                for r in (lambda height: 4, rules)
            )
            # before the change: the same for both
            said = [says(x, block(5), block(10), WALLET.chain_id, rules=4) for x in "abc"]
            said += [says(x, block(10), block(20, THIEF), WALLET.chain_id, rules=4) for x in "abc"]
            said += [says(x, block(10), block(20), WALLET.chain_id, rules=5) for x in "abc"]
            for n in (old, new):
                n.take(said[::order])
                self.assertEqual((n.signed, n.foul), (block(5), {}))
            self.assertEqual((old.agreed, new.agreed), (block(20, THIEF), block(20)))
            self.assertEqual((old.moved, new.moved), (20, 0))
            # A newcomer to the old release hears it too, and whoever has heard it asks no more.
            late = Notaries(WALLET.chain_id, addresses("abcd"))
            late.rules = old.rules
            late.take(old.all(), True)
            self.assertEqual((late.moved, late.digest()), (20, old.digest()))
        two = Notaries(WALLET.chain_id, addresses("abcd"), None, lambda height: 4)
        two.take([says(x, block(10), block(20), WALLET.chain_id, rules=5) for x in "ab"] * 2)
        self.assertEqual(two.moved, 0)

    def test_a_notary_that_gets_the_newer_release(self):
        """What it signed by the old rules keeps it from nothing, and those
        who have the old release never see it contradict itself."""
        rng = random.Random(7)
        for _ in range(300):
            change = rng.randrange(1, 60)
            rules = (lambda height: 4), (lambda height: 5 if height >= change else 4)
            book, kept, cast = Book(None, lambda entry: kept.append(entry), rules[0]), [], []
            moved = rng.randrange(1, 30)
            for step in range(60):
                if step == moved and kept:
                    book = Book(json.loads(json.dumps(kept[-1])), kept.append, rules[1])
                source = rng.randrange(0, 16) * EVERY
                target = source + rng.randrange(1, 5) * EVERY
                by = rules[step >= moved and bool(kept)]
                if book.may_vote((source, bytes(32)), (target, bytes([step]) * 32)):
                    cast.append((by(target), source, target))
            for by in rules:
                seen = [(a, b) for edition, a, b in cast if edition == by(b)]
                for i, (a, b) in enumerate(seen):
                    for c, d in seen[:i]:
                        self.assertFalse(
                            b == d or a < c and d < b or c < a and b < d, (change, moved, cast)
                        )
        # It goes on at once where the change took it back.
        book = Book(None, kept.append, rules[0])
        change = 12
        self.assertTrue(book.may_vote((5, HONEST), (10, HONEST)))
        self.assertTrue(book.may_vote((20, THIEF), (25, THIEF)))
        book = Book(kept[-1], kept.append, rules[1])
        self.assertEqual((book.source, book.target, book.vote[1]), (5, 10, (10, HONEST)))
        self.assertFalse(book.may_vote((5, HONEST), (10, THIEF)))
        self.assertTrue(book.may_vote((10, HONEST), (15, HONEST)))
        with self.assertRaises(TooLate):
            Book({"votes": [[4, [20, "00" * 32], [25, "00" * 32]]] * VOTES_KEPT}, None, rules[1])
        # so late may they come
        self.assertGreater(VOTES_KEPT * EVERY * WALLET.block_seconds, 7 * 86400)

    def sign(self, name, n, *more):
        return self.command(
            "notary",
            key(name).file,
            "--depth",
            3,
            "--time",
            1,
            "--trust-node",
            n.url,
            "--alone",
            *more,
        )

    def test_a_change_of_rules_that_the_notaries_slept_through(self):
        old, new = self.old, self.new
        for name in "abc":
            self.addCleanup(
                lambda name=name: [
                    os.unlink(key(name).file + end) for end in (".notary", ".notary.mark")
                ]
            )
        grow(old, 20, HONEST, self.now - 390, self.now - 100)
        n = self.node(old)
        for name in "abc":  # nobody has told them yet
            self.assertIn("signed block 25", self.sign(name, n, "--first-time"))
        self.mine_on(n, 5)
        for name in "abc":
            self.assertIn("signed block 30", self.sign(name, n))
        self.assertEqual(n.chain.settled, 25)
        said = n.notaries.all()
        grow(new, 60, THIEF, self.now - 390, self.now)
        good = self.node(new, self.new_params, notaries=False)
        with mock.patch.object(n, "newer", lambda by=0: AT):  # and now they are
            self.mine_on(n, 5)
            out = self.sign("a", n)
            self.assertIn("SILENT: from block 12 on others follow later rules", out)
            self.assertNotRegex(out, r":\d\d signed block")

        # Whoever has the newer release goes by no such vote: a node that is behind, a newcomer, and
        # the notaries themselves.
        for upto in (25, 0):
            late = self.node(
                copy(new, self.new_params, upto), self.new_params, start=False, peers=[good.url]
            )
            late.hear(said)
            late._sync_round(good.url)
            self.assertEqual((late.chain.height, late.chain.settled), (new.height, 0))
        up = self.node(new, self.new_params)
        up.hear(said)
        with mock.patch.dict(chain_module.CHANGES, {"wallet-test": ((AT, 5),)}):
            for name in "abc":
                out = self.sign(name, up, "--forget-node", n.url)
                self.assertIn("signed block 65", out)
            self.mine_on(up, 5)
            for name in "abc":
                self.assertIn("signed block 70", self.sign(name, up))
            self.assertEqual((up.chain.settled, up.notaries.foul), (65, {}))
            self.assertRegex(self.command("notaries", "--trust-node", up.url), r"final[^\n]*65")

    def test_notaries_who_had_voted_all_along_and_come_late(self):
        """The nodes keep no votes from before the last final block, and that
        block was one of the old rules. So nobody has the votes any more on
        which each had gone on, and each waited for the others for good."""
        old, new = self.old, self.new
        for name in "abcd":
            self.addCleanup(
                lambda name=name: [
                    os.path.exists(key(name).file + end) and os.unlink(key(name).file + end)
                    for end in (".notary", ".notary.mark")
                ]
            )
        for links, names in (
            (((0, 5), (5, 10), (10, 15), (15, 20), (20, 25)), "ab"),
            (((0, 5), (5, 10), (5, 15), (15, 20)), "c"),
            (((0, 5),), "d"),
        ):
            for name in names:  # (c heard of block 10 late, d fell asleep)
                named = lambda height: [
                    height,
                    old.main[height].hex() if height <= 10 else THIEF.hex(),
                ]
                record = {"votes": [[4, named(a), named(b)] for a, b in links]}
                circle = circle_of(addresses("abcd"), 3).hex()
                with open(key(name).file + ".notary", "w") as f:
                    json.dump({f"{WALLET.chain_id.hex()}.{circle}": record}, f)
        grow(new, 60, HONEST, self.now - 390, self.now)
        up = self.node(new, self.new_params)
        with mock.patch.dict(chain_module.CHANGES, {"wallet-test": ((AT, 5),)}):
            first = [self.sign(name, up) for name in "abc"]
            self.assertIn("has voted from block 5 on", first[0])
            for _ in range(3):
                for name in "abc":
                    self.sign(name, up)
                self.mine_on(up, 5)
        self.assertGreater(up.chain.settled, 60)
        self.assertEqual(up.notaries.foul, {})

    def test_and_one_of_them_had_heard_less(self):
        """a never knew that enough had signed 15, for it signed that itself
        and then heard nothing. The others go on from there, and need a's vote."""
        params, old = replace(WALLET, changes=((22, 5),)), Chain(WALLET)
        grow(old, 21, HONEST, self.now - 500, self.now - 400)
        new, path = copy(old, params), lambda name: key(name).file + ".notary"
        grow(new, 40, HONEST, self.now - 390, self.now)
        for name in "abc":
            self.addCleanup(
                lambda name=name: [
                    os.unlink(path(name) + end)
                    for end in ("", ".mark")
                    if os.path.exists(path(name) + end)
                ]
            )
            with open(path(name), "w") as f:
                json.dump(
                    {
                        f"{WALLET.chain_id.hex()}.{circle_of(addresses('abcd'), 3).hex()}": {
                            "votes": [
                                [4, *([h, old.main[h].hex()] for h in link)]
                                for link in (
                                    (0, 5),
                                    (5, 10),
                                    (10, 15),
                                    (10, 20) if name == "a" else (15, 20),
                                )
                            ]
                        }
                    },
                    f,
                )
        up = self.node(new, params)
        with mock.patch.dict(chain_module.CHANGES, {"wallet-test": ((22, 5),)}):
            for _ in range(4):
                for name in "abc":
                    self.sign(name, up)
                self.mine_on(up, 5)
        self.assertGreater(up.chain.settled, 40)
        self.assertEqual(up.notaries.foul, {})

    def test_old_votes_find_room_among_many_later_ones(self):
        n = Notaries(WALLET.chain_id, addresses("abcd"), None, lambda height: 4)
        block, late = lambda h: (h, bytes([h]) * 32), Notaries(
            WALLET.chain_id, addresses("abcd"), None, lambda height: 4
        )
        cast = lambda x, a, b: says(x, block(a), block(b), WALLET.chain_id, rules=4)
        n.take([cast(x, 0, 60 + 5 * i) for i in range(10) for x in "bc"])
        # (nothing stands on that: it would be room for anything)
        self.assertEqual(n.take([cast("b", 0, 5)])[0], [])
        n.take([cast("a", 5, 10)])
        for x in "bc":
            self.assertEqual(len(n.take([cast(x, 0, 5)])[0]), 1)
            self.assertEqual(n.take([cast(x, 0, 5)])[0], [])  # no news twice
        late.take(n.all())
        self.assertEqual(late.digest(), n.digest())  # what is kept so starts no talk between nodes
        n.take([cast("a", 0, 5)])
        self.assertEqual(n.agreed, block(5))
        n.take([cast(x, *link) for link in ((5, 115), (115, 120)) for x in "abc"])
        self.assertEqual(
            (n.signed, [len(m) for m in n.carrying.values()], len(n.foul)), (block(115), [0] * 4, 0)
        )
        # A false one fills no more than its own few places.
        many = Notaries(WALLET.chain_id, addresses("abcd"), None, lambda height: 4)
        many.take(
            [cast(x, 5 * (i + 8 * (x == "b")), 200 + 5 * i) for x in "ab" for i in range(1, 9)]
            + [cast("d", 0, 200 + 5 * i) for i in range(8)]
        )
        many.take([cast("d", 0, 5 * i) for i in range(1, 17)])
        self.assertEqual(
            sorted(b[0] for _, b in many.carrying[addresses("d")[0]]), [5 * i for i in range(9, 17)]
        )

    def test_whoever_holds_the_votes_needs_no_node_to_say_so(self):
        alice, old = key("alice"), Chain(WALLET)
        grow(old, 3, alice.addr, self.now - 280, self.now - 270)
        grow(old, 8, HONEST, self.now - 260, self.now - 200)
        new = copy(old, self.new_params)
        grow(old, 30, HONEST, self.now - 190, self.now - 1)
        grow(new, 20, THIEF, self.now - 190, self.now - 1)
        a, b = self.node(old), self.node(old)
        for n in (a, b):
            n.hear(votes(new, 0, 25) + votes(new, 25, 30))
        urls = "--node", a.url, "--node", b.url.replace("127.0.0.1", "localhost")
        out = self.command("send", alice.file, cli.format_address(HONEST), 1000, *urls)
        self.assertIn("your notaries went with them", out)
        self.assertIn("Nothing was sent", out)
        self.assertEqual(self.command("notaries", *urls).count("by LATER RULES"), 3)

    def test_two_later_votes_for_one_height(self):
        """By one false notary, one shown here and one there."""
        one, other = (
            Notaries(WALLET.chain_id, addresses("abcd"), None, lambda height: 4) for _ in "ab"
        )
        for n, who in ((one, HONEST), (other, THIEF)):
            n.take([says("a", (10, HONEST), (20, who), WALLET.chain_id, rules=5)])
        self.assertNotEqual(one.digest(), other.digest())
        one.take(other.all())
        other.take(one.all())
        self.assertEqual(one.digest(), other.digest())

    def test_a_list_that_cannot_be_read_for_a_moment(self):
        chain = copy(self.old)
        grow(chain, 20, HONEST, self.now - 390, self.now)
        n, real, asked, path = self.node(chain), wallet.notaries_of, [], key("a").file + ".notary"
        self.addCleanup(
            lambda: [os.unlink(path + end) for end in ("", ".mark") if os.path.exists(path + end)]
        )

        def sometimes(params):
            asked.extend([1] if os.path.exists(path) else ())  # (it signs already)
            if len(asked) == 1:
                raise cli.Stop("error: notaries.json cannot be read")
            return real(params)

        with patched(wallet, "notaries_of", sometimes):
            out = self.command(
                "notary",
                key("a").file,
                "--depth",
                3,
                "--time",
                8,
                "--trust-node",
                n.url,
                "--alone",
                "--first-time",
            )
        self.assertGreater(len(asked), 1)
        self.assertIn("signed block", out)
        self.assertNotIn("cannot be read", out)

    def test_what_was_final_by_other_rules_becomes_no_anchor(self):
        with tempfile.TemporaryDirectory() as folder:
            for edition, params, kept in (
                (4, WALLET, (20, HONEST)),
                (4, self.new_params, None),
                (5, self.new_params, (20, HONEST)),
            ):
                with open(os.path.join(folder, "notary.dat"), "w") as f:
                    json.dump(
                        {
                            "statements": [
                                says("a", (20, HONEST), (25, HONEST), WALLET.chain_id)
                                .encode()
                                .hex()
                            ],
                            "final": [20, HONEST.hex(), edition],
                        },
                        f,
                    )
                self.assertEqual(wallet.final_in(params, folder), kept)

    def test_an_old_release_hears_that_its_notaries_went_on(self):
        """Its own branch has more work, so work says nothing of it."""
        grow(self.old, 40, HONEST, self.now - 390, self.now)
        grow(self.new, 25, THIEF, self.now - 390, self.now)
        good = self.node(self.new, self.new_params)
        good.hear(votes(self.new, 0, 25) + votes(self.new, 25, 30))
        n = self.node(self.old, peers=[good.url], start=False)
        n._sync_round(good.url)
        self.assertEqual((n.newer(), n.newer(100), n.chain.settled), (30, 30, 0))
        self.assertIn("others follow later rules", n.troubles()["outdated"])
        height, n._running = n.chain.height, True
        threading.Timer(1.5, lambda: setattr(n, "_running", False)).start()
        n._mine_loop(HONEST)
        self.assertEqual(n.chain.height, height)
        n.url = f"http://127.0.0.1:{n.start()}"
        self.assertIn(
            "others follow later rules",
            self.command(
                "send", key("a").file, cli.format_address(HONEST), 1000, "--trust-node", n.url
            ),
        )


class DeadTests(Case):
    """The user's node is cut off from the notaries, and gets to see
    hundreds of blocks that they never signed. What was not mined there is
    not dead."""

    def setUp(self):
        super().setUp()
        self.now = int(time.time())

    def test_a_payment_is_not_sent_twice(self):
        alice, bob, carol = key("alice"), key("bob"), key("carol")
        now, base = self.now, Chain(WALLET)
        grow(base, 3, alice.addr, now - 1700, now - 1650)
        grow(base, 17, HONEST, now - 1640, now - 1500)
        n = self.node(base)
        n.hear(votes(base, 0, 10) + votes(base, 10, 15))
        own = "--trust-node", n.url, "--allow-stale"
        pay = lambda to, amount: self.command(
            "send", alice.file, cli.format_address(to.addr), amount, *own
        )
        self.assertIn("sent as payment number 0", pay(bob, 100000))
        (first,) = n.pool.payments()
        theirs, rival = copy(base), copy(base)
        grow(theirs, 1, HONEST, now - 1490, now - 1480, [first])
        grow(theirs, 99, HONEST, now - 1470, now)
        grow(rival, 135, THIEF, now - 1490, now)
        for h in rival.main[21:]:
            n.submit_block(rival.blocks[h], earned=True)
        self.assertEqual((n.chain.height, n.chain.settled), (155, 10))
        out = self.command(
            "send", alice.file, cli.format_address(carol.addr), 70000, "--wait", 3, *own
        )
        self.assertIn("sent as payment number 0", out)
        self.assertNotIn("forgotten", out)
        self.mine_on(n)
        self.assertIn("your notaries have", pay(bob, 100000))  # a twin, and it says why
        self.assertIn("STOPPED: this exact payment is already on record", pay(bob, 100000))
        self.mine_on(n, 12)
        self.assertIn("STOPPED: this exact payment is already on record", pay(bob, 100000))

        for h in theirs.main[21:]:  # the line is mended
            n.submit_block(theirs.blocks[h], earned=True)
        n.hear(votes(theirs, 15, 60) + votes(theirs, 60, 65))
        self.assertEqual(n.chain.settled, 60)
        out = self.command("pending", alice.file, *own)
        self.assertRegex(out, r"payment number 0 .* is settled: it was mined in block 21")
        self.assertRegex(out, r"70000 coin .*was beaten")
        self.mine_on(n)
        self.assertEqual(n.chain.account(bob.addr)[0], 100000)

    def test_what_can_never_be_mined_is_said_once_it_is_final(self):
        alice, now, base = key("alice"), self.now, Chain(WALLET)
        grow(base, 3, alice.addr, now - 1700, now - 1650)
        grow(base, 12, HONEST, now - 1640, now - 1500)
        n = self.node(base)
        own = "--trust-node", n.url, "--allow-stale"
        send = "send", alice.file, cli.format_address(HONEST), 100000, "--expires-in", 5, *own
        self.assertIn("sent as payment number 0", self.command(*send))
        grow(base, 85, HONEST, now - 1400, now)
        for h in base.main[16:]:
            n.submit_block(base.blocks[h], earned=True)
        out = self.command("pending", alice.file, *own)
        self.assertNotIn("never can be mined", out)
        self.assertIn(
            "EXPIRED, and dead for good once your notaries have signed so far: number 0", out
        )
        n.hear(votes(base, 0, 50) + votes(base, 50, 55))
        self.assertIn("now never can be mined", self.command("pending", alice.file, *own))

    def test_a_claim_whose_secret_is_out_is_not_given_up(self):
        self.claim(started_again=False)

    def test_nor_if_it_is_started_again_on_the_false_branch(self):
        self.claim(started_again=True)

    def test_what_had_run_out_on_another_branch_waits_again(self):
        alice, now, base = key("alice"), self.now, Chain(WALLET)
        grow(base, 3, alice.addr, now - 1700, now - 1650)
        grow(base, 12, HONEST, now - 1640, now - 1500)
        n = self.node(base)
        n.hear(votes(base, 0, 5) + votes(base, 5, 10))
        own = "--trust-node", n.url, "--allow-stale"
        self.command(
            "send", alice.file, cli.format_address(HONEST), 100000, "--expires-in", 30, *own
        )
        theirs, rival = copy(base), copy(base)
        grow(theirs, 15, HONEST, now - 1490, now)
        grow(rival, 40, THIEF, now - 1490, now)
        for h in rival.main[16:]:
            n.submit_block(rival.blocks[h], earned=True)
        self.assertIn("EXPIRED", self.command("pending", alice.file, *own))
        for h in theirs.main[16:]:
            n.submit_block(theirs.blocks[h], earned=True)
        n.hear(votes(theirs, 10, 20) + votes(theirs, 20, 25))
        self.assertEqual((n.chain.height, n.chain.settled), (30, 20))
        out = self.command("pending", alice.file, *own)
        self.assertNotIn("EXPIRED", out)
        self.assertIn("\nnumber 0: 100000 coin", out)

    def claim(self, started_again: bool):
        alice, mal, now, secret = key("alice"), key("mal"), self.now, b"s" * 32
        base = Chain(WALLET)
        grow(base, 3, mal.addr, now - 260, now - 240)
        grow(base, 3, alice.addr, now - 230, now - 200)
        lock = mal.act(
            (LOCK, ZERO_HASH, 1_000_000, alice.addr, hashlib.sha256(secret).digest(), 60),
            0,
            1,
            params=WALLET,
            expires=50,
        )
        grow(base, 1, HONEST, now - 190, now - 180, [lock])
        grow(base, 13, HONEST, now - 170, now - 30)
        name = H(b"escrow", lock.txid)
        n = self.node(base)
        n.hear(votes(base, 0, 10) + votes(base, 10, 15))
        theirs, rival = copy(base), copy(base)
        grow(theirs, 20, HONEST, now - 25, now + 30)
        grow(rival, 41, THIEF, now - 25, now + 25)  # it is past the deadline there
        grow(
            rival,
            1,
            THIEF,
            now + 26,
            now + 27,
            [mal.act((REFUND, name), 1, 1, params=WALLET, expires=0)],
        )
        grow(rival, 14, THIEF, now + 28, now + 40)
        done = []
        ask = lambda wait: self.command(
            "claim",
            alice.file,
            name.hex(),
            secret.hex(),
            "--trust-node",
            n.url,
            "--allow-stale",
            "--wait",
            wait,
        )
        t = threading.Thread(target=lambda: done.append(ask(100)))
        if started_again:
            self.assertIn("SECRET IS OUT", ask(4))
        else:
            t.start()

        def until(what, seconds=40):
            end = time.time() + seconds
            while not what() and time.time() < end:
                time.sleep(0.1)
            self.assertTrue(what(), done)

        until(n.pool.payments)
        for h in rival.main[21:]:
            n.submit_block(rival.blocks[h], earned=True)
        self.assertEqual((n.chain.height, n.chain.settled, n.pool.payments()), (76, 10, []))
        if started_again:
            t.start()
        time.sleep(8)
        self.assertTrue(t.is_alive(), done)  # it goes on
        for h in theirs.main[21:]:
            n.submit_block(theirs.blocks[h], earned=True)
        n.hear(votes(theirs, 15, 30) + votes(theirs, 30, 35))
        self.assertIsNotNone(n.chain.escrow(name))
        until(n.pool.payments)  # and gives it out again by itself
        had = n.chain.account(alice.addr)[0]
        self.mine_on(n)
        self.assertGreater(n.chain.account(alice.addr)[0], had)
        self.assertIsNone(n.chain.escrow(name))
        self.mine_on(n, 6)
        t.join(60)
        self.assertRegex(done[0], "mined: this payment is in block|claimed")


class VaultTests(Case):
    """The owner's own node is stopped. What the notaries made final is not
    all that has happened."""

    def setUp(self):
        super().setUp()
        self.now, self.own, self.rescuer, self.thief = (
            int(time.time()),
            key("alice"),
            key("resc"),
            key("mal"),
        )

    def world(self, delay, before, asked_at, after):
        now, c = self.now, Chain(WALLET)
        start = now - 6 * (after + 2)  # (what was final is not old yet)
        grow(c, 3, self.own.addr, now - 600, now - 560)
        fill = self.own.act(
            (VAULT, ZERO_HASH, 100_000_000, self.rescuer.addr, delay),
            0,
            1,
            params=WALLET,
            expires=200,
        )
        self.vault = H(b"vault", fill.txid)
        grow(c, before - 4, HONEST, now - 550, now - 500)
        grow(c, 1, HONEST, now - 490, now - 480, [fill])
        if asked_at:
            grow(c, asked_at - c.height - 1, HONEST, now - 470, start - 3)
            grow(
                c,
                1,
                HONEST,
                start - 2,
                start - 1,
                [
                    self.own.act(
                        (ASK, self.vault, 100_000_000, self.thief.addr), 1, 1, params=WALLET
                    )
                ],
            )
        grow(c, after, HONEST, start, now - 1)
        return c

    def stopped(self, chain, *said):
        """The user's own node, not answering, and another."""
        mine_, other = self.node(chain), self.node(chain)
        for n in (mine_, other):
            n.hear([v for link in said for v in votes(chain, *link)])
        self.command("balance", cli.format_address(self.own.addr), "--trust-node", mine_.url)
        mine_.stop()
        return other

    def test_a_guard_sees_what_was_asked_after_the_last_final_block(self):
        c = self.world(12, 5, 21, 10)
        other = self.stopped(c, (0, 20), (20, 25))
        self.assertEqual((other.chain.settled, c.height), (20, 31))
        out = self.command("vault-watch", self.vault.hex(), "--node", other.url, "--time", 5)
        self.assertIn("coin asked for", out)
        self.assertTrue(out.endswith("3"), out)

    def test_a_guard_without_its_node_is_blind_if_the_wait_is_short(self):
        for delay, code in ((12, "4"), (8640, "")):
            fresh_wallet()
            c = self.world(delay, 5, None, 26)
            other = self.stopped(c, (0, 20), (20, 25))
            with mock.patch.object(cli.vaults, "BLIND_SECONDS", 1):
                out = self.command(
                    "vault-watch", self.vault.hex(), "--node", other.url, "--time", 5
                )
            self.assertTrue(
                out.endswith(code) and ("CANNOT SEE" in out) == bool(code), (delay, out)
            )
            self.assertEqual("whoever shows the rest may keep back" in out, bool(code))

    def made_up(self, other, **changed):
        """One false block on top, as only a node that is false itself shows it."""
        state, name = other.chain.state().copy(), vault_key(self.vault)
        if changed:
            state[name] = tuple(cli.vaults.Vault(*state[name])._replace(**changed))
        else:
            state.pop(name)
        with mock.patch.object(other.chain, "work_through", lambda block, check_sig: (state, [])):
            other.chain.add_block(forge(other.chain, miner=THIEF, state_root=state.root()))
        self.assertGreater(other.chain.height, other.chain.settled + 5)

    def test_one_false_block_hides_nothing_that_is_final(self):
        """The guard's only node is the thief's."""
        for hidden in (False, True):
            fresh_wallet()
            c = self.world(8640, 5, 21, 11)
            other = self.stopped(c, (0, 25), (25, 30))
            self.assertEqual(other.chain.settled, 25)
            if hidden:
                self.made_up(other, asked=0, to=bytes(32), ready=0)
            out = self.command("vault-watch", self.vault.hex(), "--node", other.url, "--time", 3)
            self.assertIn("ALARM", out)
            self.assertIn("coin asked for", out)
            self.assertNotIn("may still be undone", " ".join(out.split()))
            self.assertTrue(out.endswith("3"), out)

    def test_what_one_false_block_makes_up_is_told_as_not_final(self):
        for changed, words in (
            ({"asked": 1000, "to": THIEF, "ready": 99}, "asked for"),
            ({}, "HAS LEFT IT"),
            ({"amount": 1}, "HAS LEFT IT"),
        ):
            fresh_wallet()
            other = self.stopped(self.world(8640, 5, None, 26), (0, 20), (20, 25))
            self.made_up(other, **changed)
            out = self.command("vault-watch", self.vault.hex(), "--node", other.url, "--time", 3)
            self.assertIn(words, out)
            self.assertIn("be made up by the node that shows it", " ".join(out.split()))
            self.assertTrue(out.endswith("3"), out)

    def test_a_vault_that_is_not_final_yet(self):
        now, c = self.now, Chain(WALLET)
        grow(c, 3, self.own.addr, now - 280, now - 270)
        grow(c, 22, HONEST, now - 260, now - 60)
        fill = self.own.act(
            (VAULT, ZERO_HASH, 100_000_000, self.rescuer.addr, 8640),
            0,
            1,
            params=WALLET,
            expires=200,
        )
        self.vault = H(b"vault", fill.txid)
        grow(c, 1, HONEST, now - 55, now - 50, [fill])
        grow(c, 5, HONEST, now - 45, now - 1)
        other = self.stopped(c, (0, 20), (20, 25))
        self.assertLess(other.chain.settled, 26)
        out = self.command("vault-watch", self.vault.hex(), "--node", other.url, "--time", 3)
        self.assertNotIn("NOT THERE", out)
        self.assertIn("is shown, but not final yet", out)

    def test_a_shorter_view_is_no_theft(self):
        guard = cli.vaults.Guard([b"v" * 32])
        full = cli.vaults.Vault(ZERO_HASH, 100, HONEST, HONEST, 8640, 0, HONEST, 0)
        client = mock.Mock(vouched="your own node", age=1, height=34, whole=None)
        with mock.patch.object(
            cli.vaults, "look", lambda nodes, client, name: full if client.height > 30 else None
        ):
            self.assertEqual((guard.alarms(None, client), guard.blind(client)), ([], None))
            client.height = 20
            self.assertEqual(guard.alarms(None, client), [])
            self.assertIn("ends before block 34", guard.blind(client))
        with mock.patch.object(cli.vaults, "look", lambda nodes, client, name: None):
            client.height = 35
            self.assertIn("NOT THERE", guard.alarms(None, client)[0][1])

    def test_a_guard_and_a_vault_after_the_last_final_block(self):
        guard, name = cli.vaults.Guard([b"v" * 32]), b"v" * 32
        whole = mock.Mock(height=30)
        client = mock.Mock(vouched=wallet.BY_NOTARIES, age=1, height=20, whole=whole)
        for delay, blind in ((8640, None), (12, "may keep back")):
            v = cli.vaults.Vault(ZERO_HASH, 100, HONEST, HONEST, delay, 0, HONEST, 0)
            with mock.patch.object(
                cli.vaults, "look", lambda nodes, client, name: v if client is whole else None
            ):
                for client.height in (20, 25, 29):
                    whole.height = client.height + 10
                    self.assertEqual(guard.alarms(None, client), [])
                    self.assertIn(blind or "None", str(guard.blind(client)))
        with mock.patch.object(cli.vaults, "look", lambda nodes, client, name: None):
            guard.alarms(None, client)
            client.height = whole.height = 60
            self.assertIn("NOT THERE", guard.alarms(None, client)[0][1])
        # One false block that shows it gives no more time than until that height is final.
        guard, client.height, whole.height = cli.vaults.Guard([name]), 20, 30
        with mock.patch.object(
            cli.vaults, "look", lambda nodes, client, name: v if client is whole else None
        ):
            self.assertEqual(guard.alarms(None, client), [])
            client.height, whole.height = 30, 40
            self.assertIn("NOT THERE", guard.alarms(None, client)[0][1])

    def test_an_expected_payment_between_two_final_blocks(self):
        for expected in (True, False):
            guard = cli.vaults.Guard([b"v" * 32], [HONEST] if expected else ())
            whole = mock.Mock(height=30)
            client = mock.Mock(vouched=wallet.BY_NOTARIES, age=1, height=20, whole=whole)
            v = cli.vaults.Vault(ZERO_HASH, 100, THIEF, THIEF, 12, 0, bytes(32), 0)
            shown = v
            with mock.patch.object(
                cli.vaults, "look", lambda nodes, client, name: shown if client is whole else v
            ):
                self.assertEqual(guard.alarms(None, client), [])
                whole.height, shown = 31, v._replace(asked=40, to=HONEST, ready=43)
                self.assertEqual(bool(guard.alarms(None, client)), not expected)
                whole.height, shown = 44, v._replace(amount=60)
                self.assertEqual(guard.alarms(None, client) == [], expected)

    def test_a_rescue_counts_from_now(self):
        c = self.world(30, 5, 24, 28)
        other = self.stopped(c, (0, 25), (25, 30), (30, 35))
        out = self.command("vault", self.vault.hex(), "--node", other.url)
        self.assertRegex(out, r"about \d+ seconds from now|paid NOW")
        out = self.command(
            "vault-rescue", self.rescuer.file, self.vault.hex(), "--node", other.url, "--wait", 0
        )
        self.assertIn("HURRY", out)
        self.assertIn("offers a fee of 12500000", out)


class PeopleTests(Case):
    """What somebody saw who had only the guide."""

    def setUp(self):
        super().setUp()
        now, self.alice, self.bob = int(time.time()), key("alice"), key("bob")
        self.chain = Chain(WALLET)
        grow(self.chain, 3, self.alice.addr, now - 280, now - 260)
        grow(self.chain, 3, HONEST, now - 250, now - 220, ())
        grow(
            self.chain,
            1,
            HONEST,
            now - 219,
            now - 210,
            [self.alice.pay(self.bob.addr, 5000, 0, params=WALLET)],
        )
        grow(self.chain, 12, HONEST, now - 200, now - 90)
        grow(
            self.chain,
            1,
            HONEST,
            now - 85,
            now - 80,
            [self.alice.pay(self.bob.addr, 700, 1, params=WALLET)],
        )
        grow(self.chain, 9, HONEST, now - 70, now)

    def test_whoever_is_paid_sees_whether_it_is_final(self):
        n = self.node(self.chain)
        own, bob = ("--trust-node", n.url), cli.format_address(self.bob.addr)
        self.assertIn("have made no block final yet", self.command("verify-balance", bob, *own))
        n.hear(votes(self.chain, 0, 10) + votes(self.chain, 10, 15))
        out = self.command("history", bob, *own)
        self.assertRegex(out, r"RECEIVED  5000 coin .*\(final\)\n")
        self.assertRegex(out, r"RECEIVED  700 coin .*<- NOT FINAL")
        out = self.command("verify-balance", bob, *own)
        self.assertIn("balance: 5700", out)
        self.assertIn(
            "NOT FINAL: your notaries have signed up to block 10, and there it was 5000", out
        )
        n.hear(
            votes(self.chain, 15, 25) + votes(self.chain, 25, 30)
            if self.chain.height >= 30
            else votes(self.chain, 15, 20) + votes(self.chain, 20, 25)
        )
        self.assertNotIn("NOT FINAL", self.command("history", bob, *own))
        out, _ = run("--notary", "none", "--anchor", "none", "history", bob, *own, trust=False)
        self.assertNotIn("final)", out)

    def test_naming_them(self):
        n = self.node(self.chain)
        a = [cli.format_address(key(x).addr) for x in "abcde"]
        of = lambda who: [x for one in who for x in ("--notary", one)]
        say = lambda *argv: "".join(
            str(x or "") for x in run(*argv, "status", "--node", n.url, trust=False)
        )
        self.assertIn(
            "twice. Is another one missing?",
            say(*of([a[0], a[0], a[1], a[2]]), "--notaries-needed", 3),
        )
        self.assertIsNone(wallet.notaries_of(WALLET))
        out = say(*of(a[:4]))
        self.assertIn("on the network 'wallet-test' (--bits 4", out)
        self.assertIn(f"the mark {circle_of(addresses('abcd'), 3).hex()[:16]}", out)
        self.assertIn("say --notary none before the first --notary", say(*of(a[1:])))
        for _ in range(2):  # in one go; and said again it changes nothing
            out = say("--notary", "none", *of(a[1:]), "--notaries-needed", 3)
            self.assertEqual(wallet.notaries_of(WALLET), (tuple(sorted(addresses("bcde"))), 3))
        self.assertNotIn("the mark", out)

    def test_a_window_of_the_old_set_ends(self):
        n, path = self.node(self.chain), key("a").file + ".notary"
        self.addCleanup(
            lambda: [os.unlink(path + end) for end in ("", ".mark") if os.path.exists(path + end)]
        )
        done = []
        t = threading.Thread(
            target=lambda: done.append(
                self.command(
                    "notary",
                    key("a").file,
                    "--depth",
                    3,
                    "--time",
                    60,
                    "--trust-node",
                    n.url,
                    "--first-time",
                    "--alone",
                )
            )
        )
        t.start()
        end = time.time() + 30
        while not os.path.exists(path) and time.time() < end:
            time.sleep(0.1)
        wallet.remember_notaries(WALLET, (tuple(sorted(addresses("abce"))), 3))
        t.join(20)
        self.assertIn("you go by other notaries now", done[0])
        self.assertIn("--alone: nobody is asked", done[0])
        out, code = run("notary", key("a").file, "--trust-node", n.url, trust=False)
        self.assertIn("It signed among others before; these are a new set", code)

    def test_a_node_without_the_hidden_folder_says_what_is_missing(self):
        with tempfile.TemporaryDirectory() as folder:
            with open(os.path.join(folder, "notary.dat"), "w") as f:
                json.dump(
                    {
                        "statements": [votes(self.chain, 10, 15)[0].encode().hex()],
                        "final": [10, self.chain.main[10].hex(), 4],
                    },
                    f,
                )
            with patched(cli, "Node", side_effect=cli.Stop("started")):
                out, code = run("node", "--data", folder, trust=False)
        self.assertIn("goes by none now", out)
        self.assertEqual(wallet.anchor_of(WALLET), (10, self.chain.main[10]))

    def test_an_option_left_out(self):
        n = self.node(self.chain)
        self.command("status", "--trust-node", n.url)
        other = [*BASE[:]]
        other[other.index("wallet-test")] = "another"
        out, _ = run(
            "balance", cli.format_address(HONEST), "--node", n.url, base=other, trust=False
        )
        self.assertIn(
            "that node is of another network, 'wallet-test', than this command names: 'another'",
            out,
        )
        out, code = run("balance", cli.format_address(HONEST), base=other, trust=False)
        self.assertIn("Did you leave out --network", out)

    def test_all_of_it(self):
        n, to = self.node(self.chain), key("carol")
        own = "--trust-node", n.url
        has = n.chain.account(self.alice.addr)[0]
        out = self.command("send", self.alice.file, cli.format_address(to.addr), "all", *own)
        self.assertIn("all that this key holds", out)
        self.assertIn(
            "are waiting to be mined",
            self.command("send", self.alice.file, cli.format_address(HONEST), "all", *own),
        )
        self.mine_on(n)
        self.assertEqual(n.chain.account(self.alice.addr)[0], 0)
        self.assertGreater(n.chain.account(to.addr)[0], has - 20_000)
        self.assertIn(
            "not enough for the fee",
            self.command("send", self.alice.file, cli.format_address(HONEST), "all", *own),
        )
        self.assertIn(
            "error: an address is", self.command("send", self.alice.file, "zz", "all", *own)
        )
        self.assertIn(
            "none of that token",
            self.command(
                "send",
                self.alice.file,
                cli.format_address(HONEST),
                "all",
                "--token",
                "ab" * 32,
                *own,
            ),
        )


class DiskTests(Case):
    def worlds(self):
        Steady.now = 1_000_000
        alice, bob = key("alice"), key("bob")
        base = Chain(PARAMS, Steady())
        for i in range(10):
            Steady.now += 10
            extend(base, alice.addr if i < 2 else HONEST)
        now = Steady.now
        real, false = copy(base, PARAMS), copy(base, PARAMS)
        real._clock = false._clock = Steady()
        build(PARAMS, 20, HONEST, chain=real)
        Steady.now, pay = now, alice.pay(bob.addr, 5000, 0)
        for i in range(50):
            Steady.now += 1
            extend(false, THIEF, [pay] if i == 2 else ())
        Steady.now = now + 400
        return real, false, bob

    def test_a_block_that_cannot_be_read_on_the_way_to_what_they_agreed_on(self):
        """Nothing has changed until it can be, and then all has: also what
        the user is told of payments that were undone."""
        real, false, bob = self.worlds()
        with tempfile.TemporaryDirectory() as folder:
            make = lambda *peers: self.node(
                None, PARAMS, start=False, datadir=folder, clock=Steady(), peers=list(peers)
            )
            n = make()
            for chain in (real, false):
                for h in chain.main[1:]:
                    if h not in n.chain.headers:
                        n.submit_block(chain.blocks[h], earned=True)
            where, size = n._store.where(real.main[14])
            n.stop()
            good = self.node(real, PARAMS, notaries=False, clock=Steady())
            n, told = make(good.url), []
            with open(os.path.join(folder, "blocks.dat"), "r+b") as f:
                f.seek(where + size - 40)
                one = f.read(1)
                f.seek(where + size - 40)
                f.write(bytes([one[0] ^ 1]))
            n._store._cache.clear()
            n._tell_peers = lambda path, payload: told.append(path)
            n.hear(votes(real, 0, 20) + votes(real, 20, 25))
            self.assertEqual((n.chain.tip, n.chain.settled), (false.tip, 0))
            self.assertIn("/notary", told)  # what they said is right, whatever this disk does
            self.assertTrue(os.path.exists(os.path.join(folder, "notary.dat")))
            self.assertEqual(n.chain.account(bob.addr)[0], 5000)
            n._sync_round(good.url)
            self.assertEqual(
                (n.chain.settled, n.chain.has((25, real.main[25])), n.chain.account(bob.addr)[0]),
                (20, True, 0),
            )
            self.assertEqual(len(n.pool.payments()), 1)
            self.assertIn("undone", n.troubles()["history_error"])
            n.stop()

    def test_it_goes_to_the_best_chain_that_has_the_block(self):
        """Out of many, some of which leave it just below or above."""
        rng = random.Random(3)
        for _ in range(12):
            Steady.now = 1_000_000
            chains = [Chain(PARAMS, Steady())]
            build(PARAMS, 6, HONEST, chain=chains[0])
            for i in range(5):
                chain = copy(rng.choice(chains), PARAMS, upto=rng.randrange(1, 9))
                chain._clock = Steady()
                build(PARAMS, rng.randrange(1, 8), H(b"miner", bytes([i])), chain=chain)
                chains.append(chain)
            one = Chain(PARAMS, Steady())
            for chain in chains:
                for h in chain.main[1:]:
                    if h not in one.headers:
                        one.add_block(chain.blocks[h])
            goal = rng.choice(chains)
            height = rng.randrange(1, goal.height + 1)
            fork, _ = one._path_from_main(goal.main[height])
            self.assertTrue(one.settle(height, goal.main[height]))
            best = max(
                c.total_work
                for c in chains
                if c.height >= height and c.main[height] == goal.main[height]
            )
            self.assertEqual((one.main[height], one.total_work), (goal.main[height], best))
            self.assertEqual(
                one.state().root(), next(c for c in chains if c.tip == one.tip).state().root()
            )


if __name__ == "__main__":
    unittest.main()
