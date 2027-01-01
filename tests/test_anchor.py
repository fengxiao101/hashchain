"""Anchors: a block the user knows to be right counts for more than any work."""

import contextlib
import io
import os
import tempfile
import unittest
from dataclasses import replace
from unittest import mock

from hashchain import chain as chain_module, net
from hashchain import light as light_module
from hashchain import node as node_module
from hashchain import wallet
from hashchain.__main__ import main
from hashchain.chain import Chain, Invalid, Orphan, Params, mine, work_of
from hashchain.explore import Explorer
from hashchain.light import LightClient
from hashchain.node import Node
from hashchain.wallet import Nodes, Stop, open_view
from .helpers import cli, patched
from tests.helpers import PARAMS, extend, fresh_wallet, side_block

HONEST, THIEF = bytes([1]) * 32, bytes([2]) * 32


class Steady:
    """A clock that every chain here shares; blocks come as they should."""

    now = 1_000_000

    def __call__(self):
        return Steady.now


def build(params, count: int, miner: bytes, seconds: int = 10, chain=None) -> Chain:
    chain = chain or Chain(params, Steady())
    for _ in range(count):
        Steady.now += seconds
        extend(chain, miner)
    return chain


class Base(unittest.TestCase):
    def setUp(self):
        fresh_wallet()
        Steady.now = 1_000_000

    def chains(self, long: int = 30, rival: int = 60) -> tuple:
        """The real chain, and a rival from the first block on that is heavier."""
        real = build(PARAMS, long, HONEST)
        Steady.now = 1_000_000
        false = build(PARAMS, rival, THIEF, seconds=1)
        Steady.now = 1_000_100 + 10 * long
        assert false.total_work > real.total_work
        return real, false

    def anchored(self, chain, height: int = 20) -> Params:
        return replace(PARAMS, anchor=(height, chain.main[height]))

    def serve(self, chain, params=PARAMS, **more) -> tuple:
        n = Node(params, clock=Steady(), **more)
        for h in chain.main[1:]:
            n.chain.add_block(chain.blocks[h])
        self.addCleanup(n.stop)
        return n, f"http://127.0.0.1:{n.start()}"

    def serve_marked(self, chain, height: int) -> str:
        """A node that shows that chain up to `height`, and as its last block
        one of later rules."""
        short = Chain(PARAMS, Steady())
        for h in chain.main[1:height]:
            short.add_block(chain.blocks[h])
        n, url = self.serve(short)
        block = chain.blocks[chain.main[height]]
        block = mine(
            replace(block, header=replace(block.header, edition=block.header.edition + 1)), 0, 10**7
        )
        with n.lock:
            n.chain.headers[block.hash], n.chain.blocks[block.hash] = block.header, block
            n.chain.work[block.hash] = n.chain.total_work + work_of(block.header.target)
            n.chain.main.append(block.hash)
            n.chain.tip = block.hash
        return url


class ChainTests(Base):
    def test_it_is_not_part_of_what_the_network_is(self):
        self.assertEqual(replace(PARAMS, anchor=(5, HONEST)).chain_id, PARAMS.chain_id)
        for bad in ((0, HONEST), (-1, HONEST), (5, b"short"), (2**70, HONEST)):
            with self.assertRaises(ValueError):
                replace(PARAMS, anchor=bad)

    def test_whichever_comes_first_the_anchor_wins(self):
        """With more work, and from any order of blocks: never past the anchor
        without it, and never off it again."""
        real, false = self.chains()
        for first, second in ((real, false), (false, real)):
            ours = Chain(self.anchored(real), Steady())
            for chain in (first, second):
                for h in chain.main[1:]:
                    with contextlib.suppress(Invalid, Orphan):
                        ours.add_block(chain.blocks[h])
            self.assertEqual((ours.tip, ours.anchored), (real.tip, True))
            self.assertEqual(ours.account(THIEF), (0, 0))
        # (and without one the thief wins: else this shows nothing)
        without = Chain(PARAMS, Steady())
        for chain in (real, false):
            for h in chain.main[1:]:
                without.add_block(chain.blocks[h])
        self.assertEqual(without.tip, false.tip)

    def test_a_short_false_chain_that_is_heavier_gives_way(self):
        """One that ends below the anchor breaks no rule. It must not stay."""
        real, false = self.chains()
        ours = Chain(self.anchored(real, 29), Steady())
        for h in false.main[1:29]:
            ours.add_block(false.blocks[h])
        self.assertGreater(ours.total_work, real.work[real.main[29]])
        self.assertFalse(ours.anchored)
        for h in real.main[1:29]:
            ours.add_block(real.blocks[h])
        self.assertEqual(ours.main[1], false.main[1])
        ours.add_block(real.blocks[real.main[29]])
        self.assertTrue(ours.anchored)
        self.assertEqual(ours.main, real.main[:30])
        # And back below it, with more work: no.
        parent = real.main[10]
        for _ in range(18):
            Steady.now += 1
            block = side_block(ours, parent, THIEF)
            ours.add_block(block)
            parent = block.hash
        self.assertEqual(ours.main, real.main[:30])

    def test_above_the_anchor_work_decides_as_ever(self):
        real, _ = self.chains()
        ours = Chain(self.anchored(real, 5), Steady())
        for h in real.main[1:]:
            ours.add_block(real.blocks[h])
        parent = ours.main[-3]
        for _ in range(4):
            Steady.now += 1
            block = side_block(ours, parent, THIEF)
            ours.add_block(block)
            parent = block.hash
        self.assertEqual(ours.tip, parent)


class NodeTests(Base):
    def test_a_new_node_among_liars_finds_the_real_chain(self):
        real, false = self.chains()
        _, liar = self.serve(false)
        _, honest = self.serve(real)
        n = Node(self.anchored(real), clock=Steady())
        self.addCleanup(n.stop)
        for _ in range(3):
            n._sync_round(liar)
        # nothing of it is even stored
        self.assertEqual((n.chain.height, len(n.chain.blocks)), (0, 1))
        self.assertIn("--anchor", n.troubles()["anchor_error"])
        for _ in range(3):
            n._sync_round(honest)
            n._sync_round(liar)
        self.assertEqual(n.chain.tip, real.tip)
        self.assertIsNone(n.troubles()["anchor_error"])

    def test_a_node_that_was_deceived_comes_back(self):
        """It has the false chain on its disk. Then its owner is told the anchor."""
        real, false = self.chains()
        _, honest = self.serve(real)
        with tempfile.TemporaryDirectory() as folder:
            n = Node(PARAMS, folder, clock=Steady())
            for h in false.main[1:]:
                n.chain.add_block(false.blocks[h])
            n.stop()
            n = Node(self.anchored(real), folder, clock=Steady())
            self.addCleanup(n.stop)
            self.assertFalse(n.chain.anchored)
            self.assertEqual(n.chain.height, 19)  # of the false one, up to there
            for _ in range(3):
                n._sync_round(honest)
            self.assertEqual(n.chain.tip, real.tip)
            n.stop()
            n = Node(self.anchored(real), folder, clock=Steady())
            self.assertEqual(n.chain.tip, real.tip)
            n.stop()

    def few(self, count: int):
        """Every answer has only so many headers, and a round so many blocks."""
        return mock.patch.multiple(node_module, MAX_HEADERS_PER_REPLY=count, SYNC_MAX_BLOCKS=count)

    def asked(self, change=None):
        """Every question a node asks, and `change(url, reply)` for liars."""
        real_ask, seen = node_module.http_json, []

        def ask(method, url, *rest, **more):
            seen.append(url)
            status, reply = real_ask(method, url, *rest, **more)
            return status, (change(url, reply) or reply) if change else reply

        return seen, mock.patch.object(node_module, "http_json", ask)

    def test_nothing_of_a_false_chain_is_fetched_however_long_it_is(self):
        """One answer is enough to see it, and no work is looked at."""
        real, false = self.chains()
        _, liar = self.serve(false)
        n = Node(self.anchored(real), clock=Steady())
        self.addCleanup(n.stop)
        seen, asking = self.asked()
        with (
            self.few(5),
            asking,
            mock.patch.object(node_module, "check_header", side_effect=AssertionError("looked at")),
        ):
            n._sync_round(liar)
        self.assertEqual([url[len(liar) :] for url in seen], ["/status", "/headers/from/16"])
        self.assertEqual(len(n.chain.blocks), 1)

    def test_a_long_way_is_read_once(self):
        """Each round fetches some blocks. It read all the headers up to the
        anchor again for that, and beyond a day of them never got to a block."""
        real, _ = self.chains()
        _, honest = self.serve(real)
        n = Node(self.anchored(real), clock=Steady())
        self.addCleanup(n.stop)
        seen, asking = self.asked()
        with self.few(5), asking:
            for rounds in range(1, 5):
                n._sync_round(honest)
                self.assertEqual(n.chain.height, 5 * rounds)
            self.assertTrue(n.chain.anchored)
            n._sync_round(honest)
            n._sync_round(honest)
        self.assertEqual(n.chain.tip, real.tip)
        self.assertIsNone(n._way)
        self.assertLess(len([url for url in seen if "/headers/" in url]), 20)

    def test_what_is_learnt_of_the_way_stays(self):
        """One neighbour goes away in the middle; another goes on from there."""
        real, false = self.chains()
        (_, first), (_, second), (_, liar) = self.serve(real), self.serve(real), self.serve(false)
        n = Node(self.anchored(real), clock=Steady())
        self.addCleanup(n.stop)

        def leaves(url, reply):
            if url.startswith(first) and url.endswith("/headers/from/11"):
                raise OSError("gone")

        seen, asking = self.asked(leaves)
        with self.few(5), asking, mock.patch.object(node_module, "SYNC_RETRIES", ()):
            n._sync_round(first)
            self.assertEqual((n._way.low, n.chain.height), (16, 0))
            n._sync_round(liar)
            self.assertEqual((n._way.low, n.chain.height), (16, 0))
            n._sync_round(second)
        self.assertEqual((n._way.low, n.chain.height), (1, 5))
        self.assertEqual(n.chain.main, real.main[:6])
        self.assertNotIn(second + "/headers/from/16", seen)

    def test_answers_that_lead_nowhere_end_the_round(self):
        real, false = self.chains()
        _, honest = self.serve(real)
        n = Node(self.anchored(real), clock=Steady())
        self.addCleanup(n.stop)
        header = lambda chain, h: chain.headers[chain.main[h]].encode().hex()  # noqa: E731
        for wrong in (
            [],
            [header(real, 20)] * 5,
            [header(real, 25)],
            [header(false, h) for h in range(16, 21)],
            [header(real, h) for h in range(15, 20)],
            [header(real, 20), header(real, 19)],
        ):
            n._way = light_module.Way(n.params.anchor)
            n._rests.clear()
            seen, asking = self.asked(
                lambda url, reply: {"headers": wrong} if "/headers/" in url else None
            )
            with self.few(5), asking, mock.patch.object(node_module, "SYNC_RETRIES", ()):
                n._sync_round(honest)
            self.assertLess(len(seen), 5)
            self.assertEqual(n.chain.height, 0)

    def test_a_chain_that_changes_after_the_way_was_shown_is_dropped(self):
        real, false = self.chains()
        _, liar = self.serve(false)  # (so it has the blocks, too)
        n = Node(self.anchored(real), clock=Steady())
        self.addCleanup(n.stop)
        looks = []

        def then_false(url, reply):
            if "/headers/" in url:
                looks.append(url)
                chain = real if len(looks) <= 4 else false  # (four show the whole way)
                start = int(url.rsplit("/", 1)[1])
                return {
                    "headers": [
                        chain.headers[h].encode().hex() for h in chain.main[start : start + 5]
                    ]
                }

        with self.few(5), self.asked(then_false)[1]:
            n._sync_round(liar)
        self.assertEqual(n._way.low, 1)
        self.assertGreater(len(looks), 4)
        self.assertEqual(len(n.chain.blocks), 1)

    def test_an_anchor_of_another_network_is_named_as_such(self):
        real, _ = self.chains()
        other = build(replace(PARAMS, name="another"), 25, HONEST)
        _, url = self.serve(real)
        n = Node(replace(PARAMS, anchor=(20, other.main[20])), clock=Steady())
        self.addCleanup(n.stop)
        n._way.add([other.headers[h] for h in other.main[1:21]])
        seen, asking = self.asked()
        with asking:
            n._sync_round(url)
        self.assertEqual(seen, [url + "/status"])
        self.assertIn("another one", n.troubles()["anchor_error"])

    def test_the_right_block_at_the_wrong_height_is_not_it(self):
        """A slip of the finger. It must not half work."""
        real, _ = self.chains()
        _, url = self.serve(real)
        for height in (19, 21):
            params = replace(PARAMS, anchor=(height, real.main[20]))
            n = Node(params, clock=Steady())
            self.addCleanup(n.stop)
            for _ in range(2):
                n._sync_round(url)
            self.assertEqual((n._way.low, len(n.chain.blocks)), (height + 1, 1))
            self.assertIn("or the anchor is wrong", n.troubles()["anchor_error"])
            n._way.add([real.headers[real.main[20]]])  # a liar who sees what was meant
            self.assertEqual(n._way.low, height + 1)

    def test_with_a_heavier_false_start_it_still_looks_at_the_real_chain(self):
        real, false = self.chains()
        n = Node(self.anchored(real, 30), clock=Steady())
        self.addCleanup(n.stop)
        for h in false.main[1:30]:
            n.chain.add_block(false.blocks[h])
        # so no peer of the real one claims more
        self.assertGreater(n.chain.total_work, real.total_work)
        _, honest = self.serve(real)
        for _ in range(3):
            n._sync_round(honest)
        self.assertEqual(n.chain.tip, real.tip)

    def test_a_neighbour_that_is_not_that_far_is_not_read(self):
        real, _ = self.chains()
        _, behind = self.serve(build(PARAMS, 5, HONEST))
        n = Node(self.anchored(real), clock=Steady())
        self.addCleanup(n.stop)
        tally = {"headers": 0, "blocks": 0, "strange": False}
        seen, asking = self.asked()
        with asking:
            n._sync_from(behind, tally)
        self.assertEqual(seen, [behind + "/status"])
        self.assertEqual(tally, {"headers": 0, "blocks": 0, "strange": False})

    def test_a_false_chain_that_ends_below_it_costs_an_anchored_node_nothing(self):
        """It was fetched and stored, since it has more work; and a mark of
        later rules on it stopped the mining."""
        real, false = self.chains(100, 89)
        for params in (self.anchored(real, 90), PARAMS):
            n = Node(params, clock=Steady())
            self.addCleanup(n.stop)
            for h in real.main[1:]:
                n.chain.add_block(real.blocks[h])
            for liar in (self.serve_marked(false, 89), self.serve(false)[1]):
                n._sync_round(liar)
                if params.anchor:
                    self.assertEqual((len(n.chain.blocks), n._beyond, n.newer()), (101, {}, 0))
                else:  # (or this would show nothing)
                    self.assertGreater(len(n.chain.blocks), 180)
                    break

    def test_the_way_back_from_a_long_false_chain_is_short(self):
        """Every round looked for the parting from the top of the false one."""
        real, false = self.chains()
        _, honest = self.serve(real)
        n = Node(self.anchored(real, 30), clock=Steady())
        self.addCleanup(n.stop)
        for h in false.main[1:30]:
            n.chain.add_block(false.blocks[h])
        seen, asking = self.asked()
        with self.few(5), asking:
            for _ in range(6):
                n._sync_round(honest)
        self.assertEqual(n.chain.tip, real.tip)
        self.assertLess(len([url for url in seen if "/headers/" in url]), 20)

    def test_a_long_false_chain_on_the_disk_does_not_slow_each_start(self):
        """All of it was noted as refused; beyond a day of blocks there was no
        quick start any more, for good."""
        real, false = self.chains()
        with (
            tempfile.TemporaryDirectory() as folder,
            mock.patch.object(chain_module, "MOST_LEFT_OUT", 5),
        ):
            n = Node(PARAMS, folder, clock=Steady())
            for chain in (real, false):
                for h in chain.main[1:]:
                    n.chain.add_block(chain.blocks[h])
            n.stop()
            for starts in range(3):
                with mock.patch.object(
                    chain_module, "_apply_block", wraps=chain_module._apply_block
                ) as applied:
                    n = Node(self.anchored(real), folder, clock=Steady())
                self.assertEqual((n.chain.tip, len(n.chain.left_out)), (real.tip, 1))
                self.assertEqual(applied.call_count == 0, starts > 0, applied.call_count)
                if starts == 0:  # (what lies in the store after the newest block is worked through)
                    extend(n.chain, HONEST)
                    extend(real, HONEST)
                    self.assertEqual(n.chain.tip, real.tip)
                n.stop()
            for _ in range(2):  # and without the anchor all of it counts again
                n = Node(PARAMS, folder, clock=Steady())
                self.assertEqual(
                    (n.chain.tip, n.chain.left_out, n.chain.after_those), (false.tip, set(), {})
                )
                n.stop()

    def test_nothing_is_mined_before_the_anchor(self):
        real, _ = self.chains()
        n = Node(self.anchored(real), clock=Steady())
        self.addCleanup(n.stop)
        slept = []

        def sleep(seconds):
            slept.append(seconds)
            n._running = False

        n._running = True
        with (
            mock.patch("hashchain.node.time.sleep", sleep),
            mock.patch.object(n, "mine_one", side_effect=AssertionError("mined")),
        ):
            n._mine_loop(THIEF)
        self.assertEqual(len(slept), 1)
        self.assertIn("not mining", n.last_mining_error)


class WalletTests(Base):
    def view(self, params, *urls, own=()):
        said = []
        nodes = Nodes(list(own) + list(urls), list(own))
        return open_view(params, nodes, list(own), True, say=said.append), said

    def test_two_liars_cannot_vouch_for_a_chain_without_it(self):
        real, false = self.chains()
        _, liar = self.serve(false)
        _, other = self.serve(false)
        with patched(wallet, "host_of", lambda url: url):
            client, _ = self.view(PARAMS, liar, other)
            self.assertTrue(client.vouched)  # as it was: O3
            with self.assertRaisesRegex(Stop, "--anchor"):
                self.view(self.anchored(real), liar, other)

    def test_a_node_that_lags_does_not_take_the_anchor_away(self):
        """Two nodes agree up to a block just below the anchor. The wallet
        went by no more than that, and then missed the anchor itself."""
        real, false = self.chains()
        top, lagging = len(real.main) - 1, Chain(PARAMS, Steady())
        for h in real.main[1 : top - 4]:
            lagging.add_block(real.blocks[h])
        (_, whole), (_, lags), (_, liar) = self.serve(real), self.serve(lagging), self.serve(false)
        with patched(wallet, "host_of", lambda url: url):
            for order in ((whole, lags), (lags, whole)):
                fresh_wallet()
                client, said = self.view(self.anchored(real, top - 2), *order)
                self.assertEqual(
                    (client.vouched, client.height), ("two nodes on different hosts", top - 2), said
                )
                self.assertEqual(client.headers[-1].hash, real.main[top - 2])
            fresh_wallet()
            client, _ = self.view(self.anchored(real, top - 2), whole, liar)
            self.assertFalse(client.vouched)  # (no second one, though the block is known)

    def test_not_even_the_own_node_can(self):
        real, false = self.chains()
        short = Chain(PARAMS, Steady())
        for h in false.main[1:16]:
            short.add_block(false.blocks[h])
        _, own = self.serve(short)
        client, said = self.view(self.anchored(real), own=[own])
        self.assertFalse(client.vouched)
        self.assertTrue([s for s in said if "does not get to block 20" in s], said)
        with self.assertRaisesRegex(Stop, "does not get to block 20"):
            wallet.need_vouched(client, "this payment")

    def test_a_heavier_short_one_does_not_hide_the_real_one(self):
        real, false = self.chains()
        short = Chain(PARAMS, Steady())
        for h in false.main[1:30]:
            short.add_block(false.blocks[h])
        self.assertGreater(short.total_work, real.work[real.main[29]])
        _, liar = self.serve(short)
        _, honest = self.serve(real)
        params = self.anchored(real, 30)
        for order in ((liar, honest), (honest, liar)):
            fresh_wallet()
            for _ in range(2):  # and once more with what is remembered
                client, _ = self.view(params, *order)
                self.assertEqual(client.tip.hash, real.tip)

    def short(self, false) -> Chain:
        chain = Chain(PARAMS, Steady())
        for h in false.main[1:30]:
            chain.add_block(false.blocks[h])
        return chain

    def test_of_two_own_nodes_the_one_with_the_anchor_counts(self):
        real, false = self.chains()
        (_, lost), (_, good) = self.serve(self.short(false)), self.serve(real)
        for order in ((lost, good), (good, lost)):
            client, _ = self.view(self.anchored(real, 30), own=order)
            self.assertEqual((client.tip.hash, client.vouched), (real.tip, "your own node"))

    def test_half_of_a_heavier_false_chain_counts_for_less(self):
        real, false = self.chains()
        (_, liar), (_, honest) = self.serve(self.short(false)), self.serve(real)
        ask, shown = net.http_json, []

        def breaking(method, url, *rest, **more):
            if url.startswith(liar) and url.endswith("/headers/from/30") and shown:
                raise OSError("the line broke")
            if url.startswith(liar) and url.endswith("/headers/from/1"):
                shown.append(url)
            return ask(method, url, *rest, **more)

        with patched(wallet, "http_json", breaking):
            client, _ = self.view(self.anchored(real, 30), honest, liar)
        self.assertEqual(client.tip.hash, real.tip)

    def test_a_false_chain_that_was_kept_does_not_stay(self):
        real, false = self.chains()
        params, views = self.anchored(real, 30), []
        for chain in (self.short(false), real):
            view = LightClient(params, Steady())
            view.sync(lambda height: [chain.headers[h].encode() for h in chain.main[height:]])
            views.append(view)
        path = os.path.join(wallet.home(), "a.view")
        for view in views:
            view.save(path)
        self.assertEqual(LightClient.load(params, path, Steady()).tip.hash, real.tip)
        views[0].save(path)
        self.assertEqual(LightClient.load(params, path, Steady()).tip.hash, real.tip)

    def test_later_rules_on_a_chain_without_it_mean_nothing(self):
        """A heavier false chain that ends below the anchor, its last block
        marked with later rules: nobody followed it, and all the same no
        payment was signed and no block mined any more."""
        real, false = self.chains(100, 89)
        params = self.anchored(real, 90)
        for own in (True, False):
            fresh_wallet()
            liar, (_, honest) = self.serve_marked(false, 89), self.serve(real)
            client, _ = self.view(params, liar, own=[honest] if own else ())
            if not own:
                client, _ = self.view(params, liar, honest)
            self.assertEqual((client.tip.hash, client.newer, client.beyond), (real.tip, 0, None))
        fresh_wallet()
        client, _ = self.view(PARAMS, liar, own=[honest])
        self.assertTrue(client.newer)  # (and without an anchor it does)

    def test_the_own_node_says_that_it_is_not_there_yet(self):
        """The anchor was named to the node only. The wallet vouched for it
        while it said "go by nothing I say"."""
        real, false = self.chains()
        n = Node(self.anchored(real), clock=Steady())
        for h in false.main[1:16]:
            n.chain.add_block(false.blocks[h])
        self.addCleanup(n.stop)
        client, said = self.view(PARAMS, own=[f"http://127.0.0.1:{n.start()}"])
        self.assertFalse(client.vouched)
        self.assertTrue([s for s in said if "your own node has not got" in s], said)
        with self.assertRaisesRegex(Stop, "your own node has not got"):
            wallet.need_vouched(client, "this payment")

    def test_one_own_node_that_lags_does_not_speak_for_the_others(self):
        """In an endurance run half of all payments were refused because some
        other node of the user's had just begun."""
        real, false = self.chains()
        behind = Node(self.anchored(real), clock=Steady())
        for h in real.main[1:16]:
            behind.chain.add_block(real.blocks[h])
        self.addCleanup(behind.stop)
        lags, (_, good) = f"http://127.0.0.1:{behind.start()}", self.serve(real)
        for order in ((lags, good), (good, lags)):
            fresh_wallet()
            client, _ = self.view(PARAMS, own=order)
            self.assertEqual(
                (client.tip.hash, client.vouched, client.unsure), (real.tip, "your own node", False)
            )
        # But if it is the one whose chain has the most work, all is as unsure as it is.
        n, ahead = self.serve(false)
        n._anchor_text = lambda: "not there yet"
        for order in ((ahead, good), (good, ahead)):
            with self.subTest(order=order):
                fresh_wallet()
                self.assertFalse(self.view(PARAMS, own=order)[0].vouched)

    def test_whoever_was_deceived_is_told(self):
        real, false = self.chains()
        _, honest = self.serve(real)
        for upto in (60, 19):  # what it knew was longer than the anchor's height, or shorter
            fresh_wallet()
            known = Chain(PARAMS, Steady())
            for h in false.main[1 : upto + 1]:
                known.add_block(false.blocks[h])
            _, liar = self.serve(known)
            self.view(PARAMS, own=[liar])
            client, said = self.view(self.anchored(real), own=[honest])
            self.assertEqual(client.tip.hash, real.tip)
            self.assertEqual(len([s for s in said if s.startswith("WARNING")]), 1, said)
            _, said = self.view(self.anchored(real), own=[honest])
            self.assertEqual([s for s in said if s.startswith("WARNING")], [])

    def test_the_browser_pages_forget_the_warning_when_it_is_over(self):
        real, false = self.chains()
        short = Chain(PARAMS, Steady())
        for h in real.main[1:16]:
            short.add_block(real.blocks[h])
        n, own = self.serve(short)
        nodes = Nodes([own], [own])
        pages = Explorer(
            self.anchored(real),
            nodes,
            lambda client, deadline, say: open_view(
                self.anchored(real), nodes, [own], True, client, deadline, say
            ),
            lambda client: "",
        )
        self.assertFalse(pages.client().anchored)
        self.assertEqual(len(pages._warned), 1)
        for h in real.main[16:]:
            n.chain.add_block(real.blocks[h])
        pages._looked = -1e9
        self.assertTrue(pages.client().anchored)
        self.assertEqual(list(pages._warned), [])

    def test_what_the_wallet_knows_stays_known(self):
        real, false = self.chains()
        _, honest = self.serve(real)
        client, _ = self.view(PARAMS, own=[honest])
        params = self.anchored(real)
        self.assertEqual(wallet._held_against(params).tip, client.tip)
        said = []
        self.assertIsNone(wallet._held_against(self.anchored(false), said.append))
        self.assertEqual(len(said), 1)
        # One that does not get that far yet is gone on from, and nothing is said.
        self.assertEqual(
            wallet._held_against(replace(PARAMS, anchor=(31, HONEST)), said.append).tip, client.tip
        )
        # And one that has let go of that block proves nothing either way.
        with mock.patch.object(light_module, "KEEP", 25):
            fresh_wallet()
            self.view(PARAMS, own=[honest])
            self.assertEqual(LightClient.load(PARAMS, wallet.view_path(PARAMS)).base, 6)
            self.assertIsNone(wallet._held_against(self.anchored(real, 3), said.append))
        self.assertEqual(len(said), 1)

    def test_a_wallet_with_an_anchor_sees_for_itself(self):
        """Its own node waits for another one, perhaps for good."""
        real, _ = self.chains()
        n = Node(self.anchored(real), clock=Steady())
        for h in real.main[1:]:
            n.chain.add_block(real.blocks[h])
        n.params = n.chain.params = replace(PARAMS, anchor=(40, THIEF))
        self.addCleanup(n.stop)
        url = f"http://127.0.0.1:{n.start()}"
        self.assertTrue(n.troubles()["anchor_error"])
        self.assertTrue(self.view(self.anchored(real), own=[url])[0].vouched)
        fresh_wallet()
        self.assertFalse(self.view(PARAMS, own=[url])[0].vouched)


class CommandTests(Base):
    def run_main(self, *argv) -> str:
        out = io.StringIO()
        with (
            mock.patch("sys.argv", ["hashchain", *argv]),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(out),
        ):
            try:
                main()
            except SystemExit as error:
                out.write(str(error))
        return out.getvalue()

    def setting(self) -> Params:
        from hashchain.networks import cli_params

        return cli_params("anchor-test", None, 10, memory=2)

    def test_it_is_remembered_until_none(self):
        name, params = ("--network", "anchor-test"), self.setting()
        text = f"7:{HONEST.hex()}"
        dead = ("status", "--node", "http://127.0.0.1:9")
        look = ("verify-balance", wallet.show_address(HONEST), "--node", "http://127.0.0.1:9")
        self.assertIn("from now on", self.run_main(*name, "--anchor", text, *look))
        self.assertEqual(wallet.anchor_of(params), (7, HONEST))
        self.assertNotIn("from now on", self.run_main(*name, "--anchor", text, *look))
        self.assertIn(
            "One of the two is wrong", self.run_main(*name, "--anchor", f"7:{THIEF.hex()}", *look)
        )
        self.assertIn(
            "--anchor none first", self.run_main(*name, "--anchor", f"8:{THIEF.hex()}", *look)
        )
        self.assertEqual(wallet.anchor_of(params), (7, HONEST))
        self.assertIsNone(wallet.anchor_of(replace(params, name="other")))
        wallet.remember_anchor(replace(params, name="other"), (9, THIEF))
        self.assertIn("no anchor any more", self.run_main(*name, "--anchor", "none", *look))
        self.assertIsNone(wallet.anchor_of(params))
        self.assertEqual(wallet.anchor_of(replace(params, name="other")), (9, THIEF))
        for wrong in ("7", "0:" + "00" * 32, "7:zz", "-1:" + "00" * 32, "7:" + "00" * 31):
            self.assertIn("HEIGHT:HASH", self.run_main(*name, f"--anchor={wrong}", *dead))

    def test_no_command_loses_it(self):
        """The first command of a newcomer is `wallet-new`. It knew of no
        network, and dropped the anchor without a word."""
        name, params = ("--network", "anchor-test"), self.setting()
        for height, command in enumerate(
            (
                ("wallet-new", os.path.join(wallet.home(), "k.pem"), "--no-passphrase"),
                ("address", "nowhere.pem"),
                ("send", "nowhere.pem", "not-an-address", "5"),
                ("node-secret", os.path.join(wallet.home(), "s")),
            ),
            1,
        ):
            self.assertIn(
                "from now on",
                self.run_main(*name, "--anchor", f"{height}:{HONEST.hex()}", *command),
            )
            self.assertEqual(wallet.anchor_of(params), (height, HONEST))
            wallet.remember_anchor(params, None)

    def test_without_a_home_there_is_no_anchor(self):
        """A node as a service may have no place to make one."""
        with tempfile.TemporaryDirectory() as folder:
            os.chmod(folder, 0o500)
            with mock.patch.dict(os.environ, HASHCHAIN_HOME=os.path.join(folder, "none")):
                self.assertIsNone(wallet.anchor_of(self.setting()))
            os.chmod(folder, 0o700)

    def test_what_is_said_below_the_anchor(self):
        real, false = self.chains()
        short = Chain(PARAMS, Steady())
        for h in false.main[1:16]:
            short.add_block(false.blocks[h])
        _, own = self.serve(short)
        with patched(cli, "cli_params", return_value=PARAMS):
            said = self.run_main(
                "--anchor",
                f"20:{real.main[20].hex()}",
                "verify-balance",
                wallet.show_address(THIEF),
                "--trust-node",
                own,
                "--allow-stale",
            )
        self.assertIn(
            "do not go by this: the chain shown has 15 blocks and does not get to block 20", said
        )
        self.assertNotIn("name it once with --trust-node", said)

    def test_a_file_that_cannot_be_read_stops_everything(self):
        with open(os.path.join(wallet.home(), "anchors.json"), "w") as f:
            f.write("{ damaged")
        with self.assertRaisesRegex(Stop, "say --anchor again"):
            wallet.anchor_of(self.setting())


if __name__ == "__main__":
    unittest.main()
