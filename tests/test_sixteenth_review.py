"""The sixteenth review: ten faults, three of them serious, and all three in
the fixes of the day before. Each is played again, and comes to nothing."""

import json
import os
import re
import threading
import time
import unittest
from dataclasses import replace
from unittest import mock

from hashchain import light
from hashchain.light import LightClient
from hashchain import node as node_module
from hashchain import wallet
from hashchain.networks import cli_params
from hashchain.chain import Chain, mine, work_of
from hashchain.net import NotConnected
from hashchain.node import Node
from hashchain.pool import WINDOW
from .helpers import cli, patched
from tests.test_fifteenth_review import Still
from tests import test_fourteenth_review
from tests.test_light import serve
from tests.test_fourteenth_review import AMOUNT, SECRET, Lab
from tests.test_pool import Base, addr


class Claims(Lab):
    def test_a_secret_that_found_nobody_is_not_out(self):
        """1: about to be shown to a node that turned out to be away, its hash
        was put on the list of those that got out, for good."""
        self.lock()

        def busy(method, path, payload):
            return (503, {}) if method == "POST" else None

        def away(method, path, payload):
            raise ConnectionRefusedError(61, "refused")

        self.mood[:], self.on_nap = [busy, away], self.blocks_come
        out, stop = self.claim(stranger=True)
        self.assertNotIn("SECRET IS OUT", out + stop)
        self.assertEqual(self.shown, [])
        with open(self.key("me") + ".sent") as f:
            self.assertNotIn("out", json.load(f)["secrets"].values())
        self.block([], count=2)
        self.mood[:] = [None, None]  # and with the nodes back, too late is still too late
        self.assertIsNotNone(self.claim("--wait", 0)[1])
        self.assertEqual(self.shown, [])

    def test_a_slow_clock_is_not_a_short_chain(self):
        """2: the wallet took what was left of the chain for all of it."""
        self.lock()
        self.block([], count=self.left() - 2)
        self.now[0] -= 400  # the wallet's clock; the blocks are there already
        for stranger in (False, True):
            out, stop = self.claim("--wait", 0, stranger=stranger, trust=not stranger)
            self.assertIn("NOT sent", out + stop)
            self.assertEqual(self.shown, [])

    def test_with_the_secret_out_a_slow_clock_does_not_stop_the_claim(self):
        """The seventeenth review, 2: it stopped everything, `--force` and
        find-secret included, and the coin was lost."""
        self.lock()
        self.assertIsNone(self.claim("--wait", 0)[1])
        for n in self.nodes:
            n.pool.clear()
        self.shown.clear()
        self.block([], count=2)
        self.now[0] -= 200
        out, stop = self.claim("--wait", 0)
        self.assertIsNone(stop, out)
        self.assertTrue(self.shown)

    def follow(self, own, true, url="http://true"):
        """The own node follows the other one as it would over the network."""

        def ask(method, asked, payload=None, **_):
            return true.handle_get(asked[len(url) :])

        with mock.patch.object(node_module, "http_json", ask):
            own._sync_round(url)

    def test_a_slow_clock_that_the_own_node_shares(self):
        """2 again: that node follows far behind, and shows a chain that looks
        whole. The secret went out five blocks after the deadline. (With
        blocks of one second that was still so after the first repair.)"""
        for seconds in (10, 3, 2):
            for pause in (0, 100):  # without it, the wallet's clock hides some of what the node has
                with self.subTest((seconds, pause)):
                    self.shown.clear()
                    self.shared_clock(seconds, pause)

    def shared_clock(self, seconds, pause):
        self.P = cli_params("lab", 4, seconds)
        self.nodes = own, true = [Node(self.P, clock=self.clock) for _ in range(2)]
        self.lock()
        slow = self.P.max_future_seconds + 60
        self.now[0] += pause
        for _ in range(self.left() - 4):
            self.now[0] += self.P.block_seconds
            true.submit_block(mine(true.chain.build_block(addr(9), []), 0, 10**7), relay=False)
        own.chain._clock = lambda: int(self.now[0] - slow)
        self.follow(own, true)
        self.assertLess(own.chain.height, true.chain.height)
        self.now[0] -= slow
        out, stop = self.run_it(
            "--spacing",
            seconds,
            "claim",
            self.key("me"),
            self.escrow.hex(),
            SECRET.hex(),
            "--wait",
            0,
        )
        self.assertEqual(self.shown, [], out)
        self.assertIn("NOT sent", stop)
        self.assertIn("The clock is probably slow", out + stop)
        self.assertEqual(
            own.handle_get("/status")[1]["unseen"], true.chain.height - own.chain.height
        )

    def test_blocks_dated_a_year_ahead_do_not_bring_the_deadline_near(self):
        """One block of real work dated far ahead makes those after it easy.
        Had each counted, whoever locked the coin could have the claim held
        back until it was too late, for the price of a few."""
        self.block([], count=180, wait=1)  # (so that the difficulty has room to fall)
        self.lock(30)
        own, liar = self.nodes[0], Chain(self.P, lambda: 2**40)
        for h in own.chain.main[1:]:
            liar.add_block(own.chain.blocks[h])
        for i in range(120):
            block = liar.build_block(addr(66), [])
            ahead = int(self.now[0]) + 10**7 + 10**5 * i
            liar.add_block(
                mine(replace(block, header=replace(block.header, timestamp=ahead)), 0, 10**7)
            )
        first, last = (work_of(liar.headers[h].target) for h in (own.chain.tip, liar.tip))
        self.assertGreater(first, 50 * last)
        node = Node(self.P, clock=lambda: 2**40)
        node.chain = liar
        self.follow(own, node)
        most = 2 * (liar.total_work - own.chain.total_work) / first + 1
        self.assertLess(most, 20)  # of 120: about eight blocks of real work
        self.assertLess(own.unseen(), most)
        client = light.LightClient(self.P, lambda: self.now[0])
        client.sync(
            lambda start: [liar.headers[h].encode() for h in liar.main[start : start + 500]]
        )
        self.assertLess(client.unseen, most)

    def late(self, slow=300, gone=20):
        """The own node, slow, and what is really there. -> (own, true)"""
        self.nodes = own, true = [Node(self.P, clock=self.clock) for _ in range(2)]
        self.block([], count=40)
        self.lock(26)
        for _ in range(gone):
            self.now[0] += 10
            true.submit_block(mine(true.chain.build_block(addr(9), []), 0, 10**7), relay=False)
        own.chain._clock = lambda: int(self.now[0] - slow)
        self.follow(own, true)
        return own, true

    def held_back(self, slow=300):
        self.now[0] -= slow
        out, stop = self.claim("--wait", 0)
        self.now[0] += slow
        self.assertEqual(self.shown, [], out)
        self.assertIn("NOT sent", stop)
        return out + stop

    def test_a_peer_that_shows_less_does_not_hide_what_others_show(self):
        """The eighteenth review, 1: the peer read last had the last word.
        One that shows the true chain only up to the first block that is too
        early costs nobody anything."""
        own, true = self.late()
        real = own.handle_get("/status")[1]["unseen"]
        self.assertGreater(real, 8)
        end = own.chain.height + 1
        cut = Chain(self.P, lambda: 2**40)
        for h in true.chain.main[1 : end + 1]:
            cut.add_block(true.chain.blocks[h])
        short = Node(self.P, clock=lambda: 2**40)
        short.chain = cut
        self.follow(own, short, "http://short")
        self.assertEqual(own.handle_get("/status")[1]["unseen"], real)
        self.held_back()

    def test_what_was_known_is_not_forgotten(self):
        """2: half a minute after its peer went away the count was 0."""
        own, _ = self.late()
        real = own.handle_get("/status")[1]["unseen"]
        with mock.patch.object(
            node_module, "stopwatch", lambda at=node_module.stopwatch(): at + 100
        ):
            # blocks come all the same
            self.assertGreaterEqual(own.handle_get("/status")[1]["unseen"], real + 9)
            self.held_back()

    def test_not_known_is_not_none(self):
        """2 again: a node just started says 0, and means that it does not
        know."""
        self.lock()
        own = self.nodes[0]
        own.peers = ["http://127.0.0.1:1"]
        out, stop = self.claim("--wait", 0)
        self.assertIn("cannot say how far", stop)
        self.assertEqual(self.shown, [])
        self.assertIsNone(own.handle_get("/status")[1]["unseen"])
        self.follow(own, self.nodes[1])
        self.assertEqual(own.handle_get("/status")[1]["unseen"], 0)
        self.assertIsNone(self.claim("--wait", 0)[1])

    def test_not_known_for_a_moment_does_not_end_the_claim(self):
        """The nineteenth review, 1: one look that got no answer, or a node
        just started, and a claim that had promised to go on gave up."""
        for looks in (1, 2, 5):
            for how in ("no answer", "busy", "not known"):
                with self.subTest((looks, how)):
                    self.lock()
                    left = [looks]

                    def own(method, path, payload):
                        if path == "/status" and left[0]:
                            left[0] -= 1
                            if how == "no answer":
                                raise OSError("no answer")
                            return (
                                (503, {}) if how == "busy" else (200, {"height": 9, "unseen": None})
                            )
                        return None

                    self.mood[0], self.on_nap = own, self.blocks_come
                    out, stop = self.claim()
                    self.on_nap = self.last = self.mood[0] = None
                    self.assertIsNone(stop, out)
                    self.assertFalse(self.there())

    def test_peers_gone_for_good_do_not_hold_the_claim_for_ever(self):
        """2: "not known" stood as long as no peer answered."""
        self.lock()
        self.nodes[0].peers = ["http://127.0.0.1:1"]
        self.assertIsNone(self.nodes[0].unseen())
        with mock.patch.object(
            node_module, "stopwatch", lambda at=node_module.stopwatch(): at + 61
        ):
            self.assertEqual(self.nodes[0].unseen(), 0)
            self.assertIsNone(self.claim("--wait", 0)[1])

    def test_a_peer_of_another_network_is_nobody(self):
        """8: it counted as heard."""
        own, other = self.nodes[0], Node(cli_params("other", 4, 10), clock=self.clock)
        for _ in range(own.chain.height + 5):
            self.now[0] += 10
            other.submit_block(mine(other.chain.build_block(addr(9), []), 0, 10**7), relay=False)
        own.peers = ["http://true"]
        self.follow(own, other)
        self.assertIsNone(own.unseen())

    def test_a_claim_in_a_block_is_known_to_be_out(self):
        """4: the node took the first claim, its answer was lost, and it was
        mined. The secret stood there for all to read, and that of the second
        escrow was held back to the end."""
        self.lock()
        first = self.escrow

        def lossy(method, path, payload):
            if method == "POST":
                self.nodes[0].handle_post(path, payload)
                raise OSError("no answer")

        self.mood[0] = lossy
        self.assertIsNotNone(self.claim("--wait", 0)[1])
        self.mood[0] = None
        self.block()
        self.lock(20)
        second, self.escrow = self.escrow, first
        self.assertIn("claimed already", self.claim("--wait", 0)[0])
        self.escrow = second
        self.block([], count=self.left() - 4)
        self.on_nap = self.blocks_come
        self.assertIsNone(self.claim()[1])
        self.assertFalse(self.there())

    def test_a_slow_node_beside_a_right_clock_is_counted_once(self):
        """6: held back with 20 blocks to go, for the same blocks were counted
        by the clock and by the node."""
        own, true = self.late(slow=250, gone=6)
        self.assertGreater(own.unseen(), 3)
        out, stop = self.claim("--wait", 0)
        self.assertIsNone(stop, out)
        said = int(re.search(r"(\d+) blocks before the deadline", out).group(1))
        self.assertAlmostEqual(said, self.deadline - true.chain.height, delta=2)

    def test_a_claim_that_never_left_is_not_in_the_way(self):
        """7: with another claim of the same secret unanswered, it stayed on
        record and stopped every other payment."""
        self.lock()

        def silent(method, path, payload):
            if method == "POST":
                raise OSError("no answer")

        self.mood[0] = silent
        self.claim("--wait", 0)
        self.mood[0] = None
        self.block([], count=self.left() + 1)  # that one can never be mined now
        self.lock()

        def gone(method, path, payload):
            if method == "POST":
                raise ConnectionRefusedError(61, "refused")

        self.mood[0] = gone
        self.claim("--wait", 0)
        self.mood[0] = None
        out, stop = self.run_it(
            "send", self.key("me"), cli.format_address(self.addr("maker")), 5000
        )
        self.assertIsNone(stop, out)

    def test_time_goes_by_after_the_count(self):
        """The twentieth review, 1: a stranger's node that takes 19 s for each
        answer. "8 blocks before the deadline", with 4 to go."""
        fewest = []
        for start in range(8, 36, 2):
            lab = Claims()
            lab.setUp()
            try:
                fewest += lab.dragging(start)
            finally:
                lab.doCleanups()
        self.assertTrue(fewest)
        self.assertGreaterEqual(min(fewest), 7)

    def dragging(self, start):
        self.lock(60)
        first, real, carry = [], self.http, [0]

        def tick(seconds):
            carry[0] += seconds
            while carry[0] >= 10:
                carry[0] -= 10
                self.now[0] += 10
                block = mine(self.chain.build_block(addr(9), []), 0, 10**7)
                for n in self.nodes:
                    n.submit_block(block, relay=False)

        while self.left() > start:
            tick(10)

        def http(method, url, payload=None, **more):
            if "//n0" in url and method == "GET":
                tick(19)
            if method == "POST" and SECRET.hex() in payload["tx"]:
                first.append(self.left())
            return real(method, url, payload, **more)

        slow = mock.Mock(time=lambda: self.now[0] - 240, sleep=self.nap)
        self.on_nap = lambda: None
        with (
            patched(wallet, "http_json", http),
            patched(wallet, "time", slow),
            mock.patch.object(light, "time", slow),
            patched(cli, "time", slow),
        ):
            self.claim("--wait", 0, "--node", "http://n0", stranger=True, trust=False)
        return first[:1]

    def test_a_call_that_nobody_answers_shows_nothing(self):
        """2: interrupted while it called a node that was off, or given an
        address that cannot be one, the wallet put the secret down as out."""
        self.lock()

        def busy(method, path, payload):
            return (503, {}) if method == "POST" else None

        for trouble in (
            KeyboardInterrupt(),
            ValueError("label empty or too long"),
            TimeoutError(60, "timed out"),
        ):
            with self.subTest(trouble):

                def calling(method, path, payload):
                    if method == "CONNECT":
                        raise (
                            trouble
                            if not isinstance(trouble, OSError)
                            else NotConnected(*trouble.args)
                        )

                self.mood[:] = [busy, calling]
                out, stop = self.claim("--wait", 0, stranger=True)
                self.assertNotIn("SECRET IS OUT", out + stop)
                with open(self.key("me") + ".sent") as f:
                    self.assertNotIn("out", json.load(f)["secrets"].values())

    def test_a_guess_is_called_a_guess(self):
        """3: after a minute without a peer the count was 0, and nobody said
        that it was a guess. And the minute began before the node ran."""
        self.lock()
        self.nodes[0].peers = ["http://127.0.0.1:1"]
        with mock.patch.object(
            node_module, "stopwatch", lambda at=node_module.stopwatch(): at + 61
        ):
            out, stop = self.claim("--wait", 0)
            self.assertIn("is a guess", out)
        n = Node(self.P)
        n._born -= 100
        n.peers = ["http://127.0.0.1:1"]
        self.addCleanup(n.stop)
        n.start()
        self.assertIsNone(n.unseen())

    def test_too_late_is_said_before_not_known(self):
        """4: with 2 blocks to go it said only "not known, pass --force"."""
        self.lock()
        self.block([], count=self.left() - 2)
        self.nodes[0].peers = ["http://127.0.0.1:1"]
        self.assertIn("only about 2 blocks", self.claim("--wait", 0)[1])

    def test_cut_off_time_is_counted_from_the_last_word(self):
        """Found by the worlds of test_clocks, with nodes that take their time:
        cut off from the others, the wallet went by the dates of blocks, and
        the newest was dated two minutes ahead. The node knows since when it
        has heard nothing."""
        self.lock()
        own = self.nodes[0]
        for ahead in range(110, 116):  # one of them alone is seen through by the dates before it
            block = self.chain.build_block(addr(9), [])
            block = mine(
                replace(block, header=replace(block.header, timestamp=int(self.now[0]) + ahead)),
                0,
                10**7,
            )
            own.submit_block(block, relay=False)
        # (The neighbour still answers. The line that is broken is the one
        # they share: the twenty-first review.)
        self.mood[1] = None
        own.peers, own._heard = ["http://n1"], True
        gone = 10 * (self.left() - 5)  # five are left by now
        own._news_at -= gone
        self.follow(own, self.nodes[1])
        self.now[0] += gone
        self.mood[1] = lambda *_: (_ for _ in ()).throw(ConnectionRefusedError(61, "refused"))
        self.assertIn("blocks remain", self.claim("--wait", 0)[1])
        self.assertEqual(self.shown, [])

    def test_blocks_are_not_counted_twice(self):
        """The twenty-first review, 1: what came while a stranger's node took
        its time was counted by the user's own, and once more by the clock."""
        self.lock(60)
        self.block([], count=self.left() - 14)
        client = LightClient(self.P, lambda: int(self.now[0]))
        client.sync(serve(self.chain))
        client.read_at = self.now[0]
        self.block([], count=5)
        with patched(wallet, "http_json", self.http):
            unseen = wallet.blocks_unseen(client, ["http://n0"])
        self.assertEqual(unseen, 5)
        self.assertEqual(self.deadline - wallet.blocks_gone(client, self.P, unseen), 9)
        self.now[0] += 20  # and what comes after it is
        self.assertEqual(self.deadline - wallet.blocks_gone(client, self.P, unseen), 7)

    def test_who_mines_alone_is_told_so(self):
        """2: cut off, and mining: its own blocks were taken for news."""
        self.lock()
        own = self.nodes[0]
        own.peers, own._heard = ["http://127.0.0.1:1"], True
        own._heard_at -= 200
        self.block()
        self.assertIn("a guess", self.claim("--wait", 0)[0])

    def test_the_stop_watch_counts_sleep(self):
        """3: `monotonic` stands still while a Mac sleeps."""
        if hasattr(time, "clock_gettime"):
            self.assertGreaterEqual(node_module.stopwatch() + 1, time.monotonic())
            with mock.patch.object(
                node_module.time, "monotonic", side_effect=AssertionError("asked")
            ):
                node_module.stopwatch()

    def test_the_better_of_two_own_nodes_is_heard(self):
        """3: a node with the right time stood beside a slow one, and what it
        had more was not counted."""
        own, true = self.late()
        own._beyond.clear()  # (it was started again)
        self.now[0] -= 300
        for order in (("http://n0", "http://n1"), ("http://n1", "http://n0")):
            out, stop = self.run_it(
                "claim",
                self.key("me"),
                self.escrow.hex(),
                SECRET.hex(),
                "--wait",
                0,
                "--trust-node",
                order[0],
                "--trust-node",
                order[1],
                trust=False,
            )
            self.assertEqual(self.shown, [], out)
            self.assertIn("NOT sent", stop)

    def test_every_command_says_that_a_clock_is_slow(self):
        """4: only `claim` did, and find-secret said that nobody had claimed."""
        self.block([], count=40)
        self.lock()
        self.block([], count=5)
        self.now[0] -= 300
        self.on_nap = None
        for command in (
            ("find-secret", self.escrow.hex(), "--wait", 0),
            ("escrow", self.escrow.hex()),
        ):
            out, stop = self.run_it(*command)
            self.assertIn("The clock is probably slow", out + (stop or ""), command)

    def test_a_clock_that_is_far_off_ends_the_reckoning(self):
        """7: with mining slowed the count is half of what is there."""
        own, _ = self.late(slow=600, gone=25)
        self.assertGreaterEqual(own.handle_get("/status")[1]["unseen"], 20)
        self.assertIn("The clock is probably slow", self.held_back(600))

    def test_odd_dates_are_not_a_slow_clock(self):
        """The seventeenth review, 1: one miner who dates blocks as late as
        the rules allow made a right clock look slow, and three claims in four
        were refused until it was too late."""
        for seconds in (2, 3, 10):
            self.P = cli_params("lab", 4, seconds)
            self.nodes = [Node(self.P, clock=self.clock) for _ in range(2)]
            for many in (1, 3, 12):
                with self.subTest((seconds, many)):
                    self.lock(40)
                    top = int(self.now[0]) + self.P.max_future_seconds - many
                    for i in range(many):
                        block = self.chain.build_block(addr(9), [])
                        block = mine(
                            replace(block, header=replace(block.header, timestamp=top + i)),
                            0,
                            10**7,
                        )
                        for n in self.nodes:
                            n.submit_block(block, relay=False)
                    out, stop = self.run_it(
                        "--spacing",
                        seconds,
                        "claim",
                        self.key("me"),
                        self.escrow.hex(),
                        SECRET.hex(),
                        "--wait",
                        0,
                    )
                    self.assertIsNone(stop, out)
                    self.now[0] = top + 100
                    os.remove(self.key("me") + ".sent")  # the next one is not out yet
                    for n in self.nodes:
                        n.pool.clear()

    def test_a_slip_in_the_fee_does_not_cost_everything(self):
        """3: "Going on with 101996081, because the secret is out"."""
        for fee in (10**12, 392_000):
            with self.subTest(fee):
                self.lock()
                self.on_nap = self.blocks_come
                self.assertIsNone(self.claim()[1])  # the secret is out by this one,
                self.on_nap = self.last = None
                self.lock()  # and opens another
                before = self.chain.account(self.addr("me"))[0]
                self.on_nap = self.blocks_come
                out, stop = self.claim("--fee", fee)
                self.assertIsNone(stop, out)
                self.on_nap = self.last = None
                self.assertGreater(
                    self.chain.account(self.addr("me"))[0], before + AMOUNT - 100_000
                )

    def test_with_the_secret_out_more_can_be_offered(self):
        """The seventeenth review, 6: a fee above the usual was lowered. (And
        the first repair refused the claim outright.)"""
        self.block([], self.addr("maker"), 40)
        with mock.patch.object(test_fourteenth_review, "AMOUNT", 50_000_000):
            self.lock()
            self.assertIsNone(self.claim("--wait", 0)[1])
            self.lock()  # opens with the same secret
        for n in self.nodes:
            n.pool.clear()
        self.block([])
        out, stop = self.claim("--wait", 0, "--fee", 400_000)  # it would pay 195,949 itself
        self.assertIsNone(stop, out)
        self.assertIn("with fee 400000", out)

    def test_killed_between_the_two_nodes(self):
        """7: the own node had it, and nothing on disk said so."""
        self.lock()
        on_disk = []

        def second(method, path, payload):
            if method == "POST":
                with open(self.key("me") + ".sent") as f:
                    on_disk.append("out" in json.load(f)["secrets"].values())

        def first(method, path, payload):  # and before that, that it may be out
            if method == "POST" and not at_first:
                with open(self.key("me") + ".sent") as f:
                    at_first.extend(json.load(f)["secrets"].values())

        at_first = []
        self.mood[:], self.on_nap = [first, second], self.blocks_come
        self.assertIsNone(self.claim(stranger=True)[1])
        self.assertTrue(on_disk and all(on_disk), on_disk)
        self.assertEqual(at_first, ["maybe"])


class Clocks(Base):
    def test_a_node_whose_clock_is_slow_says_so(self):
        """2 again: it followed far behind, and /status said all was well."""
        ours, theirs = self.node(1), self.node(1)
        for _ in range(90):
            self.block(theirs)
        url = f"http://127.0.0.1:{theirs.start()}"
        tip = theirs.chain.headers[theirs.chain.tip].timestamp
        ours.chain._clock = Still(tip - ours.chain.params.max_future_seconds - 60)
        ours._sync_from(url)
        self.assertLess(ours.chain.height, theirs.chain.height)
        self.assertIn("this node is behind", ours.handle_get("/status")[1]["clock_error"])
        ours.chain._clock = Still(tip)
        ours._sync_from(url)
        self.assertEqual(ours.chain.tip, theirs.chain.tip)
        self.assertIsNone(ours.handle_get("/status")[1]["clock_error"])


class Apart(Base):
    def test_a_peer_that_does_not_know_us(self):
        """5: it never pushes to us, so nothing told us that we were apart."""
        n, other = self.node(1), self.node(3)
        port = other.start()  # on another chain, and it has no peers
        rounds = []
        with (
            mock.patch.object(node_module, "SYNC_INTERVAL", 3),
            mock.patch.object(n, "_sync_round", lambda peer: rounds.append(time.monotonic())),
        ):
            n._running, n.peers = True, [f"http://127.0.0.1:{port}"]
            thread = threading.Thread(target=n._sync_loop, args=(n.peers[0],), daemon=True)
            thread.start()
            time.sleep(0.4)
            before = len(rounds)
            for _ in range(2):
                self.block(n)
            n._tell_peers("/block", {"block": n.chain.blocks[n.chain.tip].encode().hex()})
            time.sleep(6)
            n._running = False
            thread.join(10)
        self.assertGreater(len(rounds) - before, 4, "waited for its next round")
        self.assertLess(len(rounds) - before, 16, "and it does not go on for ever")

    def test_the_same_with_discovery(self):
        """The seventeenth review, 4: only peers named by the user were looked
        at often. A newcomer with --discover never joined."""
        n = self.node(1)
        rounds = []
        with mock.patch.object(n, "_sync_round", rounds.append):
            n._running = True
            n._apart_from("http://127.0.0.1:1")
            n._apart_from("http://127.0.0.1:1")  # once at a time
            time.sleep(1)
            n._running = False
        self.assertGreater(len(rounds), 3)
        self.assertLess(len(rounds), 7)

    def test_a_block_of_another_chain_says_nothing_of_our_clock(self):
        """The seventeenth review, 8: one easy block on top of the first one,
        dated a day ahead, set `clock_error`, and it stayed."""
        n, other = self.node(12), self.node(0)
        block = other.chain.build_block(addr(3), [])
        late = mine(
            replace(block, header=replace(block.header, timestamp=block.header.timestamp + 10**5)),
            0,
            10**7,
        )
        headers = [late.header.encode().hex()]

        def ask(method, url, payload=None, **_):
            if url.endswith("/status"):
                return 200, {"height": 99, "work": str(2**200), "tip": late.header.hash.hex()}
            return 200, {"headers": headers if url.endswith("/1") else []}

        with mock.patch.object(node_module, "http_json", ask):
            n._sync_round("http://bad")
        self.assertIsNone(n.handle_get("/status")[1]["clock_error"])

    def test_a_stray_far_from_our_height_is_nothing(self):
        """10: one made-up block, sent for ever, kept the node asking."""
        n, other = self.node(1), self.node(3)
        header = other.chain.headers[other.chain.tip]
        far = mine(
            replace(other.chain.blocks[header.hash], header=replace(header, height=2**40)), 0, 10**7
        )
        n._note_stray(far.header)
        self.assertEqual(n._strays, 0)

    def test_undone_payments_are_put_back_a_block_at_a_time(self):
        """6: a day apart, and all of the day's payments were in memory."""
        n = self.node(6)
        fork = Chain(n.chain.params, n.chain._clock)
        for h in n.chain.main[1:]:
            fork.add_block(n.chain.blocks[h])
        for i in range(12):
            self.block(n, [self.pay(1, number=2 * i + k, fee=2000) for k in range(2)])
        for number in range(24, 28):
            n.submit_tx(self.pay(1, number=number, fee=2000))
        events, real = [], n.pool.add

        class Watched(dict):
            def __getitem__(self, key):
                events.append("read")
                return dict.__getitem__(self, key)

        def add(tx, *args, **kwargs):
            events.append("add")
            return real(tx, *args, **kwargs)

        n.chain.blocks = Watched(n.chain.blocks)
        while n.chain.tip != fork.tip:
            block = mine(fork.build_block(addr(9)), 0, 10**7)
            fork.add_block(block)
            with mock.patch.object(n.pool, "add", add):
                n.submit_block(block, relay=False)
        first, last = events.index("add"), len(events) - 1 - events[::-1].index("read")
        self.assertLess(first, last, "all were read before the first was put back")
        n.pool.check(n.chain.state(), n.chain.height + 1)
        self.assertEqual([k[1] for k in sorted(n.pool.keys())], list(range(WINDOW)))


if __name__ == "__main__":
    unittest.main()
