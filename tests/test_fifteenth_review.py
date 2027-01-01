"""The fifteenth review, and what a live run of two fast miners showed. Each
attack or accident is played again, and comes to nothing."""

import json
import os
import threading
import time
import unittest
from dataclasses import replace
from unittest import mock

from hashchain import chain as chain_module
from hashchain import files, light, wallet
from hashchain import node as node_module
from hashchain import pool as pool_module
from hashchain.chain import Chain, mine
from .helpers import cli
from tests.test_fourteenth_review import AMOUNT, SECRET, Lab
from tests.test_pool import MINER, PARAMS, Base, addr, signed


class Claims(Lab):
    def lost_pool(self):
        """The claim is out, and the node has lost it."""
        self.lock()
        self.assertIsNone(self.claim("--wait", 0)[1])
        self.nodes[0].pool.clear()
        self.nodes[1].pool.clear()
        self.shown.clear()

    def test_taken_while_the_margin_ran_out(self):
        """2: the user's own node took it, slowly. The wallet said that no
        other node was shown it, left, and nobody watched the claim."""
        self.lock()
        self.block([], count=self.left() - 8)
        slow, took = [True], self.nodes[0].handle_post

        def own(method, path, payload):
            if method == "POST" and slow[0]:
                slow[0] = False
                self.now[0] += 11
                reply = took(path, payload)
                self.nodes[0].pool.clear()  # and then it lost its pool
                return reply

        self.mood[0], self.on_nap = own, self.blocks_come
        out, stop = self.claim(stranger=True)
        self.assertIsNone(stop, out)
        self.assertFalse(self.there())
        self.assertGreater(self.chain.account(self.addr("me"))[0], AMOUNT)

    def test_a_disk_that_stays_full(self):
        """3: with --trust-node each attempt rewrote the list of own nodes."""
        self.lost_pool()
        real = files.replace

        def full(path, data, *args, **kwargs):
            if path.endswith("own-nodes.json"):
                raise OSError(28, "No space left on device")
            return real(path, data, *args, **kwargs)

        with mock.patch.object(files, "replace", full):
            self.on_nap = self.blocks_come
            out, stop = self.claim()
            self.assertIsNone(stop, out)
        self.assertFalse(self.there())

    def test_a_new_node_that_cannot_be_written_down_is_still_used(self):
        self.lock()
        self.assertFalse(os.path.exists(os.path.join(wallet.home(), "own-nodes.json")))
        real = files.replace

        def full(path, data, *args, **kwargs):
            if path.endswith("own-nodes.json"):
                raise OSError(28, "No space left on device")
            return real(path, data, *args, **kwargs)

        with mock.patch.object(files, "replace", full):
            self.on_nap = self.blocks_come
            out, stop = self.claim()
        self.assertIsNone(stop, out)
        self.assertIn("is not remembered", out)

    def test_a_fee_that_cannot_be_paid(self):
        """4: a slip in --fee ended a claim whose secret was out."""
        for fee in (10**12, 1):
            with self.subTest(fee):
                self.lost_pool()
                self.on_nap = self.blocks_come
                out, stop = self.claim("--fee", fee)
                self.assertIsNone(stop, out)
                self.assertFalse(self.there())
                self.on_nap = self.last = None
                os.unlink(self.key("me") + ".sent")
                self.block([], count=2)

    def test_it_ends_at_the_deadline_whatever_fails_first(self):
        """3 again: it ran on to block 100,006 for a deadline of 44."""
        self.lost_pool()
        self.block([], count=self.left())
        self.on_nap = self.blocks_come
        out, stop = self.claim("--fee", 10**12)
        self.assertIn("has passed", stop)
        self.assertLess(self.chain.height, self.deadline + 3)

    def test_busy_is_not_no(self):
        """6: 429 from the user's own node kept the claim from every other."""
        self.lock()
        self.mood[0] = lambda method, path, payload: (
            (429, {"error": "node is busy checking signatures; try again"})
            if method == "POST"
            else None
        )
        self.on_nap = lambda: self.blocks_come(self.nodes[1].pool.payments())
        out, stop = self.claim(stranger=True)
        self.assertIsNone(stop, out)
        self.assertFalse(self.there())

    def test_a_no_after_silence_does_not_take_the_silence_back(self):
        """7: the node had it and passed it on, and its answer was lost. Its
        next answer was no, and the wallet called the secret the user's alone."""
        self.lock()
        answers = [None, (400, {"error": "pool full"})]

        def own(method, path, payload):
            if method == "POST":
                answer = answers.pop(0) if len(answers) > 1 else answers[0]
                if answer is None:
                    raise OSError("no answer")
                return answer

        self.mood[0], self.on_nap = own, self.blocks_come
        out, stop = self.claim()
        self.assertNotIn("still yours alone", out + stop)
        self.assertRegex(stop, "MAY be out|may have passed it on")
        self.block([], count=2)
        self.assertIn("MAY be out", self.claim("--wait", 0)[1])

    def test_a_secret_once_out_is_out_for_good(self):
        """8: after 120 blocks the record let go of the claim, and with it of
        the fact that the secret of a second escrow was known to all."""
        self.lock()
        self.on_nap = self.blocks_come
        self.assertIsNone(self.claim()[1])
        self.on_nap = self.last = None
        for amount in (5000, 6000):  # each goes through the record
            self.block([], self.addr("maker"), count=150)
            out, stop = self.run_it(
                "send", self.key("me"), cli.format_address(self.addr("maker")), amount
            )
            self.assertIsNone(stop, out)
            self.block()
        with open(self.key("me") + ".sent") as f:
            whole = json.load(f)
        self.assertNotIn(SECRET.hex(), json.dumps(whole), "or this shows nothing")
        self.lock()
        self.block([], count=self.left() - 6)
        self.on_nap = self.blocks_come
        out, stop = self.claim()
        self.assertIsNone(stop, out)
        self.assertFalse(self.there())


class Forks(Base):
    def test_old_balances_survive_a_large_state(self):
        """1 of the node's half: the first block, which holds nothing, was
        charged with all the next one holds. Past the budget every pin went
        but the newest, and a fork was replayed from the first block."""
        with (
            mock.patch.object(chain_module, "STATE_CHECKPOINT", 10),
            mock.patch.object(chain_module, "PINNED_BUDGET", 60),
        ):
            n = self.node(1)
            for i in range(12):  # 96 accounts: more than the budget
                self.block(
                    n,
                    [
                        signed(
                            PARAMS,
                            1,
                            i,
                            9000,
                            [(addr(1000 + 8 * i + j), 100_000) for j in range(8)],
                        )
                    ],
                )
            self.assertGreater(len(n.chain.state()), 60)
            for _ in range(60):
                self.block(n)
            pins = sorted(n.chain._pinned_at.values())
            self.assertGreater(len(pins), 4, pins)

    def test_two_undone_with_more_behind_them_and_a_full_pool(self):
        """2: the pool reckoned a queue with a gap in it, half-way through a
        change of chains. The block was not passed on, and until the next
        one the node took no payment."""
        n = self.node(6)
        fork = Chain(n.chain.params, n.chain._clock)
        for h in n.chain.main[1:]:
            fork.add_block(n.chain.blocks[h])
        self.block(n, [self.pay(1, number=0, fee=9000), self.pay(1, number=1, fee=9000)])
        for number in (2, 3):
            n.submit_tx(self.pay(1, number=number, fee=9000))
        for who in (2, 3, 4):
            for number in range(4):
                n.submit_tx(self.pay(who, number=number, fee=2000))
        with mock.patch.object(pool_module, "MAX_COUNT", len(n.pool)):
            for _ in range(2):
                block = mine(fork.build_block(addr(9)), 0, 10**7)
                fork.add_block(block)
                self.assertTrue(n.submit_block(block, relay=False))
            self.assertEqual(n.chain.tip, fork.tip)
            n.pool.check(n.chain.state(), n.chain.height + 1)
            self.assertEqual([k[1] for k in sorted(n.pool.keys()) if k[0] == addr(1)], [0, 1, 2, 3])
            self.assertEqual(n.handle_get("/fees")[0], 200)

    def test_no_more_than_a_window_comes_back(self):
        """5: the pool broke its own rule of 16 from one sender."""
        n = self.node(6)
        fork = Chain(n.chain.params, n.chain._clock)
        for h in n.chain.main[1:]:
            fork.add_block(n.chain.blocks[h])
        self.block(n, [self.pay(1, number=i, fee=2000) for i in range(5)])
        for number in range(5, 5 + pool_module.WINDOW):
            n.submit_tx(self.pay(1, number=number, fee=2000))
        for _ in range(2):
            block = mine(fork.build_block(addr(9)), 0, 10**7)
            fork.add_block(block)
            n.submit_block(block, relay=False)
        n.pool.check(n.chain.state(), n.chain.height + 1)
        self.assertEqual([k[1] for k in sorted(n.pool.keys())], list(range(pool_module.WINDOW)))


class Still:
    """A clock that moves only when it is told to."""

    def __init__(self, t):
        self.t = t

    def __call__(self):
        return self.t


class FastMiners(Base):
    def test_one_early_block_does_not_spoil_the_chain_before_it(self):
        """Seen live: two miners whose blocks came quickly were dated up to
        the limit. The other's tip was always a second too early, its whole
        chain was refused for it, and they never joined."""
        ours, theirs = self.node(4), self.node(1)  # (each its own chain, from the second block)
        for _ in range(12):
            self.block(theirs)
        tip = theirs.chain.headers[theirs.chain.tip]
        # From here on their clock runs ahead of ours, and the last few are too early.
        behind = Still(tip.timestamp - ours.chain.params.max_future_seconds - 1)
        ours.chain._clock = behind
        url = f"http://127.0.0.1:{theirs.start()}"
        ours._sync_from(url)
        self.assertEqual(ours.chain.height, theirs.chain.height - 1)
        self.assertEqual(ours.chain.tip, theirs.chain.main[-2])
        behind.t += 5
        ours._sync_from(url)
        self.assertEqual(ours.chain.tip, theirs.chain.tip)
        theirs.stop()

    def test_the_wallet_too(self):
        n = self.node(6)
        headers = [n.chain.headers[h] for h in n.chain.main]
        behind = headers[-1].timestamp - n.chain.params.max_future_seconds - 1
        client = light.LightClient(n.chain.params, lambda: behind)
        self.assertTrue(
            client.sync(lambda height: [h.encode() for h in headers[height : height + 500]])
        )
        self.assertEqual(client.height, n.chain.height - 1)

    def test_a_miner_ahead_of_the_clock_waits(self):
        n = self.node(2)
        n.chain._clock = Still(
            n.chain.headers[n.chain.tip].timestamp - n.chain.params.max_future_seconds
        )
        naps, height = [], n.chain.height

        def nap(seconds):
            naps.append(seconds)
            n._running = len(naps) < 5

        n._running = True
        with mock.patch.object(node_module.time, "sleep", nap):
            n._mine_loop(MINER)
        self.assertEqual((len(naps), n.chain.height, n.last_mining_error), (5, height, None))
        self.assertGreater(len(set(naps)), 1, "all miners would wake at once")


class Strays(Base):
    def test_a_block_that_joins_nothing_has_the_peers_asked_at_once(self):
        """Seen live: two miners on chains of their own, level again at each
        round, stayed apart from the start of the network for a minute."""
        n, other = self.node(1), self.node(3)
        rounds, enough = [], threading.Event()

        def round_(peer):
            rounds.append(time.monotonic())
            if len(rounds) == 2:
                enough.set()

        block = {"block": other.chain.blocks[other.chain.tip].encode().hex()}
        with (
            mock.patch.object(n, "_sync_round", round_),
            mock.patch.object(node_module, "SYNC_INTERVAL", 20),
        ):
            n._running = True
            thread = threading.Thread(target=n._sync_loop, args=("http://n0",), daemon=True)
            thread.start()
            self.assertEqual(n.handle_post("/block", block)[0], 409)
            self.assertTrue(enough.wait(10), "waited for its next round")
            self.assertGreater(
                rounds[1] - rounds[0], 1.9, "or a flood of them would keep it asking"
            )
            n._running = False
            n.handle_post("/block", block)
            thread.join(10)
            self.assertFalse(thread.is_alive())

    def test_one_that_took_no_work_does_not(self):
        n, other = self.node(1), self.node(3)
        tip = other.chain.blocks[other.chain.tip]
        bad = next(
            b
            for b in (replace(tip, header=replace(tip.header, nonce=i)) for i in range(1000))
            if int.from_bytes(b.hash, "big") > b.header.target
        )
        n._note_stray(bad.header)
        n._note_stray(replace(tip.header, target=2**255))
        self.assertEqual(n._strays, 0)
        n._note_stray(tip.header)
        self.assertEqual(n._strays, 1)


class Peers(Base):
    def pair(self):
        ours, theirs = self.node(1), self.node(5)
        return ours, theirs, f"http://127.0.0.1:{theirs.start()}"

    def test_junk_at_the_last_question_is_strange_too(self):
        """3, "slip"."""
        ours, theirs, url = self.pair()
        self.addCleanup(theirs.stop)
        real = theirs.handle_get
        theirs.handle_get = lambda path: (
            (200, {"headers": "junk"}) if path.startswith("/headers") else real(path)
        )
        with mock.patch.object(node_module, "SYNC_RETRIES", ()):
            self.assertFalse(ours._sync_round(url))
        self.assertIn(url, ours._rests)
        # A node that is only busy is not: it is asked again at once.
        ours._rests.clear()
        theirs.handle_get = lambda path: (
            (503, {"error": "busy"}) if path.startswith("/headers") else real(path)
        )
        with mock.patch.object(node_module, "SYNC_RETRIES", ()):
            ours._sync_round(url)
        self.assertNotIn(url, ours._rests)
        theirs.handle_get = real
        ours._sync_round(url)
        self.assertEqual(ours.chain.tip, theirs.chain.tip)

    def test_a_fat_status_or_error_is_not_read(self):
        """3, "status"."""
        ours, theirs, url = self.pair()
        self.addCleanup(theirs.stop)
        real = theirs.handle_get
        for path_of, status in (("/status", 200), ("/headers", 503)):
            theirs.handle_get = lambda path: (
                (status, dict(real(path)[1], pad="x" * 200_000))
                if path.startswith(path_of)
                else real(path)
            )
            with (
                mock.patch.object(node_module, "SYNC_RETRIES", ()),
                self.assertRaises((OSError, ValueError)),
            ):
                ours._sync_from(url)

    def test_blocks_nobody_has_do_not_keep_others_from_being_mended(self):
        """4: the same hundred were asked for in every round."""
        ours, theirs, url = self.pair()
        self.addCleanup(theirs.stop)
        asked, real = [], theirs.handle_get
        theirs.handle_get = lambda path: (asked.append(path), real(path))[1]
        ours._store = mock.Mock(sound=lambda h: True, beside=lambda hashes: [])
        ours._store.mend = lambda block_hash, raw: None
        ours._damaged = {bytes([i, 7]) * 16 for i in range(130)} | set(theirs.chain.main[1:])
        for _ in range(4):
            ours._mend(url)
        self.assertEqual(len(ours._damaged), 130)
        self.assertEqual(
            len(asked), 130 + theirs.chain.height, "asked again for what it does not have"
        )
        ours._store = None

    def test_a_full_disk_is_reported_when_a_block_is_pushed(self):
        """6: the connection was closed and nobody was told."""
        n = self.node(1)
        block = mine(n.chain.build_block(addr(9)), 0, 10**7)
        with mock.patch.object(
            n, "submit_block", side_effect=OSError(28, "No space left on device")
        ):
            self.assertEqual(n.handle_post("/block", {"block": block.encode().hex()})[0], 503)
        self.assertIn("No space left", n.last_disk_error)


if __name__ == "__main__":
    unittest.main()
