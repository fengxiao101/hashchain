"""The thirteenth review of the node, played again. Each attack loses."""

import os
import tempfile
import threading
import time
import unittest
from dataclasses import replace
from unittest import mock

from hashchain import chain as chain_module
from hashchain import node as node_module
from hashchain.chain import Invalid, mine
from hashchain.pool import Walk
from tests.helpers import Clock
from tests.test_pool import MINER, Base, addr


class BrokenBlocks(Base):
    def broken(self, n):
        """A mined block, right in all that is free to check but its last."""
        block = n.chain.build_block(MINER, [self.pay(1, fee=2000)])
        return mine(replace(block, header=replace(block.header, state_root=bytes(32))), 0, 10**7)

    def test_one_mined_block_buys_one_replay(self):
        """1 of the review: sent again and again, each time it had the whole
        block worked out under the node's lock."""
        n = self.node(1)
        payload = {"block": self.broken(n).encode().hex()}
        with mock.patch.object(n.chain, "work_through", wraps=n.chain.work_through) as applied:
            for _ in range(node_module.STRIKES):
                status, reply = n.handle_post("/block", payload, "10.0.0.1")
                self.assertEqual(status, 400)
                self.assertIn("state root", reply["error"])
        self.assertEqual(applied.call_count, 1)
        self.assertTrue(n.refused("10.0.0.1"))

    def test_an_honest_block_cannot_be_given_a_bad_name(self):
        """Its header, sent ahead with a body that is not its own."""
        n = self.node(2)
        good = mine(n.chain.build_block(MINER, [self.pay(1, fee=2000)]), 0, 10**7)
        for body in ((), (self.pay(2, fee=2000),), (replace(good.txs[0], sig=bytes(7856)),)):
            status, _ = n.handle_post(
                "/block", {"block": replace(good, txs=body).encode().hex()}, "10.0.0.1"
            )
            self.assertEqual(status, 400)
        self.assertTrue(n.submit_block(good))


class OldBalances(Base):
    def test_old_balances_are_counted_too(self):
        """O42: about two old copies for each doubling of the distance, each
        as large as everything there is, in no limit at all."""
        n = self.node(6)
        with (
            mock.patch.object(chain_module, "STATE_CHECKPOINT", 4),
            mock.patch.object(chain_module, "STATE_CACHE", 3),
            mock.patch.object(chain_module, "PINNED_BUDGET", 40),
        ):
            most = 0
            for i in range(60):
                self.block(n, [self.pay(who, number=i, fee=2000) for who in range(1, 5)])
                chain = n.chain
                self.assertEqual(set(chain._pinned), set(chain._pinned_at))
                self.assertEqual(set(chain._pinned), set(chain._pinned_when))
                self.assertIn(chain.main[0], chain._pinned)
                most = max(most, len(chain._pinned))
            self.assertLess(most, 9)  # 40 entries: a handful, not one for each step
            self.assertGreater(len(chain._pinned), 2)
            newest = max(chain._pinned_at.values())
            self.assertGreaterEqual(newest, 56)
            for height in (1, 7, 30, 59):  # and any old one is still worked out right
                block_hash = chain.main[height]
                self.assertEqual(
                    chain.state(block_hash).root(), chain.headers[block_hash].state_root
                )


class SlowLane(Base):
    def test_a_stranger_who_fills_the_lane_does_not_shut_out_another(self):
        """2 of the review: an honest peer that passed on costly payments
        was put in the lane, where a stranger kept the one place taken."""
        n = self.node(1)
        for source in ("10.0.0.1", "10.0.0.2"):
            for _ in range(node_module.STRIKES):
                n.strike(source)
        junk = {"tx": self.pay(1, fee=9000, amount=10**12).encode().hex()}
        stop, real = threading.Event(), n._judge

        def slowly(tx):
            time.sleep(0.01)
            return real(tx)

        n._judge = slowly

        def flood():
            while not stop.is_set():
                n.handle_post("/tx", junk, "10.0.0.1")

        threads = [threading.Thread(target=flood) for _ in range(24)]
        with mock.patch.object(node_module, "LANE_WAIT", 1.0):
            for t in threads:
                t.start()
            try:
                time.sleep(0.3)
                for i in range(8):
                    status, reply = n.handle_post(
                        "/tx", {"tx": self.pay(1, number=i, fee=2000).encode().hex()}, "10.0.0.2"
                    )
                    self.assertEqual(status, 200, reply)
            finally:
                stop.set()
                for t in threads:
                    t.join()
        self.assertEqual((n._lane._taken, len(n._lane._waiting)), (False, 0))

    def test_signed_junk_is_paid_for_too(self):
        """3 of the review: only the first look was counted, and the dear one
        comes after the signature."""
        n = self.node(1)
        for i in range(16):
            n.submit_tx(self.pay(1, number=i, fee=2000))
        greedy = self.pay(1, number=0, fee=9000, amount=n.chain.account(addr(1))[0] - 9000)
        real = Walk.step

        def slowly(walk, tx):
            time.sleep(0.002)
            return real(walk, tx)

        with mock.patch.object(Walk, "step", slowly):
            for _ in range(2):
                n._refusals.clear()  # as any other payment that arrives does
                status, _ = n.handle_post("/tx", {"tx": greedy.encode().hex()}, "10.0.0.1")
                self.assertEqual(status, 400)
        # (both waits; the check of the signature comes on top)
        self.assertGreaterEqual(n._toil["10.0.0.1"][0], 0.004)


class Syncing(Base):
    def grown(self, blocks, miner, clock, folder=None):
        n = self.node(0, folder)
        n.chain._clock = clock
        for _ in range(blocks):
            n.submit_block(mine(n.chain.build_block(miner), 0, 10**7), relay=False)
        return n

    def boasting(self, n):
        real = n.handle_get

        def get(path):
            status, reply = real(path)
            return status, dict(reply, work=str(10**30)) if path == "/status" else reply

        n.handle_get = get

    def test_much_shown_for_nothing_means_a_rest_however_it_ended(self):
        """5 of the review: with a last header that did not follow, or with
        discovery on, there was no pause at all."""
        clock = Clock()
        ours, theirs = self.grown(30, MINER, clock), self.grown(20, addr(9), clock)
        self.boasting(theirs)
        shown = theirs.handle_get

        def broken_off(path):
            status, reply = shown(path)
            if len(reply.get("headers", ())) > 15:
                reply["headers"][-1] = reply["headers"][3]
            return status, reply

        url = f"http://127.0.0.1:{theirs.start()}"
        with mock.patch.object(node_module, "SYNC_FREE_HEADERS", 10):
            for get in (shown, broken_off):
                theirs.handle_get = get
                ours._rests.clear()
                self.assertIs(ours._sync_round(url), False)
                self.assertIsNone(ours._sync_round(url))
                first = ours._rests[url][1]
                ours._rests[url] = 0.0, first
                self.assertIs(ours._sync_round(url), False)
                self.assertEqual(ours._rests[url][1], 2 * first)

    def test_discovery_does_not_call_a_boaster_good(self):
        clock = Clock()
        ours, theirs = self.grown(30, MINER, clock), self.grown(20, addr(9), clock)
        self.boasting(theirs)
        url = f"http://127.0.0.1:{theirs.start()}"
        ours.discover, marks = True, []
        ours.book = mock.Mock(
            mark_good=lambda p: marks.append("good"), mark_bad=lambda p: marks.append("bad")
        )
        with mock.patch.object(node_module, "SYNC_FREE_HEADERS", 10):
            ours._visit(url)
            ours._visit(url)
        self.assertEqual(marks, ["bad"])

    def test_a_poor_line_does_not_keep_two_halves_apart(self):
        """6 of the review: one lost answer threw the whole walk away."""
        clock = Clock()
        ours, theirs = self.grown(50, MINER, clock), self.grown(60, addr(9), clock)
        url, real, asked = f"http://127.0.0.1:{theirs.start()}", ours._peer_headers, [0]

        def lossy(peer, start):
            asked[0] += 1
            if asked[0] % 3 == 0:
                raise OSError("lost")
            return real(peer, start)

        ours._peer_headers = lossy
        with (
            mock.patch.object(node_module, "MAX_HEADERS_PER_REPLY", 4),
            mock.patch.object(node_module, "SYNC_RETRIES", (0, 0, 0)),
        ):
            for _ in range(5):
                if ours._sync_round(url) and ours.chain.tip == theirs.chain.tip:
                    break
        self.assertEqual(ours.chain.tip, theirs.chain.tip)


class DamagedBody(Base):
    def test_one_flipped_bit_in_an_old_amount(self):
        for heals in (True, False):
            with self.subTest(heals):
                self.flipped(heals)

    def flipped(self, heals):
        """4 of the review: the balances were worked out from it, wrong, and
        kept; the heavier chain was refused, and nobody was told why."""
        with (
            tempfile.TemporaryDirectory() as folder,
            mock.patch.object(chain_module, "STATE_CHECKPOINT", 10),
            mock.patch.object(node_module, "LACKS_SECONDS", 0),
            mock.patch.object(chain_module, "STATE_CACHE", 3),
        ):
            n, other = self.node(1, folder), self.node(1)
            for i in range(24):
                block = self.block(n, [self.pay(1, number=i, amount=1000, fee=2000)])
                if i < 8:
                    other.submit_block(block, relay=False)
            victim = n.chain.main[other.chain.height - 1]
            for _ in range(20):
                self.block(other)
            offset, size = n._store.where(victim)
            with open(os.path.join(folder, "blocks.dat"), "r+b") as f:
                f.seek(offset)
                raw = f.read(size)
                at = raw.index((1000).to_bytes(8, "big")) + 7
                f.seek(offset + at)
                f.write(bytes([raw[at] ^ 1]))
            n._store._cache.clear()
            self.assertEqual(n.handle_get(f"/block/raw/{victim.hex()}")[0], 503)
            n.last_disk_error = None
            url = f"http://127.0.0.1:{other.start()}"
            # As after a long time: only the first balances are still held.
            chain = n.chain
            for h in [h for h, at in chain._pinned_at.items() if at > 0]:
                chain._unpin(h)
            chain._recent.clear(), chain._writes.clear()
            chain._written = 0
            aside = n.handle_get  # (kept for after)
            other_get, other.handle_get = other.handle_get, lambda path: (
                (404, {}) if path == f"/block/raw/{victim.hex()}" else other_get(path)
            )
            self.assertTrue(n._sync_round(url))  # its own fault, not the peer's
            self.assertIn("damaged on disk", aside("/status")[1]["disk_error"])
            self.assertNotEqual(n.chain.tip, other.chain.tip)
            # No other copy is taken than the true one.
            wrong = other.chain.blocks[other.chain.tip].encode()
            other.handle_get = lambda path: (
                (200, {"block": wrong.hex()})
                if path == f"/block/raw/{victim.hex()}"
                else other_get(path)
            )
            n._sync_round(url)
            self.assertIn(victim, n._damaged)
            other.handle_get = other_get
            if heals:
                n._sync_round(url)
                self.assertEqual(n.chain.tip, other.chain.tip)
                self.assertIsNone(n.handle_get("/status")[1]["disk_error"])
                n.stop()
                n = self.node(0, folder)
                self.assertEqual((n._store.skipped, n.chain.tip), (0, other.chain.tip))
                n.stop()
                return
            n.stop()
            n = self.node(0, folder)
            self.assertGreater(n._store.skipped, 0)
            n._sync_round(url)
            self.assertEqual(n.chain.tip, other.chain.tip)
            n.stop()

    def test_the_only_payment_in_the_pools_file(self):
        """7 of the review: with one payment, either marker damaged lost it."""
        with tempfile.TemporaryDirectory() as folder:
            n = self.node(1, folder)
            n.submit_tx(self.pay(1, fee=2000))
            n.stop()
            path = os.path.join(folder, "pool.dat")
            with open(path, "rb") as f:
                whole = f.read()
            for where in range(40):
                with open(path, "wb") as f:
                    f.write(whole[:where] + bytes([whole[where] ^ 1]) + whole[where + 1 :])
                n = self.node(0, folder)
                self.assertEqual(len(n.pool), 1, where)
                n.stop()


if __name__ == "__main__":
    unittest.main()
