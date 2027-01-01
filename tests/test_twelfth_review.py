"""The twelfth review of the node, played again: long splits, memory, damaged
disks, and questions that cost the asker nothing. Each attack loses."""

import json
import os
import signal
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from hashchain import chain as chain_module
from hashchain import node as node_module
from hashchain import pool as pool_module
from hashchain import store as store_module
from hashchain.chain import Chain, Invalid, mine
from hashchain.node import Node
from hashchain.pool import Walk
from .helpers import cli
from tests.helpers import Clock
from tests.test_pool import MINER, PARAMS, Base, addr


class LongSplit(Base):
    def grown(self, blocks, miner, clock, folder=None):
        n = self.node(0, folder)
        n.chain._clock = clock
        for _ in range(blocks):
            n.submit_block(mine(n.chain.build_block(miner), 0, 10**7), relay=False)
        return n

    def test_two_halves_apart_for_longer_than_a_round_join_again(self):
        """1 of the review. With a limit on headers in a round, a branch that
        long was never seen to outweigh ours, however often it was read."""
        clock = Clock()
        ours, theirs = self.grown(50, MINER, clock), self.grown(60, addr(9), clock)
        url = f"http://127.0.0.1:{theirs.start()}"
        with (
            mock.patch.object(node_module, "SYNC_MAX_BLOCKS", 8),
            mock.patch.object(node_module, "MAX_HEADERS_PER_REPLY", 7),
        ):
            for turn in range(8):
                before = len(ours.chain.blocks)
                self.assertNotEqual(ours._sync_from(url), "short")
                self.assertLessEqual(len(ours.chain.blocks) - before, 8)
        self.assertEqual(ours.chain.tip, theirs.chain.tip)

    def test_a_peer_with_less_than_it_claims_is_left_alone_for_longer(self):
        clock = Clock()
        ours, theirs = self.grown(20, MINER, clock), self.grown(15, addr(9), clock)
        real = theirs.handle_get

        def boasting(path):
            status, reply = real(path)
            return status, dict(reply, work=str(10**30)) if path == "/status" else reply

        theirs.handle_get = boasting
        url = f"http://127.0.0.1:{theirs.start()}"
        before = len(ours.chain.blocks)
        self.assertEqual(ours._sync_from(url), "short")
        self.assertEqual(len(ours.chain.blocks), before, "bodies were fetched for a claim")
        asked, sync = [], ours._sync_from

        def noted(peer, tally):
            asked.append(time.monotonic())
            return sync(peer, tally)

        ours._running = True
        with (
            mock.patch.object(ours, "_sync_from", noted),
            mock.patch.object(node_module, "SYNC_FREE_HEADERS", 10),
            mock.patch.object(node_module, "SYNC_INTERVAL", 0.02),
            mock.patch.object(node_module, "SYNC_PAUSE_MAX", 0.4),
        ):
            thread = threading.Thread(target=ours._sync_loop, args=(url,))
            thread.start()
            time.sleep(1.5)
            ours._running = False
            thread.join()
        self.assertLess(len(asked), 10)

    def test_headers_that_do_not_follow_each_other_end_the_round(self):
        clock = Clock()
        ours, theirs = self.grown(3, MINER, clock), self.grown(12, addr(9), clock)
        real = theirs.handle_get

        def skipping(path):
            status, reply = real(path)
            if "headers" in reply and len(reply["headers"]) > 8:
                del reply["headers"][5]
            return status, reply

        theirs.handle_get = skipping
        before = len(ours.chain.blocks)
        ours._sync_from(f"http://127.0.0.1:{theirs.start()}")
        self.assertEqual(len(ours.chain.blocks), before)


class Memory(Base):
    def test_full_blocks_cannot_fill_the_memory(self):
        """2 of the review: 320 snapshots of full blocks took 0.9 GB."""
        n = self.node(6)
        with (
            mock.patch.object(chain_module, "STATE_BUDGET", 100),
            mock.patch.object(chain_module, "STATE_ALWAYS", 5),
            mock.patch.object(node_module, "STATE_ALWAYS", 5),
        ):
            for i in range(40):
                self.block(n, [self.pay(who, number=i, fee=2000) for who in range(1, 5)])
                chain = n.chain
                self.assertEqual(chain._written, sum(s.writes for s in chain._recent.values()))
                self.assertEqual(set(chain._writes), set(chain._recent))
                self.assertTrue(len(chain._recent) <= 5 or chain._written <= 100)
            self.assertGreaterEqual(len(chain._recent), 5)
            for back in range(3):
                self.assertIsNotNone(chain.held(chain.main[-1 - back]))
            old = next(h for h in reversed(chain.main[:-5]) if chain.held(h) is None)
            # Nobody can have the node replay blocks by asking,
            with mock.patch.object(
                chain_module, "_apply_block", side_effect=AssertionError("replayed")
            ):
                status, _ = n.handle_get(f"/proof/account/{addr(1).hex()}/{old.hex()}")
                self.assertEqual(status, 404)
                status, _ = n.handle_get(f"/proof/account/{addr(1).hex()}/{chain.tip.hex()}")
                self.assertEqual(status, 200)
            # nor by pushing a block on an old one: that comes through sync,
            other = Chain(PARAMS, chain._clock)
            for h in chain.main[1 : chain.headers[old].height + 1]:
                other.add_block(chain.blocks[h])
            branch = mine(other.build_block(addr(9)), 0, 10**7)
            with self.assertRaisesRegex(Invalid, "only through sync"):
                n.submit_block(branch, relay=False)
            # which still works.
            n.submit_block(branch, relay=False, earned=True)
            self.assertEqual(chain.state(branch.hash).root(), branch.header.state_root)


class DamagedDisk(Base):
    def setUp(self):
        super().setUp()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "blocks.dat")

    def flip(self, where, path=None):
        with open(path or self.path, "r+b") as f:
            f.seek(where)
            byte = f.read(1)
            f.seek(where)
            f.write(bytes([byte[0] ^ 1]))

    def test_a_damaged_old_header_does_not_freeze_the_node(self):
        """3 of the review: the heights of old snapshots were read from disk
        between storing a block and moving the tip. The next block was then
        "already known", and the node stayed where it was for good."""
        with (
            mock.patch.object(chain_module, "STATE_CHECKPOINT", 4),
            mock.patch.object(store_module, "HEADERS_IN_MEMORY", 5),
        ):
            n = self.node(0, self.tmp.name)
            for _ in range(30):
                self.block(n)
            pinned = [h for h, at in n.chain._pinned_at.items() if 0 < at < 10]
            self.assertTrue(pinned)
            for h in pinned:
                self.flip(n._store.where(h)[0] + 60)
            for _ in range(40):
                self.block(n)
            self.assertEqual(n.chain.height, 70)
            n._store._cache.clear()
            status, _ = n.handle_get(f"/block/raw/{pinned[0].hex()}")
            self.assertEqual(status, 503)
            self.assertIn("damaged on disk", n.handle_get("/status")[1]["disk_error"])

    def test_no_failed_read_or_write_can_leave_a_block_half_taken(self):
        """Every touch of the disk while a block is taken fails once, in
        turn. The same block, given again, is then taken."""
        with mock.patch.object(store_module, "HEADERS_IN_MEMORY", 1):
            n, other = self.node(2, self.tmp.name), self.node(2)
            self.assertEqual(n.chain.tip, other.chain.tip)
            for _ in range(20):
                other.submit_block(self.block(n), relay=False)
            n._store._cache.clear()
            rival = [self.block(other) for _ in range(3)]
            for _ in range(2):
                self.block(n)  # so that taking the rivals switches branches
            for block in rival[:2]:
                n.submit_block(block, relay=False)
            real_read, real_write, failed = os.pread, os.pwrite, 0
            for fail_at in range(60):
                touched = [0]

                def touch(real):
                    def call(*args):
                        touched[0] += 1
                        if touched[0] == fail_at + 1:
                            raise OSError(5, "the disk failed")
                        return real(*args)

                    return call

                n._store._cache.clear(), n.chain.headers._recent.clear()
                before = n.chain.tip
                with (
                    mock.patch.object(os, "pread", touch(real_read)),
                    mock.patch.object(os, "pwrite", touch(real_write)),
                ):
                    try:
                        n.chain.add_block(rival[2])
                    except OSError:
                        failed += 1
                        self.assertEqual(n.chain.tip, before)
                        self.assertNotIn(rival[2].hash, n.chain.blocks)
                        continue
                break
            self.assertGreater(failed, 10)
            self.assertEqual(n.chain.tip, rival[2].hash)

    def test_damage_to_the_start_of_the_block_file_costs_nothing(self):
        """5 of the review: any of its first bytes damaged, and the node did
        not start, some with a message about the wrong network."""
        n = self.node(0, self.tmp.name)
        for _ in range(4):
            self.block(n)
        n.stop()
        with open(self.path, "rb") as f:
            whole = f.read()
        for where in list(range(store_module.START)) + [None]:
            if where is None:  # the lot
                with open(self.path, "r+b") as f:
                    f.write(bytes(store_module.START))
            else:
                self.flip(where)
            n = self.node(0, self.tmp.name)
            self.assertEqual((n.chain.height, n._store.repaired), (4, "start"), where)
            n.stop()
            with open(self.path, "rb") as f:
                self.assertEqual(f.read(), whole)

    def test_a_block_file_from_elsewhere_is_not_mended_into_nonsense(self):
        n = self.node(0, self.tmp.name)
        for _ in range(4):
            self.block(n)
        n.stop()
        with tempfile.TemporaryDirectory() as elsewhere:
            other = self.node(0, elsewhere)
            for _ in range(6):
                self.block(other)
            other.stop()
            os.replace(os.path.join(elsewhere, "blocks.dat"), self.path)
        n = self.node(0, self.tmp.name)
        self.assertEqual((n.chain.height, n._store.repaired), (6, None))
        n.stop()
        self.flip(12)  # and the kept copy is the new file's now
        self.assertEqual(self.node(0, self.tmp.name).chain.height, 6)

    def test_zeros_where_the_first_block_was_to_be(self):
        n = self.node(0, self.tmp.name)
        n.stop()
        with open(self.path, "ab") as f:
            f.write(bytes(500))
        n = self.node(0, self.tmp.name)
        self.block(n)
        n.stop()
        self.assertEqual(self.node(0, self.tmp.name).chain.height, 1)

    def test_one_damaged_byte_in_the_pools_file_costs_one_payment(self):
        """6 of the review: one damaged length and all that followed went."""
        n = self.node(5, self.tmp.name)
        for who in range(1, 6):
            n.submit_tx(self.pay(who, fee=2000))
        n.stop()
        path = os.path.join(self.tmp.name, "pool.dat")
        with open(path, "rb") as f:
            whole = f.read()
        size = (len(whole) - 24) // 5
        for where in list(range(24)) + [24 + 2 * size + i for i in range(30)]:
            with open(path, "wb") as f:
                f.write(whole)
            self.flip(where, path)
            n = self.node(0, self.tmp.name)
            self.assertGreaterEqual(len(n.pool), 5 if where < 24 else 4, where)
            n.stop()
        old = b"".join(
            struct.pack(">I", size - 20) + whole[24 + i * size + 20 : 24 + (i + 1) * size]
            for i in range(5)
        )
        with open(path, "wb") as f:  # as it was written before this
            f.write(old)
        n = self.node(0, self.tmp.name)
        self.assertEqual(len(n.pool), 5)

    def test_a_full_disk_does_not_stop_a_start(self):
        self.node(1, self.tmp.name).stop()
        with mock.patch.object(
            node_module.files, "replace", side_effect=OSError(28, "No space left")
        ):
            n = self.node(0, self.tmp.name)
        self.assertIn("No space left", n.handle_get("/status")[1]["disk_error"])

    def test_a_damaged_losing_block_does_not_stop_the_rest(self):
        """Its payments cannot come back from it, but the block that won is
        still passed on, and what waits is still looked at again."""
        n, other = self.node(3, self.tmp.name), self.node(3)
        self.assertEqual(n.chain.tip, other.chain.tip)
        self.block(n, [self.pay(1, fee=2000)])
        lost = n.chain.tip
        n._store._cache.clear()
        self.flip(n._store.where(lost)[0] + 60)
        n.submit_tx(self.pay(2, fee=2000))
        told, n._tell_peers = [], lambda path, payload: told.append(path)
        for _ in range(2):
            n.submit_block(self.block(other))
        self.assertEqual(n.chain.tip, other.chain.tip)
        self.assertIn("/block", told)
        self.assertIn(addr(2), [s for s, _ in n.pool.keys()])


class Stopping(unittest.TestCase):
    def test_a_signal_at_any_moment_of_the_wait(self):
        """Once in some 1,600 tests a node did not stop: the signal came while the wait held the
        lock that it needed."""
        code = (
            "import random, signal, time\nfrom hashchain.commands.running import Told\nend = "
            "time.time() + 4\n"
            "while time.time() < end:\n"
            "    told = Told()\n    signal.signal(signal.SIGALRM, told.now)\n"
            "    signal.setitimer(signal.ITIMER_REAL, random.uniform(1e-6, 6e-5))\n"
            "    while not told.wait(0.00002): pass\n"
            "print('all')"
        )
        done = subprocess.run(
            [sys.executable, "-c", code], capture_output=True, text=True, timeout=60
        )
        self.assertEqual(done.stdout, "all\n", done.stderr)
        # (and the node goes by that)
        self.assertNotIn("Event", "".join(cli.cmd_node.__code__.co_names))

    def test_a_node_started_by_a_script_stops_when_told(self):
        """Found by the soak: started with `&`, a node ignored Ctrl-C."""
        for number in (signal.SIGINT, signal.SIGTERM):
            with self.subTest(number), tempfile.TemporaryDirectory() as folder:
                node = subprocess.Popen(
                    [
                        sys.executable,
                        "-m",
                        "hashchain",
                        "--network",
                        "stopping",
                        "--bits",
                        "8",
                        "--memory",
                        "0",
                        "node",
                        "--port",
                        "0",
                        "--data",
                        folder,
                    ],
                    stdout=subprocess.PIPE,
                    text=True,
                    preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_IGN),
                )
                try:
                    self.assertIn("node on http://", node.stdout.readline())
                    node.send_signal(number)
                    self.assertEqual(node.wait(30), 0)
                finally:
                    node.kill()
                    node.stdout.close()
                    node.wait()

    def test_whenever_it_is_told(self):
        """Seen on Linux, one time in three: told in the moment after it says
        that it runs, it ended where it stood."""
        for number in (signal.SIGINT, signal.SIGTERM):
            for when in ("start", "say"):
                with self.subTest(number=number, when=when):
                    old, stopped = {
                        n: signal.getsignal(n) for n in (signal.SIGINT, signal.SIGTERM)
                    }, []
                    real_start, real_stop = Node.start, Node.stop

                    def start(node, *args):
                        if when == "start":
                            os.kill(os.getpid(), number)
                        return real_start(node, *args)

                    def say(*words, **more):
                        if when == "say" and words[0].startswith("node on"):
                            os.kill(os.getpid(), number)

                    argv = [
                        "hashchain",
                        "--network",
                        "stopping",
                        "--bits",
                        "8",
                        "--memory",
                        "0",
                        "node",
                        "--port",
                        "0",
                    ]
                    try:
                        with (
                            mock.patch.object(Node, "start", start),
                            mock.patch("builtins.print", say),
                            mock.patch.object(
                                Node, "stop", lambda node: stopped.append(real_stop(node))
                            ),
                            mock.patch.object(sys, "argv", argv),
                        ):
                            cli.main()
                    finally:
                        for n, handler in old.items():
                            signal.signal(n, handler)
                    self.assertEqual(stopped, [None])


class FreeQuestions(Base):
    """4 of the review: junk that cost its sender nothing held the lock."""

    def test_junk_for_a_long_queue_is_answered_in_a_step(self):
        n = self.node(1)
        for i in range(16):
            n.submit_tx(self.pay(1, number=i, fee=2000))
        steps, real = [0], Walk.step

        def counting(walk, tx):
            steps[0] += 1
            return real(walk, tx)

        with mock.patch.object(Walk, "step", counting):
            for i in range(20):
                with self.assertRaisesRegex(Invalid, "insufficient"):
                    n.submit_tx(self.pay(1, number=15, fee=9000 + i, amount=10**12))
        self.assertLessEqual(steps[0], 16 + 20)

    def test_whoever_wastes_the_nodes_time_waits_in_the_slow_lane(self):
        n = self.node(2)
        junk = self.pay(1, fee=9000, amount=10**12)
        with mock.patch.object(node_module, "TOIL_SECONDS", 0.0):
            status, _ = n.handle_post("/tx", {"tx": junk.encode().hex()}, "10.0.0.1")
            self.assertEqual(status, 400)
            self.assertTrue(n.refused("10.0.0.1"))
            self.assertFalse(n.refused("10.0.0.2"))
            naps = []
            with mock.patch.object(node_module.time, "sleep", naps.append):
                n.handle_post("/tx", {"tx": junk.encode().hex()}, "10.0.0.1")
            self.assertEqual(len(naps), 1, "the lock was not left free for others")
            # It is slowed, not shut out: a good payment still goes in.
            status, _ = n.handle_post(
                "/tx", {"tx": self.pay(2, fee=2000).encode().hex()}, "10.0.0.1"
            )
            self.assertEqual(status, 200)

    def test_a_signed_payment_refused_is_not_checked_again(self):
        n = self.node(1)
        for i in range(3):
            n.submit_tx(self.pay(1, number=i, fee=2000))
        # It leaves nothing for the ones behind it, and does not pay for them.
        greedy = self.pay(
            1, number=0, fee=5000, amount=n.chain.account(addr(1))[0] - 5000 - PARAMS.entry_cost
        )
        checked, real = [], n._good
        n._good = lambda tx: checked.append(1) or real(tx)
        for _ in range(5):
            with self.assertRaisesRegex(Invalid, "others behind it"):
                n.submit_tx(greedy)
        self.assertEqual(len(checked), 1)

    def test_old_blocks_and_headers_are_served_without_the_lock(self):
        with (
            tempfile.TemporaryDirectory() as folder,
            mock.patch.object(store_module, "HEADERS_IN_MEMORY", 2),
        ):
            n = self.node(0, folder)
            for _ in range(12):
                self.block(n)
            n._store._cache.clear()
            free, answers = threading.Event(), []
            held = threading.Event()

            def hold():
                with n.lock:
                    held.set()
                    free.wait(20)

            holder = threading.Thread(target=hold)
            holder.start()
            held.wait()
            ask = threading.Thread(
                target=lambda: answers.append(n.handle_get(f"/block/raw/{n.chain.main[3].hex()}")),
                daemon=True,
            )
            ask.start()
            ask.join(10)
            free.set()
            holder.join()
            self.assertEqual(answers[0][0], 200)
            self.assertEqual(len(n.handle_get("/headers/from/1")[1]["headers"]), 12)
            self.assertLessEqual(len(n.chain.headers._recent), 2)
            self.assertEqual(len(n._store._cache), 0, "a stranger's reading filled the memory")
            n.stop()


if __name__ == "__main__":
    unittest.main()
