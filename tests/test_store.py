"""Blocks on disk: crashes, damage and tampering must not lose or corrupt the chain."""

import os
import random
import struct
import tempfile
import unittest
from unittest import mock

from hashchain import store as store_module
from hashchain.node import Node
from hashchain.state import State
from hashchain.store import FILE_TAG, HEAD, MARKER_LEN, SEAL_LEN

START = len(FILE_TAG) + MARKER_LEN + 32
from tests.helpers import PARAMS, Clock, extend, key, program_only

MINER = bytes([7]) * 32


def grow(node, count, payer=None):
    """Mine `count` blocks; with `payer`, each carries one payment of 5 to MINER."""
    for _ in range(count):
        txs = [payer.pay(MINER, 5, node.chain.account(payer.addr)[1])] if payer else []
        extend(node.chain, MINER, txs)


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "blocks.dat")

    def node(self):
        n = Node(PARAMS, self.tmp.name, clock=Clock())
        self.addCleanup(n.stop)
        return n

    def reopen(self, n):
        n.stop()
        return self.node()

    def test_chain_survives_restart_and_bodies_are_read_from_disk(self):
        n = self.node()
        k = key("alice")
        extend(n.chain, k.addr)
        grow(n, 3, k)
        tip, main, root = n.chain.tip, list(n.chain.main), n.chain.state().root()
        n = self.reopen(n)
        self.assertEqual((n.chain.tip, n.chain.main), (tip, main))
        self.assertEqual(n.chain.state().root(), root)
        self.assertIsNone(n._store.repaired)
        # Bodies are not held in memory beyond a small cache.
        n._store._cache.clear()
        block = n.chain.blocks[main[2]]
        self.assertEqual(block.hash, main[2])
        self.assertEqual(len(block.txs), 1)

    def test_write_cut_short_by_a_crash_is_truncated_not_built_upon(self):
        n = self.node()
        grow(n, 4)
        MAGIC = n._store.marker
        n.stop()
        good = os.path.getsize(self.path)
        for torn in (
            b"\x00",
            MAGIC[:2],
            MAGIC + b"\x00\x00",
            MAGIC + struct.pack(">I", 500) + b"partial block",
        ):
            with open(self.path, "ab") as f:
                f.write(torn)  # the crash: a record without its end
            n = self.node()
            self.assertEqual(n.chain.height, 4)
            self.assertEqual(n._store.repaired, "truncated")
            self.assertEqual(os.path.getsize(self.path), good)
            grow(n, 2)  # keep working after the repair
            n = self.reopen(n)  # and the later blocks are all still there
            self.assertEqual(n.chain.height, 6)
            self.assertIsNone(n._store.repaired)
            n.stop()
            with open(self.path, "r+b") as f:
                f.truncate(good)  # back to four blocks for the next case

    def test_absurd_length_field_is_treated_as_the_end(self):
        n = self.node()
        grow(n, 3)
        MAGIC = n._store.marker
        n.stop()
        with open(self.path, "ab") as f:
            f.write(MAGIC + struct.pack(">I", 2**31) + b"x" * 100)
        n = self.node()
        self.assertEqual(n.chain.height, 3)
        grow(n, 1)
        self.assertEqual(self.reopen(n).chain.height, 4)

    def test_damaged_record_in_the_middle_is_skipped_and_nothing_is_deleted(self):
        n = self.node()
        grow(n, 6)
        main = list(n.chain.main)
        offset, size = n._store.where(main[3])
        n.stop()
        before = os.path.getsize(self.path)
        with open(self.path, "r+b") as f:
            f.seek(offset + size - 3)
            f.write(b"\xff")  # disk damage inside block 3
        n = self.node()
        # Block 3 no longer validates, so blocks 4 to 6 have no parent.
        self.assertEqual(n.chain.height, 2)
        self.assertEqual(n._store.skipped, 4)  # block 3 (unreadable) and 4 to 6 (no parent)
        self.assertEqual(os.path.getsize(self.path), before)  # nothing was thrown away
        grow(n, 3)
        n = self.reopen(n)
        self.assertEqual(n.chain.height, 5)

    def test_damaged_length_field_does_not_hide_later_blocks(self):
        """One bad length must cost one block, not every block after it."""
        n = self.node()
        grow(n, 8)
        main = list(n.chain.main)
        offset, _ = n._store.where(main[3])
        n.stop()
        before = os.path.getsize(self.path)
        with open(self.path, "r+b") as f:
            f.seek(offset - 4)
            f.write(struct.pack(">I", 7))  # block 3's length now says 7 bytes
        n = self.node()
        self.assertEqual(n.chain.height, 2)  # 3 is unreadable; 4 to 8 wait for it
        self.assertEqual(n._store.skipped, 6)  # ...but were all found and kept
        self.assertEqual(os.path.getsize(self.path), before)
        self.assertIsNone(n._store.repaired)

    def test_junk_written_into_the_middle_does_not_hide_later_blocks(self):
        n = self.node()
        grow(n, 3)
        MAGIC = n._store.marker
        n.stop()
        with open(self.path, "rb") as f:
            good = f.read()[START:]
        with open(self.path, "ab") as f:
            f.write(MAGIC + struct.pack(">I", 2304) + b"partial")
        # Append the three real records again after the junk, as a node
        # that kept running would have appended later blocks.
        with open(self.path, "ab") as f:
            f.write(good)
        n = self.node()
        self.assertEqual(n.chain.height, 3)
        grow(n, 2)
        self.assertEqual(self.reopen(n).chain.height, 5)

    def test_payment_carrying_a_planted_record_cannot_confuse_a_crash_repair(self):
        """Found by review: transactions are written by strangers. With a
        fixed marker, a payment could carry bytes shaped like a record, and
        a crash while writing its block then left a stub that hid later
        blocks. The marker is now random per file, so it cannot be planted;
        here the attacker is even GIVEN the marker of another node's file."""
        from hashchain.chain import Block

        other_dir = tempfile.TemporaryDirectory()
        self.addCleanup(other_dir.cleanup)
        other = Node(PARAMS, other_dir.name, clock=Clock())
        other.stop()
        self.assertNotEqual(other._store.marker, self.node()._store.marker)
        n = self.node() if False else None
        n = Node(PARAMS, self.tmp.name + "/second", clock=Clock())
        self.addCleanup(n.stop)
        path = os.path.join(self.tmp.name, "second", "blocks.dat")
        k = key("alice")
        extend(n.chain, k.addr)
        # A decodable empty "block" behind a guessed marker, inside the outputs.
        fake = Block(n.chain.genesis.header, ()).encode()
        planted = (other._store.marker + struct.pack(">I", len(fake)) + fake).ljust(40 * 8, b"\x01")
        outputs = [(planted[i : i + 32].ljust(32, b"\x01"), 5) for i in range(0, 320, 40)]
        block = extend(n.chain, MINER, [k.pay_many(outputs, 0)])
        grow(n, 2)
        offset, size = n._store.where(block.hash)
        n.stop()
        for cut in (offset + size // 2, offset + size - 1, offset + 3):
            with open(path, "rb") as f:
                whole = f.read()
            with open(path, "wb") as f:
                f.write(whole[:cut])  # the crash, mid-way through that block
            again = Node(PARAMS, self.tmp.name + "/second", clock=Clock())
            self.assertEqual(again.chain.height, 1)
            self.assertEqual(os.path.getsize(path), offset - HEAD)  # trimmed to the record's start
            for _ in range(12):
                extend(again.chain, MINER)
            again.stop()
            again = Node(PARAMS, self.tmp.name + "/second", clock=Clock())
            self.assertEqual((again.chain.height, again._store.skipped), (13, 0))
            again.stop()
            with open(path, "wb") as f:
                f.write(whole)

    def test_failed_write_does_not_misplace_later_blocks(self):
        """Found by review: one failed fsync left every later block indexed
        at the wrong place."""
        from unittest import mock

        n = self.node()
        grow(n, 2)
        with mock.patch("os.fsync", side_effect=OSError(28, "No space left on device")):
            with self.assertRaises(OSError):
                grow(n, 1)
        self.assertEqual(n.chain.height, 2)  # the block was not accepted
        grow(n, 20)
        n._store._cache.clear()
        for h in n.chain.main[1:]:
            self.assertEqual(n.chain.blocks[h].hash, h)
        n.chain._recent.clear()
        self.assertEqual(n.chain.state().root(), n.chain.headers[n.chain.tip].state_root)
        self.assertEqual(self.reopen(n).chain.height, 22)

    def test_unknown_file_format_is_refused_not_overwritten(self):
        os.makedirs(self.tmp.name, exist_ok=True)
        with open(self.path, "wb") as f:
            f.write(b"some other program's data, forty bytes long....")
        with self.assertRaisesRegex(RuntimeError, "unknown format"):
            Node(PARAMS, self.tmp.name, clock=Clock())
        with open(self.path, "rb") as f:
            self.assertTrue(f.read().startswith(b"some other program"))

    def test_restart_with_the_wrong_network_settings_erases_nothing(self):
        """Found by the third review: with different settings every stored
        block was unreadable, the whole file looked like a cut-short tail,
        and it was trimmed to nothing. (This had reopened C33.)"""
        from hashchain.chain import Params

        n = self.node()
        grow(n, 5)
        tip = n.chain.tip
        n.stop()
        size = os.path.getsize(self.path)
        for wrong in (
            Params(name="test", difficulty_bits=4, max_txs=3),
            Params(name="other", difficulty_bits=4),
            Params(name="test", difficulty_bits=5),
        ):
            with self.assertRaisesRegex(RuntimeError, "different network"):
                Node(wrong, self.tmp.name, clock=Clock())
            self.assertEqual(os.path.getsize(self.path), size)
        n = self.node()
        self.assertEqual((n.chain.height, n.chain.tip), (5, tip))

    def test_whole_records_that_cannot_be_read_are_never_trimmed(self):
        # Even if the settings check were bypassed: every record unreadable,
        # and still nothing is cut from the file.
        from hashchain.store import DiskBlocks

        n = self.node()
        grow(n, 5)
        n.stop()
        size = os.path.getsize(self.path)

        def unreadable(raw):
            raise ValueError("cannot decode with these settings")

        store = DiskBlocks(self.path, unreadable, network_id=PARAMS.chain_id)
        self.assertEqual(store.load(lambda block, sealed: True), 0)
        store.close()
        self.assertEqual((store.skipped, store.repaired), (5, None))
        self.assertEqual(os.path.getsize(self.path), size)
        self.assertEqual(self.node().chain.height, 5)

    def test_duplicate_records_do_not_accumulate(self):
        n = self.node()
        grow(n, 3)
        n.stop()
        with open(self.path, "rb") as f:
            data = f.read()
        with open(self.path, "ab") as f:
            f.write(data[START:])  # every block stored twice
        for _ in range(3):
            n = self.node()
            self.assertEqual(n.chain.height, 3)
            self.assertEqual(n._store.skipped, 0)  # a second copy is not a fault
            n.stop()
        self.assertEqual(os.path.getsize(self.path), 2 * len(data) - START)

    def test_block_stored_before_its_parent_is_still_loaded(self):
        n = self.node()
        grow(n, 4)
        n.stop()
        with open(self.path, "rb") as f:
            data = f.read()
        records, position = [], START
        while position < len(data):
            size = struct.unpack(">I", data[position + MARKER_LEN : position + HEAD])[0]
            records.append(data[position : position + HEAD + size + SEAL_LEN])
            position += HEAD + size + SEAL_LEN
        with open(self.path, "wb") as f:
            f.write(data[:START] + b"".join(reversed(records)))
        n = self.node()
        self.assertEqual((n.chain.height, n._store.skipped), (4, 0))

    def test_restart_with_the_clock_behind_does_not_erase_the_chain(self):
        # A machine that boots before its clock is set sees every stored
        # block as dated in the future. Nothing may be deleted for that.
        n = self.node()
        grow(n, 6)
        tip = n.chain.tip
        n.stop()
        size = os.path.getsize(self.path)
        broken = Node(PARAMS, self.tmp.name, clock=lambda: 10)
        self.assertEqual((broken.chain.height, broken._store.skipped), (0, 6))
        broken.stop()
        self.assertEqual(os.path.getsize(self.path), size)
        n = self.node()
        self.assertEqual((n.chain.height, n.chain.tip), (6, tip))

    def test_a_power_cut_while_many_blocks_are_fetched(self):
        """Far behind the tip, blocks reach the disk many at a time. Whatever
        part of those a power cut takes, the node starts, has all that was
        made sure of, and gets the rest again."""
        from unittest import mock
        from hashchain import files, store

        far, k = Node(PARAMS, clock=Clock()), key("alice")
        self.addCleanup(far.stop)
        extend(far.chain, k.addr)
        grow(far, 40, k)
        real, sure, state = files.to_disk, [], {}
        folder = os.path.join(self.tmp.name, "cut")
        n = Node(PARAMS, folder, clock=Clock(2_000_000))
        path = os.path.join(folder, "blocks.dat")

        def noted(fd):
            real(fd)
            if os.fstat(fd).st_ino == os.stat(path).st_ino:
                sure.append(os.fstat(fd).st_size)

        with (
            mock.patch.object(files, "to_disk", noted),
            mock.patch.object(store, "LOOSE_BYTES", 40_000),
        ):
            for at, h in enumerate(far.chain.main[1:], 1):
                n.submit_block(far.chain.blocks[h], relay=False, earned=True, loose=True)
                with open(path, "rb") as f:
                    state[at] = f.read(), sure[-1]
        n.stop()
        self.assertLess(len(sure), 30)
        self.assertGreater(max(len(data) - safe for data, safe in state.values()), 20_000)
        self.assertEqual(state[1][1], len(state[1][0]))  # the first never waits
        rng = random.Random(5)
        for trial in range(21):
            at = rng.randrange(1, 41)
            data, safe = bytearray(state[at][0]), state[at][1]
            kind = trial % 3
            if kind == 0:  # the file ends early
                del data[rng.randrange(safe, len(data) + 1) :]
            for start in range(safe - safe % 512, len(data), 512):  # some sectors never came
                if kind == 1 or kind == 2 and rng.random() < 0.3:
                    for i in range(max(start, safe), min(start + 512, len(data))):
                        data[i] = 0
            with open(path, "wb") as f:
                f.write(data)
            n = Node(PARAMS, folder, clock=Clock(2_000_000))
            had = sum(end <= safe for end in self.ends(far, state))
            self.assertGreaterEqual(n.chain.height, had, trial)
            for h in far.chain.main[1:]:
                n.submit_block(far.chain.blocks[h], relay=False, earned=True)
            self.assertEqual(n.chain.tip, far.chain.tip)
            n.stop()
            n = Node(PARAMS, folder, clock=Clock(2_000_000))
            self.assertEqual((n.chain.tip, n._store.repaired), (far.chain.tip, None), trial)
            n.stop()

    def batch(self, blocks=30):
        far, k = Node(PARAMS, clock=Clock()), key("alice")
        self.addCleanup(far.stop)
        extend(far.chain, k.addr)
        grow(far, blocks - 1, k)
        folder = os.path.join(self.tmp.name, "batch")
        return far, folder, Node(PARAMS, folder, clock=Clock(2_000_000))

    def test_a_disk_that_takes_nothing_is_reported_until_it_does(self):
        far, _, n = self.batch(6)
        self.addCleanup(n.stop)
        url = f"http://127.0.0.1:{far.start()}"
        real = os.pwrite
        with mock.patch.object(os, "pwrite", side_effect=OSError(28, "No space left on device")):
            for _ in range(3):
                n._sync_round(url)
                self.assertIn("No space", n.last_disk_error or "")
            n._rests.clear()
        self.assertIs(os.pwrite, real)
        n._sync_round(url)
        self.assertEqual((n.chain.tip, n.last_disk_error), (far.chain.tip, None))

    def test_what_a_failed_flush_held_is_written_again(self):
        """A disk that reports an error once, forgets what it could not
        write, and says that all is well from then on."""
        from hashchain import files

        far, folder, n = self.batch()
        path, real, write = os.path.join(folder, "blocks.dat"), files.to_disk, os.pwrite
        ino, sure, dirty, fail = os.stat(path).st_ino, bytearray(), [], []

        def pwrite(fd, data, at):
            if os.fstat(fd).st_ino == ino:
                dirty.append((at, bytes(data)))
            return write(fd, data, at)

        def to_disk(fd):
            real(fd)
            if os.fstat(fd).st_ino == ino:
                held, dirty[:] = list(dirty), []
                if fail:
                    fail.clear()
                    raise OSError(5, "Input/output error")
                for at, data in held:
                    sure.extend(bytes(max(0, at + len(data) - len(sure))))
                    sure[at : at + len(data)] = data

        with open(path, "rb") as f:
            sure.extend(f.read())
        with mock.patch.object(files, "to_disk", to_disk), mock.patch.object(os, "pwrite", pwrite):
            for at, h in enumerate(far.chain.main[1:], 1):
                if at == 20:
                    fail.append(1)
                    with self.assertRaises(OSError):
                        n._store.settle()
                    self.assertTrue(n._store.unsettled)
                n.submit_block(far.chain.blocks[h], relay=False, earned=True, loose=at < 29)
        n.stop()
        with open(path, "wb") as f:  # the power is cut
            f.write(sure)
        n = Node(PARAMS, folder, clock=Clock(2_000_000))
        self.addCleanup(n.stop)
        self.assertEqual((n.chain.tip, n._store.skipped), (far.chain.tip, 0))

    def test_a_payment_is_in_the_pool_or_in_a_block_that_is_stored(self):
        from hashchain import files

        far, folder, n = self.batch(3)
        self.addCleanup(n.stop)
        for h in far.chain.main[1:]:
            n.submit_block(far.chain.blocks[h], relay=False)
        tx = key("alice").pay(key("bob").addr, 5, far.chain.account(key("alice").addr)[1])
        n.submit_tx(tx)
        extend(far.chain, bytes(32), [tx])
        real, seen = files.replace, []

        def replace(path, data):
            if path.endswith("pool.dat"):
                seen.append((len(n.pool), n._store.unsettled))
            real(path, data)

        with mock.patch.object(files, "replace", replace):
            n.submit_block(far.chain.blocks[far.chain.tip], relay=False, earned=True, loose=True)
        # out of the pool's file only once its block is on the disk
        self.assertEqual(seen, [(0, False)])

    def test_the_first_readable_block_of_a_file_never_waits(self):
        far, folder, n = self.batch(8)
        real = os.pwrite

        def short(fd, data, at):
            return real(fd, data[:200], at)

        blocks = [far.chain.blocks[h] for h in far.chain.main[1:]]
        with mock.patch.object(os, "pwrite", short), self.assertRaises(OSError):
            n.submit_block(blocks[0], relay=False)
        self.assertTrue(n.submit_block(blocks[0], relay=False, earned=True, loose=True))
        self.assertFalse(n._store.unsettled)
        self.assertTrue(n.submit_block(blocks[1], relay=False, earned=True, loose=True))
        self.assertTrue(n._store.unsettled)
        size = os.path.getsize(os.path.join(folder, "blocks.dat"))
        n.stop()
        self.assertGreater(size, 200)

    @staticmethod
    def ends(far, state):
        """Where each block ends in the file."""
        return [len(state[at][0]) for at in state]

    def test_node_refuses_to_start_when_it_cannot_check_signatures(self):
        from unittest import mock
        from hashchain import sig

        n = self.node()
        k = key("alice")
        extend(n.chain, k.addr)
        grow(n, 3, k)
        n.stop()
        size = os.path.getsize(self.path)
        with mock.patch.object(sig, "_run", side_effect=OSError("no openssl")), program_only():
            with self.assertRaisesRegex(RuntimeError, "cannot check signatures"):
                Node(PARAMS, self.tmp.name, clock=Clock())
        with mock.patch.object(sig, "verify", return_value=False):
            with self.assertRaisesRegex(RuntimeError, "cannot check signatures"):
                Node(PARAMS, self.tmp.name, clock=Clock())
        self.assertEqual(os.path.getsize(self.path), size)
        self.assertEqual(self.node().chain.height, 4)

    def test_stored_block_with_a_bad_signature_is_refused_on_restart(self):
        n = self.node()
        k = key("alice")
        extend(n.chain, k.addr)
        block = extend(n.chain, MINER, [k.pay(MINER, 5, 0)])
        offset, size = n._store.where(block.hash)
        raw = block.encode()
        n.stop()
        # Someone with access to the disk flips a bit inside the signature.
        position = raw.index(block.txs[0].sig) + 100
        with open(self.path, "r+b") as f:
            f.seek(offset + position)
            f.write(bytes([raw[position] ^ 1]))
        n = self.node()
        self.assertEqual(n.chain.height, 1)
        self.assertEqual(n.chain.account(MINER), (0, 0))
        self.assertEqual(n._store.skipped, 1)

    def test_file_swapped_underneath_a_running_node_is_noticed(self):
        n = self.node()
        grow(n, 3)
        target = n.chain.main[1]
        offset, _ = n._store.where(target)
        n._store._cache.clear()
        with open(self.path, "r+b") as f:
            f.seek(offset + 40)
            f.write(b"\xaa\xbb")
        with self.assertRaises(Exception):
            n.chain.blocks[target]

    def test_old_headers_are_read_from_disk(self):
        """All of them in memory took 4 GB for each year of blocks."""
        with mock.patch.object(store_module, "HEADERS_IN_MEMORY", 3):
            n = self.node()
            grow(n, 12)
            want = [n.chain.blocks[h].header for h in n.chain.main]
            for again in range(2):
                self.assertLessEqual(len(n.chain.headers._recent), 3)
                self.assertEqual([n.chain.headers[h] for h in n.chain.main], want)
                self.assertEqual(len(n.chain.headers), 13)
                self.assertNotIn(bytes(32), n.chain.headers)
                self.assertIsNone(n.chain.headers.get(bytes(32)))
                with self.assertRaises(KeyError):
                    n.chain.headers[bytes(32)]
                _, reply = n.handle_get("/headers/from/0")
                self.assertEqual(reply["headers"], [h.encode().hex() for h in want])
                n = self.reopen(n)
            offset, _ = n._store.where(n.chain.main[2])  # damaged while the node runs
            with open(self.path, "r+b") as f:
                f.seek(offset + 50)
                f.write(b"\xff\xff")
            n.chain.headers._recent.clear()
            with self.assertRaisesRegex(OSError, "damaged on disk"):
                n.chain.headers[n.chain.main[2]]
            grow(n, 1)  # and the rest goes on
            self.assertEqual(n.chain.height, 13)
            n.stop()

    def test_old_state_is_rebuilt_from_disk_bodies(self):
        n = self.node()
        k = key("alice")
        extend(n.chain, k.addr)
        grow(n, 5, k)
        old = n.chain.main[3]
        want = n.chain.state(old).root()
        n.chain._recent.clear()
        n._store._cache.clear()
        self.assertEqual(n.chain.state(old).root(), want)
        self.assertEqual(want, n.chain.headers[old].state_root)
        self.assertIsInstance(n.chain.state(old), State)


class FastRestart(unittest.TestCase):
    """A restart re-checks everything about a stored block except the
    signatures this node already verified. The attacker edits the file."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "blocks.dat")
        self.k = key("alice")
        n = self.node()
        extend(n.chain, self.k.addr)
        grow(n, 4, self.k)
        self.tip, self.height = n.chain.tip, n.chain.height
        self.index = {h: n._store.where(h) for h in n._store._index}
        self.main = list(n.chain.main)
        self.blocks = {h: n.chain.blocks[h] for h in self.main[1:]}
        n.stop()

    def node(self, **kwargs):
        n = Node(PARAMS, self.tmp.name, clock=Clock(), **kwargs)
        self.addCleanup(n.stop)
        return n

    def patch(self, offset, data):
        with open(self.path, "r+b") as f:
            f.seek(offset)
            f.write(data)

    def test_sealed_blocks_are_not_verified_again_and_the_chain_is_the_same(self):
        from unittest import mock
        from hashchain import sig

        with mock.patch.object(sig, "verify", side_effect=AssertionError("verified again")):
            with mock.patch.object(Node, "_self_test"):
                n = self.node()
        self.assertEqual((n.chain.tip, n.chain.height, n.rechecked), (self.tip, self.height, 0))
        self.assertEqual(n.chain.state().root(), n.chain.headers[self.tip].state_root)

    def test_full_check_verifies_every_signature(self):
        from unittest import mock
        from hashchain import sig

        calls, real = [0], sig.verify

        def counting(*args):
            calls[0] += 1
            return real(*args)

        sig._verified.clear()
        with mock.patch.object(sig, "verify", counting):
            n = self.node(full_check=True)
        self.assertEqual((n.chain.tip, n.rechecked), (self.tip, 5))
        self.assertGreaterEqual(calls[0], 4)

    def test_flipped_bit_in_a_sealed_signature_is_still_caught(self):
        # The seal no longer matches, so the block gets the full check, and
        # even without that the header's roots would not match.
        block = self.blocks[self.main[3]]
        offset, size = self.index[block.hash]
        position = block.encode().index(block.txs[0].sig) + 200
        self.patch(offset + position, bytes([block.encode()[position] ^ 1]))
        n = self.node()
        self.assertEqual(n.chain.height, 2)
        self.assertEqual(n.chain.account(self.k.addr)[1], 1)  # only the first payment stands

    def test_even_resealed_with_the_secret_a_changed_signature_is_refused(self):
        # Suppose the attacker has read the file's secret and re-seals the
        # record after changing a signature in it. Signatures are then not
        # verified, but the header's root no longer matches them.
        from hashchain.store import DiskBlocks

        block = self.blocks[self.main[3]]
        offset, size = self.index[block.hash]
        raw = bytearray(block.encode())
        raw[raw.index(block.txs[0].sig) + 200] ^= 1
        store = DiskBlocks(self.path, None, network_id=PARAMS.chain_id)
        store._load_seal_key()  # the attacker has read the key file too
        self.patch(offset, bytes(raw) + store._seal(bytes(raw)))
        n = self.node()
        self.assertEqual((n.chain.height, n.rechecked), (2, 0))
        self.assertEqual(n._store.skipped, 3)

    def test_seal_copied_from_another_record_is_no_seal(self):
        from unittest import mock
        from hashchain import sig

        first, second = (self.index[self.main[i]] for i in (2, 3))
        with open(self.path, "rb") as f:
            f.seek(first[0] + first[1])
            seal = f.read(SEAL_LEN)
        self.patch(second[0] + second[1], seal)
        sig._verified.clear()
        calls, real = [0], sig.verify

        def counting(*args):
            calls[0] += 1
            return real(*args)

        with mock.patch.object(sig, "verify", counting):
            n = self.node()
        self.assertEqual((n.chain.tip, n.rechecked), (self.tip, 1))  # valid, so kept, but checked
        self.assertEqual(calls[0], 2)  # that block's one signature, and the start-up self-check

    def test_record_forged_without_the_files_secret_gets_the_full_check(self):
        """The attacker can write to the file but has not read its secret:
        they append a block with proof-of-work and a made-up signature,
        with a guessed seal."""
        from dataclasses import replace
        from hashchain.chain import Chain, mine, witness_commitment

        chain = Chain(PARAMS, Clock())
        for h in self.main[1:]:
            chain.add_block(self.blocks[h], signatures_checked=True)
        theft = replace(self.k.pay(bytes([0x66]) * 32, 40_000_000, 4), sig=bytes(7856))
        honest = chain.build_block(MINER, [])
        state = chain.state().copy()
        from hashchain.chain import _apply_block

        forged = replace(honest, txs=(theft,))
        _apply_block(state, forged, PARAMS, check_sig=False)
        from hashchain.chain import tx_root

        forged = mine(
            replace(
                forged,
                header=replace(
                    forged.header,
                    tx_root=tx_root(forged.txs),
                    wit_root=witness_commitment(forged),
                    state_root=state.root(),
                ),
            ),
            0,
            10**7,
        )
        raw = forged.encode()
        with open(self.path, "rb") as f:
            marker = f.read(len(FILE_TAG) + MARKER_LEN)[len(FILE_TAG) :]
        with open(self.path, "ab") as f:
            f.write(marker + struct.pack(">I", len(raw)) + raw + bytes(SEAL_LEN))
        n = self.node()
        self.assertEqual((n.chain.tip, n.chain.height), (self.tip, self.height))
        self.assertEqual(n.chain.account(bytes([0x66]) * 32), (0, 0))
        self.assertEqual(n._store.skipped, 1)

    def test_sealed_block_still_faces_every_other_rule(self):
        # Seal intact, signatures skipped: a clock set before the blocks
        # were made still refuses them (and deletes nothing).
        size = os.path.getsize(self.path)
        n = Node(PARAMS, self.tmp.name, clock=lambda: 10)
        self.addCleanup(n.stop)
        self.assertEqual((n.chain.height, n._store.skipped), (0, 5))
        self.assertEqual(os.path.getsize(self.path), size)

    def test_block_file_from_elsewhere_gets_the_full_check_then_is_sealed(self):
        """Found by the fourth review: the seal's key used to sit inside the
        block file, so a file from someone else (a download, a backup)
        arrived already "sealed", false signatures and all. The key is now
        in its own file; a block file without it proves nothing."""
        from dataclasses import replace
        from unittest import mock
        from hashchain import sig
        from hashchain.chain import Chain, _apply_block, mine, tx_root, witness_commitment
        from hashchain.store import DiskBlocks

        # The publisher of the file adds a block that takes alice's coins
        # with a made-up signature, sealed with THEIR key.
        chain = Chain(PARAMS, Clock())
        for h in self.main[1:]:
            chain.add_block(self.blocks[h], signatures_checked=True)
        theft = replace(self.k.pay(bytes([0x66]) * 32, 40_000_000, 4), sig=bytes(7856))
        forged = replace(chain.build_block(MINER, []), txs=(theft,))
        state = chain.state().copy()
        _apply_block(state, forged, PARAMS, check_sig=False)
        forged = mine(
            replace(
                forged,
                header=replace(
                    forged.header,
                    tx_root=tx_root(forged.txs),
                    wit_root=witness_commitment(forged),
                    state_root=state.root(),
                ),
            ),
            0,
            10**7,
        )
        publisher = DiskBlocks(self.path, None, network_id=PARAMS.chain_id)
        publisher._load_seal_key()
        raw = forged.encode()
        with open(self.path, "rb") as f:
            marker = f.read(len(FILE_TAG) + MARKER_LEN)[len(FILE_TAG) :]
        with open(self.path, "ab") as f:
            f.write(marker + struct.pack(">I", len(raw)) + raw + publisher._seal(raw))
        # The victim receives blocks.dat alone and starts a node on it.
        victim_dir = tempfile.TemporaryDirectory()
        self.addCleanup(victim_dir.cleanup)
        with (
            open(self.path, "rb") as src,
            open(os.path.join(victim_dir.name, "blocks.dat"), "wb") as dst,
        ):
            dst.write(src.read())
        sig._verified.clear()
        victim = Node(PARAMS, victim_dir.name, clock=Clock())
        self.assertEqual((victim.chain.tip, victim.chain.height), (self.tip, self.height))
        self.assertEqual(victim.chain.account(bytes([0x66]) * 32), (0, 0))
        self.assertGreaterEqual(victim.rechecked, 6)  # all six, the forged one included
        self.assertEqual(victim._store.sealed_now, 5)  # only the five that passed
        victim.stop()
        # Having checked the honest blocks in full, it sealed them itself:
        # the next start is quick, and the forged block is still refused.
        with (
            mock.patch.object(sig, "verify", side_effect=AssertionError("verified again")),
            mock.patch.object(Node, "_self_test"),
        ):
            again = Node(PARAMS, victim_dir.name, clock=Clock())
        self.addCleanup(again.stop)
        self.assertEqual((again.chain.tip, again._store.skipped), (self.tip, 1))

    def test_key_and_block_files_are_private_to_the_owner(self):
        for name in ("blocks.dat", "blocks.dat.sealkey"):
            mode = os.stat(os.path.join(self.tmp.name, name)).st_mode & 0o777
            self.assertEqual(mode, 0o600, name)
        with open(self.path, "rb") as f:
            data = f.read()
        with open(self.path + ".sealkey", "rb") as f:
            self.assertNotIn(f.read(), data)  # the key is nowhere in the block file

    def test_damaged_seal_key_stops_the_node_and_deletes_nothing(self):
        size = os.path.getsize(self.path)
        with open(self.path + ".sealkey", "wb") as f:
            f.write(b"short")
        with self.assertRaisesRegex(RuntimeError, "seal key"):
            Node(PARAMS, self.tmp.name, clock=Clock())
        self.assertEqual(os.path.getsize(self.path), size)

    def test_damage_to_the_files_own_marker_erases_nothing(self):
        """Found by the fourth review: one flipped bit in the header's copy
        of the marker made every record invisible, the whole file looked
        like a cut-short write, and it was trimmed to the header."""
        size = os.path.getsize(self.path)
        with open(self.path, "r+b") as f:
            f.seek(len(FILE_TAG) + 3)
            byte = f.read(1)
            f.seek(len(FILE_TAG) + 3)
            f.write(bytes([byte[0] ^ 1]))
        os.unlink(self.path + ".start")  # (with the second copy it mends itself)
        with self.assertRaisesRegex(RuntimeError, "nothing was deleted"):
            Node(PARAMS, self.tmp.name, clock=Clock())
        self.assertEqual(os.path.getsize(self.path), size)
        with open(self.path, "r+b") as f:  # the operator repairs the byte
            f.seek(len(FILE_TAG) + 3)
            f.write(byte)
        self.assertEqual(self.node().chain.height, self.height)

    def test_crash_while_writing_the_very_first_block_still_starts(self):
        """Found by the fifth review: the rule against erasing a chain also
        refused to start after the most ordinary crash of all."""
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = os.path.join(folder.name, "blocks.dat")
        n = Node(PARAMS, folder.name, clock=Clock())
        extend(n.chain, MINER)
        n.stop()
        with open(path, "rb") as f:
            whole = f.read()
        record = len(whole) - START
        for keep in (record - 1, record - SEAL_LEN, 80, HEAD, HEAD - 1, MARKER_LEN, 5, 1):
            with open(path, "wb") as f:
                f.write(whole[: START + keep])
            again = Node(PARAMS, folder.name, clock=Clock())
            self.assertEqual(again.chain.height, 0, keep)
            self.assertEqual(os.path.getsize(path), START, keep)
            extend(again.chain, MINER)
            extend(again.chain, MINER)
            again.stop()
            third = Node(PARAMS, folder.name, clock=Clock())
            self.assertEqual((third.chain.height, third._store.skipped), (2, 0), keep)
            third.stop()

    def test_empty_or_loosely_guarded_seal_key_file(self):
        key_path = self.path + ".sealkey"
        with open(key_path, "wb"):
            pass  # a crash left it empty
        os.chmod(key_path, 0o644)
        n = self.node()
        self.assertEqual((n.chain.height, n.rechecked), (self.height, 5))  # full check, new key
        self.assertEqual(os.path.getsize(key_path), 32)
        self.assertEqual(os.stat(key_path).st_mode & 0o777, 0o600)
        n.stop()
        os.chmod(key_path, 0o644)  # someone loosens it
        n = self.node()
        self.assertEqual(n.rechecked, 0)
        self.assertEqual(os.stat(key_path).st_mode & 0o777, 0o600)
        n.stop()
        os.unlink(key_path)
        os.symlink(self.path, key_path)  # and a link is refused in plain words
        with self.assertRaisesRegex(RuntimeError, "link"):
            Node(PARAMS, self.tmp.name, clock=Clock())

    def test_second_copy_found_on_the_retry_pass_is_not_reported_as_damage(self):
        with open(self.path, "rb") as f:
            data = f.read()
        records, position = [], START
        while position < len(data):
            size = struct.unpack(">I", data[position + MARKER_LEN : position + HEAD])[0]
            records.append(data[position : position + HEAD + size + SEAL_LEN])
            position += HEAD + size + SEAL_LEN
        # Children before parents, and one block twice.
        with open(self.path, "wb") as f:
            f.write(data[:START] + b"".join(reversed(records)) + records[2] + records[4])
        for _ in range(2):
            n = self.node()
            self.assertEqual((n.chain.height, n._store.skipped), (self.height, 0))
            n.stop()

    def test_never_trims_more_than_one_record(self):
        from hashchain.store import MAX_TRIM

        with open(self.path, "ab") as f:
            f.write(b"\x00" * (MAX_TRIM + 10))
        size = os.path.getsize(self.path)
        with self.assertRaisesRegex(RuntimeError, "nothing was deleted"):
            Node(PARAMS, self.tmp.name, clock=Clock())
        self.assertEqual(os.path.getsize(self.path), size)


if __name__ == "__main__":
    unittest.main()
