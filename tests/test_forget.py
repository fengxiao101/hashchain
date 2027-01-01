"""Forgetting old signatures (`--keep-signatures`): the chain stays the same
whatever happens on the way, and a block without signatures is believed by
nobody but the node that checked them."""

import os
import random
import shutil
import tempfile
import threading
import time
import unittest
from dataclasses import replace
from unittest import mock

from hashchain import chain as chain_module
from hashchain import files, sig, store
from hashchain import node as node_module
from hashchain.chain import Block, Invalid, Params, Tx, address, mine
from hashchain.node import Node
from hashchain.wallet import Nodes
from tests.helpers import Clock
from tests.test_always import fake_sig, fast_signatures

P = Params(name="forget", difficulty_bits=4, block_seconds=10)


def pay(who, number, fee=2000):
    pub = who.to_bytes(32, "big")
    tx = Tx(P.chain_id, 1, pub, number, fee, ((address(1, bytes(32)), 5),), b"")
    return replace(tx, sig=fake_sig(1, pub, tx.signing_message()))


class Forget(unittest.TestCase):
    KEEP = 12

    def setUp(self):
        fast_signatures(self)
        for where, name, value in (
            (node_module, "KEEP_LEAST", 5),
            (node_module, "PIECE_BYTES", 40_000),
            (store, "ROOM_LEFT", 0),
        ):
            patch = mock.patch.object(where, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.clock = Clock()

    def node(self, folder="a", keep=KEEP, **more):
        n = Node(
            P, os.path.join(self.tmp.name, folder), clock=self.clock, keep_signatures=keep, **more
        )
        self.addCleanup(n.stop)
        return n

    def grow(self, n, blocks=40, payers=3):
        for i in range(blocks):
            who = 2 + i % payers
            txs = []
            for w in range(2, 2 + payers):
                coin, number = n.chain.account(address(1, w.to_bytes(32, "big")))
                if coin > 10**4:
                    txs.append(pay(w, number))
            n.submit_block(
                mine(n.chain.build_block(address(1, who.to_bytes(32, "big")), txs), 0, 10**7),
                relay=False,
            )

    def names(self, folder="a"):
        return sorted(
            f for f in os.listdir(os.path.join(self.tmp.name, folder)) if f.startswith("blocks")
        )

    def size(self, folder="a"):
        where = os.path.join(self.tmp.name, folder)
        return sum(os.path.getsize(os.path.join(where, f)) for f in self.names(folder))

    def same(self, n, tip, root):
        self.assertEqual((n.chain.tip, n.chain.state().root()), (tip, root))

    def test_the_same_chain_in_little_room(self):
        n = self.node()
        self.grow(n)
        tip, root, before = n.chain.tip, n.chain.state().root(), self.size()
        whole = [n.chain.blocks[h] for h in n.chain.main]
        saved = n.forget_signatures()
        self.assertGreater(saved, before / 2)
        self.assertEqual(self.size(), before - saved)
        self.assertEqual(n.forget_signatures(), 0)
        for again in range(3):
            self.same(n, tip, root)
            gone = 0
            for height, was in enumerate(whole[1:], 1):
                block = n.chain.blocks[was.hash]
                self.assertEqual([t.txid for t in block.txs], [t.txid for t in was.txs])
                self.assertEqual(n._store.slim(was.hash), was.slim())
                self.assertEqual(n.chain.headers[was.hash], was.header)
                if block.forgotten:
                    gone += 1
                    self.assertLessEqual(height, n.chain.height - self.KEEP)
                    self.assertIsNone(n._store.raw(was.hash))
                else:
                    self.assertEqual(n._store.raw(was.hash), was.encode())
                n._store._cache.clear()
            self.assertGreater(gone, 15)
            self.assertEqual(n._store.skipped, 0)
            n.stop()
            n = self.node(full_check=again == 1)
            self.assertEqual(bool(n.unchecked), again == 1)
        self.grow(n, 30)  # it goes on, and forgets again
        self.assertGreater(n.forget_signatures(), 0)
        tip, root = n.chain.tip, n.chain.state().root()
        n.stop()
        self.same(self.node(), tip, root)
        self.assertFalse(
            [f for f in os.listdir(os.path.join(self.tmp.name, "a")) if f.startswith(".")]
        )

    def test_turned_on_late_and_off_again(self):
        n = self.node(keep=None)
        self.grow(n)
        self.assertEqual(self.names(), ["blocks.dat", "blocks.dat.sealkey", "blocks.dat.start"])
        n.stop()
        n = self.node()
        self.assertEqual(n.forget_signatures(), 0)  # one file, with new blocks in it
        self.grow(n, self.KEEP + 3)
        self.assertGreater(n.forget_signatures(), 0)
        self.assertIn("blocks.dat.slim", self.names())
        self.assertNotIn("blocks.dat", self.names())
        tip, root = n.chain.tip, n.chain.state().root()
        n.stop()
        n = self.node(keep=None)
        self.same(n, tip, root)
        names = self.names()
        self.grow(n, 20)
        self.assertEqual(self.names(), names)  # nothing more is split or forgotten
        tip, root = n.chain.tip, n.chain.state().root()
        n.stop()
        self.same(self.node(), tip, root)

    def test_a_crash_at_every_step(self):
        n = self.node()
        self.grow(n, 24)
        tip, root = n.chain.tip, n.chain.state().root()
        n.stop()
        start = os.path.join(self.tmp.name, "a")

        class Crash(BaseException):
            pass

        steps, left_over = 0, 0
        while True:
            folder = f"c{steps}"
            shutil.copytree(start, os.path.join(self.tmp.name, folder))
            n = self.node(folder)
            left = [steps]

            def step(real):
                def stands(*args, **more):
                    if left[0] == 0:
                        raise Crash
                    left[0] -= 1
                    return real(*args, **more)

                return stands

            with (
                mock.patch.object(os, "replace", step(os.replace)),
                mock.patch.object(os, "unlink", step(os.unlink)),
                mock.patch.object(files, "to_disk", step(files.to_disk)),
                mock.patch.object(files, "folder_to_disk", step(files.folder_to_disk)),
            ):
                try:
                    n.forget_signatures()
                    done = True
                except Crash:
                    done = False
            n.stop()
            where = os.path.join(self.tmp.name, folder)
            left_over += any(f.startswith(store.UNDER_WAY) for f in os.listdir(where))
            n = self.node(folder)
            self.assertFalse(any(f.startswith(store.UNDER_WAY) for f in os.listdir(where)))
            self.same(n, tip, root)
            self.assertEqual(n._store.skipped, 0, steps)
            n.forget_signatures()  # what was begun is done now
            self.assertEqual([f for f in self.names(folder) if f == "blocks.dat"], [])
            n.stop()
            self.same(self.node(folder), tip, root)
            if done:
                break
            steps += 1
        self.assertGreater(steps, 6)
        self.assertGreater(left_over, 0)

    def test_a_new_file_cut_short_at_every_byte(self):
        """The power fails while a file is written that already has its name.
        (It does not get that before it is on the disk; a disk may lie.)"""
        n = self.node()
        self.grow(n, 25)
        self.assertGreater(len([f for f in self.names() if f.startswith("blocks.dat.piece-1")]), 0)
        tip, root = n.chain.tip, n.chain.state().root()
        n.stop()
        name = max(f for f in self.names() if f[-1].isdigit())
        with open(os.path.join(self.tmp.name, "a", name), "rb") as f:
            data = f.read()
        rng = random.Random(1)
        for cut in (
            [0, 1, 9, 10, 26, 57, 58, 60, 80]
            + [rng.randrange(len(data)) for _ in range(12)]
            + [len(data) - 1]
        ):
            shutil.copytree(
                os.path.join(self.tmp.name, "a"),
                os.path.join(self.tmp.name, f"cut{cut}"),
                dirs_exist_ok=True,
            )
            with open(os.path.join(self.tmp.name, f"cut{cut}", name), "wb") as f:
                f.write(data[:cut])
            n = self.node(f"cut{cut}")
            self.assertLessEqual(n.chain.height, 25)
            self.assertGreater(n.chain.height, 5)
            self.grow(n, 2)
            now = n.chain.tip
            n.stop()
            n = self.node(f"cut{cut}")
            self.assertEqual(n.chain.tip, now, cut)
            n.stop()
        self.same(self.node(), tip, root)

    def test_nobody_else_believes_it(self):
        n = self.node()
        self.grow(n)
        whole = [n.chain.blocks[h] for h in n.chain.main]
        n.forget_signatures()
        old = n.chain.blocks[n.chain.main[5]]
        self.assertTrue(old.forgotten)
        with self.assertRaises(ValueError):
            old.encode()
        other = Node(P, clock=self.clock)
        self.addCleanup(other.stop)
        tried = 0
        for height in range(1, 9):
            block = n.chain.blocks[n.chain.main[height]]
            for claim in (
                block,
                replace(block, forgotten=()),
                replace(block, forgotten=(bytes(32),)),
            ):
                if block.txs:  # (a block without payments has nothing to forget)
                    tried += 1
                    with self.assertRaises((Invalid, ValueError)):
                        other.submit_block(claim, earned=True)
                    with self.assertRaises(Invalid):
                        other.chain.add_block(claim)
                    with self.assertRaises(Exception):  # nor does it go for a whole one on the way
                        Block.decode(block.slim(), P.max_txs)
            self.assertTrue(other.submit_block(whole[height], relay=False))
        self.assertGreater(tried, 9)
        # Its files on another machine: no seal of that one, no belief.
        tip = n.chain.tip
        n.stop()
        shutil.copytree(os.path.join(self.tmp.name, "a"), os.path.join(self.tmp.name, "b"))
        os.unlink(os.path.join(self.tmp.name, "b", "blocks.dat.sealkey"))
        thief = self.node("b")
        self.assertLess(thief.chain.height, 5)  # (blocks without payments can be checked)
        self.assertFalse(any(thief.chain.blocks[h].forgotten for h in thief.chain.main))
        self.assertGreater(thief._store.skipped, 0)
        self.assertEqual(self.node().chain.tip, tip)

    def test_one_changed_byte_in_a_file_without_signatures(self):
        n = self.node()
        self.grow(n)
        n.forget_signatures()
        tip, whole = n.chain.tip, set(n.chain.main)
        n.stop()
        path = os.path.join(self.tmp.name, "a", "blocks.dat.slim")
        with open(path, "rb") as f:
            data = f.read()
        rng = random.Random(2)
        for _ in range(25):
            at = rng.randrange(store.START, len(data))
            with open(path, "wb") as f:
                f.write(data[:at] + bytes([data[at] ^ 1 << rng.randrange(8)]) + data[at + 1 :])
            n = self.node()
            # less, and nothing else
            self.assertTrue(set(n.chain.main) <= whole and n.chain.tip != tip, at)
            n.stop()
        with open(path, "wb") as f:
            f.write(data)
        self.assertEqual(self.node().chain.tip, tip)

    def test_damage_is_mended_from_a_whole_copy(self):
        n = self.node()
        self.grow(n)
        whole = {h: n._store.raw(h) for h in n.chain.main[1:]}
        n.forget_signatures()
        victim, number = n.chain.main[4], n._store._index[n.chain.main[4]] >> 72
        offset, _ = n._store.where(victim)
        with open(n._store._pieces[number].path, "r+b") as f:
            f.seek(offset + 300)
            byte = f.read(1)
            f.seek(offset + 300)
            f.write(bytes([byte[0] ^ 1]))
        n._store._cache.clear()
        with self.assertRaises(store.Damaged):
            n.chain.blocks[victim]
        with self.assertRaises(store.Damaged):
            n._store.mend(victim, whole[n.chain.main[5]])
        # And in the hash that stands for a signature: the last thing in the record.
        other = n.chain.main[6]
        number, (offset, size) = n._store._index[other] >> 72, n._store.where(other)
        with open(n._store._pieces[number].path, "r+b") as f:
            f.seek(offset + size - 5)
            f.write(b"\1\2\3\4\5")
        n._store._cache.clear()
        with self.assertRaises(store.Damaged):
            n.chain.blocks[other]
        n._store.mend(other, whole[other])
        n._store.mend(victim, whole[victim])
        self.assertTrue(n.chain.blocks[victim].forgotten)
        tip, root = n.chain.tip, n.chain.state().root()
        n.stop()
        self.same(self.node(), tip, root)

    def test_a_full_or_damaged_disk_leaves_the_old_file(self):
        n = self.node()
        self.grow(n)
        names, tip, root = self.names(), n.chain.tip, n.chain.state().root()
        with mock.patch.object(
            files, "to_disk", side_effect=OSError(28, "No space left on device")
        ):
            self.assertEqual(n.forget_signatures(), 0)
        self.assertIn("No space", n.last_disk_error)
        self.assertEqual(self.names(), names)
        self.same(n, tip, root)
        offset, _ = n._store.where(n.chain.main[3])
        with open(os.path.join(self.tmp.name, "a", "blocks.dat"), "r+b") as f:
            f.seek(offset + 200)
            f.write(b"\1\2\3\4")
        n._store._cache.clear()
        n.forget_signatures()
        self.assertIn("blocks.dat", self.names())  # not written again with a hole in it
        self.assertIn(n.chain.main[3], n._damaged)

    def test_a_file_with_a_record_not_in_use_is_kept(self):
        """It may be a block this machine cannot check today."""
        n = self.node()
        self.grow(n)
        n.stop()
        block = mine(n.chain.build_block(bytes(32), []), 0, 10**7)
        false = replace(
            pay(2, n.chain.account(address(1, (2).to_bytes(32, "big")))[1]), sig=bytes(7856)
        )
        false = mine(
            replace(
                block,
                txs=(false,),
                header=replace(
                    block.header,
                    tx_root=chain_module.tx_root((false,)),
                    wit_root=chain_module.wit_root((false,)),
                ),
            ),
            0,
            10**7,
        )
        with open(os.path.join(self.tmp.name, "a", "blocks.dat"), "ab") as f:
            f.write(n._store._record(n._store._pieces[0], false.encode())[:-32] + bytes(32))
        n = self.node()
        self.assertEqual((n._store.skipped, n.chain.height), (1, 40))
        self.assertGreater(n.forget_signatures(), 0)
        self.assertIn("blocks.dat", self.names())
        self.assertNotIn("blocks.dat.piece-1", self.names())

    def test_an_old_copy_put_back_costs_nothing(self):
        """Somebody puts an old, shorter `blocks.dat` back beside the new files."""
        n = self.node(keep=None)
        self.grow(n, 3)
        n.stop()
        path = os.path.join(self.tmp.name, "a", "blocks.dat")
        shutil.copy(path, os.path.join(self.tmp.name, "old"))
        n = self.node()
        self.grow(n, 40)
        n.forget_signatures()
        tip, root = n.chain.tip, n.chain.state().root()
        n.stop()
        shutil.copy(os.path.join(self.tmp.name, "old"), path)
        for _ in range(2):
            n = self.node()
            self.same(n, tip, root)
            n.forget_signatures()
            self.same(n, tip, root)
            n.stop()
        self.same(self.node(), tip, root)

    def test_the_node_works_on_while_places_change(self):
        n = self.node()
        self.grow(n, 40)
        tip, root, held = n.chain.tip, n.chain.state().root(), []

        class Lock:
            def __enter__(_):
                n.lock.acquire()
                held.append(0)
                for h in n.chain.main[1:]:  # every block can be read between any two steps
                    n._store._cache.clear()
                    self.assertEqual(n.chain.blocks[h].hash, h)

            def __exit__(_, *a):
                n.lock.release()

        with mock.patch.object(store, "AT_ONCE", 1):
            for number in n._store.forgettable(28):
                self.assertGreater(n._store.forget(number, Lock()), 0)
        self.assertGreater(len(held), 20)
        self.same(n, tip, root)
        n.stop()
        self.same(self.node(), tip, root)

    def test_a_file_that_goes_between_looking_and_reading(self):
        n = self.node()
        self.grow(n, 30)
        target, places, real = n.chain.main[2], [], n._store._index.get
        old = real(target)
        n.forget_signatures()
        self.assertNotEqual(real(target), old)
        n._store._cache.clear()

        def late(key, default=None):  # the first look was before the file was let go
            places.append(old if not places else real(key, default))
            return places[-1]

        for read in (n._store.slim, n.chain.headers.read):
            n.chain.headers._recent.clear()
            places.clear()
            with mock.patch.object(n._store._index, "get", late):
                self.assertTrue(read(target))
            self.assertEqual(len(places), 2)

    def test_readers_while_files_are_replaced(self):
        n = self.node()
        self.grow(n, 60)
        hashes, wrong, stop = n.chain.main[1:], [], threading.Event()
        n._store._cache_size = 0

        def read(seed):
            rng = random.Random(seed)
            while not stop.is_set():
                h = rng.choice(hashes)
                try:
                    for path in ("raw", "slim"):
                        code, reply = n.handle_get(f"/block/{path}/{h.hex()}")
                        if code not in ((200, 404) if path == "raw" else (200,)):
                            wrong.append((path, code, reply))
                    if n.chain.headers.read(h).hash != h:
                        wrong.append("header")
                except Exception as error:
                    wrong.append(repr(error))

        readers = [threading.Thread(target=read, args=(i,)) for i in range(6)]
        for r in readers:
            r.start()
        time.sleep(0.2)
        self.assertGreater(n.forget_signatures(), 0)
        time.sleep(0.2)
        stop.set()
        for r in readers:
            r.join()
        self.assertEqual(wrong[:3], [])

    def test_a_fork_deeper_than_what_is_kept(self):
        n = self.node()
        self.grow(n, 10)
        other = Node(P, clock=self.clock)
        self.addCleanup(other.stop)
        for h in n.chain.main[1:]:
            other.submit_block(n.chain.blocks[h], relay=False)
        self.grow(n, 30)
        self.assertGreater(n.forget_signatures(), 0)
        for _ in range(45):  # a longer one, without any payment
            other.submit_block(mine(other.chain.build_block(bytes(32)), 0, 10**7), relay=False)
        for h in other.chain.main[11:]:
            n.submit_block(other.chain.blocks[h], relay=False, earned=True)
        self.assertEqual(n.chain.tip, other.chain.tip)
        self.assertEqual(n.chain.state().root(), other.chain.state().root())
        for waiting in n.pool.items.values():
            self.assertTrue(waiting.tx.sig)
        n.pool.check(n.chain.state(), n.chain.height + 1)

    def test_who_starts_from_nothing(self):
        old, whole, new = self.node(), self.node("w", keep=None), Node(P, clock=self.clock)
        self.addCleanup(new.stop)
        self.grow(old)
        for h in old.chain.main[1:]:
            whole.submit_block(old.chain.blocks[h], relay=False)
        old.forget_signatures()
        a, b = f"http://127.0.0.1:{old.start()}", f"http://127.0.0.1:{whole.start()}"
        new._sync_round(a)
        self.assertEqual(new.chain.height, 0)
        with mock.patch.object(node_module, "GONE_PATIENCE", 0):
            self.assertIn("--peer", new.troubles()["old_blocks_error"])
        new._rests.clear()
        new._sync_round(b)
        self.assertEqual(new.chain.tip, old.chain.tip)
        self.assertIsNone(new.troubles()["old_blocks_error"])
        self.assertGreater(old.handle_get("/status")[1]["whole_from"], 10)
        self.assertEqual(whole.handle_get("/status")[1]["whole_from"], 1)

    def test_a_wallet_reads_old_blocks_from_it(self):
        n = self.node()
        self.grow(n)
        n.forget_signatures()
        url = f"http://127.0.0.1:{n.start()}"
        client = Nodes([url])
        for height in (3, 20, 39):
            header = n.chain.headers[n.chain.main[height]]
            block = client.block(P, header)
            self.assertEqual(
                [t.txid for t in block.txs], [t.txid for t in n.chain.blocks[header.hash].txs]
            )
        code, reply = n.handle_get("/block/height/3")
        self.assertEqual(code, 200)
        self.assertTrue(reply["forgotten"])

    # ---- what the twenty-second review found ----

    def spoil(self, n, block_hash, folder="a"):
        """One changed byte in that block on the disk."""
        place = n._store._index[block_hash]
        path = n._store._pieces[place >> 72].path
        with open(path, "r+b") as f:
            f.seek((place >> 24 & store.OFFSET) + 300)
            byte = f.read(1)
            f.seek(-1, 1)
            f.write(bytes([byte[0] ^ 1]))
        n._store._cache.clear()

    def test_a_whole_block_is_mended_after_others_were_let_go(self):
        """The first file was asked how to read a peer's copy, and it was gone."""
        n = self.node()
        self.grow(n)
        victim = n.chain.main[-2]
        good = n._store.raw(victim)
        self.assertGreater(n.forget_signatures(), 0)
        for again in range(2):  # as it is, and after a restart
            self.spoil(n, victim)
            with self.assertRaises(store.Damaged):
                n._store.raw(victim)
            n._store.mend(victim, good)
            self.assertEqual(n._store.raw(victim), good)
            self.assertTrue(n._store.sound(victim))
            n.stop()
            n = self.node()
            self.assertEqual((n._store.skipped, n.chain.height), (0, 40))

    def test_a_file_without_signatures_is_kept_while_a_record_in_it_is_not_in_use(self):
        """An early copy of the other file was put back, and the clock is
        slow: all of the copy is in use, and little of the later one."""
        with mock.patch.object(node_module, "PIECE_BYTES", 10**9):
            n = self.node()
            self.grow(n, 20)
            early = os.path.join(self.tmp.name, "early")
            shutil.copy(os.path.join(self.tmp.name, "a", "blocks.dat"), early)
            self.grow(n, 40)
            n._store._begin()  # (the file that new blocks go to is not touched)
            self.grow(n, 14)
            self.assertGreater(n.forget_signatures(), 0)
            tip, root = n.chain.tip, n.chain.state().root()
            n.stop()
            slim = os.path.join(self.tmp.name, "a", "blocks.dat.slim")
            shutil.copy(early, os.path.join(self.tmp.name, "a", "blocks.dat"))
            size = os.path.getsize(slim)
            slow = n.chain.headers[n.chain.main[38]].timestamp - P.max_future_seconds
            n = Node(
                P, os.path.join(self.tmp.name, "a"), clock=lambda: slow, keep_signatures=self.KEEP
            )
            self.addCleanup(n.stop)
            self.assertEqual((n._store._pieces[0].skipped, n._store._pieces[0].slim), (0, False))
            self.assertGreater(n._store._pieces[1].skipped, 0)
            self.assertEqual(n.chain.height, 38)
            n.forget_signatures()
            self.assertEqual(os.path.getsize(slim), size)
            n.stop()
            self.same(self.node(), tip, root)

    def test_an_owners_backup_is_left_alone(self):
        n = self.node(keep=None)
        self.grow(n, 5)
        n.stop()
        where = os.path.join(self.tmp.name, "a")
        for name in (
            "blocks.dat.1",
            "blocks.dat.bak",
            "blocks.dat.piece-01",
            "blocks.dat.piece-1.old",
            "blocks.dat.slim.1",
        ):
            shutil.copy(os.path.join(where, "blocks.dat"), os.path.join(where, name))
        os.mkdir(os.path.join(where, "blocks.dat.2"))
        os.symlink("/etc/hosts", os.path.join(where, "blocks.dat.3"))
        before = os.path.getsize(os.path.join(where, "blocks.dat"))
        n = self.node(keep=None)
        self.assertEqual(len(n._store._pieces), 1)
        self.grow(n, 5)
        self.assertEqual(os.path.getsize(os.path.join(where, "blocks.dat.1")), before)
        self.assertGreater(os.path.getsize(os.path.join(where, "blocks.dat")), before)
        n.stop()
        os.unlink(os.path.join(where, "blocks.dat.1"))
        self.assertEqual(self.node(keep=None).chain.height, 10)

    def test_names_that_are_taken(self):
        n = self.node()
        self.grow(n, 3)
        where = os.path.join(self.tmp.name, "a")
        os.mkdir(os.path.join(where, "blocks.dat.piece-1"))  # somebody makes it while we run
        self.grow(n, 37)
        self.assertEqual(n.chain.height, 40)
        self.assertIn("blocks.dat.piece-2", " ".join(self.names()))
        tip, root = n.chain.tip, n.chain.state().root()
        n.stop()
        os.rmdir(os.path.join(where, "blocks.dat.piece-1"))
        # the last one there can be
        open(os.path.join(where, "blocks.dat.piece-999999999"), "w").close()
        n = self.node()
        self.same(n, tip, root)
        self.grow(n, 40)
        n.forget_signatures()
        tip, root = n.chain.tip, n.chain.state().root()
        n.stop()
        self.same(self.node(), tip, root)

    def test_a_full_check_believes_nothing_it_cannot_check(self):
        """A folder from somebody else, with its seal key, in which a payment
        was never signed by who paid it."""
        n = self.node()
        self.grow(n)
        n.forget_signatures()
        self.assertTrue(n.chain.blocks[n.chain.main[5]].forgotten)
        n.stop()
        n = self.node(keep=None, full_check=True)
        self.assertLess(n.chain.height, 5)  # (blocks without payments can be checked)
        self.assertFalse(any(n.chain.blocks[h].forgotten for h in n.chain.main))
        self.assertGreater(len(n.unchecked), 0)
        n.stop()
        n = self.node(keep=None)  # nor at the next start, which asks for no check
        self.assertLess(n.chain.height, 5)
        n.stop()
        where = os.path.join(self.tmp.name, "a")
        os.replace(
            os.path.join(where, "blocks.dat.sealkey.before-full-check"),
            os.path.join(where, "blocks.dat.sealkey"),
        )
        n = self.node(full_check=True)  # with the option it says that it believes them
        self.assertEqual(n.chain.height, 40)
        self.assertGreater(len(n.unchecked), 0)

    def test_a_false_signature_stays_refused(self):
        """Under a valid seal, from somebody who had the seal key."""
        n = self.node(keep=None)
        self.grow(n, 10)
        n.stop()
        real = sig.verify
        for start, height in (
            (dict(full_check=True), 6),
            ({}, 6),
            (dict(full_check=True), 6),
            ({}, 6),
        ):
            bad = (
                set(b.sig for b in n.chain.blocks[n.chain.main[7]].txs)
                if n.chain.height == 10
                else bad
            )
            with mock.patch.object(
                sig, "verify", lambda s, pk, m, g: g not in bad and real(s, pk, m, g)
            ):
                n = self.node(keep=None, **start)
                self.assertEqual(n.chain.height, height, start)
                n.stop()

    def test_after_a_full_check_the_whole_blocks_stay(self):
        """They were fetched again, and the next start took the copies
        without signatures once more."""
        n, whole = self.node(), self.node("w", keep=None)
        self.grow(n)
        for h in n.chain.main[1:]:
            whole.submit_block(n.chain.blocks[h], relay=False)
        n.forget_signatures()
        n.stop()
        n = self.node(keep=None, full_check=True)
        for h in whole.chain.main[1:]:
            n.submit_block(whole.chain.blocks[h], relay=False, earned=True)
        n.stop()
        for again in range(2):
            n = self.node(keep=None)
            self.assertEqual((n.chain.tip, n._store.skipped), (whole.chain.tip, 0))
            self.assertTrue(all(n._store.raw(h) for h in n.chain.main[1:]))
            n.stop()

    def test_too_little_room_to_write_a_file_again(self):
        n = self.node()
        self.grow(n)
        before, free = self.names(), os.statvfs(self.tmp.name)
        with mock.patch.object(store, "ROOM_LEFT", free.f_bavail * free.f_frsize * 2):
            self.assertEqual(n.forget_signatures(), 0)
        self.assertIn("too little room", n.troubles()["forget_error"])
        self.assertEqual(self.names(), before)
        self.grow(n, 1)
        self.assertIn("too little room", n.troubles()["forget_error"])  # said until it goes
        self.assertGreater(n.forget_signatures(), 0)
        self.assertIsNone(n.troubles()["forget_error"])

    def test_a_file_let_go_is_not_held_open(self):
        n = self.node()
        self.grow(n)
        number = n._store.forgettable(28)[0]
        old, unlink = n._store._pieces[number], os.unlink

        def opened_once_more(path, *a, **k):
            if path == old.path:
                n._store._file(old)
            unlink(path, *a, **k)

        with mock.patch.object(os, "unlink", opened_once_more):
            n._store.forget(number, n.lock)
        self.assertNotIn(old, n._store._open)

    def test_no_false_alarm_while_blocks_come(self):
        whole, slim, new = (
            self.node("whole", keep=None),
            self.node("slim"),
            self.node("new", keep=None),
        )
        self.grow(slim)
        for h in slim.chain.main[1:]:
            whole.submit_block(slim.chain.blocks[h], relay=False)
        slim.forget_signatures()
        with mock.patch.object(Node, "_forget_loop", lambda n: None):
            slim_url, whole_url = (f"http://127.0.0.1:{n.start()}" for n in (slim, whole))
        with mock.patch.object(node_module, "GONE_PATIENCE", 0):
            new._sync_round(slim_url)
            self.assertTrue(new.troubles().get("old_blocks_error"))
        # another may be about to send them
        self.assertFalse(new.troubles().get("old_blocks_error"))
        seen, real = [], new.submit_block

        def look(*a, **k):
            result = real(*a, **k)
            if new.chain.height % 10 == 0:  # and one that has none goes on saying so
                new._sync_round(slim_url)
            seen.append(new._gone_since)
            return result

        new.submit_block = look
        new._sync_round(whole_url)
        self.assertEqual(new.chain.height, 40)
        # each time until the next block (from 29 on it has them)
        self.assertEqual(sum(map(bool, seen)), 2)

    def test_with_real_signatures(self):
        """No stand-in: OpenSSL's own, and the default rules of the node."""
        mock.patch.stopall()
        with (
            mock.patch.object(node_module, "KEEP_LEAST", 5),
            mock.patch.object(node_module, "PIECE_BYTES", 30_000),
        ):
            path = os.path.join(self.tmp.name, "key")
            sig.generate_key(path)
            suite, pub = sig.public_key(path)
            n = self.node("real", keep=5)
            for i in range(14):
                txs = (
                    []
                    if i == 0
                    else [
                        replace(t, sig=sig.sign(path, t.signing_message()))
                        for t in [
                            Tx(
                                P.chain_id,
                                suite,
                                pub,
                                i - 1,
                                2000,
                                ((address(1, bytes(32)), 5),),
                                b"",
                            )
                        ]
                    ]
                )
                n.submit_block(
                    mine(n.chain.build_block(address(suite, pub), txs), 0, 10**7), relay=False
                )
            self.assertGreater(n.forget_signatures(), 20_000)
            tip = n.chain.tip
            n.stop()
            self.assertEqual(self.node("real", keep=5, full_check=True).chain.tip, tip)


if __name__ == "__main__":
    unittest.main()
