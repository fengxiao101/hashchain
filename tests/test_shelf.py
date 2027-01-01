"""Balances on disk: whatever happens to the files, no balance is ever wrong."""

import contextlib
import errno
import os
import random
import shutil
import tempfile
import threading
import unittest
from unittest import mock

from hashchain import chain as chain_module
from hashchain import files, shelf as shelf_module
from hashchain.encoding import H
from hashchain.node import Node
from hashchain.shelf import Kept, Shelf
from hashchain.state import Far, State, StateDamaged, _Branch, account_key, verify_account_proof
from tests.helpers import PARAMS, Clock, extend, side_block

NET = bytes([5]) * 32
MINER = bytes([7]) * 32


def addr(i: int) -> bytes:
    return H(b"shelf-test", i.to_bytes(8, "big"))


def in_memory(node) -> int:
    """How many entries of this tree are in memory."""
    from hashchain.state import _unpack

    if isinstance(node, _Branch):
        return in_memory(node.left) + in_memory(node.right)
    return 0 if node is None or isinstance(node, Far) else len(_unpack(node))


class PowerCut(BaseException):
    """No code of ours may catch this."""


class Disk:
    """Knows what is surely on the disk, and can cut the power."""

    def __init__(self, folder: str):
        self.folder, self.sure, self.left = folder, {}, None
        self._pwrite, self._to_disk = os.pwrite, files.to_disk
        self._replace, self._unlink = files.replace, os.unlink

    def step(self) -> None:
        if self.left is not None:
            self.left -= 1
            if self.left < 0:
                raise PowerCut

    def pwrite(self, fd, data, at):
        self.step()
        if self.left == 0:  # the power goes in the middle of this write
            self._pwrite(fd, bytes(data)[: len(data) // 2], at)
            raise PowerCut
        return self._pwrite(fd, data, at)

    def to_disk(self, fd):
        self.step()
        self._to_disk(fd)
        self.sure[os.fstat(fd).st_ino] = os.fstat(fd).st_size

    def replace(self, path, data):
        self.step()
        self._replace(path, data)

    def unlink(self, path, **more):
        self.step()
        self._unlink(path, **more)

    @contextlib.contextmanager
    def __call__(self, left=None):
        self.left = left
        with (
            mock.patch.object(shelf_module.os, "pwrite", self.pwrite),
            mock.patch.object(shelf_module.files, "to_disk", self.to_disk),
            mock.patch.object(shelf_module.files, "replace", self.replace),
            mock.patch.object(shelf_module.os, "unlink", self.unlink),
        ):
            try:
                yield
            finally:
                self.left = None

    def after_the_cut(self, to: str, rng) -> None:
        """The folder as the next start may find it: of what was not made
        sure of, any part may be missing, zeros, or something else."""
        os.makedirs(to)
        for name in os.listdir(self.folder):
            path = os.path.join(self.folder, name)
            with open(path, "rb") as f:
                raw = bytearray(f.read())
            if name.startswith("state.dat."):
                sure = min(self.sure.get(os.stat(path).st_ino, 0), len(raw))
                for at in range(sure, len(raw), 512):
                    end, what = min(at + 512, len(raw)), rng.random()
                    if what < 0.3:
                        raw[at:end] = bytes(end - at)
                    elif what < 0.5:
                        raw[at:end] = rng.randbytes(end - at)
                if rng.random() < 0.5:
                    del raw[rng.randint(sure, len(raw)) :]
            with open(os.path.join(to, name), "wb") as f:
                f.write(raw)


class World:
    """Trees that branch, on a shelf, and each of them also as a dictionary."""

    def __init__(self, folder: str, rng):
        self.rng, self.folder = rng, folder
        self.shelf = Shelf(os.path.join(folder, "state.dat"), NET)
        assert self.shelf.open() is None
        self.kept = [(bytes(32), State(), {})]  # (name, tree, what is in it)
        self.promised = {}  # name -> root, of each checkpoint begun
        self.count = 0

    def grow(self, writes: int) -> None:
        rng = self.rng
        _, state, plain = self.kept[-1] if rng.random() < 0.8 else rng.choice(self.kept)
        state, plain = state.copy(), dict(plain)
        for _ in range(writes):
            if plain and rng.random() < 0.35:
                gone = rng.choice(list(plain))
                state.pop(gone)
                del plain[gone]
            else:
                where, value = addr(rng.randrange(600)), (rng.randrange(10**9), rng.randrange(50))
                state[where] = plain[where] = value
        self.count += 1
        name = H(b"tree", self.count.to_bytes(8, "big"))
        self.promised[name] = State(plain).root()
        self.kept.append((name, state, plain))
        if len(self.kept) > 6:
            self.kept.pop(rng.randrange(len(self.kept) - 1))

    def away(self) -> None:
        self.shelf.tidy([s for _, s, _ in self.kept], self.shelf.put_away([self.kept[-1][1]]))

    def keep(self) -> None:
        self.shelf.keep(
            [Kept(name, i, i, state) for i, (name, state, _) in enumerate(self.kept)], 7
        )

    def check(self, test) -> None:
        for _, state, plain in self.kept:
            test.assertEqual((dict(state.items()), len(state)), (plain, len(plain)))
            test.assertEqual(state.root(), State(plain).root())
            for i in self.rng.sample(range(600), 5):
                test.assertEqual(state.get(addr(i)), plain.get(addr(i)))
                proof = state.prove(account_key(addr(i)))
                test.assertEqual(
                    verify_account_proof(state.root(), addr(i), proof), plain.get(addr(i), (0, 0))
                )


SMALL = {"CROWN": 2, "SLICES": 4, "LEAST": 3000, "CACHED": 20}


class ShelfTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        for patch in (mock.patch.multiple(shelf_module, **SMALL),):
            patch.start()
            self.addCleanup(patch.stop)

    def folder(self) -> str:
        return tempfile.mkdtemp(dir=self.tmp.name)

    def test_random_trees_are_the_same_on_the_shelf(self):
        tidied = 0
        for seed in range(25):
            rng = random.Random(seed)
            world = World(self.folder(), rng)
            for step in range(60):
                world.grow(rng.choice((1, 5, 40)))
                if rng.random() < 0.7:
                    world.away()
                if rng.random() < 0.2:
                    world.keep()
                if step % 10 == 9:
                    world.check(self)
            self.assertFalse(world.shelf.damaged)
            tidied += world.shelf._first > 1
        self.assertGreater(tidied, 20)  # (or this shows nothing about tidying)

    def test_a_checkpoint_gives_back_every_tree(self):
        for seed in range(25):
            rng = random.Random(seed)
            world = World(self.folder(), rng)
            for _ in range(5):
                for _ in range(rng.randint(1, 15)):
                    world.grow(rng.choice((1, 30)))
                    world.away()
                world.keep()
                again = Shelf(world.shelf._path, NET)
                kept, written, _ = again.open()
                self.assertEqual(written, 7)
                self.assertEqual([k.block_hash for k in kept], [name for name, _, _ in world.kept])
                world.kept = [
                    (k.block_hash, k.state, plain) for k, (_, _, plain) in zip(kept, world.kept)
                ]
                world.shelf = again
                world.check(self)
                self.assertFalse(again.damaged)

    def test_a_power_cut_anywhere_leaves_a_whole_checkpoint(self):
        cuts = resumed = 0
        for seed in range(150):
            rng = random.Random(seed)
            folder = self.folder()
            disk = Disk(folder)
            with disk():
                world = World(folder, rng)
                for _ in range(rng.randint(2, 25)):
                    world.grow(rng.choice((1, 30)))
                    world.away()
                    if rng.random() < 0.3:
                        world.keep()
                had_one = os.path.exists(world.shelf._path)
            try:
                with disk(rng.randint(0, 12)):
                    for _ in range(20):
                        world.grow(rng.choice((1, 30)))
                        world.away()
                        world.keep()
            except PowerCut:
                cuts += 1
            else:
                continue
            after = folder + "-after"
            disk.after_the_cut(after, rng)
            again = Shelf(os.path.join(after, "state.dat"), NET)
            found = again.open()
            if found is None:
                self.assertFalse(had_one, f"seed {seed}: a good checkpoint was lost")
                continue
            resumed += 1
            for k in found[0]:
                self.assertEqual(k.state.root(), world.promised.get(k.block_hash, State().root()))
                # every part can be read
                self.assertEqual(State(dict(k.state.items())).root(), k.state.root())
            self.assertFalse(again.damaged)
        self.assertGreater(cuts, 100)
        self.assertGreater(resumed, 60)

    def test_damage_is_never_a_wrong_balance(self):
        noticed = 0
        for seed in range(150):
            rng = random.Random(seed)
            world = World(self.folder(), rng)
            for _ in range(rng.randint(5, 25)):
                world.grow(20)
                world.away()
            world.keep()
            folder = os.path.dirname(world.shelf._path)
            name = rng.choice(sorted(os.listdir(folder)))
            path = os.path.join(folder, name)
            with open(path, "r+b") as f:
                raw = bytearray(f.read())
                if not raw:
                    continue  # (a new file, just begun)
                how = rng.randrange(4)
                at = rng.randrange(len(raw))
                if how == 0:
                    raw[at] ^= 1 << rng.randrange(8)
                elif how == 1:
                    raw[at : at + 512] = bytes(len(raw[at : at + 512]))
                elif how == 2:
                    del raw[at:]
                else:  # one part in the place of another
                    raw[at : at + 100] = raw[: len(raw[at : at + 100])]
                f.seek(0)
                f.write(raw)
                f.truncate()
            again = Shelf(world.shelf._path, NET)
            found = again.open()
            if found is None:
                noticed += 1
                continue
            for k, (_, _, plain) in zip(found[0], world.kept):
                for i in range(600):
                    try:
                        self.assertEqual(k.state.get(addr(i)), plain.get(addr(i)))
                    except StateDamaged:
                        self.assertTrue(again.damaged)
            noticed += again.damaged
        self.assertGreater(noticed, 90)

    def test_a_true_part_in_the_place_of_another_is_noticed(self):
        """Whole and well formed, but of an earlier day, or of another place."""
        rng = random.Random(9)
        world = World(self.folder(), rng)
        world.grow(300)
        world.keep()
        plain = world.kept[-1][2]

        def parts(node):
            if isinstance(node, Far):
                yield node
                node = node.file.shelf.fetch(node, 0) if _raw(node)[:1] == b"B" else None
            if isinstance(node, _Branch):
                yield from parts(node.left)
                yield from parts(node.right)

        def _raw(far):
            return os.pread(far.file.fd, far.place & 0xFFFF, far.place >> 16)

        found = list(parts(world.kept[-1][1]._tree))
        tried = {b"B": 0, b"P": 0}
        for far in found:
            raw = _raw(far)
            others = [
                o for o in found if o is not far and len(_raw(o)) == len(raw) and _raw(o) != raw
            ]
            if not others:
                continue
            os.pwrite(far.file.fd, _raw(rng.choice(others)), far.place >> 16)
            again = Shelf(world.shelf._path, NET)
            state = again.open()[0][-1].state
            for i in range(600):
                with contextlib.suppress(StateDamaged):
                    self.assertEqual(state.get(addr(i)), plain.get(addr(i)))
            self.assertTrue(again.damaged)
            os.pwrite(far.file.fd, raw, far.place >> 16)
            tried[raw[:1]] += 1
        self.assertGreater(min(tried.values()), 2)

    def test_a_checkpoint_of_something_else_is_not_used(self):
        world = World(self.folder(), random.Random(1))
        world.grow(50)
        world.keep()
        for network, rules in ((bytes(32), bytes(32)), (NET, bytes([1]) * 32)):
            copy = self.folder()
            for name in os.listdir(os.path.dirname(world.shelf._path)):
                shutil.copy(os.path.join(os.path.dirname(world.shelf._path), name), copy)
            other = Shelf(os.path.join(copy, "state.dat"), network, rules)
            self.assertIsNone(other.open())
            self.assertEqual(os.listdir(copy), [])  # and nothing of it stays behind

    def test_links_are_not_followed(self):
        world = World(self.folder(), random.Random(1))
        world.grow(50)
        world.keep()
        folder = os.path.dirname(world.shelf._path)
        part = os.path.join(folder, "state.dat." + str(world.shelf._last.number))
        os.rename(part, part + "-moved")
        os.symlink(part + "-moved", part)
        size = os.path.getsize(part + "-moved")
        self.assertIsNone(Shelf(world.shelf._path, NET).open())
        self.assertEqual(os.path.getsize(part + "-moved"), size)

    def test_a_full_disk_changes_nothing(self):
        rng = random.Random(3)
        world = World(self.folder(), rng)
        world.grow(200)
        for step in range(40):
            world.grow(20)
            with mock.patch.object(
                shelf_module.os, "pwrite", side_effect=OSError(errno.ENOSPC, "full")
            ):
                for what in (world.away, world.keep):
                    with self.assertRaises(OSError):
                        what()
            if step % 3 == 0:
                with (
                    contextlib.suppress(OSError),
                    mock.patch.object(shelf_module.os, "pwrite", lambda fd, raw, at: 0),
                ):
                    world.away()  # a write that wrote nothing
            if step % 4 == 0:
                world.away()  # there is room again
            world.check(self)
        self.assertFalse(world.shelf.damaged)

    def test_files_that_nobody_needs_go(self):
        rng = random.Random(4)
        world = World(self.folder(), rng)
        most = 0
        for _ in range(400):
            world.grow(20)
            world.away()
            if rng.random() < 0.2:
                world.keep()
                most = max(most, len(os.listdir(os.path.dirname(world.shelf._path))))
        live = Shelf(os.path.join(self.folder(), "state.dat"), NET)
        live.open()
        live.put_away([State(plain) for _, _, plain in world.kept])
        self.assertLess(world.shelf.size(), 8 * live.size() + 8 * SMALL["LEAST"])
        self.assertLess(most, 6)

    def test_tidying_rests_when_it_is_done(self):
        """Without a checkpoint the old files stay. That is no reason to begin again."""
        world = World(self.folder(), random.Random(6))
        world.grow(600)
        with mock.patch.object(world.shelf, "_begin", wraps=world.shelf._begin) as begun:
            for _ in range(300):
                world.grow(5)
                world.away()
        self.assertGreater(begun.call_count, 5)
        self.assertLess(begun.call_count, 30)

    def test_reading_goes_on_while_files_are_tidied(self):
        rng = random.Random(5)
        world = World(self.folder(), rng)
        for _ in range(10):
            world.grow(40)
            world.away()
        wrong, reads, end = [], [0], threading.Event()

        def read():
            mine = random.Random(threading.get_ident())
            while not end.is_set():
                _, state, plain = mine.choice(list(world.kept))
                try:
                    i = mine.randrange(600)
                    if state.get(addr(i)) != plain.get(addr(i)):
                        wrong.append("balance")
                    verify_account_proof(state.root(), addr(i), state.prove(account_key(addr(i))))
                    reads[0] += 1
                except shelf_module.Gone:
                    pass
                except Exception as error:
                    wrong.append(repr(error))

        threads = [threading.Thread(target=read) for _ in range(4)]
        for t in threads:
            t.start()
        for _ in range(300):
            world.grow(20)
            world.away()
            if rng.random() < 0.2:
                world.keep()
        end.set()
        for t in threads:
            t.join()
        self.assertEqual(wrong[:3], [])
        self.assertGreater(reads[0], 100)
        self.assertGreater(world.shelf._first, 3)
        self.assertFalse(world.shelf.damaged)


def _keep_and_die(chain, always=False):
    """A checkpoint after each block, and the power goes after some."""
    _KEEP(chain, always=True)
    if len(chain.blocks) == 8:
        raise PowerCut


_KEEP = chain_module.Chain.keep_balances


class NodeTests(unittest.TestCase):
    """The same with a node: its blocks say what the balances are."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        for patch in (
            mock.patch.multiple(shelf_module, **{**SMALL, "LEAST": 20_000}),
            mock.patch.multiple(
                chain_module,
                AWAY_AFTER=1,
                KEEP_AFTER=30,
                KEEP_BLOCKS=7,
                STATE_CHECKPOINT=8,
                STATE_ALWAYS=5,
                STATE_CACHE=12,
            ),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def node(self, folder=None, **more) -> Node:
        n = Node(PARAMS, folder or self.tmp.name, clock=Clock(), **more)
        self.addCleanup(n.stop)
        return n

    def same(self, n: Node, plain: chain_module.Chain) -> None:
        self.assertEqual((n.chain.tip, n.chain.height), (plain.tip, plain.height))
        self.assertEqual(n.chain.state().root(), n.chain.blocks[n.chain.tip].header.state_root)
        self.assertEqual(dict(n.chain.state().items()), dict(plain.state().items()))

    def grow(self, n: Node, count: int, plain=None) -> None:
        for i in range(count):
            block = extend(n.chain, addr(n.chain.height % 90))
            if plain is not None:
                plain.add_block(block)

    def worked_through(self, folder=None, **more) -> tuple:
        """A node just started, and how many blocks it had to work through."""
        with mock.patch.object(
            chain_module, "_apply_block", wraps=chain_module._apply_block
        ) as applied:
            n = self.node(folder, **more)
        return n, applied.call_count

    def test_a_start_goes_on_from_the_checkpoint(self):
        plain = chain_module.Chain(PARAMS, Clock())
        n = self.node()
        self.grow(n, 40, plain)
        n.stop()
        n, applied = self.worked_through()
        self.assertEqual(applied, 0)
        self.same(n, plain)
        for h in n.chain.main[-5:]:  # wallets ask for these
            self.assertEqual(n.chain.held(h).root(), n.chain.headers[h].state_root)
        self.grow(n, 5, plain)
        self.same(n, plain)
        n.stop()
        n, applied = self.worked_through(full_check=True)  # that trusts no checkpoint
        self.assertEqual(applied, 45)
        self.same(n, plain)

    def test_other_rules_in_the_program_work_everything_through_again(self):
        n = self.node()
        self.grow(n, 10)
        n.stop()
        with mock.patch("hashchain.node.rules_digest", return_value=bytes(32)):
            n, applied = self.worked_through()
        self.assertEqual((applied, n.chain.height), (10, 10))

    def test_what_nobody_sealed_is_worked_through(self):
        """A checkpoint vouches for what this node checked, and for nothing else."""
        n = self.node()
        self.grow(n, 20)
        tip = n.chain.tip
        n.stop()
        os.unlink(os.path.join(self.tmp.name, "blocks.dat.sealkey"))
        n, applied = self.worked_through()
        self.assertGreaterEqual(applied, 20)
        self.assertEqual((n.chain.tip, n.rechecked), (tip, 20))

    def test_a_checkpoint_with_a_fortune_in_it_is_worth_nothing(self):
        """Whole, well formed, of this network and these blocks: only not true."""
        plain = chain_module.Chain(PARAMS, Clock())
        n = self.node()
        self.grow(n, 30, plain)
        n.stop()
        from hashchain.shelf import rules_digest

        for which in (-1, 0):  # the newest tree, or an old one
            shelf = Shelf(os.path.join(self.tmp.name, "state.dat"), PARAMS.chain_id, rules_digest())
            kept, written, _ = shelf.open()
            old = sorted(kept[:-1], key=lambda k: k.height)[1]
            victim = kept[-1] if which else old
            victim.state = victim.state.copy()
            victim.state[MINER] = (10**15, 0)
            shelf.keep(kept, written)
            n, applied = self.worked_through()
            self.assertEqual(applied, 30)
            self.assertEqual(n.chain.account(MINER), (0, 0))
            self.same(n, plain)
            n.stop()

    def test_damage_found_by_a_block_does_not_cost_the_block(self):
        plain = chain_module.Chain(PARAMS, Clock())
        n = self.node()
        self.grow(n, 60, plain)
        for _ in range(4):
            block = extend(plain, addr(plain.height % 90))
            for file in n.chain.shelf._files.values():
                os.pwrite(file.fd, bytes(file.end), 0)
            with n.chain.shelf._lock:
                n.chain.shelf._cache.clear()
            with mock.patch.object(n.chain, "_start_over", wraps=n.chain._start_over) as again:
                self.assertTrue(n.submit_block(block))
            self.assertEqual(again.call_count, 1)
            self.same(n, plain)

    # ---- found by a reviewer (C427 to C432) ------------------------------

    def follow(self, n: Node, plain, count: int = 6) -> None:
        """The network goes on, and this node with it."""
        for i in range(count):
            n.submit_block(extend(plain, addr(i * 7)), earned=True)
        self.same(n, plain)

    def test_a_flipped_bit_in_the_number_of_a_file_is_noticed(self):
        """It named a file older than all, and that was taken for a snapshot
        nobody keeps: the node stood still, at every start, without a word."""
        plain = chain_module.Chain(PARAMS, Clock())
        n = self.node()
        self.grow(n, 90, plain)
        n.stop()
        shelf = Shelf(
            os.path.join(self.tmp.name, "state.dat"), PARAMS.chain_id, shelf_module.rules_digest()
        )
        tree = shelf.open()[0][-1].state._tree
        far = next(
            f
            for f in (tree.left.left, tree.left.right, tree.right.left, tree.right.right)
            if os.pread(shelf._files[f.file.number].fd, 1, f.place >> 16) == b"B"
        )
        at = (far.place >> 16) + 2  # the number of the first file that this part names
        number = int.from_bytes(os.pread(far.file.fd, 4, at), "big")
        for flipped in (0, number ^ 1 << (number.bit_length() - 1), number + 1000):
            os.pwrite(far.file.fd, flipped.to_bytes(4, "big"), at)
            with self.assertRaises(StateDamaged) as found:
                again = Shelf(shelf._path, PARAMS.chain_id, shelf_module.rules_digest())
                dict(again.open()[0][-1].state.items())
            self.assertEqual((type(found.exception), again.damaged), (StateDamaged, True))
            n = self.node()
            self.follow(n, plain)
            n.stop()
            n = self.node()
            self.same(n, plain)
            n.stop()
            for name in os.listdir(self.tmp.name):  # (the next one from the same start)
                if name.startswith("state.dat"):
                    os.unlink(os.path.join(self.tmp.name, name))
            self.node().stop()
            shelf = Shelf(
                os.path.join(self.tmp.name, "state.dat"),
                PARAMS.chain_id,
                shelf_module.rules_digest(),
            )
            tree = shelf.open()[0][-1].state._tree
            far = next(
                f
                for f in (tree.left.left, tree.left.right, tree.right.left, tree.right.right)
                if os.pread(shelf._files[f.file.number].fd, 1, f.place >> 16) == b"B"
            )
            at = (far.place >> 16) + 2

    def test_seals_that_do_not_count_before_a_checkpoint(self):
        """What was worked through on the way to it had files tidied that the
        checkpoint still needed."""
        for what in ("key", "one seal"):
            folder = tempfile.mkdtemp(dir=self.tmp.name)
            plain = chain_module.Chain(PARAMS, Clock())
            with mock.patch.multiple(chain_module, KEEP_AFTER=10**9, KEEP_BLOCKS=10**9):
                n = self.node(folder)
                self.grow(n, 120, plain)
                at, size = n._store.where(n.chain.main[118])
                n.stop()
            if what == "key":
                os.unlink(os.path.join(folder, "blocks.dat.sealkey"))
            else:
                with open(os.path.join(folder, "blocks.dat"), "r+b") as f:
                    f.seek(at + size)
                    byte = f.read(1)[0]
                    f.seek(at + size)
                    f.write(bytes([byte ^ 1]))
            n = self.node(folder)
            self.follow(n, plain, 40)
            n.stop()
            n, applied = self.worked_through(folder)
            self.assertEqual(applied, 0)
            self.same(n, plain)

    def test_a_block_refused_under_new_rules_stays_out(self):
        """It carries our seal from before. The second start took it in."""
        real, digest = chain_module._apply_block, shelf_module.rules_digest()
        for crash in (False, True):
            folder = tempfile.mkdtemp(dir=self.tmp.name)
            n = self.node(folder)
            self.grow(n, 20)
            bad = n.chain.main[10]
            n.stop()

            def newer(state, block, *rest, **more):
                out = real(state, block, *rest, **more)
                if block.hash == bad:  # one coin less for its miner, say
                    balance, nonce = state[block.header.miner]
                    state[block.header.miner] = (balance - 1, nonce)
                return out

            with (
                mock.patch.object(chain_module, "_apply_block", newer),
                mock.patch("hashchain.node.rules_digest", return_value=H(b"newer", digest)),
            ):
                if crash:  # in the middle of the first start, with a checkpoint made
                    with mock.patch.object(chain_module.Chain, "keep_balances", _keep_and_die):
                        with self.assertRaises(PowerCut):
                            self.node(folder)
                n = self.node(folder)
                self.assertEqual(n.chain.height, 9)
                self.grow(n, 3)
                tip = n.chain.tip
                n.stop()
                for _ in range(2):
                    n, applied = self.worked_through(folder)
                    self.assertEqual((n.chain.tip, bad in n.chain.headers), (tip, False))
                    self.assertLess(applied, 5)  # (and it does not cost a whole start each time)
                    n.stop()

    def test_what_follows_a_refused_block_waits_as_well_once_that_one_is_in(self):
        """A crash between the two must not let the second in unseen."""
        n = self.node()
        self.grow(n, 10)
        n.chain.after_those = {addr(1): n.chain.main[5], addr(2): addr(3)}
        n.chain.keep_balances(always=True)
        shelf = Shelf(
            os.path.join(self.tmp.name, "state.dat"), PARAMS.chain_id, shelf_module.rules_digest()
        )
        # (what follows one that is not in cannot come in either)
        self.assertEqual(shelf.open()[2], {addr(1)})

    def test_restarts_do_not_leave_files_behind(self):
        """Each began the tidying anew, with one more file."""
        n, most = self.node(), 0
        self.grow(n, 90)
        for _ in range(40):
            self.grow(n, 2)
            n.stop()
            n = self.node()
            most = max(
                most, len([f for f in os.listdir(self.tmp.name) if f.startswith("state.dat.")])
            )
        self.assertLess(most, 5)

    def test_too_many_open_files_is_not_the_end(self):
        """Those already open are closed before anything else is tried."""
        n = self.node()
        self.grow(n, 60)
        n.stop()
        real_open, real_folder, opened = files.open_ordinary, files.folder_to_disk, []

        def few(path, *rest, **more):
            if os.path.basename(path).startswith("state.dat."):
                if opened:
                    raise OSError(errno.EMFILE, "Too many open files")
                opened.append(real_open(path, *rest, **more))
                return opened[0]
            return real_open(path, *rest, **more)

        def folder(path):
            if opened:  # nothing more can be opened while that one is
                with self.assertRaises(OSError):
                    os.fstat(opened[0])
                opened.clear()
            real_folder(path)

        def unreadable(*rest):  # (a new error each time: one that is kept would keep the file open)
            raise ValueError("not to be read")

        shelf = Shelf(
            os.path.join(self.tmp.name, "state.dat"), PARAMS.chain_id, shelf_module.rules_digest()
        )
        with (
            mock.patch.object(files, "open_ordinary", few),
            mock.patch.object(files, "folder_to_disk", folder),
            mock.patch.object(Shelf, "_far", unreadable),
        ):
            self.assertIsNone(shelf.open())
        self.assertEqual(opened, [])  # (or nothing was tried here)
        n = self.node()
        self.assertEqual((n.chain.height, len(n.chain.state())), (60, 60))

    def test_a_tree_in_use_that_is_gone_is_made_again(self):
        """That can only be a fault of ours. It must not stop the node."""
        plain = chain_module.Chain(PARAMS, Clock())
        n = self.node()
        self.grow(n, 60, plain)
        real, once = Shelf.fetch, [True]

        def gone(shelf, far, depth):
            if once and once.pop():
                raise shelf_module.Gone("balances that old are not kept")
            return real(shelf, far, depth)

        with (
            mock.patch.object(Shelf, "fetch", gone),
            mock.patch.object(n.chain, "_start_over", wraps=n.chain._start_over) as again,
        ):
            self.assertTrue(n.submit_block(extend(plain, addr(7))))
        self.assertEqual(again.call_count, 1)
        self.same(n, plain)

    def test_a_rival_stored_after_the_tip_costs_nothing(self):
        n = self.node()
        self.grow(n, 16)
        # (16 is a height that is pinned)
        self.assertTrue(n.submit_block(side_block(n.chain, n.chain.main[15], addr(77))))
        n.stop()
        n, applied = self.worked_through()
        self.assertEqual((n.chain.height, len(n.chain.blocks)), (16, 18))
        self.assertLessEqual(applied, 1)

    def test_damage_on_a_disk_that_lets_nothing_go(self):
        plain = chain_module.Chain(PARAMS, Clock())
        n = self.node()
        self.grow(n, 60, plain)
        for file in n.chain.shelf._files.values():
            os.pwrite(file.fd, bytes(file.end), 0)
        n.chain.shelf._cache.clear()
        real = os.unlink

        def read_only(path, **more):
            if "state.dat" in str(path):
                raise OSError(errno.EROFS, "Read-only file system")
            return real(path, **more)

        with mock.patch.object(shelf_module.os, "unlink", read_only):
            for _ in range(2):
                answers = [n.handle_get("/account/" + addr(i).hex())[0] for i in range(90)]
            self.assertEqual(set(answers), {200})
            self.follow(n, plain)
            self.assertIn("Read-only", n.last_disk_error)

    def test_a_lock_is_let_go_even_if_the_last_checkpoint_fails(self):
        n = self.node()
        self.grow(n, 5)
        with mock.patch.object(
            n.chain, "keep_balances", side_effect=RuntimeError("a fault of ours")
        ):
            with self.assertRaises(RuntimeError):
                n.stop()
        self.assertEqual(self.node().chain.height, 5)

    def test_random_lives_of_a_node(self):
        """Forks, clean stops, power cuts, files damaged, lost or from an earlier day."""
        seen = {}
        # (More of them, in pieces: HASHCHAIN_SEEDS=100-120.)
        first, last = map(int, os.environ.get("HASHCHAIN_SEEDS", "0-3").split("-"))
        for seed in range(first, last):
            rng = random.Random(seed)
            folder = tempfile.mkdtemp(dir=self.tmp.name)
            plain = chain_module.Chain(PARAMS, Clock())
            disk = Disk(folder)
            earlier = None
            with disk():
                n = self.node(folder)
            for _ in range(12):
                with disk():
                    for _ in range(rng.randint(1, 9)):
                        if rng.random() < 0.7 or plain.height < 3:
                            block = extend(plain, addr(rng.randrange(90)))
                        else:  # a branch from some way below, that may win
                            parent = plain.main[-rng.randint(2, min(12, plain.height))]
                            for _ in range(rng.randint(1, 14)):
                                block = side_block(plain, parent, addr(rng.randrange(90)))
                                if not plain.add_block(block):
                                    break
                                n.chain.add_block(block)
                                parent = block.hash
                            continue
                        n.chain.add_block(block)
                self.same(n, plain)
                what = rng.choice(("stop", "cut", "cut", "damage", "lose", "old", "short", "live"))
                seen[what] = seen.get(what, 0) + 1
                if what == "cut":
                    after = f"{folder}-{n.chain.tip.hex()[-9:]}"
                    disk.after_the_cut(after, rng)
                    n._opened = False  # (that program is gone: it writes nothing more)
                    n.stop()
                    folder = after
                elif what == "live":  # damage under a node that is running
                    with n.chain.shelf._lock:
                        n.chain.shelf._cache.clear()
                    for name in os.listdir(folder):
                        if name.startswith("state.dat."):
                            with open(os.path.join(folder, name), "r+b") as f:
                                f.write(rng.randbytes(os.path.getsize(f.name)))
                    with contextlib.suppress(StateDamaged):
                        dict(n.chain.state().items())
                    self.same(n, plain)  # it has found out, and made them again
                    continue
                else:
                    n.stop()
                state_files = sorted(f for f in os.listdir(folder) if f.startswith("state.dat"))
                if what == "damage" and state_files:
                    path = os.path.join(folder, rng.choice(state_files))
                    if size := os.path.getsize(path):
                        with open(path, "r+b") as f:
                            f.seek(rng.randrange(size))
                            f.write(rng.randbytes(rng.choice((1, 600))))
                elif what == "lose" and state_files:
                    os.unlink(os.path.join(folder, rng.choice(state_files)))
                elif what == "old":
                    if earlier and earlier[0] == folder:
                        for name in state_files:
                            os.unlink(os.path.join(folder, name))
                        for name, raw in earlier[1].items():
                            with open(os.path.join(folder, name), "wb") as f:
                                f.write(raw)
                    else:
                        earlier = folder, {
                            name: files.read(os.path.join(folder, name), 10**8)
                            for name in state_files
                        }
                elif what == "short":  # the newest blocks are gone, the checkpoint knows them
                    path = os.path.join(folder, "blocks.dat")
                    with open(path, "r+b") as f:
                        f.truncate(max(100, os.path.getsize(path) - rng.choice((50, 2000))))
                disk = Disk(folder)
                with disk():
                    n = self.node(folder)
                    if what == "short":  # its neighbours give them again
                        for block in list(plain.blocks.values()):
                            with contextlib.suppress(chain_module.Orphan):
                                n.chain.add_block(block)
                if rng.random() < 0.5:  # (else damage is found by the next block)
                    try:
                        self.same(n, plain)
                    except StateDamaged:  # found only now: once more
                        self.same(n, plain)
                self.assertEqual(n._store.skipped, 0)
            n.stop()
        self.assertEqual(len(seen), 7, seen)

    def test_a_node_whose_disk_is_full_goes_on(self):
        plain = chain_module.Chain(PARAMS, Clock())
        n = self.node()
        self.grow(n, 60, plain)
        real = os.pwrite

        def full(fd, raw, at):
            if fd in [f.fd for f in n.chain.shelf._files.values()]:
                raise OSError(errno.ENOSPC, "No space left on device")
            return real(fd, raw, at)

        with mock.patch.object(shelf_module.os, "pwrite", full):
            block = chain_module.mine(n.chain.build_block(MINER), 0, 10**7)
            n.submit_block(block)
            plain.add_block(block)
            self.assertIn("No space left", n.last_disk_error)
            self.grow(n, 20, plain)
            self.same(n, plain)
        self.grow(n, 10, plain)
        self.assertIsNone(n.chain.shelf_error)
        self.same(n, plain)

    def test_memory_does_not_grow_with_the_accounts(self):
        n = self.node()
        self.grow(n, 90)
        self.assertEqual(len(n.chain.state()), 90)
        self.assertLess(in_memory(n.chain.state()._tree), 20)


if __name__ == "__main__":
    unittest.main()
