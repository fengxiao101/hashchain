"""Balances on the disk, so that memory need not hold them all.

The state is a tree in which every part is named by its hash and nothing is
ever changed in place (see state.py). So a part can be written to a file and
let go, as long as its hash is kept. Read again it is hashed again: it is
what it was, or it is refused.

**Nothing here is ever believed, and all of it may be lost.** The hash at the
top of a tree is in the header of a block, and the blocks say what the
balances are. If a file is damaged, missing or from elsewhere, the balances
are worked out again from the blocks (`chain.Chain.state`).

- `state.dat.1`, `state.dat.2`, ...: parts of trees, one after the other, only
  ever added to.
- `state.dat`: the checkpoint. Which trees there are, for which blocks, and
  how much of each file belongs to them. It is replaced in one step, and only
  after all that it speaks of is on the disk itself.

In memory stay the top levels of each tree (the crown), what was changed
since the last time, and a cache of fixed size.

**Tidying.** What is out of date stays in a file. When that is most of it,
a new file is begun, and what is still in use is carried over to it, one
256th of the tree at a time, for every tree that is kept. Until its turn has
come a 256th is still written to the old file, and from then on to the new
one: so nothing in the new file ever needs an old one. At the end nothing
else does either, and they go: after a checkpoint without them.
"""

import contextlib
import os
import re
import struct
import threading
from collections import OrderedDict

from . import files
from .encoding import H, HASH_LEN
from .state import Far, Gone, State, StateDamaged, _Branch, _hash

TAG = b"HCSTATE1\n"
CROWN = 8  # levels of each tree that stay in memory
SLICES = 1 << CROWN  # parts in which the rest is tidied
CACHED = 40_000  # parts read lately that are kept: some 25 MB
LEAST = 64 * 1024 * 1024  # files smaller than this together are not worth tidying
MOST_CHECKPOINT = 256 * 1024 * 1024  # more than one ever has
_CHILD = struct.Struct(">BIQ32s")  # kind, file, offset and size, hash
_EMPTY, _FAR, _BRANCH, _PACK = 0, 1, 2, 3


def rules_digest() -> bytes:
    """Of the parts of this program that say what a block does. With another
    version of them every block is worked through again, once."""
    parts = []
    for name in ("chain", "effort", "encoding", "exchange", "sig", "state", "witness"):
        try:
            with open(
                os.path.join(os.path.dirname(os.path.abspath(__file__)), name + ".py"), "rb"
            ) as f:
                parts.append(H(b"program", f.read()))
        except OSError:
            return os.urandom(HASH_LEN)  # not known, so never the same
    return H(b"rules", b"".join(parts))


class _File:
    """One of the files. Open as long as any part in it is named by anybody,
    so reading goes on even after its name is gone from the folder."""

    def __init__(self, shelf: "Shelf", number: int, fd: int, end: int):
        self.shelf, self.number, self.fd, self.end = shelf, number, fd, end
        self.unsure = False  # something in it may not be on the disk itself yet

    def __del__(self):
        with contextlib.suppress(OSError):
            os.close(self.fd)


class Kept:
    """A tree in the checkpoint: the block it belongs to, and what the chain
    wants to know about it."""

    def __init__(self, block_hash: bytes, height: int, when: int, state: State):
        self.block_hash, self.height, self.when, self.state = block_hash, height, when, state


def _child(node) -> bytes:
    return (
        _CHILD.pack(_EMPTY, 0, 0, bytes(HASH_LEN))
        if node is None
        else _CHILD.pack(_FAR, node.file.number, node.place, node.hash)
    )


class Shelf:
    """All calls but `fetch` come from whoever holds the node's lock."""

    def __init__(self, path: str, network_id: bytes, rules: bytes = bytes(HASH_LEN)):
        """`rules`: a digest of the program's own rules. A checkpoint made
        under others is not used: see `chain.rules_digest`."""
        self._path, self._about = os.path.abspath(path), bytes(network_id) + bytes(rules)
        self._files = {}  # number -> _File, those in use
        self._last = None  # the one that is added to
        self._new = None  # and that for the parts of the tree that are tidy, meanwhile
        self._cache, self._lock = OrderedDict(), threading.Lock()
        self.damaged = False  # found out while reading: everything must be made again
        self._after = 0  # bytes there were after the last tidying
        self._tidying = None  # the next part to carry over, or None
        self._first = 0  # files below this number are not needed any more
        self._due = 0  # bytes that tidying is behind

    # ---- reading -------------------------------------------------------

    def fetch(self, far: Far, depth: int):
        """That part, checked against its hash. Needs no lock."""
        key = far.file.number, far.place
        with self._lock:
            node = self._cache.get(key)
            if node is not None:
                self._cache.move_to_end(key)
        if node is not None:
            if node[0] == far.hash and node[1] == depth:
                return node[2]
        node = self._read(far, depth)
        self._remember([(far, depth, node)])
        return node

    def _remember(self, parts: list) -> None:
        with self._lock:
            for far, depth, node in parts:
                self._cache[far.file.number, far.place] = far.hash, depth, node
            while len(self._cache) > CACHED:
                self._cache.popitem(last=False)

    def _read(self, far: Far, depth: int):
        try:
            raw = os.pread(far.file.fd, far.place & 0xFFFF, far.place >> 16)
            if raw[:1] == b"P":
                node = raw[1:]
                if node and _hash(node, depth) == far.hash:
                    return node
            elif raw[:1] == b"B" and len(raw) == 1 + 2 * _CHILD.size:
                sides = [_CHILD.unpack_from(raw, 1 + i * _CHILD.size) for i in (0, 1)]
                if H(b"state-node", sides[0][3] + sides[1][3]) == far.hash:
                    return _Branch(
                        *(self._far(*side, far.file) for side in sides), (sides[0][3], sides[1][3])
                    )
        except Gone:
            raise
        except Exception:  # (a disk that does not read, bytes that are not even an entry)
            pass
        # (else it was found before, and made again)
        if self._files.get(far.file.number) is far.file:
            self.damaged = True
        raise StateDamaged(
            "what this node keeps on disk about balances is damaged; they are worked out again "
            "from the blocks"
        )

    def _far(self, kind: int, number: int, place: int, node_hash: bytes, said_in: _File = None):
        if kind == _EMPTY and node_hash == bytes(HASH_LEN):
            return None
        if kind != _FAR:
            raise ValueError("no such kind")
        file = self._files.get(number)
        if file is None:
            # Files in use name only files in use. One that is out of use may
            # name others that have gone, and whoever reads it has an old
            # snapshot. (Going by the number it names instead, one flipped bit
            # there was taken for that, and the node stood still for good.)
            if said_in and (
                said_in.number < self._first or self._files.get(said_in.number) is not said_in
            ):
                raise Gone("balances that old are not kept")
            raise ValueError("no such file")
        return Far(file, place, node_hash)

    # ---- writing -------------------------------------------------------

    def _begin(self) -> _File:
        number = 1 + max([self._first, *self._files], default=0)
        while os.path.lexists(self._named(number)):
            number += 1
        fd = files.open_ordinary(self._named(number), os.O_RDWR | os.O_CREAT | os.O_EXCL)
        self._files[number] = file = _File(self, number, fd, 0)
        return file

    def _named(self, number: int) -> str:
        return f"{self._path}.{number}"

    def put_away(self, states) -> int:
        """Write what these trees hold in memory below their crowns, and let
        go of it there. Returns how many bytes that took. Whatever fails, the
        trees stay as they were."""
        if self._last is None:
            self._last = self._begin()
        tidy = self._tidying or 0
        batches = [_Batch(self._last)] + ([_Batch(self._new)] if tidy else [])
        for number in range(SLICES):
            for state in states:
                self._slice(state._tree, number, batches[number < tidy])
        return sum(batch.done() for batch in batches)

    def tidy(self, states, written: int) -> None:
        """Do as much of the tidying as `written` bytes ask for. `states`:
        every tree that is kept, wherever."""
        if self._tidying is None:
            if self.size() <= max(LEAST, 2 * self._after):
                return
            self._new = self._begin()
            self._tidying, self._due = 0, 0
        self._due += 2 * written
        while self._due > 0 and self._tidying < SLICES:
            batch = _Batch(self._new, below=self._new.number)
            for state in states:
                self._slice(state._tree, self._tidying, batch)
            self._due -= batch.done() + 1000  # (an empty one is not free either)
            self._tidying += 1
        if self._tidying == SLICES:
            self._last, self._first = self._new, self._new.number
            self._tidying = self._new = None
            self._after = self.size()

    def _slice(self, node, number: int, batch: "_Batch") -> None:
        for depth in range(CROWN - 1):
            if not isinstance(node, _Branch):
                return
            node = node.right if number >> (CROWN - 1 - depth) & 1 else node.left
        if isinstance(node, _Branch):
            batch.replace(node, CROWN - 1, "right" if number & 1 else "left")

    def size(self) -> int:
        """Bytes in use. (Files that only wait for a checkpoint to go are not:
        counted, they had the tidying begin again as soon as it was done.)"""
        return sum(f.end for number, f in self._files.items() if number >= self._first)

    # ---- the checkpoint ------------------------------------------------

    def keep(self, kept: list, written_ever: int, left_out=()) -> None:
        """Make sure of all this, for the next start. The last of `kept` is
        the tip. `left_out`: see `chain.Chain.left_out`. Until it is done, the
        checkpoint before it counts."""
        self.put_away([k.state for k in kept])
        for file in self._files.values():
            if file.unsure:
                files.to_disk(file.fd)
                file.unsure = False
        files.folder_to_disk(self._path)
        parts = [self._about, struct.pack(">QQI", self._after, written_ever, self._first)]
        # (With how far the tidying has got: a node that was restarted now and
        # then began it anew each time, and had one more file each time.)
        parts.append(
            struct.pack(
                ">III",
                *(
                    (0, 0, self._last.number)
                    if self._tidying is None
                    else (1 + self._tidying, self._new.number, self._last.number)
                ),
            )
        )
        used = sorted((n, f.end) for n, f in self._files.items() if n >= self._first)
        parts.append(
            struct.pack(">I", len(used)) + b"".join(struct.pack(">IQ", *each) for each in used)
        )
        parts.append(struct.pack(">I", len(kept)))
        for k in kept:
            parts.append(k.block_hash + struct.pack(">QQQ", k.height, k.when, len(k.state)))
            self._write_crown(k.state._tree, parts)
        parts.append(struct.pack(">I", len(left_out)) + b"".join(sorted(left_out)))
        body = b"".join(parts)
        files.replace(self._path, TAG + body + H(b"state-checkpoint", body))
        for number in [n for n in self._files if n < self._first]:
            del self._files[number]
            with contextlib.suppress(OSError):
                os.unlink(self._named(number))

    def _write_crown(self, node, parts: list) -> None:
        if isinstance(node, _Branch):
            parts.append(bytes([_BRANCH]))
            self._write_crown(node.left, parts)
            self._write_crown(node.right, parts)
        elif isinstance(node, bytes):
            parts.append(struct.pack(">BH", _PACK, len(node)) + node)
        else:
            parts.append(_child(node))

    def open(self):
        """(trees kept, entries ever written, left out) as of the last
        checkpoint, or None if there is none that can be used. Then
        everything is empty."""
        try:
            found = self._open()
        except Exception:  # whatever is wrong with it: the blocks are there
            found = None
        if found is None:
            # (what was opened is closed first: it may be too many)
            self._files, self._last, self._new = ({}, None, None)
            self.renew()
            return None
        self._remove_others()
        return found

    def _open(self):
        raw = files.read(self._path, MOST_CHECKPOINT)
        body, check = raw[len(TAG) : -HASH_LEN], raw[-HASH_LEN:]
        if (
            not raw.startswith(TAG)
            or check != H(b"state-checkpoint", body)
            or not body.startswith(self._about)
        ):
            return None
        at = len(self._about)

        def take(form):
            nonlocal at
            found = struct.unpack_from(form, body, at)
            at += struct.calcsize(form)
            return found

        self._after, written_ever, self._first = take(">QQI")
        tidying, new, last = take(">III")
        for _ in range(take(">I")[0]):
            number, end = take(">IQ")
            fd = files.open_ordinary(self._named(number), os.O_RDWR)
            file = self._files[number] = _File(self, number, fd, end)
            if os.fstat(fd).st_size < end:
                return None
        self._last = self._files[last]  # (what was written after the checkpoint is written over)
        if tidying:
            self._tidying, self._new = tidying - 1, self._files[new]

        def crown(depth):
            nonlocal at
            kind = body[at]
            if kind == _BRANCH and depth < CROWN:
                at += 1
                return _Branch(crown(depth + 1), crown(depth + 1))
            if kind == _PACK:
                _, size = take(">BH")
                at += size
                return body[at - size : at]
            return self._far(*take(_CHILD.format))

        kept = []
        for _ in range(take(">I")[0]):
            block_hash = body[at : at + HASH_LEN]
            at += HASH_LEN
            height, when, count = take(">QQQ")
            state = State()
            state._tree, state._count = crown(0), count
            kept.append(Kept(block_hash, height, when, state))
        (count,) = take(">I")
        left_out = {body[at + i : at + i + HASH_LEN] for i in range(0, HASH_LEN * count, HASH_LEN)}
        at += HASH_LEN * count
        return (kept, written_ever, left_out) if at == len(body) and kept else None

    def renew(self) -> None:
        """Begin again with nothing. The checkpoint goes first."""
        with contextlib.suppress(FileNotFoundError):
            os.unlink(self._path)
        files.folder_to_disk(self._path)
        # (No number is used twice in one run: parts of the old files may still be named.)
        self._first = 1 + max([self._first, *self._files], default=0)
        self._files, self._last, self._new, self._after, self._tidying = {}, None, None, 0, None
        with self._lock:
            self._cache.clear()
        self.damaged = False
        self._remove_others()

    def _remove_others(self) -> None:
        """Files of ours that no checkpoint speaks of: from before a crash."""
        folder, name = os.path.split(self._path)
        for entry in os.listdir(folder):
            match = re.fullmatch(re.escape(name) + r"\.([1-9][0-9]{0,9})", entry, re.ASCII)
            if match and int(match[1]) not in self._files:
                with contextlib.suppress(OSError):
                    os.unlink(os.path.join(folder, entry))


class _Batch:
    """Parts that are written together, and only then let go in memory."""

    def __init__(self, file: _File, below: int = 0):
        self._file, self._below = file, below  # what is in files before that is carried over
        self._parts, self._size = [], 0
        self._moved = {}  # id of a part in memory, or place of a far one -> where it is now
        self._fresh, self._swaps = [], []

    def replace(self, branch: _Branch, depth: int, side: str) -> None:
        """Have what is on that side of this branch written."""
        _hash(branch, depth)  # (now it knows its hashes)
        self._swaps.append((branch, side, self.carry(getattr(branch, side), depth + 1)))

    def _add(self, raw: bytes, node_hash: bytes) -> Far:
        if len(raw) > 0xFFFF:
            raise ValueError("a part too large to write")  # (none is: twelve entries)
        far = Far(self._file, (self._file.end + self._size) << 16 | len(raw), node_hash)
        self._parts.append(raw)
        self._size += len(raw)
        return far

    def carry(self, node, depth: int):
        """Where that part is on the disk, once it is there. What is far
        already stays where it is, unless that is an old file."""
        if node is None:
            return None
        if isinstance(node, Far):
            if node.file.number >= self._below:
                return node
            key = node.file.number, node.place
            far = self._moved.get(key)
            if far is None:
                raw = os.pread(node.file.fd, node.place & 0xFFFF, node.place >> 16)
                if raw[:1] != b"P":  # (a pack is copied as it is: whoever reads it checks it)
                    near = node.file.shelf.fetch(node, depth)
                    raw = (
                        b"B"
                        + _child(self.carry(near.left, depth + 1))
                        + _child(self.carry(near.right, depth + 1))
                    )
                far = self._moved[key] = self._add(raw, node.hash)
            return far
        far = self._moved.get(id(node))
        if far is None:
            if isinstance(node, _Branch):
                node_hash = _hash(node, depth)
                left, right = self.carry(node.left, depth + 1), self.carry(node.right, depth + 1)
                far = self._add(b"B" + _child(left) + _child(right), node_hash)
                self._swaps += [(node, "left", left), (node, "right", right)]
            else:
                far = self._add(b"P" + node, _hash(node, depth))
            # (held here as well, or another could get its id)
            self._fresh.append((far, depth, node))
            self._moved[id(node)] = far
        return far

    def done(self) -> int:
        if self._parts:
            raw, at = memoryview(b"".join(self._parts)), self._file.end
            self._file.unsure = True
            while raw:
                wrote = os.pwrite(self._file.fd, raw, at)
                if wrote <= 0:
                    raise OSError("short write to the state file")
                raw, at = raw[wrote:], at + wrote
            self._file.end = at
        for branch, side, part in self._swaps:
            setattr(branch, side, part)  # the same, only elsewhere
        self._file.shelf._remember(self._fresh)
        return self._size
