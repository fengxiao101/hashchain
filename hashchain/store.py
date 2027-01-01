"""Blocks on disk: an append-only file, with only an index kept in memory.

The file is a sequence of records, each a marker, a 4-byte length
and one encoded block. The marker is 16 random bytes chosen when the file
is made and kept at its start. It has to be unguessable: transactions are
written by strangers, and with a fixed marker a payment could carry bytes
that look like the start of a record. Nothing read from it is trusted: on start every
record goes back through validation, and the file is repaired before
anything is added. The marker lets reading pick up again after a damaged
stretch, so one bad length field cannot hide every block stored after it.

Two failures are handled:

- A crash while a block was being written leaves a cut-short record at the
  end. It is truncated away. Appending after it instead would hide every
  later block from the next start.
- Restart must not take longer and longer. Every record ends with a seal
  that only this file's secret can make, written after the block passed
  full validation. On start, a sealed block has everything re-checked
  except its signatures: proof-of-work, every rule, every balance, and the
  roots that tie the stored signatures to the header. A record with no
  valid seal gets the full check. What this trusts is stated at `_seal`.
- A record that does not validate is skipped and LEFT IN THE FILE. It is
  never deleted: "does not validate" can also mean "this machine cannot
  check it right now" (its clock is behind, or OpenSSL is missing), and
  deleting on that would erase a good chain. Skipped records are counted
  so the operator can be told.

**In pieces.** Nearly all of a block is signatures, which are checked once. A
node that is told to forget old ones (`--keep-signatures`) starts a new file
now and then: `blocks.dat`, `blocks.dat.piece-1`, `blocks.dat.piece-2`. When every block
of one lies deep enough it is written again as `blocks.dat.piece-1.slim`, with 32
bytes in place of each signature, and then the old file goes. The new one is
whole and on the disk before that, under its own name, so whatever happens in
between, the next start finds each block at least once. A slim record can only
be believed under this node's seal: nobody could check its signatures again.
"""

import contextlib
import errno
import hashlib
import hmac
import mmap
import os
import re
import struct
import tempfile
import threading
from collections import OrderedDict

from . import files
from .chain import tx_root, witness_commitment
from .index import Column, Hashes
from .encoding import DecodeError, H
from .state import CannotCheck, StateDamaged

MAX_RECORD = 3 * 1024 * 1024
FILE_TAG = b"HCBLOCKS3\n"  # starts the file, followed by this file's own marker
SLIM_TAG = b"HCSLIMBL1\n"  # the same for a file of blocks without their signatures
PIECE_BYTES = 512 * 1024 * 1024  # a node that forgets starts a new file after this much
UNDER_WAY = ".forgetting-"  # how a file being written again is called until it is whole
AT_ONCE = 5000  # places in the index that change under one hold of the node's lock
LOOSE_BYTES = 1_000_000  # with `loose`, at most about so much is written before it is made sure of.
#                                  (Less than MAX_TRIM with one more block: see `_load`.)
MOST_PIECES = 999_999_999  # as many digits as `_found` reads
ROOM_LEFT = 20_000_000  # bytes of the disk that writing a file again leaves for new blocks: some
#                                  (More, and a nearly full disk never got the room that this
#                                  frees.)
OPEN_PIECES = 32  # files held open for reading
SEAL_LEN = 32  # ends every record: see DiskBlocks._seal
MARKER_LEN = 16
HEAD = MARKER_LEN + 4
HEADERS_IN_MEMORY = 4096  # the rest are read from the file when somebody asks
# A write cut short is at most one record. More than this is never trimmed.
MAX_TRIM = HEAD + MAX_RECORD + 32
HASH_BYTES = 32
SIZE, OFFSET = (1 << 24) - 1, (1 << 48) - 1  # parts of a place in the index
START = len(FILE_TAG) + MARKER_LEN + 32  # tag, marker, network: what every record depends on


class Damaged(OSError):
    """A stored block is not what was stored. A peer's copy can take its
    place (see `mend`); else it is left out at the next start."""

    def __init__(self, block_hash: bytes):
        super().__init__(
            "a stored block is damaged on disk. It is asked for again from peers; if this message "
            "stays, restart this node"
        )
        self.block_hash = block_hash


class _Open:
    """An open file, closed when the last reader lets go of it. (A stranger's
    request reads without any lock. A closed number could by then be that of
    another file.)"""

    def __init__(self, fd: int):
        self.fd = fd

    def __del__(self):
        os.close(self.fd)


class Piece:
    """One of the files the blocks are in."""

    def __init__(self, path: str, slim: bool = False):
        self.path, self.slim, self.tag = path, slim, SLIM_TAG if slim else FILE_TAG
        self.marker = None
        self.top = 0  # the greatest height of a block in it
        self.skipped = 0  # records in it that are not in use: such a file is never let go


class DiskBlocks:
    """Looks like a dictionary of block hash -> block, but bodies stay on disk.

    Genesis (height 0) is never written: every node derives it from the
    network's rules.
    """

    def __init__(
        self,
        path: str,
        decode,
        cache_size: int = 128,
        network_id: bytes = bytes(32),
        decode_slim=None,
        piece_bytes: int = None,
        older_ids=(),
        by_rules=None,
    ):
        """`network_id` (32 bytes) names the network the file belongs to. It is written at the start
        of a new file and checked on every later start, so a node started with the wrong settings
        stops with a clear message instead of finding every stored block unreadable. `older_ids`:
        what earlier versions called it; `by_rules`: its ids had it begun with other rules.
        `decode_slim` reads a block without signatures. With `piece_bytes` a new file is started
        after about so many bytes."""
        self._path, self._decode, self._cache_size = path, decode, cache_size
        self._network_id, self._older_ids, self._by_rules = (
            bytes(network_id),
            older_ids,
            by_rules or {},
        )
        self.hashes = Hashes()
        # block hash -> file, offset of the block bytes in it, and size, in one number (24, 48 and
        # 24 bits)
        self._index = Column(self.hashes, 12)
        self._decode_slim, self._piece_bytes = decode_slim, piece_bytes
        self._pieces = [Piece(path)]  # never shortened or reordered: the index counts on it
        self._open, self._opening = OrderedDict(), threading.Lock()
        self._memory = {}  # blocks kept only in memory (genesis)
        self._cache = OrderedDict()
        self._adopting = None  # during load: where the record being checked sits
        self._ready = self._closed = False  # open for new blocks; done with
        # Far behind the tip, blocks need not be on the disk one by one: what
        # a power cut takes is fetched again. Set only while such a block is
        # stored. `_since`: from where on the file is not surely on the disk
        # yet, or None; `_failed`: a flush did not go well since then.
        self.loose, self._since, self._failed = False, None, False
        self._seal_key = None
        self.sealed_now = 0
        self._duplicates = set()
        self.repaired = None  # after load: None or "truncated"
        self.skipped = 0  # after load: stored records that did not validate

    # ---- files ---------------------------------------------------------

    @property
    def marker(self):
        return self._pieces[0].marker

    def _file(self, piece: Piece, flags: int = os.O_RDWR) -> _Open:
        """That file, open. Whoever uses it holds on to what this returns."""
        with self._opening:
            if self._closed:
                raise OSError(errno.EBADF, "the block store is closed")
            found = self._open.get(piece)
            if found is None:
                found = self._open[piece] = _Open(files.open_ordinary(piece.path, flags))
            self._open.move_to_end(piece)
            while len(self._open) > OPEN_PIECES:
                self._open.popitem(last=False)
            return found

    def _found(self) -> list:
        """The files there are, in the order in which they were begun. Of the
        same number, the one with signatures first."""
        folder, name = os.path.split(os.path.abspath(self._path))
        others = []
        for entry in os.listdir(folder):
            if entry.startswith(UNDER_WAY):  # (a crash: what it was made from is still there)
                os.unlink(os.path.join(folder, entry))
            match = re.fullmatch(
                re.escape(name) + r"(?:\.piece-([1-9][0-9]{0,8}))?(\.slim)?", entry, re.ASCII
            )
            if match and entry != name:
                others.append((int(match[1] or 0), bool(match[2])))
        return [self._pieces[0]] + [Piece(self._named(n, slim), slim) for n, slim in sorted(others)]

    def _named(self, number: int, slim: bool = False) -> str:
        return self._path + (f".piece-{number}" if number else "") + (".slim" if slim else "")

    @staticmethod
    def _number(piece: Piece) -> int:
        found = re.search(r"\.piece-([0-9]+)(\.slim)?$", piece.path)
        return int(found[1]) if found else 0

    def _begin(self) -> None:
        """Start a new file for the blocks to come, under a name that nothing
        has and that the next start will know."""
        used = {self._number(p) for p in self._pieces if p}
        number = 1 + max(used, default=0)
        while (
            number > MOST_PIECES
            or number in used
            or any(os.path.lexists(self._named(number, slim)) for slim in (False, True))
        ):
            number = 1 if number > MOST_PIECES else number + 1
        piece = Piece(self._named(number))
        piece.marker = os.urandom(MARKER_LEN)
        files.create(piece.path, FILE_TAG + piece.marker + self._network_id)
        self._keep_start(piece, FILE_TAG + piece.marker + self._network_id)
        self._pieces.append(piece)

    # ---- start-up ------------------------------------------------------

    def _seal(self, raw: bytes, slim: bool = False) -> bytes:
        """Proof that this node wrote these exact bytes after checking them.

        A keyed hash under a secret kept in its own file beside the block
        file, readable by the owner only. It lets a restart skip
        re-verifying signatures it verified before.

        The key is deliberately NOT in the block file. A block file that
        arrives from somewhere else (a download, a backup, a copy from
        another machine) therefore carries no valid seals, and every block
        in it gets the full check, after which it is sealed under this
        node's own key.

        What is still trusted: someone who can read the key file and write
        the block file could seal a block with false signatures, and this
        node alone would follow it. `--full-check` re-verifies everything
        regardless, leaves out what has no signatures to verify, and seals
        what is good under a new key: else the next start would believe again
        what this one refused.
        """
        return hmac.new(self._seal_key, SLIM_TAG + raw if slim else raw, hashlib.sha256).digest()

    def _new_seal_key(self) -> None:
        """No seal there is counts any more. The first key is kept beside it:
        if nobody can give the old blocks again, it still vouches for them."""
        path, kept = self._path + ".sealkey", self._path + ".sealkey.before-full-check"
        if os.path.lexists(path) and not os.path.lexists(kept):
            os.rename(path, kept)
        files.replace(path, os.urandom(32))

    def _load_seal_key(self) -> None:
        path = self._path + ".sealkey"
        key = b""
        try:
            fd = files.open_ordinary(path, os.O_RDONLY)
            with os.fdopen(fd, "rb") as f:
                os.fchmod(f.fileno(), 0o600)  # readable by the owner only, whatever it was
                key = f.read(64)
        except FileNotFoundError:
            pass
        except files.NotOrdinary:
            raise RuntimeError("the seal key file is a link; it must be an ordinary file") from None
        if len(key) == 0:
            # No key yet (or a crash left an empty file): make one. A new
            # key only means stored blocks get the full check once more.
            key = os.urandom(32)
            files.replace(path, key)
        elif len(key) != 32:
            raise RuntimeError(
                "the seal key file is damaged; remove it to have every stored block checked in "
                "full and sealed afresh"
            )
        self._seal_key = key

    def load(self, accept, doubt: bool = False) -> int:
        """Pass every stored block to `accept(block, sealed)`, which validates
        it and stores it back here (returning True) or refuses it (False or
        any exception). `sealed` says the record carries this file's seal.
        Returns how many were kept. Then repair the file and open it for
        appending. With `doubt` no seal counts, now or later."""
        try:
            if doubt:
                self._new_seal_key()
            self._load_seal_key()
            found = self._found()
            # Without `blocks.dat` this is a new folder, or its blocks have
            # been written again as `blocks.dat.slim`: then none is made.
            self._pieces = found if os.path.lexists(self._path) or len(found) == 1 else found[1:]
            kept, waiting, unsealed = 0, [], []
            for number, piece in enumerate(self._pieces):
                # Never through a link: that could be somebody else's file.
                try:
                    self._file(piece, os.O_RDWR | os.O_CREAT)
                except files.NotOrdinary:
                    raise RuntimeError(
                        "the block file is a link; it must be an ordinary file"
                    ) from None
                kept += self._load(number, piece, accept, waiting, unsealed)
            kept += self._try_again(accept, waiting, unsealed)
            self._seal_now(unsealed)
        except BaseException:
            self.close()
            raise
        self.skipped = sum(p.skipped for p in self._pieces)
        self._ready = True
        return kept

    def _load(self, number: int, piece: Piece, accept, waiting: list, unsealed: list) -> int:
        """Read one file. What does not fit yet is added to `waiting`."""
        opened = self._file(piece)
        fd, tag = opened.fd, piece.tag
        kept, good_end = 0, 0
        size_on_disk = os.fstat(fd).st_size
        start = START
        head = self._mended_start(piece, fd, os.pread(fd, start, 0), size_on_disk)
        if head and not (head.startswith(tag) or tag.startswith(head)):
            raise RuntimeError(
                "the block file is in an unknown format; move it aside to start afresh"
            )
        if size_on_disk < start:
            # New (or a file whose very first write was cut short): start it.
            piece.marker = os.urandom(MARKER_LEN)
            os.ftruncate(fd, 0)
            head = tag + piece.marker + self._network_id
            os.pwrite(fd, head, 0)
            files.to_disk(fd)
            files.folder_to_disk(piece.path)
            size_on_disk = start
        else:
            piece.marker = head[len(tag) : len(tag) + MARKER_LEN]
            if head[len(tag) + MARKER_LEN :] in self._older_ids:
                raise RuntimeError(
                    "this data folder was made by an earlier version of this program, whose rules "
                    "for blocks were others. This version cannot go on with it, and has left it "
                    "as it was. For the network with the new rules give --data another folder. "
                    "Coins of the old one are there only, for the version that made them"
                )
            began = self._by_rules.get(head[len(tag) + MARKER_LEN :])
            if began is not None:
                raise RuntimeError(
                    f"this data folder is of a network that began with edition {began} of the "
                    f"rules. It is all right, and nothing in it was changed: say --rules {began}, "
                    "here and with every other command for that network"
                )
            if head[len(tag) + MARKER_LEN :] != self._network_id:
                raise RuntimeError(
                    "this data folder belongs to a different network; check --network, --bits, "
                    "--spacing, --memory, --rules and --aggregate"
                )
        good_end = start
        MAGIC = piece.marker
        if size_on_disk > start:
            with mmap.mmap(fd, 0, access=mmap.ACCESS_READ) as data:
                offset = start
                while True:
                    offset = data.find(MAGIC, offset)
                    if offset < 0 or offset + HEAD > size_on_disk:
                        break
                    size = struct.unpack(">I", data[offset + MARKER_LEN : offset + HEAD])[0]
                    end = offset + HEAD + size + SEAL_LEN
                    if size > MAX_RECORD or end > size_on_disk:
                        offset += 1  # not a real record start (or one cut short): look further
                        continue
                    raw = data[offset + HEAD : end - SEAL_LEN]
                    sealed = hmac.compare_digest(
                        self._seal(raw, piece.slim), data[end - SEAL_LEN : end]
                    )
                    try:
                        block = self._read_as(piece, raw)
                    except Exception:
                        # Unreadable, but a whole record: it is skipped, never
                        # trimmed away. (Only a record that runs past the end
                        # of the file is a write cut short.) Its length may be
                        # the damaged part, so the search goes on from the
                        # next byte rather than from where it claims to end.
                        good_end = max(good_end, end)
                        piece.skipped += 1
                        offset += 1
                        continue
                    good_end = max(good_end, end)
                    place = number << 72 | offset + HEAD << 24 | size
                    outcome = self._try(accept, block, place, sealed)
                    if outcome:
                        kept += 1
                        if not sealed:
                            unsealed.append(place)
                    elif outcome is not None:  # None: a second copy of a block we hold
                        waiting.append((place, sealed))
                    offset = end
            data_tail = os.pread(fd, HEAD, good_end)
            # Whatever follows the last readable record is a write cut short,
            # and a write is one record at most. Anything larger is not a
            # torn tail but damage (to the marker in the header, say), and
            # trimming it would erase a chain: stop instead.
            tail = size_on_disk - good_end
            torn = False
            if 0 < tail <= MAX_TRIM:
                # One torn record looks like this: it starts with our marker
                # (as far as it got) and, if its length was written, that
                # length runs past the end of the file.
                begun = data_tail[:HEAD]
                if len(begun) < MARKER_LEN:
                    torn = piece.marker.startswith(begun)
                elif begun[:MARKER_LEN] == piece.marker:
                    torn = len(begun) < HEAD or (
                        good_end + HEAD + struct.unpack(">I", begun[MARKER_LEN:HEAD])[0] + SEAL_LEN
                        > size_on_disk
                    )
                # A power cut can also leave the file longer without what was
                # to be written there: nothing but zeros.
                torn = torn or not any(os.pread(fd, tail, good_end))
            if tail > MAX_TRIM or (good_end == start and tail and not torn):
                raise RuntimeError(
                    "the block file is damaged and no record in it can be read; nothing was "
                    "deleted. Move it aside to start afresh."
                )
            if size_on_disk > good_end:
                os.ftruncate(fd, good_end)
                files.to_disk(fd)
                self.repaired = "truncated"
        self._keep_start(piece, head)
        return kept

    def _try_again(self, accept, waiting: list, unsealed: list) -> int:
        """A skipped block may only have been waiting for a parent stored
        after it. Try again until nothing more fits."""
        kept, progress = 0, True
        while waiting and progress:
            progress, left = False, []
            for place, sealed in waiting:
                piece, raw = self._at(place)
                if self._try(accept, self._read_as(piece, raw), place, sealed):
                    kept, progress = kept + 1, True
                    if not sealed:
                        unsealed.append(place)
                # (a second copy of a block we now hold is not a fault)
                elif place not in self._duplicates:
                    left.append((place, sealed))
            waiting = left
        for place, _ in waiting:
            self._pieces[place >> 72].skipped += 1
        return kept

    def _seal_now(self, unsealed: list) -> None:
        """Blocks that just passed the full check (a file from elsewhere, or
        a lost key) are sealed now, so the next start is quick."""
        for number in sorted({place >> 72 for place in unsealed}):
            opened = self._file(self._pieces[number])
            for place in unsealed:
                if place >> 72 == number:
                    piece, raw = self._at(place)
                    os.pwrite(
                        opened.fd, self._seal(raw, piece.slim), (place >> 24 & OFFSET) + len(raw)
                    )
            files.to_disk(opened.fd)
        self.sealed_now = len(unsealed)

    # The first 57 bytes of the file say how to read all the rest. A second
    # copy is kept beside it, with a checksum, so that damage there (one bad
    # sector) does not cost every block.

    def _mended_start(self, piece: Piece, fd: int, head: bytes, size_on_disk: int) -> bytes:
        """The start of the file, put right from the copy if it is damaged."""
        try:
            kept = files.read(piece.path + ".start", START + HASH_BYTES + 1)
        except OSError:
            return head
        copy, check = kept[:START], kept[START:]
        if (
            len(copy) != START
            or check != H(b"block-file-start", copy)
            or copy == head
            or size_on_disk <= START
        ):
            return head

        # Which is right? The one whose marker the records carry. (A block
        # file put here from elsewhere rightly differs from an old copy.)
        def markers_at(marker):
            with mmap.mmap(fd, 0, access=mmap.ACCESS_READ) as data:
                return data.find(marker, START)

        ours, theirs = (part[len(FILE_TAG) : len(FILE_TAG) + MARKER_LEN] for part in (head, copy))
        if markers_at(theirs) < 0 or (ours != theirs and markers_at(ours) >= 0):
            return head
        os.pwrite(fd, copy, 0)
        files.to_disk(fd)
        self.repaired = "start"
        return copy

    def _keep_start(self, piece: Piece, head: bytes) -> None:
        path = piece.path + ".start"
        want = head + H(b"block-file-start", head)
        try:
            if files.read(path, len(want) + 1) == want:
                return
        except OSError:
            pass
        try:
            files.replace(path, want)
        except OSError:
            pass  # good to have, not worth stopping for

    def _try(self, accept, block, place: int, sealed: bool = False):
        """True if stored, False if refused, None if it is a duplicate."""
        self._adopting = place
        try:
            outcome = accept(block, sealed)
            if outcome is None:
                self._duplicates.add(place)
            return None if outcome is None else bool(outcome)
        except CannotCheck as error:  # says nothing about the block: do not go on without it
            raise RuntimeError(
                f"{error}. Nothing was changed; start again when that is mended"
            ) from None
        except StateDamaged:  # nor does this: the balances are to be worked out again
            raise
        except Exception:  # hostile bytes: any failure is a refusal
            return False
        finally:
            self._adopting = None

    def close(self) -> None:
        if self._ready:
            with contextlib.suppress(OSError):
                self.settle()
        self._ready = False
        with self._opening:
            self._closed = True
            self._open.clear()

    # ---- dictionary behaviour -------------------------------------------

    def __contains__(self, block_hash: bytes) -> bool:
        return block_hash in self._index or block_hash in self._memory

    def __len__(self) -> int:
        return len(self._index) + len(self._memory)

    def __setitem__(self, block_hash: bytes, block) -> None:
        if block.header.height == 0:
            self._memory[block_hash] = block
            return
        if block_hash in self._index:
            return
        if self._adopting is not None:
            place = self._adopting
        else:
            if not self._ready:
                raise RuntimeError("block store is not open")
            raw = block.encode()
            number, opened = self._last()
            if self._piece_bytes and os.fstat(opened.fd).st_size >= self._piece_bytes:
                self.settle()
                self._begin()
                number, opened = self._last()
            record = self._record(self._pieces[number], raw)
            # Where this record starts is read from the file itself each
            # time. If an earlier write failed part-way, a remembered
            # position would be wrong for every block after it.
            begin = os.fstat(opened.fd).st_size
            if os.pwrite(opened.fd, record, begin) != len(record):
                raise OSError("short write to the block file")
            if self._since is None:
                self._since = begin
            # The first of a file never waits: with nothing readable in it a
            # file is taken for a damaged one.
            if (
                not self.loose
                or not self._pieces[number].top
                or begin + len(record) - self._since >= LOOSE_BYTES
            ):
                self.settle()  # on disk before we tell anyone we have it
            place = number << 72 | begin + HEAD << 24 | len(raw)
        piece = self._pieces[place >> 72]
        piece.top = max(piece.top, block.header.height)
        self._index[block_hash] = place
        self._remember(block_hash, block)

    def settle(self) -> None:
        """Return only once every stored block is on the disk itself."""
        if self._since is None:
            return
        fd = self._last()[1].fd
        if self._failed:
            # A system may report a failed flush once and call the next one
            # good, with the bytes never written. So they are written again.
            end = os.fstat(fd).st_size
            for at in range(self._since, end, 1 << 20):
                part = os.pread(fd, min(1 << 20, end - at), at)
                if os.pwrite(fd, part, at) != len(part):
                    raise OSError("short write to the block file")
        self._failed = True
        files.to_disk(fd)
        self._since, self._failed = None, False

    @property
    def unsettled(self) -> bool:
        """Whether there is something that `settle` would write."""
        return self._since is not None

    def _last(self) -> tuple:
        """Where new blocks go: (number, open file)."""
        for number in range(len(self._pieces) - 1, -1, -1):
            if self._pieces[number] is not None and not self._pieces[number].slim:
                return number, self._file(self._pieces[number])
        self._begin()
        return len(self._pieces) - 1, self._file(self._pieces[-1])

    def _read_as(self, piece: Piece, raw: bytes):
        return self._decode_slim(raw) if piece.slim else self._decode(raw)

    def _at(self, place: int) -> tuple:
        """(file, bytes) of what is stored there."""
        piece = self._pieces[place >> 72]
        opened = self._file(piece)
        return piece, os.pread(opened.fd, place & SIZE, place >> 24 & OFFSET)

    def _stored(self, block_hash: bytes):
        """(file, bytes) as they are on the disk, or None if there is no such
        block. Needs no lock: a file that was let go in the meantime is
        looked for once more, and the index then says where the block is."""
        for _ in range(3):
            place = self._index.get(block_hash)
            if place is None:
                return None
            try:
                return self._at(place)
            except (FileNotFoundError, AttributeError):
                continue  # its file has just been replaced
        raise Damaged(block_hash)

    def raw(self, block_hash: bytes):
        """A block's bytes as stored, or None (also if its signatures were
        forgotten). Keeps nothing, so it needs no lock: for strangers who ask
        for blocks, old ones above all."""
        found = self._memory.get(block_hash) or self._cache.get(block_hash)
        if found is not None:
            return None if found.forgotten else found.encode()
        stored = self._stored(block_hash)
        if stored is None or stored[0].slim:
            return None
        self._whole(*stored, block_hash)
        return stored[1]

    def slim(self, block_hash: bytes):
        """The same without the signatures, or None."""
        found = self._memory.get(block_hash) or self._cache.get(block_hash)
        if found is None:
            stored = self._stored(block_hash)
            if stored is None:
                return None
            found = self._whole(*stored, block_hash)
        return found.slim()

    def mend(self, block_hash: bytes, raw: bytes) -> None:
        """Put a peer's copy of a damaged block in its place. Its hash stands
        for every byte, so it is what was there or it is refused. The whole
        record is written, not only the block: with the few bytes before it
        damaged too, the next start would not find it, nor what follows."""
        place = self._index[block_hash]
        piece = self._pieces[place >> 72]
        block = self._whole(Piece(""), raw, block_hash)  # (a whole one, whatever the file is)
        if piece.slim:  # (its signatures stay forgotten)
            raw = block.slim()
        if len(raw) != place & SIZE:
            raise Damaged(block_hash)
        opened = self._file(piece)
        os.pwrite(opened.fd, self._record(piece, raw), (place >> 24 & OFFSET) - HEAD)
        files.to_disk(opened.fd)
        if not self.sound(block_hash):  # is it there now?
            raise Damaged(block_hash)

    def _record(self, piece: Piece, raw: bytes) -> bytes:
        return piece.marker + struct.pack(">I", len(raw)) + raw + self._seal(raw, piece.slim)

    def sound(self, block_hash: bytes) -> bool:
        """Whether the next start will find this block as it should be."""
        place = self._index[block_hash]
        try:
            piece, raw = self._at(place)
            self._whole(piece, raw, block_hash)
        except Damaged:
            return False
        opened = self._file(piece)
        return os.pread(
            opened.fd, HEAD + len(raw) + SEAL_LEN, (place >> 24 & OFFSET) - HEAD
        ) == self._record(piece, raw)

    def beside(self, hashes: list) -> list:
        """The blocks stored just before and just after each of these.
        (Damage comes by the sector, not by the block.) Reads the whole
        index, so once for all of them."""
        places = [self._index[h] for h in hashes]
        starts = {place >> 24 for place in places}  # (file and offset together)
        ends = {(place >> 24) + (place & SIZE) + SEAL_LEN + HEAD for place in places}
        return [
            other
            for other, place in self._index.items()
            if (place >> 24) in ends or (place >> 24) + (place & SIZE) + SEAL_LEN + HEAD in starts
        ]

    def _whole(self, piece: Piece, raw: bytes, block_hash: bytes):
        """The block, if every byte of it is what its hash stands for: the
        header by the hash, and the payments and signatures by the header.
        (With only the header looked at, one flipped bit in an amount gave
        wrong balances for every block after it, and no reason why.)"""
        try:
            block = self._read_as(piece, raw)
        except DecodeError:
            block = None
        if (
            block is None
            or block.hash != block_hash
            or block.header.tx_root != tx_root(block.txs)
            or block.header.wit_root != witness_commitment(block)
        ):
            raise Damaged(block_hash)
        return block

    def where(self, block_hash: bytes) -> tuple:
        """(offset, size) of the block's bytes in its file."""
        place = self._index[block_hash]
        return place >> 24 & OFFSET, place & SIZE

    # ---- forgetting signatures -------------------------------------------

    def forgotten_to(self) -> int:
        """The greatest height at which signatures may be missing, or 0."""
        return max((p.top for p in self._pieces if p and p.slim), default=0)

    def forgettable(self, height: int) -> list:
        """Files whose blocks are all at `height` or below. Not the one that
        new blocks go to, and none with a record that is not in use, in it or
        in the other file of its number: that may be a block this machine
        cannot check today."""
        last = self._last()[0]
        held = {self._number(p) for p in self._pieces if p and p.skipped}
        return [
            n
            for n, p in enumerate(self._pieces)
            if p and n != last and not p.slim and self._number(p) not in held and p.top <= height
        ]

    def forget(self, number: int, lock) -> int:
        """Write that file again without signatures and let the old one go.
        Returns how many bytes that saved. THE CALLER holds no lock; `lock` is
        taken for moments in which the index changes."""
        old = self._pieces[number]
        new = Piece(self._named(self._number(old), slim=True), slim=True)
        new.marker = os.urandom(MARKER_LEN)
        # (There can be a slim file of this number already: from a crash, or
        # because somebody put an old copy of the other one back.)
        gone = {n for n, p in enumerate(self._pieces) if p and (n == number or p.path == new.path)}
        places = sorted((place, h) for h, place in self._index.items() if place >> 72 in gone)
        new.top = max(self._pieces[n].top for n in gone)
        fd, tmp = tempfile.mkstemp(
            prefix=UNDER_WAY, dir=os.path.dirname(os.path.abspath(self._path))
        )
        found, end = [], START
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(SLIM_TAG + new.marker + self._network_id)
                for place, block_hash in places:
                    raw = self._whole(*self._at(place), block_hash).slim()
                    room = os.statvfs(tmp)
                    if room.f_bavail * room.f_frsize < ROOM_LEFT + len(raw):
                        raise OSError(
                            errno.ENOSPC,
                            "too little room on the disk to write a file of blocks again",
                        )
                    f.write(self._record(new, raw))
                    found.append((block_hash, end + HEAD, len(raw)))
                    end += HEAD + len(raw) + SEAL_LEN
                f.flush()
                files.to_disk(f.fileno())
            os.replace(tmp, new.path)
        except BaseException:
            if os.path.lexists(tmp):
                os.unlink(tmp)
            raise
        files.folder_to_disk(new.path)
        self._keep_start(new, SLIM_TAG + new.marker + self._network_id)
        # A number of its own: whoever is reading by the old one gets the old
        # file, or finds it gone and looks again. (Both files hold every block
        # until the last has moved, so the node may work in between.)
        with lock:
            self._pieces.append(new)
            mine = len(self._pieces) - 1
        for start in range(0, len(found), AT_ONCE):
            with lock:
                if not self._ready:
                    return 0
                for block_hash, offset, size in found[start : start + AT_ONCE]:
                    self._index[block_hash] = mine << 72 | offset << 24 | size
                    self._cache.pop(block_hash, None)
        with lock:
            for n in gone:
                self._pieces[n] = None
        size = os.stat(old.path).st_size
        with self._opening:
            self._open.pop(old, None)
        for path in (old.path, old.path + ".start"):
            with contextlib.suppress(FileNotFoundError):
                os.unlink(path)
        with self._opening:  # (somebody may have opened it again in between)
            self._open.pop(old, None)
        files.folder_to_disk(old.path)
        return size - end

    def start_of(self, block_hash: bytes, size: int):
        """The first bytes of a stored block (its header), or None."""
        for _ in range(3):
            place = self._index.get(block_hash)
            if place is None:
                return None
            try:
                opened = self._file(self._pieces[place >> 72])
            except (FileNotFoundError, AttributeError):
                continue
            return os.pread(opened.fd, size, place >> 24 & OFFSET)
        raise Damaged(block_hash)

    def headers(self, decode, size: int) -> "DiskHeaders":
        return DiskHeaders(self, decode, size)

    def _remember(self, block_hash: bytes, block) -> None:
        self._cache[block_hash] = block
        self._cache.move_to_end(block_hash)
        while len(self._cache) > self._cache_size:
            self._cache.popitem(last=False)

    def get(self, block_hash: bytes, default=None):
        found = self._memory.get(block_hash)
        if found is None:
            found = self._cache.get(block_hash)
            if found is not None:
                self._cache.move_to_end(block_hash)
        if found is not None:
            return found
        stored = self._stored(block_hash)
        if stored is None:
            return default
        block = self._whole(*stored, block_hash)
        self._remember(block_hash, block)
        return block

    def __getitem__(self, block_hash: bytes):
        found = self.get(block_hash)
        if found is None:
            raise KeyError(block_hash)
        return found


class DiskHeaders:
    """Looks like a dictionary of block hash -> header. Recent ones are kept;
    any other is read from the start of its block in the file, and checked
    against the hash it was asked for by. (Kept in memory, headers took 4 GB
    for each year of blocks.)"""

    def __init__(self, blocks: DiskBlocks, decode, size: int):
        self._blocks, self._decode, self._size = blocks, decode, size
        self._recent = OrderedDict()

    def __contains__(self, block_hash: bytes) -> bool:
        return block_hash in self._blocks

    def __len__(self) -> int:
        return len(self._blocks)

    def __setitem__(self, block_hash: bytes, header) -> None:
        self._recent[block_hash] = header
        while len(self._recent) > HEADERS_IN_MEMORY:
            self._recent.popitem(last=False)

    def get(self, block_hash: bytes, default=None):
        found = self.read(block_hash)
        if found is None:
            return default
        self[block_hash] = found
        return found

    def read(self, block_hash: bytes):
        """The same, without keeping it. For strangers' requests, answered
        without the node's lock: somebody reading old headers must not push
        the ones in use out of memory."""
        found = self._recent.get(block_hash)
        if found is not None:
            return found
        genesis = self._blocks._memory.get(block_hash)
        if genesis is not None:
            return genesis.header
        raw = self._blocks.start_of(block_hash, self._size)
        if raw is None:
            return None
        try:
            header = self._decode(raw) if len(raw) == self._size else None
        except DecodeError:
            header = None
        if header is None or header.hash != block_hash:
            raise Damaged(block_hash)
        return header

    def __getitem__(self, block_hash: bytes):
        found = self.get(block_hash)
        if found is None:
            raise KeyError(block_hash)
        return found
