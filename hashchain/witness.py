"""Signatures that a block's proof replaced, kept on disk (experimental network).

A merged block carries one proof instead of many signatures. A node that
keeps the signatures can still check, without the proof system, that they
were real, and can hand them to others who want to check.
"""

import hashlib
import os
import struct

from . import files, sig
from .encoding import HASH_LEN

HEAD = HASH_LEN + 4 + 4


def witness_record(block_hash: bytes, signatures: list) -> bytes:
    """One record: the block's hash, how many signatures follow, a check on
    those two fields, then the signatures.

    The check is what lets a restart tell a record cut short by a crash
    (trim it) from one whose count has been damaged (stop, delete nothing).
    """
    head = block_hash + struct.pack(">I", len(signatures))
    return head + _check(head) + b"".join(signatures)


def _check(head: bytes) -> bytes:
    return hashlib.sha256(b"hashchain-witness-head" + head).digest()[:4]


class KeptSignatures:
    """The file, opened once. Nothing is held in memory but where each set is."""

    def __init__(self, path: str, max_txs: int):
        self._sig_len = sig.SUITES[sig.LEAN_SUITE].sig_len
        self._max_txs = max_txs
        self._where = {}  # block hash -> [(offset, count), ...]
        try:
            self._fd = files.open_ordinary(path, os.O_RDWR | os.O_CREAT)
        except files.NotOrdinary:
            raise RuntimeError("the kept-signatures file must be an ordinary file") from None
        try:
            self._index()
        except BaseException:
            self.close()
            raise

    def _index(self) -> None:
        """Find every set. A record cut short by a crash is trimmed, because
        writing after it would make every later set unreadable. Anything
        else that does not make sense is damage: stop, delete nothing."""
        size, end = os.fstat(self._fd).st_size, 0
        longest = HEAD + self._max_txs * self._sig_len
        while end + HEAD <= size:
            head = os.pread(self._fd, HEAD, end)
            count = struct.unpack(">I", head[HASH_LEN : HASH_LEN + 4])[0]
            if _check(head[: HASH_LEN + 4]) != head[HASH_LEN + 4 :] or count > self._max_txs:
                # Some file systems leave zeros where a crashed write was
                # going: that is a torn write. Anything else is damage.
                if size - end > longest or any(os.pread(self._fd, size - end, end)):
                    raise RuntimeError(
                        "the kept-signatures file is damaged, or was written with other network "
                        "settings; nothing was deleted"
                    )
                break
            after = end + HEAD + count * self._sig_len
            if after > size:
                break  # a whole header, a body cut short: one torn record
            self._where.setdefault(head[:HASH_LEN], []).append((end + HEAD, count))
            end = after
        if size > end:
            os.ftruncate(self._fd, end)
            files.to_disk(self._fd)

    def __contains__(self, block_hash: bytes) -> bool:
        return block_hash in self._where

    def sets(self, block_hash: bytes):
        """The sets stored for a block, one at a time. UNCHECKED: a set must
        be checked against its block before it is relied on."""
        for offset, count in self._where.get(block_hash, ()):
            raw = os.pread(self._fd, count * self._sig_len, offset)
            yield [raw[i * self._sig_len : (i + 1) * self._sig_len] for i in range(count)]

    def add(self, block_hash: bytes, signatures: list) -> None:
        begin = os.fstat(self._fd).st_size
        record = witness_record(block_hash, signatures)
        if os.pwrite(self._fd, record, begin) != len(record):
            raise OSError("short write to the kept-signatures file")
        files.to_disk(self._fd)
        self._where.setdefault(block_hash, []).append((begin + HEAD, len(signatures)))

    def close(self) -> None:
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None
