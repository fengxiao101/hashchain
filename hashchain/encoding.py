"""Byte encodings, labelled hashing and Merkle trees.

Everything that is hashed or signed has exactly one byte encoding and carries
a label saying what kind of object it is, so a hash or signature made for one
kind of object can never be passed off as another.
"""

import hashlib
import struct

PREFIX = b"hashchain/v1/"
HASH_LEN = 32
U32_MAX = 2**32 - 1
U64_MAX = 2**64 - 1


class DecodeError(ValueError):
    """Input bytes are not a valid encoding."""


def H(label: bytes, data: bytes) -> bytes:
    """SHA-256 of `data` under a label. Labels never contain a zero byte."""
    return hashlib.sha256(PREFIX + label + b"\x00" + data).digest()


def u8(n: int) -> bytes:
    if not 0 <= n <= 0xFF:
        raise ValueError("u8 out of range")
    return struct.pack(">B", n)


def u32(n: int) -> bytes:
    if not 0 <= n <= U32_MAX:
        raise ValueError("u32 out of range")
    return struct.pack(">I", n)


def u64(n: int) -> bytes:
    if not 0 <= n <= U64_MAX:
        raise ValueError("u64 out of range")
    return struct.pack(">Q", n)


class Reader:
    """Reads fields from hostile bytes. Never reads past the end."""

    def __init__(self, data: bytes):
        self._data = bytes(data)
        self._pos = 0

    def take(self, n: int) -> bytes:
        if n < 0 or self._pos + n > len(self._data):
            raise DecodeError("truncated")
        out = self._data[self._pos : self._pos + n]
        self._pos += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def u32(self) -> int:
        return struct.unpack(">I", self.take(4))[0]

    def u64(self) -> int:
        return struct.unpack(">Q", self.take(8))[0]

    def done(self) -> None:
        """Reject trailing bytes, so each object has one encoding."""
        if self._pos != len(self._data):
            raise DecodeError("trailing bytes")


def merkle_root(leaves: list) -> bytes:
    """Merkle root in the style of RFC 6962.

    Leaves and inner nodes are hashed under different labels, and an odd
    node is never duplicated. Without this, two different lists of leaves
    could share a root.
    """
    n = len(leaves)
    if n == 0:
        return H(b"merkle-empty", b"")
    if n == 1:
        return H(b"merkle-leaf", leaves[0])
    k = 1
    while k * 2 < n:
        k *= 2
    return H(b"merkle-node", merkle_root(leaves[:k]) + merkle_root(leaves[k:]))


MAX_PROOF_LEN = 64


def merkle_path(leaves: list, index: int) -> list:
    """The sibling hashes that prove `leaves[index]` is under merkle_root(leaves)."""
    n = len(leaves)
    if not 0 <= index < n:
        raise ValueError("index out of range")
    if n == 1:
        return []
    k = 1
    while k * 2 < n:
        k *= 2
    if index < k:
        return merkle_path(leaves[:k], index) + [merkle_root(leaves[k:])]
    return merkle_path(leaves[k:], index - k) + [merkle_root(leaves[:k])]


def merkle_verify(leaf: bytes, index: int, size: int, path: list, root: bytes) -> bool:
    """Check an inclusion proof (the algorithm of RFC 9162, section 2.1.3.2).

    Security: `size` must come from a trusted source. A proof checked
    against the wrong tree size proves nothing about position.
    """
    if not 0 <= index < size or len(path) > MAX_PROOF_LEN:
        return False
    fn, sn, r = index, size - 1, H(b"merkle-leaf", leaf)
    for p in path:
        if len(p) != HASH_LEN or sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = H(b"merkle-node", p + r)
            while not fn & 1 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = H(b"merkle-node", r + p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root
