"""The work behind a block: a number that must lie at or below its target.

Plain (`memory_mb` 0): the hash of the header itself. With memory: one scrypt
(RFC 7914) over the header that needs so many MB, and SHA-256 over its result.
A machine that tries SHA-256 ten thousand times faster than this one does not
try that ten thousand times faster: it must have the memory for each try.

No cryptography here: scrypt is OpenSSL's, called by Python's hashlib. And
nothing but the count of tries rests on it. A block's name, by which the next
one links to it, stays SHA-256 of its header.
"""

import hashlib
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from .encoding import H
from .state import CannotCheck

SIZES = (0, 1, 2, 4, 8, 16, 32, 64)  # MB for one try
REMEMBERED = 100_000  # headers whose work was found good, so that it is done once for each

# (_good: a dictionary, because it keeps their order)
_good, _crew, _lock = ({}, None, threading.Lock())
_mine = threading.local()


def available() -> bool:
    """Whether this Python can do scrypt. (Apple's own cannot.)"""
    return hasattr(hashlib, "scrypt")


def number(encoded: bytes, name: bytes, memory_mb: int) -> int:
    """`encoded`: the header's bytes; `name`: its hash. Raises CannotCheck if
    this machine could not do it, which says nothing about the header."""
    if not memory_mb:
        return int.from_bytes(name, "big")
    size = memory_mb * 1024 * 1024
    if not available():
        raise CannotCheck(
            "this network's work needs scrypt, which this Python does not have (Apple's own has "
            "not); use another"
        )
    try:
        mixed = hashlib.scrypt(
            encoded, salt=b"hashchain work", n=size // 1024, r=8, p=1, maxmem=2 * size, dklen=32
        )
    except (ValueError, MemoryError, OSError, AttributeError) as error:
        raise CannotCheck(f"cannot check the work of blocks: {type(error).__name__}") from None
    return int.from_bytes(H(b"work", name + mixed), "big")


def enough(header, memory_mb: int) -> bool:
    """Whether that header's work is done."""
    name = header.hash
    if not memory_mb:
        return int.from_bytes(name, "big") <= header.target
    if known(name, memory_mb):
        return True
    if number(header.encode(), name, memory_mb) > header.target:
        return False
    remember(name, memory_mb)
    return True


def known(name: bytes, memory_mb: int) -> bool:
    """Whether it was found good before, so that `enough` costs nothing."""
    return not memory_mb or name + bytes([memory_mb]) in _good


def remember(name: bytes, memory_mb: int) -> None:
    with _lock:
        while len(_good) >= REMEMBERED:
            del _good[next(iter(_good))]  # the oldest, not all of them at once
        _good[name + bytes([memory_mb])] = None


def crew() -> ThreadPoolExecutor:
    """Threads for the work of many headers, one for each processor core.
    (hashlib lets the others run while it works.)"""
    global _crew
    with _lock:
        if _crew is None:
            _crew = ThreadPoolExecutor(os.cpu_count() or 1, "work")
        return _crew


def ahead(headers: list, memory_mb: int, sound) -> None:
    """Do the work of many headers on all cores, before each is judged. Stops
    soon after the first that is not good: junk must not cost a core each.
    `sound(header)`: whether it keeps every rule but this one, asked first and
    in order. (Without it a header that named a target which anything meets
    was always good here, and five hundred of them cost their sender nothing.)"""
    if not memory_mb:
        return
    begun = time.monotonic()
    try:
        _ahead(headers, memory_mb, sound)
    finally:
        _mine.spent = spent() + time.monotonic() - begun


def spent() -> float:
    """Seconds that this thread has waited in `ahead`, ever."""
    return getattr(_mine, "spent", 0.0)


def _ahead(headers: list, memory_mb: int, sound) -> None:
    step = 2 * (os.cpu_count() or 1)
    for at in range(0, len(headers), step):
        part = headers[at : at + step]
        fit = next((i for i, header in enumerate(part) if not sound(header)), len(part))
        todo = [h for h in part[:fit] if not known(h.hash, memory_mb)]
        if not all(list(crew().map(lambda h: enough(h, memory_mb), todo))) or fit < len(part):
            return


def search(
    encoded: bytes, name_of, target: int, start: int, tries: int, memory_mb: int, threads: int
):
    """The first nonce found, of `tries` from `start` on, that does the work,
    or None. `encoded` is the header without its nonce (the last 8 bytes)."""
    found = []

    def one(offset):
        for nonce in range(start + offset, start + tries, threads):
            if found:
                return
            whole = encoded + nonce.to_bytes(8, "big")
            if number(whole, name_of(whole), memory_mb) <= target:
                found.append(nonce)

    list(crew().map(one, range(threads)))
    return found[0] if found else None
