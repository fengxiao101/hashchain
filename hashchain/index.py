"""What is kept in memory for every block there ever was, in little room.

Python's own dictionaries and lists took 0.3 KB for each block, a gigabyte
for each year. The same in arrays of bytes takes under a third of that, and
nothing else about it changes: it is made afresh from the blocks at every
start, so there is no second file that could disagree with them.

Blocks are only ever added. Readers need no lock: what a reader can find is
complete before it can be found.
"""

from array import array
from collections.abc import MutableMapping, MutableSequence

KEY = 32


class Hashes:
    """32-byte keys, each with a number, counted from 0 as they come."""

    def __init__(self):
        self._keys = bytearray()
        self._slots = array("I", bytes(4 * 1024))       # number + 1, or 0 for an empty one

    def __len__(self) -> int:
        return len(self._keys) // KEY

    def key(self, number: int) -> bytes:
        return bytes(self._keys[KEY * number:KEY * number + KEY])

    @staticmethod
    def _first(key: bytes, slots) -> int:
        # The end of a block's hash is as good as random. (Its start is not:
        # those are the zeros that were mined for.)
        return int.from_bytes(key[-8:], "little") & (len(slots) - 1)

    def find(self, key: bytes) -> int:
        """Its number, or -1."""
        if type(key) is not bytes or len(key) != KEY:
            return -1
        slots, keys = self._slots, self._keys
        at = self._first(key, slots)
        while slots[at]:
            start = KEY * (slots[at] - 1)
            if keys[start:start + KEY] == key:
                return slots[at] - 1
            at = (at + 1) & (len(slots) - 1)
        return -1

    def add(self, key: bytes) -> int:
        number = self.find(key)
        if number >= 0:
            return number
        if type(key) is not bytes or len(key) != KEY:
            raise ValueError("not a hash")
        number = len(self)
        if 3 * (number + 1) > 2 * len(self._slots):
            wider = array("I", bytes(8 * len(self._slots)))
            for i in range(number):
                self._place(wider, self.key(i), i)
            self._slots = wider
        self._keys += key
        self._place(self._slots, key, number)
        return number

    def _place(self, slots, key: bytes, number: int) -> None:
        at = self._first(key, slots)
        while slots[at]:
            at = (at + 1) & (len(slots) - 1)
        slots[at] = number + 1


class Column(MutableMapping):
    """Like a dictionary from hash to a whole number of up to `width` bytes.
    Several of them can share one `Hashes`."""

    def __init__(self, hashes: Hashes, width: int):
        self._hashes, self._width, self._values, self._count = hashes, width, bytearray(), 0

    def get(self, key: bytes, default=None):
        number = self._hashes.find(key)
        if number < 0:
            return default
        start = number * self._width
        found = int.from_bytes(self._values[start:start + self._width], "little")
        return found - 1 if found else default          # (kept one higher: 0 is "none")

    def __getitem__(self, key: bytes) -> int:
        found = self.get(key)
        if found is None:
            raise KeyError(key)
        return found

    def __contains__(self, key) -> bool:
        return self.get(key) is not None

    def __setitem__(self, key: bytes, value: int) -> None:
        raw = (value + 1).to_bytes(self._width, "little")       # raises if it does not fit
        if value < 0:
            raise ValueError("negative")
        start = self._hashes.add(key) * self._width
        self._count += key not in self
        if len(self._values) < start + self._width:
            self._values += bytes(start + self._width - len(self._values))
        self._values[start:start + self._width] = raw

    def __delitem__(self, key: bytes) -> None:
        self[key]                       # KeyError if there is none
        start = self._hashes.find(key) * self._width
        self._values[start:start + self._width] = bytes(self._width)
        self._count -= 1

    def __len__(self) -> int:
        return self._count

    def __iter__(self):
        return (key for key in map(self._hashes.key, range(len(self._hashes))) if key in self)


class Path(MutableSequence):
    """Like a list of hashes."""

    def __init__(self, hashes: Hashes, items=()):
        self._hashes, self._numbers = hashes, array("I")
        self.extend(items)

    def __len__(self) -> int:
        return len(self._numbers)

    def __getitem__(self, at):
        if isinstance(at, slice):
            return [self._hashes.key(n) for n in self._numbers[at]]
        return self._hashes.key(self._numbers[at])

    def __setitem__(self, at, value) -> None:
        if isinstance(at, slice):
            self._numbers[at] = array("I", map(self._hashes.add, value))
        else:
            self._numbers[at] = self._hashes.add(value)

    def __delitem__(self, at) -> None:
        del self._numbers[at]

    def insert(self, at: int, value: bytes) -> None:
        self._numbers.insert(at, self._hashes.add(value))

    def __eq__(self, other) -> bool:
        return list(self) == list(other) if isinstance(other, (list, Path)) else NotImplemented

    __hash__ = None
