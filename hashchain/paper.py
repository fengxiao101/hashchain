"""A private key on paper: a sheet to write down, and back again.

A lost key file is lost coin, and nothing on the chain can help. This turns
the key's own bytes into short lines a person can copy by hand. No new
secret is derived and no cryptography is added: the sheet IS the key, so
whoever reads it has the coins.

- Letters that look alike are not used, and are read as what they look like.
- Every line has its own check, so a slip is found in the line it is in,
  while it is being typed, not at the end.
- The first line holds a digest of the whole, so lines of two sheets cannot
  be mixed, and says how many lines there are.
"""

from .encoding import H

LETTERS = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"       # no I, L, O or U
ALIKE = str.maketrans({"I": "1", "L": "1", "O": "0", " ": None, "-": None, "\t": None})
VERSION = 1
HELD = 10                   # bytes of the key in a line: sixteen letters
CHECK = 4                   # letters of its check: one slip in a million gets by, and then the digest finds it


class BadLine(ValueError):
    """This line was not copied right."""


def _letters(data: bytes) -> str:
    bits = len(data) * 8
    number, count = int.from_bytes(data, "big"), -(-bits // 5)
    number <<= count * 5 - bits
    return "".join(LETTERS[number >> 5 * i & 31] for i in range(count - 1, -1, -1))


def _check(place: int, data: bytes) -> str:
    return _letters(H(b"paper-line", bytes([VERSION, place]) + data))[:CHECK]


def _digest(kind: int, secret: bytes) -> bytes:
    return H(b"paper-key", bytes([VERSION, kind]) + secret)[:7]


def lines_of(kind: int, secret: bytes) -> list:
    """The sheet for a secret of `kind` (which says how long it is)."""
    parts = [bytes([VERSION, kind, len(secret)]) + _digest(kind, secret)]
    parts += [secret[i:i + HELD] for i in range(0, len(secret), HELD)]
    sheet = []
    for place, part in enumerate(parts):
        text = _letters(part) + _check(place, part)
        sheet.append(" ".join(text[i:i + 4] for i in range(0, len(text), 4)))
    return sheet


def read_line(place: int, text: str, size: int = HELD) -> bytes:
    """The bytes in line `place`, or BadLine. `size` is how many it holds."""
    text, count = text.upper().translate(ALIKE), -(-size * 8 // 5)
    if len(text) != count + CHECK:
        raise BadLine(f"it should have {count + CHECK} letters and digits, and has {len(text)}")
    if any(letter not in LETTERS for letter in text):
        raise BadLine("there is a character in it that is never used")
    number = 0
    for letter in text[:count]:
        number = number << 5 | LETTERS.index(letter)
    spare = count * 5 - size * 8
    data = (number >> spare).to_bytes(size, "big")
    if number & (1 << spare) - 1 or _check(place, data) != text[count:]:
        raise BadLine("its check does not fit: a slip, or not this line's turn")
    return data


class Sheet:
    """A sheet being read: `size()` says how much the next line holds, or 0
    when there is none left."""

    def __init__(self, first: str):
        data = read_line(0, first)
        if data[0] != VERSION:
            raise BadLine("it is of a later version of this program")
        self.kind, self.length, self.digest = data[1], data[2], data[3:]
        self.secret = b""

    def size(self) -> int:
        return min(HELD, self.length - len(self.secret))

    def add(self, text: str) -> None:
        self.secret += read_line(1 + len(self.secret) // HELD, text, self.size())

    def finish(self) -> bytes:
        if self.size() or _digest(self.kind, self.secret) != self.digest:
            raise BadLine("the lines do not belong together: they are from more than one sheet")
        return self.secret
