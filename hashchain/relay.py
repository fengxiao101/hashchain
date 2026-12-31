"""What nodes send each other, sent only to those who lack it.

Signatures made of hashes are large: 8 to 30 KB for each payment. Every node
used to give every payment and every block to all its neighbours, whole. On
lines like those people have at home most of that was sent for nothing, blocks
came late, and what is mined on a late block is lost.

So a node first says what it has, by marks of 32 bytes, and sends what the
other asks for. A block goes as its header and the marks of its payments: who
has seen those puts it together, and asks for the others.

**None of this is believed.** A mark names exact bytes, signature included, and
what comes for a mark must fit it. A block that was put together goes through
the same door as one that came whole. A neighbour that lies about what it
lacks is sent what it would have been sent before; one that lies about what
it has does without. And a neighbour of an older release, which knows nothing
of this, gets everything whole."""

import base64
import threading
import time
from collections import OrderedDict

from . import net
from .encoding import HASH_LEN, H
from .net import http_json

OFFER_MAX = 200                 # payments offered in one message
BATCH_BYTES = 400_000           # at most about so much is sent in one message: a slow line has 10 s for it
BATCH_FIRST = 100_000           # and so much in the first
QUICK = 2.0                     # seconds: after a message that took less, the next may be twice as large
RECENT_BYTES = 32 * 1024 * 1024     # payments kept to put blocks together from
AGAIN = 0.3                     # seconds before a block whose connection broke is sent once more
AHEAD_BLOCKS = 256              # blocks asked for in one message, far behind the tip
AHEAD_FIRST, AHEAD_BYTES, AHEAD_LEAST = 250_000, 1_500_000, 10_000      # and how much they may come to
PLAIN_SECONDS = 600             # how long a neighbour that does not know this is sent everything whole


def mark(raw: bytes) -> bytes:
    """The name of a payment's exact bytes. (Its id leaves the signature out,
    and one payment can have many good ones: a block commits to one.)"""
    return H(b"whole", raw)


def pack(raw: bytes) -> str:
    """Bytes in a message, a third longer than they are. (In hex: twice.)"""
    return base64.b64encode(raw).decode()


def unpack(text: str) -> bytes:
    if type(text) is not str:
        raise ValueError("not packed bytes")
    return base64.b64decode(text, validate=True)


class Recent:
    """The payments seen last, by mark: those that wait, and those of the
    newest blocks, which a rival block will hold as well. All were found good
    before they came here."""

    def __init__(self, most: int = RECENT_BYTES):
        self._held, self._bytes, self._most, self._lock = OrderedDict(), 0, most, threading.Lock()

    def add(self, tx) -> None:
        raw = tx.encode()
        name = mark(raw)
        with self._lock:
            if name in self._held:
                self._held.move_to_end(name)
                return
            self._held[name] = tx, len(raw)
            self._bytes += len(raw)
            while self._bytes > self._most:
                _, (_, size) = self._held.popitem(last=False)
                self._bytes -= size

    def get(self, name: bytes):
        return self._held.get(name, (None, 0))[0]

    def __contains__(self, name: bytes) -> bool:
        return name in self._held


class Parcel(dict):
    """A block on its way out: the message that has all of it and, beside
    that, what the short one is made from."""

    def __init__(self, block):
        super().__init__(block=block.encode().hex())
        self.short = None
        if not block.agg:           # (one whose signatures were merged is small as it is)
            self.parts = [tx.encode() for tx in block.txs]
            self.short = {"header": block.header.encode().hex(), "marks": [mark(raw).hex() for raw in self.parts]}


def fetch(ask, header, recent: Recent, decode, most: int):
    """The payments of a block that a neighbour has, asked for by what we
    lack; None if it does not know how. `ask(method, path, message)`. Raises
    ValueError if what comes is not what was asked for, and OSError if
    nothing comes. A line may be too narrow for what one answer holds, so
    after each failure half as much is asked for, and what came is kept."""
    status, reply = ask("GET", f"/block/marks/{header.hash.hex()}", None)
    if status != 200:
        return None
    marks = names(reply.get("marks"), most)
    found, lacking = put_together(marks, {}, recent, decode)
    found, some = list(found), len(marks)
    while lacking:
        places = lacking[:some]
        try:
            status, reply = ask("POST", "/parts", {"block": header.hash.hex(), "places": places})
        except (OSError, ValueError):       # (half an answer is not one either)
            if some == 1:
                raise
            some = max(1, len(places) // 2)
            continue
        if status != 200:
            return None
        came, _ = put_together(marks, reply.get("txs"), recent, decode)
        for i in places:
            found[i] = came[i]
        left = [i for i in lacking if found[i] is None]
        if len(left) == len(lacking):
            raise ValueError("none of what was asked for")
        lacking = left
    return tuple(found)


class Ahead:
    """Blocks of a neighbour fetched before their turn, many in one answer.
    One question for each block took a year's chain two weeks to fetch over
    an ordinary line. How much is asked for follows what the line carries."""

    def __init__(self, ask, hashes: list):
        """`ask(method, path, message)`; `hashes` in the order of their turn."""
        self._ask, self._hashes, self._next = ask, hashes, 0
        self._held, self._most, self.known = {}, AHEAD_FIRST, True

    def get(self, block_hash: bytes):
        """The bytes of that block, or None: then ask for it by itself."""
        while self.known and block_hash not in self._held:
            while self._next < len(self._hashes) and self._hashes[self._next] != block_hash:
                self._next += 1             # (it came another way)
            self._held.clear()
            wish, begun = self._hashes[self._next:self._next + AHEAD_BLOCKS], time.monotonic()
            if not wish:
                return None
            try:
                status, reply = self._ask("POST", "/blocks", {"hashes": [h.hex() for h in wish], "most": self._most})
                came = [unpack(text) for text in reply["blocks"]] if status == 200 else []
            except (OSError, ValueError, KeyError, TypeError):
                self._most //= 4
                if self._most < AHEAD_LEAST:        # too narrow for this, or it breaks each time
                    self.known = False
                continue
            if status == 404:                       # an older release
                self.known = False
            if not came or len(came) > len(wish):
                return None
            if time.monotonic() - begun < QUICK:
                self._most = min(AHEAD_BYTES, 2 * self._most)
            self._held = dict(zip(wish, came))
            self._next += len(came)
        return self._held.pop(block_hash, None)


def names(given, most: int) -> list:
    """The marks in a message. Raises ValueError if it is not a list of them."""
    if not isinstance(given, list) or len(given) > most:
        raise ValueError("not a list of marks")
    found = [bytes.fromhex(name) for name in given]
    if any(len(name) != HASH_LEN for name in found):
        raise ValueError("not a mark")
    return found


def wanted(reply: dict, count: int):
    """Which of `count` things the other side asks for, or None if it does
    not answer as one that knows this."""
    want = reply.get("want")
    if not isinstance(want, list) or len(want) > count or not all(type(i) is int and 0 <= i < count for i in want):
        return None
    return sorted(set(want))


def put_together(marks: list, sent: dict, recent: Recent, decode) -> tuple:
    """(payments of a block, places of those that are lacking). `sent`: from
    place to packed bytes, by whoever sent the block. Raises ValueError if
    one is not what its mark says."""
    if not isinstance(sent, dict) or len(sent) > len(marks):
        raise ValueError("not the parts of a block")
    given = {}
    for place, text in sent.items():
        raw = unpack(text)
        if mark(raw) != marks[int(place)]:
            raise ValueError("a part does not fit its mark")
        given[int(place)] = decode(raw)
    txs = [given.get(i) or recent.get(name) for i, name in enumerate(marks)]
    return tuple(txs), [i for i, tx in enumerate(txs) if tx is None]


class Courier(net.Outbox):
    """The queue of one neighbour, sent as said above."""
    _plain_until = 0.0
    _batch = BATCH_FIRST            # what gets through on this line

    def _plain(self) -> bool:
        return time.monotonic() < self._plain_until

    def _take(self) -> tuple:
        if self._blocks or self._votes or self._plain():
            return super()._take()
        some = [self._payments.popleft()[1] for _ in range(min(OFFER_MAX, len(self._payments)))]
        return "/have", some, len(some)

    def _give(self, path: str, payload) -> None:
        if path == "/have":
            self._offer(payload)
        elif path == "/block" and getattr(payload, "short", None) and not self._plain():
            try:
                self._send_block(payload)
            except OSError:         # what is mined while a block is late is lost, and lines do break
                time.sleep(AGAIN)
                if not self._blocks and not self._closed:
                    self._send_block(payload)
        else:
            super()._give(path, payload)

    def _send_block(self, parcel: Parcel) -> None:
        status, reply = http_json("POST", self.url + "/short", parcel.short)
        want = wanted(reply, len(parcel.parts)) if status == 200 and "want" in reply else []
        if status == 404:
            self._plain_until = time.monotonic() + PLAIN_SECONDS
        elif want:
            status, reply = http_json("POST", self.url + "/short", {
                **parcel.short, "txs": {str(i): pack(parcel.parts[i]) for i in want}})
        if status == 409 and self._apart:
            self._apart()
        elif status == 404 or want is None or status == 200 and "want" in reply:
            super()._give("/block", dict(parcel))       # it does not know this, or cannot say what it lacks

    def _offer(self, payloads: list) -> None:
        raws = []
        for payload in payloads:
            try:
                raws.append(bytes.fromhex(payload["tx"]))
            except (KeyError, TypeError, ValueError):
                raws.append(b"")
        status, reply = http_json("POST", self.url + "/have", {"txs": [mark(raw).hex() for raw in raws]})
        want = wanted(reply, len(raws)) if status == 200 else None
        if want is None:
            if status in (200, 404):            # an older one. (Else it is busy: they are offered again later)
                self._plain_until = time.monotonic() + PLAIN_SECONDS
                self._put_back(payloads)
            return
        self._send_payments(payloads, raws, want)

    def _send_payments(self, payloads: list, raws: list, want: list) -> None:
        """In as many messages as the line and the other side need. What a
        broken line loses is offered again later by the node's re-send."""
        want, failed, shrunk = list(want), 0, False
        while want and not self._closed:
            if self._blocks:                    # a block does not wait for payments
                self._put_back([payloads[i] for i in want])
                return
            batch, size, begun = [], 0, time.monotonic()
            for i in want:
                if batch and size + len(raws[i]) > self._batch:
                    break
                size += len(raws[i])
                batch.append(pack(raws[i]))
            try:
                status, reply = http_json("POST", self.url + "/txs", {"txs": batch})
            except net.NotConnected:
                return
            except OSError:
                status = 408
            if status == 408:                   # too much for this line, or it broke: the same in less
                failed = failed + 1 if len(batch) == 1 else 0
                if failed == 3:
                    return
                self._batch, shrunk = max(1, size // 2), True
                continue
            seen, failed = reply.get("seen"), 0
            if type(seen) is not int or not 0 < seen <= len(batch):
                if status != 200:
                    return
                seen = len(batch)
            if seen < len(batch):               # it takes a few at a time: send no more than those
                self._batch, shrunk = max(1, sum(len(raws[i]) for i in want[:seen])), True
            elif not shrunk and time.monotonic() - begun < QUICK:
                self._batch = min(BATCH_BYTES, 2 * max(size, self._batch))
            want = want[seen:]

    def _put_back(self, payloads: list) -> None:
        """To the front, in order, as far as there is room."""
        with self._changed:
            room = net.OUTBOX_PAYMENTS - len(self._payments)
            if not self._closed:
                self._payments.extendleft(("/tx", payload) for payload in reversed(payloads[:room]))
