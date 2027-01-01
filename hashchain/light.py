"""A light client: follows block headers only and checks balances by proof.

It holds no transactions and believes no node. What it goes by is
proof-of-work: of all the header chains it has ever been shown, it follows
the one with the most work behind it.

**That is only worth something if it has something to compare with.** A
chain made from scratch is valid too, and cheap: at the default difficulty,
seven blocks took one laptop process nine seconds. Remembering the real
chain does not help enough either: whoever has been away for an hour can be
shown a made-up EXTENSION of the last block they knew, because blocks may
be dated anywhere in that hour and difficulty then falls as fast as the
rules allow. Seven such blocks cost under four million hashes, whatever the
network's real power.

So a chain is never believed for what it is, only for who shows it, NOW:

- a node the user says is their own, asked in this very run. It has checked
  everything, signatures included, so its chain is followed even if another
  node shows one with more work; or
- two nodes, run by different people, that show the same blocks.

Without either, what this client says is a first impression: something to
look at, not to sign, lock or reveal anything on (wallet.need_vouched).
The memory on disk saves time, and catches a node that shows a chain with
less work than one already seen. It vouches for nothing.
"""

import contextlib
import fcntl
import hashlib
import os
import random
import threading
import time
from collections import OrderedDict

from . import effort, files
from .chain import (
    NO_WORK,
    Chain,
    Header,
    Invalid,
    Newer,
    Orphan,
    Params,
    TooEarly,
    check_header,
    decode_value,
    in_a_row,
    sound_but_for_work,
    verify_account_proof,
    verify_entry_proof,
    work_of,
)
from .encoding import HASH_LEN, DecodeError, Reader

MAX_HEADERS_PER_REPLY = 500
MANY = 10**9  # more than can be counted here
KEEP = 5000  # newest headers kept; a fork older than these is refused, loudly
OUTDATED = (
    "from block {} on others follow later rules than this software knows, and there is more "
    "work in their chain than in the one seen here, or your notaries went with them. Get the "
    "newer release. Until then do not count on any payment you see"
)
# blocks' work by which others must be ahead before their rules are the ones that count
NEWER_BY = 3
# and by which before a miner stops. (Whoever gets ahead by a few for a moment, by luck, could end a
# chain for good if everybody stopped at that: nobody would outgrow them)
STOP_BY = 100
COUNT_SECONDS = 60  # longest spent on the work of a branch that follows later rules
MAGIC = b"HCVIEW3\n"
# of whoever goes by notaries: with the final block that this chain is known to have
MAGIC_HELD = b"HCVIEWN\n"
# blocks of the user's own node whose memory-hard work is all checked, if no more are new
AT_ONCE = 10_000
RECENT = 2000  # if more are: the newest that are checked
DRAWN = 500  # and older ones, drawn by lot
MARK_EVERY = 64  # blocks from one mark to the next
MARKS_MOST = 8 << 20  # bytes of them: enough for 5 years of ten-second blocks, three times over


def decode_header(data: bytes) -> Header:
    r = Reader(data)
    header = Header.read(r)
    r.done()
    return header


class Disagreement(Invalid):
    """A chain that splits from ours further back than we remember. The two
    can only be compared whole: from the first block on."""


class Way:
    """The hashes of the blocks that lead to the one named with --anchor,
    learnt from that one downwards.

    A header names the one before it by its hash. So whoever knows the last
    can tell of each before it whether it is the right one, whoever shows it
    and without a look at its work. What is learnt is right for good, and one
    neighbour can go on where another stopped. (Upwards it took a look at the
    work of every header, again for every few thousand blocks fetched.)"""

    def __init__(self, anchor: tuple, before: "Way" = None):
        """`before`: a way to an earlier block. What was learnt of it counts
        here from where the two meet."""
        self.goal, self._before = anchor, before
        older = before and before._before
        # nothing was learnt of it, and there may be thousands of those
        if older and older.low > older.top:
            before._before = older._before  # (`before` itself may be read at this moment)
        self.top, self.next = anchor  # `next`: the hash of the block below `low`
        self.low = self.top + 1  # the lowest block that is known
        self._hashes, self._lock = bytearray(), threading.Lock()

    def add(self, headers: list) -> None:
        """Take those that lead here. Whoever asks sees by `low` whether any did."""
        with self._lock:
            for header in reversed(headers):
                if header.height >= self.low:  # (known by now: another neighbour was quicker)
                    continue
                block_hash = header.hash
                if block_hash != self.next or header.height != self.low - 1:
                    return
                self._hashes += block_hash
                self.next, self.low = header.prev, header.height
                self._join()

    def _join(self) -> None:
        way = self._before
        while way is not None:
            with way._lock:
                if way.low < self.low <= way.top + 1 and way.at(self.low - 1) == self.next:
                    self._hashes += way._hashes[(way.top - self.low + 1) * HASH_LEN :]
                    self.next, self.low, self._before = way.next, way.low, way._before
            way = way._before

    def begin(self, held) -> int:
        """The first height on the way that is not `held` yet, once all of it
        is known. (Whoever has a block has all before it.)"""
        low, high = self.low, self.top
        while low < high:
            middle = (low + high) // 2
            low, high = (middle + 1, high) if self.at(middle) in held else (low, middle)
        return low

    def at(self, height: int) -> bytes:
        at = (self.top - height) * HASH_LEN
        return bytes(self._hashes[at : at + HASH_LEN])

    def has(self, header: Header) -> bool:
        """For one that is not above the block named."""
        return self.at(header.height) == header.hash


def now() -> float:
    return time.time()


_read, _which = getattr(time, "clock_gettime", None), getattr(
    time, "CLOCK_BOOTTIME", getattr(time, "CLOCK_MONOTONIC", None)
)


def steady() -> float:
    """For how long something takes, and how long ago it was. Nobody can set this clock. (`now`
    jumps when it is put right: a wait of five seconds became one of a day, and a guard that saw
    nothing kept still.) It counts the time in which the machine slept, which `monotonic` does not
    on a Mac or on Linux: after a night with the lid closed, a node had heard from others "a second
    ago"."""
    return _read(_which) if _read else time.monotonic()


class Drawn:
    """Some of many headers, drawn by lot, each as likely as it claims work.

    The more false work somebody claims, the likelier some of it is drawn:
    if a hundredth of all is false, 500 draws miss it once in 150 times; if a
    tenth, never. The one who shows the headers cannot know which are drawn.
    A thousandth is missed as often as not, and can be enough to outweigh the
    honest chain by a little. Hence `LightClient.sampled`."""

    def __init__(self):
        self.kept, self._work, self._lot = [], 0, random.SystemRandom()

    def show(self, header: Header) -> None:
        work = work_of(header.target)
        self._work += work
        while len(self.kept) < DRAWN and self._work == work:
            self.kept.append(header)  # the first is in every place
        chance = work / self._work  # with which it takes the place of each of them
        if chance * DRAWN >= 1:
            self.kept = [header if self._lot.random() < chance else old for old in self.kept]
        elif self._lot.random() < chance * DRAWN:  # (the same, without asking for each)
            self.kept[self._lot.randrange(DRAWN)] = header


class Marks:
    """Headers known to have done their work, they and all before them. For
    work that needs memory: it costs milliseconds for each block to check, all
    else next to nothing. So this alone is kept from one look to the next,
    whoever showed the chain and whatever became of it: good, bad further on,
    too light, or cut off. It says nothing of which chain to follow."""

    def __init__(self, path: str):
        self.path, self.names, self._new = path, set(), []
        with contextlib.suppress(OSError):
            raw = files.read(path, MARKS_MOST)
            self.names = {
                raw[i : i + HASH_LEN] for i in range(0, len(raw) - HASH_LEN + 1, HASH_LEN)
            }

    def use(self, headers: list, memory_mb: int) -> None:
        """`headers` follow one another. All up to the last that is marked did their work."""
        last = max((i for i, h in enumerate(headers) if h.hash in self.names), default=-1)
        for header in headers[: last + 1]:
            effort.remember(header.hash, memory_mb)

    def add(self, name: bytes) -> None:
        if name not in self.names:
            self.names.add(name)
            self._new.append(name)

    def save(self) -> None:
        """Write down the new ones. If that fails it costs time, no more."""
        new, self._new = self._new, []
        if not new:
            return
        with contextlib.suppress(OSError):
            fd = files.open_ordinary(self.path, os.O_RDWR | os.O_CREAT)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                # (over half of one, if a write was cut short)
                end = os.fstat(fd).st_size // HASH_LEN * HASH_LEN
                if end + len(new) * HASH_LEN > MARKS_MOST:
                    os.ftruncate(fd, 0)
                    end = 0
                os.pwrite(fd, b"".join(new[-MARKS_MOST // HASH_LEN :]), end)
            finally:
                os.close(fd)


def count_unseen(
    params: Params, headers: list, batch_size: int, get_header, more, enough: int
) -> tuple:
    """How many blocks there are whose only fault is that this machine's
    clock does not allow them yet, or that they follow later rules than this
    software knows; their work; and the height of the first that follows
    later rules (0: none). `headers`: from the first such block on, the end
    of a reply of `batch_size`; `more(height)` gives the reply from there on.
    MANY if there are more than were counted (not with later rules: then so
    many are known, and MANY would say that every deadline has passed).

    One block of real work, dated a year ahead, makes hundreds after it easy.
    So they count by their work: no more than twice as many as could have
    been made with it at the difficulty of the first.

    Two replies are as many as a slow clock is worth. But an old release that
    has mined by itself for a week meets others whose branch is as long: with
    later rules in it, it is followed until its work is `enough`, or it ends,
    or time does."""
    recent, count, work, newer, replies = OrderedDict(), 0, 0, 0, 1
    usual, last, begun = work_of(headers[0].target), headers[0].prev, time.monotonic()

    def told(count):
        return min(count, -(-2 * work // usual)), work, newer

    batch, size = headers, batch_size
    while True:
        try:
            effort.ahead(
                in_a_row(batch, last),
                params.memory_mb,
                sound_but_for_work(params, lambda h: recent.get(h) or get_header(h)),
            )
            for header in batch:
                if header.prev != last:  # shown twice, one block would count twice
                    return told(count)
                try:
                    check_header(params, header, lambda h: recent.get(h) or get_header(h), 2**64)
                except Newer:
                    newer = newer or header.height
                last = header.hash
                recent[last] = header
                while len(recent) > params.retarget_window + 2:
                    recent.popitem(last=False)
                count, work = count + 1, work + work_of(header.target)
            if size < MAX_HEADERS_PER_REPLY:
                return told(count)
            if (
                work >= enough or time.monotonic() - begun > COUNT_SECONDS
                if newer
                else replies == 2
            ):
                break
            batch = more(header.height + 1)
            size, replies = len(batch), replies + 1
        except (Invalid, Orphan, OSError, ValueError, KeyError, TypeError):
            return told(count)
    many = told(count)[0]
    return (MANY if many == count and not newer else many), work, newer


def to_outweigh(ours: int, tip: Header, by: int = NEWER_BY) -> int:
    """The work with which a chain that cannot be judged is ahead by more
    than the block or two that everybody is behind by at times."""
    return ours + by * work_of(tip.target)


class LightClient:
    """The best header chain seen: its newest headers, and the total work
    behind them. Older headers were checked and then let go."""

    beyond = None  # (work, height, first of later rules) of a chain shown that goes on past
    # ours with blocks that this machine's clock, or this software, does not allow

    marks = None  # what is known of work that needs memory (Marks), if anything is kept
    against = 0  # (looking at another node's chain) how much work it must show to count
    # a height, and the block that this chain has there (None: it is shorter). Kept because the
    # headers there may be let go before anybody asks
    watch, watched = (0, None)
    # whether some of the work in it was taken from the user's own node unchecked. Such a chain is
    # for looking at that node only: it outweighs nobody else's
    sampled = False
    short_told = False  # whether it was said that this is only the beginning of
    # the longer one we knew, if this is only the beginning of it: see wallet.open_view
    short_of = None
    told_newer = 0  # the same as `newer`, as the user's own node says

    def _twice(self, fetch, height: int) -> list:
        """One lost answer must not hide that others follow later rules."""
        try:
            return self._batch(fetch, height)
        except OSError:
            return self._batch(fetch, height)

    @property
    def unseen(self) -> int:
        """How many such blocks there are. (Tied to a height and to work, so
        that a small chain of somebody's own says nothing about the one that
        is followed in the end.)"""
        work, top, _ = self.beyond or (0, 0, 0)
        return max(0, top - self.height) if work > self.total_work else 0

    @property
    def newer(self) -> int:
        """The height from which others follow later rules than this software
        knows, or 0. Anybody can write such a number on a block. So it takes
        clearly more work than the chain that is followed here has."""
        work, _, first = self.beyond or (0, 0, 0)
        return first if first and work >= self.to_outweigh else self.told_newer

    @property
    def to_outweigh(self) -> int:
        return to_outweigh(self.total_work, self.tip)

    def heed(self, other: "LightClient") -> None:
        """What another look showed of later rules counts here too."""
        if other.beyond and other.beyond[2]:
            self.beyond = max(self.beyond or (0, 0, 0), other.beyond)

    def __init__(self, params: Params, clock=now):
        self.params, self.held = params, None
        self._clock = clock
        genesis = Chain(params).genesis.header
        self._set([genesis], 0)
        self.vouched = False  # who showed this chain in THIS run (never remembered)

    def _set(self, headers: list, base_work: int) -> None:
        """`base_work` is the total work up to and including headers[0]."""
        self.headers = headers
        self.hashes = [h.hash for h in headers]
        self.base_work = base_work
        self.total_work = base_work + sum(work_of(h.target) for h in headers[1:])
        self._by_hash = dict(zip(self.hashes, headers))
        self._see()

    def _see(self) -> None:
        """Note whether this chain has the newest final block, while that can
        be seen: it will be older than what is kept some day."""
        signed = self.params.signed
        if signed and self.base <= signed[0] <= self.height:
            self.held = signed if self.hash_at(signed[0]) == signed[1] else None

    @property
    def untold(self) -> bool:
        """Whether nobody can say if it has the newest final block: that one
        is older than all that is kept, and was not seen to be there."""
        signed = self.params.signed
        return bool(signed) and signed[0] < self.base and self.held != signed

    # ---- looking at the chain --------------------------------------------

    @property
    def base(self) -> int:
        """Height of the oldest header still held."""
        return self.headers[0].height

    @property
    def tip(self) -> Header:
        return self.headers[-1]

    @property
    def height(self) -> int:
        return self.headers[-1].height

    @property
    def anchored(self) -> bool:
        """Whether this chain has the block that was named with --anchor, if
        one was."""
        return self.lacks is None

    @property
    def lacks(self):
        """(height, hash) of a block that must be in this chain and is not:
        the one named with --anchor, or the newest that enough notaries
        signed. (An anchor below `base` was there when the chain went past
        it: a view is kept for each anchor by itself.)"""
        if self.untold:
            return self.params.signed
        for named in (self.params.anchor, self.params.signed):
            if named and (
                self.height < named[0]
                or named[0] >= self.base
                and self.hash_at(named[0]) != named[1]
            ):
                return named
        return None

    @property
    def standing(self) -> tuple:
        """What to weigh it by against others."""
        return self.anchored, self.total_work

    def at(self, height: int) -> Header:
        if not self.base <= height <= self.height:
            raise Invalid("no such block in this view of the chain")
        return self.headers[height - self.base]

    def hash_at(self, height: int) -> bytes:
        self.at(height)
        return self.hashes[height - self.base]

    @property
    def final(self) -> int:
        """Up to this height nothing can be undone any more: enough of the
        user's notaries signed that block, and it is in this chain. (0: none.)"""
        signed = self.params.signed
        return signed[0] if signed and self.anchored else 0

    def confirmed(self, confirmations: int) -> Header:
        """The header `confirmations` blocks below the tip, or the newest
        that is final: no number of blocks says more than that."""
        if confirmations < 0 or self.height - confirmations < 0 and not self.final:
            raise Invalid("chain is shorter than the confirmations asked for")
        return self.at(max(self.height - confirmations, self.final))

    def balance(self, addr: bytes, proof: dict, confirmations: int = 6) -> tuple:
        """(balance, nonce) of `addr` as of `confirmations` blocks ago, or Invalid."""
        return verify_account_proof(self.confirmed(confirmations).state_root, addr, proof)

    def entry(self, key: bytes, proof: dict, confirmations: int = 6):
        """The decoded value under a tagged key (a token, token balance or
        escrow; see state.token_key and friends), or None if proven absent."""
        raw = verify_entry_proof(self.confirmed(confirmations).state_root, key, proof)
        if raw is None:
            return None
        try:
            return decode_value(key, raw)
        except DecodeError:
            raise Invalid("malformed proof") from None

    def cut(self, height: int) -> None:
        """Look no further than `height`."""
        if height < self.watch:
            self.watched = None
        keep = height - self.base + 1
        self._set(self.headers[:keep], self.base_work)

    # ---- following a node --------------------------------------------------

    def sync(self, fetch, whatever_its_work: bool = False, own: bool = False) -> bool:
        """Look at a node's chain and follow it if it has more work (or
        `whatever_its_work`, for a node the user trusts). Returns whether it
        was followed. Raises Invalid if anything in it breaks a rule,
        Disagreement if it splits off too far back.

        If the node stops answering half-way, what it showed until then is
        followed all the same if it outweighs what we had (or
        `whatever_its_work`): a caller who wants to go on from there another
        time, but not to go by half a chain, looks with a copy.

        `own`: the user's own node shows it. Its chain is the one to go by
        whatever work is in it, so work that takes milliseconds a block is
        checked for the newest blocks and for some of the others (see
        Drawn), if there are many. For a year of them it took an hour before
        the first command answered. All other rules are checked. Such a view
        is `sampled` from then on, and must not be weighed against others.

        `fetch(height)` returns encoded headers of the node's best chain
        from `height` on (none if there are none). Hostile.
        """
        self._see()
        signed, passed = self.params.signed, None
        start, batch = self._find_join(fetch)
        if not batch:
            if whatever_its_work and self.height > start - 1:
                self.cut(start - 1)  # it shows no more than this, so neither do we
                return True
            return False
        present = int(self._clock())
        work = self.total_work - sum(work_of(h.target) for h in self.headers[start - self.base :])
        prev, height = self.hash_at(start - 1), start
        fresh, by_hash, cut_work = [], {}, None  # cut_work: total work up to fresh[0], once cut
        watched = None  # (see `watch`)
        marks = None if own or self.sampled else self.marks  # (a mark is for all before it, too)
        ends = []  # blocks to be marked if all of the work is found done
        drawn = Drawn() if own and self.params.memory_mb else None

        def lookup(block_hash):
            return by_hash.get(block_hash) or self._by_hash.get(block_hash)

        def adopt() -> bool:
            if not fresh:
                # Our own chain, or a stretch of it.
                if whatever_its_work and height - 1 < self.height:
                    self.cut(height - 1)
                    return True
                return False
            if work <= self.total_work and not whatever_its_work:
                return False
            if own and drawn:
                self._check_drawn(fresh, drawn, cut_work is not None, ends)
            if start <= self.watch:
                self.watched = watched
            if self.held and start <= self.held[0]:
                # that part is replaced, whether or not it is known today what is final
                self.held = None
            if signed and start <= signed[0] < height:
                self.held = passed
            if cut_work is not None:
                self._set(fresh, cut_work)
            else:
                kept = self.headers[: fresh[0].height - self.base] + fresh
                dropped = max(0, len(kept) - KEEP)
                base_work = self.base_work + sum(work_of(h.target) for h in kept[1 : dropped + 1])
                self._set(kept[dropped:], base_work)
            return True

        while batch:
            row = in_a_row(batch, prev)
            if marks:
                marks.use(row, self.params.memory_mb)
            if not own:
                effort.ahead(
                    [
                        h
                        for h in row
                        if h.height > self.height
                        or h.height < self.base
                        or self.hash_at(h.height) != h.hash
                    ],
                    self.params.memory_mb,
                    sound_but_for_work(self.params, lookup),
                )
            for header in batch:
                if header.prev != prev or header.height != height:
                    raise Invalid("the node's headers are not one chain")
                header_hash = header.hash
                same = not fresh and height <= self.height and self.hash_at(height) == header_hash
                if not same:
                    try:
                        check_header(self.params, header, lookup, present, work_done=own)
                    except (TooEarly, Newer):
                        # What comes before it holds, and this must wait (for the time, or for a
                        # newer release). But how many wait has to be known: with a slow clock we
                        # would be left with an old chain and think it new.
                        later = [h for h in batch if h.height >= height]
                        self._note_beyond(fetch, later, len(batch), lookup, work, whatever_its_work)
                        return adopt()
                    fresh.append(header)
                    if drawn:
                        drawn.show(header)
                    by_hash[header_hash] = header
                    if height % MARK_EVERY == 0 or header is batch[-1]:
                        if marks:
                            marks.add(header_hash)
                        elif own and len(ends) < AT_ONCE:
                            ends.append(header_hash)
                if height == self.watch:
                    watched = header_hash
                if signed and (height, header_hash) == signed:
                    passed = signed
                work += work_of(header.target)
                prev, height = header_hash, height + 1
            if len(fresh) > 2 * KEEP:  # a long first sync: let the oldest go
                for old in fresh[:-KEEP]:
                    del by_hash[old.hash]
                fresh = fresh[-KEEP:]
                cut_work = work - sum(work_of(h.target) for h in fresh[1:])
            try:
                batch = self._batch(fetch, height)
            except OSError:
                adopt()
                raise
        return adopt()

    def _check_drawn(self, fresh: list, drawn, part: bool, ends: list) -> None:
        """The work of the user's own node's blocks: of all, or (`part`, or if there are many) of
        the newest and of some of the others."""
        part = part or len(fresh) > AT_ONCE
        newest = (
            fresh
            if not part
            else list({h.hash: h for h in (drawn.kept if drawn else []) + fresh[-RECENT:]}.values())
        )
        effort.ahead(newest, self.params.memory_mb, lambda header: True)
        if not all(effort.enough(h, self.params.memory_mb) for h in newest):
            raise Invalid(NO_WORK)
        self.sampled = self.sampled or part
        if self.marks and not self.sampled:
            for name in ends:
                self.marks.add(name)

    def _note_beyond(
        self, fetch, later: list, full: int, lookup, work: int, any_work: bool
    ) -> None:
        """How many blocks wait beyond those that hold, from `later` on, the first of which must
        wait itself."""
        unseen, more, newer = count_unseen(
            self.params,
            later,
            full,
            lookup,
            lambda height: self._twice(fetch, height),
            max(self.against, self.to_outweigh) - work,
        )
        # (A chain that goes past the block named with --anchor without it says
        # nothing about ours.)
        known = all(
            named is None or later[0].height > named[0]
            for named in (self.params.anchor, self.params.signed)
        )
        if known and (any_work or work + more > self.total_work):
            self.beyond = max(
                self.beyond or (0, 0, 0), (work + more, later[0].height - 1 + unseen, newer)
            )

    def on_the_way(self, fetch) -> bool:
        """Whether the node's chain goes through our newest block."""
        if self.height == 0:
            return True
        there = self._batch(fetch, self.height)
        return bool(there) and there[0].hash == self.hashes[-1]

    @staticmethod
    def _batch(fetch, height: int) -> list:
        raw = fetch(height)
        if not isinstance(raw, list) or len(raw) > MAX_HEADERS_PER_REPLY:
            raise Invalid("malformed header reply")
        try:
            return [decode_header(r) for r in raw]
        except (DecodeError, TypeError):
            raise Invalid("malformed header") from None

    def _find_join(self, fetch) -> tuple:
        """(height, first headers) where the node's chain leaves ours or
        carries it on. Steps back 1, 2, 4... blocks to find it."""
        # Checking a header looks this many blocks behind it, so a fork must
        # leave us that many to look at.
        floor = 1 if self.base == 0 else self.base + self.params.retarget_window + 2
        start, step = self.height + 1, 1
        while True:
            batch = self._batch(fetch, start)
            if batch and batch[0].prev == self.hash_at(start - 1):
                return start, batch
            if start <= floor:
                if not batch and self.base == 0:
                    return start, []  # this node has nothing to show
                if not batch:
                    # Shorter than anything remembered. It may just be far
                    # behind; but height is not work, and a tall chain of
                    # easy blocks must not hide a short one of hard ones.
                    raise Disagreement(
                        f"the node's chain ends before block {start}, and this wallet knows one up "
                        f"to {self.height}"
                    )
                if self.base == 0:
                    began = self.params.ids_by_rules().get(batch[0].chain_id)
                    raise Invalid(
                        "the node's headers do not start from this network's first block: "
                        + (
                            f"its network began with edition {began} of the rules. Say --rules "
                            f"{began}, before the name of the command"
                            if began
                            else "it was started with another --network, --bits, --spacing or "
                            "--memory, or is of a version with other rules"
                        )
                    )
                raise Disagreement(
                    "the node's chain splits from the one this wallet knows more than "
                    f"{self.height - floor} blocks back"
                )
            start, step = max(floor, start - step), step * 2

    # ---- remembering -------------------------------------------------------

    def save(self, path: str, whatever_its_work: bool = False) -> None:
        """Remember this chain, unless a heavier one is already remembered
        (another wallet run may have been faster)."""
        lock = files.open_ordinary(path + ".lock", os.O_WRONLY | os.O_CREAT)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX)
            stored = LightClient.load(self.params, path, self._clock)
            if (
                stored is not None
                and stored.standing > self.standing
                and not whatever_its_work
                and not stored.sampled
            ):
                return
            files.replace(path, self._bytes())
        finally:
            os.close(lock)

    def _bytes(self) -> bytes:
        self._see()
        height, block_hash = self.held or (0, bytes(HASH_LEN))
        body = (
            (MAGIC_HELD if self.params.notaries else MAGIC)
            + self.params.chain_id
            + bytes([self.sampled])
            + self.base_work.to_bytes(40, "big")
            + (height.to_bytes(8, "big") + block_hash if self.params.notaries else b"")
            + b"".join(h.encode() for h in self.headers)
        )
        return body + hashlib.sha256(body).digest()

    def save_part(self, path: str) -> None:
        """Remember how far a look at one node's chain got. It is nobody's
        chain to go by: the next look at that node goes on from it."""
        note = self.watch.to_bytes(8, "big") + (self.watched or bytes(HASH_LEN))
        files.replace(path, note + hashlib.sha256(note).digest() + self._bytes())

    @staticmethod
    def load_part(params: Params, path: str, watch: int, clock=now):
        """What `save_part` kept, or None. Also None if it has let go of the
        block at `watch` and did not note it: then nobody could tell any more
        whether this chain replaces the one that is known."""
        try:
            raw = files.read(path, 8 * 1024 * 1024)
        except OSError:
            return None
        note, digest, whole = (
            raw[: 8 + HASH_LEN],
            raw[8 + HASH_LEN : 40 + HASH_LEN],
            raw[40 + HASH_LEN :],
        )
        client = (
            LightClient._from_bytes(params, whole, clock)
            if hashlib.sha256(note).digest() == digest
            else None
        )
        if client is None:
            return None
        client.watch = watch
        if client.base <= watch <= client.height:
            client.watched = client.hash_at(watch)
        elif client.base > watch:
            client.watched = note[8:]
            if int.from_bytes(note[:8], "big") != watch:
                return None
        return client

    @staticmethod
    def load(params: Params, path: str, clock=now):
        """The remembered chain, or None if there is none that can be used.
        Links and proof-of-work are checked again; a damaged file is not used."""
        try:
            return LightClient._from_bytes(params, files.read(path, 8 * 1024 * 1024), clock)
        except OSError:
            return None

    @staticmethod
    def _from_bytes(params: Params, raw: bytes, clock):
        body, digest = raw[:-32], raw[-32:]
        head = len(MAGIC) + HASH_LEN
        if (
            hashlib.sha256(body).digest() != digest
            or body[:head] != (MAGIC_HELD if params.notaries else MAGIC) + params.chain_id
        ):
            return None
        client = LightClient(params, clock)
        size = len(client.headers[0].encode())
        try:
            r = Reader(body[head:])
            sampled, base_work = r.take(1) != b"\0", int.from_bytes(r.take(40), "big")
            final = (
                (int.from_bytes(r.take(8), "big"), r.take(HASH_LEN))
                if params.notaries
                else (0, b"")
            )
            rest = body[head + 41 + (8 + HASH_LEN if params.notaries else 0) :]
            headers = [decode_header(rest[i : i + size]) for i in range(0, len(rest), size)]
        except DecodeError:
            return None
        if not headers or (headers[0].height == 0 and headers[0] != client.headers[0]):
            return None
        # Kept by an older release, past a change of the rules: from there on
        # it is not this network's chain any more.
        held = [h for h in headers if h.edition == params.edition_at(h.height)]
        if len(held) < len(headers):
            headers = headers[: len(held)]
            if not headers or headers != held:
                return None
        # Too few of them cannot tell the next target, and would end every command from now on.
        if headers[0].height and len(headers) < params.retarget_window + 2:
            return None
        # (Work that needs memory was checked before this was written, or the user's own node showed
        # it.)
        for before, header in zip(headers, headers[1:]):
            if header.prev != before.hash or not params.memory_mb and not effort.enough(header, 0):
                return None
        client.held = final if final[0] else None
        client._set(headers, base_work)
        client.sampled = sampled
        return client
