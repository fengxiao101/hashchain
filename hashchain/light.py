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

import fcntl
import hashlib
import os
import time
from collections import OrderedDict

from . import files
from .chain import (Chain, Header, Invalid, Newer, Orphan, Params, TooEarly, check_header, decode_value,
                    verify_account_proof, verify_entry_proof, work_of)
from .encoding import HASH_LEN, DecodeError, Reader

MAX_HEADERS_PER_REPLY = 500
MANY = 10**9                    # more than can be counted here
KEEP = 5000                 # newest headers kept; a fork older than these is refused, loudly
OUTDATED = ("from block {} on others follow later rules than this software knows, and there is more work in their "
            "chain than in the one seen here. Get the newer release. Until then do not count on any payment you see")
NEWER_BY = 3                # blocks' work by which others must be ahead before their rules are the ones that count
STOP_BY = 100               # and by which before a miner stops. (Whoever gets ahead by a few for a moment, by luck,
                            # could end a chain for good if everybody stopped at that: nobody would outgrow them)
COUNT_SECONDS = 60          # longest spent on the work of a branch that follows later rules
MAGIC = b"HCVIEW2\n"


def decode_header(data: bytes) -> Header:
    r = Reader(data)
    header = Header.read(r)
    r.done()
    return header


class Disagreement(Invalid):
    """A chain that splits from ours further back than we remember. The two
    can only be compared whole: see LightClient.weigh."""


def now() -> float:
    return time.time()


def count_unseen(params: Params, headers: list, batch_size: int, get_header, more, enough: int) -> tuple:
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
            for header in batch:
                if header.prev != last:         # shown twice, one block would count twice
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
            if work >= enough or time.monotonic() - begun > COUNT_SECONDS if newer else replies == 2:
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
    beyond = None               # (work, height, first of later rules) of a chain shown that goes on past
                                # ours with blocks that this machine's clock, or this software, does not allow

    against = 0                 # (weighing another node's chain) how much work it must show to count
    told_newer = 0              # the same as `newer`, as the user's own node says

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
        self.params = params
        self._clock = clock
        genesis = Chain(params).genesis.header
        self._set([genesis], 0)
        self.vouched = False        # who showed this chain in THIS run (never remembered)

    def _set(self, headers: list, base_work: int) -> None:
        """`base_work` is the total work up to and including headers[0]."""
        self.headers = headers
        self.hashes = [h.hash for h in headers]
        self.base_work = base_work
        self.total_work = base_work + sum(work_of(h.target) for h in headers[1:])
        self._by_hash = dict(zip(self.hashes, headers))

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

    def at(self, height: int) -> Header:
        if not self.base <= height <= self.height:
            raise Invalid("no such block in this view of the chain")
        return self.headers[height - self.base]

    def hash_at(self, height: int) -> bytes:
        self.at(height)
        return self.hashes[height - self.base]

    def confirmed(self, confirmations: int) -> Header:
        """The header `confirmations` blocks below the tip."""
        if confirmations < 0 or self.height - confirmations < 0:
            raise Invalid("chain is shorter than the confirmations asked for")
        return self.at(self.height - confirmations)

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
        keep = height - self.base + 1
        self._set(self.headers[:keep], self.base_work)

    # ---- following a node --------------------------------------------------

    def sync(self, fetch, whatever_its_work: bool = False) -> bool:
        """Look at a node's chain and follow it if it has more work (or
        `whatever_its_work`, for a node the user trusts). Returns whether it
        was followed. Raises Invalid if anything in it breaks a rule,
        Disagreement if it splits off too far back.

        If the node stops answering half-way, what it showed until then is
        kept if it outweighs what we had, so a long first look can be
        finished in several runs.

        `fetch(height)` returns encoded headers of the node's best chain
        from `height` on (none if there are none). Hostile.
        """
        start, batch = self._find_join(fetch)
        if not batch:
            if whatever_its_work and self.height > start - 1:
                self.cut(start - 1)             # it shows no more than this, so neither do we
                return True
            return False
        present = int(self._clock())
        work = self.total_work - sum(work_of(h.target) for h in self.headers[start - self.base:])
        prev, height = self.hash_at(start - 1), start
        fresh, by_hash, cut_work = [], {}, None         # cut_work: total work up to fresh[0], once cut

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
            if cut_work is not None:
                self._set(fresh, cut_work)
            else:
                kept = self.headers[:fresh[0].height - self.base] + fresh
                dropped = max(0, len(kept) - KEEP)
                base_work = self.base_work + sum(work_of(h.target) for h in kept[1:dropped + 1])
                self._set(kept[dropped:], base_work)
            return True

        while batch:
            for header in batch:
                if header.prev != prev or header.height != height:
                    raise Invalid("the node's headers are not one chain")
                header_hash = header.hash
                same = (not fresh and height <= self.height and self.hash_at(height) == header_hash)
                if not same:
                    try:
                        check_header(self.params, header, lookup, present)
                    except (TooEarly, Newer):
                        # What comes before it holds, and this must wait (for
                        # the time, or for a newer release). But how many wait has to be known: with a slow clock we
                        # would be left with an old chain and think it new.
                        after = [h for h in batch if h.height >= height]
                        unseen, more, newer = count_unseen(self.params, after, len(batch), lookup,
                                                           lambda height: self._twice(fetch, height),
                                                           max(self.against, self.to_outweigh) - work)
                        if whatever_its_work or work + more > self.total_work:
                            self.beyond = max(self.beyond or (0, 0, 0), (work + more, height - 1 + unseen, newer))
                        return adopt()
                    fresh.append(header)
                    by_hash[header_hash] = header
                work += work_of(header.target)
                prev, height = header_hash, height + 1
            if len(fresh) > 2 * KEEP:                   # a long first sync: let the oldest go
                for old in fresh[:-KEEP]:
                    del by_hash[old.hash]
                fresh = fresh[-KEEP:]
                cut_work = work - sum(work_of(h.target) for h in fresh[1:])
            try:
                batch = self._batch(fetch, height)
            except OSError:
                if work > self.total_work:
                    adopt()
                raise
        return adopt()

    @staticmethod
    def weigh(params: Params, fetch, clock=now, against: int = 0) -> "LightClient":
        """A node's whole chain, looked at from the first block."""
        client = LightClient(params, clock)
        client.against = against
        client.sync(fetch)
        return client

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
                    return start, []            # this node has nothing to show
                if not batch:
                    # Shorter than anything remembered. It may just be far
                    # behind; but height is not work, and a tall chain of
                    # easy blocks must not hide a short one of hard ones.
                    raise Disagreement(f"the node's chain ends before block {start}, and this "
                                       f"wallet knows one up to {self.height}")
                if self.base == 0:
                    raise Invalid("the node's headers do not start from this network's first block")
                raise Disagreement(f"the node's chain splits from the one this wallet knows more "
                                   f"than {self.height - floor} blocks back")
            start, step = max(floor, start - step), step * 2

    # ---- remembering -------------------------------------------------------

    def save(self, path: str, whatever_its_work: bool = False) -> None:
        """Remember this chain, unless a heavier one is already remembered
        (another wallet run may have been faster)."""
        lock = files.open_ordinary(path + ".lock", os.O_WRONLY | os.O_CREAT)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX)
            stored = LightClient.load(self.params, path, self._clock)
            if stored is not None and stored.total_work > self.total_work and not whatever_its_work:
                return
            body = (MAGIC + self.params.chain_id + self.base_work.to_bytes(40, "big")
                    + b"".join(h.encode() for h in self.headers))
            files.replace(path, body + hashlib.sha256(body).digest())
        finally:
            os.close(lock)

    @staticmethod
    def load(params: Params, path: str, clock=now):
        """The remembered chain, or None if there is none that can be used.
        Links and proof-of-work are checked again; a damaged file is not used."""
        try:
            raw = files.read(path, 8 * 1024 * 1024)
        except OSError:
            return None
        body, digest = raw[:-32], raw[-32:]
        head = len(MAGIC) + HASH_LEN
        if hashlib.sha256(body).digest() != digest or body[:head] != MAGIC + params.chain_id:
            return None
        client = LightClient(params, clock)
        size = len(client.headers[0].encode())
        try:
            r = Reader(body[head:])
            base_work = int.from_bytes(r.take(40), "big")
            rest = body[head + 40:]
            headers = [decode_header(rest[i:i + size]) for i in range(0, len(rest), size)]
        except DecodeError:
            return None
        if not headers or (headers[0].height == 0 and headers[0] != client.headers[0]):
            return None
        # Kept by an older release, past a change of the rules: from there on
        # it is not this network's chain any more.
        held = [h for h in headers if h.edition == params.edition_at(h.height)]
        if len(held) < len(headers):
            headers = headers[:len(held)]
            if not headers or headers != held:
                return None
        for before, header in zip(headers, headers[1:]):
            if header.prev != before.hash or int.from_bytes(header.hash, "big") > header.target:
                return None
        client._set(headers, base_work)
        return client
