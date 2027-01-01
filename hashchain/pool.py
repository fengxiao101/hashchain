"""Payments waiting to be mined.

This module holds the rules and nothing else: no network, no disk, no
threads. What must always hold, after every operation, is stated in
`check()` and tried against thousands of random histories in
tests/test_always.py. The rules came out of five rounds of attacks:

- **No gaps.** A payment is taken only if every earlier one from its sender
  is mined or here. One ahead of a gap can never be mined, pays nothing,
  and would hold a place for free.
- **A queue is judged whole.** Taken only if the sender's whole queue up to
  it can be paid for. Judged alone, a queue could end in a payment with an
  enormous fee it could never pay, which nobody could outbid.
- **Only the end of a queue can be pushed out.** Pushing out the middle
  would strand the rest. But the price of its place is what the queue's end
  pays ON AVERAGE, over whichever stretch of it pays least: a miner is paid
  the average, so one dear payment at the end must not shield fifteen cheap
  ones before it.
- **A replacement pays for its own journey, and for everything it drops.**
  Every node checks and passes on each new version, so each must add at
  least the minimum fee for its size, plus the fees of the payments that
  can no longer follow it.
- **No crowd that can only partly be paid.** A place is paid for by being
  mined, so payments that die together when one of them is mined hold their
  places for nothing. That is how a swap claim was once pushed out for
  under 1% of what it was worth. So: one settlement per escrow, and the
  payee's own is never displaced by a stranger's; behind a settlement, or
  anything done with a vault (which its rescuer can make impossible), only
  settlements may wait (each cost its owner an escrow); a queue must be
  affordable at its DEAREST, whatever others do meanwhile (see `Walk`),
  when it comes in and again after every block; and what can die of old
  age before the pool drains may not push others out.
"""

import time
from collections import OrderedDict

from .chain import (
    CLAIM,
    DEPOSIT,
    LOCK,
    ON_VAULTS,
    PAY,
    REFUND,
    RESCUE,
    TRANSFER,
    ZERO_HASH,
    Invalid,
    Tx,
    apply_tx,
)
from .encoding import H
from .state import escrow_key, pool_key, share_key, token_balance_key, vault_key

WALKS_KEPT = 128  # places in queues whose balances are remembered (about 50 kB each)

MAX_COUNT = 1000
MAX_BYTES = 8 * 1024 * 1024
WINDOW = 16  # payments one sender may have waiting
MIN_LIFE = 10  # blocks a payment must still have to live (claims have deadlines, and may)
DRAIN = 16  # blocks a full pool may take to empty
SETTLES = (CLAIM, REFUND)
HINDERS = SETTLES + ON_VAULTS  # others can make these impossible,
# so only these may stand behind them. (One rescue a block saved 9 vaults of 16 from a thief)
AFTER = SETTLES + (RESCUE,)

SAME = "already have this payment"
TAKEN = "another payment with this number is already waiting"
USED = "nonce outside the accepted window"
GAP = "an earlier payment from this sender is missing"
FULL = "pending pool is full"
BEHIND = "a claim or refund from this sender, or what it does with a vault, must be mined first"
SETTLING = "this escrow is already being claimed or refunded by a waiting payment"


def last_block(tx: Tx) -> float:
    """The last block a payment could be in, whatever happens."""
    last = tx.expires or float("inf")
    return min(last, tx.action[5] - 1) if tx.kind == LOCK else last


def raise_by(fee: int, least: int) -> int:
    """What a replacement must add. A quarter, so that the number of
    versions every node has to check and pass on is small."""
    return max(1, least, -(-fee // 4))


def ends_of(numbers: list) -> tuple:
    return min(numbers), max(numbers)


class Waiting:
    __slots__ = ("tx", "size", "since", "checked")

    def __init__(self, tx, size, since, checked):
        self.tx, self.size = tx, size
        self.since = since  # when it came in, or was last offered to peers
        self.checked = checked  # the sender's (balance, count) when it was last tried


class Walk:
    """One sender's queue, applied in order, at its dearest.

    What a payment costs its sender depends on others in one way: giving a
    token to somebody (by a transfer, or by settling an escrow for them)
    burns the storage cost if they hold no entry for it, and they may empty
    theirs at any time, between any two payments. So for every entry of
    somebody else that a payment touches, its sender must have that cost to
    spare. Then nothing another person does can make a payment here
    unpayable, except settling the same escrow first.

    Counting an entry once for the whole queue is not enough: one mined
    payment uses that up, and the rest hold their places free again.
    """

    def __init__(self, params, state, height: int):
        self.params, self.state, self.height = params, state, height
        self.view = state.copy()
        self.touched, self.charged = 0, set()  # entries of others; those paid for in `view` already
        self.made = {}  # escrows made earlier in this very queue

    def copy(self) -> "Walk":
        other = Walk(self.params, self.view, self.height)  # copying balances is free
        other.state, other.touched = self.state, self.touched
        other.charged, other.made = set(self.charged), dict(self.made)
        return other

    def _entries(self, tx: Tx) -> set:
        """Token entries of other people that `tx` adds to."""
        if tx.kind == TRANSFER:
            return {token_balance_key(tx.action[1], to) for to, _ in tx.outputs if to != tx.sender}
        if tx.kind in SETTLES:
            found = self.state.get(escrow_key(tx.action[1])) or self.made.get(tx.action[1])
            payee = found and found[3 if tx.kind == CLAIM else 2]
            if found and found[0] != ZERO_HASH and payee != tx.sender:
                return {token_balance_key(found[0], payee)}
        if tx.kind == PAY:
            vault = self.state.get(vault_key(tx.action[1]))
            if vault and vault[0] != ZERO_HASH and vault[6] != tx.sender:
                return {token_balance_key(vault[0], vault[6])}
        return set()

    def step(self, tx: Tx) -> None:
        """Apply the next payment, or raise Invalid (and go no further)."""
        entries = self._entries(tx)
        opens = tx.kind == DEPOSIT and self.view.get(pool_key(tx.action[1])) is None
        # What a trade brings is left out: how much is not known before the
        # block is, so nothing may be built on it here.
        apply_tx(self.view, tx, self.params, check_sig=False, height=self.height, later=[])
        if opens:  # somebody else may open that pool first, and then it brings less
            self.view.pop(share_key(tx.action[1], tx.sender), None)
        if tx.kind == LOCK:
            self.made[H(b"escrow", tx.txid)] = (tx.action[1], tx.action[2], tx.sender, tx.action[3])
        self.touched += len(entries)
        self.charged |= {key for key in entries if key not in self.state}
        spare = self.params.entry_cost * (self.touched - len(self.charged))
        if self.view.get(tx.sender, (0, 0))[0] < spare:
            raise Invalid(
                f"it needs {spare} coin to spare: that is the storage cost, should those it gives "
                "tokens to have emptied their accounts of them by then"
            )


class Pool:
    def __init__(self, params, fee_rate: int):
        self.params = params
        self.fee_rate = fee_rate  # least fee, in coin units per 1,000 bytes
        self.items = {}  # (sender, number) -> Waiting
        self.bytes = 0
        self.settling = {}  # escrow id -> key of the one payment that settles it
        self.version = 0  # changes whenever the contents do
        self._rate = (None, 0)  # the going rate, and what it was reckoned for
        self._walks = OrderedDict()  # (sender, number) -> the walk up to and with that payment
        self._walks_for = None  # the balances and height those are for
        self._market = (None, {}, {})  # what the ends of the queues pay, and for which version

    def __len__(self) -> int:
        return len(self.items)

    def __contains__(self, key) -> bool:
        return key in self.items

    def get(self, key):
        found = self.items.get(key)
        return found.tx if found else None

    def keys(self):
        return list(self.items)

    def payments(self) -> list:
        """Every payment, each sender's in number order."""
        return [w.tx for _, w in sorted(self.items.items(), key=lambda kv: kv[0][1])]

    def queue(self, sender: bytes, count: int) -> list:
        """The sender's waiting payments in order, starting at `count`."""
        found, number = [], count
        while (sender, number) in self.items:
            found.append(self.items[(sender, number)].tx)
            number += 1
        return found

    def least_fee(self, size: int) -> int:
        return -(-size * self.fee_rate // 1000)

    # ---- taking a payment ------------------------------------------------

    def _walked(self, sender: bytes, count: int, number: int, state, height: int) -> Walk:
        """The sender's queue applied up to, not with, `number`. Yours to go
        on from. Remembered: walking it afresh for each question let anybody
        with a queue of sixteen hold the node's lock for 20 ms, for nothing."""
        now = (state._tree, height)
        if (
            self._walks_for is None
            or self._walks_for[0] is not now[0]
            or self._walks_for[1] != height
        ):
            self._walks.clear()
            self._walks_for = now
        start, walk = number, None
        while walk is None and start > count:
            walk = self._walks.get((sender, start - 1))
            start -= walk is None
        if walk is None:
            walk = Walk(self.params, state, height)
        for n in range(start, number):
            walk = walk.copy()
            walk.step(self.items[(sender, n)].tx)
            self._walks[(sender, n)] = walk
        if number > count:
            self._walks.move_to_end((sender, number - 1))
        while len(self._walks) > WALKS_KEPT:
            self._walks.popitem(last=False)
        return walk.copy()

    def judge(self, tx: Tx, state, height: int, known: bool = False, signed: bool = True) -> list:
        """Every check but the signature. Returns the keys that would have
        to make way, or raises Invalid. `height` is the next block's.
        `signed`: say no if the signature is still to be checked. What costs
        much is then left for later, when nobody can ask for it for free.
        `known`: it was accepted before (in a block since undone, or before
        a restart), so rules about what may newly come in do not apply."""
        balance, count = state.get(tx.sender, (0, 0))
        if not count <= tx.nonce < count + WINDOW:
            raise Invalid(USED)
        key = (tx.sender, tx.nonce)
        old = self.items.get(key)
        if old is not None and old.tx.txid == tx.txid:
            raise Invalid(SAME)
        if any((tx.sender, n) not in self.items for n in range(count, tx.nonce)):
            raise Invalid(GAP)
        size = len(tx.encode())
        least = self.least_fee(size)
        if tx.fee < least:
            raise Invalid(f"fee too low for this node: {least} is the least for this size")
        if old is not None and tx.fee < old.tx.fee + raise_by(old.tx.fee, least):
            raise Invalid(
                f"{TAKEN}; to replace it pay at least {old.tx.fee + raise_by(old.tx.fee, least)}"
            )
        settles = tx.kind in SETTLES
        if last_block(tx) < height + MIN_LIFE - 1 and not settles and not known:
            raise Invalid(f"payment expires too soon: it needs at least {MIN_LIFE} blocks")
        if (
            tx.kind not in AFTER
            and not known
            and any(e.kind in HINDERS for e in self.queue(tx.sender, count)[: tx.nonce - count])
        ):
            raise Invalid(BEHIND)
        rival = self._rival(tx, state, count, least) if settles else []
        if not tx.sig:
            raise Invalid("bad signature")
        walk = self._walked(tx.sender, count, tx.nonce, state, height)
        walk.step(tx)
        if old is not None and not signed:
            return []
        # What follows a replaced payment must still be payable after it.
        followers = [w for w in self.queue(tx.sender, tx.nonce + 1)] if old is not None else []
        out = []
        for later in followers:
            try:
                if not out and not (tx.kind in HINDERS and later.kind not in AFTER):
                    walk.step(later)
                    continue
            except Invalid:
                pass
            out.append((later.sender, later.nonce))
        if out:
            enough = (
                old.tx.fee + raise_by(old.tx.fee, least) + sum(self.items[k].tx.fee for k in out)
            )
            if tx.fee < enough:
                raise Invalid(
                    f"{TAKEN}, with others behind it that could no longer be paid; to replace it "
                    f"pay at least {enough}"
                )
        out += rival
        # (`known` or not: it would push others out free)
        lasts = settles or last_block(tx) >= height + DRAIN
        return out + self._make_room(tx, size, old, out, count, lasts)

    def _rival(self, tx: Tx, state, count: int, least: int) -> list:
        """What waits already for the escrow `tx` settles, and must go if
        `tx` is taken: that payment and all behind it. Or raises Invalid."""
        key = self.settling.get(tx.action[1])
        if key is None or key == (tx.sender, tx.nonce):
            return []
        old, found = self.items[key].tx, state.get(escrow_key(tx.action[1]))
        payee = found and (found[3] if tx.kind == CLAIM else found[2])
        behind = [(key[0], n) for n in range(key[1], key[1] + WINDOW) if (key[0], n) in self.items]
        if old.sender == tx.sender or old.sender == payee:
            raise Invalid(SETTLING)
        if tx.sender != payee:
            # Between strangers the better fee wins, but only from one that
            # will be mined: next in its queue, and valid as long.
            enough = sum(self.items[k].tx.fee for k in behind) + raise_by(old.fee, least)
            if tx.fee < enough or tx.nonce != count or last_block(tx) < last_block(old):
                raise Invalid(SETTLING)
        return behind

    def _make_room(self, tx: Tx, size: int, old, going: list, count: int, lasts: bool) -> list:
        """Whose places `tx` takes if the pool is full. Both sides are
        judged as a miner would: by the average of a queue, not by the one
        payment at its end."""
        over_count = len(self.items) - len(going) + (old is None) - MAX_COUNT
        over_bytes = (
            self.bytes
            - sum(self.items[k].size for k in going)
            + size
            - (old.size if old else 0)
            - MAX_BYTES
        )
        if over_count <= 0 and over_bytes <= 0:
            return []
        if not lasts:
            raise Invalid(f"{FULL}, and this could expire before its turn")
        offered, fee, total = tx.fee / size, tx.fee, size
        for number in range(tx.nonce - 1, count - 1, -1):
            before = self.items[(tx.sender, number)]
            fee, total = fee + before.tx.fee, total + before.size
            offered = min(offered, fee / total)
        queues, prices = self._ends(set(going))
        queues.pop(tx.sender, None), prices.pop(tx.sender, None)
        out = []
        while over_count > 0 or over_bytes > 0:
            if not prices:
                raise Invalid(FULL)
            sender = min(prices, key=prices.get)
            if offered <= prices[sender]:
                raise Invalid(FULL)
            first, last = queues[sender]
            out.append((sender, last))
            over_count, over_bytes = over_count - 1, over_bytes - self.items[(sender, last)].size
            if last > first:
                queues[sender] = (first, last - 1)
                prices[sender] = self._price(sender, first, last - 1)
            else:
                del prices[sender]
        return out

    def _ends(self, leaving: set) -> tuple:
        """Where each queue starts and ends without those `leaving`, and what
        its end pays."""
        if not leaving and self._market[0] == self.version:
            return dict(self._market[1]), dict(self._market[2])
        queues = {}
        for sender, number in self.items:
            if (sender, number) not in leaving:
                queues.setdefault(sender, []).append(number)
        queues = {sender: ends_of(numbers) for sender, numbers in queues.items()}
        prices = {sender: self._price(sender, *ends) for sender, ends in queues.items()}
        if not leaving:
            self._market = (self.version, queues, prices)
        return dict(queues), dict(prices)

    def _price(self, sender: bytes, first: int, last: int) -> float:
        """What the end of a queue pays per byte: the least average over any
        stretch that reaches the end."""
        fee, size, best = 0, 0, None
        for number in range(last, first - 1, -1):
            waiting = self.items[(sender, number)]
            fee, size = fee + waiting.tx.fee, size + waiting.size
            if best is None or fee / size < best:
                best = fee / size
        return best

    def add(self, tx: Tx, state, height: int, known: bool = False) -> None:
        """Take a payment. THE CALLER must have checked its signature."""
        for key in self.judge(tx, state, height, known):
            self._remove(key)
        key = (tx.sender, tx.nonce)
        if key in self.items:
            self._remove(key)
        size = len(tx.encode())
        self.items[key] = Waiting(tx, size, time.monotonic(), state.get(tx.sender, (0, 0)))
        self.bytes += size
        if tx.kind in SETTLES:
            self.settling[tx.action[1]] = key
        self.version += 1

    def take(self, senders: set) -> list:
        """Remove and return, in order, all that waits from `senders`."""
        keys = sorted(key for key in self.items if key[0] in senders)
        found = [self.items[key].tx for key in keys]
        for key in keys:
            self._remove(key)
        return found

    def clear(self) -> None:
        for key in self.keys():
            self._remove(key)

    def _remove(self, key) -> None:
        gone = self.items.pop(key)
        self.bytes -= gone.size
        if gone.tx.kind in SETTLES:
            del self.settling[gone.tx.action[1]]
        for number in range(key[1], key[1] + WINDOW):  # nothing remembered past it holds now
            self._walks.pop((key[0], number), None)
        self.version += 1

    # ---- after a block ---------------------------------------------------

    def forget_used(self, state) -> None:
        """Let go of payments whose number has been used."""
        for sender, number in self.keys():
            if number < state.get(sender, (0, 0))[1]:
                self._remove((sender, number))

    def recheck(self, state, height: int, everything: bool = False) -> None:
        """Drop what the new tip has made impossible: mined, no longer
        affordable, expired, or an escrow action whose time has passed; and
        everything queued behind it. Signatures stay valid for ever and are
        not looked at again."""
        queues = {}
        for (sender, number), waiting in self.items.items():
            queues.setdefault(sender, []).append((number, waiting))
        for sender, queue in queues.items():
            queue.sort(key=lambda item: item[0])
            account = state.get(sender, (0, 0))
            # Only a queue of plain coin payments can be left alone, and
            # only if the sender's account has not moved. Everything else
            # can become impossible through what OTHERS do or as blocks
            # pass: a token payment costs more once its recipient has
            # emptied their entry. (`everything`: after a fork switch even
            # plain ones may have lost the account they pay into.)
            unbroken = queue[-1][0] - queue[0][0] + 1 == len(queue)
            if (
                not everything
                and unbroken
                and queue[0][0] == account[1]
                and all(
                    w.checked == account
                    and w.tx.kind is None
                    and not (w.tx.expires and height > w.tx.expires)
                    for _, w in queue
                )
            ):
                continue
            walk, expected, alive = Walk(self.params, state, height), account[1], True
            for number, waiting in queue:
                if number >= account[1] and alive and number == expected:
                    try:
                        walk.step(waiting.tx)
                        waiting.checked = account
                        expected += 1
                        continue
                    except Invalid:
                        pass
                if number >= account[1]:
                    alive = False
                self._remove((sender, number))

    # ---- what a place costs ----------------------------------------------

    def going_rate(self, max_txs: int, max_bytes: int) -> int:
        """The fee, per 1,000 bytes, that a payment should offer now to get
        in here and be in the next block. Reckoned as miners reckon: by the
        best-paying runs from the front of each queue."""
        key = (self.version, max_txs, max_bytes)
        if self._rate[0] != key:
            self._rate = (key, self._going_rate(max_txs, max_bytes))
        return self._rate[1]

    def _going_rate(self, max_txs: int, max_bytes: int) -> int:
        queues, runs = {}, []
        for (sender, number), waiting in self.items.items():
            queues.setdefault(sender, []).append((number, waiting))
        prices = []
        for sender, queue in queues.items():
            queue = [w for _, w in sorted(queue, key=lambda item: item[0])]
            start = 0
            while start < len(queue):  # split it into the runs a miner would take
                fee = size = 0
                best = (-1.0, 0, 0)
                for length, w in enumerate(queue[start:], 1):
                    fee, size = fee + w.tx.fee, size + w.size
                    if fee / size > best[0]:
                        best = (fee / size, length, size)
                runs.append(best)
                start += best[1]
        needed, count, size = 0.0, 0, 0
        for rate, length, run_size in sorted(runs, reverse=True):
            count, size = count + length, size + run_size
            if count >= max_txs or size >= max_bytes:
                needed = rate
                break
        if len(self.items) >= MAX_COUNT or self.bytes + 16_384 > MAX_BYTES:
            prices = [self._price(s, *ends_of([n for n, _ in q])) for s, q in queues.items()]
            needed = max(needed, min(prices))
        return max(self.fee_rate, int(needed * 1000 * 5 / 4) + 1) if needed else self.fee_rate

    # ---- what to offer peers again ---------------------------------------

    def oldest_queues(self, limit: int) -> list:
        """Up to `limit` payments to offer peers again, whole queues in
        number order, those waiting longest first. They then go to the back."""
        queues = {}
        for key, waiting in self.items.items():
            queues.setdefault(key[0], []).append((key[1], waiting))
        chosen = []
        for queue in sorted(queues.values(), key=lambda q: min(w.since for _, w in q)):
            for _, waiting in sorted(queue, key=lambda item: item[0]):
                if len(chosen) < limit:
                    chosen.append(waiting)
        for waiting in chosen:
            waiting.since = time.monotonic()
        return [w.tx for w in chosen]

    # ---- what must always hold -------------------------------------------

    def check(self, state, height: int) -> None:
        """Assert every rule above. For tests."""
        assert self.bytes == sum(w.size for w in self.items.values())
        assert len(self.items) <= MAX_COUNT and self.bytes <= MAX_BYTES
        settle = {w.tx.action[1]: k for k, w in self.items.items() if w.tx.kind in SETTLES}
        assert self.settling == settle, "the index of settlements is wrong"
        assert len(settle) == sum(
            w.tx.kind in SETTLES for w in self.items.values()
        ), "two for one escrow"
        senders = {}
        for (sender, number), waiting in self.items.items():
            assert (waiting.tx.sender, waiting.tx.nonce) == (sender, number)
            assert waiting.size == len(waiting.tx.encode()) and waiting.tx.sig
            senders.setdefault(sender, []).append(number)
        for sender, numbers in senders.items():
            count = state.get(sender, (0, 0))[1]
            assert sorted(numbers) == list(range(count, count + len(numbers))), "a gap"
            assert len(numbers) <= WINDOW
            walk = Walk(self.params, state, height)
            for number in sorted(numbers):  # the whole queue can be mined, in order, now
                walk.step(self.items[(sender, number)].tx)
                kept = self._walks.get((sender, number))
                if kept and self._walks_for[0] is state._tree and self._walks_for[1] == height:
                    assert kept.view.root() == walk.view.root(), "a remembered walk is wrong"
                    assert (kept.touched, kept.charged, kept.made) == (
                        walk.touched,
                        walk.charged,
                        walk.made,
                    )
        assert all(
            key in self.items for key in self._walks
        ), "a walk is kept for a payment that left"
