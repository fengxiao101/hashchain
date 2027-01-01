"""Until something is mined, and how much time is left."""

import contextlib
import subprocess
import time

from .. import sig
from ..chain import CLAIM, REFUND, Invalid, Params
from ..light import OUTDATED, LightClient, steady
from ..net import http_json
from .nodes import Nodes
from .record import Entry, _sure
from .view import SLOW_CLOCK, _noted, likely_now, need_vouched
from .words import (
    DEAD_DEPTH,
    UNTIL_FINAL,
    Done,
    Gone,
    NotShown,
    NumberTaken,
    Over,
    Refused,
    SecretOut,
    Shallow,
    Stop,
)

ROUND_SECONDS = 30  # longest one look at the chain may take while watching it
OFFER_AGAIN = 15  # seconds between giving nodes the payment again while waiting


class _Watch:
    """A payment on its way, and what was seen of it so far."""

    def __init__(self, entry, known, params, nodes, view, wait, need, say, offered):
        self.entry, self.tx, self.known = entry, entry.tx, known
        self.params, self.nodes, self.view = params, nodes, view
        self.wait, self.deadline, self.need, self.say = wait, steady() + wait, need, say
        self.offered = steady() if offered is None else offered
        self.client = None  # looked for below, where a node that is away ends nothing
        self.examined = {}  # block -> what was in it: see `_look_in`
        self.seen = None  # the height at which it is mined, as far as is known
        self.told = False

    def until_mined(self) -> int:
        while True:
            try:
                self.client = self.view(self.client, min(self.deadline, steady() + ROUND_SECONDS))
                need_vouched(self.client, "saying what became of a payment")
                complete, by_other = self._walk()
                if self.seen is not None and (
                    self.client.height - self.seen + 1 >= self.need
                    or self.client.final >= self.seen
                ):
                    self._say_mined(by_other)
                    return self.seen
                if self.seen is None and complete:
                    self._not_mined_yet()
            except (OSError, ValueError, KeyError, TypeError, AttributeError, Invalid):
                pass  # a node is away, busy, or sent junk: keep watching
            except Stop as stop:
                # (those: a node away or changing)
                if not str(stop).startswith(("error:", "STOPPED:")):
                    raise
            if steady() >= self.deadline:
                self._out_of_time()
            time.sleep(
                min(2, max(0.2, self.params.block_seconds / 2), max(0.05, self.deadline - steady()))
            )

    def _say_mined(self, by_other: bool) -> None:
        deep, final = self.client.height - self.seen + 1, self.client.final >= self.seen
        if by_other:
            did = "claimed" if self.tx.kind == CLAIM else "sent back"
            self.say(
                f"{did}: another {self.tx.kind} of this escrow was mined in block {self.seen}, "
                f"{deep} blocks deep. Whoever sent it, it pays the same person"
            )
            return
        if not self.client.params.notaries:
            sure = "a deeper block is harder to undo"
        elif final:
            sure = "enough of your notaries signed what came of it: it is final"
        else:
            sure = "your notaries have not signed so far yet: until then it can be undone"
        self.say(
            f"mined: this payment is in block {self.seen}, {deep} blocks deep (block and headers "
            f"checked; {sure})"
        )

    def _left(self) -> float:
        remaining = self.deadline - steady()
        if remaining <= 0:
            raise TimeoutError("out of time")
        return remaining

    def _look_in(self, header) -> tuple:
        """(ids in the block, id of the payment in it with our number, how
        it settled the escrow we claim: a claim, a refund, or None)."""
        block_hash = header.hash
        if block_hash not in self.examined:
            block = self.nodes.block(self.params, header, min(self._left(), ROUND_SECONDS))
            ours = [
                t.txid for t in block.txs if t.sender == self.tx.sender and t.nonce == self.tx.nonce
            ]
            settled = [
                t.kind
                for t in block.txs
                if self.tx.kind in (CLAIM, REFUND)
                and t.kind in (CLAIM, REFUND)
                and t.action[1] == self.tx.action[1]
            ]
            self.examined[block_hash] = (
                {t.txid for t in block.txs},
                ours[0] if ours else None,
                settled[0] if settled else None,
            )
        return self.examined[block_hash]

    def _walk(self) -> tuple:
        """Look for it from the tip down. Returns (whether the walk came to what was known at
        sending, whether it was somebody else's payment that settled the escrow)."""
        self.seen, complete, taken, by_other = None, False, None, False
        for height in range(self.client.height, self.client.base - 1, -1):
            if height == 0 or self.client.hash_at(height) in self.known:
                complete = True
                break
            ids, took_number, settled = self._look_in(self.client.at(height))
            rival = next((r for r in self.entry.rivals if r in ids), None)
            # by whichever version, and whoever sent it: it pays
            if settled == self.tx.kind and settled:
                self.seen, by_other = height, self.tx.txid not in ids and rival is None
                break
            if settled:
                self._settled_otherwise(height, settled)
                complete = False  # it may yet be undone
                break
            if rival is not None:
                raise Stop(
                    f"NOT MINED: an earlier version of this payment (id {rival.hex()[:16]}...) was "
                    f"mined instead, in block {height}. {self._fragile()}"
                )
            if self.tx.txid in ids:
                self.seen = height
                break
            if took_number is not None:  # seen in the block itself, not inferred
                if self.tx.kind == CLAIM:  # the escrow may have been settled further down
                    taken = taken or height
                    continue
                raise NumberTaken(
                    f"NOT MINED: block {height} holds another payment from this key with number "
                    f"{self.tx.nonce}. {self._fragile()}"
                )
        if taken is not None and self.seen is None and complete:
            raise NumberTaken(
                f"NOT MINED: block {taken} holds another payment from this key with number "
                f"{self.tx.nonce}. The escrow is still there to be claimed under the next number."
            )
        return complete, by_other

    def _settled_otherwise(self, height: int, settled: str) -> None:
        """The escrow went the other way, in the block at this height. Unless that may yet be
        undone, it is over."""
        if self.client.final < height and (
            self.params.notaries or self.client.height - height + 1 < self.need
        ):
            if not self.told and self.client.height - height + 1 >= self.need:
                self.told = True
                self.say(
                    f"the escrow was {'sent back' if settled == REFUND else 'claimed'} in block "
                    f"{height}, but your notaries have not signed so far. Until they do that can "
                    "be undone, so this goes on"
                )
            return
        raise Over(
            f"NOT CLAIMED IN TIME: the escrow was sent back to whoever made it, in block {height}."
            if settled == REFUND
            else f"NOT SENT BACK: the escrow was claimed in time, in block {height}."
        )

    def _fragile(self) -> str:
        settles = (
            "your notaries have signed so far"
            if self.params.notaries
            else f"it is {DEAD_DEPTH} blocks deep"
        )
        return (
            f"This version never can be, unless that block is undone; once {settles} it cannot. "
            "(The wallet waits for that before it lets you send the same again.)"
        )

    def _not_mined_yet(self) -> None:
        # Every block since sending has been looked through, and our
        # number is in none of them. The deep ones need no second
        # look; and one of them must stay known, however long this
        # lasts, or the walk has nowhere to stop.
        if self.client.height - DEAD_DEPTH >= self.client.base:
            self.known.add(self.client.hash_at(self.client.height - DEAD_DEPTH))
            recent = {
                self.client.hash_at(h)
                for h in range(self.client.height - DEAD_DEPTH, self.client.height + 1)
            }
            for block_hash in [h for h in self.examined if h not in recent]:
                del self.examined[block_hash]
        if self.tx.expires and self.tx.expires < _sure(self.client):
            raise Over(
                f"NOT MINED, and it never will be: its last block was {self.tx.expires}. Send it "
                "again if it is still wanted."
            )
        # (then no block can take it)
        late = self.tx.kind == CLAIM and self.client.height >= self.tx.expires
        if not late and steady() - self.offered > min(OFFER_AGAIN, self.params.block_seconds):
            self.offered = steady()
            self.nodes.rested()
            outcome, reason = self.nodes.offer(self.tx, min(self._left(), ROUND_SECONDS))
            if self.tx.kind == CLAIM and (self.nodes.own_said or outcome) == "refused":
                raise Refused(f"the node does not take the claim as it stands: {reason}.")

    def _out_of_time(self) -> None:
        if self.seen is not None and self.need == UNTIL_FINAL:
            raise Stop(
                f"NOT FINAL after {int(self.wait)} seconds. The payment is in block {self.seen}, "
                f"{self.client.height - self.seen + 1} deep, and your notaries have not signed so "
                "far. 'notaries' shows whether they are away, 'history' what became of the "
                "payment. Do not send it again"
            )
        depth = (
            f" It was seen {self.client.height - self.seen + 1} blocks deep; {self.need} were "
            "asked for."
            if self.seen is not None
            else ""
        )
        raise Stop(
            f"NOT MINED after {int(self.wait)} seconds.{depth} The payment may still be mined"
            + (f", up to block {self.tx.expires}" if self.tx.expires else "")
            + (
                ". The chain shown is past that, but your notaries have not signed so far, and "
                "theirs may hold it"
                if self.params.notaries
                and self.tx.expires
                and self.client is not None
                and self.client.height > self.tx.expires
                else ""
            )
            + ". It is on record. "
            + (
                "Do not send it again; check later, or use 'bump' to pay more for it."
                if self.tx.kind != CLAIM
                else "ITS SECRET IS OUT: run the same claim again now, and leave it running. That "
                "is safe: an escrow can be settled only once."
            )
        )


def await_mined(
    entry: Entry,
    known: set,
    params: Params,
    nodes: Nodes,
    view,
    wait: float,
    need: int,
    say=print,
    offered: float = None,
) -> int:
    """A node taking a payment is not a block taking it. Watch the chain
    until this payment is `need` blocks deep, or is certainly dead, or time
    runs out; say which. Returns the height it was mined at.

    Every block that was not known at sending (`known`) is fetched and used
    only if it matches a header already checked; then the payment is looked
    for by its id. The walk goes back to where the chain joins what was
    known, so a reorganisation hides nothing.
    """
    return _Watch(entry, known, params, nodes, view, wait, need, say, offered).until_mined()


def objection(
    out: bool,
    forced: bool,
    left: int,
    margin: int,
    height: int,
    deadline: int,
    rivals: int = 0,
    waiting: int = 0,
):
    """Why a claim must not be given out now, or None. The ONE place where
    that is decided (tests/test_objection.py goes through every case).

    `out`: its secret has got out already. `left`: blocks before the
    deadline by the clock; `height`: of the chain as seen. `rivals`,
    `waiting`: earlier payments that could be mined in its place, and that it
    would have to wait behind."""
    if height >= deadline:
        return "over"  # no block could take it
    if out:
        return None  # nothing is left to protect but the coin, and no guess ends that
    if left < 1:
        return "over"
    if forced:
        return None
    if left < margin:
        return "late"
    if left < margin + rivals:
        return "rivals"
    return "waiting" if waiting else None


def blocks_unseen(client: LightClient, own: list):
    """How many blocks there are past `client`, as far as anybody shows: ones
    that this machine's clock, or that of a node of the user's own, does not
    allow yet. They count: the deadline is that much nearer. None if the
    user's own nodes cannot say."""
    top, told, quiet = client.height + client.unseen, not own, []
    for url in own:
        try:
            said = http_json("GET", url + "/status", limit=5)[1]
            height, unseen = said.get("height"), said.get("unseen")
        except (OSError, ValueError, AttributeError):
            continue
        lonely = said.get("unheard")
        if type(lonely) is int and lonely > 60 and abs(steady() - _noted[1]) > 60:
            _noted[1] = steady()
            print(
                f"NOTE: your own node has heard from no other for {lonely} seconds, so how far the "
                "chain has got is a guess, by the clock"
            )
        if type(height) is type(unseen) is int:
            told = True
            if height + unseen > top:  # (those that it lacks come after those it has)
                top, client.counted_at = height + unseen, steady()
            silent = said.get("silent")
            quiet.append(silent if type(silent) is int and 0 <= silent < MANY_SECONDS else 0)
    if quiet:  # cut off from the others, it knows only for how long
        client.silent_since = steady() - min(quiet)
    return top - client.height if told or client.unseen else None


ALONE = (
    "NOTE: your own node is alone: no neighbour of its network answers it. If others go on "
    "without it, what it shows as mined can be undone. 'status' says more"
)


def note_if_alone(own: list, say=print) -> None:
    """Said wherever the user is told that something has been paid, once a
    command at most."""
    for url in own if ALONE not in _told else ():
        try:
            alone = http_json("GET", url + "/status", limit=5)[1].get("alone")
        except (OSError, ValueError, AttributeError):
            continue
        if alone is True:
            _told.add(ALONE)
            say(ALONE)
            return


_told = set()
NOT_KNOWN = (
    "your own node cannot say how far the chain has got: it does not answer, or has reached no "
    "other node since it was started"
)


def blocks_gone(client: LightClient, params: Params, unseen: int) -> int:
    """The height that the chain has got to: as far as is shown or counted,
    or as the time tells. (One or the other. Added up, a slow clock of the
    node's alone was counted twice, and claims were refused with 20 blocks
    to go.) A count grows with the time since it was made, whatever the
    clock says: a node that answers slowly must not make it look smaller."""
    now = steady()
    counted = max(getattr(client, "read_at", 0), getattr(client, "counted_at", 0)) or now
    since = max(0, int(now - counted)) // params.block_seconds if unseen else 0
    return max(client.height + unseen + since, likely_now(client, params))


MANY_SECONDS = 10**9
CLOCK_WRONG = 20  # so many, and the count itself is not to be relied on. (It can be half of what
# is there if mining has slowed; and nobody can make up so many without as
# much work as the whole network does meanwhile)


def why_unseen(client: LightClient) -> str:
    """Why there are blocks that are counted and cannot be looked at."""
    return OUTDATED.format(client.newer) + "." if client.newer else SLOW_CLOCK


def see_through(attempt, watch, wait: float, say=print, shown=False, out=None) -> None:
    """Claim, and go on until it is mined, too late, or `wait` has passed.
    Once the secret has been shown no refusal, silence or lost race ends
    this: whoever locked the coin gains by every block that goes by.

    `attempt()` signs and sends, returning (entry, blocks known at sending),
    and `watch(entry, known, seconds, offered)` is `await_mined`. `shown`:
    an earlier run has let the secret out already. `out()`: whether it is out
    by now; an attempt can end badly after somebody has taken the claim."""
    end, told = steady() + wait, None
    until, gone = 0.0, None  # how long to try to show it at all; when the escrow went missing

    def once(text: str) -> None:
        nonlocal told
        if text != told:
            told = text
            say(text)

    def trying() -> bool:
        return steady() < (end if shown else until)

    # A full disk, a program that will not start, a key that will not sign:
    # none of them takes the secret back.
    trouble = (Stop, OSError, sig.SignatureError, subprocess.SubprocessError, Invalid, ValueError)

    def give_up(error):
        if isinstance(error, Stop) or not shown:
            raise error
        raise Stop(
            f"error: {error}. THE SECRET IS OUT and the claim is not mined: run the same claim "
            "again now. That is safe: an escrow can be settled only once."
        ) from None

    while True:
        offered = None
        try:
            entry, known = attempt()
        except Done as stop:
            say(str(stop))
            return
        except SecretOut as stop:
            once(str(stop))
            entry, known, offered = stop.entry, stop.known, None if stop.refused else -1e9
        except NotShown as stop:
            until = min(end, stop.until)
            if steady() >= until:
                raise
            once(f"{stop} Trying again while there is time.")
            time.sleep(2)
            continue
        except Gone as stop:
            gone = stop.height if gone is None else gone
            if not trying() or stop.height - gone >= DEAD_DEPTH:
                raise
            once(f"{stop} It may have been undone with its block, and come back: looking again.")
            time.sleep(2)
            continue
        except Over:
            raise
        except Shallow as stop:
            if steady() >= end:
                raise
            once(str(stop))
            time.sleep(2)
            continue
        except trouble as stop:
            if not shown and out is not None:
                with contextlib.suppress(*trouble):
                    shown = out()
            if not trying():
                give_up(stop)
            once(f"{stop}\nTrying again" + (", because the secret is out." if shown else "."))
            time.sleep(2)
            continue
        shown, gone = True, None
        try:
            watch(entry, known, max(0, end - steady()), offered)
            return
        except (NumberTaken, Refused) as stop:
            once(f"{stop} Signing it again.")
        except Over:
            raise
        except trouble as stop:
            if steady() >= end:
                give_up(stop)
            once(f"{stop}\nGoing on, because the secret is out.")
            time.sleep(2)
