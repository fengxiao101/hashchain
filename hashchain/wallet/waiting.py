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
from .words import DEAD_DEPTH, UNTIL_FINAL, Done, Gone, NotShown, NumberTaken, Over, Refused, SecretOut, Shallow, Stop

ROUND_SECONDS = 30          # longest one look at the chain may take while watching it
OFFER_AGAIN = 15            # seconds between giving nodes the payment again while waiting


def await_mined(entry: Entry, known: set, params: Params, nodes: Nodes, view, wait: float,
                need: int, say=print, offered: float = None) -> int:
    """A node taking a payment is not a block taking it. Watch the chain
    until this payment is `need` blocks deep, or is certainly dead, or time
    runs out; say which. Returns the height it was mined at.

    Every block that was not known at sending (`known`) is fetched and used
    only if it matches a header already checked; then the payment is looked
    for by its id. The walk goes back to where the chain joins what was
    known, so a reorganisation hides nothing.
    """
    tx, deadline = entry.tx, steady() + wait
    client = None                   # looked for below, where a node that is away ends nothing
    examined, offered, told = {}, steady() if offered is None else offered, False

    def left() -> float:
        remaining = deadline - steady()
        if remaining <= 0:
            raise TimeoutError("out of time")
        return remaining

    def look_in(header) -> tuple:
        """(ids in the block, id of the payment in it with our number, how
        it settled the escrow we claim: a claim, a refund, or None)."""
        block_hash = header.hash
        if block_hash not in examined:
            block = nodes.block(params, header, min(left(), ROUND_SECONDS))
            ours = [t.txid for t in block.txs if t.sender == tx.sender and t.nonce == tx.nonce]
            settled = [t.kind for t in block.txs if tx.kind in (CLAIM, REFUND)
                       and t.kind in (CLAIM, REFUND) and t.action[1] == tx.action[1]]
            examined[block_hash] = ({t.txid for t in block.txs}, ours[0] if ours else None,
                                    settled[0] if settled else None)
        return examined[block_hash]

    seen = None
    while True:
        try:
            client = view(client, min(deadline, steady() + ROUND_SECONDS))
            need_vouched(client, "saying what became of a payment")
            seen, complete, taken, by_other = None, False, None, False
            for height in range(client.height, client.base - 1, -1):
                if height == 0 or client.hash_at(height) in known:
                    complete = True
                    break
                ids, took_number, settled = look_in(client.at(height))
                rival = next((r for r in entry.rivals if r in ids), None)
                if settled == tx.kind and settled:  # by whichever version, and whoever sent it: it pays
                    seen, by_other = height, tx.txid not in ids and rival is None
                    break
                if settled:                     # the other way
                    if client.final < height and (params.notaries or client.height - height + 1 < need):
                        complete = False        # it may yet be undone
                        if not told and client.height - height + 1 >= need:
                            told = True
                            say(f"the escrow was {'sent back' if settled == REFUND else 'claimed'} in block {height}, but your notaries "
                                f"have not signed so far. Until they do that can be undone, so this goes on")
                        break
                    raise Over(f"NOT CLAIMED IN TIME: the escrow was sent back to whoever made it, in "
                               f"block {height}." if settled == REFUND else
                               f"NOT SENT BACK: the escrow was claimed in time, in block {height}.")
                fragile = (f"This version never can be, unless that block is undone; once "
                           f"{'your notaries have signed so far' if params.notaries else f'it is {DEAD_DEPTH} blocks deep'} it cannot. (The wallet waits for that before "
                           f"it lets you send the same again.)")
                if rival is not None:
                    raise Stop(f"NOT MINED: an earlier version of this payment (id "
                               f"{rival.hex()[:16]}...) was mined instead, in block {height}. {fragile}")
                if tx.txid in ids:
                    seen = height
                    break
                if took_number is not None:     # seen in the block itself, not inferred
                    if tx.kind == CLAIM:        # the escrow may have been settled further down
                        taken = taken or height
                        continue
                    raise NumberTaken(f"NOT MINED: block {height} holds another payment from this key "
                                      f"with number {tx.nonce}. {fragile}")
            if taken is not None and seen is None and complete:
                raise NumberTaken(f"NOT MINED: block {taken} holds another payment from this key with "
                                  f"number {tx.nonce}. The escrow is still there to be claimed under the "
                                  f"next number.")
            if seen is not None and (client.height - seen + 1 >= need or client.final >= seen):
                deep = client.height - seen + 1
                say(f"{'claimed' if tx.kind == CLAIM else 'sent back'}: another {tx.kind} of this escrow was "
                    f"mined in block {seen}, {deep} blocks deep. "
                    f"Whoever sent it, it pays the same person" if by_other else
                    f"mined: this payment is in block {seen}, {deep} blocks deep "
                    f"(block and headers checked; " + (
                        "a deeper block is harder to undo)" if not client.params.notaries else
                        "enough of your notaries signed what came of it: it is final)"
                        if client.final >= seen else
                        "your notaries have not signed so far yet: until then it can be undone)"))
                return seen
            if seen is None and complete:
                # Every block since sending has been looked through, and our
                # number is in none of them. The deep ones need no second
                # look; and one of them must stay known, however long this
                # lasts, or the walk has nowhere to stop.
                if client.height - DEAD_DEPTH >= client.base:
                    known.add(client.hash_at(client.height - DEAD_DEPTH))
                    recent = {client.hash_at(h) for h in range(client.height - DEAD_DEPTH, client.height + 1)}
                    for block_hash in [h for h in examined if h not in recent]:
                        del examined[block_hash]
                if tx.expires and tx.expires < _sure(client):
                    raise Over(f"NOT MINED, and it never will be: its last block was {tx.expires}. "
                               f"Send it again if it is still wanted.")
                late = tx.kind == CLAIM and client.height >= tx.expires     # no block can take it
                if not late and steady() - offered > min(OFFER_AGAIN, params.block_seconds):
                    offered = steady()
                    nodes.rested()
                    outcome, reason = nodes.offer(tx, min(left(), ROUND_SECONDS))
                    if tx.kind == CLAIM and (nodes.own_said or outcome) == "refused":
                        raise Refused(f"the node does not take the claim as it stands: {reason}.")
        except (OSError, ValueError, KeyError, TypeError, AttributeError, Invalid):
            pass                            # a node is away, busy, or sent junk: keep watching
        except Stop as stop:
            if not str(stop).startswith(("error:", "STOPPED:")):    # those: a node away or changing
                raise
        if steady() >= deadline:
            if seen is not None and need == UNTIL_FINAL:
                raise Stop(f"NOT FINAL after {int(wait)} seconds. The payment is in block {seen}, {client.height - seen + 1} deep, and "
                           f"your notaries have not signed so far. 'notaries' shows whether they are away, 'history' what "
                           f"became of the payment. Do not send it again")
            depth = f" It was seen {client.height - seen + 1} blocks deep; {need} were asked for." \
                if seen is not None else ""
            raise Stop(f"NOT MINED after {int(wait)} seconds.{depth} The payment may still be "
                       f"mined" + (f", up to block {tx.expires}" if tx.expires else "")
                       + (f". The chain shown is past that, but your notaries have not signed so far, and theirs may hold it"
                          if params.notaries and tx.expires and client is not None and client.height > tx.expires else "")
                       + ". It is on record. "
                       + ("Do not send it again; check later, or use 'bump' to pay more for it."
                          if tx.kind != CLAIM else
                          "ITS SECRET IS OUT: run the same claim again now, and leave it running. That is "
                          "safe: an escrow can be settled only once."))
        time.sleep(min(2, max(0.2, params.block_seconds / 2), max(0.05, deadline - steady())))


def objection(out: bool, forced: bool, left: int, margin: int, height: int, deadline: int,
              rivals: int = 0, waiting: int = 0):
    """Why a claim must not be given out now, or None. The ONE place where
    that is decided (tests/test_objection.py goes through every case).

    `out`: its secret has got out already. `left`: blocks before the
    deadline by the clock; `height`: of the chain as seen. `rivals`,
    `waiting`: earlier payments that could be mined in its place, and that it
    would have to wait behind."""
    if height >= deadline:
        return "over"               # no block could take it
    if out:
        return None                 # nothing is left to protect but the coin, and no guess ends that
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
            print(f"NOTE: your own node has heard from no other for {lonely} seconds, so how far the chain has "
                  f"got is a guess, by the clock")
        if type(height) is type(unseen) is int:
            told = True
            if height + unseen > top:                       # (those that it lacks come after those it has)
                top, client.counted_at = height + unseen, steady()
            silent = said.get("silent")
            quiet.append(silent if type(silent) is int and 0 <= silent < MANY_SECONDS else 0)
    if quiet:                       # cut off from the others, it knows only for how long
        client.silent_since = steady() - min(quiet)
    return top - client.height if told or client.unseen else None


ALONE = ("NOTE: your own node is alone: no neighbour of its network answers it. If others go on without it, what it shows as "
         "mined can be undone. 'status' says more")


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
NOT_KNOWN = ("your own node cannot say how far the chain has got: it does not answer, or has reached no other "
             "node since it was started")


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


MANY_SECONDS = 10 ** 9
CLOCK_WRONG = 20                # so many, and the count itself is not to be relied on. (It can be half of what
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
    until, gone = 0.0, None         # how long to try to show it at all; when the escrow went missing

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
        raise Stop(f"error: {error}. THE SECRET IS OUT and the claim is not mined: run the same claim "
                   f"again now. That is safe: an escrow can be settled only once.") from None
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
