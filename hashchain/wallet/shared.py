"""How an account sends that needs several signatures."""

import contextlib
import os
from dataclasses import dataclass

from ..chain import LOCK, MULTI_SUITE, Params, Tx, address
from .fees import held_back, not_taken
from .nodes import Nodes
from .record import Entry, Record, describe, payees
from .told import home
from .words import DRAFT_EXPIRES_IN, Stop
from .account import Account


@dataclass
class Shared(Account):
    """An account that needs several signatures. Each owner's wallet keeps
    its own record of what it drafted, signed or sent from it, by address,
    because no single key file stands for it."""

    policy: bytes
    params: Params
    nodes: Nodes = None
    view: object = None
    say: object = print
    suite = MULTI_SUITE
    whose = "this shared account"
    of_many = True
    keep = DRAFT_EXPIRES_IN  # as long as a draft may live: its owners hear of things late
    another = "Did other owners send it?"

    def __post_init__(self):
        self.address = address(MULTI_SUITE, self.policy)
        self.record_base = os.path.join(home(), "shared-" + self.address.hex())

    def standing(self, tx: Tx) -> tuple:
        """(what became of this payment as far as is known here, and what it
        was drafted here to answer: see Entry.swap). If no node can be
        reached, what is on record: that is just when it matters."""
        with self.record() as record:
            with contextlib.suppress(Stop, OSError):  # a co-owner may have sent it
                client = self.view()
                if client.vouched:
                    self._settle(record, client)
                    record.save()
            entry = next((e for e in record.entries if e.tx.txid == tx.txid), None)
            return (entry.state, entry.swap) if entry else (None, None)

    def draft(self, build, again: bool = False, swap: dict = None):
        """`build(client, balance, number)` makes the unsigned payment. It is
        on record before anybody else can have it."""
        with self.record() as record:
            client = self._believed_view("numbering a payment")
            balance, count = self._settle(record, client)
            record.look(client)
            record.room(self.whose)
            number = record.next_number(count)
            held = held_back(self.nodes, client, self.params, self.address, record.live(), 0)
            tx = build(client, balance - held, number, record.live())
            short = self._too_little(client, tx.outputs, tx.action, record.live())
            with contextlib.suppress(Stop, OSError):
                why = not_taken(
                    self.nodes,
                    client,
                    self.params,
                    [e for e in record.live() if e.tx.nonce < number],
                    tx,
                )
                short = short or why and f"nodes would not take this now: {why[0]}"
            if short:  # (or all of them would sign what no node takes)
                raise Stop(f"error: {short}. No draft was written.")
            if not again:
                self._refuse_twin(record, tx.outputs, tx.action, number)
            if any(e.state == "drafted" and e.tx.nonce == number for e in record.entries):
                self.say(
                    f"note: another draft with number {number} is about. Only one of them can ever "
                    "be mined. To have both, send that one first and draft this after."
                )
            self._remember(record, tx, "drafted", client.height).swap = (
                swap if tx.kind == LOCK else None
            )
            record.save()
        return tx

    def about_to_sign(self, tx: Tx, again: bool = False, height: int = 0) -> None:
        """Say what this owner should know before agreeing, and stop if the
        same was agreed to before and may still happen."""
        with self.record() as record:
            self._may_sign(record, tx, again, height)
            alike = sorted(
                (
                    e
                    for e in record.entries
                    if e.tx.txid != tx.txid and e.tx.nonce != tx.nonce and payees(tx) & payees(e.tx)
                ),
                key=lambda e: (record.over(e) or e.state == "settled", -e.tx.nonce),
            )
            if len(alike) > 5:
                self.say(
                    f"NOTE: {len(alike)} earlier ones pay one of the same people or trade with the "
                    "same pool. The 5 that matter most:"
                )
            for e in alike[:5]:
                until = f", up to block {e.tx.expires}" if e.tx.expires else ""
                self.say(
                    "NOTE: drafted, signed or sent here before, to one of the same people or the "
                    f"same pool: number {e.tx.nonce}, {describe(e.tx, self.address)} "
                    + (
                        "(mined)"
                        if e.state == "settled"
                        else (
                            "(long over: mined, or it never will be)"
                            if record.over(e)
                            else f"(may still be mined{until})"
                        )
                    )
                )

    def _may_sign(self, record: Record, tx: Tx, again: bool, height: int) -> None:
        """Signing needs no node, so nothing is settled here. An earlier one
        is over only by the last chain that was vouched for, or by a height
        the user gives: never by what a draft says, which others write. And
        one that was mined is not harmless because its time has passed."""
        record.told = height
        if not again:
            self._refuse_twin(
                record,
                tx.outputs,
                tx.action,
                tx.nonce,
                twins=[
                    e
                    for e in record.twins(tx.outputs, tx.action, tx.nonce, tx.txid)
                    if e.state in ("settled", "unclear") or not record.over(e)
                ],
            )
        if not any(e.tx.txid == tx.txid for e in record.entries):
            record.room(self.whose)

    def signed(self, tx: Tx, again: bool = False, height: int = 0) -> None:
        """On record before the signature leaves this machine. (Looked at
        once more: another run may have signed while the user was reading.)"""
        with self.record() as record:
            self._may_sign(record, tx, again, height)
            self._remember(record, tx, "drafted", -1)

    def send(self, tx: Tx, again: bool = False):
        """Offer a payment that has its signatures. Returns (entry, blocks
        known at sending)."""
        with self.record() as record:
            client, since = self.view(), -1
            if client.vouched:
                _, count = self._settle(record, client)
                if tx.nonce >= count:
                    since = client.height  # not mined so far. Otherwise nobody here can tell
                    # when others sent it, so every block is searched
            record.look(client)
            before = next((e for e in record.entries if e.tx.txid == tx.txid), None)
            if before is not None and before.state in ("settled", "beaten"):
                record.save()
                raise Stop(
                    f"NOT SENT: number {tx.nonce} was used in block {before.at[0]}, by "
                    + (
                        "this very payment: it is done."
                        if before.state == "settled"
                        else "another payment. Draft this one again if it is still wanted."
                    )
                )
            if not again:
                self._refuse_twin(record, tx.outputs, tx.action, tx.nonce, but=tx.txid)
            self._offer_waiting(record, below=tx.nonce)
            others = [e for e in record.live() if e.tx.nonce == tx.nonce and e.tx.txid != tx.txid]
            entry = self._remember(record, tx, "waiting", since)
            outcome, reason = self.nodes.offer(tx)
            if outcome == "refused":
                if before is None or before.state != "waiting":
                    entry.state = "refused"
                    for e in others:  # what it was to take the place of stands
                        e.state = "waiting"
                record.save()
                raise Stop(
                    f"error: node refused: {reason}. It has its signatures and was shown to a "
                    "node, so it could still turn up"
                    + (f" until block {tx.expires}." if tx.expires else ".")
                )
            if outcome in ("unclear", "away"):
                raise Stop(
                    "UNCERTAIN: no clear answer came. It MAY have been sent, and is on record. "
                    "Sending the same draft again is safe: it can only be mined once. Do not "
                    "draft it anew."
                )
        return entry, set(client.hashes)

    def _remember(self, record: Record, tx: Tx, state: str, since: int) -> Entry:
        """One entry for each payment, however often it is signed or sent.
        What was sent is not turned back into a mere draft."""
        old = next((e for e in record.entries if e.tx.txid == tx.txid), None)
        if old is not None and state == "drafted":
            old.fresh = True
            if not old.chosen:  # (sent on for others before, and signed now)
                old.chosen = True
                record.save()
            return old
        if old is not None:
            record.entries.remove(old)
            since = old.since
        entry = Entry(
            tx,
            state,
            since,
            swap=old.swap if old is not None else None,
            chosen=state == "drafted" or old is not None and old.chosen,
            fresh=state == "drafted",
        )
        if state == "waiting":
            record.put(entry)
        else:
            record.entries.append(entry)
        try:
            record.save()
        except OSError as error:
            raise Stop(
                f"error: cannot keep a record of payments ({error.strerror}). Nothing was written "
                "or sent."
            ) from None
        return entry
