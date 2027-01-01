"""An account, and what became of what it sent: whoever holds it, and with however many keys."""

from dataclasses import dataclass

from .. import pool
from ..chain import (
    CLAIM,
    DEPOSIT,
    LOCK,
    MULTI_SUITE,
    ON_VAULTS,
    REFUND,
    ZERO_HASH,
    Params,
    escrow_key,
    parse_policy,
    vault_key,
)
from ..light import LightClient
from .nodes import Nodes
from .record import Record, Search, describe, record_base
from .view import FIRST_LOOK, OFFLINE_HINT, need_vouched
from .words import DEAD_DEPTH, Moved, Stop, show_address

# coin for the claim's own fee, raised a few times, that an escrow must hold for somebody who has
# none to pay it with
CLAIM_ROOM = 20_000


class Account:
    """An address, and what is on record about its payments. (`Sender` is one
    held by a single key, `Shared` one that needs several signatures.)"""

    whose = "this key"
    of_many = False  # does it need several signatures?
    another = "Is another copy of this key in use?"
    count = None  # numbers used, as of the last look at the chain
    keep = None  # blocks a settled payment is remembered (None: the usual)

    def record(self) -> Record:
        return Record(
            self.record_base, self.params.chain_id, self.address, self.say, self.keep, self.of_many
        )

    def _believed_view(self, what: str, out: bool = False, anybody: bool = False) -> LightClient:
        try:
            client = self.view()
        except Stop as stop:
            raise Stop(f"{stop} Nothing was sent.") from None
        if not anybody:
            need_vouched(client, what, f"Nothing was sent. {FIRST_LOOK}", out=out)
        self._note_retiring(client)
        return client

    def suites(self) -> set:
        """The kinds of signatures that open this account."""
        return (
            {suite for suite, _ in parse_policy(self.policy)[1]}
            if self.suite == MULTI_SUITE
            else {self.suite}
        )

    def _note_retiring(self, client: LightClient) -> None:
        """A kind of signature that is given up takes with it whatever its
        keys still hold on that day."""
        kinds = self.suites()
        height = self.params.retiring(kinds)
        if height is None:
            return
        left = height - 1 - client.height
        some = "" if len(kinds) == 1 else " (at least one of those of this account)"
        self.say(
            f"WARNING: from block {height} on, keys of this kind{some} no longer count"
            + (
                f": {left} blocks from now, about {left * self.params.block_seconds // 86_400} "
                "days. Move what this one holds, tokens and shares too, to an address of another "
                "kind before then."
                if left > 0
                else ". No block takes a payment signed with one any more."
            )
        )

    def _settle(self, record: Record, client: LightClient) -> tuple:
        balance, count = self.nodes.account(client, self.address)
        self.count = count
        search = Search(self.nodes, self.params, client, self.address)
        dead, news = record.settle(
            client,
            count,
            lambda numbers: {
                n: hit
                for n in sorted(numbers)
                if (hit := search.what_used([e for e in record.entries if e.tx.nonce == n]))
                is not None
            },
        )
        for mined, height, others in news:
            if height is None:
                for e in others:
                    self.say(
                        f"payment number {e.tx.nonce} (id {e.tx.txid.hex()[:16]}...) was beaten: "
                        f"another payment from {self.whose} has used that number, and this one is "
                        "in none of the blocks it could be in. It was: "
                        f"{describe(e.tx, self.address)}"
                    )
                continue
            deep = client.height - height + 1
            if mined is not None:
                self.say(
                    f"payment number {mined.tx.nonce} (id {mined.tx.txid.hex()[:16]}...) is "
                    f"settled: it was mined in block {height}, {deep} deep"
                    + (f" ({len(others)} other version(s) of it lost)" if others else "")
                    + f": {describe(mined.tx, self.address)}"
                )
                continue
            for e in others:
                self.say(
                    f"payment number {e.tx.nonce} (id {e.tx.txid.hex()[:16]}...) was beaten: block "
                    f"{height}, {deep} deep, holds a different payment from {self.whose} with that "
                    f"number. {self.another} It was: {describe(e.tx, self.address)}"
                )
        self._drop_settled_escrows(record, client, count)
        unclear = sorted({e.tx.nonce for e in record.entries if e.state == "unclear"})
        if unclear:
            self.say(
                f"it is NOT KNOWN what became of payment number(s) {', '.join(map(str, unclear))}: "
                "the numbers are used, and the blocks that tell by what have not all been read"
                + self._how_far(record)
                + ". Each command reads on from there. Do not pay them again yet."
            )
        for e in dead:
            why = (
                f"was not mined by its last block, {e.tx.expires},"
                if e.state == "lapsed"
                else "was beaten by another payment with its number"
            )
            self.say(
                f"payment number {e.tx.nonce} (id {e.tx.txid.hex()[:16]}..., "
                f"{describe(e.tx, self.address)}) {why} and now never can be mined. It is "
                "forgotten"
                + ("." if e.tx.kind == CLAIM else "; send it again if it is still wanted.")
            )
        return balance, count

    @staticmethod
    def _how_far(record: Record) -> str:
        reads = [e.read for e in record.entries if e.state == "unclear" and e.read]
        return (
            f" (so far blocks {min(r[0] for r in reads)} to {max(r[1] for r in reads)})"
            if reads
            else ""
        )

    def _drop_settled_escrows(self, record: Record, client: LightClient, count: int) -> None:
        """Anyone may settle an escrow; the coin goes where it should all
        the same. But then our own claim can never be mined, though its
        number is unused. Left waiting it would block every later payment
        until the deadline, for the price of one small fee.

        An escrow that is not there may also have been UNDONE, with the
        block it was made in, and come back. Then a claim whose secret is
        out must go out again at once."""
        for e in record.entries:
            # What was in a vault can be rescued, or paid, while this waited.
            if (
                e.tx.kind in ON_VAULTS
                and e.tx.nonce >= count
                and e.state == "waiting"
                and self.nodes.entry(client, vault_key(e.tx.action[1])) is None
            ):
                e.state = "refused"
                self.say(
                    f"payment number {e.tx.nonce} (id {e.tx.txid.hex()[:16]}..., "
                    f"{describe(e.tx, self.address)}) cannot be mined now: that vault is not "
                    "there. All it held was paid or rescued, or the block it was made in was "
                    "undone. The number is free again."
                )
        for e in list(record.entries):
            if (
                e.tx.kind not in (CLAIM, REFUND)
                or e.tx.nonce < count
                or e.state not in ("waiting", "refused")
                or (e.state, e.tx.kind) == ("refused", REFUND)
            ):
                continue
            there = self.nodes.entry(client, escrow_key(e.tx.action[1])) is not None
            label = (
                f"payment number {e.tx.nonce} (id {e.tx.txid.hex()[:16]}..., "
                f"{describe(e.tx, self.address)})"
            )
            if not there and e.state == "waiting":
                e.state = "refused"  # remembered: it may come back
                self.say(
                    f"{label} cannot be mined now: that escrow is gone. Either somebody else "
                    "settled it, and what it held went where its rules say; or the block it was "
                    "made in was undone, and it may be made again. Look at the balance. The "
                    "number is free again."
                )
            elif there and e.state == "refused":
                if any(o.tx.nonce == e.tx.nonce for o in record.live()):
                    self.say(
                        f"NOTE: the escrow of {label} is there again, but its number has been "
                        "given to another payment. ITS SECRET IS OUT: claim it again now."
                    )
                else:
                    e.state = "waiting"
                    self.say(f"the escrow of {label} is there again, so it is offered again")

    def _too_little(self, client, outputs: tuple, action: tuple, waiting: list) -> str:
        """Why this would leave somebody without an account with too little to
        open one, or None. (The chain would not take it.)"""
        lock = action[:2] == (LOCK, ZERO_HASH)
        least = self.params.min_new_account
        if lock:  # the claim opens it, and its fee comes out of the escrow too
            least += self.params.entry_cost + CLAIM_ROOM
        paid = {}
        for to, amount in outputs if not action else [(action[3], action[2])] if lock else ():
            paid[to] = paid.get(to, 0) + amount
        # opened by then
        coming = {to for e in waiting for to, _ in ([] if e.tx.action else e.tx.outputs)}
        for to, amount in paid.items():
            if amount >= least or to == self.address or to in coming:
                continue
            has, count = self.nodes.account(client, to)
            if lock and (has or count) and has + amount < CLAIM_ROOM:
                return (
                    f"{show_address(to)} holds {has or 'no'} coin, so the fee of their claim comes "
                    f"out of the escrow: it must hold at least {CLAIM_ROOM - has} coin"
                )
            if not has and not count:
                return f"{show_address(to)} holds nothing yet, and " + (
                    f"an escrow for such a one must hold at least {least} coin: to claim it opens "
                    f"an account, which costs {self.params.entry_cost}, and the fee comes out of "
                    "it too"
                    if lock
                    else f"the first payment to an address must be at least {least} coin"
                )
        return None

    def _refuse_twin(
        self,
        record: Record,
        outputs: tuple,
        action: tuple,
        number: int,
        but: bytes = None,
        twins: list = None,
    ) -> None:
        twins = record.twins(outputs, action, number, but) if twins is None else twins
        if not twins:
            return
        for e in twins:
            if e.state == "settled":
                e.asked = record.seen  # whoever keeps repeating it must keep being told
        e = min(twins, key=lambda e: e.state == "settled")  # first what may still happen
        record.save()
        until = f", possible up to block {e.tx.expires}" if e.tx.expires else ""
        raise Stop(
            "STOPPED: "
            f"{'a deposit of about this size' if e.tx.kind == DEPOSIT else 'this exact payment'} "
            f"is already on record: number {e.tx.nonce}, "
            + (
                "and it was mined, or may have been"
                if e.state in ("settled", "unclear")
                else (
                    "replaced or cancelled but still possible"
                    if e.state == "replaced"
                    else (
                        f"beaten by another version or payment by block {e.at[0]}, though until "
                        + (
                            "your notaries have signed so far"
                            if self.params.notaries
                            else f"that is {DEAD_DEPTH} blocks deep"
                        )
                        + " it could be undone"
                        if e.state == "beaten"
                        else (
                            (
                                "expired, though your notaries have not signed so far, so it can "
                                "still turn out to be mined"
                                if self.params.notaries
                                else "expired, though for a few more blocks a reorganisation "
                                "could bring it back"
                            )
                            if e.state == "lapsed"
                            else (
                                "drafted or signed here, and whoever has the draft may send "
                                f"it{until}"
                                if e.state == "drafted"
                                else f"not mined yet{until}"
                            )
                        )
                    )
                )
            )
            + ". Sending another could pay twice. Nothing new was sent. "
            + (
                ""
                if self.suite == MULTI_SUITE
                else "To pay more for one still waiting use 'bump'; "
            )
            + "pass --again only if a second identical payment is really intended."
            + (
                " If you know that the first is long over, let this wallet see it: run "
                f"'multisig-pending' with a node{OFFLINE_HINT}."
                if e.state == "drafted"
                else ""
            )
        )

    def _offer_waiting(self, record: Record, below: int = None) -> None:
        """Give nodes every payment that may still be mined. If one is
        turned down, stop: a later one could not be mined before it."""
        free = self.count
        for e in record.live():
            if below is not None and e.tx.nonce >= below:
                break
            if not e.tx.sig:
                continue  # seen mined once, but only its draft is held here
            if e.tx.kind == CLAIM and not record.out(e.tx.action):
                raise Stop(
                    f"STOPPED: the claim of escrow {e.tx.action[1].hex()} was signed as payment "
                    f"number {e.tx.nonce}, but no node is known to have it: its secret is still "
                    "yours. Giving it out is for 'claim' to do, which first checks that there is "
                    f"time. Run that claim again, or 'cancel {e.tx.nonce}'. Nothing was sent."
                )
            outcome, reason = self.nodes.offer(e.tx)
            label = f"payment number {e.tx.nonce} (id {e.tx.txid.hex()[:16]}...)"
            if outcome == "held":
                self.say(f"{label}, sent earlier, is still waiting to be mined")
            elif outcome == "taken":
                self.say(
                    f"{label}, sent earlier, is not mined yet; the node did not have it and has "
                    "been given it"
                )
            elif (
                outcome == "refused"
                and pool.GAP in reason
                and free is not None
                and e.tx.nonce > free
            ):
                raise Stop(
                    f"STOPPED: number {free} stands empty: what had it is dead, or no node would "
                    f"take it. {label} and any later one can only be mined once it is used. The "
                    "next payment sent takes it (one coin to yourself will do). Nothing was sent."
                )
            else:
                raise (Moved if outcome == "refused" and pool.USED in reason else Stop)(
                    f"STOPPED: {label} was sent earlier, is not mined, and "
                    + (
                        "the node will not take it now: " + reason
                        if outcome == "refused"
                        else "no node gave a clear answer about it"
                    )
                    + f". Nothing new was sent, because it would have to wait behind it. "
                    + (
                        f"BUT it may well be mined already, in a block after {record.height}: your "
                        "notaries have not signed so far yet, and this wallet goes by no more. "
                        "Look again in some minutes, before anything else. "
                        if record.final_only and outcome == "refused"
                        else ""
                    )
                    + (
                        f"It can be mined up to block {e.tx.expires} (the chain is at "
                        f"{record.height}); after that this wallet moves on by itself. "
                        if e.tx.expires
                        else ""
                    )
                    + "To settle it sooner: another node, or 'bump' to pay more, or 'cancel'."
                )
            if free is not None:
                free = max(free, e.tx.nonce + 1)

    def waiting(self) -> tuple:
        """(entries that may still be mined, client). What is finished is
        forgotten only on a chain somebody vouches for."""
        with self.record() as record:
            client = self.view()
            if client.vouched:
                self._settle(record, client)
                record.save()
            return [e for e in record.entries if e.state != "settled"], client


@dataclass
class Known(Account):
    """An address of the user's, to look at without its key."""

    keyfile: str
    address: bytes
    suite: int
    params: Params
    nodes: Nodes
    view: object
    say: object = print

    def __post_init__(self):
        self.record_base = record_base(self.keyfile)
