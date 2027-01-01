"""How a key sends.

**Every payment names the last block it may be mined in.** So each one ends
in one of two ways, and the wallet can tell which from headers and proofs
alone: it is mined, or it is dead. While neither is certain the wallet
keeps it, gives it to nodes again, and numbers new payments around it.
There is nothing to guess, and no node whose word is needed.
"""

import contextlib
from dataclasses import dataclass, replace

from .. import pool, sig
from ..chain import CLAIM, ISSUE, LOCK, REFUND, WITHDRAW, Params, Tx, address, sign_tx
from ..light import LightClient
from .fees import choose_fee, coin_needed, held_back, leaving, not_taken, opening_cost, tx_size
from .nodes import Nodes
from .record import MAYBE, OUT, Entry, Record, describe, made_id, record_base
from .view import height_by_now
from .words import EXPIRES_IN, Moved, NotShown, SecretOut, Stop
from .account import Account


@dataclass
class Sender(Account):
    """A key, and everything needed to send from it."""

    keyfile: str
    passphrase: str
    params: Params
    nodes: Nodes
    view: object  # () or (client,) or (client, deadline) -> LightClient, up to date
    floor_rate: int
    say: object = print

    def __post_init__(self):
        self.suite, self.pubkey = sig.public_key(self.keyfile, self.passphrase)
        self.address = address(self.suite, self.pubkey)
        self.record_base = record_base(self.keyfile)

    def _sign(self, number: int, outputs: tuple, action: tuple, fee: int, expires: int) -> Tx:
        if action[:1] == (LOCK,):
            # No block can take a lock from its deadline on. Left to expire
            # later than that, it would be waited behind for nothing.
            expires = min(expires, action[5] - 1)
        return sign_tx(
            Tx(
                self.params.chain_id,
                self.suite,
                self.pubkey,
                number,
                fee,
                outputs,
                b"",
                action,
                expires,
            ),
            self.keyfile,
            self.passphrase,
        )

    def size_of(self, outputs: tuple, action: tuple) -> int:
        return tx_size(
            Tx(self.params.chain_id, self.suite, self.pubkey, 0, 0, outputs, b"", action),
            sig.SUITES[self.suite].sig_len,
        )

    def fee_for(self, outputs, action, given, allow_high) -> int:
        return choose_fee(
            self.size_of(outputs, action),
            given,
            self.nodes.fee_rates(),
            self.floor_rate,
            allow_high,
            self.say,
        )

    def send(self, *args, **more):
        """Sign and send: see `_send`. If a block came between the look at the
        chain and the look at what still waits, all is done again from the
        start, once. (It was said that the node "will not take" a payment
        that had just been mined. Nothing is signed before that.)"""
        return self._again_if_moved(self._send, *args, **more)

    def replace(self, *args, **more):
        """As `_replace`, and as in `send`."""
        return self._again_if_moved(self._replace, *args, **more)

    def _again_if_moved(self, work, *args, **more):
        try:
            return work(*args, **more)
        except Moved:
            return work(*args, **more)

    def _send(
        self,
        outputs=(),
        action=(),
        fee: int = None,
        allow_high_fee: bool = False,
        expires_in: int = EXPIRES_IN,
        expires: int = None,
        again: bool = False,
        income: int = 0,
        burn: int = 0,
        before_signing=None,
        regardless: bool = False,
        anybody: bool = False,
    ):
        """Sign and send. Returns (entry, blocks known at sending).

        `before_signing(client, number waiting, rivals)` runs last, after
        everything that can take time and before anything is signed. (Rivals:
        see `_rivals`.) What it returns, if anything, is called once more
        just before a claim's secret is first shown to a stranger.

        `regardless`: go on where others follow later rules (the user says
        that the secret is out already, by somebody else's claim).

        `anybody`: go by a chain that nobody vouches for. Only for what is as
        good on any other: a rescue shows no secret, and pays its own signer.

        A claim or refund that is already on its way is given out again and
        returned, not made twice.
        """
        outputs, action = tuple(outputs), tuple(action)
        settles = action[:1] in ((CLAIM,), (REFUND,))
        once = bool(action) and action[0] in pool.HINDERS  # a second one would change nothing
        with self.record() as record:
            # The chain is read AFTER the lock is held: another run may have
            # had payments mined while this one waited.
            client = self._believed_view(
                "sending", out=regardless or record.out(action), anybody=anybody
            )
            balance, count = self._settle(record, client)
            record.look(client)
            on_its_way = next((e for e in record.live() if once and e.tx.action == action), None)
            secret_out = record.out(action)
            number = (
                self._way_through(record, count, on_its_way)
                if secret_out
                else record.next_number(count)
            )
            if on_its_way is not None and number >= on_its_way.tx.nonce:
                if not secret_out:
                    self._offer_waiting(record, below=on_its_way.tx.nonce)
                still = None
                if not secret_out and before_signing is not None:
                    before = sum(e.tx.nonce < on_its_way.tx.nonce for e in record.live())
                    still = before_signing(
                        client, before, self._rivals(record, on_its_way.tx.nonce, client)
                    )
                self.say(
                    f"already on its way as payment number {on_its_way.tx.nonce}; giving it to the "
                    "nodes again"
                )
                known = set(client.hashes)
                self._offer_one(record, on_its_way, None, known, still)
                return on_its_way, known
            record.room(secret_out=secret_out)
            if not secret_out:
                self._offer_waiting(record, below=number)
            if not again:
                self._refuse_twin(record, outputs, action, number)
            if action[:1] not in [(kind,) for kind in pool.AFTER] and any(
                e.tx.kind in pool.HINDERS and e.tx.nonce < number for e in record.live()
            ):
                record.save()
                raise Stop(
                    "STOPPED: a claim or refund from this key is waiting to be mined, or what it "
                    "does with a vault, and nodes take nothing else behind one. Nothing new was "
                    "sent. Try again after the next block or two."
                )
            fee = self.fee_for(outputs, action, fee, allow_high_fee)
            draft = Tx(
                self.params.chain_id, self.suite, self.pubkey, number, fee, outputs, b"", action
            )
            waiting = [e for e in record.live() if e.tx.nonce < number]
            burn += opening_cost(
                self.nodes, client, self.params, self.address, outputs, action, self.say, waiting
            )
            need = coin_needed(draft, self.params) + burn
            held = held_back(
                self.nodes, client, self.params, self.address, waiting, balance + income - need
            )
            why = self._refused(client, waiting, draft)
            if need + held > balance + income and why != "":
                record.save()
                paid = coin_needed(draft, self.params) - fee
                raise Stop(
                    f"error: insufficient balance: this needs {need} ({paid} and a fee of {fee}"
                    + (f", and {burn} for storage" if burn else "")
                    + ")"
                    + (f", and payments still waiting need {held}" if held > 0 else "")
                    + f", but the account holds {balance}. Nothing was sent."
                )
            if not settles:
                self._refuse_lacking(record, client, outputs, action, waiting)
            if why and not (settles and (secret_out or regardless)):
                record.save()
                raise Stop(f"error: nodes would not take this now: {why}. Nothing was sent.")
            still = None
            if before_signing is not None:
                still = before_signing(client, len(waiting), self._rivals(record, number, client))
            last = expires if expires is not None else height_by_now(client) + expires_in
            tx = self._sign(number, outputs, action, fee, last)
            for e in record.entries:
                if e.state in ("refused", "lapsed") and e.tx.nonce == number:
                    self.say(
                        "note: an earlier payment with this number, "
                        f"{'refused then' if e.state == 'refused' else 'now expired'}, was signed "
                        f"and shown to a node (id {e.tx.txid.hex()[:16]}...). Only one of the two "
                        "can ever be mined."
                    )
            entry = Entry(tx, since=client.height)
            known = set(client.hashes)
            self._put_and_offer(record, entry, None, known, still)
        return entry, known

    def _refused(self, client, waiting: list, tx: Tx, behind: list = ()):
        """Why no node would take it, "" if they would, None if it cannot be
        told. Behind a claim or a refund only what is known to be fine is."""
        try:
            why = not_taken(self.nodes, client, self.params, waiting, tx, behind)
        except (Stop, OSError):
            return None
        return why[0] if why and why[1] == tx.nonce else ""

    def _refuse_lacking(self, record, client, outputs: tuple, action: tuple, waiting: list) -> None:
        """Stop before anything is signed if the chain is known not to take
        this: a payment that a node has seen and refused could still turn up,
        and that is hard to explain to anybody. What cannot be looked up is
        left for the node to say."""
        if any(e.tx.kind in (ISSUE, *pool.HINDERS) for e in waiting):
            return  # what those bring counts already, and is not looked up here
        try:
            why = self._lacks(client, outputs, action, waiting)
        except (Stop, OSError):
            return
        if why:
            record.save()
            raise Stop(f"error: {why}. Nothing was sent.")

    def _lacks(self, client, outputs: tuple, action: tuple, waiting: list) -> str:
        for key, amount in leaving(self.address, outputs, action).items():
            what = "shares of that pool" if action[0] == WITHDRAW else "of that token"
            held = self.nodes.entry(client, key) or 0
            before = sum(
                leaving(self.address, e.tx.outputs, e.tx.action).get(key, 0) for e in waiting
            )
            if amount + before > held:
                return f"this needs {amount} {what}, and the account holds {held}" + (
                    f", of which {before} are in payments still waiting to be mined"
                    if before
                    else ""
                )
        return self._too_little(client, outputs, action, waiting)

    def _way_through(self, record: Record, count: int, claim: Entry) -> int:
        """The number for a claim whose secret is out: the first at which it
        can be mined. That is its own if it has one and nothing before it is
        in the way. But a payment before it may have died, and its number
        stands empty; or no node will take one of those that wait. Stopping
        there, as for any other payment, would let the deadline pass."""
        waiting = {e.tx.nonce: e for e in reversed(record.live())}
        said = {}
        if claim is not None:
            outcome, _ = self.nodes.offer(claim.tx)  # first: it is what matters
            if (self.nodes.own_said or outcome) in ("held", "taken"):
                return claim.tx.nonce  # whatever else, a node has it
        for n, e in sorted(waiting.items()):
            if e.tx.kind == CLAIM and not record.out(e.tx.action):
                said[n] = ("unshown", "")
            elif claim is None or n < claim.tx.nonce:
                outcome, reason = self.nodes.offer(e.tx)  # the user's own node knows best
                said[n] = (self.nodes.own_said or outcome, reason)
        number = count
        while number in waiting and waiting[number] is not claim:
            e, (outcome, reason) = waiting[number], said[number]
            if outcome == "unshown":
                self.say(
                    f"NOTE: the claim of escrow {e.tx.action[1].hex()} was signed but never shown. "
                    "This one takes its number. Run that claim again after it."
                )
                break
            if outcome == "refused" and e.tx.kind not in (CLAIM, REFUND):
                self.say(
                    f"NOTE: payment number {number} (id {e.tx.txid.hex()[:16]}..., "
                    f"{describe(e.tx, self.address)}) is in the way of a claim whose secret is "
                    f"out, and the node will not take it ({reason}). The claim takes its number. "
                    "Look at 'pending' later, and send it again if it is still wanted."
                )
                break
            number += 1
        return number

    def claimed_at(self, action: tuple) -> tuple:
        """(block in which our claim was mined or None, last block that
        could take it)."""
        with self.record() as record:
            client = self.view()
            last = max((e.tx.expires for e in record.entries if e.tx.action == action), default=0)
            if not client.vouched:
                return None, last
            self._settle(record, client)
            record.save()
            return (
                next(
                    (
                        e.at[0]
                        for e in record.entries
                        if e.tx.action == action and e.state == "settled"
                    ),
                    None,
                ),
                last,
            )

    def may_have_shown(self, action: tuple) -> bool:
        """Whether the user's own node was sent it, and gave no answer."""
        with self.record() as record:
            return record.known(tuple(action)) == MAYBE

    def on_its_way(self, action: tuple, count: int):
        """The payment that does this and still waits, or None. `count`: the next number the chain
        takes."""
        with self.record() as record:
            return next(
                (e for e in record.live() if e.tx.action == tuple(action) and e.tx.nonce >= count),
                None,
            )

    def has_shown(self, action: tuple) -> bool:
        """Whether this claim's secret has already left this machine."""
        with self.record() as record:
            return record.out(tuple(action))

    @staticmethod
    def _rivals(record: Record, number: int, client: LightClient) -> int:
        """How many numbers from this one on are also those of payments that
        were signed, shown and turned down. Whoever kept them can have one
        mined, and what was sent with its number must be signed again: one
        block lost for each."""
        count = 0
        while any(
            e.tx.nonce == number + count
            and e.tx.sig
            and e.state != "waiting"
            and not (e.tx.expires and e.tx.expires <= client.height)
            for e in record.entries
        ):
            count += 1
        return count

    def _put_and_offer(
        self, record: Record, entry: Entry, instead_of: Entry, known: set, still=None
    ) -> None:
        """Record first, then send. If the record cannot be written nothing
        is sent; if no answer comes, the record still has it."""
        record.put(entry)
        try:
            self._keep(record, entry)
        except OSError as error:
            raise Stop(
                f"error: cannot keep a record beside the key file ({error.strerror}). Nothing was "
                "sent."
            ) from None
        self._offer_one(record, entry, instead_of, known, still)

    def _keep(self, record: Record, entry: Entry) -> None:
        """Save the record. If that fails, a claim whose secret is out is sent
        all the same: it can be settled only once, and waiting loses it."""
        try:
            record.save()
        except OSError as error:
            if entry.tx.kind != CLAIM or not record.out(entry.tx.action):
                raise
            self.say(
                f"WARNING: the record of payments cannot be written ({error.strerror}). Going on, "
                "because the secret is out."
            )

    def _first_showing(self, record: Record, entry: Entry, new: bool, still) -> tuple:
        """Offer a claim whose secret nobody has yet. Raises NotShown if
        nobody has it afterwards either."""
        nodes, action = self.nodes, entry.tx.action
        before = record.known(action)
        try:  # on record before it leaves: this may be killed at any moment
            record.learn(action, MAYBE)
            record.save()
        except OSError as error:
            record.learn(action, before)
            raise Stop(
                f"error: cannot keep a record beside the key file ({error.strerror}). The secret "
                "was not sent."
            ) from None

        def sending():
            """Another node is there, and is about to be sent it. (Not on
            record any sooner: killed while it was being called, the wallet
            took a secret for out that nobody had seen.)"""
            if record.out(action):
                return
            if still is not None:
                still()  # calling it may have taken a while too
            record.learn(action, OUT)
            try:
                record.save()
            except OSError as error:
                record.learn(action, before)
                raise Stop(
                    f"error: cannot keep a record beside the key file ({error.strerror}). No other "
                    "node was shown the claim."
                ) from None

        def showing():
            if nodes.exposed:  # it is out by the user's own node: nothing to hold back for,
                record.learn(action, OUT)  # but on record before the others are asked
                with contextlib.suppress(OSError):
                    record.save()
                return
            if nodes.own_said == "refused":  # whoever knows the chain best says it cannot be mined
                raise NotShown("")
            if still is not None:
                still()  # asking the user's own may have taken a while

        try:
            outcome = nodes.offer(entry.tx, showing=showing, sending=sending)
        except NotShown:
            outcome = None
        finally:
            # Also when interrupted, or out of time: what is on record is
            # what is known, neither more nor less.
            now = OUT if nodes.exposed else MAYBE if nodes.asked else before
            record.learn(action, now)
            if (
                now != OUT
                and new
                and not nodes.asked
                or now is None
                and nodes.own_said == "refused"
            ):
                record.entries.remove(entry)  # it never left this machine, or came to nothing
            elif now != OUT and nodes.own_said == "refused":
                entry.state = "refused"  # not held now; but it was sent before, and not answered
            try:
                record.save()
            except OSError:
                if now != OUT:
                    raise
        if now == OUT:
            return outcome
        raise NotShown(
            "error: your own node "
            + (
                f"refused the claim: {nodes.own_reason}"
                if nodes.own_said == "refused"
                else (
                    "was sent the claim and has not answered, so it may have it"
                    if nodes.asked
                    else "cannot be reached, or is too busy to look at the claim"
                )
            )
            + (
                ". Nobody else has seen it."
                if nodes.asked
                else (
                    ". It was sent that secret before and gave no answer, so it may have passed "
                    "it on."
                    if now == MAYBE
                    else ". Nobody has seen it, so the secret is still yours alone."
                )
            )
        )

    def _offer_one(
        self, record: Record, entry: Entry, instead_of: Entry, known: set, still=None
    ) -> None:
        tx, new = entry.tx, not entry.offered
        entry.offered = True
        if tx.kind == CLAIM and not record.out(tx.action):
            outcome, reason = self._first_showing(record, entry, new, still)
        else:
            outcome, reason = self.nodes.offer(tx)
        if outcome == "away" and new and tx.kind != CLAIM:
            record.entries.remove(entry)
            if instead_of is not None:
                instead_of.state = "waiting"
            record.save()
            raise Stop("error: no node could be reached. Nothing was sent.")
        outcome = "unclear" if outcome == "away" else outcome
        if tx.kind == CLAIM and self.nodes.own_said == "refused":
            outcome = "refused"  # a stranger's yes does not make up for that
        if tx.kind == CLAIM and outcome in ("refused", "unclear"):
            # Its secret is out, whatever was answered. Nothing helps now but
            # getting it mined, and nothing is lost by trying again.
            if instead_of is not None and outcome == "refused":
                entry.state, instead_of.state, entry = "replaced", "waiting", instead_of
            self._keep(record, entry)
            raise SecretOut(
                f"THE SECRET IS OUT, and "
                + (
                    f"the node refused the claim: {reason}"
                    if reason
                    else "no node has said that it holds the claim"
                )
                + f". It must be mined by block {tx.expires}. If this command ends here, run the "
                "same claim AGAIN AT ONCE, with another --node if you can. That is safe: an "
                "escrow can be settled only once. ('bump' pays more for it.)",
                entry,
                known,
                outcome == "refused",
            )
        if outcome == "refused":
            # It was signed and shown, so it is remembered; but it holds no
            # number, and whatever it was to replace stands.
            entry.state = "refused"
            if instead_of is not None:
                instead_of.state = "waiting"
            record.save()
            raise Stop(
                f"error: node refused: {reason}. "
                + (
                    "The earlier version still stands."
                    if instead_of
                    else "It was shown to the node, so it could still turn up until "
                    f"{'block ' + str(tx.expires) if tx.expires else 'its number is used'}; the "
                    "next payment takes the same number, so only one of them can happen."
                )
            )
        if outcome == "unclear":
            raise Stop(
                f"UNCERTAIN: no clear answer came. This payment (number {tx.nonce}, id "
                f"{tx.txid.hex()[:16]}..., {describe(tx, self.address)}) MAY have been sent. It is "
                "on record: it will be given to a node again at the next command that sends, and "
                + (
                    f"can only be mined up to block {tx.expires}."
                    if tx.expires
                    else "stays possible."
                )
                + " Do NOT repeat it: that could pay twice."
            )
        self.say(
            f"sent as payment number {tx.nonce} with fee {tx.fee}"
            + (f", to be mined by block {tx.expires}" if tx.expires else "")
            + f"; transaction id: {tx.txid.hex()}"
        )
        made = made_id(tx)
        if instead_of is not None and made:
            self.say(f"NOTE: its {made[0]} id has changed with it, to {made[1]}")
        if reason:
            self.say(f"note: one of the nodes refused it: {reason}")

    # ---- changing one's mind ----------------------------------------------

    def _replace(
        self,
        number: int,
        cancel: bool = False,
        fee: int = None,
        allow_high_fee=False,
        expires_in: int = EXPIRES_IN,
        look=None,
    ):
        """Offer a new version of a waiting payment: the same with a higher
        fee, or (cancel) one that pays nobody. It takes the same number, so
        whatever happens, only one version can ever be mined.
        `look(payment, client)` may raise to prevent it, or return the
        highest fee that the chain would take for it."""
        with self.record() as record:
            client = self._believed_view(
                "replacing a payment",
                out=any(e.tx.nonce == number and record.out(e.tx.action) for e in record.live()),
            )
            balance, _ = self._settle(record, client)
            record.look(client)
            old = next((e for e in record.live() if e.tx.nonce == number), None)
            if old is None:
                record.save()
                raise Stop(f"error: this wallet has no payment number {number} waiting to be mined")
            if old.tx.kind == CLAIM and not record.out(old.tx.action) and not cancel:
                record.save()
                raise Stop(
                    "error: no node is known to have this claim: its secret is still yours. Run "
                    "the claim again, with --fee, and it is checked that there is time."
                )
            if old.tx.kind == CLAIM and record.out(old.tx.action) and cancel:
                raise Stop(
                    "error: a claim has already shown its secret; cancelling it only helps the "
                    "other side. Use 'bump'."
                )
            most = look(old.tx, client) if look else None
            sooner = [e for e in record.live() if e.tx.nonce < number]
            if most is not None and sooner:
                most -= held_back(self.nodes, client, self.params, self.address, sooner, 0)
            outputs, action = (
                (((self.address, 1),), ()) if cancel else (old.tx.outputs, old.tx.action)
            )
            size = self.size_of(outputs, action)
            asked, least = fee, old.tx.fee + pool.raise_by(
                old.tx.fee, -(-size * self.floor_rate // 1000)
            )
            if fee is None:
                fee = max(self.fee_for(outputs, action, None, True), least, old.tx.fee * 3 // 2)
            elif fee < least:
                raise Stop(
                    f"error: to replace a payment with fee {old.tx.fee} the new fee must be at "
                    f"least {least}"
                )
            else:
                fee = self.fee_for(outputs, action, fee, allow_high_fee)
            if most is not None and fee > most:
                if asked is not None or most < least:
                    record.save()
                    raise Stop(
                        f"error: this claim can pay a fee of {max(0, most)} at the most: there is "
                        "no more in the escrow and in this account, once its entry is paid for. "
                        + (
                            f"It pays {old.tx.fee} already, and a new one would have to pay "
                            f"{least}. "
                            if most < least
                            else ""
                        )
                        + f"The one that was sent still stands."
                    )
                fee = most
                self.say(f"NOTE: {fee} is all that this claim can pay")
            if old.tx.kind not in (CLAIM, REFUND):
                need = coin_needed(
                    replace(old.tx, outputs=outputs, action=action, fee=fee), self.params
                ) + opening_cost(
                    self.nodes, client, self.params, self.address, outputs, action, None, sooner
                )
                held = held_back(
                    self.nodes, client, self.params, self.address, sooner, balance - need
                )
                why = self._refused(
                    client, sooner, replace(old.tx, outputs=outputs, action=action, fee=fee)
                )
                if need + held > balance and why != "":
                    record.save()
                    raise Stop(
                        f"error: insufficient balance: with a fee of {fee} it needs {need}"
                        + (f", and payments before it need {held}" if held > 0 else "")
                        + f", but the account holds {balance}. Nothing was sent, and the earlier "
                        "one still stands."
                    )
            new = replace(old.tx, outputs=outputs, action=action, fee=fee)
            why = self._refused(client, sooner, new)
            if why and (cancel or old.tx.kind != CLAIM):
                record.save()
                raise Stop(
                    f"error: nodes would not take this now: {why}. Nothing was sent, and the "
                    "earlier one still stands."
                )
            with contextlib.suppress(Stop, OSError):
                later = not_taken(
                    self.nodes,
                    client,
                    self.params,
                    sooner,
                    new,
                    [e for e in record.live() if e.tx.nonce > number],
                )
                if later and later[1] != number:
                    self.say(
                        f"NOTE: after this, nodes let go of payment number {later[1]}, which waits "
                        f"behind it: {later[0]}. Cancel that one, or send it again when there is "
                        "enough"
                    )
            self._offer_waiting(record, below=number)
            last = old.tx.expires if old.tx.kind == CLAIM else height_by_now(client) + expires_in
            entry = Entry(
                self._sign(number, outputs, action, fee, last),
                since=client.height,
                rivals=old.rivals + (old.tx.txid,),
            )
            known = set(client.hashes)
            self._put_and_offer(record, entry, old, known)
        return entry, known
