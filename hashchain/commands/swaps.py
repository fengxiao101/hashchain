"""Escrows, and swaps across two networks: `lock`, `claim`, `refund`, and what goes between them."""

import hashlib
import os
import time

from .. import people, sig, wallet
from ..chain import (
    CLAIM,
    LOCK,
    REFUND,
    ZERO_HASH,
    Params,
    Tx,
    address,
    escrow_key,
    token_balance_key,
)
from ..encoding import H
from ..light import OUTDATED, steady
from ..networks import MIN_NEW_ACCOUNT
from ..node import Node
from ..wallet import Nodes, Stop, need_vouched, open_view
from .common import (
    _ask,
    _await,
    _confirm,
    _how_sure,
    _nodes,
    _not_outdated,
    _on_this,
    _own,
    _params,
    _passphrase,
    _remember,
    _sender,
    _submit,
    _their_params,
    _view,
    format_address,
)

CLAIM_MARGIN = 8  # blocks that must remain before a deadline for a claim to be sent
SWAP_MIN_BLOCKS = 30  # the shortest deadline swap-respond will set on its own side


def cmd_new_secret(args):
    secret = os.urandom(32)
    print("secret (keep it until you claim):", secret.hex())
    print("hash (give it to the other party):", hashlib.sha256(secret).hexdigest())


def cmd_lock(args):
    client = _view(args)()
    need_vouched(client, "locking coins")
    deadline = client.height + args.blocks
    asset = args.token or ZERO_HASH
    entry, known = _submit(
        args, action=(LOCK, asset, args.amount, args.recipient, args.hash, deadline)
    )
    print("escrow id:", H(b"escrow", entry.tx.txid).hex())
    print(
        f"claimable with the secret up to and including block {deadline}; refundable to you after "
        "it"
    )
    print(
        "the secret must be exactly 32 bytes; if the other side of a swap is another kind of "
        "chain, make sure it enforces the same"
    )
    print(
        "in a swap, the party who does not know the secret must set the EARLIER deadline, with a "
        "wide margin"
    )
    _await(args, entry, known)


def _their_side(args, claimer: tuple, payees: dict, nothing: str = "Nothing was locked.") -> tuple:
    """The other party's escrow, read by proof from their network: that it
    is there, deep enough, pays one of `payees` {address: name}, and that `claimer` (suite,
    public key) can pay for the claim. Returns (escrow, seconds in which it
    can be claimed, less the margin for doing so)."""
    their_params = _their_params(args)
    trusted = [wallet.same_url(u) for u in args.trust_their_node or ()]
    if trusted:
        _remember(their_params, trusted)
    own = wallet.own_nodes(their_params)
    own += [u for u in trusted if u not in own]
    their_nodes = Nodes(own + (args.their_node or []))
    if not their_nodes.urls:
        raise Stop(f"error: name a node of the other network with --their-node. {nothing}")
    their_chain = open_view(their_params, their_nodes, own, args.their_allow_stale)
    need_vouched(
        their_chain,
        "answering their escrow",
        f"{nothing} The node named with --their-node may well be the other party's own, and it can "
        "make up a whole chain with an escrow in it in seconds. Name a second one (--their-node "
        "again) run by somebody else, or your own with --trust-their-node http://HOST:PORT.",
    )
    found = their_nodes.entry(their_chain, escrow_key(args.their_escrow), args.confirmations)
    if found is None:
        raise Stop(
            f"error: no such escrow on the other network with {args.confirmations} confirmations. "
            f"{nothing}"
        )
    asset, amount, sender, recipient, hashlock, deadline = found
    if recipient not in payees:
        raise Stop(
            f"error: that escrow does not pay {' or '.join(payees.values())}, but "
            f"{format_address(recipient)}. {nothing}"
        )
    # Being paid is worth nothing if the claim cannot be paid for. A coin
    # escrow covers its own claim's fee; a token escrow does not, and it
    # also costs an entry here if this key holds none of that token yet.
    size = _claim_size(their_params, *claimer)
    me = address(*claimer)
    balance, _ = their_nodes.account(their_chain, me)
    least = -(-size * Node.MIN_FEE_RATE // 1000)
    fee = wallet.claim_fee(amount, asset, least, size, least)
    burn = _claim_burn(their_nodes, their_chain, their_params, asset, recipient)
    if asset == ZERO_HASH and recipient == me:
        enough = amount >= fee + burn + MIN_NEW_ACCOUNT
    else:
        enough = balance >= fee + burn
    if not enough:
        raise Stop(
            f"error: claiming their escrow will cost about {fee + burn} coin on the other network, "
            f"and the key that is to claim it has {balance} there. {nothing} Get some coin there "
            "first: once they claim yours, a claim you cannot pay for is a swap you have lost."
        )
    # Counted from where their chain should be by now, not from the newest
    # block we were shown: a node can keep back minutes of blocks for free.
    # Our own claim must still have its margin at the end, so that much of
    # their time does not count; of the rest we give them at most half.
    unseen = wallet.blocks_unseen(their_chain, own)
    if unseen is None:
        raise Stop(f"error: on the other network {wallet.NOT_KNOWN}. {nothing}")
    if unseen >= wallet.CLOCK_WRONG:
        raise Stop(f"error: on the other network {wallet.why_unseen(their_chain)} {nothing}")
    if unseen >= wallet.CLOCK_SLOW:
        print(f"NOTE: on the other network {wallet.why_unseen(their_chain)}")
    blocks_left = deadline - wallet.blocks_gone(their_chain, their_params, unseen)
    seconds_left = blocks_left * args.their_spacing
    usable = (blocks_left - CLAIM_MARGIN) * args.their_spacing
    what = "coin" if asset == ZERO_HASH else f"token {asset.hex()}"
    print(
        f"their escrow, checked by proof ({args.confirmations} confirmations): pays {amount} of "
        f"{what} to {payees[recipient]}, {people.who(recipient)}"
    )
    print(f"  it can be claimed for about {seconds_left} more seconds (to block {deadline} there)")
    if asset != ZERO_HASH:
        print(_token_warning(fee, size, their_params))
    return found, usable


def _swap_blocks(args, usable: int) -> int:
    """How long our own escrow may last: half of what theirs has left."""
    nothing, seconds_left = "Nothing was locked.", usable + CLAIM_MARGIN * args.their_spacing
    # Blocks come at random. With few of them "half the time" means little:
    # at 24 against 12, one swap in six left less than the margin with
    # nobody cheating at all. Counted on both sides, since either may be
    # the one with the slow blocks.
    if (
        usable // 2 // args.spacing < SWAP_MIN_BLOCKS
        or usable < 2 * SWAP_MIN_BLOCKS * args.their_spacing
    ):
        need = CLAIM_MARGIN + max(
            2 * SWAP_MIN_BLOCKS, -(-2 * SWAP_MIN_BLOCKS * args.spacing // args.their_spacing)
        )
        raise Stop(
            f"error: the other escrow has only {max(seconds_left, 0)} seconds left, too little to "
            f"lock against safely. {nothing} Ask for one with at least {need} blocks to go once it "
            f"is {args.confirmations} blocks deep; more is better."
        )
    return usable // 2 // args.spacing


def _swap_warning(args) -> None:
    print(
        "WHAT THIS CANNOT CHECK: who mines the other network. The more of its mining the other "
        "party has, the faster its deadline can come, and the better their chance of undoing the "
        "lock you have just seen: with 30% of the mining, about one try in eight at 6 blocks deep "
        f"and one in three at 2 (this one was checked at {args.confirmations}). Ask for more "
        "--confirmations when more is at stake, and do not swap against a network they control."
    )


def cmd_swap_respond(args):
    """The second half of a swap across two networks, for the party who
    does NOT know the secret. That party carries the risk: if their own
    escrow outlives the other's, the secret-holder can refund one side and
    claim the other. So nothing here is left to judgement. The other
    party's escrow is read by proof from the other network, and this side's
    deadline is set from it: half the time the other escrow has left.
    """
    me = sig.public_key(args.keyfile, _passphrase(args))
    found, usable = _their_side(args, me, {address(*me): "this key"})
    sender, hashlock = found[2], found[4]
    blocks = _swap_blocks(args, usable)
    nothing = "Nothing was locked."
    ours = _view(args)()
    need_vouched(ours, "locking coins here", f"{nothing} {wallet.FIRST_LOOK}")
    my_deadline = ours.height + blocks
    to = args.recipient or sender
    mine_what = f"token {args.token.hex()}" if args.token else "coin"
    print(f"locking {args.amount} of {mine_what} here for {people.who(to)}")
    print(
        f"  behind the same hash, claimable for about {blocks * args.spacing} seconds (to block "
        f"{my_deadline} here): under half their time, so that once they claim and reveal the "
        "secret, you still have as long again to claim theirs"
    )
    _swap_warning(args)
    if not args.yes and not _confirm("lock? type yes: "):
        raise Stop("nothing was locked")
    entry, known = _submit(
        args, action=(LOCK, args.token or ZERO_HASH, args.amount, to, hashlock, my_deadline)
    )
    print("escrow id:", H(b"escrow", entry.tx.txid).hex())
    print(
        f"next: run {_on_this(args)}find-secret with this escrow id and --wait. When they claim "
        "it, that gives you the secret; claim theirs at once"
    )
    _await(args, entry, known)


def _claim_size(params: Params, suite: int, pubkey: bytes) -> int:
    return wallet.tx_size(
        Tx(params.chain_id, suite, pubkey, 0, 0, (), b"", (CLAIM, ZERO_HASH, ZERO_HASH)),
        sig.SUITES[suite].sig_len,
    )


def _claim_burn(nodes: Nodes, client, params: Params, asset: bytes, payee: bytes) -> int:
    """The storage cost of settling an escrow: what a payee without an
    account, or without an entry for that token, adds to the state."""
    if asset == ZERO_HASH:
        there = nodes.account(client, payee) != (0, 0)
    else:
        there = nodes.entry(client, token_balance_key(asset, payee)) is not None
    return 0 if there else params.entry_cost


def _claim_most(nodes: Nodes, client, sender, found: tuple) -> tuple:
    """(the highest fee that a claim of this escrow can pay, what it burns,
    what the account holds with what the claim brings)."""
    account = nodes.account(client, sender.address)
    has = account[0] + wallet.refund_or_claim_income(found, sender.address, CLAIM)
    burn = _claim_burn(nodes, client, sender.params, found[0], found[3])
    # (An account that is there may be left empty. One that this opens may not.)
    return has - burn - (MIN_NEW_ACCOUNT if account == (0, 0) else 0), burn, has


def _token_warning(fee: int, size: int, params: Params) -> str:
    cost = wallet.starving_cost(fee, size, CLAIM_MARGIN, params)
    return (
        f"NOTE: this wallet cannot know what a token is worth. A claim paying {fee} can be kept "
        f"out of {CLAIM_MARGIN} blocks for about {cost} coin; if the tokens are worth more than "
        "that, claim early and pay more with --fee."
    )


def cmd_find_secret(args):
    """Watch for the claim that opens an escrow here, and show the secret it
    revealed. In a swap this is the moment the clock starts for you."""
    nodes, params, view = _nodes(args), _params(args), _view(args)
    deadline, looked, unread, client = steady() + args.wait, set(), set(), None
    while True:
        try:
            client = view(client, None if client is None else steady() + wallet.ROUND_SECONDS)
            unread = set()
            for height in range(client.height, max(client.base, client.height - args.back, 0), -1):
                header = client.at(height)
                if header.hash in looked:
                    continue
                try:
                    block = nodes.block(params, header, wallet.ROUND_SECONDS)
                except Stop:
                    unread.add(height)  # asked for again next round
                    continue
                looked.add(header.hash)
                for tx in block.txs:
                    if tx.kind == CLAIM and tx.action[1] == args.escrow:
                        print(f"claimed in block {height}. secret: {tx.action[2].hex()}")
                        if not client.vouched:
                            print(f"this chain is {wallet.FIRST_LOOK}")
                        return
        except Stop as stop:
            if steady() >= deadline:
                raise
            print(f"still trying: {stop}")  # a node away or restarting must not end the watch
        if steady() >= deadline:
            raise Stop(
                f"error: no claim of that escrow in the {len(looked)} blocks read (chain at "
                f"{client.height})"
                + (
                    f". {len(unread)} blocks could NOT be read, among them {max(unread)}: ask "
                    "other nodes"
                    if unread
                    else ""
                )
            )
        time.sleep(min(2, args.spacing / 2))


def _secret(args) -> bytes:
    """From the prompt unless given: on the command line it is visible to
    every program on this machine and kept in the shell's history."""
    text = args.secret or _ask("the secret, in hex: ").strip()
    try:
        return bytes.fromhex(text)
    except ValueError:
        raise Stop("error: the secret must be hex") from None


def cmd_claim(args):
    """Sending a claim publishes the secret, whether or not the claim
    succeeds. So before anything leaves this machine, check by proof that
    the claim can still succeed with time to spare, on a chain there is
    reason to believe, and pay enough that keeping it out costs more than
    it is worth."""
    args.secret = _secret(args).hex()  # asked for once: nobody may be there the next time
    if args.wait == 0:
        try:
            _claim_once(args)
        except wallet.Done as stop:
            print(stop)
            return
        print(
            "WATCH THIS ONE: it has been given to nodes once, and can be pushed out of their "
            "pending pools. Run the same claim again until it is mined: that is safe, because an "
            "escrow can be settled only once. 'bump' pays more for it."
        )
        print("accepted by the node, NOT yet mined")
        return

    def out() -> bool:
        return _sender(args).has_shown((CLAIM, args.escrow, bytes.fromhex(args.secret)))

    print(
        "this stays until the claim is mined or its deadline has passed, and gives it to the "
        "nodes again as long as it is not (--wait 0 to leave at once)"
    )
    wallet.see_through(
        lambda: _claim_once(args),
        lambda entry, known, seconds, offered: wallet.await_mined(
            entry,
            known,
            _params(args),
            _nodes(args),
            _view(args),
            seconds,
            max(1, args.wait_confirmations),
            offered=offered,
        ),
        10**6 if args.wait is None else args.wait,
        shown=out(),
        out=out,
    )


NOT_YET = "If they go on with another chain, the claim can still be mined there"


def _past(client, deadline: int) -> bool:
    """Whether that is so for good, as far as anybody can know."""
    return (client.final if client.params.notaries else client.height) >= deadline


def _reached(client, shown: bool) -> int:
    """The height by which it is counted how long an escrow has been missing: for a secret that is
    out, only what is final."""
    return client.final if client.params.notaries and shown else client.height


class _Claim:
    """One try at claiming an escrow. What matters most in it: the secret must not get out for
    nothing."""

    def __init__(self, args):
        self.args = args
        self.secret, self.nodes = _secret(args), _nodes(args)
        self.key, self.sender = escrow_key(args.escrow), _sender(args)
        self.action = (CLAIM, args.escrow, self.secret)
        # (then nothing is left to protect but the coin)
        self.shown = self.sender.has_shown(self.action)
        self.not_sent = (
            "The secret is out already, from an earlier claim."
            if self.shown
            else (
                "Your own node was given the claim before and did not answer, so the secret MAY "
                "be out; it was not sent again."
                if self.sender.may_have_shown(self.action)
                else "The secret was NOT sent."
            )
        )
        self.remaining = 0  # blocks before the deadline

    def send(self) -> tuple:
        """Check, sign and send. Returns (entry, blocks known at sending)."""
        client = _view(self.args)()
        need_vouched(
            client,
            "showing the secret",
            f"{self.not_sent} {wallet.FIRST_LOOK}",
            out=self.shown or self.args.force,
        )
        self.found = self.nodes.entry(client, self.key)
        if self.found is None:
            self._why_gone(client)
        self.asset, self.amount, _, self.recipient, self.hashlock, self.deadline = self.found
        if hashlib.sha256(self.secret).digest() != self.hashlock:
            raise Stop(f"error: that secret does not open this escrow. {self.not_sent}")
        if self.shown and client.height >= self.deadline and not _past(client, self.deadline):
            raise Stop(
                f"error: the chain shown has passed the deadline (block {self.deadline}), but your "
                f"notaries have not signed so far. {NOT_YET}"
            )
        # before anything that can fail, and be tried again for ever
        if client.height >= self.deadline:
            raise wallet.Over(
                f"error: the deadline (block {self.deadline}) has passed: the chain is at "
                f"{client.height}. No block could take the claim. {self.not_sent}"
            )
        fee, income = self._fee(client)
        try:
            entry, known = _submit(
                self.args,
                action=self.action,
                expires=self.deadline,
                fee=fee,
                allow_high_fee=self.args.allow_high_fee or self.shown or fee != self.args.fee,
                income=income,
                burn=self.burn,
                before_signing=self._last_look,
                regardless=self.args.force,
            )
            if self.args.fee is not None and entry.tx.fee != self.args.fee:
                print(
                    f"NOTE: the claim on its way pays {entry.tx.fee}, not {self.args.fee}. 'bump' "
                    "raises it"
                )
            return entry, known
        except wallet.NotShown as stop:
            spare = self.remaining - (1 if self.args.force else self.args.margin)
            stop.until = steady() + spare * self.sender.params.block_seconds
            raise

    def _why_gone(self, client) -> None:
        """There is no such escrow: say what became of it, as far as can be known."""
        mined, last = self.sender.claimed_at(self.action)  # (also one that nobody confirmed having)
        if mined is not None and client.newer:
            raise Stop(
                f"error: this claim was mined in block {mined}, but only in a chain that others "
                f"have left, and there it brings nothing: {OUTDATED.format(client.newer)}. With "
                "the newer release, run the same claim again at once: whoever locked this can "
                "take it back after the deadline"
            )
        if mined is not None:
            deep, need = client.height - mined + 1, max(1, self.args.wait_confirmations)
            if deep < need and mined > client.final and self.args.wait != 0:
                raise wallet.Shallow(
                    f"claimed: this claim was mined in block {mined}. Waiting until it is {need} "
                    "blocks deep, as asked for"
                )
            raise wallet.Done(
                f"claimed already: this claim was mined in block {mined}, {deep} deep"
            )
        text = (
            "error: no such escrow at the chain tip (not mined yet, never made, undone, or "
            "already settled"
            + (
                ", perhaps by another claim: whoever sends one, it pays the same person, so look "
                "at the balance). "
                if self.shown
                else "). "
            )
            + self.not_sent
        )
        if (wallet.blocks_unseen(client, _own(self.args)) or 0) >= wallet.CLOCK_SLOW:
            text += " But " + wallet.why_unseen(client)
        if self.shown and last and _past(client, last):
            raise wallet.Over(text)  # no block could take it any more, were it to come back
        raise wallet.Gone(text, _reached(client, self.shown))

    def _last_look(self, fresh, waiting: int, rivals: int):
        """Run just before the claim is signed, after everything that can
        take time. A claim that would queue behind other payments is not
        sent: it could miss the deadline while the secret is already out."""
        need_vouched(
            fresh,
            "showing the secret",
            f"{self.not_sent} {wallet.FIRST_LOOK}",
            out=self.shown or self.args.force,
        )
        now = self.nodes.entry(fresh, self.key)
        if now is None:
            raise wallet.Gone(
                f"error: the escrow is not there now. {self.not_sent}", _reached(fresh, self.shown)
            )
        # Counted from where the chain should be by NOW, after all that was
        # asked on the way here: a node can keep back minutes of blocks, or
        # its answers, at no cost.
        unseen = wallet.blocks_unseen(fresh, _own(self.args))
        self.remaining = max(
            -1, now[5] - wallet.blocks_gone(fresh, self.sender.params, unseen or 0)
        )
        known, unseen = unseen is not None, unseen or 0
        if unseen >= wallet.CLOCK_WRONG and not (self.shown or self.args.force):
            raise Stop(
                f"error: {wallet.why_unseen(fresh)} {self.not_sent} (Or pass --force, if you know "
                "that there is time.)"
            )
        if not fresh.newer:
            wallet.note_clock(unseen)
        why = wallet.objection(
            self.shown,
            self.args.force,
            self.remaining,
            self.args.margin,
            fresh.height,
            self.deadline,
            rivals,
            waiting,
        )
        if why:
            self._object(why, fresh, waiting, rivals, unseen)
        # (asked again for as long as there is time)
        if not (known or self.shown or self.args.force):
            raise wallet.NotShown(
                f"error: {wallet.NOT_KNOWN}. About {self.remaining} blocks remain before the "
                f"deadline, or fewer. {self.not_sent} Pass --force to go on without."
            )
        self._say_checked(fresh)

        def still():
            left = now[5] - wallet.blocks_gone(fresh, self.sender.params, unseen)
            if wallet.objection(
                False,
                self.args.force,
                left,
                self.args.margin,
                fresh.height,
                self.deadline,
                rivals=rivals,
            ):
                raise Stop(
                    f"error: only about {left} blocks remain before the deadline (block "
                    f"{self.deadline}): asking your own node took too long. No other node was "
                    "shown the claim."
                )

        return still

    def _object(self, why: str, fresh, waiting: int, rivals: int, unseen: float) -> None:
        """Stop, and say why the claim is not sent."""
        if why == "over" and fresh.height < self.deadline and unseen >= wallet.CLOCK_SLOW:
            # (Not final: it is a count, and a clock can be put right.)
            raise Stop(
                "error: as far as can be counted no block remains before the deadline (block "
                f"{self.deadline}), for {wallet.why_unseen(fresh)} {self.not_sent}"
            )
        if (
            why == "over"
            and self.shown
            and not _past(fresh, self.deadline)
            and fresh.params.notaries
        ):
            raise Stop(
                f"error: the chain shown has passed the deadline (block {self.deadline}), but your "
                f"notaries have not signed so far. {NOT_YET}"
            )
        if why == "over":
            raise wallet.Over(
                f"error: the deadline (block {self.deadline}) has passed or is passing: the chain "
                f"is at {fresh.height}, and its newest block is {fresh.age} seconds old. No block "
                "could take the claim"
                + (". " if self.shown else ", so it would only give the secret away. ")
                + self.not_sent
            )
        raise Stop(
            {
                "late": f"error: only about {self.remaining} blocks remain before the deadline "
                f"(block {self.deadline}); a claim that misses it reveals the secret for nothing. "
                f"{self.not_sent} If it is public already, pass --force to send anyway.",
                "rivals": f"error: {rivals} earlier payment(s) from this key were signed and "
                "turned down, and whoever kept them could have them mined in place of the claim, "
                f"which would then take up to {rivals} blocks more. Only about {self.remaining} "
                f"remain. {self.not_sent} Pass --force to send anyway.",
                "waiting": f"error: {waiting} earlier payments from this key are still waiting to "
                f"be mined, and the claim would have to wait behind them. {self.not_sent} Try "
                "again once they are mined, or pass --force.",
            }[why]
        )

    def _say_checked(self, fresh) -> None:
        print(
            f"escrow checked by proof: pays {format_address(self.recipient)}, "
            + (
                f"at most {self.remaining} blocks before the deadline (others follow later rules, "
                "and more of their blocks may be there than were counted)"
                if self.remaining > 0 and fresh.newer
                else (
                    f"{self.remaining} blocks before the deadline"
                    if self.remaining > 0
                    else "and the deadline is at hand"
                )
            )
        )
        if self.recipient != self.sender.address:
            print(
                "that is NOT this key: this key only pays"
                + (" the costs" if self.burn else " the fee")
                + ", and gets nothing"
            )

    def _fee(self, client) -> tuple:
        """(the fee, what the sender gets by the claim)"""
        size = self.sender.size_of((), self.action)
        usual = self.sender.fee_for((), self.action, None, True)
        income = wallet.refund_or_claim_income(self.found, self.sender.address, CLAIM)
        most, self.burn, has = _claim_most(self.nodes, client, self.sender, self.found)
        least = -(-size * self.sender.floor_rate // 1000)
        own_fee = min(wallet.claim_fee(self.amount, self.asset, usual, size, least), most)
        fee = own_fee if self.args.fee is None else self.args.fee
        high = (
            most
            if self.args.allow_high_fee
            else min(most, max(wallet.HIGH_FEE_FACTOR * max(least, 1), 10 * own_fee))
        )
        if self.shown and (self.args.fee is None or not least <= fee <= high):
            # The secret is out. A slip of the pen must not let the coin go, nor
            # pay away all there is.
            fee = max(least, own_fee)
            if self.args.fee is not None:
                print(
                    f"NOTE: a fee of {self.args.fee} is not from {least} to {high}. Going on with "
                    f"{fee}, what this wallet would pay, because the secret is out"
                    + (
                        ". To offer more, pass --allow-high-fee as well"
                        if self.args.fee > high
                        else ""
                    )
                )
        elif fee > most or fee < least:
            raise Stop(
                f"error: this key cannot pay for the claim: it has {has} coin counting what the "
                f"escrow pays, storage takes {self.burn}, and the least fee is {least}. "
                f"{self.not_sent}"
            )
        self._say_costs(fee, usual, size)
        return fee, income

    def _say_costs(self, fee: int, usual: int, size: int) -> None:
        if self.args.fee is None:
            print(
                f"paying a fee of {fee} (an ordinary payment would pay {usual}; --fee sets "
                "another): once the secret is out, whoever locked this gains by keeping the claim "
                "out of every block until the deadline, and has to outbid it"
            )
        if self.burn:
            whose = (
                "this key" if self.recipient == self.sender.address else people.who(self.recipient)
            )
            what = "an account" if self.asset == ZERO_HASH else "an entry for that token"
            print(
                f"besides the fee it costs {self.burn} coin, once: to open {what} for {whose}. This "
                "key pays that too"
            )
        if self.asset != ZERO_HASH:
            print(_token_warning(fee, size, self.sender.params))


def _claim_once(args) -> tuple:
    return _Claim(args).send()


def cmd_refund(args):
    client, nodes = _view(args)(), _nodes(args)
    found = nodes.entry(client, escrow_key(args.escrow))
    if found is None:
        raise Stop("error: no such escrow at the chain tip (never made, or already settled)")
    if client.height + 1 <= found[5]:
        raise Stop(
            f"error: the deadline is block {found[5]} and the chain is at {client.height}; a "
            f"refund is possible from block {found[5] + 1}"
        )
    income = wallet.refund_or_claim_income(found, _sender(args).address, REFUND)
    _await(
        args,
        *_submit(
            args,
            action=(REFUND, args.escrow),
            income=income,
            burn=_claim_burn(nodes, client, _params(args), found[0], found[2]),
        ),
    )


def cmd_escrow(args):
    """Read an escrow by proof against block headers, not on a node's word."""
    client, nodes = _view(args)(), _nodes(args)
    found = nodes.entry(client, escrow_key(args.escrow), args.confirmations)
    print(f"by proof; this rests on {_how_sure(client)}")
    if found is None:
        print(
            f"no such escrow as of {args.confirmations} confirmations (never made, not yet "
            "confirmed, or already settled). 'history' with the address it paid, or the one that "
            "made it, shows what became of it"
        )
        _not_outdated(client, args)
        return
    asset, amount, sender, recipient, hashlock, deadline = found
    print(f"asset: {'coin' if asset == ZERO_HASH else asset.hex()}  amount: {amount}")
    print(f"from: {people.who(sender)}\nto:   {people.who(recipient)}")
    print(f"hash: {hashlock.hex()}")
    print(
        f"deadline: block {deadline} (chain is at {client.height}, newest block {client.age} "
        "seconds old)"
    )
    _not_outdated(client, args)
