"""Accounts that need several signatures."""

import argparse
import contextlib
import shlex
import sys
import time

from .. import networks, people, sig, wallet
from ..chain import (
    FIRST_EDITION,
    LOCK,
    MULTI_SUITE,
    TRADES,
    TRANSFER,
    ZERO_HASH,
    Tx,
    address,
    encode_multi_sig,
    encode_policy,
    parse_policy,
    verify_tx,
)
from ..encoding import H
from ..wallet import Shared, Stop, need_vouched, safe as _safe
from .common import (
    SETTINGS,
    _await,
    _confirm,
    _count,
    _id,
    _member,
    _nodes,
    _on_this,
    _pairs,
    _params,
    _passphrase,
    _policy,
    _say_new,
    _their_params,
    _view,
    format_address,
)
from .drafts import (
    TRADE_DAYS,
    _claimer,
    _describe,
    _draft,
    _multi_fee_floor,
    _read_draft,
    _swap_note,
    _write_draft,
)
from .swaps import SWAP_MIN_BLOCKS, _swap_blocks, _swap_warning, _their_side
from .trades import _still_fits, _traded


def cmd_multisig_new(args):
    try:
        policy = encode_policy(args.needed, [_member(text) for text in args.pubkeys])
    except ValueError as error:
        sys.exit(f"error: {error}")
    m, members = parse_policy(policy)
    print(f"shared account needing {m} of {len(members)} signatures")
    print("address:", format_address(address(MULTI_SUITE, policy)))
    print("policy: ", policy.hex())
    print(
        "every owner should keep the policy: it is needed to spend, and anyone can check that it "
        "gives this address"
    )


def cmd_multisig_draft(args):
    outputs, action = _pairs(args), ((TRANSFER, args.token) if args.token else ())
    _draft(args, outputs, lambda height: action)


def cmd_multisig_lock(args):
    """An escrow from a shared account, or from a key that is never online.
    Claims and refunds need no such thing: whoever sends one, what is locked
    goes where the escrow says. So any everyday key can send them."""
    tx = _draft(
        args,
        (),
        lambda height: (
            LOCK,
            args.token or ZERO_HASH,
            args.amount,
            args.recipient,
            args.hash,
            height + args.blocks,
        ),
    )
    print(
        f"the deadline is block {tx.action[5]}, counted from now: what signing takes comes off it. "
        "Once it is mined, look at it with 'escrow'. A 'refund' after the deadline can be sent "
        "with any key: the coin comes back to the shared account."
    )


def cmd_multisig_swap(args):
    """The second half of a swap, from a shared account or a key that is
    never online. The same checks as `swap-respond`, and again just before
    it is sent: signing takes hours, and their escrow may be gone by then."""
    policy = _policy(args.policy)
    claimer = _claimer(args)
    shared = address(MULTI_SUITE, policy)
    found, usable = _their_side(
        args,
        claimer,
        {shared: "the shared account", address(*claimer): "the claim key"},
        "No draft was written.",
    )
    blocks, to = _swap_blocks(args, usable), args.recipient or found[2]
    note = {
        "network": args.their_network,
        "bits": _their_params(args).difficulty_bits,
        "spacing": args.their_spacing,
        "memory": args.their_memory,
        "rules": args.their_rules,
        "escrow": args.their_escrow.hex(),
        "confirmations": args.confirmations,
        "claimer": [claimer[0], claimer[1].hex()],
    }
    tx = _draft(
        args,
        (),
        lambda height: (LOCK, args.token or ZERO_HASH, args.amount, to, found[4], height + blocks),
        note,
    )
    print(
        f"claimable for about {blocks * args.spacing} seconds from now (to block {tx.action[5]} "
        "here), under half the time theirs has: sign and send it soon, for they need some of it. "
        "Their escrow is looked at again when this is sent"
    )
    _swap_warning(args)


def _check_lock(args, tx: Tx, shared: Shared) -> dict:
    """Before a lock is sent: what is it for, and does that still stand? The
    draft has been through many hands. What it says of the other escrow is
    signed by nobody, so it is believed only if this wallet wrote it. From
    anybody else it says where to look, and the user says the rest."""
    state, noted = shared.standing(tx)
    written = _swap_note(args.file)
    if noted == {} and written:  # drafted here as one that answers nothing. Then what is this?
        noted = None
    if noted and noted != written:
        print(
            "NOTE: what the draft now says about the escrow it answers is not what this wallet "
            "wrote. Somebody changed it. Going by what this wallet wrote."
        )
    note, ours = (written, False) if noted is None else (noted, True)
    if note is None and noted is None:
        print(
            "NOT CHECKED: this draft was not written here, and does not say that it answers an "
            "escrow of theirs. That is right only for the FIRST half of a swap, whose secret is "
            "yours. If it is the second, stop: somebody took the note out, and what you lock can "
            "be taken for nothing."
        )
    if note or note is not None and not ours:
        try:
            _check_swap(args, tx, note, ours)
        except Stop as stop:
            if state in ("waiting", "unclear", "settled"):
                raise Stop(
                    f"{stop}\nBUT THIS LOCK WAS SENT EARLIER, and may be mined, or be already. "
                    f"{_next_in_swap(args, tx, note)}"
                ) from None
            raise
    if not ours and not args.yes and not _confirm("send this lock? type yes: "):
        raise Stop("Nothing was sent.")
    return note


def _next_in_swap(args, tx: Tx, note: dict) -> str:
    mine_id, theirs = H(b"escrow", tx.txid).hex(), f"network {_safe(note.get('network'))}"
    with contextlib.suppress(Stop, ValueError, KeyError, TypeError):
        whole = networks.fill({key: int(str(note[key])) for key in SETTINGS[:4] if key in note})
        if note["network"] not in networks.load()[1]:  # (then the name alone means another one)
            theirs += f" ({networks.words(whole)})"
    return (
        f"Next: run '{_on_this(args)}find-secret {mine_id} --wait 100000' and leave it running. As "
        "soon as they claim, it shows the secret: then claim theirs AT ONCE with the claim key, "
        f"escrow {_safe(note.get('escrow'))} on {theirs}. If they never claim, refund yours from "
        f"block {tx.action[5] + 1} on"
    )


def _check_swap(args, tx: Tx, note: dict, ours: bool) -> None:
    """Whether what the draft answers is still there, with time enough."""
    nothing = "Nothing was sent."
    try:
        args.their_network, args.their_bits, args.their_spacing = str(note["network"]), *(
            _count(1, 10**6)(str(note[name])) for name in ("bits", "spacing")
        )
        args.their_memory = int(str(note.get("memory", 0)))  # (drafts from before had none)
        args.their_rules = int(str(note.get("rules", FIRST_EDITION)))
        args.their_escrow = _id(str(note["escrow"]))
        if not ours and not networks.plain(args.their_network):
            raise ValueError("its name could change what is shown here")
        confirmations = _count(1, 10**6)(str(note["confirmations"]))
        claimer = int(note["claimer"][0]), bytes.fromhex(note["claimer"][1])
        if claimer[0] not in sig.SUITES:
            raise ValueError("unknown kind of key")
        _their_params(args)  # (raises if there can be no such network)
    except (KeyError, ValueError, TypeError, IndexError, argparse.ArgumentTypeError):
        raise Stop(
            f"error: the draft's note about their escrow cannot be read. {nothing}"
        ) from None
    said = {key: getattr(args, "their_" + key) for key in SETTINGS[:4]}
    whole = networks.settle(args.their_network, said, "their-", who="the draft says")[1]
    if whole["aggregate"]:
        raise Stop(
            "error: the draft says that their escrow is on a network of --aggregate. There are no "
            f"swaps with those. {nothing}"
        )
    if not ours:
        # Whoever can change the note could name a key of their own, an
        # escrow with fewer confirmations, or one they made on this network.
        if not args.claim_key or args.their_amount is None:
            raise Stop(
                "error: this wallet did not write what the draft says about their escrow, so that "
                "is only somebody's word. Name the key that is to claim theirs (--claim-key "
                "KEYFILE) and what they are to pay (--their-amount N, and --their-token ID if it "
                f"is a token), and it is checked against that. {nothing}"
            )
        claimer = _claimer(args)
        if _their_params(args).chain_id == tx.chain_id:
            raise Stop(
                f"error: the draft says that their escrow is on this same network. {nothing}"
            )
        if args.their_network not in networks.load()[1]:
            # With the right name and easier work it would be a chain that whoever changed the note
            # made alone.
            raise Stop(
                "error: this wallet did not write the draft, and it says that their escrow is on "
                f"the network '{_safe(args.their_network)}', number "
                f"{networks.number(args.their_network, whole)}. That is only somebody's word. Ask "
                "somebody on that network for its name and number. If both are the same, keep it "
                f"once: --network {shlex.quote(args.their_network)} {networks.words(whole)} "
                f"network-keep. {nothing}"
            )
        confirmations = max(confirmations, 6)
    args.confirmations = max(confirmations, args.confirmations or 0)
    found, usable = _their_side(
        args,
        claimer,
        {tx.sender: "the shared account", address(*claimer): "the claim key"},
        nothing,
    )
    if not ours and (found[0] != (args.their_token or ZERO_HASH) or found[1] < args.their_amount):
        raise Stop(
            f"error: their escrow does not hold the {args.their_amount} of "
            f"{args.their_token.hex() if args.their_token else 'coin'} that you say they are to "
            f"pay. {nothing}"
        )
    if tx.kind != LOCK or found[4] != tx.action[4]:
        raise Stop(f"error: their escrow opens with another secret than this one. {nothing}")
    ours = _view(args)()
    need_vouched(ours, "locking coins here", nothing)
    left = (tx.action[5] - ours.height) * args.spacing
    # Drafted at half. Blocks come at random, so a little less will do; what
    # counts is how long we have once they have claimed at the last moment.
    if usable - left < max(SWAP_MIN_BLOCKS * args.their_spacing, 3 * left // 4):
        raise Stop(
            f"error: their escrow can be claimed for {max(usable, 0)} more seconds and this one "
            f"for {left}: too little would be left to claim theirs after they claim this. "
            f"{nothing} Draft it again."
        )


def cmd_multisig_sign(args):
    """Show exactly what the draft would do, then add this key's signature.
    The draft may have been written by someone else: read it before agreeing."""
    tx, policy, signatures = _read_draft(args.file)
    if tx.chain_id != _params(args).chain_id:
        sys.exit(
            "error: this draft is for a different network (check --network, --bits, --spacing, "
            "--memory, --rules)"
        )
    suite_id, pubkey = sig.public_key(args.keyfile, _passphrase(args))
    if (suite_id, pubkey) not in policy[1]:
        sys.exit("error: this key is not one of the shared account's owners")
    _describe(args, tx, policy, signatures)
    note = _swap_note(args.file)
    if tx.kind == LOCK:
        print(
            f"  the draft says that it answers their escrow {wallet.safe(note.get('escrow'))} on "
            f"network {wallet.safe(note.get('network'))}. This machine cannot check that: look at "
            "that escrow on another screen"
            if isinstance(note, dict)
            else "  the draft does not say that it answers an escrow of theirs: right only for "
            "the first half of a swap, whose secret is yours"
        )
    floor = _multi_fee_floor(tx, policy)
    if tx.fee > wallet.HIGH_FEE_FACTOR * max(floor, 1) and not args.allow_high_fee:
        sys.exit(
            f"error: this draft's fee of {tx.fee} is more than {wallet.HIGH_FEE_FACTOR} times the "
            f"usual minimum ({floor}). Not signed. Pass --allow-high-fee if you mean it."
        )
    if tx.kind in TRADES and tx.expires and not args.never_expires:
        spacing = _params(args).block_seconds
        now = args.chain_height or max(0, int(time.time()) - _params(args).genesis_time) // spacing
        if tx.expires > now + (TRADE_DAYS + 1) * 86_400 // spacing:
            sys.exit(
                "error: this trade could still be sent in "
                f"{(tx.expires - now) * spacing // 86_400} days, at a price of today: whoever "
                "holds the draft would wait until that is good for them. Not signed. Ask for one "
                "that ends sooner. (How many blocks there are now is reckoned from this machine's "
                "clock; if you know better, give --chain-height.) Or pass --never-expires if you "
                "mean it."
            )
    if not tx.expires and not args.never_expires:
        sys.exit(
            "error: this draft never expires, so whoever holds it could send it years from now. "
            "Not signed. Ask for one that does, or pass --never-expires if you mean it."
        )
    params = _params(args)
    most = 1000 + 4 * max(0, int(time.time()) - params.genesis_time) // params.block_seconds
    if args.chain_height > most:
        sys.exit(
            f"error: --chain-height {args.chain_height} cannot be right: by this machine's clock "
            f"the chain has {most // 4} blocks or so. Not signed."
        )
    shared = Shared(tx.pubkey, params)
    shared.about_to_sign(tx, args.again, args.chain_height)
    people.look(args.keyfile)
    for addr in people.compare(
        [to for to in wallet.recipients(tx) if to != tx.sender], args.compared
    ):
        _say_new(addr)
    if not args.yes:
        if not _confirm("sign this payment? type yes: "):
            sys.exit("not signed")
    shared.signed(tx, args.again, args.chain_height)
    index = policy[1].index((suite_id, pubkey))
    signatures[index] = sig.sign(args.keyfile, tx.signing_message(), _passphrase(args))
    _write_draft(args.file, tx, signatures, _swap_note(args.file))
    print(f"signed; the draft now has {len(signatures)} of the {policy[0]} signatures needed")


def cmd_multisig_send(args):
    tx, policy, signatures = _read_draft(args.file)
    if tx.chain_id != _params(args).chain_id:
        sys.exit("error: this draft is for a different network")
    _describe(args, tx, policy, signatures)
    if len(signatures) < policy[0]:
        sys.exit(f"error: {policy[0] - len(signatures)} more valid signatures are needed")
    chosen = dict(sorted(signatures.items())[: policy[0]])
    full = Tx(
        tx.chain_id,
        tx.suite,
        tx.pubkey,
        tx.nonce,
        tx.fee,
        tx.outputs,
        encode_multi_sig(chosen),
        tx.action,
        tx.expires,
    )
    if not verify_tx(full):
        sys.exit("error: the assembled transaction does not verify")
    shared = Shared(tx.pubkey, _params(args), _nodes(args), _view(args))
    people.look()
    for addr in people.compare(
        [to for to in wallet.recipients(tx) if to != tx.sender], args.compared
    ):
        _say_new(addr)
    note = _check_lock(args, tx, shared) if tx.kind == LOCK else None
    if tx.kind in TRADES:
        client = shared.view()
        need_vouched(client, "sending a trade")
        _still_fits(args, tx, client)
    try:
        entry, known = shared.send(full, args.again)
        print(f"sent; transaction id: {full.txid.hex()}")
        if tx.kind in TRADES:
            _traded(args, entry, known)
        else:
            _await(args, entry, known)
    finally:
        # However it ended, if anybody may have it: whoever does not watch
        # for the secret now loses all that is locked.
        with contextlib.suppress(Stop, OSError):
            if note and shared.standing(tx)[0] in ("waiting", "unclear", "settled", "refused"):
                print(_next_in_swap(args, tx, note))
