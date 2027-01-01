"""A payment from a shared account, on its way from one owner to the next as a file."""

import json
import sys
from math import isqrt

from .. import files, people, sig, wallet
from ..chain import (
    DEPOSIT,
    LOCK,
    MULTI_SUITE,
    ON_VAULTS,
    ORDER,
    TRADES,
    TRANSFER,
    VAULT,
    WITHDRAW,
    ZERO_HASH,
    Tx,
    address,
    parse_policy,
)
from ..encoding import H, DecodeError, Reader
from ..node import Node
from ..wallet import Shared, Stop
from .common import _ask, _nodes, _params, _policy, _view

TRADE_DAYS = 7  # for how long a draft of a trade may be good, for this wallet to sign it
DRAFT_EXPIRES_IN = wallet.DRAFT_EXPIRES_IN


def _read_draft(path: str):
    """(transaction without signatures, {member position: signature}). The
    file may come from anyone, so nothing in it is believed."""
    try:
        draft = json.loads(files.read(path, 8 * 1024 * 1024))
        r = Reader(bytes.fromhex(draft["body"]))
        tx = Tx.read(r, signed=False)
        r.done()
        signatures = {int(i): bytes.fromhex(s) for i, s in draft["signatures"].items()}
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, DecodeError):
        sys.exit("error: that file is not a transaction draft")
    policy = parse_policy(tx.pubkey) if tx.suite == MULTI_SUITE else None
    if (
        policy is None
        or tx.kind not in (None, TRANSFER, LOCK, VAULT, *ON_VAULTS, *TRADES)
        or (tx.kind not in (None, TRANSFER) and tx.outputs)
    ):
        sys.exit("error: that file is not a shared-account payment")
    if tx.kind in TRADES and not all(
        tx.action[2:3]
        if tx.kind == WITHDRAW
        else tx.action[3:5] if tx.kind == ORDER else tx.action[2:4]
    ):
        sys.exit(
            "error: that draft trades nothing, or names nothing for it: no block could take it"
        )
    message, good = tx.signing_message(), {}
    for index, signature in signatures.items():  # keep only signatures that verify
        if 0 <= index < len(policy[1]) and sig.verify(*policy[1][index], message, signature):
            good[index] = signature
    return tx, policy, good


def _swap_note(path: str):
    """What the draft says of the escrow it answers, or None. Not believed:
    it says only where to look, before the draft is sent."""
    try:
        return json.loads(files.read(path, 8 * 1024 * 1024)).get("swap")
    except (OSError, ValueError, AttributeError, RecursionError):
        return None


def _write_draft(path: str, tx: Tx, signatures: dict, swap: dict = None) -> None:
    files.replace(
        path,
        json.dumps(
            {
                "body": tx.body().hex(),
                **({"swap": swap} if swap is not None else {}),
                "signatures": {str(i): s.hex() for i, s in sorted(signatures.items())},
            }
        ).encode(),
    )


def _multi_fee_floor(tx: Tx, policy) -> int:
    m, members = policy
    size = len(tx.body()) + sum(sorted(1 + sig.SUITES[suite].sig_len for suite, _ in members)[-m:])
    return -(-size * Node.MIN_FEE_RATE // 1000)


def _describe(args, tx: Tx, policy, signatures: dict) -> None:
    m, members = policy
    if tx.kind == LOCK:
        _describe_lock(tx)
        print(f"signatures: {len(signatures)} of the {m} needed")
        return
    unit = f"of token {tx.action[1].hex()}" if tx.kind == TRANSFER else "coin"
    print(f"from shared account {people.who(tx.sender)}  (payment number {tx.nonce})")
    if tx.kind in TRADES:
        _describe_trade(tx)
    if tx.kind == VAULT or tx.kind in ON_VAULTS:
        print(f"  {wallet.describe(tx)}")
        if tx.kind in ON_VAULTS:
            print(
                "  A draft cannot prove what that vault holds, nor what is asked of it now. See "
                f"for yourself before you sign: vault {tx.action[1].hex()}"
            )
        if tx.kind == VAULT:
            print(
                "  Whoever has the key of that address can take all of it. Make sure, on a screen "
                "you trust, that it is yours"
            )
    for to, amount in tx.outputs:
        print(f"  pays {amount} {unit} to {people.who(to)}")
    print(
        f"  fee {tx.fee} coin; "
        + (f"can be mined up to block {tx.expires}" if tx.expires else "NEVER EXPIRES")
    )
    params, others = _params(args), len({to for to, _ in tx.outputs if to != tx.sender})
    if others and params.entry_cost and tx.kind in (None, TRANSFER):
        most = min(others, params.max_new or others)
        print(
            f"  and {params.entry_cost} coin more for each of them that holds nothing"
            + (" of it" if tx.kind else "")
            + f" yet: up to {most * params.entry_cost}"
        )
    print(f"signatures: {len(signatures)} of the {m} needed")


def _describe_trade(tx: Tx) -> None:
    """What it brings comes to this same account, whoever drafted it. So the
    price is all there is to judge, and no machine that signs can know it."""
    print(f"  {wallet.describe(tx)}")
    if tx.kind == ORDER:
        _, _, sells_coin, amount, least = tx.action
        coin, tokens = (amount, least) if sells_coin else (least, amount)
        print(
            f"  so at the worst it {'pays' if sells_coin else 'gets'} {coin / tokens:.6g} coin for "
            "one of the token"
        )
    elif tx.kind == DEPOSIT:
        _, _, coin, tokens, least = tx.action
        most = isqrt(coin * tokens)
        print(
            f"  these amounts make {coin / tokens:.6g} coin for one of the token. If the token has "
            "no pool by then, that SETS THE PRICE"
        )
        print(
            f"  they are worth {most} shares in a new pool, and fewer in one that has earned fees; "
            f"it accepts {least}, {100 * least / max(1, most):.3g}% of that"
        )
        if least < most * 0.9:
            print(
                "  WARNING: that is little. If the pool is not an old one, whoever wrote this can "
                "push the price as it goes in, and take the difference. Do not sign unless you "
                "know why it is so"
            )
    elif tx.kind == WITHDRAW:
        print(
            "  Those two amounts are the least it brings. What it brings is the shares' part of "
            "the pool then"
        )
        return
    print(
        "  Compare that with the price today, on a screen you trust: whoever wrote this draft may "
        "be on the other side of the trade"
    )


def _describe_lock(tx: Tx) -> None:
    """All a signer must judge. Their screen may be the only one that has
    not been tampered with."""
    _, asset, amount, recipient, hashlock, deadline = tx.action
    what = "coin" if asset == ZERO_HASH else f"of token {asset.hex()}"
    print(f"from shared account {people.who(tx.sender)}  (payment number {tx.nonce})")
    print(f"  LOCKS {amount} {what}")
    print(f"  for {people.who(recipient)}, who gets it by showing a secret, up to block {deadline}")
    print(f"  hash of the secret: {hashlock.hex()}")
    print(f"  not claimed by then, it can be sent back to this account")
    until = f"can be mined up to block {tx.expires}" if tx.expires else "NEVER EXPIRES"
    print(f"  fee {tx.fee} coin; {until}; escrow id {H(b'escrow', tx.txid).hex()}")
    print(
        "  In a swap, compare that hash with the one in THEIR escrow, on a screen you trust. If "
        "it is another, they can take this and you learn nothing that opens theirs."
    )


def _claimer(args) -> tuple:
    return sig.public_key(
        args.claim_key,
        (
            None
            if not sig.is_encrypted(args.claim_key)
            else _ask("passphrase for the claim key's file: ")
        ),
    )


def _draft(
    args, outputs: tuple, action_at, swap: dict = None, income: int = 0, burn: int = 0, fee_at=None
) -> Tx:
    """`fee_at(size, usual, least)`: what to pay, unless the user said."""
    policy = _policy(args.policy)
    m, members = parse_policy(policy)
    params, nodes = _params(args), _nodes(args)

    def build(client, free, number, waiting):
        here = wallet.height_by_now(client)
        action = action_at(here)
        size = len(
            Tx(params.chain_id, MULTI_SUITE, policy, number, 0, outputs, b"", action).body()
        ) + sum(sorted(1 + sig.SUITES[suite].sig_len for suite, _ in members)[-m:])
        fee = wallet.choose_fee(
            size, args.fee, nodes.fee_rates(), Node.MIN_FEE_RATE, args.allow_high_fee, print
        )
        if fee_at and args.fee is None:
            fee = fee_at(size, fee, -(-size * Node.MIN_FEE_RATE // 1000))
        last = here + args.expires_in
        if action[:1] == (LOCK,):
            last = min(last, action[5] - 1)  # no block can take it from its deadline on
        elif action[:1] and action[0] in TRADES:
            # or nobody signs it
            last = min(last, here + TRADE_DAYS * 86_400 // params.block_seconds)
        tx = Tx(params.chain_id, MULTI_SUITE, policy, number, fee, outputs, b"", action, last)
        if (
            wallet.coin_needed(tx, params)
            + wallet.opening_cost(
                nodes, client, params, address(MULTI_SUITE, policy), outputs, action, print, waiting
            )
            + burn
            > free + income
        ):
            raise Stop(
                f"error: insufficient balance: the account has {free} to spare. No draft was "
                "written."
            )
        return tx

    tx = Shared(policy, params, nodes, _view(args)).draft(build, args.again, swap or {})
    _write_draft(args.file, tx, {}, swap)
    _describe(args, tx, (m, members), {})
    print(f"draft written to {args.file}; pass it to {m} of the owners to sign")
    return tx
