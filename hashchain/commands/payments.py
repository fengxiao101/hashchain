"""Paying with a key, and what is still on its way."""

import argparse

from .. import wallet
from ..chain import CLAIM, ISSUE, TRADES, TRANSFER, escrow_key, token_balance_key
from ..encoding import H
from ..wallet import Shared, Stop
from .common import (
    _addr,
    _await,
    _look_at_typed,
    _nodes,
    _not_outdated,
    _pairs,
    _params,
    _policy,
    _sender,
    _submit,
    _view,
)
from .swaps import _claim_most
from .trades import _still_fits, _traded


def _all_of_it(args) -> str:
    """What a payment of all that a key's address holds comes to."""
    try:
        to = _addr(args.pay[0])
    except argparse.ArgumentTypeError as error:
        raise Stop(f"error: {error}") from None
    _look_at_typed(args)
    client, nodes, params, sender = _view(args)(), _nodes(args), _params(args), _sender(args)
    if any(e.state == "waiting" for e in sender.waiting()[0]):
        raise Stop(
            "STOPPED: payments from this key are waiting to be mined, so it is not known what "
            "will be left. Nothing was sent. Try again after the next block or two"
        )
    if args.token:
        held = nodes.entry(client, token_balance_key(args.token, sender.address))
        if not held:
            raise Stop("error: this key holds none of that token. Nothing was sent.")
        return str(held)
    if args.fee is None:
        args.fee = sender.fee_for(((to, 1),), (), None, args.allow_high_fee)
    has = nodes.account(client, sender.address)[0]
    rest = (
        has
        - args.fee
        - wallet.opening_cost(nodes, client, params, sender.address, ((to, 1),), (), print)
    )
    if rest <= 0:
        raise Stop(
            f"error: this key holds {has} coin, and that is not enough for the fee. Nothing was "
            "sent."
        )
    print(f"sends {rest} coin: all that this key holds, but for a fee of {args.fee}")
    return str(rest)


def cmd_send(args):
    if len(args.pay) == 2 and args.pay[1] == "all":
        args.pay[1] = _all_of_it(args)
    _await(args, *_submit(args, _pairs(args), (TRANSFER, args.token) if args.token else ()))


def cmd_issue(args):
    entry, known = _submit(args, action=(ISSUE, args.name.encode(), args.supply))
    print("token id:", H(b"token", entry.tx.txid).hex())
    _await(args, entry, known)


def cmd_pending(args):
    """What this key has sent that may still be mined."""
    _show_pending(_sender(args), args)


def cmd_multisig_pending(args):
    """What this wallet drafted, signed or sent from a shared account."""
    _show_pending(Shared(_policy(args.policy), _params(args), _nodes(args), _view(args)), args)


def _show_pending(account, args) -> list:
    """Shows, and returns, what is waiting to be mined."""
    entries, client = account.waiting()
    if not client.vouched:
        print(f"what is finished cannot be told from this chain. {wallet.FIRST_LOOK}")
    waiting = [e for e in entries if e.state == "waiting"]
    if not waiting:
        print(
            f"nothing from {account.whose} is waiting to be mined (chain at block {client.height})"
        )
    held, free = {e.tx.nonce for e in waiting}, account.count
    while free in held:
        free += 1
    if free is not None and any(number > free for number in held):
        print(
            f"number {free} stands empty, and no later one can be mined until it is used: the next "
            "payment sent will take it (one coin to yourself will do)"
        )
    notes = {
        "waiting": "",
        "refused": "REFUSED by nodes, but could still turn up: ",
        "replaced": "replaced by a later version, but could still win: ",
        "beaten": "BEATEN by another with its number, and dead for good once a few more blocks "
        "pass: ",
        "lapsed": "EXPIRED, and dead for good once a few more blocks pass: ",
        "drafted": "DRAFTED or signed here, and possible once somebody sends it with enough "
        "signatures: ",
        "unclear": "NOT KNOWN YET what became of it: ",
    }
    if _params(args).notaries:
        notes = {
            state: text.replace(
                "once a few more blocks pass", "once your notaries have signed so far"
            )
            for state, text in notes.items()
        }
    for e in sorted(entries, key=lambda e: e.tx.nonce):
        tx = e.tx
        print(
            f"{notes[e.state]}number {tx.nonce}: {wallet.describe(tx, tx.sender)}; fee {tx.fee}; "
            + (
                f"possible up to block {tx.expires} (chain at {client.height})"
                if tx.expires
                else "never expires"
            )
            + f"; id {tx.txid.hex()}"
        )
        if e.state == "waiting" and tx.kind == CLAIM:
            print(
                "  ITS SECRET IS OUT: if no 'claim' is running for it, run the same claim again "
                "now, and leave it running"
            )
    _not_outdated(client, args)
    return waiting


def cmd_bump(args):
    sender = _sender(args)

    def look(tx, client):
        _still_fits(args, tx, client)
        if tx.kind == CLAIM:
            found = _nodes(args).entry(client, escrow_key(tx.action[1]))
            return None if found is None else _claim_most(_nodes(args), client, sender, found)[0]

    entry, known = sender.replace(
        args.number,
        look=look,
        fee=args.fee,
        allow_high_fee=args.allow_high_fee,
        expires_in=args.expires_in,
    )
    (_traded if entry.tx.kind in TRADES else _await)(args, entry, known)


def cmd_cancel(args):
    print(
        "offering a payment of nothing to nobody with the same number. If a miner takes it first, "
        "the original can never be mined; if not, the original stands."
    )
    _await(
        args,
        *_sender(args).replace(
            args.number,
            cancel=True,
            fee=args.fee,
            allow_high_fee=args.allow_high_fee,
            expires_in=args.expires_in,
        ),
    )
