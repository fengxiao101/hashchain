"""Coin under two keys and a waiting time: the vaults' commands."""

import sys

from .. import people, vaults, wallet
from ..chain import ASK, MULTI_SUITE, PAY, RESCUE, VAULT, ZERO_HASH, address, parse_policy
from ..encoding import H
from ..light import steady
from ..networks import ENTRY_COST, MIN_NEW_ACCOUNT
from ..node import Node
from ..pool import raise_by
from ..wallet import Stop, need_vouched
from .common import (
    _await,
    _how_sure,
    _look_at_typed,
    _nodes,
    _not_outdated,
    _on_this,
    _own,
    _params,
    _policy,
    _sender,
    _submit,
    _view,
    format_address,
)
from .drafts import _draft, _multi_fee_floor
from .swaps import _claim_burn


def _act(args, action: tuple, **more):
    """Send it with a key; or, for a shared account, write the draft."""
    if hasattr(args, "policy"):
        return _draft(args, (), lambda height: action, **more), None
    return _submit(args, action=action, **more)


def _vault(args) -> tuple:
    """(chain, nodes, the vault), or Stop."""
    client, nodes = _view(args)(), _nodes(args)
    found = vaults.look(nodes, client, args.vault)
    if found is None:
        raise Stop(
            "error: no such vault at the chain tip (never made, not mined yet, or emptied: "
            "'history' with the address of its owner or rescuer shows which)"
        )
    return client, nodes, found


def _done(args, entry, known) -> None:
    if known is not None:
        _await(args, entry, known)


def cmd_vault_new(args):
    blocks = args.delay or max(1, vaults.DAY // args.spacing)
    me = (
        address(MULTI_SUITE, _policy(args.policy))
        if hasattr(args, "policy")
        else _sender(args).address
    )
    if args.rescue == me:
        raise Stop(
            "error: the rescue key must be another one than the key that asks, or a thief has "
            "both. Make one with 'wallet-new', put it on paper with 'backup', and keep it away "
            "from this machine. Nothing was sent."
        )
    least = MIN_NEW_ACCOUNT + ENTRY_COST + wallet.CLAIM_ROOM
    if not args.token and args.amount < least:
        raise Stop(
            f"error: a vault should hold at least {least} coin: a new rescue key pays its fee, and "
            "for its account, out of what it rescues. Nothing was sent."
        )
    client = _view(args)()
    need_vouched(client, "filling a vault")
    if args.token:
        holds = _nodes(args).account(client, args.rescue)[0]
        if holds < ENTRY_COST + wallet.CLAIM_ROOM:
            raise Stop(
                "error: a rescue of tokens is paid for in coin, and the rescue key's address "
                f"holds {holds}. Send it {ENTRY_COST + wallet.CLAIM_ROOM - holds} first, and leave "
                "that there. More is better: a thief can keep a rescue out by paying miners more "
                "than it can. Nothing was sent."
            )
        print(
            "NOTE: a rescue of tokens is paid for in coin that the rescue key's address holds: "
            f"{ENTRY_COST + wallet.CLAIM_ROOM} for EACH vault of tokens it is to rescue. It holds "
            f"{holds}"
        )
    has = _nodes(args).account(client, me)[0] - (0 if args.token else args.amount) - ENTRY_COST
    if 0 <= has < wallet.CLAIM_ROOM:
        print(
            f"NOTE: this leaves some {has} coin outside. To ask for anything, and to have it paid, "
            "costs an ordinary fee each time, and that is paid from outside the vault"
        )
    print(f"filling it costs {ENTRY_COST} coin besides the fee, once")
    if blocks < 60:
        print(
            f"NOTE: {blocks} blocks are few: whoever has much of the mining power can ask and be "
            "paid in blocks they show only afterwards, before anybody sees it. A day is the usual "
            "waiting time"
        )
    if blocks * args.spacing < 6 * 3600:
        print(
            f"NOTE: {vaults.about(blocks, args.spacing)} is all the time you will have to see that "
            "somebody else asks, and to fetch the rescue key"
        )
    print(
        f"{people.who(args.rescue)} will be able to take ALL of it at any moment. That must be a "
        "key of YOURS"
    )
    entry, known = _act(args, (VAULT, args.token or ZERO_HASH, args.amount, args.rescue, blocks))
    tx = getattr(entry, "tx", entry)
    print("vault id:", H(b"vault", tx.txid).hex())
    print(
        "write that id down beside the rescue key: 'vault-rescue' needs both (should it be lost: "
        f"'history' with either address and --since {max(1, client.height)} finds it)"
    )
    print(
        "now have it watched: 'vault-watch' with that id. A vault that nobody watches only makes "
        "a thief wait"
    )
    _done(args, entry, known)


def cmd_vault(args):
    """Read a vault by proof."""
    client, _, v = _vault(args)
    print(f"by proof; this rests on {_how_sure(client)}")
    print(f"holds {vaults.amount(v.amount, v.asset)}")
    print(f"asks:    {people.who(v.owner)}\nrescues: {people.who(v.rescuer)}")
    print(f"waiting time: {v.delay} blocks, {vaults.about(v.delay, args.spacing)}")
    print(vaults.request(v, wallet.height_by_now(client), args.spacing))
    if v.asked:
        print(
            f"if that is not your doing: {_on_this(args)}vault-rescue RESCUE_KEYFILE "
            f"{args.vault.hex()}"
        )
    _not_outdated(client, args)


def cmd_vault_ask(args):
    client, _, v = _vault(args)
    if args.amount > v.amount:
        raise Stop(f"error: that vault holds {vaults.amount(v.amount, v.asset)}. Nothing was sent.")
    if v.asked and not args.replace:
        raise Stop(
            f"STOPPED: {vaults.request(v, wallet.height_by_now(client), args.spacing)}. A vault "
            "keeps one request, so this would take its place, and the waiting time would begin "
            "again. Say --replace if you mean that. IF THE FIRST IS NOT YOURS, somebody has your "
            f"key: {_on_this(args)}vault-rescue RESCUE_KEYFILE {args.vault.hex()}. Nothing was "
            "sent."
        )
    rest = v.amount - args.amount
    if v.asset == ZERO_HASH and 0 < rest < MIN_NEW_ACCOUNT + ENTRY_COST + wallet.CLAIM_ROOM:
        raise Stop(
            f"error: that would leave {rest} coin in the vault, too little to be rescued. Ask for "
            f"all {v.amount}, or leave at least "
            f"{MIN_NEW_ACCOUNT + ENTRY_COST + wallet.CLAIM_ROOM}. Nothing was sent."
        )
    print(
        f"it can be paid about {v.delay} blocks after this is mined "
        f"({vaults.about(v.delay, args.spacing)}): run '{_on_this(args)}vault-pay' then"
    )
    _done(args, *_act(args, (ASK, args.vault, args.amount, args.to)))


def cmd_vault_unask(args):
    _, _, v = _vault(args)
    if not v.asked:
        raise Stop("nothing is asked of that vault. Nothing was sent.")
    print(
        "NOTE: if you did not ask, somebody has your key and can ask again: then only "
        "'vault-rescue' helps"
    )
    _done(args, *_act(args, (ASK, args.vault, 0, ZERO_HASH)))


def cmd_vault_pay(args):
    client, nodes, v = _vault(args)
    if not v.asked:
        raise Stop(
            "error: nothing is asked of that vault: 'vault-ask' comes first. Nothing was sent."
        )
    if wallet.height_by_now(client) + 1 < v.ready:
        raise Stop(
            f"error: too early: {vaults.request(v, wallet.height_by_now(client), args.spacing)}. "
            "Nothing was sent."
        )
    print(f"has it pay {vaults.amount(v.asked, v.asset)} to {people.who(v.to)}")
    _done(
        args,
        *_act(
            args,
            (PAY, args.vault),
            burn=_claim_burn(nodes, client, _params(args), v.asset, v.to),
            income=v.asked if v.asset == ZERO_HASH and v.to == v.owner else 0,
        ),
    )


def cmd_vault_rescue(args):
    """Everything to the rescue key's own address, now."""
    client, nodes, v = _vault(args)
    if not client.vouched and not args.force:
        raise Stop(
            "STOPPED: nobody this wallet has reason to believe shows this chain, so the vault may "
            "not be what it seems. Name a node of yours with --trust-node, or two nodes run by "
            "different people, each with --node. IF THERE IS NO TIME for that, say --force: a "
            "rescue shows no secret and can pay nobody but the rescue key. It then offers an "
            "ordinary fee, unless you give one with --fee and --allow-high-fee. Nothing was sent."
        )
    coin, action, params = v.asset == ZERO_HASH, (RESCUE, args.vault), _params(args)
    account, burn = nodes.account(client, v.rescuer), _claim_burn(
        nodes, client, params, v.asset, v.rescuer
    )
    most = (
        account[0]
        + (v.amount if coin else 0)
        - burn
        - (MIN_NEW_ACCOUNT if account == (0, 0) else 0)
    )
    # blocks before the one that can pay the other
    left = v.ready - wallet.height_by_now(client) - 1 if v.asked else wallet.NEAR + 1
    shared = hasattr(args, "policy")
    sender = None if shared else _sender(args)
    if (address(MULTI_SUITE, _policy(args.policy)) if shared else sender.address) != v.rescuer:
        raise Stop(
            "error: this is not that vault's rescue key. It is the key of "
            f"{format_address(v.rescuer)}. Nothing was sent."
        )
    print(f"takes {vaults.amount(v.amount, v.asset)} to {people.who(v.rescuer)}")
    if burn:
        print(f"besides the fee it costs {burn} coin, once: to open an entry for the rescue key")
    if v.asked and left <= wallet.NEAR:
        print(
            "HURRY: what is asked of it can be paid "
            + ("NOW" if left <= 0 else f"in {left} block{'s' * (left > 1)}")
            + ". Whichever pays miners more is taken first"
        )

    def fee_at(size, usual, least, before=0):
        # (the amount may be made up, and a share of it would be all there is)
        if not client.vouched:
            return max(least, min(usual, most))
        fee = wallet.rescue_fee(v.amount, v.asset, usual, size, least, left, before, most)
        if fee > usual:
            print(
                f"offers a fee of {fee} (an ordinary payment would pay {usual}; --fee sets "
                "another): whoever wants it kept out has to outbid it"
            )
        elif fee < usual:
            print(
                f"offers a fee of {fee}, half of what is in it, though it may take {usual} to be "
                "mined soon. To offer more: --fee"
            )
        return fee

    if shared:
        tx, _ = _act(args, action, income=v.amount if coin else 0, burn=burn, fee_at=fee_at)
        if tx.fee > wallet.HIGH_FEE_FACTOR * max(1, _multi_fee_floor(tx, parse_policy(tx.pubkey))):
            print("that fee is meant: whoever signs has to say --allow-high-fee")
        return
    size, least = sender.size_of((), action), 0
    least = -(-size * Node.MIN_FEE_RATE // 1000)
    waiting = sender.on_its_way(action, account[1])
    before = waiting.tx.fee if waiting else 0
    fee = (
        args.fee
        if args.fee is not None
        else fee_at(size, sender.fee_for((), action, None, True), least, before)
    )
    entry, known = _send_rescue(args, client, sender, action, waiting, least, fee, v, burn)
    _watch_rescue(args, client, nodes, v, entry, known)
    print(
        "whoever has the other key can still take what its own address holds, and ask for what is "
        "in its OTHER VAULTS, if there are any. Rescue those too ('history "
        f"{format_address(v.owner)}' lists them, with --since to look further back), then empty "
        "the address with 'send KEYFILE NEW_ADDRESS all', and use that key no more"
    )


def _send_rescue(args, client, sender, action, waiting, least: int, fee: int, v, burn: int):
    """Returns (entry, blocks known at sending). One that is on its way is made to pay more."""
    before = waiting.tx.fee if waiting else 0
    entry = known = None
    if (
        waiting
        and (args.fee is not None and fee != before or fee >= before + raise_by(before, least))
        and client.vouched
    ):
        try:
            entry, known = sender.replace(
                waiting.tx.nonce,
                fee=fee,
                allow_high_fee=args.allow_high_fee or args.fee is None,
                expires_in=args.expires_in,
            )
            print(f"it was on its way with a fee of {before}, and now offers {fee}")
        except Stop as stop:
            if args.fee is not None:
                raise
            print(stop)
    elif waiting:
        print(f"it is on its way already, with a fee of {before}. To offer more: --fee")
    if entry is None:
        entry, known = _submit(
            args,
            action=action,
            income=v.amount if v.asset == ZERO_HASH else 0,
            burn=burn,
            fee=fee,
            allow_high_fee=args.allow_high_fee or args.fee is None,
            anybody=args.force,
        )
    return entry, known


def _watch_rescue(args, client, nodes, v, entry, known) -> None:
    if args.wait != 0 and client.vouched:
        # "Sent" is not "rescued", and there may be no second evening to find that out.
        if args.wait is None:
            args.wait = 20 * args.spacing
            print(
                f"watching until it is mined, {args.wait} seconds at the most (--wait 0 to leave "
                "at once)"
            )
        try:
            _await(args, entry, known)
        except Stop as stop:
            if vaults.look(nodes, _view(args)(), args.vault) is None:
                raise Stop(
                    f"{stop} The vault is empty now, so it was rescued or paid: 'history "
                    f"{format_address(v.rescuer)}' shows which"
                ) from None
            raise Stop(
                f"{stop} THE VAULT IS NOT RESCUED YET. Run the same command again: it goes on, and "
                "offers more when time is short"
            ) from None
    else:
        print(
            "accepted by the node, NOT yet mined, so NOT rescued yet. Run the same command again "
            "until it says that the vault is not there"
        )


def _no_guard(why) -> None:
    print(f"\aALARM: this guard CANNOT SEE anything, so nobody stands guard: {why}", flush=True)
    sys.exit(4)


def cmd_vault_watch(args):
    """Stand guard. The exit code tells a script what happened."""

    def alone():
        said = []
        wallet._told.discard(wallet.ALONE)
        wallet.note_if_alone(own, said.append)
        return said[0] if said else None

    try:  # (whatever keeps it from its post, a script that waits for 3 or 4 must hear of it)
        doubtful = _look_at_typed(args)
        # (a guard that does not start guards nothing, and one that looks away from a thief's
        # address nothing either)
        if doubtful:
            print(
                "It stands guard all the same, and calls out if something goes to that address too",
                flush=True,
            )
        view, nodes, own = _view(args), _nodes(args), _own(args)
        guard = vaults.Guard(
            args.vaults, [a for a in args.expect or () if a not in doubtful], args.spacing
        )
        client = view()
        need_vouched(
            client, "standing guard", "It would show you whatever a stranger's node makes up"
        )
        found = [(name, vaults.look(nodes, client, name)) for name in args.vaults]
    except (Stop, OSError, ValueError, KeyError, TypeError) as stop:
        _no_guard(stop)
    for name, v in found:
        if v and v.owner in guard.expected:
            raise Stop(
                "error: --expect with the address of the key that asks would hide a thief who has "
                "that key. Have it paid to an address with another key, or leave --expect out"
            )
        print(
            f"vault {name.hex()}: "
            + (
                f"holds {vaults.amount(v.amount, v.asset)}; "
                f"{vaults.request(v, wallet.height_by_now(client), args.spacing)}"
                if v
                else "not there. If it was made just now, it will be in a block or two"
            ),
            flush=True,
        )
    print(
        "watching. It ends with 3 when somebody asks or something leaves, and with 4 when it "
        "cannot see",
        flush=True,
    )
    code = vaults.watch(
        guard,
        lambda c: view(c, steady() + wallet.ROUND_SECONDS),
        nodes,
        alone,
        steady() + args.time if args.time else float("inf"),
        lambda text: print(text, flush=True),
    )
    if code == 3 and guard.last_seen:
        print(
            f"if that is not your doing, somebody has your key: run {_on_this(args)}vault-rescue "
            "with the rescue key's file and that id NOW"
        )
    sys.exit(code)
