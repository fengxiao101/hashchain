"""Commands that only look."""

import contextlib

from .. import history, people, wallet
from ..chain import ON_VAULTS, VAULT, ZERO_HASH, Invalid, token_balance_key
from ..encoding import HASH_LEN
from ..light import OUTDATED, steady
from ..notary import EVERY
from ..wallet import Stop, safe as _safe
from .common import (
    _go_by,
    _how_sure,
    _named,
    _nodes,
    _not_outdated,
    _not_the_one,
    _params,
    _view,
    format_address,
)


def cmd_anchor(args):
    """A block to hold other chains against, for a new node or wallet."""
    client = _view(args)()
    wallet.need_vouched(client, "an anchor", "None was made. Name your own node with --trust-node.")
    height = client.height - args.confirmations
    if height < 1:
        raise Stop(
            f"error: the chain has {client.height} blocks, and an anchor should be "
            f"{args.confirmations} deep"
        )
    print(f"--anchor {height}:{client.hash_at(height).hex()}")
    print(
        f"This is block {height}, {args.confirmations} deep, of the chain that {client.vouched} "
        "shows. Whoever says that once to their node and their wallet will follow no chain "
        "without it, however much work is in that one. It helps only if they get it from somebody "
        "they trust, and by a way on which nobody can change it"
    )
    print(
        f"They need the network too, in every command: {_named(args)}"
        + (
            f", and your {len(client.params.notaries[0])} notaries, {client.params.notaries[1]} "
            "needed"
            if client.params.notaries
            else ""
        )
    )


def _other_network(args, status: dict) -> None:
    """Say so if the node that answers is of another network than was named."""
    if status.get("chain_id") not in (None, _params(args).chain_id.hex()):
        print(
            f"WARNING: that node is of another network, '{_safe(str(status.get('name')))}', than "
            f"this command names: {_named(args)}. What was said here about anchors and notaries "
            "does not hold for it"
        )


def cmd_status(args):
    status = _nodes(args).ask("/status")
    for key, value in status.items():
        print(f"{_safe(key)}: {_safe(value)}")
    _other_network(args, status)


def cmd_notaries(args):
    """Who of them signs, and what came of it."""
    client = _view(args)()
    signers = client.signers
    if signers is None:
        raise Stop("you have named no notaries for this network. See --notary")
    here = max(client.height, client.likely_height)
    print(
        f"{signers.needed} of these {len(signers.who)} are enough. The chain has {client.height} "
        "blocks" + (f", and should be at about {here} by now" if here > client.height + 6 else "")
    )
    away = 0
    for who in sorted(signers.who):
        last = max((s.target[0] for s in signers.votes[who].values()), default=None)
        if who in signers.later:
            print(
                f"  {format_address(who)}: signed block {signers.later[who].target[0]} by LATER "
                "RULES than this software knows"
                + (
                    "   <- HAS SIGNED TWO HISTORIES: agree on somebody else"
                    if who in signers.foul
                    else ""
                )
            )
            away += 1
            continue
        late = last is None or here - last > 6 * EVERY
        away += late
        print(
            f"  {format_address(who)}: "
            + ("no signature of late" if last is None else f"last signed block {last}")
            + ("   <- away, or what they sign does not get here" if late else "")
            + (
                "   <- HAS SIGNED TWO HISTORIES: agree on somebody else"
                if who in signers.foul
                else ""
            )
        )
    for what, named in (("agreed on", signers.agreed), ("final", signers.signed)):
        print(f"newest block {what}: " + (f"{named[0]}, {named[1].hex()}" if named else "none"))
    last = client.final
    if client.height - last > 6 * EVERY:
        print(
            f"nothing has become final for {client.height - last} blocks (some 16 to 26 are usual)"
        )
    spare = len(signers.who) - signers.needed - away
    print(
        "too few of them sign: nothing becomes final, and work decides"
        if spare < 0
        else (
            "if one more is away, nothing becomes final any more"
            if spare == 0
            else f"{spare} more may be away"
        )
    )
    if away:
        print(
            "(a node can keep signatures back, but it cannot make any. Ask another one too, with "
            "--node. Or the others have agreed on another set: ask them for its mark)"
        )
    print(f"the mark of this set: {signers.circle.hex()[:16]}")


def cmd_balance(args):
    reply = _nodes(args).ask(f"/account/{args.address.hex()}")
    with contextlib.suppress(Stop):
        status = _nodes(args).ask("/status")
        _other_network(args, status)
        if status.get("anchor_error"):
            print(f"NOTE: {_safe(str(status['anchor_error']))}")
    print(
        f"balance: {_safe(reply.get('balance'))}  nonce: {_safe(reply.get('nonce'))}  pending: "
        f"{_safe(reply.get('pending'))}  (the node's word; use verify-balance to check)"
    )


MARK = "   <- NOT VOUCHED FOR, see above"


def cmd_verify_balance(args):
    """Check a balance without believing any node: headers and a proof only."""
    client, nodes = _view(args)(), _nodes(args)
    header = client.confirmed(args.confirmations)

    def held(deep):
        if args.token:
            return nodes.entry(client, token_balance_key(args.token, args.address), deep) or 0, None
        return nodes.account(client, args.address, deep)

    amount, nonce = held(args.confirmations)
    result = f"token balance: {amount}" if args.token else f"balance: {amount}  nonce: {nonce}"
    if args.confirmations:
        try:
            newest = held(0)[0]
        except (Stop, OSError):  # the answer asked for stands without it
            result += "\nwhat the newest block says could not be checked"
        else:
            if newest != amount:
                result += (
                    f"\nin the newest block it is {newest}: the difference is less than "
                    f"{args.confirmations} "
                    f"blocks deep and could still be undone. 'history' shows what it was"
                )
    if client.params.notaries and header.height > client.final:
        try:
            result += (
                "\n"
                f"NOT FINAL: your notaries have signed up to block {client.final}, and there it "
                f"was {held(client.height - client.final)[0]}"
                if client.final
                else "\nNOT FINAL: your notaries have made no block final yet"
            )
        except (Stop, OSError, Invalid):
            result += f"\nNOT FINAL: your notaries have signed up to block {client.final}"
    print(
        f"by proof, as of height {header.height} "
        f"({'final' if header.height <= client.final else f'{args.confirmations} confirmations'}); "
        f"newest block is {client.age} seconds old"
    )
    print(f"this rests on {_how_sure(client)}")
    print(
        result
        if client.vouched
        else result.replace("\n", MARK + "\n", 1) + (MARK if "\n" not in result else "")
    )
    _not_outdated(client, args)
    if _not_the_one(client):
        _go_by(client, args)


SHALLOW = 6  # blocks: anything less deep may still be undone (see docs/guide.md, "Known limits")


def cmd_history(args):
    """Who paid an address and what it paid, out of whole blocks."""
    client, nodes, params = _view(args)(), _nodes(args), _params(args)
    top = client.height if args.to is None else min(args.to, client.height)
    low = max(1, top - args.blocks + 1 if args.since is None else args.since)
    if low > top:
        raise Stop(
            f"error: there is no block {low} yet; the chain is at {client.height}"
            if low > client.height
            else f"error: --since {low} is above --to {top}"
        )
    search = wallet.Search(nodes, params, client, args.address)
    search.end = steady() + args.time

    def block_of(header):
        with contextlib.suppress(Stop):
            return nodes.block(params, header, max(0.0, search.end - steady()))

    headers, height = {}, top  # from the newest down: each names the one before it
    try:
        while height >= low:
            headers[height] = search._header(
                height, headers[height + 1].prev if height + 1 in headers else None
            )
            height -= 1
    except Stop:
        raise Stop(
            f"error: no node would show the headers below block {height + 1}. Try again, or ask "
            "for less with --since"
        ) from None
    events, missing = history.read(headers.__getitem__, block_of, params, args.address, low, top)
    print(f"blocks {low} to {top}, by {_how_sure(client)}")
    unsure, paid = 0, sorted(
        {
            e.other
            for e in events
            if e.other and e.what in ("out", "locked", "given", "refunded", "asked", "vault-out")
        }
    )
    for e in events:
        if e.what in ("claim?", "vault?") and e.other != args.address:
            unsure += 1
            continue
        deep = client.height - e.height + 1
        unit = (
            "(coin or a token: these blocks do not say)"
            if e.asset is None
            else "coin" if e.asset == ZERO_HASH else f"of token {e.asset.hex()}"
        )
        other = e.other and people.who(e.other, args.address, *paid)
        text = {
            "mined": f"MINED     {e.amount} coin",
            "in": f"RECEIVED  {e.amount} {unit} from {other}",
            "out": f"paid      {e.amount} {unit} to {other}",
            "locked": f"locked    {e.amount} {unit} by {other} (not received: it can be claimed or "
            "go back)",
            "claimed": f"RECEIVED  {e.amount} {unit} that {other} had locked",
            "given": f"paid      {e.amount} {unit} to {other}, who claimed what was locked for "
            "them",
            "refunded": f"CAME BACK {e.amount} {unit} that was locked for {other}",
            "lost": f"went back {e.amount} {unit} to {other}, who had locked it for this address",
            "vaulted": f"vault     {e.amount} {unit} put under two keys, the other is {other}",
            "asked": (
                f"asked     {e.amount or 0} {unit} of a vault for {other}"
                if e.amount
                else "asked     nothing of a vault any more"
            ),
            "vault-in": f"RECEIVED  {e.amount} {unit} from a vault of {other}",
            "vault-out": f"paid      {e.amount} {unit} from its vault to {other}",
            "rescued": f"RESCUED   {e.amount} {unit} from the vault of {other}",
            "unpaid": f"rescued   {e.amount} {unit} from its vault, by {other}",
            "vault?": (
                f"{e.tx.kind} a vault that was made before these blocks, or in one that is missing"
                if e.tx
                else ""
            ),
            "claim?": "claim or refund of what was locked before these blocks, or in one that is "
            "missing",
        }.get(e.what) or f"sent      {wallet.describe(e.tx, args.address)}"
        seen_final = e.height <= client.final
        print(
            f"block {e.height}: {text}"
            + (f"; id {e.tx.txid.hex()}" if e.tx else "")
            + (
                f"; {'vault' if e.tx.kind in (VAULT, *ON_VAULTS) else 'escrow'} {e.escrow.hex()}"
                if e.escrow
                else ""
            )
            + (
                "   (final)"
                if seen_final
                else (
                    "   <- NOT FINAL: your notaries have not signed so far"
                    if params.notaries
                    else f"   <- only {deep} deep, may still be undone" if deep < SHALLOW else ""
                )
            )
        )
    if not events:
        print("nothing")
    if events:
        print("(fees, and what it costs to open an account or an entry, are not in this list)")
    if unsure:
        print(
            f"NOTE: {unsure} claims, refunds, or things done with vaults, here are of what was put "
            f"away before block {low}. If any of it was for this address, it is not shown; ask "
            "from further back with --since"
        )
    if any(e.what == "trade" for e in events):
        print(
            "NOTE: a block does not say what a trade brought; 'verify-balance' shows what there "
            "is now"
        )
    if missing:
        raise Stop(
            f"NOT WHOLE: no node showed block {history.ranges(missing)} in time. What is in there "
            "is not known. Ask again, name another --node, or give it longer with --time"
        )
    _go_by(client, args)


def cmd_explore(args):
    """Pages about the chain, for a browser on this machine."""
    from .. import explore

    explorer = explore.Explorer(
        _params(args),
        _nodes(args),
        _view(args),
        _how_sure,
        lambda client: OUTDATED.format(client.newer) if client.newer else None,
    )
    try:
        server = explore.serve(explorer, args.port)
    except OSError as error:
        raise Stop(
            f"error: cannot use port {args.port}: {error.strerror}. Name another with --port"
        ) from None
    print(
        f"open http://127.0.0.1:{server.server_port}/ in a browser on this machine. Ctrl-C ends "
        "it.",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def cmd_token(args):
    reply = _nodes(args).ask(f"/token/{args.token.hex()}")
    name = bytes.fromhex(str(reply.get("name"))).decode("ascii", "replace")
    issuer = bytes.fromhex(str(reply.get("issuer")))
    if len(issuer) != HASH_LEN:
        raise Stop("error: the node's answer makes no sense")
    print(f"name: {name!r}  supply: {_safe(reply.get('supply'))}  issuer: {format_address(issuer)}")
    print("names are not unique; only the id identifies a token")


def cmd_token_balance(args):
    reply = _nodes(args).ask(f"/tokenbalance/{args.token.hex()}/{args.address.hex()}")
    print("token balance:", _safe(reply.get("balance")))
