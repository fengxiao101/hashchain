"""The exchange pool."""

from .. import exchange, sig, wallet
from ..chain import (
    DEPOSIT,
    MULTI_SUITE,
    ORDER,
    WITHDRAW,
    Tx,
    address,
    pool_key,
    share_key,
    token_balance_key,
    trade_outcome,
)
from ..wallet import Stop, need_vouched
from .common import (
    _await,
    _how_sure,
    _nodes,
    _not_outdated,
    _or_yes,
    _params,
    _passphrase,
    _policy,
    _submit,
    _view,
)
from .drafts import _draft

POOR_PRICE = 5  # percent worse than the pool's price: not traded without being asked for
MOVED = 3  # percent that a pool's price may have moved of late, before the user is asked
LOOK_BACK = (1, 6, 15, 30, 60)  # blocks ago, at which it is compared
SLIP = 0.5  # percent worse than now that a trade may turn out, if the user names nothing
STALE = 5  # percent less than the price of the day, that a trade made earlier may still take
DRAFT_SLIP = 2.0  # the same for a draft, which others have to sign first


def _pool(args, nodes, client):
    """The pool of `args.token` as of now, by proof."""
    found = nodes.entry(client, pool_key(args.token))
    return None if found is None else exchange.Pool(*found)


def _at_least(expected: int, slip: float) -> int:
    """What to insist on, if the market may move by `slip` percent."""
    return max(1, expected * int(10_000 - 100 * slip) // 10_000)


def _price(pool) -> str:
    return f"{pool.coin / pool.tokens:.6g} coin for one of the token"


def _moved(args, nodes, client, pool, bad) -> None:
    """Stop if the pool's price is not what it was a while ago. Somebody can
    push it just before the user looks, and take it back after they traded:
    what is "expected" then is reckoned from a price that never was one.
    `bad(ratio)`: whether that change, now over then, is one that costs."""
    worst, unknown = None, []
    for ago in LOOK_BACK:
        if client.height - ago < max(1, client.base):
            break
        try:
            then = nodes.entry(client, pool_key(args.token), ago)
        except Stop:
            unknown.append(ago)
            continue
        if then is None:
            print(
                f"NOTE: this pool was opened less than {ago} blocks ago. Its price is what "
                "somebody said, and few have had the time to disagree"
            )
            break
        then = exchange.Pool(*then)
        ratio = pool.coin * then.tokens / (pool.tokens * then.coin)
        change = 100 * max(ratio - 1, 1 / ratio - 1)
        if bad(ratio) and (worst is None or change > worst[0]):
            worst = change, ago, then
    if unknown:
        words = (
            f"no node says what the price was {' and '.join(map(str, unknown))} blocks ago, so it "
            "is not known whether somebody has just pushed it"
        )
        if not args.yes:
            raise Stop(f"error: {words}. Ask another --node, or pass --yes. Nothing was sent.")
        print(f"NOTE: {words}")
    if worst and worst[0] > min(MOVED, args.slip):
        change, ago, then = worst
        words = (
            f"{ago} block{'s' * (ago > 1)} ago the price was {_price(then)}, and now it is "
            f"{_price(pool)}: {change:.1f}% apart. If somebody pushed it, to take it back after "
            "you, that is lost on top of what --slip allows"
        )
        if change > MOVED and not args.yes:
            raise Stop(
                f"error: {words}. Look again in some minutes. If it was your own trade, or you "
                "take that price, "
                + ("say what you take with --least" if hasattr(args, "sell_coin") else "pass --yes")
                + ". Nothing was sent."
            )
        print(f"NOTE: {words}")


def _new_entries(args, nodes, client, me: bytes, keys) -> int:
    """What storing them costs, once: those of `keys` that are not there yet."""
    return _params(args).entry_cost * sum(
        nodes.entry(client, key(args.token, me)) is None for key in keys
    )


def cmd_pool(args):
    client, nodes = _view(args)(), _nodes(args)
    pool = _pool(args, nodes, client)
    if pool is None:
        print("this token has no pool; the first deposit opens one and sets the price")
    else:
        print(f"the pool holds {pool.coin} coin and {pool.tokens} of the token: {_price(pool)}")
        print(f"shares: {pool.shares}, of which {exchange.LOCKED} belong to nobody")
        if args.address:
            shares = nodes.entry(client, share_key(args.token, args.address)) or 0
            print(
                f"held by that address: {shares}, worth {shares * pool.coin // pool.shares} coin "
                f"and {shares * pool.tokens // pool.shares} of the token"
            )
    print("this holds by proof, in", _how_sure(client))
    _not_outdated(client, args)


def _trader(args) -> bytes:
    """Whose trade it is: the key's, or the shared account's."""
    if hasattr(args, "policy"):
        return address(MULTI_SUITE, _policy(args.policy))
    return address(*sig.public_key(args.keyfile, _passphrase(args)))


def cmd_trade(args):
    """Sell coin for a token, or the token for coin, to the token's pool."""
    _traded(args, *_submit(args, action=_order(args)))


def cmd_multisig_trade(args):
    _draft(args, (), lambda height, action=_order(args): action)


def _order(args) -> tuple:
    client, nodes = _view(args)(), _nodes(args)
    need_vouched(client, "trading")
    pool = _pool(args, nodes, client)
    if pool is None:
        raise Stop("error: this token has no pool to trade with. Nothing was sent.")
    sells_coin = args.sell_coin is not None
    amount = args.sell_coin if sells_coin else args.sell_token
    alone = exchange.trade(pool, [exchange.Order(sells_coin, amount, 1)])[1][0]
    if alone is None:
        raise Stop("error: that is too little to get anything for. Nothing was sent.")
    expected = alone[1]
    least = _at_least(expected, args.slip) if args.least is None else args.least
    unit = "of the token" if sells_coin else "coin"
    here, there = (pool.coin, pool.tokens) if sells_coin else (pool.tokens, pool.coin)
    worse = 100 - 100 * expected * here / (amount * there)
    print(
        f"now this would bring {expected} {unit}: {worse:.1f}% less than at the price the pool "
        f"stands at ({_price(pool)}). 0.3% is the pool's fee, the rest is because the pool is not "
        "endless"
    )
    if worse > POOR_PRICE and args.least is None and not args.yes:
        raise Stop(
            "error: that is a poor price: the pool is small for this amount. Trade less at a "
            "time, name the --least you take, or pass --yes. Nothing was sent."
        )
    if args.least is None:
        _moved(
            args,
            nodes,
            client,
            pool,
            (lambda ratio: ratio > 1) if sells_coin else (lambda ratio: ratio < 1),
        )
    if sells_coin:
        storage = _new_entries(args, nodes, client, _trader(args), (token_balance_key,))
        if storage:
            print(
                f"NOTE: this account has none of the token yet. The first costs {storage} coin "
                "more, once, for storage, even if only a small part is traded"
            )
        if storage * 100 > amount * POOR_PRICE and not args.yes:
            raise Stop(
                f"error: that is much for a trade of {amount}. Trade more, or pass --yes. Nothing "
                "was sent."
            )
    print(
        f"it trades only at a price that brings at least {least} for all of it. If that is to be "
        "had for a part, a part is traded; what is not comes back. Everybody in a block trades at "
        "one price"
    )
    if least > expected:
        print(
            "NOTE: that is more than it would bring now, so it trades only if the price moves "
            "your way"
        )
    elif least < expected:
        print(
            "others see an order before it is mined, and can trade just before it and back after "
            f"it. From now on that can cost you no more than what you allow: {expected - least} "
            f"{unit}. A smaller --slip allows less"
        )
    return ORDER, args.token, sells_coin, amount, least


def cmd_pool_deposit(args):
    _traded(args, *_submit(args, action=_deposit(args)))


def cmd_multisig_pool_deposit(args):
    _draft(args, (), lambda height, action=_deposit(args): action)


def _deposit(args) -> tuple:
    client, nodes = _view(args)(), _nodes(args)
    need_vouched(client, "a deposit")
    pool, coin, tokens = _pool(args, nodes, client), args.coin, args.tokens
    if pool is None:
        opened = exchange.opening(coin, tokens)
        if opened is None:
            raise Stop("error: that is too little to open a pool with. Nothing was sent.")
        if not args.open:
            raise Stop(
                "error: this token has no pool. This deposit would open it and SET THE PRICE, at "
                f"{_price(opened)}. If others know a better price, they take the difference from "
                "you at once. Pass --open if you mean it. Nothing was sent."
            )
        expected = opened.shares - exchange.LOCKED
        print(
            f"opening the pool at {_price(opened)}; {exchange.LOCKED} of its shares belong to "
            "nobody, for ever"
        )
    else:
        if args.open:
            raise Stop(
                f"error: this token has a pool already, at {_price(pool)}: there is nothing to "
                "open. If that is a price you would trade at, deposit without --open. Nothing was "
                "sent."
            )
        ratio = pool.coin * tokens / (pool.tokens * coin)
        if not 1 - POOR_PRICE / 100 < ratio < 1 + POOR_PRICE / 100 and not args.yes:
            raise Stop(
                f"error: these two amounts make {coin / tokens:.6g} coin for one of the token, but "
                f"the pool stands at {_price(pool)}. If the pool is wrong, whoever sets it right "
                "takes the difference from those who hold its shares: from you. If it is right, "
                "name amounts that fit it, or pass --yes. Nothing was sent."
            )
        _moved(args, nodes, client, pool, lambda ratio: True)
        got = exchange.deposit(pool, [(coin, tokens, 0)])[1][0]
        if got is None:
            raise Stop("error: that is too little for one share. Nothing was sent.")
        # Only what goes in at this price is offered. With more of one than
        # fits, whoever pushes the price toward that one makes the deposit
        # larger, not smaller, and no least number of shares forbids it.
        expected, coin, tokens = got
        print(
            f"at the price now ({_price(pool)}) {coin} coin and {tokens} of the token go in; no "
            "more than that is offered"
        )
        storage = _new_entries(args, nodes, client, _trader(args), (share_key,))
        if storage:
            print(f"NOTE: the first shares cost {storage} coin more, once, for storage")
    print(
        "a share gains the fees of all trades, and loses against simply holding both if the price "
        "moves away and stays there"
    )
    least = _at_least(expected, args.slip) if args.least is None else args.least
    return DEPOSIT, args.token, coin, tokens, least


def cmd_pool_withdraw(args):
    _traded(args, *_submit(args, action=_withdrawal(args)))


def cmd_multisig_pool_withdraw(args):
    _draft(args, (), lambda height, action=_withdrawal(args): action)


def _withdrawal(args) -> tuple:
    client, nodes = _view(args)(), _nodes(args)
    need_vouched(client, "a withdrawal")
    pool, me = _pool(args, nodes, client), _trader(args)
    held = nodes.entry(client, share_key(args.token, me)) or 0
    shares = held if args.shares is None else args.shares
    if pool is None or not 0 < shares <= held:
        raise Stop(f"error: this account holds {held} shares of that pool. Nothing was sent.")
    worth = shares * pool.coin // pool.shares, shares * pool.tokens // pool.shares
    print(f"{shares} shares are worth {worth[0]} coin and {worth[1]} of the token now")
    leasts = [_at_least(n, args.slip) if n else 0 for n in worth]
    return WITHDRAW, args.token, shares, *leasts


def _traded(args, entry, known) -> None:
    """Wait for it, and then say what it came to: worked out here, from the
    pool as proved in the block before, and the block itself."""
    height = _await(args, entry, known)
    if height is None:
        return
    nodes, tx = _nodes(args), entry.tx
    try:
        client = _view(args)()
        block = nodes.block(_params(args), client.at(height), wallet.ROUND_SECONDS)
        before = nodes.entry(client, pool_key(tx.action[1]), client.height - height + 1)
        ours = next(t for t in block.txs if t.sender == tx.sender and t.nonce == tx.nonce)
        done, coin, tokens, shares = trade_outcome(before, block.txs, ours.txid)
    except (Stop, OSError, ValueError, KeyError, TypeError, StopIteration):
        print("what it came to cannot be looked up just now: see 'verify-balance'")
        return
    if done and tx.kind == ORDER and (coin and tokens):
        sold, back, brought = (
            ("coin", coin, f"{tokens} of the token")
            if tx.action[2]
            else ("of the token", tokens, f"{coin} coin")
        )
        print(
            f"done IN PART, at the price you named: {tx.action[3] - back} {sold} brought "
            f"{brought}. For the rest there was no room at that price: {back} {sold} came back. To "
            f"sell that as well, name {back}, not the whole again"
        )
        return
    got = [
        f"{n} {what}"
        for n, what in ((coin, "coin"), (tokens, "of the token"), (shares, "shares"))
        if n
    ]
    print(
        (
            "done; it brought "
            if done
            else "NO TRADE: the least you named was not to be had. Back came "
        )
        + ", ".join(got)
        + ("" if done else ". To try the same again, pass --again")
    )


def _still_fits(args, tx: Tx, client) -> None:
    """A trade was reckoned from the price when it was signed or drafted.
    Sent now, it is an offer to everybody to take the difference. Not only
    the price of this moment counts: somebody may have pushed it back to
    what it was, for just as long as this takes. (A withdrawal loses nothing
    by a pushed price: the two reserves are worth least at the true one.)"""
    if tx.kind not in (ORDER, DEPOSIT):
        return
    nodes, offer, best, unknown = _nodes(args), tx.action[2:], None, False
    for ago in (0,) + LOOK_BACK:
        if ago and client.height - ago < max(1, client.base):
            break
        try:
            found = nodes.entry(client, pool_key(tx.action[1]), ago)
        except Stop:
            unknown = True
            continue
        if found is None:
            break
        held = exchange.Pool(*found)
        if tx.kind == ORDER:
            got = exchange.trade(held, [exchange.Order(*offer[:2], 1)])[1][0]
            best = max(best or (0, 0), (got[1] if got else 0, ago))
            continue
        got = exchange.deposit(held, [(*offer[:2], 0)])[1][0]
        best = max(best or (0, 0), (got[0] if got else 0, ago))
        ratio = held.coin * offer[1] / (held.tokens * offer[0])
        if not 1 - POOR_PRICE / 100 < ratio < 1 + POOR_PRICE / 100:
            _or_yes(
                args,
                f"it offers {offer[0]} coin and {offer[1]} of the token, which does not fit the "
                f"pool's price {_when(ago)}, {_price(held)}: others can make more of one go in "
                "than you mean",
            )
            break
    if unknown:
        _or_yes(
            args,
            "no node says what the price was a while ago, so it is not known whether somebody has "
            "just pushed it",
        )
    if best and offer[2] * 100 < best[0] * (100 - STALE):
        unit = "shares" if tx.kind == DEPOSIT else "of the token" if offer[0] else "coin"
        _or_yes(
            args,
            f"{_when(best[1])} it would have brought {best[0]} {unit}, but it takes as little as "
            f"{offer[2]}, {100 - 100 * offer[2] / best[0]:.1f}% less: the price has moved since it "
            "was made, or that much was allowed then. Others can take that difference",
        )


def _when(ago: int) -> str:
    return f"{ago} block{'s' * (ago > 1)} ago" if ago else "now"
