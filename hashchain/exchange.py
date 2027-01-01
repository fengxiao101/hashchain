"""What one block's trades with one pool come to.

A pool holds coin and one token. This module is the arithmetic and nothing
else: whole numbers in, whole numbers out, no state, no signatures. The
rules are argued in docs/history/stage16-plan.md; what must always hold is tried in
tests/test_exchange.py:

- **One price for all in a block.** What a payment gets does not depend on
  where in the block it stands, so whoever orders the block gains nothing.
- **Never a worse price than named.** Of the orders whose limit is the
  block's very price, one may trade in part; the rest of it comes back.
- **Nobody is kept out but by somebody who really trades.** An order that
  does not trade has no effect on anybody, whoever sent it, whatever its size.
  (In a pool of less than some 100,000 units of both, whole units can be too
  coarse for that: about one block in 300 of a random test. Such a pool is
  worth less than the fees of a few payments.)
- **Every division rounds toward the pool.** What the two reserves multiply
  to, for each share, never falls.
"""

from bisect import bisect_left
from math import isqrt
from typing import NamedTuple

FEE_KEPT = 997  # of each 1,000 offered, this much trades; the rest stays in the pool
FEE_OF = 1000
LOCKED = 1000  # shares that belong to nobody, for ever, so that a pool is never empty


class Pool(NamedTuple):
    coin: int
    tokens: int
    shares: int


class Order(NamedTuple):
    sells_coin: bool  # or else it sells the token
    amount: int
    least: int  # of the other thing, or no trade


def opening(coin: int, tokens: int):
    """The pool that a first deposit makes, or None if it is too small.
    All its shares but LOCKED are the depositor's."""
    shares = isqrt(coin * tokens)
    return Pool(coin, tokens, shares) if shares > LOCKED else None


def _trades(amount: int) -> int:
    return amount * FEE_KEPT // FEE_OF


class _Limit:
    """The highest price a buyer pays, or the lowest a seller takes, as the
    fraction over / under. Compared without dividing: exact."""

    __slots__ = ("over", "under")

    def __init__(self, over: int, under: int):
        self.over, self.under = over, under

    def __lt__(self, other) -> bool:
        return self.over * other.under < other.over * self.under

    def __eq__(self, other) -> bool:
        return self.over * other.under == other.over * self.under


class _Side(NamedTuple):
    """One order, ready to be compared."""

    limit: _Limit
    brings: int  # what of it trades, the fee taken off
    place: int


def _clear(pool: Pool, buyers: list, sellers: list) -> tuple:
    """The block's price; who trades whole at it; and who stands on the very
    edge, with room for some of them or for none.

    At a higher price fewer buyers and more sellers stay, and what they bring
    then makes a lower price. The two meet in one place, and that is the
    price. Whoever would have paid more, or taken less, trades whole; whoever
    not, not at all."""
    limits = []
    for limit in sorted([b.limit for b in buyers] + [s.limit for s in sellers]):
        if not limits or limits[-1] < limit:
            limits.append(limit)
    bought, sold = [0] * (len(limits) + 1), [0] * (len(limits) + 1)
    for b in buyers:
        bought[bisect_left(limits, b.limit)] += b.brings
    for s in sellers:
        sold[bisect_left(limits, s.limit)] += s.brings
    for i in range(len(limits) - 1, -1, -1):
        bought[i] += bought[i + 1]  # by all who pay this limit or more
    for i in range(1, len(limits)):
        sold[i] += sold[i - 1]  # by all who take this limit or less

    def makes(coin, tokens):
        return _Limit(pool.coin + coin, pool.tokens + tokens)

    low, high = 0, len(limits)  # the first limit that is not below the price it makes
    while low < high:
        middle = (low + high) // 2
        if limits[middle] < makes(bought[middle], sold[middle]):
            low = middle + 1
        else:
            high = middle
    under = limits[low - 1] if low else None  # the price is between these two, or on one of them
    over = limits[low] if low < len(limits) else None
    if over is not None and makes(bought[low], sold[low]) == over:
        return (
            over,
            [b for b in buyers if not b.limit < over] + [s for s in sellers if not over < s.limit],
            [],
        )
    whole = ([] if over is None else [b for b in buyers if not b.limit < over]) + (
        [] if under is None else [s for s in sellers if not under < s.limit]
    )
    price, edge = makes(bought[low], sold[low - 1] if low else 0), []
    if under is not None and price < under:
        price, edge = under, [b for b in buyers if b.limit == under]
    elif over is not None and over < price:
        price, edge = over, [s for s in sellers if s.limit == over]
    return price, whole, edge


def _room(pool: Pool, orders: list, price: _Limit, whole: list, coin_side: bool) -> int:
    """How much those on the edge can bring until they have made `price`."""
    coin = pool.coin + sum(w.brings for w in whole if orders[w.place].sells_coin)
    tokens = pool.tokens + sum(w.brings for w in whole if not orders[w.place].sells_coin)
    return (
        tokens * price.over // price.under - coin
        if coin_side
        else coin * price.under // price.over - tokens
    )


def trade(pool: Pool, orders: list) -> tuple:
    """(pool afterwards, what each order comes to: (how much of what it
    offered was used, what it got), or None if it does not trade).

    There may be room for some only of those on the edge. The smallest go
    first, and equal ones as they stand in `orders` (who calls this sorts
    them by something that the block's maker does not choose)."""
    buyers, sellers = [], []
    for place, order in enumerate(orders):
        brings = _trades(order.amount)
        if brings and order.least > 0:
            if order.sells_coin:
                buyers.append(_Side(_Limit(brings, order.least), brings, place))
            else:
                sellers.append(_Side(_Limit(order.least, brings), brings, place))
    while buyers or sellers:
        price, whole, edge = _clear(pool, buyers, sellers)
        got, too_late, in_part = [None] * len(orders), set(), None
        if edge:
            room = _room(pool, orders, price, whole, orders[edge[0].place].sells_coin)
            for e in sorted(edge, key=lambda e: (e.brings, e.place)):
                if in_part is None and e.brings <= room:
                    whole.append(e)
                    room -= e.brings
                elif in_part is None and room and _part(orders[e.place], room):
                    in_part, got[e.place] = e.place, _part(orders[e.place], room)
                else:
                    too_late.add(e.place)
        for w in whole:
            sells_coin = orders[w.place].sells_coin
            got[w.place] = orders[w.place].amount, (
                w.brings * price.under // price.over
                if sells_coin
                else w.brings * price.over // price.under
            )
        coin, tokens = pool.coin, pool.tokens
        for order, g in zip(orders, got):
            if g:
                coin, tokens = (
                    (coin + g[0], tokens - g[1])
                    if order.sells_coin
                    else (coin - g[1], tokens + g[0])
                )
        if not too_late:
            if min(coin, tokens) > 0 and coin * tokens >= pool.coin * pool.tokens:
                return Pool(coin, tokens, pool.shares), got
            too_late.add(in_part)  # the rounding of a part would cost the pool more than its fee
        # There was no room for these, or for less than whole units allow. They
        # do not trade, so it must be as if they had not been there. (Fewer
        # each time, so this ends. With nobody on the edge the price is
        # exactly what the reserves make, and the pool cannot lose.)
        buyers = [b for b in buyers if b.place not in too_late]
        sellers = [s for s in sellers if s.place not in too_late]
    return pool, [None] * len(orders)


def _part(order: Order, room: int):
    """(used, got) for an order that trades in part, at exactly the price it
    named or a little better, or None if whole units do not allow that."""
    brings = _trades(order.amount)
    got = room * order.least // brings
    used = got * order.amount // order.least
    return (used, got) if got and used * order.least >= got * brings else None


def withdraw(pool: Pool, wishes: list) -> tuple:
    """`wishes`: (shares, least coin, least tokens). Returns (pool
    afterwards, what each gets: (coin, tokens), or None if it is less than
    named: the shares then go back). All are reckoned from the same pool.

    THE CALLER must have made sure that nobody offers shares they lack."""
    got, coin, tokens, shares = [], 0, 0, 0
    for wish, least_coin, least_tokens in wishes:
        out = wish * pool.coin // pool.shares, wish * pool.tokens // pool.shares
        if out[0] < least_coin or out[1] < least_tokens or not (out[0] or out[1]):
            got.append(None)
            continue
        got.append(out)
        coin, tokens, shares = coin + out[0], tokens + out[1], shares + wish
    return Pool(pool.coin - coin, pool.tokens - tokens, pool.shares - shares), got


def deposit(pool: Pool, offers: list) -> tuple:
    """`offers`: (coin, tokens, least shares). Returns (pool afterwards, what
    each comes to: (shares, coin taken, tokens taken), or None). As much is
    taken of both as fits what the pool holds; the rest goes back."""
    got, coin, tokens, shares = [], 0, 0, 0
    for offered_coin, offered_tokens, least in offers:
        made = min(
            offered_coin * pool.shares // pool.coin, offered_tokens * pool.shares // pool.tokens
        )
        if made < max(1, least):
            got.append(None)
            continue
        taken = -(-made * pool.coin // pool.shares), -(-made * pool.tokens // pool.shares)
        got.append((made, *taken))
        coin, tokens, shares = coin + taken[0], tokens + taken[1], shares + made
    return Pool(pool.coin + coin, pool.tokens + tokens, pool.shares + shares), got
