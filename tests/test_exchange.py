"""The arithmetic of the exchange pool. Every small case, and random large
ones, against a slow version written from the definition alone."""

import itertools
import random
import unittest
from fractions import Fraction

from hashchain import exchange
from hashchain.encoding import U64_MAX
from hashchain.exchange import LOCKED, Order, Pool, deposit, opening, trade, withdraw


def slowly(pool, orders):
    """What the block comes to, from the definition alone and without any
    cleverness. The price is the one that the orders willing to trade at it
    make; or, if there is none, the limit across which it jumps."""
    trades = [o.amount * 997 // 1000 for o in orders]
    left = {i for i, o in enumerate(orders) if trades[i] and o.least > 0}
    limit = {
        i: (
            Fraction(trades[i], orders[i].least)
            if orders[i].sells_coin
            else Fraction(orders[i].least, trades[i])
        )
        for i in left
    }

    def makes(places):
        return Fraction(
            pool.coin + sum(trades[i] for i in places if orders[i].sells_coin),
            pool.tokens + sum(trades[i] for i in places if not orders[i].sells_coin),
        )

    while left:
        for price in sorted({limit[i] for i in left}):
            sure = {
                i for i in left if (limit[i] > price if orders[i].sells_coin else limit[i] < price)
            }
            edge = sorted((trades[i], i) for i in left if limit[i] == price)
            willing = sure | {i for _, i in edge}
            if makes(willing) == price:
                return price, willing, None
            # Between the edge's buyers alone, and its sellers alone.
            most = makes(sure | {i for _, i in edge if orders[i].sells_coin})
            fewest = makes(sure | {i for _, i in edge if not orders[i].sells_coin})
            if fewest <= price <= most:
                break
        else:  # on nobody's limit
            marks = sorted({limit[i] for i in left})
            for low, high in zip([0] + marks, marks + [float("inf")]):
                sure = {
                    i
                    for i in left
                    if (limit[i] >= high if orders[i].sells_coin else limit[i] <= low)
                }
                if low < makes(sure) < high:
                    return makes(sure), sure, None
            raise AssertionError("no price at all")
        return price, sure, edge
    return None, set(), None


class Exchange(unittest.TestCase):
    def look(self, pool, orders, fine=True):
        """`fine`: no pool so small that whole units decide who trades."""
        after, got = trade(pool, orders)
        filled = [i for i, g in enumerate(got) if g is not None]
        why = (pool, orders, got)
        self.assertGreater(min(after), 0, why)
        self.assertGreaterEqual(after.coin * after.tokens, pool.coin * pool.tokens, why)
        for order, g in zip(orders, got):  # never a worse price than named
            self.assertTrue(
                g is None
                or 0 < g[0] <= order.amount
                and g[1] * order.amount >= order.least * g[0]
                and g[1] > 0,
                why,
            )
        in_part = [i for i in filled if got[i][0] < orders[i].amount]
        self.assertLessEqual(len(in_part), 1, why)
        # Nothing comes from nowhere.
        self.assertEqual(
            after.coin,
            pool.coin + sum((g[0] if o.sells_coin else -g[1]) for o, g in zip(orders, got) if g),
            why,
        )
        self.assertEqual(
            after.tokens,
            pool.tokens + sum((-g[1] if o.sells_coin else g[0]) for o, g in zip(orders, got) if g),
            why,
        )
        # The price is the one the slow version finds, and all get that one.
        price, sure, edge = slowly(pool, [orders[i] for i in filled])
        for n, i in enumerate(filled):
            brings = orders[i].amount * 997 // 1000
            if i not in in_part:
                self.assertEqual(
                    got[i][1], int(brings / price if orders[i].sells_coin else brings * price), why
                )
        self.assertEqual(bool(in_part), edge is not None, why)
        if not fine:
            return after, got
        # Whoever is left out did not offer a better price than the block's...
        for i, (order, g) in enumerate(zip(orders, got)):
            brings = order.amount * 997 // 1000
            if g is None and price is not None and brings:
                limit = (
                    Fraction(brings, order.least)
                    if order.sells_coin
                    else Fraction(order.least, brings)
                )
                better = limit > price if order.sells_coin else limit < price
                if better:  # ...or whole units do not allow it a part
                    self.assertEqual(self.alone_in_part(pool, orders, filled, i), None, why)
        # ...and might as well not have been there: each, some, and all.
        idle = [i for i, g in enumerate(got) if g is None]
        for gone in [idle] + [[i] for i in idle]:
            rest = [i for i in range(len(orders)) if i not in gone]
            self.assertEqual(
                trade(pool, [orders[i] for i in rest]), (after, [got[i] for i in rest]), (gone, why)
            )
        return after, got

    def alone_in_part(self, pool, orders, filled, i):
        """What `i` gets if only those who trade are there besides."""
        both = sorted(filled + [i])
        return trade(pool, [orders[n] for n in both])[1][both.index(i)]

    def test_every_small_case(self):
        amounts, leasts = (1, 2, 5, 9), (1, 2, 4)
        every = [Order(side, a, m) for side in (True, False) for a in amounts for m in leasts]
        for pool in (Pool(1, 1, 1), Pool(3, 7, 5), Pool(10, 10, 10)):
            for count in (1, 2, 3):
                for orders in itertools.combinations_with_replacement(every, count):
                    self.look(pool, list(orders), fine=False)

    def test_random_blocks(self):
        rng, filled, left_out = random.Random(5), 0, 0
        for _ in range(4000):
            size = 10 ** rng.uniform(1, 19)
            pool = Pool(
                rng.randint(1, int(size)), rng.randint(1, int(10 ** rng.uniform(1, 19))), 10**6
            )
            orders = []
            for _ in range(rng.randrange(1, 14)):
                side = rng.random() < 0.5
                here, there = (pool.coin, pool.tokens) if side else (pool.tokens, pool.coin)
                amount = max(1, int(here * 10 ** rng.uniform(-4, 1)))
                fair = amount * there // (here + rng.choice((0, 1, 3)) * amount)
                orders.append(
                    Order(
                        side, amount, max(1, int(fair * rng.choice((0.2, 0.9, 0.99, 1, 1.01, 1.3))))
                    )
                )
                if rng.random() < 0.2:  # and a decoy, larger, at the same limit or near
                    k, near = rng.randint(2, 60), rng.randint(-3, 3)
                    orders.append(Order(side, amount * k, max(1, orders[-1].least * k + near)))
            _, got = self.look(pool, orders, fine=min(pool.coin, pool.tokens) > 10**6)
            filled, left_out = filled + sum(g is not None for g in got), left_out + got.count(None)
        self.assertGreater(min(filled, left_out), 5000)

    def test_the_place_in_the_block_changes_nothing(self):
        rng = random.Random(6)
        for _ in range(500):
            pool = Pool(rng.randint(10, 10**6), rng.randint(10, 10**6), 10**4)
            orders = [
                Order(rng.random() < 0.5, rng.randint(1, 10**6), rng.randint(1, 10**6))
                for _ in range(6)
            ]
            after, got = trade(pool, orders)
            if len(set(orders)) < 6:
                continue
            for _ in range(5):
                turn = rng.sample(range(6), 6)
                self.assertEqual(
                    trade(pool, [orders[i] for i in turn]), (after, [got[i] for i in turn])
                )

    def test_a_large_decoy_keeps_nobody_out(self):
        """Somebody sends a far larger order with the victim's very limit, or
        a little better or worse. When all that stood on the edge were left
        out together, the victim did not trade and the decoy got all of it
        back: anybody could keep anybody out for one fee."""
        pool, victim = Pool(10**9, 10**9, 10**9), Order(True, 10**6, 986_045)
        for more in (0, 1, -1, 5000, -5000):
            for size in (1, 7, 40, 4000):
                decoy = Order(True, size * 10**6, size * (986_045 + more))
                after, got = self.look(pool, [decoy, victim])
                moved = got[0][0] if got[0] else 0
                self.assertTrue(got[1] or moved > 10**6, (more, size, got))
                if more == 0 and size > 1:
                    self.assertEqual(got[1] and got[1][0], 10**6, (size, got))
        # One unit of the token is worth much, and there is room for one.
        got = trade(
            Pool(10**7, 10, 10**4), [Order(True, 48 * 10**6, 40), Order(True, 1_200_000, 1)]
        )[1]
        self.assertTrue(got[1], got)

    def test_a_miner_cannot_sandwich(self):
        """The attack that costs users of such exchanges the most: buy before
        them and sell after them. In one block it only loses."""
        pool = Pool(10**9, 10**9, 10**9)
        for victim in (10**6, 10**7, 10**8):
            for size in (10**5, 10**7, 10**9):
                _, ((_, bought), _) = trade(pool, [Order(True, size, 1), Order(True, victim, 1)])
                _, got = trade(
                    pool, [Order(True, size, 1), Order(True, victim, 1), Order(False, bought, 1)]
                )
                self.assertLess(got[2][1] if got[2] else 0, size)

    def test_shares(self):
        rng = random.Random(7)
        for _ in range(3000):
            pool = Pool(
                rng.randint(1, 10 ** rng.randint(1, 18)),
                rng.randint(1, 10 ** rng.randint(1, 18)),
                rng.randint(LOCKED + 1, 10 ** rng.randint(4, 18)),
            )
            spare, wishes = pool.shares - LOCKED, []
            for _ in range(rng.randrange(1, 5)):
                wish = rng.randint(1, max(1, spare))
                spare -= wish
                if spare >= 0:
                    wishes.append((wish, 0, 0))
            low, _ = withdraw(pool, wishes)
            self.assertGreaterEqual(low.shares, LOCKED)
            worth = lambda p: Fraction(p.coin * p.tokens, p.shares**2)
            self.assertGreaterEqual(low.coin * pool.shares, pool.coin * low.shares)
            self.assertGreaterEqual(low.tokens * pool.shares, pool.tokens * low.shares)
            self.assertGreaterEqual(min(low), 1)  # never emptied of either
            offers = [
                (rng.randint(1, 10**15), rng.randint(1, 10**15), rng.randint(0, 100))
                for _ in range(3)
            ]
            high, got = deposit(low, offers)
            self.assertGreaterEqual(worth(high), worth(low))
            for (coin, tokens, least), g in zip(offers, got):
                if g is not None:
                    made, taken_coin, taken_tokens = g
                    self.assertTrue(
                        made >= max(1, least) and taken_coin <= coin and taken_tokens <= tokens
                    )
                    back, out = withdraw(high, [(made, 0, 0)])  # in and out again gains nothing
                    # (But for what the others' rounding left: one of each, at most, from each.)
                    self.assertTrue(
                        out[0] is None
                        or out[0][0] <= taken_coin + 2
                        and out[0][1] <= taken_tokens + 2
                    )
                    alone, ((made, *taken),) = deposit(low, [(coin, tokens, least)])
                    out = withdraw(alone, [(made, 0, 0)])[1][0]
                    self.assertTrue(out is None or out[0] <= taken[0] and out[1] <= taken[1])

    def test_opening(self):
        self.assertIsNone(opening(1000, 1000))
        self.assertEqual(opening(1001, 1001), Pool(1001, 1001, 1001))
        self.assertLessEqual(opening(U64_MAX, U64_MAX).shares, U64_MAX)

    def test_the_most_a_block_can_hold(self):
        """Every order left out in a turn of its own: the slowest there is."""
        import time

        orders = [Order(i % 2 == 0, 10**12 + i, 10**12 - 7 * i) for i in range(640)]
        coarse = [Order(True, 10**9 + i * 10**6, 1 + i % 3) for i in range(640)]
        for pool, some in (
            (Pool(10**6, 10**6, 10**6), orders),
            (Pool(10**9, 2, 10**4), coarse),
            (Pool(3, 2, 10**4), coarse + orders[:300]),
        ):
            begun = time.process_time()
            trade(pool, some)
            self.assertLess(time.process_time() - begun, 3)


if __name__ == "__main__":
    unittest.main()
