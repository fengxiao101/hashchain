"""Trades with pools, as rules of the chain: random blocks in which people
trade, deposit, withdraw, pay and lock at once.

- Every coin and every token is somewhere: held, in an escrow, in a pool, or
  burned for storage. Never more, never less.
- The order of the block makes no difference to anybody.
- Nobody gets less than they named; who gets nothing gets all of it back.
- One share is never worth less than before.
"""

import hashlib
import random
import unittest
from collections import Counter
from fractions import Fraction

from hashchain.chain import (
    DEPOSIT,
    ISSUE,
    LOCK,
    ORDER,
    TRANSFER,
    WITHDRAW,
    ZERO_HASH,
    Chain,
    Invalid,
    Params,
    State,
    Tx,
    address,
    apply_tx,
    decode_value,
    mine,
    settle_trades,
    state_root,
    verify_entry_proof,
)
from hashchain.encoding import H, U64_MAX, DecodeError
from hashchain.exchange import LOCKED
from hashchain.pool import Pool
from hashchain.state import pool_key, share_key, token_balance_key, token_key
from tests.helpers import Clock
from tests.test_always import fast_signatures, signed

COST = 50
P = Params(
    name="trades", difficulty_bits=4, entry_cost=COST, min_new_account=10, max_txs=64, reward=0
)
PEOPLE = range(1, 7)
ADDR = {w: address(1, w.to_bytes(32, "big")) for w in PEOPLE}
GOLD, IRON = bytes([1]) * 32, bytes([2]) * 32


def start(rng, pools=True):
    state = State()
    for w in PEOPLE:
        state[ADDR[w]] = (rng.randrange(10**4, 10**7), 0)
    for token in (GOLD, IRON):
        state[token_key(token)] = (ADDR[1], 0, b"x")
        for w in PEOPLE:
            if rng.random() < 0.7:
                state[token_balance_key(token, ADDR[w])] = rng.randrange(1, 10**6)
    return state


def holdings(state):
    """How much there is of each, wherever it lies."""
    total, entries = Counter(), 0
    for key, value in state.items():
        entries += len(key) != 32
        if len(key) == 32:
            total["coin"] += value[0]
        elif key[0] == 2:
            total[key[1:33]] += value
        elif key[0] == 3:
            total["coin" if value[0] == ZERO_HASH else value[0]] += value[1]
        elif key[0] == 4:
            total["coin"] += value[0]
            total[key[1:]] += value[1]
            total["shares", key[1:]] += value[2] - LOCKED
        elif key[0] == 5:
            total["shares", key[1:33]] -= value
    return total, entries


def act(who, number, action, outputs=(), fee=0):
    return signed(P, who, number, fee, outputs, action)


class Trades(unittest.TestCase):
    def setUp(self):
        fast_signatures(self)

    def play(self, state, txs, height=5):
        """A block's transactions on a copy. (state, those that were valid, results)"""
        state, later, valid = state.copy(), [], []
        for tx in txs:
            try:
                apply_tx(state, tx, P, height=height, later=later)
                valid.append(tx)
            except Invalid:
                pass
        return state, valid, list(zip(later, settle_trades(state, later, P)))

    def some(self, rng, state, who, number):
        token, kind = rng.choice((GOLD, GOLD, IRON)), rng.random()
        coin, tokens = state.get(ADDR[who])[0], state.get(token_balance_key(token, ADDR[who])) or 0
        size = lambda n: max(1, int(n * rng.choice((0.001, 0.05, 0.3, 1))))
        outputs = ()
        if kind < 0.45:
            side = rng.random() < 0.5
            amount, pool = size(coin if side else tokens), state.get(pool_key(token)) or (1, 1, 1)
            here, there = pool[:2] if side else (pool[1], pool[0])
            action = (
                ORDER,
                token,
                side,
                amount,
                max(1, int(amount * there // (here + amount) * rng.choice((0, 0.9, 0.99, 1.1)))),
            )
        elif kind < 0.65:
            action = (DEPOSIT, token, size(coin), size(tokens), rng.choice((0, 1, 5000)))
        elif kind < 0.8:
            shares = state.get(share_key(token, ADDR[who])) or 0
            action = (WITHDRAW, token, size(shares), rng.choice((0, 0, 10**5)), 0)
        elif kind < 0.9:
            action, outputs = (TRANSFER, token), [(ADDR[rng.choice(PEOPLE)], size(tokens))]
        elif kind < 0.95:
            action = (
                LOCK,
                rng.choice((ZERO_HASH, token)),
                size(tokens),
                ADDR[rng.choice(PEOPLE)],
                bytes(32),
                10**6,
            )
        else:
            action, outputs = (), [(ADDR[rng.choice(PEOPLE)], size(coin))]
        return act(who, number, action, outputs, fee=0)

    def test_random_blocks(self):
        done = Counter()
        for seed in range(150):
            rng = random.Random(seed)
            state = start(rng)
            for _ in range(12):
                counts, txs = {w: state[ADDR[w]][1] for w in PEOPLE}, []
                for _ in range(rng.randrange(1, 25)):
                    who = rng.choice(PEOPLE)
                    tx = self.some(rng, state, who, counts[who])
                    if self.play(state, txs + [tx])[1] == txs + [tx]:
                        counts[who] += 1
                        txs.append(tx)
                before, entries = holdings(state)
                after, valid, results = self.play(state, txs)
                self.assertEqual(valid, txs)
                now, entries_now = holdings(after)
                burned = before["coin"] - now["coin"]
                # Storage: paid for exactly what was made, and gone entries
                # give nothing back; so at least what the count grew by.
                self.assertGreaterEqual(burned, COST * max(0, entries_now - entries))
                self.assertEqual(burned % COST, 0)
                for token in (GOLD, IRON):
                    self.assertEqual(now[token], before[token])
                    self.assertEqual(now["shares", token], 0)
                    old, new = state.get(pool_key(token)), after.get(pool_key(token))
                    if old:
                        self.assertGreaterEqual(
                            Fraction(new[0] * new[1], new[2] ** 2),
                            Fraction(old[0] * old[1], old[2] ** 2),
                        )
                for trade, (did, coin, tokens, shares) in results:
                    done[trade.kind, did] += 1
                    offer = trade.offer
                    if trade.kind == ORDER:
                        side, amount, least = offer
                        got, back = (tokens, coin) if side else (coin, tokens)
                        self.assertTrue(
                            back < amount and got * amount >= least * (amount - back)
                            if did
                            else (got, back) == (0, amount)
                        )
                        done["in part"] += bool(did and back)
                    elif trade.kind == WITHDRAW:
                        self.assertTrue(
                            coin >= offer[1] and tokens >= offer[2] if did else shares == offer[0]
                        )
                    else:
                        self.assertTrue(shares >= offer[2] if did else (coin, tokens) == offer[:2])
                # Any other order that keeps each person's own.
                if all(
                    state.get(pool_key(t.action[1]))
                    for t in txs
                    if t.kind in (ORDER, DEPOSIT, WITHDRAW)
                ):
                    for _ in range(3):
                        turns = [t.sender for t in txs]
                        rng.shuffle(turns)
                        queues = {w: iter([t for t in txs if t.sender == w]) for w in turns}
                        other = [next(queues[w]) for w in turns]
                        moved, valid, _ = self.play(state, other)
                        if len(valid) == len(other):  # (one may have lived on what another paid it)
                            self.assertEqual(self.but_burned(moved), self.but_burned(after))
                            done["moved"] += 1
                state = after
        self.assertGreater(
            min(done[k, d] for k in (ORDER, DEPOSIT, WITHDRAW) for d in (True, False)), 40, done
        )
        self.assertGreater(done["moved"], 500, done)

    def but_burned(self, state):
        """All but coin accounts: who pays for a storage entry can depend on
        whether a transfer to them came before."""
        return {
            k: v if len(k) != 32 else (v[0] // (COST * 100), v[1]) for k, v in state.items()
        } and {k: v for k, v in state.items() if len(k) != 32}

    def test_the_chain_takes_them(self):
        """Mined, proved to a light client, and undone again."""
        p = Params(name="trades2", difficulty_bits=4, entry_cost=COST, reward=10**9)
        chain, clock = None, Clock()
        chain = Chain(p, clock)
        me, other = 1, 2
        for who in (me, other, me):
            chain.add_block(mine(chain.build_block(ADDR[who]), 0, 10**7))

        def block(*txs):
            built = chain.build_block(bytes([9]) * 32, txs)
            self.assertEqual(len(built.txs), len(txs))
            chain.add_block(mine(built, 0, 10**7))

        issue = signed(p, me, 0, 0, (), (ISSUE, b"gold", 10**9))
        token = H(b"token", issue.txid)
        block(issue)
        self.assertEqual(
            chain.build_block(
                ADDR[3], [signed(p, other, 0, 0, (), (ORDER, token, True, 5, 1))]
            ).txs,
            (),
        )
        # Opened and traded with in one block, by two people.
        block(
            signed(p, me, 1, 5, (), (DEPOSIT, token, 10**8, 10**8, 1)),
            signed(p, other, 0, 0, (), (ORDER, token, True, 10**6, 980_000)),
        )
        state = chain.state()
        got = state[token_balance_key(token, ADDR[other])]
        self.assertTrue(980_000 <= got < 997_000, got)
        self.assertEqual(state[ADDR[other]][0], 10**9 - 10**6 - COST)
        self.assertEqual(state[pool_key(token)], (10**8 + 10**6, 10**8 - got, 10**8))
        for key in (pool_key(token), share_key(token, ADDR[me]), share_key(token, ADDR[other])):
            proof = state.prove(key)
            shown = verify_entry_proof(state_root(state), key, proof)
            self.assertEqual(shown and decode_value(key, shown), state.get(key))
        # A limit that is not met: mined, fee paid, all else given back.
        block(signed(p, other, 1, 7, (), (ORDER, token, True, 10**6, 10**6)))
        self.assertEqual(chain.state()[ADDR[other]], (10**9 - 10**6 - COST - 7, 2))
        block(signed(p, me, 2, 0, (), (WITHDRAW, token, 10**8 - LOCKED, 0, 0)))
        self.assertIsNone(chain.state().get(share_key(token, ADDR[me])))
        self.assertGreater(min(chain.state()[pool_key(token)]), 0)

    def test_what_is_refused(self):
        state = start(random.Random(1))
        state[ADDR[1]], state[token_balance_key(GOLD, ADDR[1])] = (10**6, 0), 10**6
        state.pop(token_balance_key(GOLD, ADDR[2]))
        opened, _, _ = self.play(state, [act(1, 0, (DEPOSIT, GOLD, 10**5, 10**5, 0))])
        self.assertEqual(opened[pool_key(GOLD)], (10**5, 10**5, 10**5))
        for before, who, action in (
            (state, 1, (ORDER, GOLD, True, 5, 1)),  # no pool
            (state, 1, (WITHDRAW, GOLD, 5, 0, 0)),
            (state, 1, (DEPOSIT, GOLD, 1000, 1000, 0)),  # too little to open one
            (state, 1, (DEPOSIT, GOLD, 10**5, 10**5, 10**5 - 999)),  # fewer shares than named
            (state, 1, (DEPOSIT, bytes(32), 10**5, 10**5, 0)),  # coin with itself
            (state, 1, (DEPOSIT, bytes([9]) * 32, 10**5, 10**5, 0)),  # no such token
            (opened, 1, (ORDER, GOLD, True, 0, 1)),
            (opened, 1, (ORDER, GOLD, True, 1, 0)),
            (opened, 1, (ORDER, GOLD, 1, 5, 1)),
            (opened, 1, (ORDER, GOLD, True, -5, 1)),
            (opened, 1, (ORDER, GOLD, True, 10**7, 1)),
            (opened, 1, (ORDER, GOLD, False, 10**7, 1)),
            (opened, 1, (ORDER, GOLD, True, U64_MAX + 1, 1)),
            (opened, 1, (WITHDRAW, GOLD, 10**5, 0, 0)),
            (opened, 1, (WITHDRAW, GOLD, 0, 0, 0)),
            (opened, 2, (WITHDRAW, GOLD, 1, 0, 0)),
            (opened, 2, (DEPOSIT, GOLD, 5, 1, 0)),
            (opened, 1, (DEPOSIT, GOLD, 5, 0, 0)),
            (opened, 1, (DEPOSIT, GOLD, 0, 5, 0)),
        ):
            with self.subTest(action):
                copy = before.copy()
                tx = Tx(
                    P.chain_id, 1, who.to_bytes(32, "big"), before[ADDR[who]][1], 0, (), b"", action
                )
                with self.assertRaises(Invalid):
                    apply_tx(copy, tx, P, check_sig=False, height=5, later=[])
                self.assertEqual(copy.root(), before.root())
        with self.assertRaisesRegex(Invalid, "needs a block"):
            apply_tx(opened, act(1, 1, (ORDER, GOLD, True, 5, 1)), P, height=5)
        # The storage cost is there to be paid, or the order is not taken.
        opened[ADDR[2]] = (100 + COST - 1, 0)
        with self.assertRaisesRegex(Invalid, "insufficient balance"):
            apply_tx(opened.copy(), act(2, 0, (ORDER, GOLD, True, 100, 1)), P, height=5, later=[])

    def test_nothing_is_built_on_what_a_trade_may_bring(self):
        """In the queue: somebody else may open the pool first, and an order
        may bring nothing. What waits behind must be payable all the same."""
        state = start(random.Random(1))
        state[ADDR[1]], state[token_balance_key(GOLD, ADDR[1])] = (10**6, 0), 10**6
        pool = Pool(P, 0)
        pool.add(act(1, 0, (DEPOSIT, GOLD, 10**5, 10**5, 0)), state, 5)
        with self.assertRaisesRegex(Invalid, "insufficient shares"):
            pool.add(act(1, 1, (WITHDRAW, GOLD, 1, 0, 0)), state, 5)
        pool.add(act(1, 1, (ORDER, GOLD, True, 9 * 10**5 - 1000, 1)), state, 5)
        with self.assertRaisesRegex(Invalid, "insufficient token balance"):
            pool.add(act(1, 2, (TRANSFER, GOLD), [(ADDR[2], 9 * 10**5 + 1)]), state, 5)
        pool.check(state, 5)

    def test_encoding(self):
        for action in (
            (ORDER, GOLD, True, 5, U64_MAX),
            (ORDER, GOLD, False, 1, 1),
            (DEPOSIT, GOLD, 1, 2, 3),
            (WITHDRAW, GOLD, 3, 2, 1),
        ):
            tx = act(1, 0, action)
            self.assertEqual(Tx.decode(tx.encode()), tx)
            raw = bytearray(tx.encode())
            if action[0] == ORDER:
                raw[len(tx.body()) - 17] = 2
                with self.assertRaises(DecodeError):
                    Tx.decode(bytes(raw))
        with self.assertRaises(DecodeError):
            decode_value(pool_key(GOLD), bytes(23))


if __name__ == "__main__":
    unittest.main()
