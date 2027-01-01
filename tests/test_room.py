"""What a block may leave behind in every node for ever (docs/history/stage23-plan.md)."""

import unittest
from dataclasses import replace

from hashchain.chain import (
    CLAIM,
    DEPOSIT,
    ISSUE,
    LOCK,
    TRANSFER,
    ZERO_HASH,
    Chain,
    Invalid,
    Params,
    Tx,
    apply_tx,
)
from hashchain.encoding import H
from hashchain.node import Node
from hashchain.state import State, token_balance_key, token_key
from hashchain.networks import ENTRY_COST, MAX_NEW, MIN_NEW_ACCOUNT, cli_params
from tests.helpers import Clock, key
from tests.test_chain import extend
from tests.test_stage9_rules import HASHLOCK, SECRET

P = Params(name="room", difficulty_bits=4, min_new_account=1000, entry_cost=10_000, max_new=4)
GOLD = b"\7" * 32
NOBODY = [bytes([9, n]) * 16 for n in range(40)]


class Rules(unittest.TestCase):
    def setUp(self):
        self.a, self.b = key("alice"), key("bob")
        self.state = State(
            {
                self.a.addr: (10**7, 0),
                token_key(GOLD): (self.a.addr, 1000, b"gold"),
                token_balance_key(GOLD, self.a.addr): 900,
            }
        )

    def apply(self, tx, state=None, height=5, params=P):
        state = self.state.copy() if state is None else state
        apply_tx(state, tx, params, check_sig=False, height=height, later=[])
        return state

    def pay(self, outputs, action=(), fee=1):
        return Tx(P.chain_id, 1, self.a.pub, 0, fee, tuple(outputs), b"", tuple(action))

    def test_an_account_costs_what_any_entry_does(self):
        before = 10**7
        after = self.apply(self.pay([(NOBODY[0], 1000), (NOBODY[1], 2000), (NOBODY[0], 5)]))
        self.assertEqual(after[self.a.addr][0], before - 3005 - 1 - 2 * 10_000)
        self.assertEqual(after[NOBODY[0]], (1005, 0))
        again = Tx(P.chain_id, 1, self.a.pub, 1, 1, ((NOBODY[0], 7),))
        # once
        self.assertEqual(self.apply(again, after.copy())[self.a.addr][0], after[self.a.addr][0] - 8)
        poor = State({self.a.addr: (11_000, 0)})
        with self.assertRaisesRegex(Invalid, "storage cost"):
            self.apply(self.pay([(NOBODY[0], 1000)]), poor)
        self.apply(self.pay([(NOBODY[0], 1000)], fee=0), poor)

    def test_one_payment_opens_four(self):
        self.apply(self.pay([(to, 1000) for to in NOBODY[:4]] * 8))  # 32 outputs, to four
        with self.assertRaisesRegex(Invalid, "more new accounts"):
            self.apply(self.pay([(to, 1000) for to in NOBODY[:5]]))
        for to in NOBODY[:28]:
            self.state[to] = (1, 0)
        self.apply(self.pay([(to, 1000) for to in NOBODY[:32]]))  # 28 that are there, and four more

    def test_nobody_else_can_spoil_a_gift_of_tokens(self):
        """A limit on new entries could be tripped by those who are to get
        them (they empty theirs), or by whoever sends the giver one token."""
        gift = self.pay([(to, 100) for to in NOBODY[:4]], (TRANSFER, GOLD))
        for held in range(5):
            for own in (400, 900):
                state = self.state.copy()
                state[token_balance_key(GOLD, self.a.addr)] = own
                for to in NOBODY[:held]:
                    state[token_balance_key(GOLD, to)] = 1
                self.apply(gift, state)
        five = self.pay([(to, 100) for to in NOBODY[:5]], (TRANSFER, GOLD))
        for to in NOBODY[:5]:
            self.state[token_balance_key(GOLD, to)] = 1
        with self.assertRaisesRegex(Invalid, "more others"):
            self.apply(five)  # whether or not they hold some
        self.apply(self.pay([(to, 100) for to in NOBODY[:4] + [self.a.addr]], (TRANSFER, GOLD)))

    def test_no_kind_adds_more(self):
        """All that one transaction of any other kind can add is two."""
        lock = (LOCK, ZERO_HASH, 11_000, NOBODY[0], HASHLOCK, 50)
        for action, most in (
            ((ISSUE, b"x", 5), 2),
            (lock, 1),
            ((DEPOSIT, GOLD, 10**5, 500, 1), 2),
            ((LOCK, GOLD, 5, NOBODY[0], HASHLOCK, 50), 1),
        ):
            after = self.apply(self.pay([], action))
            self.assertEqual(len(after) - len(self.state), most, action[0])

    def test_whoever_coin_is_locked_for_can_claim_it(self):
        with self.assertRaisesRegex(Invalid, "too small"):
            self.apply(self.pay([], (LOCK, ZERO_HASH, 10_999, self.b.addr, HASHLOCK, 50)))
        for amount, fee in ((11_000, 0), (20_000, 9000)):
            lock = self.pay([], (LOCK, ZERO_HASH, amount, self.b.addr, HASHLOCK, 50))
            state = self.apply(lock)
            claim = Tx(
                P.chain_id, 1, self.b.pub, 0, fee, (), b"", (CLAIM, H(b"escrow", lock.txid), SECRET)
            )
            self.assertEqual(self.apply(claim, state.copy())[self.b.addr], (1000, 1))
            with self.assertRaisesRegex(Invalid, "too small"):
                self.apply(replace(claim, fee=fee + 1), state.copy())

    def test_the_command_line_s_networks_have_all_of_it(self):
        p = cli_params("x", 20, 10)
        self.assertEqual(
            (p.entry_cost, p.min_new_account, p.max_new), (ENTRY_COST, MIN_NEW_ACCOUNT, MAX_NEW)
        )
        self.assertNotEqual(p.chain_id, replace(p, max_new=0).chain_id)
        for bad in (-1, 33):
            with self.assertRaises(ValueError):
                replace(p, max_new=bad)


class TheAttack(unittest.TestCase):
    """O59: a block full of payments, each to 32 whom nobody has heard of."""

    def fill(self, params, each):
        """A miner's own block, as full as may be: entries added, coin gone."""
        a, chain = key("alice"), Chain(params, Clock())
        extend(chain, a.addr)
        coin = lambda: sum(v[0] for k, v in chain.state().items() if len(k) == 32)
        entries, before = len(chain.state()), coin()
        fresh = iter(range(10**6))
        txs = [
            a.pay_many(
                [(H(b"x", next(fresh).to_bytes(8, "big")), 1000) for _ in range(each)], n, 0, params
            )
            for n in range(8)
        ]
        block = extend(chain, a.addr, txs)
        return len(block.txs), len(chain.state()) - entries, before + params.reward - coin()

    def test_what_it_did_and_does(self):
        self.assertEqual(self.fill(replace(P, entry_cost=0, max_new=0), 32), (8, 256, 0))
        self.assertEqual(self.fill(P, 4), (8, 32, 320_000))
        self.assertEqual(self.fill(P, 5)[0], 0)  # no block takes them


class AtANode(unittest.TestCase):
    def test_what_it_takes_stays_payable(self):
        """Whatever those who are to get tokens do meanwhile."""
        a, b = key("alice"), key("bob")
        n = Node(P, clock=Clock())
        self.addCleanup(n.stop)
        n.start()  # (one that is not running does not mine)
        n.mine_one(a.addr)
        n.submit_tx(a.act((ISSUE, b"gold", 1000), 0, params=P))
        gold = H(b"token", n.pool.payments()[0].txid)
        n.mine_one(a.addr)
        with self.assertRaisesRegex(Invalid, "more others"):
            n.submit_tx(
                a.act((TRANSFER, gold), 1, params=P, outputs=[(to, 1) for to in NOBODY[:5]])
            )
        n.submit_tx(a.act((TRANSFER, gold), 1, params=P, outputs=[(to, 1) for to in NOBODY[:4]]))
        n.mine_one(a.addr)
        self.assertEqual(n.chain.state()[token_balance_key(gold, NOBODY[3])], 1)


if __name__ == "__main__":
    unittest.main()
