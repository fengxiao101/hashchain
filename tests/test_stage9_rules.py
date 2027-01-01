"""Rules added in stage 9: payments that expire, claims and refunds that pay
for themselves, the rules version in the network id, and how a miner chooses.
The attacker's side of each is played here."""

import hashlib
import random
import unittest
from dataclasses import replace
from unittest import mock

from hashchain import chain as chain_module
from hashchain import sig
from hashchain.chain import (
    CLAIM,
    LOCK,
    REFUND,
    ZERO_HASH,
    Chain,
    Invalid,
    Params,
    Tx,
    address,
    apply_tx,
    mine,
)
from hashchain.encoding import H, U64_MAX
from tests.helpers import PARAMS, Clock, extend, key, new_chain

MINER = bytes([7]) * 32
SECRET = bytes(range(32))
HASHLOCK = hashlib.sha256(SECRET).digest()


def coin(state) -> int:
    return sum(v[0] for k, v in state.items() if len(k) == 32) + sum(
        v[1] for k, v in state.items() if len(k) == 33 and k[0] == 3 and v[0] == ZERO_HASH
    )


class Expiry(unittest.TestCase):
    def setUp(self):
        self.a, self.b = key("alice"), key("bob")
        self.chain = new_chain()
        extend(self.chain, self.a.addr)

    def pay(self, expires, nonce=0):
        return self.a.act((), nonce, outputs=[(self.b.addr, 5)], expires=expires)

    def test_mined_up_to_its_last_block_and_never_after(self):
        state = self.chain.state()
        tx = self.pay(expires=10)
        for height in (2, 9, 10):
            apply_tx(state.copy(), tx, PARAMS, height=height)
        for height in (11, 12, 10**9, U64_MAX):
            with self.assertRaisesRegex(Invalid, "expired"):
                apply_tx(state.copy(), tx, PARAMS, height=height)
        with self.assertRaisesRegex(Invalid, "expired"):  # not knowing the height is not a pass
            apply_tx(state.copy(), tx, PARAMS)
        apply_tx(state.copy(), self.pay(expires=0), PARAMS, height=U64_MAX)  # 0: never expires

    def test_expiry_is_signed(self):
        tx = self.pay(expires=1)
        for forged in (0, 2, U64_MAX):
            with self.assertRaisesRegex(Invalid, "bad signature"):
                apply_tx(self.chain.state().copy(), replace(tx, expires=forged), PARAMS, height=2)
        self.assertEqual(Tx.decode(tx.encode()), tx)
        self.assertNotEqual(tx.txid, replace(tx, expires=2).txid)

    def test_miner_cannot_slip_an_expired_payment_into_a_block(self):
        from tests.helpers import forge

        dead = self.pay(expires=1)  # the next block is 2
        self.assertEqual(self.chain.build_block(MINER, [dead]).txs, ())
        with self.assertRaisesRegex(Invalid, "expired"):
            self.chain.add_block(forge(self.chain, [dead], miner=MINER))

    def test_out_of_range(self):
        for bad in (-1, U64_MAX + 1):
            with self.assertRaises((Invalid, ValueError)):
                apply_tx(
                    self.chain.state().copy(), replace(self.pay(0), expires=bad), PARAMS, height=2
                )


class SelfPaying(unittest.TestCase):
    P = Params(name="self", difficulty_bits=4, min_new_account=1000, entry_cost=50)

    def setUp(self):
        self.a, self.new, self.b = key("alice"), key("carol"), key("bob")
        self.chain = Chain(self.P, Clock())
        extend(self.chain, self.a.addr)

    def lock(self, amount, to, nonce=0, fee=1, deadline=50, asset=ZERO_HASH):
        tx = self.a.act(
            (LOCK, asset, amount, to, HASHLOCK, deadline), nonce, fee=fee, params=self.P
        )
        extend(self.chain, MINER, [tx])
        return H(b"escrow", tx.txid)

    def test_newcomer_with_no_coin_claims_what_was_locked_for_them(self):
        escrow = self.lock(5000, self.new.addr)
        self.assertNotIn(self.new.addr, self.chain.state())
        before = coin(self.chain.state())
        claim = self.new.act((CLAIM, escrow, SECRET), 0, fee=300, params=self.P)
        block = extend(self.chain, MINER, [claim])
        self.assertEqual(block.txs, (claim,))
        # (50 for the account's storage)
        self.assertEqual(self.chain.account(self.new.addr), (4650, 1))
        # nothing else made or lost
        self.assertEqual(coin(self.chain.state()), before + self.P.reward - 50)

    def test_newcomer_cannot_spend_more_than_the_escrow_holds_or_open_with_dust(self):
        escrow = self.lock(5000, self.new.addr)
        state = self.chain.state()
        for fee, why in (
            (5001, "insufficient balance"),
            (3951, "too small to open"),
            (5000, "too small"),
        ):
            with self.assertRaisesRegex(Invalid, why):
                apply_tx(
                    state.copy(),
                    self.new.act((CLAIM, escrow, SECRET), 0, fee=fee, params=self.P),
                    self.P,
                    height=3,
                )
        apply_tx(
            state.copy(),
            self.new.act((CLAIM, escrow, SECRET), 0, fee=3950, params=self.P),
            self.P,
            height=3,
        )

    def test_a_stranger_cannot_have_their_fee_paid_from_someone_elses_escrow(self):
        escrow = self.lock(5000, self.b.addr)
        for stranger in (self.new,):  # has no account at all
            with self.assertRaisesRegex(Invalid, "insufficient balance"):
                apply_tx(
                    self.chain.state().copy(),
                    stranger.act((CLAIM, escrow, SECRET), 0, fee=10, params=self.P),
                    self.P,
                    height=3,
                )

    def test_one_who_locked_everything_can_take_it_back(self):
        everything = self.P.reward - 1 - 50  # all but the fee and the storage cost
        escrow = self.lock(everything, self.b.addr, deadline=3)
        self.assertEqual(self.chain.account(self.a.addr), (0, 1))
        extend(self.chain, MINER)  # height 3; refundable from 4
        refund = self.a.act((REFUND, escrow), 1, fee=200, params=self.P)
        extend(self.chain, MINER, [refund])
        self.assertEqual(self.chain.account(self.a.addr), (everything - 200, 2))

    def test_token_escrow_gives_no_coin_for_the_fee(self):
        from hashchain.chain import ISSUE

        issue = self.a.act((ISSUE, b"gold", 100), 0, params=self.P)
        extend(self.chain, MINER, [issue])
        escrow = self.lock(40, self.new.addr, nonce=1, asset=H(b"token", issue.txid))
        with self.assertRaisesRegex(Invalid, "insufficient balance"):
            apply_tx(
                self.chain.state().copy(),
                self.new.act((CLAIM, escrow, SECRET), 0, fee=1, params=self.P),
                self.P,
                height=5,
            )


class NetworkIdentity(unittest.TestCase):
    def test_a_change_of_rules_is_a_change_of_network(self):
        before = PARAMS.chain_id
        with mock.patch.object(chain_module, "RULES_VERSION", chain_module.RULES_VERSION + 1):
            self.assertNotEqual(PARAMS.chain_id, before)


class MinersChoice(unittest.TestCase):
    """Signatures are not what is tested here, so they are waved through."""

    def setUp(self):
        patcher = mock.patch.object(sig, "verify", lambda *a: True)
        patcher.start()
        self.addCleanup(patcher.stop)

    @staticmethod
    def tx(params, who, nonce, fee, outputs=1, expires=0):
        pub = who.to_bytes(32, "big")
        return Tx(
            params.chain_id, 1, pub, nonce, fee, ((MINER, 1),) * outputs, bytes(7856), (), expires
        )

    def funded(self, count, max_txs=8):
        params = Params(name="choice", difficulty_bits=4, max_txs=max_txs)
        chain = Chain(params, Clock())
        for i in range(count):
            extend(chain, address(1, i.to_bytes(32, "big")))
        return params, chain

    def test_one_good_fee_does_not_carry_a_poor_queue_past_better_payers(self):
        """One payment at fee 50 behind fifteen at 9 used to displace
        fifteen others paying 40."""
        p, chain = self.funded(9)
        poor = [self.tx(p, 0, n, 9 if n < 7 else 50) for n in range(8)]
        good = [self.tx(p, who, 0, 40) for who in range(1, 9)]
        block = chain.build_block(MINER, poor + good)
        self.assertEqual({t.fee for t in block.txs}, {40})
        self.assertEqual(len(block.txs), 8)

    def test_a_child_that_pays_enough_does_carry_its_parent(self):
        p, chain = self.funded(9)
        stuck, rescue = self.tx(p, 0, 0, 1), self.tx(p, 0, 1, 200)
        others = [self.tx(p, who, 0, 40) for who in range(1, 9)]
        block = chain.build_block(MINER, [rescue, stuck] + others)
        self.assertIn(stuck, block.txs)
        self.assertIn(rescue, block.txs)

    def test_fee_is_judged_by_size(self):
        """When bytes are what runs out: room for one big or two small."""
        p, chain = self.funded(3)
        big = self.tx(p, 0, 0, 100, outputs=32)
        small = [self.tx(p, 1, 0, 90), self.tx(p, 2, 0, 90)]
        room = len(chain.build_block(MINER, small).encode()) + 8
        self.assertGreater(len(chain.build_block(MINER, [big, small[0]]).encode()), room)
        with mock.patch.object(chain_module, "MAX_BLOCK_BYTES", room):
            self.assertEqual(set(chain.build_block(MINER, [big] + small).txs), set(small))

    def test_small_payments_cannot_crowd_out_the_one_worth_most(self):
        """Tenth review: six small payments with a slightly better rate left
        a miner 5% of what was on offer, and delayed a whole queue."""
        p, chain = self.funded(8, max_txs=6)
        run = [self.tx(p, 0, n, 1 if n < 5 else 50_000) for n in range(6)]
        small = [self.tx(p, who, 0, 8_600) for who in range(1, 7)]
        fees = sum(t.fee for t in chain.build_block(MINER, run + small).txs)
        self.assertEqual(fees, 6 * 8_600)
        run[5] = self.tx(p, 0, 5, 51_590)  # best by rate is still the six small ones
        self.assertEqual(set(chain.build_block(MINER, run + small).txs), set(small))
        big = self.tx(p, 7, 0, 9_000, outputs=32)  # poor rate, but there is room for it anyway
        self.assertIn(big, chain.build_block(MINER, [big] + small[:5]).txs)

    def test_blocks_are_valid_and_not_much_worse_than_simple_strategies(self):
        """Random pools: the block must be valid, in number order per
        sender, and earn at least three quarters of what two simple miners would."""
        rng = random.Random(9)
        p, chain = self.funded(10, max_txs=12)
        for _ in range(60):
            pool = [
                self.tx(p, who, n, rng.choice((0, 1, 5, 30, 200)), rng.choice((1, 1, 8, 32)))
                for who in range(10)
                for n in range(rng.randrange(0, 5))
            ]
            rng.shuffle(pool)
            block = chain.build_block(MINER, pool)
            earned = sum(t.fee for t in block.txs)
            self.assertLessEqual(len(block.txs), 12)
            state = chain.state().copy()
            for t in block.txs:
                apply_tx(state, t, p, height=chain.height + 1)
            by_fee = sorted((t for t in pool if t.nonce == 0), key=lambda t: -t.fee)[:12]
            by_number = sorted(pool, key=lambda t: (t.nonce, -t.fee))[:12]
            for simple in (by_fee, by_number):
                self.assertGreaterEqual(earned * 1.0 + 1e-9, 0.75 * sum(t.fee for t in simple))
        self.assertTrue(mine(block, 0, 10**7))

    def test_dropped_blocks_are_reported_by_a_fork_switch(self):
        chain = new_chain()
        extend(chain, MINER)
        rival = new_chain()
        for _ in range(2):
            extend(rival, bytes([9]) * 32)
        lost = chain.tip
        chain.add_block(rival.blocks[rival.main[1]])
        self.assertEqual(chain.dropped, [])  # a tie changes nothing
        chain.add_block(rival.blocks[rival.main[2]])
        self.assertEqual(chain.dropped, [lost])
        extend(chain, MINER)
        self.assertEqual(chain.dropped, [])


if __name__ == "__main__":
    unittest.main()
