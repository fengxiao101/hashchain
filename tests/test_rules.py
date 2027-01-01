"""Difficulty, supply, batch payments, size limits and bounded memory."""

import unittest
from dataclasses import replace

from hashchain import chain as chain_module
from hashchain.chain import (
    MAX_BLOCK_BYTES,
    MAX_OUTPUTS,
    MAX_TARGET,
    Block,
    Chain,
    Invalid,
    Params,
    Tx,
    mine,
    state_root,
    work_of,
)
from hashchain.encoding import DecodeError, U64_MAX
from tests.helpers import PARAMS, extend, forge, key, new_chain, side_block

MINER = bytes([7]) * 32
OTHER = bytes([8]) * 32


class SetClock:
    def __init__(self):
        self.now = 1_000_000

    def __call__(self):
        return self.now


def grow(chain, clock, blocks, spacing, miner=MINER):
    for _ in range(blocks):
        clock.now += spacing
        assert chain.add_block(mine(chain.build_block(miner), 0, 10**8))


class DifficultyTests(unittest.TestCase):
    def chain(self, bits=8):
        clock = SetClock()
        params = Params(name="retarget", difficulty_bits=bits, block_seconds=10, retarget_window=4)
        return Chain(params, clock), clock

    def test_fast_blocks_make_mining_harder(self):
        chain, clock = self.chain()
        grow(chain, clock, 30, spacing=1)
        self.assertLess(chain.next_target(chain.tip), chain.params.initial_target // 8)

    def test_slow_blocks_make_mining_easier_up_to_the_cap(self):
        chain, clock = self.chain()
        grow(chain, clock, 12, spacing=100)
        self.assertGreater(chain.next_target(chain.tip), chain.params.initial_target * 4)
        grow(chain, clock, 40, spacing=10_000)
        self.assertLessEqual(chain.next_target(chain.tip), MAX_TARGET)

    def test_on_schedule_blocks_leave_difficulty_alone(self):
        chain, clock = self.chain()
        grow(chain, clock, 20, spacing=10)
        self.assertEqual(chain.next_target(chain.tip), chain.params.initial_target)

    def test_miner_cannot_choose_an_easier_target(self):
        chain, clock = self.chain()
        grow(chain, clock, 10, spacing=1)
        clock.now += 1
        honest = chain.build_block(MINER)
        easy = mine(Block(replace(honest.header, target=chain.params.initial_target)), 0, 10**8)
        with self.assertRaisesRegex(Invalid, "wrong difficulty target"):
            chain.add_block(easy)
        absurd = Block(replace(honest.header, target=MAX_TARGET + 1))
        with self.assertRaisesRegex(Invalid, "proof-of-work"):
            chain.add_block(absurd)
        zero = Block(replace(honest.header, target=0))
        with self.assertRaisesRegex(Invalid, "proof-of-work"):
            chain.add_block(zero)

    def test_one_lying_timestamp_moves_difficulty_at_most_twofold(self):
        chain, clock = self.chain()
        grow(chain, clock, 10, spacing=10)
        before = chain.next_target(chain.tip)
        clock.now += 10
        honest = chain.build_block(MINER)
        liar = mine(Block(replace(honest.header, timestamp=clock.now + 100)), 0, 10**8)
        chain.add_block(liar)
        self.assertLessEqual(chain.next_target(chain.tip), before * 2)

    def test_more_work_beats_more_blocks(self):
        """A short chain of hard blocks outweighs a longer chain of easy ones."""
        chain, clock = self.chain()
        grow(chain, clock, 6, spacing=10)
        fork_point = chain.tip
        grow(chain, clock, 3, spacing=10_000)  # easy branch: targets relax
        easy_tip, easy_work = chain.tip, chain.total_work
        cursor, added = fork_point, 0
        while chain.tip == easy_tip:  # hard branch: 1 second apart
            parent = chain.blocks[cursor].header
            state = dict(chain.state(cursor))
            state[OTHER] = (state.get(OTHER, (0, 0))[0] + chain.params.reward, 0)
            header = replace(
                parent,
                height=parent.height + 1,
                prev=cursor,
                timestamp=parent.timestamp + 1,
                target=chain.next_target(cursor),
                state_root=state_root(state),
                miner=OTHER,
                nonce=0,
            )
            block = mine(Block(header), 0, 10**8)
            chain.add_block(block)
            cursor, added = block.hash, added + 1
            self.assertLess(added, 200)
        self.assertEqual(chain.tip, cursor)
        self.assertGreater(chain.total_work, easy_work)
        self.assertEqual(work_of(chain.params.initial_target), 2**8)


class SupplyTests(unittest.TestCase):
    def test_reward_halves_and_supply_is_capped(self):
        params = Params(name="halving", difficulty_bits=4, reward=1000, halving_interval=3)
        self.assertEqual(
            [params.reward_at(h) for h in (1, 2, 3, 5, 6, 9, 30, 10**6)],
            [1000, 1000, 500, 500, 250, 125, 0, 0],
        )
        chain = new_chain(params)
        for _ in range(40):
            extend(chain, MINER)
        supply = sum(balance for balance, _ in chain.state().values())
        self.assertEqual(supply, sum(params.reward_at(h) for h in range(1, 41)))
        self.assertLess(supply, 2 * 1000 * 3)

    def test_miner_cannot_claim_the_old_reward_after_a_halving(self):
        params = Params(name="halving2", difficulty_bits=4, reward=1000, halving_interval=2)
        chain = new_chain(params)
        extend(chain, MINER)
        state = dict(chain.state())
        state[MINER] = (state[MINER][0] + 1000, 0)  # height 2 pays only 500
        with self.assertRaisesRegex(Invalid, "state root mismatch"):
            chain.add_block(forge(chain, miner=MINER, state_root=state_root(state)))


class BatchPaymentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.a, cls.b = key("alice"), key("bob")

    def funded(self):
        chain = new_chain()
        extend(chain, self.a.addr)
        return chain

    def test_one_signature_pays_many(self):
        chain = self.funded()
        outputs = [(bytes([100 + i]) * 32, 10 + i) for i in range(1, MAX_OUTPUTS + 1)]
        tx = self.a.pay_many(outputs, nonce=0, fee=7)
        extend(chain, MINER, [tx])
        for to, amount in outputs:
            self.assertEqual(chain.account(to), (amount, 0))
        paid = sum(amount for _, amount in outputs)
        self.assertEqual(chain.account(self.a.addr), (PARAMS.reward - paid - 7, 1))
        self.assertEqual(Tx.decode(tx.encode()), tx)
        self.assertLess(len(tx.encode()) / MAX_OUTPUTS, 300)  # bytes per payment

    def test_repeated_and_self_outputs_add_up(self):
        chain = self.funded()
        tx = self.a.pay_many([(self.b.addr, 5), (self.b.addr, 6), (self.a.addr, 9)], nonce=0, fee=1)
        extend(chain, MINER, [tx])
        self.assertEqual(chain.account(self.b.addr), (11, 0))
        self.assertEqual(chain.account(self.a.addr), (PARAMS.reward - 12, 1))

    def test_batch_overspend_and_overflow(self):
        chain = self.funded()
        half = PARAMS.reward // 2
        over = self.a.pay_many([(self.b.addr, half), (MINER, half), (OTHER, 1)], nonce=0, fee=0)
        with self.assertRaisesRegex(Invalid, "insufficient balance"):
            chain.add_block(forge(chain, [over]))
        wrap = self.a.pay_many([(self.b.addr, U64_MAX), (self.b.addr, U64_MAX)], nonce=0, fee=0)
        with self.assertRaisesRegex(Invalid, "insufficient balance"):
            chain.add_block(forge(chain, [wrap]))
        zero = self.a.pay_many([(self.b.addr, 5), (MINER, 0)], nonce=0)
        with self.assertRaisesRegex(Invalid, "out of range"):
            chain.add_block(forge(chain, [zero]))

    def test_output_changed_or_added_after_signing(self):
        chain = self.funded()
        tx = self.a.pay_many([(self.b.addr, 5), (MINER, 6)], nonce=0)
        for outputs in (((self.b.addr, 5), (OTHER, 6)), tx.outputs + ((OTHER, 1),), tx.outputs[:1]):
            with self.assertRaisesRegex(Invalid, "bad signature"):
                chain.add_block(forge(chain, [replace(tx, outputs=outputs)]))

    def test_output_count_limits(self):
        body_start = self.a.pay(self.b.addr, 5, nonce=0).encode()
        count_at = 1 + 32 + 1 + 32 + 8 + 8 + 8
        for count in (MAX_OUTPUTS + 1, 255):
            raw = bytearray(body_start)
            raw[count_at] = count
            with self.assertRaises(DecodeError):
                Tx.decode(bytes(raw))
        chain = self.funded()
        empty = replace(self.a.pay(self.b.addr, 5, nonce=0), outputs=())
        with self.assertRaisesRegex(Invalid, "malformed"):
            chain.add_block(forge(chain, [empty]))


class SizeAndMemoryTests(unittest.TestCase):
    def test_oversized_block_rejected_before_decoding(self):
        with self.assertRaisesRegex(DecodeError, "too large"):
            Block.decode(bytes(MAX_BLOCK_BYTES + 1), 64)

    def test_block_builder_respects_the_byte_limit(self):
        a = key("alice")
        chain = new_chain()
        extend(chain, a.addr)
        txs = [a.pay(MINER, 1, nonce=n) for n in range(3)]
        original = chain_module.MAX_BLOCK_BYTES
        chain_module.MAX_BLOCK_BYTES = 20_000  # room for two signatures
        try:
            block = chain.build_block(MINER, txs)
            self.assertEqual(len(block.txs), 2)
            self.assertLessEqual(len(block.encode()), 20_000)
            too_big = forge(chain, txs)
            with self.assertRaisesRegex(Invalid, "block too large"):
                chain.add_block(too_big)
        finally:
            chain_module.MAX_BLOCK_BYTES = original

    def test_old_snapshots_thin_out(self):
        """Kept for good, one every 256 blocks, they would have taken about
        200 GB in a year of full blocks with 50,000 accounts."""
        import random
        from unittest import mock

        with (
            mock.patch.object(chain_module, "STATE_CACHE", 2),
            mock.patch.object(chain_module, "STATE_CHECKPOINT", 2),
        ):
            now = [1_000_000]
            chain, seen = Chain(PARAMS, lambda: now[0]), []
            for _ in range(600):
                now[0] += PARAMS.block_seconds
                extend(chain, OTHER)
                seen.append(len(chain._pinned))
            self.assertLess(max(seen), 22)  # not 300
            heights = sorted(chain.headers[h].height for h in chain._pinned)
            for below, above in zip(heights, heights[1:]):  # and none is far to replay from
                self.assertLessEqual(above - below, max(2, (chain.height - below) // 2 + 2))
            for h in random.Random(4).sample(chain.main[1:], 40):
                self.assertEqual(chain.state(h).root(), chain.headers[h].state_root)
            self.assertLess(len(chain._pinned), 22)  # looking back does not fill it again

    def test_old_balances_are_rebuilt_exactly_after_leaving_memory(self):
        """Forget all but two snapshots, then fork from deep history."""
        a = key("alice")
        original = chain_module.STATE_CACHE, chain_module.STATE_CHECKPOINT
        chain_module.STATE_CACHE, chain_module.STATE_CHECKPOINT = 2, 5
        try:
            chain = new_chain()
            extend(chain, a.addr)
            extend(chain, MINER, [a.pay(OTHER, 77, nonce=0)])
            old = chain.tip
            expected_old = dict(chain.state(old))
            for _ in range(12):
                extend(chain, MINER)
            self.assertLessEqual(len(chain._recent), 2)
            self.assertNotIn(old, chain._recent)
            self.assertEqual(chain.state(old), expected_old)
            self.assertEqual(state_root(chain.state(old)), chain.blocks[old].header.state_root)
            for h in chain.main[1:]:
                self.assertEqual(state_root(chain.state(h)), chain.blocks[h].header.state_root)
            tip = chain.tip
            self.assertTrue(chain.add_block(side_block(chain, old, OTHER)))  # deep side branch
            self.assertEqual(chain.tip, tip)
            self.assertEqual(chain.account(OTHER), (77, 0))
        finally:
            chain_module.STATE_CACHE, chain_module.STATE_CHECKPOINT = original


if __name__ == "__main__":
    unittest.main()
