"""Stage 2: the ledger. Each test plays an attacker and must lose."""

import unittest
from dataclasses import replace

from hashchain import sig
from hashchain.chain import Block, Invalid, Orphan, Params, Tx, state_root
from hashchain.encoding import DecodeError, H, U64_MAX, merkle_root
from tests.helpers import PARAMS, extend, forge, key, new_chain, side_block

REWARD = PARAMS.reward
MINER = bytes([7]) * 32


class LedgerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.a, cls.b = key("alice"), key("bob")
        cls.pay0 = cls.a.pay(cls.b.addr, 100, nonce=0)      # signed once, reused
        cls.pay1 = cls.a.pay(cls.b.addr, 100, nonce=1)

    def funded(self):
        """A chain where alice has mined one block."""
        chain = new_chain()
        extend(chain, self.a.addr)
        return chain

    def rejects(self, chain, block, reason):
        tip = chain.tip
        with self.assertRaisesRegex(Invalid, reason):
            chain.add_block(block)
        self.assertEqual(chain.tip, tip)
        self.assertNotIn(block.hash, chain.blocks)

    # ---- the honest path ----

    def test_payment_moves_coins_and_miner_earns_fee(self):
        chain = self.funded()
        extend(chain, MINER, [self.pay0])
        self.assertEqual(chain.account(self.a.addr), (REWARD - 101, 1))
        self.assertEqual(chain.account(self.b.addr), (100, 0))
        self.assertEqual(chain.account(MINER), (REWARD + 1, 0))

    def test_txid_does_not_depend_on_signature(self):
        resigned = self.a.pay(self.b.addr, 100, nonce=0)
        self.assertNotEqual(resigned.sig, self.pay0.sig)
        self.assertEqual(resigned.txid, self.pay0.txid)

    # ---- forging and tampering ----

    def test_forged_signature(self):
        chain = self.funded()
        bad = bytearray(self.pay0.sig)
        bad[100] ^= 1
        self.rejects(chain, forge(chain, [replace(self.pay0, sig=bytes(bad))]), "bad signature")

    def test_missing_signature(self):
        chain = self.funded()
        with self.assertRaises((Invalid, DecodeError)):
            chain.add_block(forge(chain, [replace(self.pay0, sig=b"")]))

    def test_spending_someone_elses_coins(self):
        """Bob signs a transaction that names alice's public key."""
        chain = self.funded()
        theft = Tx(PARAMS.chain_id, 1, self.a.pub, 0, 1, ((self.b.addr, 1000),))
        theft = replace(theft, sig=sig.sign(self.b.file, theft.signing_message()))
        self.rejects(chain, forge(chain, [theft]), "bad signature")

    def test_amount_changed_after_signing(self):
        chain = self.funded()
        self.rejects(chain, forge(chain, [replace(self.pay0, outputs=((self.b.addr, 10_000),))]), "bad signature")

    def test_recipient_changed_after_signing(self):
        chain = self.funded()
        self.rejects(chain, forge(chain, [replace(self.pay0, outputs=((MINER, 100),))]), "bad signature")

    def test_signature_swapped_under_a_mined_header(self):
        chain = self.funded()
        block = forge(chain, [self.pay0])
        other = self.a.pay(self.b.addr, 100, nonce=0)       # valid, but not committed to
        swapped = Block(block.header, (other,))
        self.assertEqual(swapped.hash, block.hash)
        self.rejects(chain, swapped, "root mismatch")

    # ---- replay and double spending ----

    def test_replay_in_a_later_block(self):
        chain = self.funded()
        extend(chain, MINER, [self.pay0])
        self.rejects(chain, forge(chain, [self.pay0]), "wrong nonce")

    def test_same_transaction_twice_in_one_block(self):
        chain = self.funded()
        self.rejects(chain, forge(chain, [self.pay0, self.pay0]), "wrong nonce")

    def test_replay_on_another_chain(self):
        other = Params(name="other", difficulty_bits=4)
        chain = new_chain(other)
        extend(chain, self.a.addr)
        self.rejects(chain, forge(chain, [self.pay0]), "another chain")

    def test_overspend(self):
        chain = self.funded()
        tx = self.a.pay(self.b.addr, REWARD, nonce=0, fee=1)
        self.rejects(chain, forge(chain, [tx]), "insufficient balance")

    def test_double_spend_of_whole_balance(self):
        chain = self.funded()
        first = self.a.pay(self.b.addr, REWARD - 1, nonce=0)
        second = self.a.pay(MINER, REWARD - 1, nonce=1)
        self.rejects(chain, forge(chain, [first, second]), "insufficient balance")

    def test_zero_and_overflowing_amounts(self):
        chain = self.funded()
        zero = self.a.pay(self.b.addr, 0, nonce=0)
        self.rejects(chain, forge(chain, [zero]), "out of range")
        huge = self.a.pay(self.b.addr, U64_MAX, nonce=0, fee=U64_MAX)
        self.rejects(chain, forge(chain, [huge]), "insufficient balance")

    def test_out_of_order_nonce(self):
        chain = self.funded()
        self.rejects(chain, forge(chain, [self.pay1]), "wrong nonce")

    # ---- dishonest miners ----

    def test_miner_prints_money(self):
        chain = self.funded()
        rich = dict(chain.state())
        rich[MINER] = (10**15, 0)
        self.rejects(chain, forge(chain, miner=MINER, state_root=state_root(rich)),
                     "state root mismatch")

    def test_block_without_enough_work(self):
        chain = new_chain(Params(name="hard", difficulty_bits=40))
        block = forge(chain, solve=False)
        self.rejects(chain, block, "proof-of-work")

    def test_wrong_transaction_root(self):
        chain = self.funded()
        self.rejects(chain, forge(chain, [self.pay0], tx_root=bytes(32)), "root mismatch")

    def test_wrong_height_and_timestamps(self):
        chain = self.funded()
        self.rejects(chain, forge(chain, height=5), "wrong height")
        parent_time = chain.blocks[chain.tip].header.timestamp
        self.rejects(chain, forge(chain, timestamp=parent_time), "not after parent")
        self.rejects(chain, forge(chain, timestamp=parent_time + 10**7), "future")

    def test_block_for_another_chain(self):
        chain = self.funded()
        self.rejects(chain, forge(chain, chain_id=bytes(32)), "another chain")

    def test_too_many_transactions(self):
        small = Params(name="small", difficulty_bits=4, max_txs=1)
        chain = new_chain(small)
        self.rejects(chain, forge(chain, [self.pay0, self.pay1]), "too many")

    def test_unknown_parent_is_an_orphan(self):
        chain = self.funded()
        block = forge(chain, prev=bytes([9]) * 32)
        with self.assertRaises(Orphan):
            chain.add_block(block)

    def test_duplicate_block_is_ignored(self):
        chain = new_chain()
        block = extend(chain, MINER)
        self.assertFalse(chain.add_block(block))

    # ---- rewriting history ----

    def test_shorter_fork_does_not_replace_history(self):
        chain = self.funded()
        fork_point = chain.tip
        extend(chain, MINER, [self.pay0])
        extend(chain, MINER)
        tip = chain.tip
        self.assertTrue(chain.add_block(side_block(chain, fork_point, self.a.addr)))
        self.assertEqual(chain.tip, tip)
        self.assertEqual(chain.account(self.b.addr), (100, 0))

    def test_equal_fork_keeps_first_seen(self):
        chain = self.funded()
        fork_point = chain.tip
        extend(chain, MINER)
        tip = chain.tip
        self.assertTrue(chain.add_block(side_block(chain, fork_point, self.b.addr)))
        self.assertEqual(chain.tip, tip)

    def test_longer_fork_wins_and_balances_follow(self):
        """With more work an attacker can reorder history, but still cannot
        forge: the payment is simply absent, and alice keeps her coins."""
        chain = self.funded()
        fork_point = chain.tip
        extend(chain, MINER, [self.pay0])
        cursor = fork_point
        for _ in range(2):
            block = side_block(chain, cursor, self.b.addr)
            chain.add_block(block)
            cursor = block.hash
        self.assertEqual(chain.tip, cursor)
        self.assertEqual(chain.height, 3)
        self.assertEqual(chain.account(self.a.addr), (REWARD, 0))
        self.assertEqual(chain.account(self.b.addr), (2 * REWARD, 0))
        self.assertEqual([chain.blocks[h].header.height for h in chain.main], [0, 1, 2, 3])

    # ---- hostile bytes ----

    def test_block_encoding_round_trip_and_rejects_junk(self):
        chain = self.funded()
        block = extend(chain, MINER, [self.pay0])
        raw = block.encode()
        self.assertEqual(Block.decode(raw, 64), block)
        for bad in (raw + b"\x00", raw[:-1], raw[:50], b"", b"\x02" + raw[1:]):      # (an older version)
            with self.assertRaises(DecodeError):
                Block.decode(bad, 64)
        self.assertEqual(Block.decode(b"\x04" + raw[1:], 64).header.edition, 4)     # judged by its height, later
        with self.assertRaises(DecodeError):
            Block.decode(raw, 0)                                 # count above the limit
        header_len = len(block.header.encode())
        huge_count = raw[:header_len] + b"\xff\xff\xff\xff" + raw[header_len + 4:]
        with self.assertRaises(DecodeError):
            Block.decode(huge_count, 64)

    def test_transaction_with_unknown_suite_rejected(self):
        raw = bytearray(self.pay0.encode())
        raw[33] = 200                                            # the suite byte
        with self.assertRaises(DecodeError):
            Tx.decode(bytes(raw))

    def test_merkle_tree_has_no_duplicate_leaf_trick(self):
        a, b, c = (bytes([i]) * 32 for i in (1, 2, 3))
        self.assertNotEqual(merkle_root([a, b, c]), merkle_root([a, b, c, c]))
        inner = H(b"merkle-leaf", a) + H(b"merkle-leaf", b)
        self.assertNotEqual(merkle_root([a, b]), merkle_root([inner]))
        self.assertNotEqual(merkle_root([]), merkle_root([b""]))


if __name__ == "__main__":
    unittest.main()
