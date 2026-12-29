"""The experimental network: leanSPHINCS keys and one proof per block.

Needs the leanVM bindings, so run with the project's .venv Python. Each test
plays an attacker trying to get a transaction accepted without a valid
signature behind it, and must lose.
"""

import os
import stat
import tempfile
import time
import unittest
from unittest import mock
from dataclasses import replace

from hashchain import sig
from hashchain.chain import (witness_commitment, LEAN_MAX_NONCE, Block, Chain, Invalid, Params, Tx, aggregate_block,
                             apply_tx, check_witnesses, mine, replaced_sig_root, state_root)
from hashchain.encoding import DecodeError
from hashchain.witness import witness_record
from hashchain.node import Node, http_json
from tests.helpers import PARAMS, Clock, Key, extend, forge, key, new_chain

AGG = Params(name="agg-test", difficulty_bits=4, aggregation=True, max_txs=512)
MINER = bytes([7]) * 32
LEAN = sig.LEAN_SUITE
_lean_keys = {}


def lean_key(name):
    if name not in _lean_keys:
        _lean_keys[name] = Key("lean-" + name, LEAN)
    return _lean_keys[name]


def strip(tx):
    return replace(tx, sig=b"")


def attack(chain, txs=(), proof=b"", solve=True, sig_root=None):
    """An attacker's block that is honest about everything except signatures:
    correct balances, roots and proof-of-work, so only the proof rule can stop it."""
    state = dict(chain.state())
    fees = 0
    for tx in txs:
        apply_tx(state, tx, chain.params, check_sig=False)
        fees += tx.fee
    height = chain.height + 1
    state[MINER] = (state.get(MINER, (0, 0))[0] + chain.params.reward_at(height) + fees,
                    state.get(MINER, (0, 0))[1])
    return forge(chain, txs, miner=MINER, proof=proof, solve=solve, sig_root=sig_root,
                 state_root=state_root(state))


@unittest.skipUnless(sig.lean_available(), "leanVM bindings not installed (use .venv/bin/python)")
class AggregationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.a, cls.b, cls.c = (lean_key(n) for n in "abc")
        cls.slh = key("alice")
        cls.pays = [k.pay(MINER, 100 + i, nonce=0, fee=1, params=AGG)
                    for i, k in enumerate((cls.a, cls.b, cls.c))]
        cls.slh_pay = cls.slh.pay(MINER, 55, nonce=0, fee=1, params=AGG)
        cls.proof = sig.aggregate([(t.pubkey, t.signing_message(), t.sig) for t in cls.pays])

    def funded(self):
        chain = new_chain(AGG)
        for k in (self.a, self.b, self.c, self.slh):
            extend(chain, k.addr)
        return chain

    def rejects(self, chain, block, reason):
        tip = chain.tip
        with self.assertRaisesRegex(Invalid, reason):
            chain.add_block(block)
        self.assertEqual(chain.tip, tip)

    # ---- the honest path ----

    def test_lean_keys_sign_and_verify(self):
        self.assertEqual((len(self.a.pub), len(self.pays[0].sig)), (40, 6772))
        self.assertEqual(stat.S_IMODE(os.stat(self.a.file).st_mode), 0o600)
        message = self.pays[0].signing_message()
        self.assertEqual(len(message), 40)
        self.assertTrue(sig.verify(LEAN, self.a.pub, message, self.pays[0].sig))
        self.assertFalse(sig.verify(LEAN, self.b.pub, message, self.pays[0].sig))
        self.assertFalse(sig.verify(LEAN, self.a.pub, message[:-1] + b"\x01", self.pays[0].sig))
        self.assertFalse(sig.verify(LEAN, self.a.pub, message[:-1], self.pays[0].sig))
        with self.assertRaises(FileExistsError):
            sig.generate_key(self.a.file, LEAN)
        with self.assertRaises(sig.SignatureError):
            sig.sign(self.a.file, b"not forty bytes")

    def test_block_with_one_proof_is_accepted_and_smaller(self):
        chain = self.funded()
        full = chain.build_block(MINER, self.pays + [self.slh_pay])
        merged = chain.build_block(MINER, self.pays + [self.slh_pay], aggregate_min=2)
        self.assertEqual(len(full.proof), 0)
        self.assertGreater(len(merged.proof), 0)
        self.assertEqual([t.txid for t in merged.txs], [t.txid for t in full.txs])
        self.assertEqual(merged.header.state_root, full.header.state_root)
        self.assertEqual(merged.header.tx_root, full.header.tx_root)
        self.assertNotEqual(merged.header.wit_root, full.header.wit_root)
        for tx in merged.txs:                     # SLH-DSA keeps its signature
            self.assertEqual(bool(tx.sig), tx.suite != LEAN)
        solved = mine(merged, 0, 10**7)
        self.assertTrue(chain.add_block(solved))
        self.assertEqual(chain.account(MINER)[0], AGG.reward + 100 + 101 + 102 + 55 + 4)
        self.assertEqual(chain.account(self.a.addr), (AGG.reward - 101, 1))
        raw = solved.encode()
        self.assertEqual(Block.decode(raw, 512, True), solved)
        self.assertLess(len(raw) - len(solved.proof), 9000)       # one SLH-DSA signature left

    def test_below_the_threshold_signatures_stay(self):
        chain = self.funded()
        block = chain.build_block(MINER, self.pays, aggregate_min=4)
        self.assertEqual(len(block.proof), 0)
        self.assertTrue(all(t.sig for t in block.txs))
        self.assertTrue(chain.add_block(mine(block, 0, 10**7)))

    def test_deferred_proving_gives_the_same_block(self):
        chain = self.funded()
        draft = chain.build_block(MINER, self.pays, aggregate_min=2, defer_proof=True)
        self.assertTrue(chain.needs_proof(draft))
        self.assertTrue(all(t.sig for t in draft.txs))
        self.assertTrue(chain.add_block(mine(aggregate_block(draft), 0, 10**7)))

    def test_balances_rebuilt_without_signatures_match(self):
        chain = self.funded()
        chain.add_block(mine(chain.build_block(MINER, self.pays, aggregate_min=2), 0, 10**7))
        expected = dict(chain.state())
        chain._recent.clear()
        self.assertEqual(chain.state(), expected)

    # ---- stealing with an unsigned transaction ----

    def test_unsigned_transaction_with_no_proof(self):
        chain = self.funded()
        self.rejects(chain, attack(chain, [strip(self.pays[0])]), "does not cover")

    def test_unsigned_theft_hidden_beside_honest_proof(self):
        """The proof covers a and b. The attacker adds an unsigned spend of
        c's coins that nobody ever signed."""
        chain = self.funded()
        proof = sig.aggregate([(t.pubkey, t.signing_message(), t.sig) for t in self.pays[:2]])
        theft = Tx(AGG.chain_id, LEAN, self.c.pub, 0, 1, ((MINER, 40_000_000),))
        txs = [strip(self.pays[0]), strip(self.pays[1]), theft]
        self.rejects(chain, attack(chain, txs, proof=proof), "does not cover")

    def test_proof_reused_for_different_payments(self):
        """A real proof for real payments, replayed over transactions that
        send the same people's coins somewhere else."""
        chain = self.funded()
        redirected = [strip(replace(t, outputs=((self.slh.addr, 40_000_000),))) for t in self.pays]
        self.rejects(chain, attack(chain, redirected, proof=self.proof), "does not cover")

    def test_proof_covering_more_or_fewer_than_the_unsigned(self):
        chain = self.funded()
        two = [strip(t) for t in self.pays[:2]]
        self.rejects(chain, attack(chain, two, proof=self.proof), "does not cover")
        mixed = [strip(self.pays[0]), strip(self.pays[1]), self.pays[2]]   # third keeps its signature
        self.rejects(chain, attack(chain, mixed, proof=self.proof), "does not cover")

    def test_corrupt_and_oversized_proofs(self):
        chain = self.funded()
        stripped = [strip(t) for t in self.pays]
        for bad in (self.proof[:-1], self.proof + b"\x00", bytes(len(self.proof)), b"\x01",
                    self.proof[:100] + bytes([self.proof[100] ^ 1]) + self.proof[101:]):
            self.rejects(chain, attack(chain, stripped, proof=bad), "does not cover")
        with self.assertRaises(DecodeError):
            Block.decode(attack(chain, stripped, proof=bytes(sig.MAX_PROOF_BYTES + 1), solve=False)
                         .encode(), 512, True)

    def test_proof_with_nothing_to_prove(self):
        chain = self.funded()
        self.rejects(chain, attack(chain, self.pays, proof=self.proof), "nothing to prove")
        self.rejects(chain, attack(chain, proof=self.proof), "nothing to prove")

    def test_proof_swapped_under_a_mined_header(self):
        chain = self.funded()
        good = attack(chain, [strip(t) for t in self.pays], proof=self.proof)
        again = sig.aggregate([(t.pubkey, t.signing_message(), t.sig) for t in self.pays])
        self.assertTrue(again == self.proof)          # proving is deterministic
        other = sig.aggregate([(t.pubkey, t.signing_message(), t.sig) for t in self.pays[:2]])
        self.rejects(chain, replace(good, proof=other), "root mismatch")
        self.rejects(chain, replace(good, proof=b"", sig_root=b""), "root mismatch")
        self.rejects(chain, replace(good, proof=b""), "format does not match")
        self.rejects(chain, replace(good, sig_root=bytes([9]) * 32), "root mismatch")
        self.rejects(chain, replace(good, sig_root=b""), "format does not match")
        self.assertTrue(chain.add_block(good))

    def test_unsigned_slh_dsa_transaction(self):
        chain = self.funded()
        with self.assertRaises((Invalid, DecodeError)):
            chain.add_block(attack(chain, [strip(self.slh_pay)], proof=self.proof))

    def test_repeated_claim_is_refused(self):
        claim = (self.pays[0].pubkey, self.pays[0].signing_message())
        one = sig.aggregate([claim + (self.pays[0].sig,)])
        self.assertTrue(sig.verify_aggregate(one, [claim]))
        self.assertFalse(sig.verify_aggregate(one, [claim, claim]))
        self.assertFalse(sig.verify_aggregate(one, []))
        self.assertFalse(sig.verify_aggregate(b"", [claim]))
        self.assertFalse(sig.verify_aggregate(one, [(claim[0], claim[1][:-1])]))

    def test_library_failure_counts_as_invalid(self):
        claim = (self.pays[0].pubkey, self.pays[0].signing_message())

        class Broken:
            class Aggregate:
                @staticmethod
                def from_bytes(*args, **kwargs):
                    raise BaseException("panic inside the library")
        real = sig._lean
        sig._lean = lambda: Broken
        try:
            self.assertFalse(sig.verify_aggregate(self.proof, [claim]))
        finally:
            sig._lean = real

    # ---- network rules ----

    def test_key_signature_limit(self):
        tx = replace(self.pays[0], nonce=LEAN_MAX_NONCE)
        state = {self.a.addr: (10**9, LEAN_MAX_NONCE)}
        with self.assertRaisesRegex(Invalid, "signature limit"):
            apply_tx(state, tx, AGG)

    def test_default_network_refuses_the_experimental_suite(self):
        chain = new_chain()
        extend(chain, self.a.addr)
        tx = self.a.pay(MINER, 5, nonce=0)                    # signed for the default network
        self.assertEqual(chain.build_block(MINER, [tx]).txs, ())
        with self.assertRaisesRegex(Invalid, "not allowed on this network"):
            apply_tx(dict(chain.state()), tx, PARAMS)
        with self.assertRaisesRegex(Invalid, "format does not match"):
            chain.add_block(replace(forge(chain), proof=b"x", agg=True))
        self.assertNotEqual(AGG.chain_id, replace(AGG, aggregation=False).chain_id)

    def test_mutated_merged_block_never_changes_the_chain(self):
        import random
        rng = random.Random(4)
        chain = self.funded()
        block = mine(chain.build_block(MINER, self.pays, aggregate_min=2), 0, 10**7)
        raw = block.encode()
        for _ in range(300):
            data = bytearray(raw)
            data[rng.randrange(len(data))] ^= 1 << rng.randrange(8)
            try:
                mutant = Block.decode(bytes(data), 512, True)
            except DecodeError:
                continue
            try:
                chain.add_block(mutant)
            except Invalid:
                continue
            except Exception as error:                        # an orphan is fine too
                self.assertEqual(type(error).__name__, "Orphan")
                continue
            same = replace(mutant.header, nonce=block.header.nonce,
                           timestamp=block.header.timestamp)
            self.assertEqual((same, mutant.txs, mutant.proof), (block.header, block.txs, block.proof))

    def test_two_nodes_with_merged_blocks(self):
        with tempfile.TemporaryDirectory() as datadir:
            one, two = Node(AGG, datadir, aggregate_min=2, prove_first=True), Node(AGG)
            urls = [f"http://127.0.0.1:{n.start()}" for n in (one, two)]
            one.peers, two.peers = [urls[1]], [urls[0]]
            try:
                for k in (self.a, self.b, self.c):
                    one.mine_one(k.addr, max_tries=10**7)
                two.sync_once()
                for tx in self.pays:
                    self.assertEqual(http_json("POST", urls[1] + "/tx", {"tx": tx.encode().hex()})[0], 200)
                unsigned = strip(self.pays[0]).encode().hex()
                self.assertEqual(http_json("POST", urls[1] + "/tx", {"tx": unsigned})[0], 400)
                one.sync_once()
                for tx in self.pays:
                    try:
                        one.submit_tx(tx)
                    except Invalid:
                        pass                                   # already relayed
                block = one.mine_one(MINER, max_tries=10**7)
                self.assertGreater(len(block.proof), 0)
                two.sync_once()
                self.assertEqual(one.chain.tip, two.chain.tip)
                self.assertEqual(two.chain.account(MINER)[0], AGG.reward + 303 + 3)
                _, info = http_json("GET", f"{urls[1]}/block/height/4")
                self.assertEqual((info["unsigned_txs"], info["proof_bytes"]), (3, len(block.proof)))
                tip = one.chain.tip
            finally:
                one.stop()
                two.stop()
            again = Node(AGG, datadir)                         # reload from disk, proof included
            self.assertEqual(again.chain.tip, tip)
            again.stop()


@unittest.skipUnless(sig.lean_available(), "leanVM bindings not installed (use .venv/bin/python)")
class SurvivingABrokenProofSystem(unittest.TestCase):
    """The proof system is the least proven part. These tests assume it is
    broken outright (every proof verifies) and check what still protects
    the chain: nodes that keep and check the replaced signatures."""

    @classmethod
    def setUpClass(cls):
        cls.a, cls.b, cls.c = (lean_key(n) for n in "abc")
        cls.pays = [k.pay(MINER, 100 + i, nonce=0, fee=1, params=AGG)
                    for i, k in enumerate((cls.a, cls.b, cls.c))]

    def setUp(self):
        self.nodes = []
        self._real_verify = sig.verify_aggregate

    def tearDown(self):
        sig.verify_aggregate = self._real_verify
        for n in self.nodes:
            n.stop()

    def node(self, audit, datadir=None, **kwargs):
        n = Node(AGG, datadir, audit=audit, clock=Clock(3_000_000), **kwargs)
        n.url = f"http://127.0.0.1:{n.start()}"
        self.nodes.append(n)
        for k in (self.a, self.b, self.c):
            n.submit_block(mine(n.chain.build_block(k.addr), 0, 10**7), relay=False)
        return n

    def same_start(self, *nodes):
        """Give every node the first node's funding blocks."""
        first = nodes[0]
        for n in nodes[1:]:
            n.chain = Chain(AGG, Clock(3_000_000))
            for h in first.chain.main[1:]:
                n.chain.add_block(first.chain.blocks[h])

    def honest_merged(self, n):
        draft = n.chain.build_block(MINER, self.pays, aggregate_min=2, defer_proof=True)
        return mine(aggregate_block(draft), 0, 10**7), [t.sig for t in self.pays_in(draft)]

    @staticmethod
    def pays_in(block):
        return [t for t in block.txs if t.suite == LEAN]

    def test_audit_accepts_true_signatures_only(self):
        n = self.node("report")
        block, sigs = self.honest_merged(n)
        self.assertTrue(check_witnesses(block, sigs))
        self.assertFalse(check_witnesses(block, sigs[::-1]))
        self.assertFalse(check_witnesses(block, sigs[:-1]))
        self.assertFalse(check_witnesses(block, sigs + sigs[:1]))
        bad = bytearray(sigs[0])
        bad[9] ^= 1
        self.assertFalse(check_witnesses(block, [bytes(bad)] + sigs[1:]))
        self.assertFalse(check_witnesses(block, []))

    def test_false_sig_root_beside_a_valid_proof_cannot_strand_strict_nodes(self):
        """Found by review: a miner commits to a made-up sig_root next to a
        real proof. The rules cannot check that field, so trusting nodes
        accept the block. A strict node handed the true signatures must
        accept it too, or it would be cut off from the chain for good."""
        strict, trusting = self.node("strict"), self.node("off")
        self.same_start(strict, trusting)
        honest, sigs = self.honest_merged(strict)
        lying = replace(honest, sig_root=bytes([5]) * 32)
        lying = mine(replace(lying, header=replace(lying.header,
                                                   wit_root=witness_commitment(lying))), 0, 10**7)
        self.assertTrue(trusting.submit_block(lying, relay=False))
        self.assertTrue(strict.submit_block(lying, relay=False, witnesses=sigs))
        self.assertEqual(strict.chain.tip, trusting.chain.tip)
        self.assertEqual(strict.handle_get("/status")[1]["audited_blocks"], 1)
        # False signatures are still refused, whatever the root says.
        other = self.node("strict")
        self.same_start(strict, other)
        other.chain = Chain(AGG, Clock(3_000_000))
        for h in strict.chain.main[1:-1]:
            other.chain.add_block(strict.chain.blocks[h])
        with self.assertRaisesRegex(Invalid, "cannot check the signatures"):
            other.submit_block(lying, relay=False, witnesses=sigs[::-1])

    def test_forged_proof_steals_from_trusting_nodes_but_not_strict_ones(self):
        trusting, reporting, strict = self.node("off"), self.node("report"), self.node("strict")
        self.same_start(trusting, reporting, strict)
        sig.verify_aggregate = lambda proof, claims: True          # the break
        theft = Tx(AGG.chain_id, LEAN, self.c.pub, 0, 1, ((MINER, 40_000_000),))
        block = attack(trusting.chain, [theft], proof=b"forged")
        self.assertTrue(trusting.submit_block(block, relay=False))   # the stated exposure
        self.assertTrue(reporting.submit_block(block, relay=False))
        self.assertEqual(reporting.handle_get("/status")[1]["audited_blocks"], 0)
        self.assertEqual(reporting.handle_get("/status")[1]["merged_blocks"], 1)
        with self.assertRaisesRegex(Invalid, "cannot check the signatures"):
            strict.submit_block(block, relay=False)
        self.assertEqual(strict.chain.account(self.c.addr), (AGG.reward, 0))
        self.assertEqual(trusting.chain.account(self.c.addr)[0], AGG.reward - 40_000_001)

    def test_strict_node_cannot_be_fed_false_signatures(self):
        strict = self.node("strict")
        sig.verify_aggregate = lambda proof, claims: True
        theft = Tx(AGG.chain_id, LEAN, self.c.pub, 0, 1, ((MINER, 40_000_000),))
        junk = bytes(6772)
        other = self.pays[0].sig                                    # a real signature, wrong message
        for witnesses in ([junk], [other], [], [other, other]):
            for root in (bytes(32), replaced_sig_root(witnesses)):
                block = attack(strict.chain, [theft], proof=b"forged", sig_root=root)
                with self.assertRaisesRegex(Invalid, "cannot check the signatures"):
                    strict.submit_block(block, relay=False, witnesses=witnesses)
        self.assertEqual(strict.chain.height, 3)

    def test_strict_node_audits_from_its_own_pool_and_from_a_peer(self):
        miner, saw_txs, late = self.node("report"), self.node("strict"), self.node("strict")
        self.same_start(miner, saw_txs, late)
        for tx in self.pays:
            saw_txs.submit_tx(tx)
        block, sigs = self.honest_merged(miner)
        self.assertTrue(miner.submit_block(block, relay=False, witnesses=sigs))
        self.assertTrue(saw_txs.submit_block(block, relay=False))     # from its pending pool
        self.assertIn(block.hash, saw_txs.audited)
        self.assertEqual(len(saw_txs.pool.items), 0)
        with self.assertRaisesRegex(Invalid, "cannot check the signatures"):
            late.submit_block(block, relay=False)                     # never saw them, no peer
        late.peers = [miner.url]
        late.sync_once()                                              # fetches /witness from the miner
        self.assertEqual(late.chain.tip, miner.chain.tip)
        self.assertIn(block.hash, late.audited)
        status = late.handle_get("/status")[1]
        self.assertEqual((status["merged_blocks"], status["audited_blocks"], status["audit"]),
                         (1, 1, "strict"))

    def test_peer_serving_wrong_signatures(self):
        miner, strict, reporting = self.node("report"), self.node("strict"), self.node("report")
        self.same_start(miner, strict, reporting)
        block, sigs = self.honest_merged(miner)
        miner.submit_block(block, relay=False, witnesses=sigs)
        miner.witnesses[block.hash] = sigs[::-1]                      # now it lies
        for n in (strict, reporting):
            n.peers = [miner.url]
            n.sync_once()
        self.assertEqual(strict.chain.height, 3)                      # refused
        self.assertEqual(reporting.chain.height, 4)                   # accepted on the proof...
        self.assertNotIn(block.hash, reporting.audited)               # ...and marked unaudited

    def test_kept_signatures_survive_restart(self):
        with tempfile.TemporaryDirectory() as datadir:
            n = self.node("report", datadir)
            block, sigs = self.honest_merged(n)
            n.submit_block(block, relay=False, witnesses=sigs)
            self.assertEqual(http_json("GET", f"{n.url}/witness/{block.hash.hex()}")[1]["witnesses"],
                             [s.hex() for s in sigs])
            self.assertEqual(http_json("GET", f"{n.url}/witness/{'00' * 32}")[0], 404)
            n.stop()
            with open(os.path.join(datadir, "witness.dat"), "ab") as f:
                f.write(witness_record(block.hash, [bytes(6772)] * 3))        # a false record
                f.write(b"\x01\x02")                                           # and a torn one
            again = Node(AGG, datadir)
            self.nodes.append(again)
            self.assertEqual(again.witnesses[block.hash], sigs)
            self.assertEqual((again.merged, again.audited), ({block.hash}, {block.hash}))

    def test_strict_node_applies_its_rule_to_blocks_already_on_disk(self):
        """Found by the fifth review: a merged block that a strict node
        refuses on arrival was accepted when it was already in the block
        file (a copied file, or a node switched to strict mode)."""
        with tempfile.TemporaryDirectory() as datadir:
            n = self.node("report", datadir)
            block, sigs = self.honest_merged(n)
            self.assertTrue(n.submit_block(block, relay=False))       # report mode: kept unaudited
            self.assertNotIn(block.hash, n.audited)
            height = n.chain.height
            n.stop()
            size = os.path.getsize(os.path.join(datadir, "blocks.dat"))
            strict = Node(AGG, datadir, audit="strict", clock=Clock(3_000_000))
            self.nodes.append(strict)
            self.assertNotIn(block.hash, strict.chain.headers)
            self.assertEqual(strict.chain.height, height - 1)
            self.assertEqual(os.path.getsize(os.path.join(datadir, "blocks.dat")), size)
            strict.stop()
            # Given the signatures, the same strict node keeps the block.
            with open(os.path.join(datadir, "witness.dat"), "ab") as f:
                f.write(witness_record(block.hash, sigs))
            strict = Node(AGG, datadir, audit="strict", clock=Clock(3_000_000))
            self.nodes.append(strict)
            self.assertEqual(strict.chain.tip, block.hash)
            self.assertIn(block.hash, strict.audited)

    def test_crash_during_a_signature_write_does_not_make_later_ones_unreadable(self):
        """Found by the sixth review: a kept-signature record cut short by a
        crash was appended after, so every later set was misaligned, and a
        strict node then threw away its own stored blocks at restart."""
        with tempfile.TemporaryDirectory() as datadir:
            path = os.path.join(datadir, "witness.dat")
            n = self.node("strict", datadir)
            with open(path, "ab") as f:
                f.write(witness_record(bytes(32), [bytes(6772)] * 3)[:5000])  # the torn record
            n.stop()
            n = Node(AGG, datadir, audit="strict", clock=Clock(3_000_000))
            self.nodes.append(n)
            self.assertEqual(os.path.getsize(path), 0)                # trimmed before appending
            block, sigs = self.honest_merged(n)
            self.assertTrue(n.submit_block(block, relay=False, witnesses=sigs))
            n.stop()
            again = Node(AGG, datadir, audit="strict", clock=Clock(3_000_000))
            self.nodes.append(again)
            self.assertEqual(again.chain.tip, block.hash)
            self.assertIn(block.hash, again.audited)

    def test_many_kept_signature_sets_are_indexed_not_loaded(self):
        with tempfile.TemporaryDirectory() as datadir:
            n = self.node("report", datadir)
            block, sigs = self.honest_merged(n)
            n.submit_block(block, relay=False, witnesses=sigs)
            n.stop()
            path = os.path.join(datadir, "witness.dat")
            with open(path, "rb") as f:
                real = f.read()
            with open(path, "wb") as f:                # 30,000 sets for unknown blocks first
                for i in range(30_000):
                    f.write(witness_record(i.to_bytes(32, "big"), []))
                f.write(real)
            start = time.time()
            again = Node(AGG, datadir, clock=Clock(3_000_000))
            self.nodes.append(again)
            self.assertLess(time.time() - start, 20)
            self.assertEqual(again.witnesses[block.hash], sigs)

    def test_kept_signature_file_through_a_link_or_damaged_deletes_nothing(self):
        """Seventh review: the file was indexed and "repaired" before the
        link check, so a planted link emptied whatever it pointed at; and
        one damaged count field deleted every later set."""
        with tempfile.TemporaryDirectory() as datadir:
            n = self.node("report", datadir)
            block, sigs = self.honest_merged(n)
            n.submit_block(block, relay=False, witnesses=sigs)
            n.stop()
            path = os.path.join(datadir, "witness.dat")
            with open(path, "rb") as f:
                good = f.read()
            # (a) a link to someone else's file
            victim = os.path.join(datadir, "precious")
            with open(victim, "wb") as f:
                f.write(b"x" * 10_400)
            os.unlink(path)
            os.symlink(victim, path)
            with self.assertRaises((RuntimeError, OSError)):
                Node(AGG, datadir, clock=Clock(3_000_000))
            self.assertEqual(os.path.getsize(victim), 10_400)
            os.unlink(path)
            # (b) a damaged count in the first of three records
            with open(path, "wb") as f:
                f.write(good[:32] + (2).to_bytes(4, "big") + good[36:] + good + good)   # still a possible count
            size = os.path.getsize(path)
            with self.assertRaisesRegex(RuntimeError, "nothing was deleted"):
                Node(AGG, datadir, clock=Clock(3_000_000))
            self.assertEqual(os.path.getsize(path), size)
            # (b2) a count damaged to a value that would run past the end
            #      of the file used to look like a write cut short, and
            #      every set after it was trimmed away
            with open(path, "wb") as f:
                f.write(good + good[:32] + (400).to_bytes(4, "big") + good[36:] + good)
            size = os.path.getsize(path)
            with self.assertRaisesRegex(RuntimeError, "nothing was deleted"):
                Node(AGG, datadir, clock=Clock(3_000_000))
            self.assertEqual(os.path.getsize(path), size)
            # (b3) zeros after the last record (what some filesystems leave
            #      where a crashed append was going) are a torn write
            with open(path, "wb") as f:
                f.write(good + bytes(4096))
            zero = Node(AGG, datadir, clock=Clock(3_000_000))
            self.assertEqual(os.path.getsize(path), len(good))
            zero.stop()
            # (c) a real torn tail is still trimmed
            with open(path, "wb") as f:
                f.write(good + good[:500])
            again = Node(AGG, datadir, clock=Clock(3_000_000))
            self.nodes.append(again)
            self.assertEqual(os.path.getsize(path), len(good))
            self.assertEqual(again.witnesses[block.hash], sigs)

    def test_strict_node_keeps_the_newest_signature_sets_after_restart(self):
        """Seventh review: after a restart a strict node held the OLDER
        sets and had dropped the newest, the ones its peers still ask for."""
        from hashchain import node as node_module
        with tempfile.TemporaryDirectory() as datadir, \
                mock.patch.object(node_module, "RETAIN_WITNESSES", 1):
            n = self.node("strict", datadir)
            first, sigs = self.honest_merged(n)
            n.submit_block(first, relay=False, witnesses=sigs)
            later = [k.pay(MINER, 7, nonce=1, fee=1, params=AGG) for k in (self.a, self.b, self.c)]
            draft = n.chain.build_block(MINER, later, aggregate_min=2, defer_proof=True)
            second = mine(aggregate_block(draft), 0, 10**7)
            second_sigs = [t.sig for t in self.pays_in(draft)]
            n.submit_block(second, relay=False, witnesses=second_sigs)
            self.assertEqual(list(n.witnesses), [second.hash])
            n.stop()
            again = Node(AGG, datadir, audit="strict", clock=Clock(3_000_000))
            self.nodes.append(again)
            self.assertEqual(again.chain.tip, second.hash)
            self.assertEqual(list(again.witnesses), [second.hash])

    def test_payments_return_to_the_pool_when_their_block_loses(self):
        n = self.node("report")
        fork_point = n.chain.tip
        block, sigs = self.honest_merged(n)
        n.submit_block(block, relay=False, witnesses=sigs)
        self.assertEqual(n.chain.account(MINER)[0], AGG.reward + 303 + 3)
        cursor = fork_point
        for _ in range(2):                                            # a rival branch wins
            rival = side_on(n.chain, cursor)
            n.submit_block(rival, relay=False)
            cursor = rival.hash
        self.assertEqual(n.chain.tip, cursor)
        self.assertEqual(n.chain.account(self.a.addr), (AGG.reward, 0))
        self.assertEqual(sorted(t.txid for t in n.pool.payments()), sorted(t.txid for t in self.pays))
        self.assertTrue(all(t.sig for t in n.pool.payments()))       # signatures restored
        again = n.mine_one(MINER, max_tries=10**7)
        self.assertEqual(len(again.txs), 3)
        self.assertEqual(n.chain.account(self.a.addr), (AGG.reward - 101, 1))

    def test_chunked_proving_and_the_cache(self):
        triples = [(t.pubkey, t.signing_message(), t.sig) for t in self.pays]
        triples += [(k.pub, m, sig._lean().SphincsSecretKey.from_seed(sig._lean_seed(k.file)).sign(m))
                    for k, m in ((self.a, bytes([1]) * 40), (self.b, bytes([2]) * 40))]
        claims = [t[:2] for t in triples]
        real_chunk, lpq = sig.AGG_CHUNK, sig._lean()
        calls = []

        class Counting:
            Aggregate = lpq.Aggregate

            @staticmethod
            def aggregate(children=(), sphincs=()):
                calls.append((len(children), len(sphincs)))
                return lpq.aggregate(children=children, sphincs=sphincs)
        sig.AGG_CHUNK, real_lean, sig._lean = 2, sig._lean, lambda: Counting
        try:
            proof = sig.aggregate(triples)                              # 3 chunks, then a merge
            self.assertEqual(calls, [(0, 2), (0, 2), (0, 1), (3, 0)])
            self.assertTrue(self._real_verify(proof, claims))
            self.assertFalse(self._real_verify(proof, claims[:-1]))
            cache = sig.ProofCache()
            del calls[:]
            first = sig.aggregate(triples[:4], cache)
            self.assertEqual(calls, [(0, 2), (0, 2), (2, 0)])
            del calls[:]
            second = sig.aggregate(triples, cache)                      # one new signature
            self.assertEqual(calls, [(0, 1), (3, 0)])                   # old chunks reused
            self.assertTrue(self._real_verify(second, claims))
            self.assertTrue(self._real_verify(first, claims[:4]))
        finally:
            sig.AGG_CHUNK, sig._lean = real_chunk, real_lean

    def test_miner_keeps_mining_while_a_proof_is_built(self):
        import threading
        import time
        from hashchain import node as node_module
        n = self.node("report", aggregate_min=2)
        for tx in self.pays:
            n.submit_tx(tx)
        release = threading.Event()
        real_aggregate, real_mine = node_module.aggregate_block, node_module.mine

        def slow_aggregate(block, cache=None):
            release.wait(10)
            return real_aggregate(block, cache)
        node_module.aggregate_block = slow_aggregate
        try:
            first = n.mine_one(MINER, max_tries=10**7)           # proof not ready: ordinary block wins
            self.assertEqual((len(first.txs), len(first.proof)), (3, 0))
            self.assertTrue(n._proof_thread.is_alive())
            second = n.mine_one(MINER, max_tries=10**7)          # prover busy: still mines
            self.assertEqual(second.header.height, first.header.height + 1)
            release.set()
            n._proof_thread.join(30)
            self.assertFalse(n._proof_thread.is_alive())
        finally:
            node_module.aggregate_block = real_aggregate

        # Now make the ordinary block unminable, so only the proved one can win.
        m = self.node("report", aggregate_min=2)
        for tx in self.pays:
            m.submit_tx(tx)
        node_module.mine = lambda block, start=0, tries=0, *rest: (
            real_mine(block, start, tries) if block.proof else (time.sleep(0.01) or None))
        try:
            proved = m.mine_one(MINER, max_tries=1)
        finally:
            node_module.mine = real_mine
        self.assertIsNone(m.last_proof_error)
        self.assertGreater(len(proved.proof), 0)
        self.assertEqual(len(proved.txs), 3)
        self.assertIn(proved.hash, m.audited)                     # the miner kept the signatures

    def test_key_wear_is_counted_before_signing(self):
        k = Key("lean-wear", LEAN)
        message = bytes(40)
        sig.sign(k.file, message)
        sig.sign(k.file, message)
        with open(k.file + ".uses") as f:
            self.assertEqual(f.read(), "2")
        with open(k.file + ".uses", "w") as f:
            f.write(str(sig.LEAN_KEY_USES))
        with self.assertRaisesRegex(sig.SignatureError, "too many times"):
            sig.sign(k.file, message)
        with open(k.file + ".uses", "w") as f:
            f.write("garbage")
        with self.assertRaisesRegex(sig.SignatureError, "damaged"):
            sig.sign(k.file, message)


def side_on(chain, parent):
    """A valid empty rival block on `parent`."""
    state = dict(chain.state(parent))
    height = chain.blocks[parent].header.height + 1
    other = bytes([8]) * 32
    state[other] = (state.get(other, (0, 0))[0] + chain.params.reward_at(height), 0)
    return forge(chain, miner=other, parent=parent, state_root=state_root(state))


if __name__ == "__main__":
    unittest.main()
