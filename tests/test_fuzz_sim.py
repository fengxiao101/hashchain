"""Seeded fuzzing of the decoders and a seeded simulation of a faulty network.

Both use fixed seeds, so a failure can be replayed exactly.
"""

import hashlib
import random
import unittest
from dataclasses import replace

from hashchain.chain import (
    ISSUE,
    LOCK,
    TRANSFER,
    ZERO_HASH,
    Block,
    Chain,
    Invalid,
    Orphan,
    Params,
    Tx,
    mine,
    state_root,
)
from hashchain.encoding import DecodeError, H
from tests.helpers import PARAMS, Clock, extend, key, new_chain

SIM = Params(name="sim", difficulty_bits=4, entry_cost=50)

MINERS = [bytes([m]) * 32 for m in (1, 2, 3, 4)]


class FuzzTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.a, cls.b = key("alice"), key("bob")
        cls.chain = new_chain()
        extend(cls.chain, cls.a.addr)
        cls.tx = cls.a.pay_many([(cls.b.addr, 5), (MINERS[0], 6)], nonce=0)
        cls.block = extend(cls.chain, MINERS[0], [cls.tx])

    def mutate(self, rng, raw: bytes) -> bytes:
        data = bytearray(raw)
        choice = rng.randrange(5)
        if choice == 0:
            data[rng.randrange(len(data))] ^= 1 << rng.randrange(8)
        elif choice == 1:
            del data[rng.randrange(len(data)) :]
        elif choice == 2:
            data += bytes(rng.randrange(256) for _ in range(rng.randrange(1, 40)))
        elif choice == 3:
            position = rng.randrange(len(data))
            data[position:position] = bytes(rng.randrange(256) for _ in range(rng.randrange(1, 9)))
        else:
            data = bytearray(rng.randrange(256) for _ in range(rng.randrange(0, 400)))
        return bytes(data)

    def test_decoders_never_crash_and_have_one_encoding(self):
        """Any bytes either fail cleanly or decode to an object that encodes
        back to exactly those bytes."""
        rng = random.Random(1)
        for decode, raw in (
            (Tx.decode, self.tx.encode()),
            (lambda d: Block.decode(d, 64), self.block.encode()),
        ):
            self.assertEqual(decode(raw).encode(), raw)
            decoded = 0
            for _ in range(4000):
                data = self.mutate(rng, raw)
                try:
                    obj = decode(data)
                except DecodeError:
                    continue
                decoded += 1
                self.assertEqual(obj.encode(), data)
            self.assertGreater(decoded, 100)  # single bit flips still decode

    def test_mutated_blocks_never_change_what_the_chain_says(self):
        """A valid block with any change is rejected, with one honest
        exception: a different nonce or timestamp that still meets the
        proof-of-work is simply the same block mined again. Such a block
        must carry the same transactions, miner, roots and target."""
        rng = random.Random(2)
        fresh = new_chain()
        fresh._clock.now = 2_000_000
        fresh.add_block(self.chain.blocks[self.chain.main[1]])
        raw = self.block.encode()
        remined = 0
        for _ in range(1500):
            data = self.mutate(rng, raw)
            if data == raw:
                continue
            try:
                block = Block.decode(data, 64)
            except DecodeError:
                continue
            try:
                fresh.add_block(block)
            except (Invalid, Orphan):
                continue
            remined += 1
            same = replace(
                block.header, nonce=self.block.header.nonce, timestamp=self.block.header.timestamp
            )
            self.assertEqual(same, self.block.header)
            self.assertEqual(block.txs, self.block.txs)
        self.assertLess(remined, 150)  # only as often as the work allows
        self.assertLessEqual(fresh.height, 2)
        for block_hash, block in fresh.blocks.items():
            if block.header.height == 2:
                self.assertEqual(state_root(fresh.state(block_hash)), self.block.header.state_root)


class NetworkSimulation(unittest.TestCase):
    """Four nodes mine and gossip over a network that drops, delays and
    partitions. After the network heals they must hold the same chain, and
    no coins may have been created or lost."""

    @classmethod
    def setUpClass(cls):
        cls.a = key("alice")
        cls.payments = [
            cls.a.pay(MINERS[n % 4], 100 + n, nonce=n, fee=n, params=SIM) for n in range(4)
        ]
        # Then a token is issued, paid on, and part of it and some coin are
        # put in escrows that nobody claims. Each new entry burns coin.
        issue = cls.a.act((ISSUE, b"gold", 1000), 4, params=SIM)
        cls.token = H(b"token", issue.txid)
        lockhash = hashlib.sha256(bytes(32)).digest()
        cls.payments += [
            issue,
            cls.a.act((TRANSFER, cls.token), 5, params=SIM, outputs=[(MINERS[1], 300)]),
            cls.a.act((LOCK, cls.token, 200, MINERS[2], lockhash, 10**6), 6, params=SIM),
            cls.a.act((LOCK, ZERO_HASH, 500, MINERS[3], lockhash, 10**6), 7, params=SIM),
        ]
        cls.burns = dict(zip((t.txid for t in cls.payments), [0, 0, 0, 0, 2, 1, 1, 1]))

    def run_seed(self, seed: int):
        rng = random.Random(seed)
        clock = Clock()
        nodes = [Chain(SIM, clock) for _ in range(4)]
        funding = mine(nodes[0].build_block(self.a.addr), 0, 10**7)
        for node in nodes:
            node.add_block(funding)
        waiting = [[] for _ in nodes]  # per node: blocks delivered late
        for step in range(60):
            partitioned = 20 <= step < 40
            miner = rng.randrange(4)
            block = mine(nodes[miner].build_block(MINERS[miner], self.payments), 0, 10**7)
            nodes[miner].add_block(block)
            for other in range(4):
                if other == miner or rng.random() < 0.3:
                    continue  # dropped
                if partitioned and (other < 2) != (miner < 2):
                    continue  # across the split
                waiting[other].append(block)
            for index, node in enumerate(nodes):
                rng.shuffle(waiting[index])
                keep = []
                for late in waiting[index]:
                    if rng.random() < 0.3:
                        keep.append(late)  # delayed further
                        continue
                    try:
                        node.add_block(late)
                    except Orphan:
                        keep.append(late)
                waiting[index] = keep[-50:]
        # Heal: every node learns every block, parents first.
        everything = {}
        for node in nodes:
            everything.update(node.blocks)
        for block in sorted(everything.values(), key=lambda b: b.header.height):
            for node in nodes:
                node.add_block(block)
        # Break any tie in total work with one more block seen by all.
        final = mine(nodes[0].build_block(MINERS[0], self.payments), 0, 10**7)
        for node in nodes:
            node.add_block(final)
        return nodes

    def test_nodes_converge_and_coins_are_conserved(self):
        complete = [0]
        for seed in range(6):
            nodes = self.run_seed(seed)
            tips = {node.tip for node in nodes}
            self.assertEqual(len(tips), 1, f"seed {seed}: nodes disagree")
            node = nodes[0]
            self.assertGreater(node.height, 10, seed)
            minted = sum(SIM.reward_at(h) for h in range(1, node.height + 1))
            seen = [tx.txid for h in node.main for tx in node.blocks[h].txs]
            state = dict(node.state())
            coin = sum(v[0] for k, v in state.items() if len(k) == 32)
            escrows = [v for k, v in state.items() if k[0] == 3 and len(k) == 33]
            coin += sum(e[1] for e in escrows if e[0] == ZERO_HASH)
            others = burned = SIM.entry_cost * sum(self.burns[t] for t in seen)
            there = set()
            for h in node.main[1:]:  # and each account that a payment opened
                new = {
                    to for tx in node.blocks[h].txs if not tx.action for to, _ in tx.outputs
                } - there
                burned += SIM.entry_cost * len(new)
                there |= new | {node.headers[h].miner}
            self.assertEqual(coin + burned, minted, f"seed {seed}: coins created or lost")
            if len(seen) == len(self.payments):
                gold = sum(
                    v
                    for k, v in state.items()
                    if len(k) == 65 and k[0] == 2 and k[1:33] == self.token
                )
                gold += sum(e[1] for e in escrows if e[0] == self.token)
                self.assertEqual(gold, 1000, f"seed {seed}: token supply changed")
                self.assertEqual(others, 5 * SIM.entry_cost)
                complete[0] += 1
            self.assertEqual(state_root(node.state()), node.blocks[node.tip].header.state_root)
            # Each payment appears at most once on the final chain.
            self.assertEqual(len(seen), len(set(seen)), f"seed {seed}: payment repeated")
            self.assertEqual(node.account(self.a.addr)[1], len(seen))
        self.assertGreater(
            complete[0], 0, "no run carried the token actions; the check proved nothing"
        )


if __name__ == "__main__":
    unittest.main()
