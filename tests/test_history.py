"""`history`: who paid an address. What it lists must add up to the balance
that the chain itself keeps, whatever happened; and no node may be able to
leave a payment out or put one in without a word."""

import hashlib
import random
import unittest
from collections import Counter
from dataclasses import replace

from hashchain import history
from hashchain.chain import (
    Block,
    CLAIM,
    ISSUE,
    LOCK,
    REFUND,
    TRANSFER,
    ZERO_HASH,
    Chain,
    Params,
    address,
    mine,
)
from hashchain.encoding import H
from hashchain.state import token_balance_key
from .helpers import cli
from tests.helpers import Clock
from tests.test_always import fast_signatures, signed
from tests.test_fourteenth_review import SECRET, Lab

P = Params(name="history", difficulty_bits=4, reward=10**6, halving_interval=20)
SIGN = {
    "mined": 1,
    "in": 1,
    "out": -1,
    "locked": -1,
    "claimed": 1,
    "refunded": 1,
    "given": 0,
    "lost": 0,
}


def addr(who):
    return address(1, who.to_bytes(32, "big"))


class AddsUp(unittest.TestCase):
    def test_whatever_happens(self):
        fast_signatures(self)
        kinds = Counter()
        for seed in range(12):
            rng = random.Random(seed)
            chain, locks, tokens = Chain(P, Clock()), {}, []
            for _ in range(45):
                txs, numbers = [], {}
                for _ in range(rng.randrange(5)):
                    who = rng.randrange(1, 5)
                    number = numbers.get(who, chain.account(addr(who))[1])
                    asset = rng.choice([ZERO_HASH] + tokens)
                    outputs, kind = (), rng.choice(
                        ("pay", "pay", "lock", "lock", "claim", "refund", "issue")
                    )
                    if kind == "pay":
                        outputs = [
                            (addr(rng.randrange(1, 5)), rng.randrange(1, 9000))
                            for _ in range(rng.randrange(1, 4))
                        ]
                        action = () if asset == ZERO_HASH else (TRANSFER, asset)
                    elif kind == "lock":
                        secret = rng.randbytes(32)
                        action = (
                            LOCK,
                            asset,
                            rng.randrange(1, 9000),
                            addr(rng.randrange(1, 5)),
                            hashlib.sha256(secret).digest(),
                            chain.height + rng.randrange(2, 9),
                        )
                    elif kind == "issue":
                        action = ISSUE, b"gold", 10**9
                    elif not locks:
                        continue
                    else:
                        escrow = rng.choice(list(locks))
                        action = (
                            (CLAIM, escrow, locks[escrow]) if kind == "claim" else (REFUND, escrow)
                        )
                    tx = signed(P, who, number, rng.randrange(1, 50), outputs, action)
                    if kind == "lock":
                        locks[H(b"escrow", tx.txid)] = secret
                    elif kind == "issue":
                        tokens.append(H(b"token", tx.txid))
                    txs.append(tx)
                    numbers[who] = number + 1
                chain.add_block(mine(chain.build_block(addr(rng.randrange(1, 5)), txs), 0, 10**7))
            state = chain.state()
            for who in range(1, 5):
                events, missing = history.read(
                    lambda h: chain.headers[chain.main[h]],
                    lambda h: chain.blocks[h.hash],
                    P,
                    addr(who),
                    1,
                    chain.height,
                )
                self.assertEqual(missing, [])
                total = Counter()
                for e in events:
                    kinds[e.what] += 1
                    if e.what == "locked" and e.other != addr(who):
                        continue  # locked for this address, not by it
                    total[e.asset] += SIGN.get(e.what, 0) * (e.amount or 0)
                for h in chain.main[1:]:
                    for tx in chain.blocks[h].txs:
                        if tx.sender == addr(who):
                            total[ZERO_HASH] -= tx.fee
                            if tx.kind == ISSUE:
                                total[H(b"token", tx.txid)] += tx.action[2]
                self.assertEqual(total[ZERO_HASH], state.get(addr(who), (0, 0))[0], (seed, who))
                for token in tokens:
                    self.assertEqual(
                        total[token], state.get(token_balance_key(token, addr(who)), 0), (seed, who)
                    )
        self.assertEqual({k for k in SIGN if not kinds[k]}, set())  # every kind was there
        self.assertNotIn("claim?", kinds)

    def test_ranges(self):
        self.assertEqual(history.ranges([9, 5, 6, 7]), "5 to 7, 9")


class HistoryCommand(Lab):
    def setUp(self):
        super().setUp()
        self.block([], self.addr("payer"), 2)
        self.paid = self.signed("payer", (), [(self.addr("me"), 7000)])
        self.block([self.paid])
        self.at = self.chain.height
        self.block([], count=8)

    def ask(self, *more, **how):
        return self.run_it("history", cli.format_address(self.addr("me")), *more, **how)

    def test_who_paid(self):
        out, stop = self.ask()
        self.assertIsNone(stop, out)
        self.assertIn(
            f"blocks 1 to {self.chain.height}, by the chain that your own node shows", out
        )
        self.assertIn(
            f"block {self.at}: RECEIVED  7000 coin from {cli.format_address(self.addr('payer'))}; "
            f"id {self.paid.txid.hex()}\n",
            out,
        )
        self.block([self.signed("payer", (), [(self.addr("me"), 5)])])
        self.assertRegex(self.ask()[0], r"RECEIVED  5 coin .*<- only 1 deep")
        self.assertIn("nothing", self.ask("--since", self.at + 1, "--to", self.at + 3)[0])
        self.assertIn("there is no block", self.ask("--since", 10**6)[1])

    def lie(self, answer):
        def mood(method, path, payload):
            if path.startswith(("/block/raw/", "/block/slim/")):  # the same lie in both forms
                status, reply = answer(bytes.fromhex(path.rsplit("/", 1)[1]))
                if "slim" in path and isinstance(reply.get("block"), str):
                    reply = {"slim": Block.decode(bytes.fromhex(reply["block"]), 64).slim().hex()}
                elif "slim" in path and "block" in reply:
                    reply = {"slim": reply["block"]}
                return status, reply

        self.mood = [mood, None]

    def test_a_node_cannot_leave_it_out(self):
        real = self.chain.blocks

        def without(block_hash):
            return 200, {"block": replace(real[block_hash], txs=()).encode().hex()}

        def another(block_hash):
            return 200, {"block": real[self.chain.main[1]].encode().hex()}

        for answer in (
            without,
            another,
            lambda h: (404, {"error": "not found"}),
            lambda h: (200, {"block": 5}),
        ):
            self.lie(answer)
            out, stop = self.ask("--since", self.at)
            self.assertNotIn("RECEIVED", out)
            self.assertIn("NOT WHOLE: no node showed block", stop or "")
            # Another node that shows it is enough.
            out, stop = self.ask("--since", self.at, stranger=True)
            self.assertIsNone(stop)
            self.assertIn("RECEIVED  7000 coin", out)

    def test_nobody_to_believe(self):
        out, stop = self.run_it(
            "history", cli.format_address(self.addr("me")), "--node", "http://n0", trust=False
        )
        self.assertIn("RECEIVED  7000", out)
        self.assertIn("do not go by this: NOT VOUCHED FOR", stop)

    def test_what_was_locked_before(self):
        self.lock(30)
        self.block([self.signed("me", (CLAIM, self.escrow, SECRET))])
        out = self.ask()[0]
        self.assertRegex(
            out, r"RECEIVED  \d+ coin that \w+ had locked; id \w+; escrow " + self.escrow.hex()
        )
        out = self.ask("--since", self.chain.height)[0]
        self.assertIn("claim or refund of what was locked before these blocks", out)


if __name__ == "__main__":
    unittest.main()
