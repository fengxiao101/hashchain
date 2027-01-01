"""A stranger who pushes bent payments and blocks at a node.

A signature check is the dearest thing a stranger can ask for, and an entry
in the pool the scarcest. So both are counted here, over streams of junk made
from real payments and real blocks:
- a refused message leaves the node exactly as it was: chain, balances, pool;
- what is not refused is a payment the sender did sign, once;
- signatures that turn out false are checked at most `STRIKES` times and then
  one at a time; a message that breaks any other rule costs no check at all."""

import random
import unittest
from collections import Counter
from dataclasses import replace
from unittest import mock

from hashchain import node as node_module
from hashchain import sig
from hashchain.chain import (
    CLAIM,
    DEPOSIT,
    ISSUE,
    LOCK,
    ORDER,
    REFUND,
    TRANSFER,
    WITHDRAW,
    ZERO_HASH,
    Params,
    address,
    mine,
)
from hashchain.encoding import H
from hashchain.node import Node
from tests.helpers import Clock
from tests.test_always import fast_signatures, signed

P = Params(
    name="pushers", difficulty_bits=4, entry_cost=2000, min_new_account=10, max_txs=32, reward=10**8
)
STRANGER = "192.0.2.7"


def addr(who):
    return address(1, who.to_bytes(32, "big"))


class Pushers(unittest.TestCase):
    def setUp(self):
        fast_signatures(self)
        real, self.checks = sig.verify, []

        def counted(suite, pk, message, given):
            good = real(suite, pk, message, given)
            self.checks.append(good)
            return good

        patch = mock.patch.object(sig, "verify", counted)
        patch.start()
        self.addCleanup(patch.stop)

    def world(self, seed):
        rng = random.Random(seed)
        n = Node(P, clock=Clock())
        self.addCleanup(n.stop)

        def block(txs=()):
            made = mine(n.chain.build_block(addr(1), txs), 0, 10**7)
            n.submit_block(made, relay=False)
            return made

        block()
        issue = signed(P, 1, 0, 900, (), (ISSUE, b"gold", 10**9))
        block([issue])
        token = H(b"token", issue.txid)
        block([signed(P, 1, 1, 900, [(addr(w), 10**6) for w in range(2, 9)])])
        block(
            [
                signed(P, 1, 2, 900, [(addr(w), 10**6) for w in range(2, 9)], (TRANSFER, token)),
                signed(P, 1, 3, 900, (), (DEPOSIT, token, 10**6, 10**6, 1)),
            ]
        )

        def payment(who, number):
            action = rng.choice(
                (
                    (),
                    (),
                    (TRANSFER, token),
                    (LOCK, rng.choice((ZERO_HASH, token)), 500, addr(3), bytes(32), 60),
                    (ORDER, token, rng.random() < 0.5, 900, 1),
                    (DEPOSIT, token, 900, 900, 1),
                    (WITHDRAW, token, 5, 1, 1),
                    (CLAIM, bytes(32), bytes(32)),
                    (REFUND, bytes(32)),
                    (ISSUE, b"x", 5),
                )
            )
            outputs = (
                [(addr(rng.randrange(2, 9)), rng.randrange(1, 9000))]
                if action[:1] in ((), (TRANSFER,))
                else ()
            )
            return signed(
                P,
                who,
                number,
                rng.choice((0, 900, 900, 5000, 2**64 - 1)),
                outputs,
                action,
                rng.choice((0, 0, 3, 40, 2**64 - 1)),
            )

        def bent(raw: bytes) -> object:
            data = bytearray(raw)
            for _ in range(rng.choice((1, 1, 2, 9))):
                how, at = rng.randrange(6), rng.randrange(len(data))
                if how < 3:
                    data[at] ^= 1 << rng.randrange(8)
                elif how == 3:
                    del data[at : at + rng.randrange(1, 40)]
                elif how == 4:
                    data[at:at] = rng.randbytes(rng.randrange(1, 40))
                else:
                    data[at:at] = data[at : at + 100]
                if not data:
                    break
            return rng.choice(
                (data.hex(), data.hex(), data.hex(), None, 7, "zz", [data.hex()], data.hex() + "0")
            )

        seen, taken = Counter(), {}
        for step in range(160):
            before = (n.chain.tip, n.chain.state().root(), dict(n.pool.items), len(n.chain.blocks))
            checked = len(self.checks)
            who = rng.randrange(2, 9)
            tx = payment(who, n.chain.account(addr(who))[1] + rng.choice((0, 0, 0, 1, 5)))
            what = rng.choice(("tx", "tx", "bent tx", "bent tx", "false", "block", "bent block"))
            path, field, raw = "/tx", "tx", tx.encode().hex()
            if what == "bent tx":
                raw = bent(tx.encode())
            elif what == "false":
                raw = replace(tx, sig=rng.randbytes(len(tx.sig))).encode().hex()
            elif "block" in what:
                made = n.chain.build_block(addr(1), [])
                # its own payments, true or not, and what it likes in the header
                if rng.random() < 0.7:
                    made = replace(made, txs=(tx,) * rng.randrange(3))
                made = mine(made, 0, 10**7)
                path, field = "/block", "block"
                raw = made.encode().hex() if what == "block" else bent(made.encode())
            try:
                code, _ = n.handle_post(path, {field: raw}, source=STRANGER)
            except (ValueError, KeyError, IndexError, TypeError):  # what net.py answers with 400
                code = 400
            seen[what, code] += 1
            after = (n.chain.tip, n.chain.state().root(), dict(n.pool.items), len(n.chain.blocks))
            where = f"seed {seed} step {step} {what} {code}"
            if code != 200:
                self.assertEqual(before, after, where)
            else:
                for (sender, number), waiting in n.pool.items.items():
                    if (sender, number) not in before[2]:
                        self.assertTrue(node_module.verify_tx(waiting.tx), where)
            cost = self.checks[checked:]
            self.assertLessEqual(len(cost), 2 if path == "/tx" else 1, where)
            if n.refused(STRANGER):
                n._strikes.clear()  # a minute later
        n.pool.check(n.chain.state(), n.chain.height + 1)
        return seen

    def test_streams_of_junk(self):
        total = Counter()
        with mock.patch.object(node_module.time, "sleep", lambda seconds: None):
            for seed in range(12):
                total += self.world(seed)
        for what in ("tx", "block"):
            self.assertGreater(total[what, 200], 20, total)  # it was not all refused
            self.assertGreater(total["bent " + what, 400], 100, total)

    def test_false_signatures_are_not_checked_for_ever(self):
        """300 payments with everything right but the signature."""
        n = Node(P, clock=Clock())
        self.addCleanup(n.stop)
        n.submit_block(mine(n.chain.build_block(addr(2)), 0, 10**7), relay=False)
        for i in range(300):
            tx = replace(signed(P, 2, 0, 900 + i, [(addr(3), 500)]), sig=i.to_bytes(7856, "big"))
            penalised = n.refused(STRANGER)
            self.assertEqual(penalised, i >= node_module.STRIKES)
            lanes = []
            with mock.patch.object(
                n, "_slow_lane", side_effect=lambda source: lanes.append(source) or iter(())
            ):
                try:
                    n.handle_post("/tx", {"tx": tx.encode().hex()}, source=STRANGER)
                except (TypeError, AttributeError):
                    pass  # it went to the slow lane, which is not there now
            self.assertEqual(bool(lanes), penalised)
        self.assertLessEqual(len(self.checks), node_module.STRIKES)


if __name__ == "__main__":
    unittest.main()
