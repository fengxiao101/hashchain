"""The program and a checker written from docs/spec.md alone, asked the same
questions (see bench/two_judges.py, which can go on for as long as you like)."""

import os
import subprocess
import sys
import unittest
from collections import Counter

from bench import two_judges
from checker import from_node, rules
from hashchain.chain import Header, Params, compute_next_target
from hashchain.node import Node
from hashchain.networks import cli_params
from tests.helpers import key

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


class TwoJudges(unittest.TestCase):
    def test_they_agree(self):
        seen = Counter()
        for seed in range(80):
            two_judges.judge(seed, seen)
        self.assertGreater(seen["blocks valid"], 1500)
        self.assertGreater(seen["blocks refused"], 500)
        for kind in (
            "payment",
            "issue",
            "transfer",
            "lock",
            "claim",
            "refund",
            "order",
            "deposit",
            "withdraw",
            "vault",
            "ask",
            "pay",
            "rescue",
        ):
            self.assertGreater(seen[kind + " taken"], 30, kind)

    def test_they_settle_trades_alike(self):
        seen = Counter()
        for seed in range(8000):
            two_judges.settle(seed, seen)
        for what in (
            "order done",
            "order in part",
            "order not done",
            "deposit done",
            "withdraw done",
        ):
            self.assertGreater(seen["settled: " + what], 1000, what)

    def test_a_difference_is_noticed(self):
        """Each of these is a slip that a program could have."""
        slips = {
            "FEE_KEPT": lambda: unittest.mock.patch.object(two_judges.c.exchange, "FEE_KEPT", 996),
            "deadline": lambda: unittest.mock.patch.object(two_judges.c, "_escrow_release", late),
            "work": lambda: unittest.mock.patch.object(two_judges.c, "work_of", lambda target: 1),
            "outputs": lambda: unittest.mock.patch.object(two_judges.c, "MAX_OUTPUTS", 31),
            "locked": lambda: unittest.mock.patch.object(two_judges.c.exchange, "LOCKED", 999),
            "ready": lambda: unittest.mock.patch.object(two_judges.c, "_vault_release", ready),
            "part": lambda: unittest.mock.patch.object(
                two_judges.c.exchange, "_part", lambda order, room: None
            ),
        }
        real = two_judges.c._escrow_release

        def late(state, tx, height):
            return real(state, tx, height + 1)  # one block out

        released = two_judges.c._vault_release

        def ready(state, tx, height):
            return released(state, tx, height + 1)

        for name, slip in slips.items():
            with slip(), self.assertRaises(two_judges.Disagree, msg=name):
                for seed in range(100):
                    for n in range(20):
                        two_judges.settle(20 * seed + n, Counter())
                    two_judges.judge(seed, Counter())

    def test_a_real_chain(self):
        """Real signatures, over HTTP, by the command."""
        params = cli_params("judged", 8, 10)
        n, k = Node(params), key("alice")
        self.addCleanup(n.stop)
        url = f"http://127.0.0.1:{n.start()}"
        while n.chain.height < 2:
            n.mine_one(k.addr)
        n.submit_tx(k.pay(key("bob").addr, 5000, 0, fee=10_000, params=params))
        while n.chain.height < 4:
            n.mine_one(k.addr)

        def ask(*more):
            return subprocess.run(
                [
                    sys.executable,
                    "-W",
                    "ignore",
                    "-m",
                    "checker.from_node",
                    url,
                    "--network",
                    "judged",
                    *more,
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=120,
            )

        good = ask("--bits", "8", "--memory", "0")
        self.assertIn("4 blocks with 1 payments: every rule kept", good.stdout, good.stderr)
        self.assertIn(n.chain.tip.hex(), good.stdout)
        self.assertEqual(good.returncode, 0)
        # another network's rules
        self.assertEqual(ask("--bits", "9", "--memory", "0").returncode, 1)

    def test_the_difficulty_can_rise(self):
        """C369. As quickly as blocks may follow one another, whatever the
        spacing, it must become harder."""
        with self.assertRaises(ValueError):
            Params(name="x", block_seconds=1)
        for spacing in (2, 3, 10, 86_400):
            p, held = Params(name="x", difficulty_bits=20, block_seconds=spacing), {}
            h = Header(
                p.chain_id,
                0,
                bytes(32),
                bytes(32),
                bytes(32),
                bytes(32),
                0,
                p.initial_target,
                bytes(32),
                0,
            )
            for _ in range(200):
                held[h.hash] = h
                h = Header(
                    p.chain_id,
                    h.height + 1,
                    h.hash,
                    bytes(32),
                    bytes(32),
                    bytes(32),
                    h.timestamp + 1,
                    compute_next_target(p, h, held.get),
                    bytes(32),
                    0,
                )
            self.assertLess(h.target, p.initial_target // 10, spacing)


assert from_node and rules
if __name__ == "__main__":
    unittest.main()
