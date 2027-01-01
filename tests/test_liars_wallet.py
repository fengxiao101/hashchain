"""A node somebody named, that lies to the wallet's commands about everything:
status, headers, proofs, fees, blocks. Beside an honest node of the user's
own, whatever a command prints must be so, and what it sends must be what it
would have sent without the liar. Never may it end in a crash."""

import random
import re
import unittest
from collections import Counter
from unittest import mock

from hashchain.chain import DEPOSIT, ISSUE, LOCK, TRANSFER, ZERO_HASH
from hashchain.encoding import H
from hashchain.node import Node
from hashchain.state import token_balance_key
from .helpers import cli
from tests.test_fourteenth_review import Lab

ODD = (
    None,
    True,
    -1,
    0,
    1,
    7,
    2**63,
    2**70,
    1.5,
    "",
    "0",
    "x" * 9,
    "\x1b[2J",
    "00" * 32,
    [],
    [1],
    {},
    {"a": []},
)


def bend(value, rng, depth=0):
    """The same answer with something wrong in it, somewhere."""
    if isinstance(value, dict) and value and rng.random() < 0.9:
        value, key = dict(value), rng.choice(list(value))
        if rng.random() < 0.15:
            del value[key]
        else:
            value[key] = bend(value[key], rng, depth + 1)
        return value
    if isinstance(value, list) and value and rng.random() < 0.8:
        value, at = list(value), rng.randrange(len(value))
        how = rng.randrange(5)
        if how == 0:
            return value * rng.choice((2, 300))
        if how == 1:
            return value[:at]
        if how == 2:
            return rng.sample(value, len(value))
        value[at] = bend(value[at], rng, depth + 1)
        return value
    if type(value) is int and rng.random() < 0.7:
        return rng.choice((value + 1, value - 1, value * 10, value // 2, -value, 10**9))
    if isinstance(value, str) and value and rng.random() < 0.8:
        at = rng.randrange(len(value))
        return rng.choice(
            (
                value[:at] + rng.choice("0123456789abcdefg") + value[at + 1 :],
                value[:at],
                value + "00",
                value * 2,
            )
        )
    return rng.choice(ODD)


class LiarsToWallets(Lab):
    def setUp(self):
        patch = mock.patch.object(Node, "MIN_FEE_RATE", 100)  # (the other tests run without fees)
        patch.start()
        self.addCleanup(patch.stop)
        super().setUp()
        for who in ("me", "other"):
            self.block([], self.addr(who), 2)
        issue = self.signed("me", (ISSUE, b"gold", 10**9))
        self.block([issue])
        self.token = H(b"token", issue.txid)
        self.block([self.signed("me", (DEPOSIT, self.token, 10**7, 10**7, 1))])
        lock = self.signed(
            "other", (LOCK, ZERO_HASH, 5000, self.addr("me"), bytes(32), self.chain.height + 500)
        )
        self.block([lock])
        self.escrow = H(b"escrow", lock.txid)
        self.block([self.signed("me", (TRANSFER, self.token), [(self.addr("other"), 77)])])
        self.block([], count=8)

    def test_all_commands(self):
        me, other = (cli.format_address(self.addr(w)) for w in ("me", "other"))
        t, seen = self.token.hex(), Counter()
        reads = (
            ("verify-balance", me),
            ("verify-balance", other, "--token", t),
            ("history", other),
            ("pool", t),
            ("escrow", self.escrow.hex()),
            ("verify-balance", other, "--confirmations", 0),
        )
        truth = [self.run_it(*argv) for argv in reads]
        self.assertEqual([stop for _, stop in truth], [None] * len(reads), truth)

        def plain(text):  # but for the notes about nodes that were not followed, and seconds
            return [
                re.sub(r"\d+ seconds", "", line)
                for line in text.splitlines()
                if not line.startswith("note: ")
            ]

        for seed in range(150):
            rng = random.Random(seed)

            def lie(method, path, payload):
                if rng.random() < 0.1:
                    raise rng.choice((OSError("gone"), ValueError("junk")))
                if method == "POST":
                    return rng.choice(
                        (
                            (200, {}),
                            (400, {"error": "\x1b[2J no"}),
                            (503, {}),
                            (200, {"txid": "00" * 32}),
                        )
                    )
                status, reply = self.nodes[1].handle_get(path)
                reply = bend(reply, rng) if rng.random() < 0.8 else reply
                if not isinstance(reply, dict):
                    raise ValueError("response is not an object")  # as net.http_json does
                return (status if rng.random() < 0.9 else rng.choice((404, 500, 200))), reply

            self.mood = [None, lie]
            which = rng.randrange(len(reads) + 1)
            if which < len(reads):
                out, stop = self.run_it(*reads[which], stranger=True)
                self.assertIsNone(stop, (seed, out))
                self.assertEqual(plain(out), plain(truth[which][0]), seed)
            else:
                height, held = self.chain.height, self.chain.account(self.addr("me"))
                out, stop = self.run_it(
                    "send", self.key("me"), other, 10**4 + seed, "--wait", 0, stranger=True
                )
                self.assertIsNone(stop, (seed, out))
                (tx,) = self.nodes[0].pool.payments()
                self.assertEqual(
                    (tx.nonce, tx.outputs), (held[1], ((self.addr("other"), 10**4 + seed),)), seed
                )
                self.assertEqual(tx.fee, -(-len(tx.encode()) * 100 // 1000), seed)
                self.assertIn(tx.expires - height, range(100, 201), seed)
                self.mood = [None, None]
                self.block()
                truth = [self.run_it(*argv) for argv in reads]
            self.assertNotIn("\x1b", out + (stop or ""), seed)
            seen[which] += 1
        self.assertEqual(len(seen), len(reads) + 1)
        self.assertEqual(self.chain.state()[token_balance_key(self.token, self.addr("other"))], 77)


if __name__ == "__main__":
    unittest.main()
