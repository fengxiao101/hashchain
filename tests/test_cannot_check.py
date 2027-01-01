"""A machine that cannot check a signature must not say that it is bad.

Found by going through the open list (O26): with a full temp folder, or an
OpenSSL that stopped working, a running node called every honest block and
payment invalid, held it against whoever sent them, and lost the payments
it had saved. Everything it cannot check is still refused.
"""

import errno
import os
import subprocess
import tempfile
import unittest
from unittest import mock

from hashchain import sig
from hashchain.chain import Invalid
from hashchain.node import STRIKES, Node
from tests.helpers import PARAMS, Clock, key, mine, program_only


def full_disk(*args, **kwargs):
    raise OSError(errno.ENOSPC, "No space left on device")


WAYS = {
    "temp folder full": lambda: mock.patch.object(sig.tempfile, "TemporaryDirectory", full_disk),
    "OpenSSL hangs": lambda: mock.patch.object(
        sig, "_run", mock.Mock(side_effect=subprocess.TimeoutExpired("openssl", 30))
    ),
    "OpenSSL is gone": lambda: mock.patch.object(
        sig, "_run", mock.Mock(side_effect=FileNotFoundError(2, "gone"))
    ),
    "OpenSSL fails for its own reasons": lambda: mock.patch.object(
        sig,
        "_run",
        mock.Mock(return_value=subprocess.CompletedProcess([], 1, b"", b"cannot allocate")),
    ),
}


class CannotCheck(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.alice, cls.bob = key("alice"), key("bob")

    def setUp(self):
        patch = program_only()
        patch.start()
        self.addCleanup(patch.stop)
        self.clock = Clock()
        self.other = Node(PARAMS, clock=self.clock)  # the honest rest of the network
        self.other.submit_block(self.block(), relay=False)
        self.addCleanup(self.other.stop)
        sig._verified.clear()

    def block(self, *txs):
        self.clock.now += PARAMS.block_seconds
        return mine(self.other.chain.build_block(self.alice.addr, txs))

    def payment(self, nonce=0):
        return self.alice.pay(self.bob.addr, 1000, nonce, fee=900)

    def follower(self, folder=None, **kwargs):
        node = Node(PARAMS, folder, clock=self.clock, **kwargs)
        self.addCleanup(node.stop)
        for h in self.other.chain.main[1:]:
            node.submit_block(self.other.chain.blocks[h], relay=False)
        return node

    def test_a_good_block_is_not_called_bad(self):
        node, block = self.follower(), self.block(self.payment())
        self.other.submit_block(block, relay=False)
        for way, broken in WAYS.items():
            with self.subTest(way):
                sig._verified.clear()
                with broken():
                    status, reply = node.handle_post(
                        "/block", {"block": block.encode().hex()}, "10.0.0.1"
                    )
                self.assertEqual(status, 503, reply)
                self.assertIn("cannot check", reply["error"])
                self.assertEqual(node.chain.height, 1, "refused all the same")
                self.assertIsNotNone(
                    node.handle_get("/status")[1]["check_error"], "the operator is not told"
                )
                self.assertFalse(node._bad_blocks, "remembered as bad")
        # The moment the machine is well again the block is taken.
        self.assertEqual(
            node.handle_post("/block", {"block": block.encode().hex()}, "10.0.0.1")[0], 200
        )
        self.assertEqual(node.chain.tip, self.other.chain.tip)
        self.assertIsNone(node.handle_get("/status")[1]["check_error"])

    def test_nobody_is_blamed_for_it(self):
        node, tx = self.follower(), self.payment()
        for way, broken in WAYS.items():
            with self.subTest(way), broken():
                for _ in range(STRIKES + 1):
                    status, _ = node.handle_post("/tx", {"tx": tx.encode().hex()}, "10.0.0.1")
                    self.assertEqual(status, 503)
                self.assertFalse(node.refused("10.0.0.1"))
        self.assertEqual(node.handle_post("/tx", {"tx": tx.encode().hex()}, "10.0.0.1")[0], 200)

    def test_saved_payments_are_not_thrown_away(self):
        with tempfile.TemporaryDirectory() as folder:
            node = self.follower(folder)
            node.handle_post("/tx", {"tx": self.payment().encode().hex()}, "10.0.0.1")
            node.stop()
            with open(os.path.join(folder, "pool.dat"), "rb") as f:
                before = f.read()
            self.assertGreater(len(before), 7000)
            sig._verified.clear()
            real, calls = sig._run, []

            def later(args, *rest, **kwargs):  # it passes the self-test, and then breaks
                calls.append(args[1])
                if calls.count("-verify") > 1:
                    raise subprocess.TimeoutExpired("openssl", 30)
                return real(args, *rest, **kwargs)

            with (
                mock.patch.object(sig, "_run", later),
                self.assertRaisesRegex(RuntimeError, "cannot check"),
            ):
                Node(PARAMS, folder, clock=self.clock)
            with open(os.path.join(folder, "pool.dat"), "rb") as f:
                self.assertEqual(f.read(), before)
            again = Node(PARAMS, folder, clock=self.clock)
            self.addCleanup(again.stop)
            self.assertEqual(len(again.pool), 1)

    def test_a_full_check_that_breaks_half_way_does_not_shorten_the_chain(self):
        with tempfile.TemporaryDirectory() as folder:
            node = self.follower(folder)
            for n in range(3):
                block = self.block(self.payment(n))
                self.other.submit_block(block, relay=False)
                node.submit_block(block, relay=False)
            node.stop()
            sig._verified.clear()
            real, calls = sig._run, []

            def later(args, *rest, **kwargs):
                calls.append(args[1])
                if calls.count("-verify") == 3:
                    raise subprocess.TimeoutExpired("openssl", 30)
                return real(args, *rest, **kwargs)

            with (
                mock.patch.object(sig, "_run", later),
                self.assertRaisesRegex(RuntimeError, "cannot check"),
            ):
                Node(PARAMS, folder, clock=self.clock, full_check=True)
            again = Node(PARAMS, folder, clock=self.clock, full_check=True)
            self.addCleanup(again.stop)
            self.assertEqual(again.chain.tip, self.other.chain.tip)

    def test_nothing_a_stranger_sends_looks_like_a_broken_machine(self):
        """Or junk would be free: neither remembered nor held against them."""
        suite, good = sig.SUITES[self.alice.suite], sig.sign(self.alice.file, b"m")
        size = suite.sig_len
        for pubkey in (
            self.alice.pub,
            bytes(suite.pk_len),
            b"\xff" * suite.pk_len,
            os.urandom(suite.pk_len),
        ):
            for signature in (
                bytes(size),
                b"\xff" * size,
                os.urandom(size),
                good[::-1],
                good[:-1] + bytes([good[-1] ^ 1]),
            ):
                for message in (b"", b"m", bytes(5000)):
                    self.assertFalse(sig.verify(self.alice.suite, pubkey, message, signature))


if __name__ == "__main__":
    unittest.main()
