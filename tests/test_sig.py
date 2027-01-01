"""Stage 1: the signature layer. Each test plays a forger and must lose."""

import os
import stat
import subprocess
import unittest

from hashchain import sig
from tests import slhdsa_reference
from tests.helpers import Key, key, program_only


class SignatureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.a, cls.b = key("alice"), key("bob")
        cls.msg = b"pay bob 5"
        cls.sig = sig.sign(cls.a.file, cls.msg)

    def ok(self, pub=None, msg=None, signature=None, suite=1):
        return sig.verify(suite, pub or self.a.pub, msg or self.msg, signature or self.sig)

    def test_honest_signature_verifies(self):
        self.assertTrue(self.ok())
        self.assertEqual(len(self.sig), 7856)
        self.assertEqual(len(self.a.pub), 32)

    def test_changed_message_rejected(self):
        self.assertFalse(self.ok(msg=b"pay bob 6"))

    def test_other_key_rejected(self):
        self.assertFalse(self.ok(pub=self.b.pub))

    def test_every_region_of_signature_matters(self):
        for position in (0, 16, 2000, 5000, len(self.sig) - 1):
            forged = bytearray(self.sig)
            forged[position] ^= 1
            self.assertFalse(self.ok(signature=bytes(forged)), position)

    def test_wrong_lengths_rejected(self):
        self.assertFalse(self.ok(signature=self.sig[:-1]))
        self.assertFalse(self.ok(signature=self.sig + b"\x00"))
        self.assertFalse(self.ok(signature=b"\x00"))
        self.assertFalse(self.ok(pub=self.a.pub[:-1]))
        self.assertFalse(self.ok(pub=self.a.pub + b"\x00"))

    def test_unknown_or_wrong_suite_rejected(self):
        self.assertFalse(self.ok(suite=99))
        self.assertFalse(self.ok(suite=2))

    def test_signing_is_randomized_and_both_verify(self):
        second = sig.sign(self.a.file, self.msg)
        self.assertTrue(self.ok(signature=second))

    def test_key_file_is_private_and_never_overwritten(self):
        self.assertEqual(stat.S_IMODE(os.stat(self.a.file).st_mode), 0o600)
        with self.assertRaises(FileExistsError):
            sig.generate_key(self.a.file)

    def test_larger_suites_round_trip(self):
        """Also checks our fixed key header against what OpenSSL itself writes."""
        for suite_id in (2, 3):
            k = Key(f"suite{suite_id}", suite_id)
            self.assertEqual(k.suite, suite_id)
            signature = sig.sign(k.file, self.msg)
            self.assertEqual(len(signature), sig.SUITES[suite_id].sig_len)
            self.assertTrue(sig.verify(suite_id, k.pub, self.msg, signature))
            self.assertFalse(sig.verify(suite_id, k.pub, self.msg + b"!", signature))

    def test_two_independent_verifiers_agree(self):
        """OpenSSL and a verifier written separately from FIPS 205 must give
        the same answer on honest signatures and on seeded random forgeries."""
        import random

        rng = random.Random(205)
        for suite_id in (1, 2, 3):
            k = Key(f"cross{suite_id}", suite_id)
            message = bytes(rng.randrange(256) for _ in range(rng.randrange(1, 200)))
            signature = sig.sign(k.file, message)
            self.assertTrue(slhdsa_reference.verify(suite_id, k.pub, message, signature))
            self.assertTrue(sig.verify(suite_id, k.pub, message, signature))
            for _ in range(12):
                forged = bytearray(signature)
                forged[rng.randrange(len(forged))] ^= 1 << rng.randrange(8)
                ours = sig.verify(suite_id, k.pub, message, bytes(forged))
                theirs = slhdsa_reference.verify(suite_id, k.pub, message, bytes(forged))
                self.assertEqual((ours, theirs), (False, False))
            wrong_key = bytearray(k.pub)
            wrong_key[rng.randrange(len(wrong_key))] ^= 1
            self.assertFalse(sig.verify(suite_id, bytes(wrong_key), message, signature))
            self.assertFalse(
                slhdsa_reference.verify(suite_id, bytes(wrong_key), message, signature)
            )

    def test_openssl_failure_never_counts_as_valid(self):
        real = sig._run
        sig._verified.clear()

        def broken(args):
            raise subprocess.TimeoutExpired("openssl", 1)

        sig._run = broken
        try:
            with program_only():
                self.assertRaises(sig.CannotCheck, self.ok)
        finally:
            sig._run = real


if __name__ == "__main__":
    unittest.main()
