"""OpenSSL as a library (`hashchain/library.py`): it says yes to what the
program says yes to, and a library that lies, breaks or is missing changes
no verdict."""

import os
import random
import subprocess
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest import mock

from hashchain import library, sig
from tests import test_nist_vectors as nist
from tests.helpers import Key, key


def fresh():
    """The library of this machine, as it is right after the start."""
    out = subprocess.run([sig.openssl(), "version"], capture_output=True, text=True).stdout
    return library.beside(sig.openssl(), out.split(" (Library:")[0].strip())


def refuse_to_run(*args, **kwargs):
    raise AssertionError("a program was started")


@unittest.skipIf(fresh() is None, "no library beside this OpenSSL")
class Library(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        k = key("alice")
        cls.pub, cls.message = k.pub, b"a payment"
        cls.signature = sig.sign(k.file, cls.message)

    def setUp(self):
        sig._verified.clear()
        self.addCleanup(sig._verified.clear)

    def using(self, lib):
        return mock.patch.object(sig, "_library", return_value=lib)

    def verify(self, signature=None):
        sig._verified.clear()
        return sig.verify(1, self.pub, self.message, signature or self.signature)

    def forged(self, seed=0):
        rng, forged = random.Random(seed), bytearray(self.signature)
        forged[rng.randrange(len(forged))] ^= 1 << rng.randrange(8)
        return bytes(forged)

    def test_after_the_first_no_program_is_started(self):
        with self.using(fresh()):
            self.assertTrue(self.verify())
            with mock.patch.object(sig, "_run", refuse_to_run):
                self.assertTrue(self.verify())
                with self.assertRaisesRegex(AssertionError, "started"):
                    self.verify(self.forged())  # a no is the program's to say

    @unittest.skipUnless(
        os.path.exists(os.path.join(nist.FOLDER, "prompt.json")), "no NIST vectors"
    )
    def test_nists_verdict_on_every_case(self):
        lib, exact, yes = fresh(), 0, 0
        for tc, suite, internal, pk, m, ctx, s, verdict in nist.load():
            if len(pk) != suite.pk_len or len(s) != suite.sig_len or not m:
                continue
            got = lib._says_good(suite.name, pk, m, s)
            fits = not internal and not ctx  # (else asked as if there were no context)
            self.assertEqual(got, verdict and fits, tc)
            exact, yes = exact + fits, yes + got
        self.assertGreater(exact, 0)

    def test_the_same_verdict_as_the_program(self):
        lib = fresh()
        for suite_id in (1, 2, 3):
            suite, k = sig.SUITES[suite_id], Key(f"library{suite_id}", suite_id)
            rng = random.Random(suite_id)
            for size in (1, 31, 32, 200, 70_000):
                message = rng.randbytes(size)
                s = sig.sign(k.file, message)
                self.assertTrue(lib._says_good(suite.name, k.pub, message, s))
                for _ in range(10):
                    at, bit = rng.randrange(len(s)), 1 << rng.randrange(8)
                    self.assertFalse(
                        lib._says_good(
                            suite.name, k.pub, message, s[:at] + bytes([s[at] ^ bit]) + s[at + 1 :]
                        )
                    )
                self.assertFalse(lib._says_good(suite.name, k.pub, message + b"x", s))
                self.assertFalse(
                    lib._says_good(suite.name, bytes([k.pub[0] ^ 1]) + k.pub[1:], message, s)
                )
            for junk in (
                b"",
                b"x",
                s[:-1],
                s + b"x",
                rng.randbytes(len(s)),
                bytes(len(s)),
                b"\xff" * len(s),
            ):
                self.assertFalse(lib._says_good(suite.name, k.pub, message, junk))
            self.assertFalse(lib._says_good(suite.name, k.pub[:-1], message, s))
        self.assertFalse(lib._says_good("no such name", k.pub, message, s))

    def test_a_library_that_says_yes_to_all_is_never_believed(self):
        lib = fresh()
        with self.using(lib), mock.patch.object(lib, "_says_good", return_value=True):
            for seed in range(3):
                self.assertFalse(self.verify(self.forged(seed)))
            self.assertTrue(self.verify())
            self.assertEqual(lib._shown, set())  # it said yes to a changed one too
            self.assertFalse(self.verify(self.forged()))

    def test_a_library_that_says_no_or_breaks_costs_only_time(self):
        lib = fresh()
        with self.using(lib):
            with mock.patch.object(lib, "_says_good", return_value=False):
                self.assertTrue(self.verify())
            for name in (
                "EVP_PKEY_new_raw_public_key_ex",
                "EVP_MD_CTX_new",
                "EVP_DigestVerifyInit_ex",
                "EVP_DigestVerify",
            ):
                broken = mock.Mock(wraps=lib._lib)
                setattr(
                    broken,
                    name,
                    mock.Mock(return_value=0 if name.startswith("EVP_Digest") else None),
                )
                with mock.patch.object(lib, "_lib", broken):
                    self.assertTrue(self.verify(), name)
                    self.assertFalse(self.verify(self.forged()), name)
                setattr(
                    broken,
                    name,
                    mock.Mock(return_value=-1 if name.startswith("EVP_Digest") else None),
                )
                with mock.patch.object(lib, "_lib", broken):
                    self.assertFalse(self.verify(self.forged()), name)

    def test_what_is_not_that_openssl_is_not_used(self):
        # another version
        self.assertIsNone(library.beside(sig.openssl(), "OpenSSL 3.5.0 8 Apr 2025"))
        with tempfile.TemporaryDirectory() as folder:
            os.makedirs(os.path.join(folder, "bin"))
            os.makedirs(os.path.join(folder, "lib"))
            program = os.path.join(folder, "bin", "openssl")
            self.assertIsNone(library.beside(program, "OpenSSL x"))
            for name in ("libcrypto.3.dylib", "libcrypto.so.3"):
                with open(os.path.join(folder, "lib", name), "w") as f:
                    f.write("not a library")
            self.assertIsNone(library.beside(program, "OpenSSL x"))
        with (
            mock.patch.object(library, "beside", return_value=None),
            mock.patch.object(sig, "_libraries", {}),
        ):
            self.assertTrue(self.verify())
            self.assertFalse(self.verify(self.forged()))

    def test_many_at_once(self):
        with self.using(fresh()), ThreadPoolExecutor(16) as crew:
            self.assertTrue(self.verify())

            def one(i):
                signature = self.signature if i % 8 else self.forged(i)
                key_and_all = 1, self.pub, self.message, signature
                sig._verified.clear()
                return sig.verify(*key_and_all) == bool(i % 8)

            self.assertTrue(all(crew.map(one, range(800))))


if __name__ == "__main__":
    unittest.main()
