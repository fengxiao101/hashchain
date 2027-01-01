"""Passphrase-protected key files. The attacker has a copy of the file."""

import os
import subprocess
import tempfile
import unittest
from unittest import mock

from hashchain import sig


class EncryptedKeyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.path = os.path.join(cls.tmp.name, "locked.pem")
        cls.passphrase = "correct horse battery"
        sig.generate_key(cls.path, 1, cls.passphrase)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_file_is_encrypted_with_a_slow_key_derivation(self):
        raw = open(self.path, "rb").read()
        self.assertTrue(raw.startswith(sig.ENCRYPTED_HEADER))
        self.assertNotIn(b"BEGIN PRIVATE KEY", raw)
        self.assertTrue(sig.is_encrypted(self.path))
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)
        listing = subprocess.run(
            [sig.openssl(), "asn1parse", "-in", self.path], capture_output=True
        ).stdout
        self.assertIn(b"PBKDF2", listing)
        self.assertIn(b"hmacWithSHA512", listing)
        self.assertIn(b"aes-256-cbc", listing)
        self.assertIn(b":0F4240", listing)  # one million rounds

    def test_signs_with_the_passphrase_and_verifies(self):
        suite_id, pubkey = sig.public_key(self.path, self.passphrase)
        signature = sig.sign(self.path, b"message", self.passphrase)
        self.assertTrue(sig.verify(suite_id, pubkey, b"message", signature))
        self.assertFalse(sig.verify(suite_id, pubkey, b"other", signature))

    def test_no_or_wrong_passphrase_gives_nothing(self):
        for attempt in (None, "wrong passphrase", self.passphrase + " ", self.passphrase.upper()):
            with self.assertRaises(sig.SignatureError):
                sig.sign(self.path, b"message", attempt)
            with self.assertRaises(sig.SignatureError):
                sig.public_key(self.path, attempt)

    def test_weak_or_malformed_passphrases_are_refused(self):
        for bad in ("short", "", "line\nbreak here", "nul\x00inside!", "x" * 300, 12345678):
            with self.assertRaises(sig.SignatureError):
                sig.generate_key(os.path.join(self.tmp.name, "never.pem"), 1, bad)
            self.assertFalse(os.path.exists(os.path.join(self.tmp.name, "never.pem")))

    def test_passphrase_and_key_never_appear_on_a_command_line_or_on_disk(self):
        seen, real = [], subprocess.run

        def spy(args, **kwargs):
            seen.append((list(args), dict(os.environ)))
            return real(args, **kwargs)

        with mock.patch.object(subprocess, "run", spy):
            sig.sign(self.path, b"message", self.passphrase)
        self.assertTrue(seen)
        for args, env in seen:
            self.assertFalse(any(self.passphrase in str(a) for a in args))
            self.assertFalse(any(self.passphrase in v for v in env.values()))
            self.assertFalse(any("PRIVATE KEY" in str(a) for a in args))
        # Nothing was left behind beside the key or in the temp folder.
        self.assertEqual(sorted(os.listdir(self.tmp.name)), ["locked.pem"])

    def test_existing_key_is_never_overwritten(self):
        before = open(self.path, "rb").read()
        with self.assertRaises(FileExistsError):
            sig.generate_key(self.path, 1, "another passphrase")
        self.assertEqual(open(self.path, "rb").read(), before)

    def test_plain_keys_still_work_and_say_so(self):
        path = os.path.join(self.tmp.name, "plain.pem")
        try:
            sig.generate_key(path, 1)
            self.assertFalse(sig.is_encrypted(path))
            suite_id, pubkey = sig.public_key(path)
            self.assertTrue(sig.verify(suite_id, pubkey, b"m", sig.sign(path, b"m")))
        finally:
            os.unlink(path)


def _count_many(path, times):
    for _ in range(times):
        sig._count_use(path)


class BusyMachine(unittest.TestCase):
    def test_signing_survives_the_stdin_race(self):
        """Found in a live run: on a busy Mac, OpenSSL's opening of
        /dev/stdin fails about once in 1,500 times, and a node refused to
        start. That failure is tried again; every other one is not."""
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "k.pem")
            sig.generate_key(path)
            suite_id, pubkey = sig.public_key(path)
            real, seen = sig._run, []

            def racy(args, **kwargs):
                if args[:2] == ["pkeyutl", "-sign"]:
                    seen.append(1)
                    if len(seen) < 4:
                        return subprocess.CompletedProcess(
                            args, 1, b"", b"/dev/stdin: Bad file descriptor"
                        )
                return real(args, **kwargs)

            with mock.patch.object(sig, "_run", racy):
                signature = sig.sign(path, b"m")
            self.assertEqual(len(seen), 4)
            self.assertTrue(sig.verify(suite_id, pubkey, b"m", signature))
            broken = subprocess.CompletedProcess([], 1, b"", b"something else")
            calls = []

            def failing(args, **kwargs):
                if args[0] == "pkeyutl":
                    calls.append(1)
                    return broken
                return real(args, **kwargs)

            with mock.patch.object(sig, "_run", failing), self.assertRaises(sig.SignatureError):
                sig.sign(path, b"m")
            self.assertEqual(len(calls), 1)


class UseCounterTests(unittest.TestCase):
    """The count of signatures made by an experimental key (it wears out).
    Found by review: two signers at once lost counts, and a planted link
    redirected the write."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.key = os.path.join(self.tmp.name, "k.key")
        open(self.key, "w").close()

    def count(self):
        with open(self.key + ".uses") as f:
            return int(f.read())

    def test_signers_at_once_lose_no_counts(self):
        import subprocess as real_subprocess
        import sys

        code = (
            "import sys; sys.path.insert(0, '.'); from hashchain import sig\n"
            "for _ in range(100): sig._count_use(sys.argv[1])"
        )
        workers = [real_subprocess.Popen([sys.executable, "-c", code, self.key]) for _ in range(4)]
        self.assertEqual([w.wait(120) for w in workers], [0, 0, 0, 0])
        self.assertEqual(self.count(), 400)
        left = [n for n in os.listdir(self.tmp.name) if n.startswith(".uses-")]
        self.assertEqual(left, [])

    def test_planted_links_are_not_followed(self):
        victim = os.path.join(self.tmp.name, "victim")
        with open(victim, "w") as f:
            f.write("precious")
        os.symlink(victim, self.key + ".uses.tmp")  # the old temp name
        sig._count_use(self.key)
        self.assertEqual(open(victim).read(), "precious")
        self.assertFalse(os.path.islink(self.key + ".uses"))
        os.unlink(self.key + ".uses")
        os.symlink(victim, self.key + ".uses")  # the count file itself
        with self.assertRaises(sig.SignatureError):
            sig._count_use(self.key)
        self.assertEqual(open(victim).read(), "precious")

    def test_only_a_plain_count_is_accepted(self):
        for junk in ("-1000000", "+5", "1e3", "5 5", "", "x", "１２"):
            with open(self.key + ".uses", "w") as f:
                f.write(junk)
            with self.assertRaises(sig.SignatureError):
                sig._count_use(self.key)

    def test_stops_at_the_limit(self):
        with open(self.key + ".uses", "w") as f:
            f.write(str(sig.LEAN_KEY_USES - 1))
        sig._count_use(self.key)
        with self.assertRaisesRegex(sig.SignatureError, "too many times"):
            sig._count_use(self.key)


if __name__ == "__main__":
    unittest.main()
