"""A key on paper: what is written down by hand must come back as the same
key, and every slip must be found in the line it is in."""

import os
import random
import tempfile
import unittest
from unittest import mock

from hashchain import paper, sig
from tests.helpers import fresh_wallet
from tests.test_wallet import run


def read(sheet):
    found = paper.Sheet(sheet[0])
    for line in sheet[1:]:
        found.add(line)
    return found.kind, found.finish()


class Sheets(unittest.TestCase):
    def setUp(self):
        self.rng = random.Random(4)

    def test_every_length(self):
        for size in range(1, 200):
            secret = (
                self.rng.randbytes(size) if hasattr(self.rng, "randbytes") else os.urandom(size)
            )
            sheet = paper.lines_of(size % 5, secret)
            self.assertEqual(read(sheet), (size % 5, secret))
            self.assertEqual(len(sheet), 1 + -(-size // paper.HELD))

    def test_as_people_write(self):
        sheet = paper.lines_of(1, bytes(range(64)))
        for change in (
            str.lower,
            lambda s: s.replace(" ", ""),
            lambda s: s.replace(" ", "-"),
            lambda s: s.replace("0", "O"),
            lambda s: s.replace("1", "l"),
            lambda s: f"  {s}\t",
        ):
            self.assertEqual(read([change(line) for line in sheet]), (1, bytes(range(64))))

    def test_every_single_slip_is_found_in_its_line(self):
        """One letter wrong, two neighbours swapped, one left out or put in
        twice: at every place of every line."""
        sheet = [line.replace(" ", "") for line in paper.lines_of(1, os.urandom(64))]
        tried = missed = 0
        for place, line in enumerate(sheet):
            size = paper.HELD if place < 7 else 4
            wrong = {line[:i] + c + line[i + 1 :] for i in range(len(line)) for c in paper.LETTERS}
            wrong |= {
                line[:i] + line[i + 1] + line[i] + line[i + 2 :] for i in range(len(line) - 1)
            }
            wrong |= {line[:i] + line[i + 1 :] for i in range(len(line))} | {
                line[:i] + line[i] + line[i:] for i in range(len(line))
            }
            for text in wrong - {line}:
                tried += 1
                try:
                    paper.read_line(place, text, size)
                    missed += 1
                except paper.BadLine:
                    pass
        self.assertGreater(tried, 4000)
        self.assertLessEqual(missed, 1)  # (one in a million; the digest finds that one)

    def test_lines_out_of_turn_or_of_two_sheets(self):
        one, two = paper.lines_of(1, os.urandom(64)), paper.lines_of(1, os.urandom(64))
        with self.assertRaises(paper.BadLine):
            read([one[0], one[2], one[1]] + one[3:])
        with self.assertRaisesRegex(paper.BadLine, "belong together"):
            read(one[:3] + two[3:])
        with self.assertRaises(paper.BadLine):
            read(one[:-1])

    def test_no_line_crashes_it(self):
        for _ in range(3000):
            text = "".join(
                self.rng.choice("0A Z-ıİ٣é\0" + paper.LETTERS)
                for _ in range(self.rng.choice((0, 5, 20, 24)))
            )
            for size in (4, 10):
                with self.assertRaises(paper.BadLine):
                    paper.read_line(self.rng.randrange(14), text, size)


class Keys(unittest.TestCase):
    def setUp(self):
        fresh_wallet()
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.at = lambda name: os.path.join(folder.name, name)

    def test_every_kind_of_key(self):
        """The same file comes back, byte for byte."""
        for suite in (1, 2, 3) + ((sig.LEAN_SUITE,) if sig.lean_available() else ()):
            first, again = self.at(f"a{suite}"), self.at(f"b{suite}")
            sig.generate_key(first, suite)
            kind, raw = read(paper.lines_of(*sig.raw_key(first)))
            sig.write_key(again, kind, raw)
            with open(first, "rb") as one, open(again, "rb") as two:
                self.assertEqual(one.read(), two.read())
            self.assertEqual(os.stat(again).st_mode & 0o777, 0o600)

    def test_a_key_that_does_not_work_is_not_written(self):
        sig.generate_key(self.at("a"))
        kind, raw = sig.raw_key(self.at("a"))
        for wrong in (raw[:-1] + bytes([raw[-1] ^ 1]), bytes([raw[0] ^ 1]) + raw[1:]):
            with self.assertRaisesRegex(sig.SignatureError, "does not work"):
                sig.write_key(self.at("b"), kind, wrong)
            self.assertEqual(os.listdir(self.at("")), ["a"])
        for wrong in ((kind, raw[:-1]), (9, raw), (2, raw)):
            with self.assertRaises(sig.SignatureError):
                sig.write_key(self.at("b"), *wrong)

    def test_from_the_command_line(self):
        """With a passphrase, a slip on the way, and another passphrase."""
        with mock.patch("getpass.getpass", return_value="first secret"):
            made, stop = run("wallet-new", self.at("a"))
            self.assertIsNone(stop, made)
            self.assertIn("'backup'", made)
            out, stop = run("backup", self.at("a"))
            self.assertIn("--piped", stop)
            self.assertNotIn("  1  ", out)
            out, stop = run("backup", self.at("a"), "--piped")
        self.assertIsNone(stop, out)
        where = made.split("address:")[1].split()[0]
        self.assertIn(f"key for {where}", out)
        lines = [line[5:] for line in out.splitlines() if line[:3].strip().isdigit()]
        self.assertEqual(len(lines), 8)
        slip = lines[2][:-1] + ("0" if lines[2][-1] != "0" else "2")
        typed = iter(lines[:2] + [slip] + [line.lower() for line in lines[2:]])
        with (
            mock.patch("getpass.getpass", return_value="second secret"),
            mock.patch("builtins.input", lambda prompt: next(typed)),
        ):
            out, stop = run("restore", self.at("b"))
            self.assertIsNone(stop, out)
            self.assertIn("line 3 is not right", out)
            self.assertIn(where, out)
            self.assertIn("already", run("restore", self.at("b"))[1])
        self.assertTrue(sig.is_encrypted(self.at("b")))
        message = bytes(40)
        self.assertTrue(
            sig.verify(
                *sig.public_key(self.at("a"), "first secret"),
                message,
                sig.sign(self.at("b"), message, "second secret"),
            )
        )

    def test_a_damaged_file_is_not_copied(self):
        """One bit of the secret half: the address is still right."""
        sig.generate_key(self.at("a"))
        kind, raw = sig.raw_key(self.at("a"))
        suite = sig.SUITES[kind]
        with mock.patch.object(sig, "try_key"):
            sig.write_key(self.at("b"), kind, bytes([raw[0] ^ 1]) + raw[1:])
        self.assertEqual(sig.public_key(self.at("b")), sig.public_key(self.at("a")))
        out, stop = run("backup", self.at("b"), "--piped")
        self.assertIn("damaged", stop)
        self.assertNotIn("  1  ", out)
        self.assertEqual(suite.pk_len, 32)

    def restore(self, during):
        """`restore` of a good sheet while `during` goes wrong."""
        sig.generate_key(self.at("a"))
        typed = iter(paper.lines_of(*sig.raw_key(self.at("a"))))
        with mock.patch("builtins.input", lambda prompt: next(typed)), during:
            return run("restore", self.at("b"), "--no-passphrase")

    def test_when_the_machine_fails(self):
        """A good sheet must not be called a bad one, nothing half-made may
        stay, and Ctrl-C is answered with what is true of keys."""

        def cannot(*a):
            raise sig.CannotCheck("no answer")

        for during, word in (
            (mock.patch.object(sig, "verify", cannot), "KEEP IT"),
            (
                mock.patch("hashchain.files.to_disk", side_effect=OSError(28, "No space left")),
                "KEEP IT",
            ),
            (mock.patch.object(sig, "verify", side_effect=KeyboardInterrupt), "No key was written"),
        ):
            with self.subTest(word):
                out, stop = self.restore(during)
                self.assertIn(word, stop)
                self.assertNotIn("not valid", stop)
                self.assertEqual(os.listdir(self.at("")), ["a"])
                os.unlink(self.at("a"))

    def test_nothing_is_typed_in_vain(self):
        """No such folder: said first. A passphrase that will not do: asked
        for again."""
        with mock.patch("builtins.input", side_effect=AssertionError("asked for lines")):
            self.assertIn("no file can be written", run("restore", self.at("none/b"))[1])
        sig.generate_key(self.at("a"))
        typed = iter(paper.lines_of(*sig.raw_key(self.at("a"))))
        said = iter(["short", "long enough", "long enuogh", "long enough", "long enough"])
        with (
            mock.patch("builtins.input", lambda prompt: next(typed)),
            mock.patch("getpass.getpass", lambda prompt: next(said)),
        ):
            out, stop = run("restore", self.at("b"))
        self.assertIsNone(stop, out)
        self.assertEqual(sig.public_key(self.at("b"), "long enough"), sig.public_key(self.at("a")))

    def test_a_sheet_that_ends_too_soon(self):
        def ends(prompt):
            raise EOFError

        with mock.patch("builtins.input", ends):
            self.assertIn("more lines", run("restore", self.at("b"))[1])
        self.assertFalse(os.path.exists(self.at("b")))


if __name__ == "__main__":
    unittest.main()
