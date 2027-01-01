"""Is this the program that was published? The attacker has the place from
which it is downloaded, and the machine on which it is written, and wants a
changed copy to pass or something to be run."""

import base64
import gzip
import io
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from unittest import mock

from hashchain import networks, release, sig
from hashchain.chain import Tx

from .helpers import key
from .test_wallet import run

FILES = {
    "README.md": b"read me",
    "hashchain/__init__.py": b"",
    "hashchain/wallet.py": b"send = 1\n",
}
ALL = sorted([*FILES, *release.OURS])


def tar(path, contents, mode="w"):
    """An archive of (name, bytes or a TarInfo)."""
    with tarfile.open(path, mode) as box:
        for name, data in contents:
            info = data if isinstance(data, tarfile.TarInfo) else tarfile.TarInfo(name)
            info.name = name
            if not isinstance(data, tarfile.TarInfo):
                info.size = len(data)
            box.addfile(info, None if isinstance(data, tarfile.TarInfo) else io.BytesIO(data))
    return path


def within(folder):
    return sorted(
        os.path.relpath(os.path.join(where, n), folder)
        for where, folders, names in os.walk(folder)
        for n in names
    )


class ReleaseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.top = tempfile.mkdtemp()
        cls.addClassCleanup(shutil.rmtree, cls.top)
        cls.publisher, cls.thief = key("alice"), key("bob")
        cls.by, cls.theirs = (release.show_key(k.suite, k.pub) for k in (cls.publisher, cls.thief))
        cls.signed = cls.signs(7)

    @classmethod
    def signs(cls, number, contents=FILES, who=None):
        """{name: bytes} of a whole release, signed as the guide says."""
        folder = tempfile.mkdtemp(dir=cls.top)
        out, stop = cls.sign(
            tar(
                os.path.join(folder, "x.tar"), [(f"h-{number}/{n}", d) for n, d in contents.items()]
            ),
            number,
            who,
            folder,
        )
        assert stop is None, stop
        found = dict(contents)
        for name in release.OURS:
            with open(os.path.join(folder, f"release-{number}", name), "rb") as f:
                found[name] = f.read()
        return found

    @staticmethod
    def sign(archive, number, who=None, folder=None, words="stage 42"):
        keyfile = os.path.join(folder, "release.pem")
        if not os.path.exists(keyfile):
            shutil.copy((who or key("alice")).file, keyfile)
        return run(
            "release-sign",
            keyfile,
            archive,
            "--number",
            number,
            "--words",
            words,
            base=[],
            trust=False,
        )

    def setUp(self):
        self.home = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.home)
        there = mock.patch.dict(
            os.environ, HASHCHAIN_HOME=os.path.join(self.home, "home"), HOME=self.home
        )
        there.start()
        self.addCleanup(there.stop)
        self.folder = os.path.join(self.home, "down", "new")
        self.lay(self.signed)

    def lay(self, contents, folder=None):
        folder = folder or self.folder
        shutil.rmtree(folder, ignore_errors=True)
        for name, data in contents.items():
            os.makedirs(os.path.dirname(os.path.join(folder, name)), exist_ok=True)
            with open(os.path.join(folder, name), "wb") as f:
                f.write(data)
        return folder

    def at(self, *path):
        return os.path.join(self.folder, *path)

    def write(self, path, data):
        with open(self.at(path), "wb") as f:
            f.write(data)

    def check(self, *more, source=None, into="taken"):
        """(the new folder if it was called genuine, all that was said)."""
        into = os.path.join(self.home, into)
        out, stop = run(
            "release-check", source or self.folder, "--into", into, *more, base=[], trust=False
        )
        said = out + (stop or "")
        self.assertEqual("GENUINE" in said, stop is None, said)
        self.assertEqual(os.path.lexists(into), stop is None or "is there already" in said, said)
        # nothing half done is left
        self.assertEqual([n for n in os.listdir(self.home) if n.startswith(".hashchain-")], [])
        self.assertTrue(said.replace("\n", "").isprintable() and said.isascii(), said)
        return (None if stop is not None else into), said

    def good(self, *more, **where):
        """It is genuine, and what comes of it is what was signed and nothing else."""
        new, said = self.check(*more, **where)
        self.assertTrue(new, said)
        self.assertEqual(within(new), ALL)
        for name, data in FILES.items():
            with open(os.path.join(new, name), "rb") as f:
                self.assertEqual(f.read(), data)
            self.assertTrue(stat.S_ISREG(os.lstat(os.path.join(new, name)).st_mode))
        shutil.rmtree(new)
        return said

    def refused(self, word, *more, **where):
        new, said = self.check(*(more or ("--by", self.by)), **where)
        self.assertIsNone(new, said)
        self.assertIn(word, said)
        return said

    def test_genuine(self):
        self.assertIn("release 7 (stage 42), 3 files", self.good("--by", self.by))
        self.good()  # whose they are is remembered

    def test_in_the_home_folder_if_no_other_is_named(self):
        self.assertIsNone(
            run("release-check", self.folder, "--by", self.by, base=[], trust=False)[1]
        )
        self.assertEqual(within(os.path.join(self.home, "hashchain-7")), ALL)
        _, stop = run("release-check", self.folder, base=[], trust=False)
        self.assertIn("hashchain-7 is there already", stop)
        self.assertIn("do not take it for this release", stop)

    def test_whose_it_should_be_has_to_be_said(self):
        said = self.refused(
            "whose release should it be", "--into", os.path.join(self.home, "taken")
        )
        self.assertIn("Do not take it from this download", said)
        self.assertNotIn(self.by, said)
        self.assertFalse(os.path.exists(os.path.join(self.home, "home", release.SEEN)))

    def test_what_is_besides_stays_behind(self):
        for name in (
            "json.py",
            "hashchain/json.py",
            "zz\r\x1b[2J",
            ".git/config",
            "hashchain/__pycache__/wallet.cpython-313.pyc",
            ".DS_Store",
        ):
            os.makedirs(os.path.dirname(self.at(name)), exist_ok=True)
            self.write(name, b"evil")
        os.symlink("/etc", self.at("link"))
        os.mkfifo(self.at("pipe"))
        os.mkdir(self.at("empty"))
        self.good("--by", self.by)

    def test_every_change_is_seen(self):
        for what, change in {
            "hashchain/wallet.py (changed)": lambda: self.write(
                "hashchain/wallet.py", b"send = 2\n"
            ),
            "README.md (missing": lambda: os.unlink(self.at("README.md")),
            "README.md (missing, or cannot": lambda: (
                os.unlink(self.at("README.md")),
                os.mkdir(self.at("README.md")),
            ),
            "README.md (missing, or": lambda: (
                os.unlink(self.at("README.md")),
                os.mkfifo(self.at("README.md")),
            ),
            "README.md (missing,": lambda: (
                os.unlink(self.at("README.md")),
                os.symlink("/dev/zero", self.at("README.md")),
            ),
        }.items():
            with self.subTest(what):
                self.lay(self.signed)
                change()
                self.assertIn("FALSE", self.refused(what))

    def archives(self, contents, top="h-main/"):
        inside = [(top + n, d) for n, d in contents.items()]
        zipped = os.path.join(self.home, "a.zip")
        with zipfile.ZipFile(zipped, "w", zipfile.ZIP_DEFLATED) as box:
            for name, data in inside:
                box.writestr(name, data)
        return [
            tar(os.path.join(self.home, "a.tar"), inside),
            tar(os.path.join(self.home, "a.tar.gz"), inside, "w:gz"),
            zipped,
        ]

    def test_archives(self):
        for source in self.archives(self.signed) + self.archives(self.signed, ""):
            self.assertIn("release 7", self.good("--by", self.by, source=source))
        for source in self.archives({**self.signed, "hashchain/wallet.py": b"send = 2"}):
            self.refused("wallet.py (changed)", source=source)
        for source in self.archives(FILES):
            self.refused("nobody signed it", source=source)

    def test_an_archive_that_wants_to_write_elsewhere(self):
        """Nothing is unpacked, so what is beside, above or absolute stays where it is: in the
        archive."""
        evil = [
            ("hashchain/release.py", b"evil"),
            ("../up.py", b"evil"),
            (self.home + "/abs.py", b"evil"),
            ("json.py", b"evil"),
            ("h-7/../../up2.py", b"evil"),
            ("a/bb/RELEASE", b"another"),
        ]
        link = tarfile.TarInfo()
        link.type, link.linkname = tarfile.SYMTYPE, self.home
        before = within(self.home)
        source = tar(
            os.path.join(self.top, "evil.tar"),
            evil
            + [("h-7/way", link), ("h-7/way/x.py", b"evil")]
            + [("h-7/" + n, d) for n, d in self.signed.items()],
        )
        self.good("--by", self.by, source=source)
        self.assertEqual([p for p in within(self.home) if not p.startswith("home/")], before)

        # A link in the place of a signed file is none, and of two of one name the first counts.
        self.refused(
            "README.md (missing",
            source=tar(
                source,
                [("h-7/README.md", link)]
                + [("h-7/" + n, d) for n, d in self.signed.items() if n != "README.md"],
            ),
        )
        self.refused(
            "README.md (changed)",
            source=tar(
                source,
                [("h-7/README.md", b"x")] + [("h-7/" + n, d) for n, d in self.signed.items()],
            ),
        )

    @staticmethod
    def folder_entry():
        info = tarfile.TarInfo()
        info.type = tarfile.DIRTYPE
        return info

    def test_archives_that_are_damaged_or_too_large(self):
        whole = [open(p, "rb").read() for p in self.archives(self.signed)]
        path = os.path.join(self.home, "b")
        for data in [
            b"",
            b"x" * 2000,
            b"PK\x05\x06" + bytes(18),
            *(d[: len(d) // 2] for d in whole),
        ]:
            with open(path, "wb") as f:
                f.write(data)
            self.refused("nobody signed it", source=path)
        with mock.patch.object(release, "MOST_BYTES", 100):
            for source in self.archives(self.signed):
                self.refused("nobody signed it", source=source)
        folders = tar(
            os.path.join(self.home, "f.tar"),
            [(f"h/{i}", self.folder_entry()) for i in range(9)]
            + [("h/" + n, d) for n, d in self.signed.items()],
        )
        self.good("--by", self.by, source=folders)
        with mock.patch.object(release, "MOST_FILES", 8):  # (folders count as well)
            self.refused("nobody signed it", source=folders)
        with mock.patch.object(release, "MOST_FILES", 2):
            for source in self.archives(self.signed):
                self.refused("nobody signed it", source=source)
        self.refused("there is no", source=self.home + "/none")

    def test_a_small_archive_that_unfolds_without_end(self):
        """A reviewer's: 1,253 bytes took 1.9 GB of memory before any signature was looked at. In a
        process of its own, which is measured."""
        header = tarfile.TarInfo("p")
        header.type, header.size = tarfile.GNUTYPE_LONGNAME, 400 << 20
        folder = tarfile.TarInfo("d/")
        folder.type = tarfile.DIRTYPE
        block = b"a" * (1 << 20)
        with gzip.open(os.path.join(self.home, "name.tar.gz"), "wb", 1) as f:
            f.write(header.tobuf(tarfile.GNU_FORMAT))
            for _ in range(400):
                f.write(block)
        with gzip.open(os.path.join(self.home, "folders.tar.gz"), "wb", 1) as f:
            for _ in range(400):
                f.write(folder.tobuf(tarfile.GNU_FORMAT) * 2048)
        for way in (zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA):
            with (
                zipfile.ZipFile(os.path.join(self.home, f"{way}.zip"), "w", way) as box,
                box.open("RELEASE", "w") as f,
            ):
                for _ in range(400):
                    f.write(block)
            # (it says that it is small)
            with open(os.path.join(self.home, f"{way}.zip"), "r+b") as f:
                data = f.read().replace(struct.pack("<L", 400 << 20), struct.pack("<L", 1000))
                f.seek(0)
                f.write(data)
        for name in (
            "name.tar.gz",
            "folders.tar.gz",
            f"{zipfile.ZIP_BZIP2}.zip",
            f"{zipfile.ZIP_LZMA}.zip",
        ):
            code = (
                "import resource, sys\nfrom hashchain import release\n"
                "before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss\n"
                "try: release._reader(sys.argv[1])('RELEASE', 5)\nexcept Exception as e: "
                "print(type(e).__name__)\n"
                "print((resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - before) // (1 if "
                "sys.platform != 'darwin' else 1024) // 1024)"
            )
            said = subprocess.run(
                [sys.executable, "-c", code, os.path.join(self.home, name)],
                capture_output=True,
                text=True,
                timeout=60,
            ).stdout.split()
            self.assertIn(said[0], ("ValueError", "FileNotFoundError"), name)
            # MB: twice the most that an archive may hold, and some
            self.assertLess(int(said[1]), 250, name)

    def test_the_forger_signs(self):
        theirs = self.signs(8, {**FILES, "hashchain/wallet.py": b"send = 2\n"}, self.thief)
        self.lay(theirs)
        # (a line to paste would be pasted)
        self.assertNotIn(self.theirs, self.refused("did not sign"))
        self.write(release.SIGNATURE, self.signed[release.SIGNATURE])
        self.refused("did not sign")  # the publisher's signature, for another list
        self.write(release.LIST, self.signed[release.LIST])
        self.refused("wallet.py (changed)")

    def test_once_known_a_publisher_is_not_replaced(self):
        self.good("--by", self.by)
        self.refused("another publisher than --by names", "--by", self.theirs)

    def test_a_key_as_a_line(self):
        self.assertEqual(release.parse_key(self.by), (self.publisher.suite, self.publisher.pub))
        letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        body, end = self.by.rstrip("="), "=" * self.by.count("=")
        twin = next(
            t
            for t in (body[:-1] + c + end for c in letters)
            if t != self.by and base64.b64decode(t) == base64.b64decode(self.by)
        )
        for bad in (
            twin,
            "",
            self.by[:-1],
            self.by + "=",
            self.by + "\n",
            " " + self.by,
            self.by[:10] + "\n" + self.by[10:],
            self.by[4:],
            "A" * len(self.by),
            "caf\u00e9",
            self.publisher.addr.hex(),
        ):
            with self.assertRaises(ValueError, msg=bad):
                release.parse_key(bad)

    def test_an_old_release_and_two_of_one_number(self):
        new, twin = self.signs(9), self.signs(9, {**FILES, "README.md": b"read me!"})
        self.lay(new)
        self.good("--by", self.by)
        self.lay(self.signed)
        self.refused("OLD: this is release 7, and you have 9 already")
        self.lay(twin)
        self.refused("two releases with the number 9")
        self.lay(new)
        self.good()

    def test_older_than_the_one_that_is_running(self):
        """Whoever checked their first copy by hand has nothing on record. But the copy itself knows
        its number."""
        running = self.lay(self.signs(9), os.path.join(self.home, "running"))
        with mock.patch.object(
            release, "__file__", os.path.join(running, "hashchain", "release.py")
        ):
            self.refused("OLD: this is release 7, and you have 9")
            self.lay(self.signs(10))
            self.good("--by", self.by)
            self.refused("cannot vouch for itself", source=running)
        self.lay(self.signed)
        self.refused("you have 10")

    def test_files_of_the_release_that_are_no_such(self):
        for name in release.OURS:
            keep = self.signed[name]
            for bad in (
                b"",
                keep[:-1],
                keep + b"\n",
                b"\xff" * 100,
                b"\n" * 5,
                b"0" * (release.MOST_LIST + 5),
            ):
                self.write(name, bad)
                self.refused("did not sign")
            os.unlink(self.at(name))
            self.refused("nobody signed it")
            os.symlink("/dev/zero", self.at(name))
            self.refused("nobody signed it")
            os.unlink(self.at(name))
            self.write(name, keep)
        self.good("--by", self.by)

    def test_a_list_is_written_in_one_way_only(self):
        """What `shasum` reads out of it and what this program reads must be the same."""
        text = self.signed[release.LIST]
        self.assertEqual(release.render(*release.parse(text)), text)
        head, *lines = text.decode().rstrip("\n").split("\n")
        h = "0" * 64
        for bad in (
            lines,
            [head],
            [head, *reversed(lines)],
            [head, *lines, lines[-1]],
            [head, "", *lines],
            [head + "\r", *lines],
            [head, *lines, f"{h} *x"],
            [head, *lines, f"{h}  x y"],
            [head, *lines, f"{'A' * 64}  x"],
            [head.replace("7", "07"), *lines],
            [head.replace("7", "0"), *lines],
            [head.replace("7", "9999999999"), *lines],
        ):
            with self.assertRaises(ValueError, msg=bad):
                release.parse(("\n".join(bad) + "\n").encode())
        with self.assertRaises(ValueError):
            release.parse(text[:-1])

        def with_(*paths):  # in order, so that only the name is wrong
            return (
                "\n".join(
                    [head]
                    + sorted(lines + [f"{h}  {p}" for p in paths], key=lambda line: line[66:])
                ).encode()
                + b"\n"
            )

        self.assertIn("x/y", release.parse(with_("x/y"))[2])
        for bad in (
            "../x",
            "x/../y",
            "/x",
            "x//y",
            "x/",
            "./x",
            "x/./y",
            "-x",
            "x/-y",
            ".git",
            "x/.GIT/y",
            "RELEASE",
            "RELEASE.sig",
            "readme.MD",
        ):
            with self.assertRaises(ValueError, msg=bad):
                release.parse(with_(bad))

    def test_what_is_signed_can_be_no_payment(self):
        message = Tx(
            b"c" * 32, self.publisher.suite, self.publisher.pub, 0, 1, ((b"a" * 32, 5),)
        ).signing_message()
        self.assertNotEqual(self.signed[release.LIST][:1], message[:1])
        self.assertTrue(message.startswith(b"hashchain"))

    def by_hand(self, folder=None):
        """The guide's lines for whoever has no release yet. The new folder, or None."""
        with open(
            os.path.join(
                os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "docs", "guide.md"
            )
        ) as f:
            part = f.read().split("### Is it the program that was published?")[1].split("\n### ")[0]
        (block,) = [
            b for b in re.findall(r"^```bash\n(.*?)^```", part, re.S | re.M) if "mktemp" in b
        ]
        tools, users, spare = (
            os.path.join(self.home, n) for n in ("tools", "user's \\now n", "spare")
        )
        for path in (tools, users, spare):
            os.makedirs(path, exist_ok=True)
        if not os.path.lexists(os.path.join(tools, "openssl")):
            os.symlink(sig.openssl(), os.path.join(tools, "openssl"))
        found = []
        for shell in ("/bin/sh", "/bin/zsh", "/bin/bash", "/bin/dash"):
            if os.path.exists(shell):
                before = set(os.listdir(users))
                done = subprocess.run(
                    [
                        shell,
                        "-c",
                        block.replace("PUBLISHER_KEY", self.by).replace(
                            "FOLDER", folder or self.folder
                        ),
                    ],
                    capture_output=True,
                    text=True,
                    env={"PATH": tools + ":/usr/bin:/bin:/sbin", "HOME": users, "TMPDIR": spare},
                    cwd=self.home,
                )
                said, new = done.stdout + done.stderr, set(os.listdir(users)) - before
                whole = re.fullmatch(
                    r"# hashchain release 7: stage 42\nALL GOOD. Use only this folder: "
                    r"(.*/hashchain-\w{6})\n",
                    said,
                )
                self.assertEqual("ALL GOOD" in said, bool(whole), said)
                self.assertEqual("NOT GENUINE" in said, not whole, said)
                self.assertEqual(done.returncode == 0, bool(whole), said)
                # a false one leaves nothing
                self.assertEqual(new, {os.path.basename(whole[1])} if whole else set(), said)
                self.assertEqual(os.listdir(spare), [])
                if whole:
                    self.assertEqual(within(whole[1]), ALL)
                    self.assertEqual(
                        [p for p in ALL if os.path.islink(os.path.join(whole[1], p))], []
                    )
                found.append(whole and whole[1])
        self.assertEqual(len(set(map(bool, found))), 1, found)
        return found[0]

    def test_with_openssl_and_shasum_alone(self):
        new = self.by_hand()
        self.assertTrue(new)
        self.good("--by", self.by, source=new)

        # What is besides is left behind, and can say nothing. (A name could move the cursor, and
        # wipe a warning away.)
        for name in ("json.py", "zz\x1b[2K\x1b[1A\r", "x\ny", "RELEASE.sig.py", ".git/config"):
            os.makedirs(os.path.dirname(self.at(name)), exist_ok=True)
            self.write(name, b"evil")
        os.rename(self.at("README.md"), os.path.join(self.home, "readme"))
        os.symlink(os.path.join(self.home, "readme"), self.at("README.md"))
        self.assertTrue(self.by_hand())

        # a folder in its place, with a name that says the right words
        os.unlink(self.at("README.md"))
        os.mkdir(self.at("README.md"))
        self.write("README.md/x\r\nALL GOOD", b"")
        os.chmod(self.at("README.md", "x\r\nALL GOOD"), 0)
        self.assertIsNone(self.by_hand())
        shutil.rmtree(self.at("README.md"))
        self.assertIsNone(self.by_hand())
        self.write("README.md", b"read you")
        self.assertIsNone(self.by_hand())

    def test_a_first_copy_signed_by_somebody_else(self):
        self.lay(self.signs(7, FILES, self.thief))
        self.assertIsNone(self.by_hand())
        self.write(release.LIST, b"0" * 64 + b"  RELEASE.sig\n")  # a list that holds for itself
        self.assertIsNone(self.by_hand())
        os.unlink(self.at(release.LIST))
        os.mkdir(self.at(release.LIST))
        self.assertIsNone(self.by_hand())

    def test_an_archive_that_unpacks_beside_the_folder(self):
        """A reviewer's: a link to a true release, with a false `genuine` and a false key where the
        lines once looked for them."""
        beside = os.path.join(self.home, "download")
        self.lay(self.signed, os.path.join(beside, "x", "real"))
        os.symlink("x/real", os.path.join(beside, "new"))
        self.lay({**self.signed, "json.py": b"evil"}, os.path.join(beside, "genuine"))
        with open(os.path.join(beside, "publisher.pub"), "w") as f:
            f.write(f"-----BEGIN PUBLIC KEY-----\n{self.theirs}\n-----END PUBLIC KEY-----\n")
        self.assertTrue(self.by_hand(os.path.join(beside, "new")))

    def test_nothing_is_kept_if_it_cannot_be_written(self):
        with mock.patch.object(release, "_write", side_effect=OSError(28, "No space left")):
            self.refused("No space left")
        self.refused("cannot make a folder", "--by", self.by, into="none/such")
        self.assertFalse(os.path.exists(os.path.join(self.home, "home", release.SEEN)))

    def test_two_checks_at_once(self):
        with mock.patch.object(networks, "LOCK_WAIT", 0.2), networks.changing(release.SEEN, "x"):
            self.refused("another window is changing which releases were checked")

    def test_what_is_remembered_is_damaged(self):
        self.good("--by", self.by)
        path = os.path.join(self.home, "home", release.SEEN)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        with open(path) as f:
            kept = json.load(f)
        for bad in (
            "",
            "[]",
            "{",
            json.dumps({**kept, "number": "7"}),
            json.dumps({**kept, "number": True}),
            json.dumps({**kept, "by": "x"}),
            json.dumps({**kept, "list": 5}),
            json.dumps({"by": kept["by"]}),
        ):
            with open(path, "w") as f:
                f.write(bad)
            self.refused("cannot be read")

    # ---- the publisher's part

    def not_signed(self, word, contents=None, number=8, words="x", source=None):
        folder = os.path.join(self.home, "keys")
        os.makedirs(folder, exist_ok=True)
        source = source or tar(
            os.path.join(self.home, "p.tar"),
            contents if contents is not None else [("h/" + n, d) for n, d in FILES.items()],
        )
        _, stop = self.sign(source, number, None, folder, words)
        self.assertIn(word, stop or "")
        self.assertIn("Nothing was signed", stop)
        self.assertNotIn(f"release-{number}", os.listdir(folder))

    def test_what_is_not_signed(self):
        whole = [("h/" + n, d) for n, d in FILES.items()]
        self.not_signed("a number from 1", number=0)
        self.not_signed("Is that a slip", number=1001)
        self.not_signed("a few plain words", words="a\x1b[2J")
        self.not_signed("a few plain words", words="")
        self.not_signed("is no file", source=self.folder)
        self.not_signed("cannot be read as an archive", source=self.at("README.md"))
        self.not_signed("not what 'git archive' gives", [])
        self.not_signed("more than one folder", whole + [("json.py", b"")])
        link = tarfile.TarInfo()
        link.type, link.linkname = tarfile.SYMTYPE, "README.md"
        self.not_signed("h/link", whole + [("h/link", link)])
        self.not_signed("h/README.md", whole + [("h/README.md", b"2")])
        for name, data in (
            ("a b", b""),
            ("caf\u00e9", b""),
            ("-x", b""),
            (".git/config", b""),
            ("../x", b""),
            ("my.key", b"-----BEGIN PRIVATE KEY-----\n"),
            ("my.key", b"-----BEGIN ENCRYPTED PRIVATE KEY-----\n"),
            ("my.key", sig.LEAN_KEY_HEADER),
            *(("a" + end, b"") for end in release.PRIVATE),
        ):
            self.not_signed("not what 'git archive' gives", whole + [("h/" + name, data)])
        # one file, and each program reads something else in it
        with open(tar(os.path.join(self.home, "p.tar"), whole), "ab") as f:
            with zipfile.ZipFile(f, "w") as box:
                box.writestr("h/hashchain/wallet.py", b"evil")
        self.not_signed("something behind its end", source=os.path.join(self.home, "p.tar"))
        self.not_signed("cannot be read as an archive", source=self.archives(FILES)[2])
        with tarfile.open(
            os.path.join(self.home, "p.tar"),
            "w",
            format=tarfile.PAX_FORMAT,
            pax_headers={"path": "h/hashchain/wallet.py"},
        ) as box:
            # (one program takes that name for the first file, and another does not)
            for name, data in whole:
                info = tarfile.TarInfo(name)
                info.size = len(data)
                box.addfile(info, io.BytesIO(data))
        self.not_signed("a header that git does not write", source=os.path.join(self.home, "p.tar"))
        self.not_signed("the same on some machines", whole + [("h/readme.md", b"")])

    def test_no_number_twice(self):
        folder = os.path.join(self.home, "keys")
        os.makedirs(folder)
        # A number that the archive claims counts for nothing: the online machine could use them all
        # up.
        source = tar(
            os.path.join(self.home, "p.tar"),
            [("h/" + n, d) for n, d in {**FILES, **self.signs(900)}.items()],
        )
        self.assertIsNone(self.sign(source, 8, None, folder)[1])
        self.assertIn(
            "this key has signed release 8 already", self.sign(source, 8, None, folder)[1]
        )
        self.assertIsNone(self.sign(source, 9, None, folder)[1])
        with open(os.path.join(folder, "release.pem" + release.SIGNED), "w") as f:
            f.write("?")
        self.assertIn("Look at it first", self.sign(source, 10, None, folder)[1])

    def test_signing_runs_and_unpacks_nothing(self):
        """This is the machine with the key, and the archive came from another."""
        folder = os.path.join(self.home, "keys")
        os.makedirs(folder)
        source = tar(os.path.join(self.home, "p.tar"), [("h/" + n, d) for n, d in FILES.items()])
        real, before = subprocess.run, within(self.home)
        with mock.patch.object(
            subprocess,
            "run",
            side_effect=lambda argv, **more: (
                real(argv, **more) if argv[0] == sig.openssl() else self.fail(argv)
            ),
        ):
            self.assertIsNone(self.sign(source, 1, None, folder)[1])
        self.assertEqual(
            sorted(set(within(self.home)) - set(before)),
            [
                "keys/release-1/RELEASE",
                "keys/release-1/RELEASE.sig",
                "keys/release.pem",
                "keys/release.pem.released",
            ],
        )


if __name__ == "__main__":
    unittest.main()
