"""The clock of a machine jumps: when it is put right after a start, by hand,
or by somebody who can. What is measured with it is wrong from then on. Found
while following up a storm (bench/storm.py)."""

import ast
import glob
import contextlib
import io
import json
import os
import resource
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
from unittest import mock

from hashchain import light, sig, vaults, wallet
from hashchain.wallet import show_address as format_address
from hashchain.chain import address
from .helpers import cli, patched

FOLDER = os.path.dirname(os.path.abspath(light.__file__))
# Where the clock on the wall is right: what is compared is the date of a block, or shown to people.
BY_THE_WALL = {
    ("light", "now"),
    ("wallet.view", "open_view"),
    ("wallet.view", "_vouch"),
    ("wallet.view", "since"),
    ("commands.signing", "_ask"),
    ("commands.shared", "cmd_multisig_sign"),
    ("chain", "__init__"),
    ("node", "__init__"),
    ("keep", "make"),
    ("checkup", None),
    ("explore", None),
}


class Steady(unittest.TestCase):
    def test_nothing_is_measured_by_the_clock_on_the_wall(self):
        found, seen = set(), set()
        for path in sorted(glob.glob(os.path.join(FOLDER, "**", "*.py"), recursive=True)):
            name = os.path.relpath(path, FOLDER)[:-3].replace(os.sep, ".")
            seen.add(name)
            with open(path) as f:
                tree = ast.parse(f.read())
            inner = {}  # each node: the innermost function around it
            for around in ast.walk(tree):
                if isinstance(around, (ast.FunctionDef, ast.Lambda)):
                    for part in ast.walk(around):
                        inner[part] = getattr(around, "name", "lambda")
            for node in ast.walk(tree):
                # (also as a default, or handed on)
                if isinstance(node, ast.Attribute) and ast.unparse(node) == "time.time":
                    found.add((name, inner.get(node)))
        # (it looks at all of it)
        self.assertLessEqual(
            {"node", "chain", "light", "wallet.view", "commands.running", "__main__"}, seen
        )
        known = {(m, f) for m, f in found if (m, f) in BY_THE_WALL or (m, None) in BY_THE_WALL}
        self.assertEqual(
            found - known, set(), "is that for how long, or how long ago? Then light.steady()"
        )

    def test_it_goes_on_whatever_is_done_to_the_other(self):
        before = light.steady()
        with mock.patch.object(time, "time", return_value=5.0):
            time.sleep(0.02)
            self.assertLess(0.01, light.steady() - before)
            self.assertLess(light.steady() - before, 5)

    def test_a_guard_that_sees_nothing_when_the_clock_goes_back(self):
        """It has to call out after a while. With the clock put back by a day, it kept still for
        that day."""
        real, began, turns = time.time, time.monotonic(), []
        jumps = lambda: real() - (86_400 if len(turns) > 1 else 0)

        def view(client):
            turns.append(1)
            raise OSError("the node is away")

        # (the second is what it went by before: it shows that this can tell)
        for clock, ends in ((None, 4), (jumps, None)):
            turns.clear()
            guard, said = vaults.Guard([b"v" * 32], (), 1), []

            def sleep(seconds):
                time.sleep(0.02)
                if len(turns) > 100:
                    raise TimeoutError

            with (
                mock.patch.object(vaults, "BLIND_SECONDS", 0.5),
                mock.patch.object(vaults, "BLIND_BLOCKS", 0),
            ):
                try:
                    code = vaults.watch(
                        guard,
                        view,
                        None,
                        lambda: None,
                        float("inf"),
                        said.append,
                        sleep=sleep,
                        **({"clock": clock} if clock else {}),
                    )
                except TimeoutError:
                    code = None
            self.assertEqual(code, ends)
            self.assertEqual("CANNOT SEE" in "".join(said), code == 4)
        self.assertLess(time.monotonic() - began, 20)


class NobodyReadsIt(unittest.TestCase):
    """What has to run on does so if its log is on a full disk, or whoever read it is gone. A node
    ended for that."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder, self.key = folder.name, os.path.join(folder.name, "key.pem")
        sig.generate_key(self.key)
        self.who = format_address(address(*sig.public_key(self.key)))
        with socket.create_server(("127.0.0.1", 0)) as free:
            self.port = free.getsockname()[1]

    def begin(self, how, *argv):
        command = [
            sys.executable,
            "-W",
            "ignore",
            "-m",
            "hashchain",
            "--network",
            "unread-0123456789abcdef",
            "--bits",
            "4",
            "--memory",
            "0",
            *argv,
        ]
        more = dict(
            cwd=os.path.dirname(FOLDER),
            env=dict(os.environ, HASHCHAIN_HOME=os.path.join(self.folder, "home")),
            stdin=subprocess.DEVNULL,
        )
        if how == "closed":  # as `>&-` in a shell
            write = os.open(os.devnull, os.O_WRONLY)
            more["preexec_fn"] = lambda: (os.close(1), os.close(2))
        elif how == "nobody":
            read, write = os.pipe()
            os.close(read)
        else:  # a file that takes no byte more
            write = os.open(
                os.path.join(self.folder, "log"),
                os.O_CREAT | os.O_WRONLY | os.O_TRUNC | os.O_APPEND,
                0o600,
            )
            os.write(write, b"x" * 10**6)
            more["preexec_fn"] = lambda: (
                signal.signal(signal.SIGXFSZ, signal.SIG_IGN),
                resource.setrlimit(resource.RLIMIT_FSIZE, (10**6,) * 2),
            )
        try:
            program = subprocess.Popen(command, stdout=write, stderr=write, **more)
        finally:
            os.close(write)
        self.addCleanup(program.wait)
        self.addCleanup(program.kill)
        return program

    def test_a_node_and_a_guard(self):
        for how in ("nobody", "full", "closed"):
            with self.subTest(how):
                program, height, end = (
                    self.begin(how, "node", "--port", str(self.port), "--mine", self.who),
                    0,
                    time.monotonic() + 60,
                )
                while height < 3 and time.monotonic() < end and program.poll() is None:
                    time.sleep(0.2)
                    try:
                        with urllib.request.urlopen(
                            f"http://127.0.0.1:{self.port}/status", timeout=5
                        ) as reply:
                            height = json.load(reply)["height"]
                    except OSError:
                        pass
                self.assertIsNone(program.poll())
                self.assertGreaterEqual(height, 3)
                # and a guard beside it, which stays at its post until it is time
                begun = time.monotonic()
                self.assertEqual(
                    self.begin(
                        how,
                        "vault-watch",
                        "ab" * 32,
                        "--trust-node",
                        f"http://127.0.0.1:{self.port}",
                        "--time",
                        "4",
                    ).wait(60),
                    3,
                )
                self.assertGreater(time.monotonic() - begun, 3.5)
                program.send_signal(signal.SIGTERM)
                program.wait(40)

    def test_a_notary(self):
        for how in ("nobody", "full", "closed"):
            with self.subTest(how):
                begun = time.monotonic()
                # (nothing listens there, and it goes on)
                self.assertEqual(
                    self.begin(
                        how,
                        "--notary",
                        self.who,
                        "notary",
                        self.key,
                        "--trust-node",
                        f"http://127.0.0.1:{self.port}",
                        "--time",
                        "4",
                        "--first-time",
                    ).wait(60),
                    0,
                )
                self.assertGreater(time.monotonic() - begun, 3.5)

    def test_a_claim_whose_secret_is_out(self):
        """It says that it goes on, and ended if it could not say so. Whoever locked the coin then
        only had to wait."""

        class Full(io.StringIO):
            def write(self, text):
                raise OSError(27, "File too large")

        tries = [
            wallet.Stop("error: the node is away"),
            wallet.Stop("error: the node is busy"),
            OSError("away"),
            wallet.Done("claimed already"),
        ]
        with (
            patched(cli, "_claim_once", side_effect=tries) as claims,
            mock.patch.object(wallet.Sender, "has_shown", return_value=True),
            mock.patch.object(time, "sleep"),
            mock.patch.object(sys, "stdout", Full()),
            mock.patch.object(sys, "stderr", Full()),
            mock.patch.dict(os.environ, HASHCHAIN_HOME=os.path.join(self.folder, "home")),
            mock.patch.object(
                sys,
                "argv",
                [
                    "hashchain",
                    "--network",
                    "unread-0123456789abcdef",
                    "--bits",
                    "4",
                    "--memory",
                    "0",
                    "claim",
                    self.key,
                    "ab" * 32,
                    "cd" * 32,
                    "--trust-node",
                    "http://127.0.0.1:1",
                ],
            ),
        ):
            with self.assertRaises(SystemExit) as end:
                cli.main()
        # (done, and not all could be said)
        self.assertEqual((claims.call_count, end.exception.code), (4, 120))

    def test_words_that_were_lost_are_owned_up_to(self):
        """`new-secret > file` on a full disk: the file is empty, and nobody had been told."""
        for lost in ("stdout", "stderr"):
            read, write = os.pipe()
            os.close(read)
            try:
                done = subprocess.run(
                    [
                        sys.executable,
                        "-W",
                        "ignore",
                        "-m",
                        "hashchain",
                        *(["new-secret"] if lost == "stdout" else ["name-add", "bob", self.who]),
                    ],
                    cwd=os.path.dirname(FOLDER),
                    env=dict(os.environ, HASHCHAIN_HOME=os.path.join(self.folder, "home")),
                    text=True,
                    stdin=subprocess.DEVNULL,
                    **{"stdout": subprocess.PIPE, "stderr": subprocess.PIPE, lost: write},
                )
            finally:
                os.close(write)
            # (nothing was said there, so nothing was lost)
            self.assertEqual(done.returncode, 120 if lost == "stdout" else 0)
            if lost == "stdout":
                self.assertIn("not all that it said could be written", done.stderr)

    def test_a_letter_that_the_log_cannot_show(self):
        """The whole line was lost with it."""
        raw = io.BytesIO()
        out = cli.Output(io.TextIOWrapper(raw, encoding="ascii"))
        print("/Users/zo\u00eb/bob.pem: ALARM", file=out, flush=True)
        self.assertEqual(raw.getvalue(), b"/Users/zo\\xeb/bob.pem: ALARM\n")

    def test_a_notary_does_not_fill_the_disk_with_one_line(self):
        """'... is 71 seconds old', '... is 72 seconds old': a line a second, for as long as it
        lasts."""
        words = iter(range(71, 10**6))

        def view(*_):
            raise wallet.Stop(f"error: the newest block shown is {next(words)} seconds old")

        said = io.StringIO()
        with (
            patched(cli, "_view", lambda args: view),
            patched(wallet, "http_json", side_effect=OSError),
            contextlib.redirect_stdout(said),
            mock.patch.dict(os.environ, {"HASHCHAIN_HOME": os.path.join(self.folder, "home")}),
            mock.patch.object(
                sys,
                "argv",
                [
                    "hashchain",
                    "--network",
                    "unread-0123456789abcdef",
                    "--bits",
                    "4",
                    "--memory",
                    "0",
                    "--spacing",
                    "2",
                    "--notary",
                    self.who,
                    "notary",
                    self.key,
                    "--trust-node",
                    "http://127.0.0.1:1",
                    "--time",
                    "6",
                    "--first-time",
                ],
            ),
        ):
            cli.main()
        self.assertGreater(next(words), 74)  # it looked several times
        self.assertEqual(said.getvalue().count("cannot sign now"), 1, said.getvalue())


if __name__ == "__main__":
    unittest.main()
