"""Stage 49: `start`, `receive`, `pay`, `money`. A newcomer goes through it on a terminal; and what
a thief or a slip does to it."""

import ast
import contextlib
import fcntl
import glob
import io
import json
import os
import pty
import re
import select
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import termios
import time
import unittest
from unittest import mock

import hashchain
from hashchain import networks, people, sig, wallet
from hashchain.chain import address
from hashchain.networks import cli_params
from hashchain.node import Node
from hashchain.wallet import show_address

from .helpers import cli, key, patched
from .test_people import lookalike
from .test_wallet import BASE, mine_on

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(hashchain.__file__)))
PHRASE = "correct horse battery"
PARAMS = cli_params("wallet-test", 4, 10)


def held_by(node, addr: bytes) -> int:
    return node.chain.account(addr)[0]


class Terminal:
    """One command on a terminal of its own."""

    def __init__(self, home: str, *argv):
        self.ours, theirs = pty.openpty()
        self.program = subprocess.Popen(
            [sys.executable, "-W", "ignore", "-m", "hashchain", *BASE, *argv],
            stdin=theirs,
            stdout=theirs,
            stderr=theirs,
            cwd=ROOT,
            env=dict(os.environ, HASHCHAIN_HOME=home, TERM="xterm"),
            start_new_session=True,
            close_fds=True,
            preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0),
        )
        os.close(theirs)
        self.said, self.at = "", 0

    def _read(self, wait: float) -> bool:
        if not select.select([self.ours], [], [], wait)[0]:
            return True
        with contextlib.suppress(OSError):
            data = os.read(self.ours, 65536)
            self.said += data.decode(errors="replace")
            return bool(data)
        return False

    def until(self, text: str, wait: float = 90):
        end = time.monotonic() + wait
        while text not in self.said[self.at :]:
            if time.monotonic() > end or not self._read(0.3):
                raise AssertionError(f"no {text!r} in: {self.said[self.at:]}")
        self.at = self.said.index(text, self.at) + len(text)
        return self

    def type(self, text: str):
        time.sleep(0.05)
        os.write(self.ours, text.encode() + b"\n")
        return self

    def end(self) -> int:
        limit = time.monotonic() + 90
        while self._read(0.3) and self.program.poll() is None:
            if time.monotonic() > limit:
                self.program.kill()
                self.program.wait()
                raise AssertionError(f"it did not end: {self.said[-500:]}")
        while select.select([self.ours], [], [], 0.2)[0] and self._read(0.1):
            pass
        os.close(self.ours)
        return self.program.wait(timeout=60)


class Case(unittest.TestCase):
    def setUp(self):
        self.home = os.path.join(tempfile.mkdtemp(), "home")
        self.addCleanup(shutil.rmtree, os.path.dirname(self.home))
        for patch in (
            mock.patch.dict(os.environ, HASHCHAIN_HOME=self.home, TERM="xterm"),
            mock.patch.object(people, "ENDS", 4),
        ):
            patch.start()
            self.addCleanup(patch.stop)
        people._told.clear()
        self.mine, self.note = os.path.join(self.home, "mine.pem"), os.path.join(
            self.home, "mine.json"
        )
        self.shop = os.urandom(32)

    def begun(self, on_paper=True, name="alice"):
        """As `start` leaves it, with a test's key."""
        os.makedirs(self.home, mode=0o700, exist_ok=True)
        shutil.copy(key(name).file, self.mine)
        wallet.keep_mine(key(name).addr, key(name).suite, on_paper)

    def serve(self, height=8):
        node = Node(PARAMS)
        port = node.start(port=0)
        self.addCleanup(node.stop)
        if height:
            mine_on(node, key("alice").addr, count=height)
        return node, f"http://127.0.0.1:{port}"

    def say(self, *argv, answers=(), screen=True):
        """(what it said, whether it ended well, the questions that it asked)."""
        asked, left, out = [], list(answers), io.StringIO()

        def ask(prompt=""):
            asked.append(prompt)
            if not left:
                raise EOFError
            answer = left.pop(0)
            if isinstance(answer, type):
                raise answer
            return answer

        stop = None
        with (
            patched(cli, "_at_a_screen", lambda: screen),
            patched(cli, "_ask", ask),
            mock.patch("builtins.input", ask),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(out),
            mock.patch.object(sys, "argv", ["hashchain", *BASE, *argv]),
        ):
            try:
                cli.main()
            except SystemExit as error:
                stop = error.code
        self.assertEqual(left, [], out.getvalue())
        return out.getvalue() + (stop if isinstance(stop, str) else ""), not stop, asked


class Newcomer(Case):
    def test_from_nothing_to_a_payment(self):
        """As it is: a terminal, a passphrase, eight lines on paper, a node, a payment."""
        node, url = self.serve(0)
        start = Terminal(self.home, "start", "--trust-node", url)
        start.until("choose a passphrase").type("short").until("choose a passphrase").type(
            PHRASE
        ).until("again").type("another").until("did not match")
        start.until("choose a passphrase").type(PHRASE).until("again").type(PHRASE).until(
            "puts it off: "
        ).type("no").until("puts it off: ").type("show")
        start.until("Enter. The key then goes")
        lines = re.findall(r"^ +\d+  ([0-9A-Z ]+)\r?$", start.said, flags=re.M)
        self.assertEqual(len(lines), 8)
        start.type("").until("line 1: ").type(lines[1]).until("not right").until("line 1: ").type(
            lines[0]
        )
        for number, line in enumerate(lines[1:], 2):
            start.until(f"line {number}: ").type(line.lower())
        self.assertEqual(start.end(), 0, start.said)
        self.assertNotIn(PHRASE, start.said)
        # Between the two screens nothing of the key is left: neither the sheet nor what was typed.
        ordinary = re.sub(r"\x1b\[\?1049h.*?\x1b\[\?1049l", "", start.said, flags=re.S)
        self.assertNotIn("\x1b[?1049h", ordinary)
        for line in lines:
            self.assertNotIn(line.lower(), ordinary.lower())
        addr = address(*sig.public_key(self.mine, PHRASE))
        self.assertIn(show_address(addr), ordinary)
        self.assertNotIn("NOT on paper", ordinary)
        self.assertNotIn("still missing", ordinary)
        self.assertEqual(wallet.kept_of_mine(), (addr, 1, True))
        self.assertEqual(
            [os.stat(p).st_mode & 0o777 for p in (self.home, self.mine, self.note)],
            [0o700, 0o600, 0o600],
        )

        receive = Terminal(self.home, "receive")
        self.assertEqual(receive.end(), 0)
        self.assertIn(show_address(addr), receive.said)
        mine_on(node, addr, count=8)
        pay = (
            Terminal(self.home, "pay", show_address(self.shop), "20000", "--wait", "0")
            .until("passphrase")
            .type(PHRASE)
        )
        pay.until("Is it the same? type yes: ").type("yes").until("left   ").until(
            "Send it? type yes: "
        ).type("yes")
        self.assertEqual(pay.end(), 0, pay.said)
        mine_on(node)
        self.assertEqual(held_by(node, self.shop), 20_000)
        money = Terminal(self.home, "money")
        self.assertEqual(money.end(), 0, money.said)
        self.assertIn(f"You have {held_by(node, addr)} coin.", money.said)
        self.assertIn(f"paid      20000 coin to {show_address(self.shop)}", money.said)

    def test_the_paper_can_wait_and_is_not_forgotten(self):
        said, good, _ = self.say("start", answers=[PHRASE, PHRASE, "later"])
        self.assertTrue(good, said)
        self.assertIn("NOT on paper", said)
        for command in ("receive",):
            self.assertIn("NOT on paper", self.say(command)[0])
        self.assertIn("BAD   the wallet's own key is not on paper", self.say("check")[0])
        # it goes on there, with the same key
        said, good, asked = self.say("start", answers=[PHRASE, "later"])
        self.assertIn("NOT on paper", said)
        self.assertNotIn("choose", "".join(asked))

    def test_stopped_anywhere(self):
        """Ctrl-C at each question, one after another: the key is there or it is not, never half,
        and `start` goes on."""
        said, good, _ = self.say("start", answers=[KeyboardInterrupt])
        self.assertIn("No key was made", said)
        self.assertFalse(os.path.exists(self.mine))
        whole = None
        for before in (
            [PHRASE, PHRASE],
            [PHRASE],
            [PHRASE, "no", "show"],
            [PHRASE, "show", ""],
            [PHRASE, "show", "", "show", ""],
        ):
            said, good, _ = self.say("start", answers=[*before, KeyboardInterrupt])
            self.assertFalse(good)
            self.assertIn("The key is made, and stays", said)
            # (the key does not stay on the screen)
            self.assertEqual(said.count("\x1b[?1049h"), said.count("\x1b[?1049l"))
            with open(self.mine, "rb") as f:
                now = f.read()
            self.assertIn(whole, (None, now))
            whole = now
            self.assertFalse(wallet.kept_of_mine()[2])
        # Ctrl-D (a reviewer's: Python's own words came)
        self.assertIn("interrupted", self.say("start", answers=[PHRASE])[0])
        os.unlink(self.note)  # (killed between the two files)
        self.assertIn("say 'start' again", self.say("receive")[0])
        self.assertIn("NOT on paper", self.say("start", answers=[PHRASE, "later"])[0])

    def test_the_paper_of_another_key(self):
        """All its lines are good, and it brings back something else: that is found when it costs
        nothing."""
        from hashchain import paper

        lines = {name: paper.lines_of(*sig.raw_key(key(name).file)) for name in ("alice", "bob")}
        self.begun(on_paper=False)
        said, good, _ = self.say("start", answers=["show", "", *lines["bob"], "later"])
        self.assertIn("not all are of THIS key", said)
        self.assertFalse(wallet.kept_of_mine()[2])
        said, good, _ = self.say(
            "start",
            answers=["show", "", lines["alice"][0], *lines["bob"][1:], "show", "", *lines["alice"]],
        )
        self.assertIn("not all are of THIS key", said)  # (and lines of two)
        self.assertTrue(good, said)
        self.assertTrue(wallet.kept_of_mine()[2])

    def test_a_new_machine(self):
        from hashchain import paper

        lines = paper.lines_of(*sig.raw_key(key("alice").file))
        said, good, _ = self.say("start", "--from-paper", answers=[*lines, PHRASE, PHRASE])
        self.assertTrue(good, said)
        self.assertEqual(wallet.kept_of_mine(), (key("alice").addr, 1, True))
        self.assertEqual(address(*sig.public_key(self.mine, PHRASE)), key("alice").addr)
        with open(self.mine, "rb") as f:
            before = f.read()
        # a key that is there is never written over
        said, good, _ = self.say("start", "--from-paper")
        self.assertFalse(good)
        self.assertIn("is left as it is", said)
        with open(self.mine, "rb") as f:
            self.assertEqual(f.read(), before)
        os.unlink(self.mine)
        for command, answers in (("start", ()), ("receive", ()), ("money", ()), ("pay", ())):
            said, good, _ = self.say(
                command, *(["@bob", "5"] if command == "pay" else []), answers=answers
            )
            self.assertFalse(good)
            self.assertIn("is gone", said)
            self.assertIn("--from-paper", said)
        self.assertFalse(os.path.exists(self.mine))  # above all `start` made no new one

    def test_both_files_in_trouble(self):
        """Reviewers': the advice led to another key, or nowhere."""
        self.begun()
        with open(self.note, "w") as f:
            f.write("{")
        os.unlink(self.mine)
        self.assertIn("--from-paper", self.say("start")[0])
        os.unlink(self.note)
        with open(key("bob").file, "rb") as f:
            whole = f.read()
        locked = b"-----BEGIN ENCRYPTED PRIVATE KEY-----\n" + whole[30:200]
        # the machine stopped while it was written
        for left in (b"", b"-----BEGIN PRIVATE KEY-----\nMIG", locked):
            with open(self.mine, "wb") as f:
                f.write(left)
            said, good, _ = self.say("start", answers=[PHRASE] if left is locked else [])
            self.assertFalse(good)
            self.assertIn(f"move {self.mine} away", said)
            self.assertIn("--from-paper", said)
            self.assertIn("has a key already", self.say("start", "--from-paper")[0])

    def test_a_used_key_that_will_not_open(self):
        """A reviewer's: one fault damaged both files. Word for word the advice led to another key,
        "nobody has paid to it", and the old one, with coin and on paper, was not named again."""
        from hashchain import paper

        node, url = self.serve()
        self.begun()
        lines = paper.lines_of(*sig.raw_key(self.mine, PHRASE))
        people.add("bob", key("bob").addr, False)
        self.assertTrue(
            self.say("pay", "bob", "20000", "--wait", "0", "--trust-node", url, answers=["yes"])[1]
        )
        with open(self.mine, "wb") as f:
            f.write(bytes(500))
        self.assertIn("--from-paper", self.say("pay", "bob", "20000")[0])
        with open(self.note, "wb") as f:
            f.write(bytes(100))
        self.assertIn("Delete it", self.say("start")[0])
        os.unlink(self.note)
        said, good, _ = self.say("start")
        self.assertIn("--from-paper", said)
        self.assertNotIn("No address", said)
        os.rename(self.mine, self.mine + ".broken")
        said, good, _ = self.say("start")
        self.assertFalse(good)
        self.assertIn("a key was in use here before", said)
        self.assertFalse(os.path.lexists(self.mine))
        said, good, _ = self.say("start", "--from-paper", answers=[*lines, PHRASE, PHRASE])
        self.assertTrue(good, said)
        self.assertIn(show_address(key("alice").addr), said)
        # (typed on the second screen, and gone from it)
        self.assertLess(said.index("\x1b[?1049h"), said.index("\x1b[?1049l"))
        self.assertNotIn("still on this screen", said)

    def test_a_machine_without_the_means(self):
        """A reviewer's: OpenSSL was gone after an upgrade, and a whole key was called damaged, to
        be moved away, and another to be made."""
        node, url = self.serve()
        self.begun()
        people.add("bob", key("bob").addr, False)
        with (
            mock.patch.object(sig, "_openssl_path", None),
            mock.patch.dict(os.environ, HASHCHAIN_OPENSSL="/usr/bin/false"),
        ):
            for command in (
                ("start",),
                ("start", "--from-paper"),
                ("pay", "bob", "20000", "--wait", "0", "--trust-node", url),
            ):
                said, good, _ = self.say(*command)
                self.assertFalse(good)
                self.assertIn("HASHCHAIN_OPENSSL names", said)
                self.assertNotIn("damaged", said)
                self.assertNotIn("move ", said)

    def test_what_a_sheet_needs(self):
        """The key is tried before anybody copies it; and the keyboard is as before once it is gone
        from the screen."""
        self.begun(on_paper=False)
        with mock.patch.object(sig, "try_key", side_effect=sig.SignatureError("it does not sign")):
            said, good, _ = self.say("start", answers=[])
        self.assertIn("it does not sign", said)
        self.assertNotIn("\x1b[?1049h", said)

        def mine(*_):  # (a mark: what an earlier test left behind proves nothing)
            raise KeyboardInterrupt

        ways = signal.SIGINT, signal.SIGTSTP, signal.SIGQUIT, signal.SIGTERM
        for one in ways:
            self.addCleanup(signal.signal, one, signal.signal(one, mine))
        self.say("start", answers=["show", "", "later"])
        self.assertEqual([signal.getsignal(one) for one in ways], [mine] * 4)

    def test_nobody_there(self):
        self.begun()
        for words in (("start",), ("pay", show_address(self.shop), "5")):
            said, good, asked = self.say(*words, screen=False)
            self.assertFalse(good)
            self.assertIn("nobody to answer", said)
            self.assertEqual(asked, [])


class Thieves(Case):
    def test_the_address_that_is_shown_was_changed(self):
        """A program that can write there, or a stick: `receive` shows the thief's. The key says
        otherwise as soon as it is opened."""
        node, url = self.serve()
        self.begun()
        with open(self.note, "w") as f:
            json.dump({"address": self.shop.hex(), "suite": 1, "on_paper": True}, f)
        for words in (
            ("pay", show_address(key("bob").addr), "20000", "--trust-node", url),
            ("start",),
        ):
            said, good, asked = self.say(*words)
            self.assertFalse(good, said)
            self.assertIn("is NOT that of your key", said)
            self.assertIn("tell them", said)
            self.assertEqual(asked, [])
        self.assertEqual(len(node.pool), 0)
        os.unlink(self.note)  # as it says
        self.assertTrue(self.say("start", answers=["later"])[1])
        self.assertIn(show_address(key("alice").addr), self.say("receive")[0])

    def test_a_note_that_is_no_note(self):
        self.begun()
        for text in (
            "",
            "[]",
            "{}",
            "[" * 9000,
            '{"address": "00", "suite": 1, "on_paper": true}',
            '{"address": "%s", "suite": true, "on_paper": 1}' % ("00" * 32),
            '{"address": "%s", "suite": 1, "on_paper": "no"}' % ("00" * 32),
        ):
            with open(self.note, "w") as f:
                f.write(text)
            for words in (("receive",), ("money",), ("pay", "bob", "5"), ("start",)):
                said, good, _ = self.say(*words)
                self.assertFalse(good)
                self.assertIn("cannot be read", said)

    def test_a_look_alike_is_stopped_as_in_send(self):
        node, url = self.serve()
        self.begun()
        false = lookalike(self.shop, 2, 2)
        said, good, _ = self.say(
            "pay",
            show_address(self.shop),
            "20000",
            "--wait",
            "0",
            "--trust-node",
            url,
            answers=["yes", "yes"],
        )
        self.assertTrue(good, said)
        mine_on(node, key("alice").addr)
        said, good, asked = self.say("pay", show_address(false), "20000", "--wait", "0")
        self.assertFalse(good)
        self.assertIn("STOPPED", said)
        self.assertEqual((asked, len(node.pool)), ([], 0))

    def test_a_name_that_changes_under_it(self):
        """A reviewer's: another window gave the name to somebody else while the passphrase was
        asked for. The first was shown, the second paid."""
        node, url = self.serve()
        self.begun()
        people.add("bob", self.shop, False)
        real = wallet.Sender

        def meanwhile(*args, **how):
            people.forget("bob")
            people.add("bob", key("carol").addr, True)
            return real(*args, **how)

        with patched(cli, "Sender", side_effect=meanwhile):
            said, good, _ = self.say(
                "pay", "bob", "20000", "--wait", "0", "--trust-node", url, answers=["yes"]
            )
        self.assertTrue(good, said)
        self.assertIn(f"to     {show_address(self.shop)}", said)
        mine_on(node)
        self.assertEqual((held_by(node, self.shop), held_by(node, key("carol").addr)), (20_000, 0))

    def test_what_was_paid_is_not_forgotten_by_a_wrong_address(self):
        """A reviewer's: `money` looked with the changed address and wrote the record back without
        what the key had paid. Told to delete the note and say 'start', the user did, and the same
        payment went twice."""
        node, url = self.serve()
        self.begun()
        people.add("bob", self.shop, False)
        self.assertTrue(
            self.say("pay", "bob", "20000", "--wait", "0", "--trust-node", url, answers=["yes"])[1]
        )
        mine_on(node)
        with open(self.note) as f:
            good_note = f.read()
        with open(self.note, "w") as f:
            f.write(good_note.replace(key("alice").addr.hex(), key("carol").addr.hex()))
        said, _, _ = self.say("money")
        self.assertIn("somebody has changed that address", said)
        os.unlink(self.note)
        self.say("start", answers=["later"])
        said, good, _ = self.say("pay", "bob", "20000", "--wait", "0", answers=["yes"])
        self.assertFalse(good, said)
        self.assertIn("STOPPED", said)
        self.assertEqual(len(node.pool), 0)
        # Nor by another key that takes its place here.
        from hashchain import paper

        os.rename(self.mine, self.mine + ".old")
        said, good, _ = self.say(
            "start",
            "--from-paper",
            answers=[*paper.lines_of(*sig.raw_key(key("carol").file)), PHRASE, PHRASE],
        )
        self.assertIn(f"had another key before, {show_address(key('alice').addr)}", said)
        self.say("money")
        os.replace(self.mine + ".old", self.mine)
        os.unlink(self.note)
        self.say("start", answers=["later"])
        self.assertIn("STOPPED", self.say("pay", "bob", "20000", "--wait", "0", answers=["yes"])[0])

    def test_the_network_that_is_named_to_a_payer(self):
        """A reviewer's: `receive` named one although it was not known which."""
        self.begun()
        with open(os.path.join(self.home, networks.NAME), "w") as f:
            f.write("{")
        said, good, _ = self.say("receive")
        self.assertFalse(good)
        self.assertNotIn("they need the network", said)

    def test_the_key_goes_from_the_screen(self):
        """A reviewer's: Ctrl-Z, or an end from another window, left it standing there."""
        self.begun(on_paper=False)
        for way in ("\x1a", "\x1c", signal.SIGTERM):
            window = (
                Terminal(self.home, "start")
                .until("puts it off: ")
                .type("no")
                .until("puts it off: ")
                .type("show")
                .until("Enter. The key then goes")
            )
            self.assertEqual(window.said.count("\x1b[?1049h"), 1)  # (and "no" did not show it)
            if isinstance(way, str):
                os.write(window.ours, way.encode())
            else:
                window.program.send_signal(way)
            self.assertEqual(window.end(), 1)
            self.assertTrue(
                window.said.rstrip().endswith("Say 'start' again to go on"), window.said[-200:]
            )
            self.assertIn("\x1b[2J\x1b[H\x1b[?1049l", window.said)
        with mock.patch.dict(os.environ, TERM="dumb"):
            said, good, _ = self.say("start")
        self.assertIn("cannot take a key from the screen", said)
        self.assertNotIn("  1  ", said)
        for inside in ({"STY": "1.a"}, {"TERM": "screen.xterm-256color", "TMUX": ""}):
            with mock.patch.dict(os.environ, inside):
                self.assertIn("runs in 'screen'", self.say("start")[0])
                self.assertIn(
                    "runs in 'screen'", self.say("start", "--trust-node", "http://127.0.0.1:9")[0]
                )
                # nothing to show, so nothing to refuse (a reviewer's)
                wallet.keep_mine(key("alice").addr, key("alice").suite, True)
                self.assertTrue(self.say("start")[1])
                wallet.keep_mine(key("alice").addr, key("alice").suite, False)

    def test_every_no_sends_nothing(self):
        node, url = self.serve()
        self.begun()
        to = show_address(self.shop)
        for answers in (
            [],
            ["no"],
            [""],
            ["y"],
            ["yes"],
            ["yes", "no"],
            ["yes", "YES"],
            ["yes", ""],
        ):
            said, good, _ = self.say("pay", to, "20000", "--trust-node", url, answers=answers)
            self.assertFalse(good, said)
            self.assertIn("Nothing was sent", said)
        self.assertIn(
            "interrupted", self.say("pay", to, "20000", answers=["yes", KeyboardInterrupt])[0]
        )
        self.assertEqual(len(node.pool), 0)

    def test_only_on_a_chain_that_somebody_vouches_for(self):
        """The long commands' rule, which the short ones must not have lost: `money` shows no number
        either."""
        _, url = self.serve()
        self.begun()
        said, good, _ = self.say("money", "--node", url)
        self.assertFalse(good)
        self.assertIn("do not go by this", said)
        self.assertNotIn("You have", said)
        for amount in ("20000", "all"):
            said, good, asked = self.say("pay", show_address(self.shop), amount, "--node", url)
            self.assertFalse(good)
            self.assertIn("STOPPED: a payment rests on the chain being the real one", said)
            self.assertNotIn("left  ", said)
            self.assertEqual(asked, [])

    def test_nor_with_rules_that_this_wallet_does_not_know(self):
        """The network went on by later rules: whoever pays on what is shown here pays on a chain
        that nobody follows."""
        _, url = self.serve()
        self.begun()
        real = wallet.need_vouched

        def outdated(client, *more, **how):
            client.told_newer = 9
            return real(client, *more, **how)

        with patched(wallet, "need_vouched", outdated):
            said, good, asked = self.say(
                "pay", show_address(self.shop), "20000", "--trust-node", url
            )
        self.assertFalse(good)
        self.assertIn("Nothing was sent", said)
        self.assertEqual(asked, [])


class Sums(Case):
    """(With the fee that nodes ask for in truth: the other tests go without.)"""

    def setUp(self):
        super().setUp()
        patch = mock.patch.object(Node, "MIN_FEE_RATE", 100)
        patch.start()
        self.addCleanup(patch.stop)

    def test_what_is_shown_is_what_goes(self):
        node, url = self.serve()
        self.begun()
        said, good, _ = self.say("name-add", "bob", show_address(self.shop))
        for whom, amount in (("bob", "20000"), ("@Bob", "all")):
            before, held = held_by(node, key("alice").addr), held_by(node, self.shop)
            # (named: one question)
            said, good, asked = self.say(
                "pay", whom, amount, "--wait", "0", "--trust-node", url, answers=["yes"]
            )
            self.assertTrue(good, said)
            self.assertIn("(@bob)", said)
            left, has = map(int, re.search(r"left   (\d+) of the (\d+) coin", said).groups())
            self.assertEqual(has, before)
            fee = int(re.search(r"fee    (\d+)", said)[1])
            self.assertGreater(fee, 0)
            self.assertEqual([tx.fee for tx in node.pool.payments()], [fee])
            mine_on(node, key("bob").addr)
            self.assertEqual(held_by(node, key("alice").addr), left, said)
            self.assertEqual(
                held_by(node, self.shop) - held, int(re.search(r"pay    (\d+) coin", said)[1])
            )
        self.assertEqual(left, 0)

    def test_it_waits_and_says_what_is_missing(self):
        node, url = self.serve()
        self.begun(on_paper=False)
        people.add("bob", self.shop, False)
        waits = mock.Mock()
        with patched(cli, "_await", waits):
            said, good, _ = self.say("pay", "bob", "20000", "--trust-node", url, answers=["yes"])
        self.assertTrue(good, said)
        self.assertEqual(waits.call_args[0][0].wait, 300)
        self.assertIn("NOT on paper", said)
        said = self.say("money")[0]
        # (as it stands there, and with another network in use by then: a reviewer's)
        for word in ("bump", "cancel"):
            hint = shlex.split(re.search(rf"^  (.* {word} .*)$", said, flags=re.M)[1])
            self.assertEqual(hint, ["--network", BASE[1], *hint[2:-3], word, self.mine, "0"])
            self.assertEqual(hint[hint.index("--bits") + 1], BASE[BASE.index("--bits") + 1])
        with mock.patch.object(sys.modules[__name__], "BASE", []):
            self.assertTrue(self.say(*hint, "--trust-node", url)[1])

    def test_what_could_still_be_undone(self):
        node, url = self.serve()
        self.begun()
        self.assertIn("blocks ago it was", self.say("money", "--trust-node", url)[0])
        mine_on(node, key("bob").addr, count=7)
        self.assertNotIn("blocks ago it was", self.say("money")[0])
        real = wallet.Nodes.account

        def as_much_came_as_went(nodes, client, addr, deep=0):
            held, count = real(nodes, client, addr, deep)
            return held, count + (not deep)

        with mock.patch.object(wallet.Nodes, "account", as_much_came_as_went):
            self.assertIn("blocks ago it was", self.say("money")[0])

        def not_that_far_back(nodes, client, addr, deep=0):
            if deep:
                raise wallet.Stop("no node gave a proof")
            return real(nodes, client, addr, deep)

        # (as if nothing had become final for 256 blocks)
        with mock.patch.object(wallet.Nodes, "account", not_that_far_back):
            said, good, _ = self.say("money")
        self.assertTrue(good, said)
        self.assertIn("could not be checked", said)
        self.assertIn("nothing from this key is waiting", said)

    def test_the_address_to_compare_is_the_address(self):
        self.begun()
        said, _, _ = self.say("receive")
        found = re.findall(r"^  ([0-9a-f ]{72,})$", said, flags=re.M)
        self.assertEqual(
            [one.replace(" ", "") for one in found], [show_address(key("alice").addr)] * 2
        )
        said, _, _ = self.say("start")
        self.assertIn("still missing: a node", said)

    def test_what_is_on_its_way_is_counted(self):
        node, url = self.serve()
        self.begun()
        self.say("name-add", "bob", show_address(self.shop))
        self.assertTrue(
            self.say("pay", "bob", "20000", "--wait", "0", "--trust-node", url, answers=["yes"])[1]
        )
        said, good, _ = self.say("pay", "bob", "30000", "--wait", "0", answers=["yes"])
        self.assertTrue(good, said)
        self.assertIn("1 earlier payment(s) on their way are counted", said)
        left = int(re.search(r"left   (-?\d+) of", said)[1])
        said, good, _ = self.say("money")
        self.assertIn("possible up to block", said)
        mine_on(node, key("bob").addr)
        self.assertEqual(held_by(node, key("alice").addr), left)
        said, good, _ = self.say("pay", "bob", str(left + 1))
        self.assertIn("you do not have that much", said)

    def test_the_same_twice_is_not_paid_twice(self):
        """Whoever does not see that it went says it again."""
        node, url = self.serve()
        self.begun()
        self.say("name-add", "bob", show_address(self.shop))
        for _ in range(2):
            said, good, _ = self.say(
                "pay", "bob", "20000", "--wait", "0", "--trust-node", url, answers=["yes"]
            )
        self.assertIn("STOPPED: this exact payment is already on record", said)
        mine_on(node)
        self.assertEqual((held_by(node, self.shop), len(node.pool)), (20_000, 0))

    def test_nobody_of_that_name(self):
        self.begun()
        for whom in (
            "bob",
            "@bob",
            show_address(self.shop)[:20],
            show_address(self.shop)[:-1],
            show_address(self.shop)[:-1] + "x",
            "\x1b[2J",
            "",
        ):
            said, good, asked = self.say("pay", whom, "5")
            self.assertFalse(good, said)
            self.assertEqual(asked, [])  # not even the passphrase
            self.assertNotIn("\x1b[2J", said)


class NamesOfCommands(unittest.TestCase):
    def test_a_command_that_is_named_in_a_check_is_there(self):
        """What is shared asks for the running command by its name. A slip there, or a new name,
        would switch a check off without a word."""
        named, there = set(), set()
        for path in glob.glob(os.path.join(ROOT, "hashchain", "commands", "*.py")):
            with open(path) as f:
                tree = ast.parse(f.read())
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Constant)
                    and isinstance(node.value, str)
                    and node.value.startswith("cmd_")
                ):
                    named.add(node.value)
                elif isinstance(node, ast.FunctionDef) and node.name.startswith("cmd_"):
                    there.add(node.name)
        self.assertGreater(len(named), 10)
        self.assertLessEqual(named, there)
        # Whatever reads pairs of ADDRESS AMOUNT pays somebody, and shows an address that is new.
        pays = set()
        for path in glob.glob(os.path.join(ROOT, "hashchain", "commands", "*.py")):
            with open(path) as f:
                for node in ast.parse(f.read()).body:
                    if (
                        isinstance(node, ast.FunctionDef)
                        and node.name.startswith("cmd_")
                        and "id='_pairs'" in ast.dump(node)
                    ):
                        pays.add(node.name)
        self.assertLessEqual({"cmd_send", "cmd_pay", "cmd_multisig_draft"}, pays)
        self.assertLessEqual(pays, set(cli.PAY_WHOM))


if __name__ == "__main__":
    unittest.main()
