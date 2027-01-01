"""An answer of the user's own node, on another machine, is that node's: to
this question, asked now. **Whatever somebody on the line does to it, the
wallet gets what its node said, or nothing.**"""

import contextlib
import http.client
import io
import json
import os
import random
import socket
import tempfile
import threading
import unittest
from unittest import mock

from hashchain import net, wallet
from hashchain.node import Node
from .helpers import cli, patched
from tests.helpers import fresh_wallet, key
from tests.test_wallet import BASE, MINER, PARAMS, mine_on, run

SECRET = bytes(range(32))


class Line:
    """Somebody between a wallet and a node: passes on what is asked, and
    `bend(question, answer)` on the way back, both whole and in bytes."""

    def __init__(self, port):
        self.to, self.bend, self.passed = port, lambda asked, said: said, []
        self.turn = lambda asked: asked  # what becomes of the question on its way
        self._socket = socket.create_server(("127.0.0.1", 0))
        self.url = f"http://127.0.0.1:{self._socket.getsockname()[1]}"
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        with contextlib.suppress(OSError):
            while True:
                threading.Thread(
                    target=self._pass, args=(self._socket.accept()[0],), daemon=True
                ).start()

    def _pass(self, near):
        with near, contextlib.suppress(OSError):
            asked = near.recv(1 << 16)
            head, _, body = asked.partition(b"\r\n\r\n")
            length = next(
                (
                    int(x.split(b":")[1])
                    for x in head.split(b"\r\n")
                    if x.lower().startswith(b"content-length")
                ),
                0,
            )
            while len(body) < length:
                more = near.recv(1 << 16)
                asked, body = asked + more, body + more
            said = self.ask(self.turn(asked))
            self.passed.append((asked, said))
            near.sendall(self.bend(asked, said))

    def ask(self, asked: bytes) -> bytes:
        with socket.create_connection(("127.0.0.1", self.to), 10) as far:
            far.sendall(asked)
            said = b""
            while more := far.recv(1 << 16):
                said += more
            return said

    def close(self):
        self._socket.close()


class Answers(unittest.TestCase):
    """On a machine that cannot close a line, and a user who said that others
    may read. (Where it can: test_line.)"""

    def setUp(self):
        fresh_wallet()
        unable = mock.patch.object(net.line, "available", lambda: False)
        unable.start()
        self.addCleanup(unable.stop)
        self.node = Node(PARAMS, answer_secret=SECRET)
        self.addCleanup(self.node.stop)
        self.line = Line(self.node.start())
        self.addCleanup(self.line.close)
        self.alice = key("alice")
        mine_on(self.node, self.alice.addr, count=5)
        wallet.remember_secrets([self.line.url], SECRET)
        self.addCleanup(net.SECRETS.clear)

    def ask(self, path="/status", method="GET", payload=None):
        net.SECRETS, net.OPEN_LINE = wallet.node_secrets(), True
        self.addCleanup(setattr, net, "OPEN_LINE", False)
        return net.http_json(method, self.line.url + path, payload, limit=5)

    def test_whatever_is_done_to_an_answer(self):
        """The property, over random bending of real answers."""
        questions = [
            ("/status", None),
            ("/headers/from/1", None),
            ("/headers/from/3", None),
            ("/fees", None),
            ("/nothing", None),
            (f"/proof/account/{self.alice.addr.hex()}/{self.node.chain.tip.hex()}", None),
            ("/tx", {"tx": "00"}),
            ("/tx", {"tx": "01"}),
            ("/have", {"txs": ["00" * 16]}),
        ]
        seen, rng = {"right": 0, "none": 0}, random.Random(1)

        def bend(asked, said):
            head, _, body = said.partition(b"\r\n\r\n")
            how = rng.randrange(9)
            old = rng.choice(self.line.passed)[1]
            if how == 0:  # another answer of this very node
                return old
            if how == 1:  # its words with the proof of these
                proof = next(
                    (x for x in head.split(b"\r\n") if x.startswith(net.PROOF.encode())), b""
                )
                return (
                    b"\r\n".join(
                        x
                        for x in old.partition(b"\r\n\r\n")[0].split(b"\r\n")
                        if not x.startswith(net.PROOF.encode())
                    )
                    + b"\r\n"
                    + proof
                    + b"\r\n\r\n"
                    + old.partition(b"\r\n\r\n")[2]
                )
            if how == 2:  # what it says to another question, asked just now
                line, _, rest = asked.partition(b"\r\n")
                return self.line.ask(b"GET /headers/from/2 HTTP/1.1\r\n" + rest)
            if how == 3:  # one byte
                at = rng.randrange(len(said))
                return said[:at] + bytes([said[at] ^ 1 << rng.randrange(8)]) + said[at + 1 :]
            if how == 4:  # no proof
                return (
                    b"\r\n".join(
                        x for x in head.split(b"\r\n") if not x.startswith(net.PROOF.encode())
                    )
                    + b"\r\n\r\n"
                    + body
                )
            if how == 5:  # another status
                return said.replace(
                    b" 200 ", rng.choice((b" 404 ", b" 201 ", b" 503 ")), 1
                ).replace(b" 400 ", b" 200 ", 1)
            if how == 6:  # cut
                return said[: rng.randrange(len(said))]
            if how == 7:
                return (
                    b"HTTP/1.1 "
                    + rng.choice((b"503 busy", b"200 OK", b"404 no"))
                    + b"\r\nContent-Length: 2\r\n\r\n{}"
                )
            return said

        for path, payload in questions:
            self.ask(path, "GET" if payload is None else "POST", payload)
        self.line.bend = bend
        for _ in range(1500):
            path, payload = rng.choice(questions)
            del self.line.passed[60:]
            real = []
            passing = self.line.ask

            def asked(question):
                real.append(passing(question))
                return real[-1]

            with mock.patch.object(self.line, "ask", asked):
                try:
                    status, got = self.ask(path, "GET" if payload is None else "POST", payload)
                except (OSError, ValueError):
                    seen["none"] += 1
                    continue
            head, _, body = real[0].partition(b"\r\n\r\n")
            self.assertEqual((status, got), (int(head.split()[1]), json.loads(body)), path)
            seen["right"] += 1
        self.assertGreater(seen["right"], 100, seen)
        self.assertGreater(seen["none"], 700, seen)

    def test_an_answer_to_an_earlier_question_proves_nothing(self):
        self.ask()
        old = self.line.passed[-1][1]
        mine_on(self.node, MINER)
        self.line.bend = lambda asked, said: old
        with self.assertRaises(net.Unproven):
            self.ask()

    def test_the_answer_to_a_question_that_was_changed_on_its_way(self):
        """The node proves what it says: to what it was asked, not to what
        the wallet asked."""
        for change, question in (
            (lambda asked: asked.replace(b'"00"', b'"01"'), ("/tx", "POST", {"tx": "00"})),
            (lambda asked: asked.replace(b"/from/1", b"/from/3"), ("/headers/from/1",)),
            (
                lambda asked: asked.replace(b"GET ", b"POST ").replace(
                    b"\r\n\r\n", b"\r\nContent-Length: 0\r\n\r\n"
                ),
                ("/nothing",),
            ),
        ):
            self.line.turn = lambda asked: asked
            self.ask(*question)
            self.line.turn = change
            with self.assertRaises(net.Unproven, msg=question):
                self.ask(*question)
            # it did answer, and prove that
            self.assertIn(net.PROOF.encode(), self.line.passed[-1][1])

    def test_nobody_without_the_secret_speaks_for_the_node(self):
        """A node of somebody else's, or the user's own started without it."""
        for secret in (None, bytes(32)):
            other = Node(PARAMS, answer_secret=secret)
            self.addCleanup(other.stop)
            self.line.to = other.start()
            with self.assertRaises(net.Unproven):
                self.ask()
            out, stop = run(
                "send",
                self.alice.file,
                cli.format_address(MINER),
                5000,
                "--trust-node",
                self.line.url,
                "--open-line",
            )
            self.assertIn("did not prove that it is your node", stop)
            self.assertEqual(other.pool.payments(), [])

    def test_all_that_a_wallet_does_goes_through_it(self):
        """With the line in between: balance, payment, wait, history."""
        out, stop = run(
            "send",
            self.alice.file,
            cli.format_address(MINER),
            5000,
            "--trust-node",
            self.line.url,
            "--open-line",
        )
        self.assertIsNone(stop, out)
        self.assertEqual(len(self.node.pool.payments()), 1)
        mine_on(self.node, MINER)
        self.assertIn("5000", run("history", cli.format_address(self.alice.addr), "--open-line")[0])
        asked = [question for question, _ in self.line.passed]
        self.assertTrue(asked and all(net.ASK.encode() in question for question in asked))
        self.assertTrue(all(net.PROOF.encode() in said for _, said in self.line.passed))

    def test_the_false_node_of_before(self):
        """The attack it is for. Without the secret, the wallet goes by what
        whoever is on the line shows as "your own node"."""
        false = Node(PARAMS)
        self.addCleanup(false.stop)
        mine_on(false, MINER, count=9)
        self.line.to = false.start()
        balance = (
            "verify-balance",
            cli.format_address(MINER),
            "--trust-node",
            self.line.url,
            "--open-line",
        )
        self.assertIn("did not prove", run(*balance)[1])
        wallet.remember_secrets([self.line.url], None)
        self.assertIsNone(run(*balance)[1])


class Files(unittest.TestCase):
    def setUp(self):
        fresh_wallet()
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.addCleanup(net.SECRETS.clear)
        self.path = os.path.join(folder.name, "line")

    def cli(self, *argv):
        out, stop = io.StringIO(), None
        with (
            mock.patch("sys.argv", ["hashchain", *BASE, *map(str, argv)]),
            contextlib.redirect_stdout(out),
        ):
            try:
                cli.main()
            except SystemExit as error:
                stop = str(error.code)
        return out.getvalue(), stop

    def test_the_whole_way_with_real_commands(self):
        out, stop = self.cli("node-secret", self.path)
        self.assertIsNone(stop)
        self.assertNotIn(open(self.path).read().strip(), out)
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)
        self.assertIn("cannot make", self.cli("node-secret", self.path)[1])  # never over another
        made = {}

        def start(node, *rest):
            made["node"] = node
            raise SystemExit("enough")

        with mock.patch.object(Node, "start", start):
            self.cli("node", "--answer-secret", self.path)
        node = made["node"]
        self.addCleanup(node.stop)
        port = Node.start(node)
        mine_on(node, MINER, count=2)
        url = f"http://127.0.0.1:{port}"
        self.assertIsNone(self.cli("status", "--trust-node", url, "--node-secret", self.path)[1])
        self.assertEqual(wallet.node_secrets(), {url: bytes.fromhex(open(self.path).read())})
        self.assertIsNone(self.cli("status")[1])  # said once
        node._answer_secret = None
        node.stop()
        plain = Node(PARAMS)
        self.addCleanup(plain.stop)
        plain.start(port=port)
        self.assertIn("did not prove", "".join(map(str, self.cli("status"))))
        # until it is let go
        self.assertIsNone(self.cli("status", "--forget-node", url, "--trust-node", url)[1])
        self.assertEqual(wallet.node_secrets(), {})

    def test_a_file_that_others_can_read_or_that_is_none(self):
        self.cli("node-secret", self.path)
        os.chmod(self.path, 0o644)
        for argv in (
            ("node", "--answer-secret", self.path),
            ("status", "--trust-node", "http://127.0.0.1:1", "--node-secret", self.path),
        ):
            with mock.patch.object(Node, "start", side_effect=SystemExit("it started")):
                self.assertIn("chmod 600", self.cli(*argv)[1])
        os.chmod(self.path, 0o600)
        for text in ("", "ab" * 31, "ab" * 33, "zz" * 32):
            with open(self.path, "w") as f:
                f.write(text)
            self.assertIn(
                "is not a file made by", self.cli("node", "--answer-secret", self.path)[1]
            )

    def test_secrets_that_cannot_be_read_are_not_taken_for_none(self):
        wallet.remember_secrets(["http://10.0.0.1:8001"], SECRET)
        path = os.path.join(wallet.home(), "node-secrets.json")
        for text in (
            "",
            "[]",
            "{",
            '{"http://10.0.0.1:8001": "ab"}',
            '{"http://10.0.0.1:8001": 7}',
        ):
            with open(path, "w") as f:
                f.write(text)
            self.assertIn("cannot be read", self.cli("status", "--node", "http://127.0.0.1:1")[1])

    def test_a_node_elsewhere_without_one_is_warned_of_once(self):
        with (
            patched(wallet, "http_json", side_effect=OSError("away")),
            patched(cli, "http_json", side_effect=OSError("away")),
        ):
            self.assertIn(
                "is on another machine",
                self.cli("status", "--trust-node", "http://10.1.2.3:8001")[0],
            )
            self.assertNotIn(
                "is on another machine",
                self.cli("status", "--trust-node", "http://10.1.2.3:8001")[0],
            )
            self.assertNotIn(
                "is on another machine",
                self.cli("status", "--trust-node", "http://127.0.0.1:8001")[0],
            )
            self.assertIn(
                "goes with one --trust-node", self.cli("status", "--node-secret", self.path)[1]
            )

    def test_what_counts_as_here(self):
        for url, here in (
            ("http://127.0.0.1:1", True),
            ("http://127.9.9.9:1", True),
            ("http://[::1]:1", True),
            ("http://10.0.0.1:1", False),
            ("http://example.org:1", False),
            ("http://127.0.0.1.example.org:1", False),
            ("http://127.1:1", False),
            ("http://localhost:1", True),
        ):
            self.assertEqual(wallet.is_here(wallet.same_url(url)), here, url)


if __name__ == "__main__":
    unittest.main()
