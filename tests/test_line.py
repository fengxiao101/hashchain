"""The closed line: somebody sits between a wallet and its node, or between
two nodes, and hears, changes, cuts, answers and says again what they like."""

import json
import os
import random
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock

from hashchain import line, net, sig, wallet
from hashchain.node import Node
from .helpers import cli, patched
from tests.helpers import fresh_wallet, key
from tests.test_wallet import MINER, PARAMS, mine_on, run

SECRET, OTHER = bytes(range(32)), b"\x07" * 32


class Between:
    """Passes bytes both ways, as `bend(towards the node?, bytes)` says."""

    def __init__(self, to: int):
        self.to, self.bend, self.heard, self.calls = to, lambda out, data: data, [], 0
        self._socket = socket.create_server(("127.0.0.1", 0), backlog=64)
        self.url = f"http://127.0.0.1:{self._socket.getsockname()[1]}"
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                near, _ = self._socket.accept()
            except OSError:
                return
            self.calls += 1
            try:
                far = socket.create_connection(("127.0.0.1", self.to), 10)
            except OSError:
                near.close()
                continue
            threading.Thread(target=self._both, args=(near, far), daemon=True).start()

    def _both(self, near, far):
        with near, far:
            back = threading.Thread(target=self._pass, args=(far, near, False), daemon=True)
            back.start()
            self._pass(near, far, True)
            back.join()

    def _pass(self, a, b, out):
        try:
            while data := a.recv(1 << 16):
                self.heard.append((out, data))
                data = self.bend(out, data)
                if data is None:
                    break
                b.sendall(data)
        except OSError:
            pass
        for s in (a, b):
            try:
                s.shutdown(socket.SHUT_RDWR if s is b else socket.SHUT_RD)
            except OSError:
                pass

    def close(self):
        self._socket.close()


@unittest.skipUnless(line.available(), "no OpenSSL library here")
class Case(unittest.TestCase):
    def setUp(self):
        fresh_wallet()
        self.node = Node(PARAMS, answer_secret=SECRET)
        self.addCleanup(self.node.stop)
        self.between = Between(self.node.start())
        self.addCleanup(self.between.close)
        self.alice = key("alice")
        mine_on(self.node, self.alice.addr, count=5)
        wallet.remember_secrets([self.between.url], SECRET)
        self.addCleanup(net.SECRETS.clear)
        self.addCleanup(net.PEER_SECRETS.clear)
        net.SECRETS = wallet.node_secrets()

    def ask(self, path="/status", method="GET", payload=None, limit=5):
        return net.http_json(method, self.between.url + path, payload, limit=limit)


class WalletTests(Case):
    def test_nobody_on_the_way_reads_what_is_asked_or_paid(self):
        url, address = self.between.url, cli.format_address(MINER)
        out, stop = run("send", self.alice.file, address, 5000, "--trust-node", url, trust=False)
        self.assertIsNone(stop, out)
        self.assertEqual(len(self.node.pool.payments()), 1)
        mine_on(self.node, MINER)
        self.assertIn("5000", run("history", cli.format_address(self.alice.addr), trust=False)[0])
        heard = b"".join(data for _, data in self.between.heard)
        self.assertGreater(len(heard), 10_000)
        for word in (
            b"HTTP",
            b"GET",
            b"POST",
            b"height",
            b"/proof",
            self.alice.addr.hex().encode(),
            MINER.hex().encode(),
            self.alice.addr,
            SECRET,
            SECRET.hex().encode(),
            line.key_of(SECRET, line.WALLET)[1],
        ):
            self.assertNotIn(word, heard)

    def test_whatever_is_done_to_it(self):
        """Either the true answer or none, and never one word in plain."""
        right, rng = self.ask("/headers/from/1"), random.Random(5)
        old = [data for out, data in self.between.heard if not out]
        seen = {"right": 0, "none": 0}
        for _ in range(400):
            how, at, count = rng.randrange(7), rng.randrange(6), [0]

            def bend(out, data):
                count[0] += 1
                if count[0] != at + 1:
                    return data
                i = rng.randrange(len(data))
                # from another time
                return (
                    data[:i] + bytes([data[i] ^ 1 << rng.randrange(8)]) + data[i + 1 :],  # one bit
                    None,
                    data[:i] or None,  # cut
                    data + data,
                    data + os.urandom(20),  # more than was said
                    rng.choice(old),
                    data,
                )[how]

            self.between.bend = bend
            try:
                self.assertEqual(self.ask("/headers/from/1", limit=0.7), right)
                seen["right"] += 1
            except OSError:
                seen["none"] += 1
        self.assertGreater(min(seen.values()), 60, seen)
        self.assertNotIn(b"GET ", b"".join(data for _, data in self.between.heard))
        self.between.bend = lambda out, data: data
        self.assertEqual(self.ask("/headers/from/1"), right)

    def test_who_has_no_secret_or_another(self):
        for held in (None, OTHER):
            false = Node(PARAMS, answer_secret=held)
            self.addCleanup(false.stop)
            self.between.to = false.start()
            sent = []
            with self.assertRaises(net.NoLine):
                net.http_json(
                    "POST", self.between.url + "/tx", {"tx": "00"}, connected=lambda: sent.append(1)
                )
            self.assertEqual(sent, [])  # nothing was given away, and the wallet knows that
            out, stop = run(
                "send",
                self.alice.file,
                cli.format_address(MINER),
                5000,
                "--trust-node",
                self.between.url,
                trust=False,
            )
            self.assertIn("did not prove that it is your node", out + str(stop))
            self.assertEqual(false.pool.payments(), [])

    def test_a_server_with_a_certificate_in_place_of_the_secret(self):
        """What any client takes that asks for TLS and no more. With OpenSSL's
        own server, one that asks for no secret at all."""
        with tempfile.TemporaryDirectory() as folder:
            cert, private = os.path.join(folder, "c.pem"), os.path.join(folder, "k.pem")
            subprocess.run(
                [
                    sig.openssl(),
                    "req",
                    "-x509",
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    "ec_paramgen_curve:P-256",
                    "-nodes",
                    "-subj",
                    "/CN=127.0.0.1",
                    "-keyout",
                    private,
                    "-out",
                    cert,
                ],
                check=True,
                capture_output=True,
            )
            with socket.create_server(("127.0.0.1", 0)) as s:
                port = s.getsockname()[1]
            server = subprocess.Popen(
                [
                    sig.openssl(),
                    "s_server",
                    "-accept",
                    f"127.0.0.1:{port}",
                    "-cert",
                    cert,
                    "-key",
                    private,
                    "-tls1_3",
                    "-www",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL,
            )
            self.addCleanup(server.wait)
            self.addCleanup(server.kill)
            self.between.to = port
            for _ in range(50):
                try:
                    socket.create_connection(("127.0.0.1", port), 1).close()
                    break
                except OSError:
                    time.sleep(0.1)
            # (that server does work, for whoever is content with it)
            plain = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            plain.check_hostname, plain.verify_mode = False, ssl.CERT_NONE
            with plain.wrap_socket(socket.create_connection(("127.0.0.1", port), 5)) as s:
                self.assertEqual(s.version(), "TLSv1.3")
            with self.assertRaises(net.NoLine):
                self.ask()
            # Each of the two locks holds alone.
            real = line._Library.context

            def lax(lib, server, asks):
                ctx = real(lib, server, asks)
                lib.SSL_CTX_set_verify(ctx, 0, None)
                return ctx

            with (
                mock.patch.object(line._Library, "context", lax),
                mock.patch.dict(net._sides, clear=True),
            ):
                with self.assertRaisesRegex(net.NoLine, "did not show that it has the secret"):
                    self.ask()
            with mock.patch.object(line._library(), "SSL_session_reused", lambda ssl: 1):
                with self.assertRaises(net.NoLine):
                    self.ask()

    def test_a_recording_said_again_to_the_node(self):
        self.ask(
            "/tx", "POST", {"tx": self.alice.pay(MINER, 5000, 0, 20000, PARAMS).encode().hex()}
        )
        self.assertEqual(len(self.node.pool.payments()), 1)
        said, asked = [data for out, data in self.between.heard if out], []
        with mock.patch.object(self.node, "handle_post", lambda *args: asked.append(args)):
            for pause in (0, 0.2):
                with socket.create_connection(("127.0.0.1", self.between.to), 5) as s:
                    try:
                        for data in said:
                            s.sendall(data)
                            time.sleep(pause)
                        while s.recv(1 << 16):
                            pass
                    except OSError:
                        pass
        self.assertEqual(asked, [])

    def test_a_machine_that_cannot_says_so_and_asks_nothing(self):
        """However it came about, and if it was only this once."""
        real = sig.openssl_version
        troubles = (
            lambda path: "",
            lambda path: (_ for _ in ()).throw(subprocess.TimeoutExpired("openssl", 10)),
            lambda path: (_ for _ in ()).throw(BlockingIOError(35, "fork")),
            lambda path: "OpenSSL 9.9",
        )
        for trouble in troubles:
            with (
                mock.patch.object(sig, "openssl_version", trouble),
                mock.patch.dict(line._loaded, clear=True),
                mock.patch.dict(net._sides, clear=True),
            ):
                self.assertRaises(net.NoLine, self.ask)
                out, stop = run(
                    "send",
                    self.alice.file,
                    cli.format_address(MINER),
                    5000,
                    "--trust-node",
                    self.between.url,
                    trust=False,
                )
                self.assertIn("nothing was asked", out + str(stop))
                # (it is over: that must not be remembered)
                with mock.patch.object(sig, "openssl_version", real):
                    self.assertEqual(line.available(), trouble is not troubles[-1])
        self.assertEqual(self.node.pool.payments(), [])
        self.assertNotIn(b"HTTP", b"".join(data for _, data in self.between.heard))
        self.assertEqual((sig.openssl_version, self.ask()[0]), (real, 200))

    def test_what_a_user_may_allow_where_it_cannot(self):
        with (
            mock.patch.object(line, "_library", side_effect=line.LineError("none")),
            mock.patch.dict(net._sides, clear=True),
            mock.patch.object(net, "OPEN_LINE", True),
        ):
            self.assertEqual(self.ask()[0], 200)
        self.assertIn(
            net.PROOF.encode(), b"".join(data for out, data in self.between.heard if not out)
        )

    def test_plain_ones_are_served_as_before(self):
        net.SECRETS = {}
        self.assertEqual(self.ask()[0], 200)
        without = Node(PARAMS)
        self.addCleanup(without.stop)
        with socket.create_connection(("127.0.0.1", without.start()), 5) as s:
            s.sendall(bytes([line.HELLO]) * 50)
            try:
                self.assertEqual(s.recv(100), b"")
            except ConnectionError:
                pass

    def named(self, use, known):
        net.SECRETS = {}
        net.PEER_SECRETS.clear()
        net._proven.clear()
        getattr(net, use)[net.name_of(known)] = SECRET

    def test_however_the_node_is_named(self):
        """By another spelling at once; by its address too, once it has shown its secret there."""
        port, real = self.between.url.rsplit(":", 1)[1], socket.getaddrinfo
        self.addCleanup(net._proven.clear)

        def look_up(host, *rest, **more):
            return real(
                "127.0.0.1" if host.lower().rstrip(".") == "bobs-mac.local" else host, *rest, **more
            )

        names = {
            "127.0.0.1": ("127.0.0.1", "localhost", "LOCALHOST"),
            "Bobs-Mac.local": ("bobs-mac.local", "BOBS-MAC.LOCAL", "bobs-mac.local."),
        }
        with mock.patch.object(socket, "getaddrinfo", look_up):
            for known, same in names.items():
                for met in same:
                    # (this node has it for its wallet: so it fails, and never in plain)
                    self.named("PEER_SECRETS", f"{known}:{port}")
                    self.assertRaises(
                        net.NoLine, net.http_json, "GET", f"http://{met}:{port}/status"
                    )
                    self.named("SECRETS", f"{known}:{port}")
                    self.assertEqual(net.http_json("GET", f"http://{met}:{port}/status")[0], 200)
                for met in (*names["127.0.0.1"], *names["Bobs-Mac.local"], "[::ffff:127.0.0.1]"):
                    self.assertEqual(net.http_json("GET", f"http://{met}:{port}/status")[0], 200)
        self.assertNotIn(b"HTTP", b"".join(data for _, data in self.between.heard))
        self.assertGreater(self.between.calls, 20)

    def test_who_answers_for_a_name_cannot_make_others_pass_for_it(self):
        """The name of a friend may lead anywhere. That says nothing about whoever is there."""
        port, real, asked = self.between.url.rsplit(":", 1)[1], socket.getaddrinfo, []
        self.addCleanup(net._proven.clear)

        def look_up(host, *rest, **more):
            asked.append(host)
            return real("127.0.0.1" if host == "friend.example" else host, *rest, **more)

        self.named("PEER_SECRETS", f"friend.example:{port}")
        with mock.patch.object(socket, "getaddrinfo", look_up):
            for _ in range(2):
                self.assertRaises(
                    net.NoLine, net.http_json, "GET", f"http://friend.example:{port}/status"
                )
                # another neighbour, as before
                self.assertEqual(net.http_json("GET", self.between.url + "/status")[0], 200)
        # (and nobody looks a name up but to go there)
        self.assertEqual(asked.count("friend.example"), 2)

    def test_the_place_of_a_name(self):
        self.addCleanup(net._proven.clear)
        net._proven.clear()
        for place in (("10.0.0.1", 1), ("::1", 1, 0, 0), ("::ffff:10.0.0.2", 1, 0, 0)):
            net._proved("a", place)
        # (10.0.0.1 may be anybody by now)
        self.assertEqual(net._proven, {("::1", 1, 0): "a", ("10.0.0.2", 1, 0): "a"})
        net._proved("b", ("fe80::1%en0", 1, 0, 4))
        self.assertNotIn(net._plain(("fe80::1%en1", 1, 0, 5)), net._proven)
        self.assertIn(net._plain(("fe80::1%en0", 1, 0, 4)), net._proven)

    def test_the_wallet_says_when_it_asks_in_plain_beside_a_hidden_node(self):
        with (
            patched(wallet, "own_nodes", lambda *_: ["http://bobs-mac.local:1"]),
            patched(wallet, "node_secrets", lambda: {"http://bobs-mac.local:1": SECRET}),
        ):
            self.assertIn(
                "may be asked in plain", run("status", "--node", self.between.url, trust=False)[0]
            )
        with (
            patched(wallet, "own_nodes", lambda *_: ["http://bobs-mac.local:1"]),
            patched(
                wallet,
                "node_secrets",
                lambda: {"http://bobs-mac.local:1": SECRET, self.between.url: SECRET},
            ),
        ):
            # (it has a secret itself)
            self.assertNotIn("in plain", run("status", "--node", self.between.url, trust=False)[0])

    def test_a_node_taken_back_for_one_network_keeps_its_secret_for_the_other(self):
        url = self.between.url
        run("status", "--trust-node", url, trust=False)
        base = ["--network", "mistyped", "--bits", "4", "--memory", "0"]
        run("status", "--trust-node", url, base=base, trust=False)
        self.assertIn(
            "is kept", run("status", "--forget-node", url, "--node", url, base=base, trust=False)[0]
        )
        self.assertEqual(wallet.node_secrets(), {url: SECRET})
        run("status", "--forget-node", url, "--node", url, trust=False)
        self.assertEqual(wallet.node_secrets(), {})

    def test_ctrl_c_while_openssl_asks(self):
        side = line.Side(False, lambda: (_ for _ in ()).throw(KeyboardInterrupt))
        a = side.line()
        self.assertRaises(KeyboardInterrupt, a.greet)
        a.close()


class NoneOfOurs(set):
    def __contains__(self, _):
        return False


class NodeTests(Case):
    def test_a_line_led_back_to_oneself(self):
        """Whoever is on the line cannot answer for a friend, but can let a
        node hear itself: all of it, or all but the first question of each
        round. It must know then that nobody was there."""
        # (none in `peers`: no rounds but these)
        node = Node(PARAMS, peer_secrets={self.between.url: OTHER})
        self.addCleanup(node.stop)
        net.SECRETS = {}
        self.between.to = node.start()
        for what in ("/status", "/headers/from/1", "/peers"):
            with self.assertRaises(net.NoLine):
                net.http_json("GET", self.between.url + what)
        self.assertGreater(len(self.between.heard), 5)  # it did speak to itself
        self.assertEqual(line._ours, set())  # and nothing is left of it
        node._sync_round(self.between.url)
        self.assertFalse(node._heard)
        with mock.patch.object(line, "_ours", NoneOfOurs()):  # (what it is that prevents it)
            self.assertEqual(net.http_json("GET", self.between.url + "/status")[0], 200)

    def test_much_that_says_nothing(self):
        """From somebody who has the secret: OpenSSL takes any number of requests for new keys, and
        answers each."""
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        client, ended = line.Side(False, lambda: [(SECRET, line.WALLET)]), []

        def serve():
            try:
                line.Closed(b, line.Side(True, lambda: [(SECRET, line.WALLET)])).makefile().read(1)
            except line.LineError as error:
                ended.append(str(error))
            b.close()

        t = threading.Thread(target=serve)
        t.start()
        closed, lib = line.Closed(a, client), line._library()
        update = lib.ssl.SSL_key_update
        update.argtypes = [line.c_void_p, line.c_int]
        a.settimeout(5)
        sent = 0
        try:
            for _ in range(200_000):
                update(closed._line._ssl, 1)
                lib.SSL_do_handshake(closed._line._ssl)
                data = closed._line.take()
                a.sendall(data)
                sent += len(data)
                a.setblocking(False)
                try:
                    while a.recv(1 << 16):
                        pass
                except BlockingIOError:
                    pass
                a.settimeout(5)
        except OSError:
            pass
        a.close()
        t.join(20)
        self.assertEqual(ended, ["much came, and nothing was said"])
        self.assertLess(sent, 4 * line.MOST_IDLE)

    def test_the_command(self):
        with tempfile.TemporaryDirectory() as folder:
            files = [os.path.join(folder, x) for x in "ab"]
            for path in files:
                run("node-secret", path)
            made, port = [], self.between.url.rsplit(":", 1)[1]

            def start(node, *rest):
                made.append(node)
                raise SystemExit("started")

            with mock.patch.object(Node, "start", start):
                for argv in (
                    ("--answer-secret", files[0], "--peer-secret", "http://10.0.0.1:1", files[0]),
                    (
                        "--peer-secret",
                        "http://10.0.0.2:1",
                        files[0],
                        "--peer-secret",
                        "http://10.0.0.1:1",
                        files[0],
                    ),
                ):
                    self.assertIn("a file of its own", run("node", *argv)[1])
                self.assertIn(
                    "twice",
                    run(
                        "node",
                        "--peer-secret",
                        "http://A:1",
                        files[0],
                        "--peer-secret",
                        "http://a:1",
                        files[1],
                    )[1],
                )
                run(
                    "node",
                    "--peer",
                    f"http://LocalHost:{port}",
                    "--peer",
                    "http://10.0.0.1",
                    "--peer",
                    "http://10.0.0.2/node1/",
                    "--peer-secret",
                    f"localhost:{port}",
                    files[1],
                )
        self.assertEqual(
            made[0].peers, [self.between.url, "http://10.0.0.1:80", "http://10.0.0.2:80/node1"]
        )
        self.assertEqual(list(made[0]._peer_secrets), [self.between.url])

    def test_each_by_its_own_secret(self):
        never = mock.patch.object(line, "_ours", NoneOfOurs())  # (both ends are in this program)
        never.start()
        self.addCleanup(never.stop)
        node = Node(PARAMS, answer_secret=OTHER, peer_secrets={"http://10.0.0.1:1": SECRET})
        self.addCleanup(node.stop)
        url = f"http://127.0.0.1:{node.start()}"
        # (nor one for another use)
        for held, use, good in (
            (OTHER, "SECRETS", True),
            (SECRET, "PEER_SECRETS", True),
            (b"\x08" * 32, "SECRETS", False),
            (OTHER, "PEER_SECRETS", False),
            (SECRET, "SECRETS", False),
        ):
            net.SECRETS = {}
            net.PEER_SECRETS.clear()
            getattr(net, use)[url] = held
            if good:
                self.assertEqual(net.http_json("GET", url + "/status")[0], 200)
            else:
                self.assertRaises(net.NoLine, net.http_json, "GET", url + "/status")

    def test_friends(self):
        """Two nodes that share a secret, and somebody between who shares it with none."""
        self.node = Node(PARAMS, peer_secrets={"http://10.0.0.9:1": SECRET})
        self.addCleanup(self.node.stop)
        mine_on(self.node, self.alice.addr, count=5)
        self.between.to = self.node.start()
        # (two nodes in one program: only here)
        never = mock.patch.object(line, "_ours", NoneOfOurs())
        never.start()
        self.addCleanup(never.stop)
        b = Node(PARAMS, peers=[self.between.url], peer_secrets={self.between.url: SECRET})
        self.addCleanup(b.stop)
        net.SECRETS = {}
        b.start()
        end = time.time() + 20
        while b.chain.tip != self.node.chain.tip and time.time() < end:
            time.sleep(0.1)
        self.assertEqual(b.chain.tip, self.node.chain.tip)
        heard = b"".join(data for _, data in self.between.heard)
        self.assertGreater(len(heard), 5000)
        self.assertNotIn(b"HTTP", heard)
        false = Node(PARAMS)  # somebody else's node in its place, with more work
        self.addCleanup(false.stop)
        mine_on(false, MINER, count=9)
        self.between.to = false.start()
        b._sync_round(self.between.url)
        self.assertEqual(b.chain.tip, self.node.chain.tip)

    def test_its_place_is_safe_while_the_node_works(self):
        """When all places are taken, whoever keeps the node waiting goes, and not whoever waits for
        the node."""
        seen, real = [], self.node.handle_get

        def look(path):
            seen.extend(place.waits_since for place in self.node._server._places.values())
            return real(path)

        with mock.patch.object(self.node, "handle_get", look):
            self.ask()
        self.assertEqual(seen, [None])

    def test_whoever_begins_and_says_no_more(self):
        """A handshake begun holds a place no longer than a request begun."""
        with (
            mock.patch.object(net, "HTTP_TIMEOUT", 1),
            mock.patch.object(net, "REQUEST_DEADLINE", 2),
        ):
            idle = [socket.create_connection(("127.0.0.1", self.between.to), 5) for _ in range(6)]
            hello = line.Side(False, lambda: [(SECRET, line.WALLET)]).line()
            hello.greet()
            first = hello.take()
            for i, s in enumerate(idle):
                s.sendall((b"\x16", first[:200], first)[i % 3])
            self.assertEqual(self.ask()[0], 200)
            end = time.time() + 8
            while self.node._server._places and time.time() < end:
                time.sleep(0.1)
            self.assertEqual(self.node._server._places, {})
            for s in idle:
                s.close()

    def test_junk(self):
        """It is C that reads this. 4,000 bent greetings, and it still answers."""
        rng, side = random.Random(3), line.Side(
            True, lambda: [(OTHER, line.WALLET), (SECRET, line.WALLET)]
        )
        client = line.Side(False, lambda: [(SECRET, line.WALLET)])
        for i in range(4000):
            a, b = client.line(), side.line()
            try:
                for _ in range(4):
                    a.greet()
                    data = bytearray(a.take())
                    for _ in range(rng.choice((0, 0, 1, 1, 3, 40)) if data else 0):
                        data[rng.randrange(len(data))] = rng.randrange(256)
                    if data and rng.random() < 0.2:
                        data = data[: rng.randrange(len(data))] + os.urandom(rng.randrange(3000))
                    b.feed(bytes(data))
                    b.greet()
                    a.feed(b.take())
            except line.LineError:
                pass
            finally:
                a.close()
                b.close()
                a.close()
        for use in (
            lambda: a.read(),
            lambda: a.write(b"x"),
            lambda: a.take(),
            lambda: a.greet(),
            lambda: a.feed(b"x"),
        ):
            # (one that was given back is an error, not a crash)
            self.assertRaises(line.LineError, use)
        self.assertEqual(self.ask()[0], 200)


class LineTests(unittest.TestCase):
    def test_keys(self):
        """Another secret, another name and key; and neither is what proves answers."""
        name, k = line.key_of(SECRET, line.WALLET)
        self.assertEqual((len(name), len(k)), (32, 32))
        self.assertNotIn(k, (SECRET, bytes.fromhex(name.decode()) * 2))
        for other in (line.key_of(OTHER, line.WALLET), line.key_of(SECRET, line.FRIEND)):
            self.assertNotIn(other[0], name)
            self.assertNotEqual(other[1], k)

    @unittest.skipUnless(line.available(), "no OpenSSL library here")
    def test_nothing_is_said_before_both_are_proven(self):
        a = line.Side(False, lambda: [(SECRET, line.WALLET)]).line()
        self.assertRaises(line.LineError, a.write, b"secret")
        self.assertRaises(line.LineError, a.read)
        a.greet()
        self.assertRaises(line.LineError, a.write, b"secret")
        a.close()

    def test_a_peer_secret_without_a_library_starts_nothing(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "s")
            self.assertIsNone(run("node-secret", path)[1])
            with (
                mock.patch.object(line, "available", lambda: False),
                mock.patch.object(Node, "start", side_effect=SystemExit("started")),
            ):
                self.assertIn(
                    "Nothing was started",
                    run("node", "--peer-secret", "http://127.0.0.1:1", path)[1],
                )
                self.assertEqual(run("node", "--answer-secret", path)[1], "started")


if __name__ == "__main__":
    unittest.main()
