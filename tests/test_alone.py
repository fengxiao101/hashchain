"""Stage 27: a node that follows nobody says so, a network's name cannot be
guessed, and a few slow strangers do not take all of a node's places."""

import contextlib
import io
import itertools
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from dataclasses import replace
from unittest import mock

from hashchain import net, wallet
from hashchain import node as node_module
from hashchain.chain import Params
from hashchain.node import Node
from .helpers import cli, patched
from tests.helpers import fresh_wallet
from tests.test_wallet import MINER, mine_on

P = Params(name="alone", difficulty_bits=4)


class Alone(unittest.TestCase):
    def setUp(self):
        fresh_wallet()
        self.now = 0.0
        clock = mock.patch.object(node_module, "stopwatch", lambda: self.now)
        clock.start()
        self.addCleanup(clock.stop)
        wallet._told.clear()

    def node(self, params=P, peers=()):
        n = Node(params, peers=list(peers))
        self.addCleanup(n.stop)
        # (looked at here when the test says so)
        with mock.patch.object(n, "_sync_loop", lambda peer: None):
            n.url = f"http://127.0.0.1:{n.start()}"
        return n

    def test_two_with_other_rules_or_options_say_so(self):
        """Each mined on by itself, and neither said a word."""
        for other in (
            replace(P, memory_mb=1),
            replace(P, max_new=3),
            replace(P, difficulty_bits=5),
            replace(P, name="b"),
        ):
            with self.subTest(other=other):
                a = self.node()
                b = self.node(other, [a.url])
                self.assertIsNone(b.troubles()["peer_error"])
                b.sync_once()
                said = b.handle_get("/status")[1]
                self.assertIs(said["alone"], True)
                self.assertIn(
                    f"{a.url}, named with --peer, is of another network", said["peer_error"]
                )
                self.assertIn("this node is alone", said["peer_error"])

    def test_one_of_two_is_of_another_network(self):
        a, b = self.node(), self.node(replace(P, name="b"))
        c = self.node(P, [a.url, b.url])
        c.sync_once()
        self.assertFalse(c.alone())
        self.assertIn(b.url, c.troubles()["peer_error"])
        self.assertNotIn(a.url, c.troubles()["peer_error"])
        self.assertNotIn("alone", c.troubles()["peer_error"])
        c._others.clear()  # it was started anew, as it should be
        c.peers.remove(b.url)
        self.assertIsNone(c.troubles()["peer_error"])

    def test_nobody_answers(self):
        a = self.node()
        b = self.node(P, [a.url])
        b.sync_once()
        self.assertIsNone(b.troubles()["peer_error"])
        a.stop()
        for passed, alone in ((node_module.SYNC_PAUSE_MAX, False), (100, True)):
            self.now += passed
            b.sync_once()
            self.assertIs(b.alone(), alone)
        self.assertIn("for some minutes", b.troubles()["peer_error"])

    def test_nobody_ever_answered(self):
        b = self.node(P, ["http://127.0.0.1:9"])
        b.sync_once()
        self.assertFalse(b.alone())  # not known yet
        self.now += node_module.HEARD_SECONDS + 1
        self.assertIn("since the start", b.troubles()["peer_error"])

    def test_the_first_of_a_network_is_not_told_so(self):
        a = self.node()
        self.now += 10**6
        self.assertIsNone(a.troubles()["peer_error"])

    def test_the_wallet_says_it_where_it_speaks_of_money(self):
        a = self.node(replace(P, name="b"))
        b = self.node(P, [a.url])
        mine_on(b, MINER, count=8)
        b.sync_once()
        argv = [
            "hashchain",
            "--network",
            "alone",
            "--bits",
            "4",
            "--memory",
            "0",
            "verify-balance",
            cli.format_address(MINER),
            "--trust-node",
            b.url,
            "--allow-stale",
        ]
        for alone in (True, False):
            wallet._told.clear()
            b.peers = [a.url] if alone else []
            out = io.StringIO()
            with (
                patched(cli, "_params", lambda args: P),
                mock.patch.object(sys, "argv", argv),
                contextlib.redirect_stdout(out),
            ):
                cli.main()
            self.assertIn("balance:", out.getvalue())
            self.assertEqual(out.getvalue().count("your own node is alone"), int(alone))

    def test_a_folder_of_an_earlier_version(self):
        """It was said to check the options, and none of them could help."""
        new = cli.cli_params("hashchain-dev", None, 10, memory=cli.MEMORY)
        # What the version of December 27, 2026 called this network and wrote into its folders, with
        # nothing asked for:
        was = bytes.fromhex("5992938d6eab64a6f503a91af569f398735eed0b28ae07883c3943a852cd2e9c")
        # (and with --bits 12)
        for old in (was, replace(new, memory_mb=0, max_new=0, rules=3)._id(4)):
            with tempfile.TemporaryDirectory() as folder:
                with mock.patch.object(Params, "chain_id", old):
                    Node(new, folder).stop()
                with open(os.path.join(folder, "blocks.dat"), "rb") as file:
                    before = file.read()
                with self.assertRaisesRegex(RuntimeError, "made by an earlier version"):
                    Node(new, folder)
                with self.assertRaisesRegex(RuntimeError, "belongs to a different network"):
                    Node(replace(new, name="other"), folder)
                with open(os.path.join(folder, "blocks.dat"), "rb") as file:
                    self.assertEqual(file.read(), before)


class Names(unittest.TestCase):
    """A chain begins at its name. Shown by a review: with a name out of the
    guide, a thousand blocks made days before undid the first payments."""

    def said(self, *argv):
        said = []
        with (
            mock.patch.object(sys, "argv", ["hashchain", *argv]),
            mock.patch("builtins.print", lambda *a, **k: said.append(a[0])),
            mock.patch.object(Node, "start", lambda *a: 1),
            mock.patch.object(cli.Told, "wait", lambda *a: True),
            mock.patch.object(cli.signal, "signal"),
        ):
            cli.main()
        return "\n".join(said)

    def test_a_name_that_nobody_can_have_known(self):
        names = {self.said("network-new", "shop").split("\n")[0] for _ in range(20)}
        self.assertEqual(len(names), 20)
        for name in names:
            self.assertRegex(name, r"\Ashop-[0-9a-f]{16}\Z")
            for reach in (("--host", "0.0.0.0"), ("--peer", "http://192.0.2.1:1"), ("--discover",)):
                self.assertNotIn("can be guessed", self.said("--network", name, "node", *reach))

    def test_one_that_can_be_guessed_is_named_if_others_can_reach_it(self):
        for name in (
            "mine",
            "hashchain-dev",
            "shop-2026",
            "shop-5F0C1D9A77E2B346",
            "5f0c1d9a77e2b346",
        ):
            self.assertIn(
                "can be guessed",
                self.said("--network", name, "node", "--peer", "http://192.0.2.1:1"),
                name,
            )
            self.assertNotIn(
                "can be guessed",
                self.said("--network", name, "node", "--peer", "http://127.0.0.1:1"),
            )


class Lane(unittest.TestCase):
    """The way round the first draft of `Room`: whoever had sent junk waited
    for a turn inside the node, four seconds each time, and kept a place
    meanwhile that nobody could take away."""

    def test_few_wait_at_once(self):
        lane = net.Turns()
        self.assertTrue(lane.enter("first", 1))
        out, threads = [], []

        def wait(name):
            begun = time.monotonic()
            out.append((name, lane.enter(name, 20), time.monotonic() - begun))

        for i in range(72):
            threads.append(threading.Thread(target=wait, args=(f"10.0.0.{i % 6}",), daemon=True))
            threads[-1].start()
        time.sleep(0.5)
        self.assertEqual(sum(map(len, lane._waiting.values())), net.LANE_MOST)
        self.assertEqual(len(out), 72 - net.LANE_MOST)
        self.assertFalse(any(let_in or seconds > 1 for _, let_in, seconds in out))
        # Somebody else is let in among them, and has a turn before their second.
        threads.append(threading.Thread(target=wait, args=("honest",), daemon=True))
        threads[-1].start()
        time.sleep(0.2)
        self.assertIn("honest", lane._waiting)
        for _ in range(net.LANE_MOST + 1):
            lane.leave()
            time.sleep(0.02)
        for thread in threads:
            thread.join(5)
        order = [name for name, let_in, _ in out if let_in]
        self.assertEqual(len(order), net.LANE_MOST)
        self.assertLess(order.index("honest"), 7)
        self.assertEqual((lane._taken, len(lane._waiting)), (False, 0))

    def test_a_second_of_one_name_pushes_out_nobody(self):
        lane = net.Turns()
        lane.enter("first", 1)
        for i in range(net.LANE_MOST):
            threading.Thread(target=lane.enter, args=(str(i), 20), daemon=True).start()
        while sum(map(len, lane._waiting.values())) < net.LANE_MOST:
            time.sleep(0.01)
        before = set(lane._waiting)
        self.assertFalse(lane.enter("3", 0.1))
        self.assertEqual(set(lane._waiting), before)
        for _ in range(net.LANE_MOST + 1):
            lane.leave()


class Room(unittest.TestCase):
    """Six machines that say one byte every few seconds held all 64 places of
    a node, for as long as they liked. (An earlier test had only one.)"""

    def setUp(self):
        self.calls, self.taken = [], {}
        self.server = net.make_server(
            "127.0.0.1", 0, lambda path: self.answer(path), lambda *a: (200, {})
        )
        real, self.address = self.server.get_request, "10.9.9.9"

        def get_request():
            sock, (_, port) = real()
            self.taken[port] = sock
            return sock, (self.address, port)

        self.server.get_request = get_request
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.open = []
        self.addCleanup(lambda: [s.close() for s in self.open])

    def answer(self, path):
        self.calls.append(path)
        if path == "/work":
            self.busy.release()
            self.go.wait(20)
        return 200, {"path": path}

    def connect(self, address, say=b"GET /x HTTP/1.1\r\nX: "):
        count, self.address = len(self.open), address
        self.open.append(socket.create_connection(self.server.server_address, timeout=5))
        self.open[-1].sendall(say)
        port = self.open[-1].getsockname()[1]
        for _ in range(500):
            if port in self.taken and id(self.taken[port]) in self.server._places:
                return True
            with contextlib.suppress(OSError):
                self.open[-1].setblocking(False)
                try:
                    if self.open[-1].recv(20).startswith(b"HTTP/1.1 503"):
                        return False
                finally:
                    self.open[-1].settimeout(5)
            time.sleep(0.002)
        self.fail(f"neither in nor turned away: {count}")

    def ask(self, address="10.9.9.9", path="/status"):
        self.address = address
        with urllib.request.urlopen(
            f"http://127.0.0.1:{self.server.server_address[1]}{path}", timeout=5
        ) as reply:
            return reply.status

    def test_an_honest_request_is_always_heard(self):
        for i in range(net.MAX_CONNECTIONS + 20):
            self.connect(f"10.0.0.{i % 7}")
        self.assertEqual(len(self.server._places), net.MAX_CONNECTIONS)
        for i in range(30):
            self.assertEqual(self.ask(), 200)
            self.connect(f"10.0.0.{i % 7}")  # they come back at once
        self.assertLessEqual(len(self.server._places), net.MAX_CONNECTIONS)

    def test_also_from_as_many_machines_as_there_are_places(self):
        for i in range(net.MAX_CONNECTIONS):
            self.connect(f"10.0.{i}.1")
        self.assertEqual(self.ask("10.0.99.1"), 200)

    def test_those_with_many_do_not_push_out_those_with_one(self):
        """Not even one that has been waiting for longer: a slow line."""
        self.connect("10.1.1.1")
        slow = next(iter(self.server._places.values()))
        for i in range(200):
            self.connect(f"10.0.0.{i % 7}")
        self.assertIn(slow, self.server._places.values())
        self.open[0].sendall(b"y\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        self.assertIn(b"200 OK", self.open[0].recv(100))

    def test_who_goes_first(self):
        """The one that has kept us waiting longest, of those with the most."""
        for i in range(net.MAX_CONNECTIONS - 3):
            self.connect(f"10.0.{i}.1")
        many = []
        for _ in range(3):
            self.connect("10.9.9.1")
            many.append(self.taken[self.open[-1].getsockname()[1]])
        there = lambda sock: id(sock) in self.server._places
        self.connect("10.8.8.1")
        self.assertEqual([there(s) for s in many], [False, True, True])
        self.connect("10.8.8.2")
        self.assertEqual([there(s) for s in many], [False, False, True])
        self.connect("10.8.8.3")  # now all have one: the oldest of all goes
        self.assertTrue(there(many[2]))
        self.assertEqual(
            [there(self.taken[s.getsockname()[1]]) for s in self.open[:2]], [False, True]
        )

    def test_one_with_work_going_on_does_not_push_out_those_with_less(self):
        self.busy, self.go = threading.Semaphore(0), threading.Event()
        self.addCleanup(self.go.set)
        for i in range(net.MAX_CONNECTIONS - 3):
            self.connect(f"10.0.{i}.1")
        for _ in range(3):
            self.connect(
                "10.9.9.1", b"GET /work HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
            )
            self.assertTrue(self.busy.acquire(timeout=5))
        self.assertFalse(self.connect("10.9.9.1"))
        self.assertTrue(self.connect("10.8.8.1"))

    def test_one_that_begins_to_work_while_it_is_looked_at(self):
        class Fickle(net._Place):
            made = itertools.count()

            def __init__(self, *args):
                self.asked, self.steady = 0, next(self.made) % 2
                super().__init__(*args)

            @property
            def waits_since(self):
                self.asked += 1
                return 1.0 if self.steady or self.asked < 2 else None

            @waits_since.setter
            def waits_since(self, value):
                pass

        with mock.patch.object(net, "_Place", Fickle):
            for i in range(net.MAX_CONNECTIONS):
                self.connect(f"10.0.{i}.1")
        self.assertTrue(self.connect("10.8.8.1"))

    def test_work_that_was_begun_is_finished(self):
        self.busy, self.go = threading.Semaphore(0), threading.Event()
        self.addCleanup(self.go.set)
        ask = b"GET /work HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
        for i in range(net.MAX_CONNECTIONS):
            self.assertTrue(self.connect(f"10.0.0.{i % 7}", ask))
            self.assertTrue(self.busy.acquire(timeout=5))
        self.assertFalse(self.connect("10.9.9.9", ask))  # nobody is keeping us waiting: no room
        self.go.set()
        for sock in self.open[:-1]:
            self.assertIn(b"200 OK", sock.recv(100))
        for _ in range(500):
            if not self.server._places:
                break
            time.sleep(0.01)
        self.assertFalse(self.server._places)

    def test_one_address_still_has_its_limit(self):
        for i in range(net.MAX_PER_ADDRESS):
            self.assertTrue(self.connect("10.0.0.1"))
        self.assertFalse(self.connect("10.0.0.1"))


if __name__ == "__main__":
    unittest.main()
