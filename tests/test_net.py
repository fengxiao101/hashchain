"""The network module, the file module, and the node's costs: gaps N7 to
N12 of docs/stage9-plan.md, each replayed."""

import errno
import fcntl
import http.client
import os
import socket
import tempfile
import threading
import time
import unittest
from unittest import mock

from hashchain import files, net
from hashchain.chain import Invalid
from hashchain.node import Node, http_json
from tests.helpers import PARAMS, Clock, extend, key
from tests.test_review import raw_server

MINER = bytes([7]) * 32
OK = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"


def wait_for(what, seconds=8.0) -> bool:
    end = time.time() + seconds
    while time.time() < end:
        if what():
            return True
        time.sleep(0.02)
    return False


class WebPages(unittest.TestCase):
    """N11: a page the owner happens to visit could post to their node."""

    def test_requests_from_web_pages_are_not_served(self):
        n = Node(PARAMS, clock=Clock())
        self.addCleanup(n.stop)
        port, served = n.start(), []
        n.handle_get = lambda path: (served.append(path), (200, {}))[1]
        n.handle_post = lambda path, obj, source=None: (served.append(path), (200, {}))[1]
        for headers in ({"Origin": "https://evil.example"}, {"Origin": "null"},
                        {"Sec-Fetch-Site": "cross-site"}):
            for method in ("GET", "POST"):
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                c.request(method, "/tx", body="{}" if method == "POST" else None, headers=headers)
                self.assertEqual(c.getresponse().status, 403)
                c.close()
        self.assertEqual(served, [])
        self.assertEqual(http_json("GET", f"http://127.0.0.1:{port}/status")[0], 200)


class Outboxes(unittest.TestCase):
    """N8: a thread per message parked one for every payment, without limit,
    for as long as one peer stalled; and messages overtook each other."""

    def serve(self, respond):
        server, url = raw_server(respond)
        self.addCleanup(lambda: (server.shutdown(), server.server_close()))
        return url

    def test_a_stalled_peer_costs_one_thread_and_a_bounded_queue(self):
        release = threading.Event()
        self.addCleanup(release.set)
        box = net.Outbox(self.serve(lambda c, _: release.wait(20)))
        box.put("/tx", {})
        time.sleep(0.3)
        before = threading.active_count()
        for i in range(3 * net.OUTBOX_PAYMENTS):
            box.put("/tx", {"tx": str(i)})
        for i in range(50):
            box.put("/block", {"block": str(i)})
        self.assertLessEqual(threading.active_count(), before + 1)
        self.assertLessEqual(box.waiting(), net.OUTBOX_PAYMENTS + net.OUTBOX_BLOCKS + 1)   # and one being sent
        box.close()
        self.assertLessEqual(box.waiting(), 1)

    def test_everything_arrives_in_order_blocks_first(self):
        got, gate = [], threading.Event()

        def respond(connection, request):
            while request.count(b"\r\n\r\n") < 1 or not request.endswith(b"}"):
                request += connection.recv(65536)
            got.append(request.split(b"\r\n\r\n", 1)[1])
            gate.wait(5)
            connection.sendall(OK)

        box = net.Outbox(self.serve(respond))
        for i in range(30):
            box.put("/tx", {"n": i})
        self.assertTrue(wait_for(lambda: got))
        box.put("/block", {"n": "block"})
        gate.set()
        self.assertTrue(wait_for(lambda: len(got) == 31))
        self.assertEqual(got[0], b'{"n": 0}')
        self.assertEqual(got[1], b'{"n": "block"}')
        self.assertEqual(got[2:], [b'{"n": %d}' % i for i in range(1, 30)])

    def test_no_message_is_lost_when_the_thread_is_just_ending(self):
        got = []

        def respond(connection, _):
            got.append(1)
            connection.sendall(OK)

        box = net.Outbox(self.serve(respond))
        with mock.patch.object(net, "OUTBOX_IDLE", 0.01):
            for i in range(60):
                box.put("/tx", {})
                time.sleep(0.009 + (i % 5) * 0.001)         # right around the moment it gives up
            self.assertTrue(wait_for(lambda: len(got) == 60), len(got))


class CostsThatMustNotGrow(unittest.TestCase):
    """N7: at a year's height one /status held the lock for 219 ms and each
    new block for 507 ms."""

    def test_status_and_new_blocks_never_walk_the_chain(self):
        class Long(list):
            """A best chain that notices being read from end to end."""
            def __iter__(self):
                raise AssertionError("walked the whole chain")

        n = Node(PARAMS, clock=Clock())
        self.addCleanup(n.stop)
        for _ in range(5):
            extend(n.chain, MINER)
        n.chain.main = Long(n.chain.main)
        self.assertEqual(n.handle_get("/status")[1]["height"], 5)
        from hashchain.chain import mine
        n.submit_block(mine(n.chain.build_block(MINER), 0, 10**7), relay=False)
        for path in ("/fees", f"/account/{MINER.hex()}", "/headers/from/3", "/block/height/2",
                     f"/proof/account/{MINER.hex()}/{n.chain.tip.hex()}"):
            self.assertEqual(n.handle_get(path)[0], 200, path)


class Replacements(unittest.TestCase):
    """N12: each new version of a payment costs every node a signature check
    and a relay, and one unit more bought it."""

    def test_each_version_must_pay_for_its_own_journey(self):
        alice = key("alice")
        n = Node(PARAMS, clock=Clock())
        self.addCleanup(n.stop)
        extend(n.chain, alice.addr)
        n.pool.fee_rate = 100
        least = n.pool.least_fee(len(alice.pay(MINER, 5, 0).encode()))
        n.submit_tx(alice.pay(MINER, 5, 0, fee=least))
        for more in (0, 1, least - 1):
            with self.assertRaisesRegex(Invalid, "already"):
                n.submit_tx(alice.pay(MINER, 5, 0, fee=least + more))
        n.submit_tx(alice.pay(MINER, 5, 0, fee=2 * least))
        self.assertEqual([t.fee for t in n.pool.payments()], [2 * least])

    def test_a_replacement_the_followers_cannot_afford_drops_them(self):
        alice = key("alice")
        n = Node(PARAMS, clock=Clock())
        self.addCleanup(n.stop)
        extend(n.chain, alice.addr)
        third = PARAMS.reward // 3
        for i in range(3):
            n.submit_tx(alice.pay(MINER, third - 10, i, fee=1))
        n.submit_tx(alice.pay(MINER, third - 10, 0, fee=third))
        self.assertEqual(sorted(k[1] for k in n.pool.keys()), [0, 1])
        n.pool.check(n.chain.state(), n.chain.height + 1)

    def test_what_a_place_costs(self):
        alice, bob = key("alice"), key("bob")
        n = Node(PARAMS, clock=Clock())
        self.addCleanup(n.stop)
        for k in (alice, bob):
            extend(n.chain, k.addr)
        n.pool.fee_rate = 10
        self.assertEqual(n.handle_get("/fees")[1], {"least": 10, "now": 10})
        n.submit_tx(alice.pay(MINER, 5, 0, fee=800))
        n.submit_tx(bob.pay(MINER, 5, 0, fee=8000))
        self.assertEqual(n.pool.going_rate(64, 10**6), 10)          # room for all
        size = len(bob.pay(MINER, 5, 0).encode())
        for places, last_in in ((1, 8000), (2, 800)):
            rate = n.pool.going_rate(places, 10**6)
            self.assertGreater(rate * size / 1000, last_in)
            self.assertLess(rate * size / 1000, 1.3 * last_in)


class Files(unittest.TestCase):
    """N9 and O34: files reach the disk itself, and are never links or pipes."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "f")

    def test_the_strong_flush_is_used_where_there_is_one(self):
        calls, real = [], fcntl.fcntl
        if not hasattr(fcntl, "F_FULLFSYNC"):
            self.skipTest("this system's fsync reaches the disk")
        with mock.patch.object(files.fcntl, "fcntl",
                               lambda fd, op, *a: (calls.append(op), real(fd, op, *a))[1]):
            files.replace(self.path, b"x")
            files.create(self.path + "2", b"x")
            n = Node(PARAMS, os.path.join(self.tmp.name, "node"), clock=Clock())
            before = len(calls)
            extend(n.chain, MINER)
            n.stop()
        self.assertGreaterEqual(calls.count(fcntl.F_FULLFSYNC), 3)
        self.assertGreater(len(calls), before, "a block was stored without reaching the disk")

    def test_a_file_system_without_it_is_not_an_error(self):
        if not hasattr(fcntl, "F_FULLFSYNC"):
            self.skipTest("this system's fsync reaches the disk")
        with mock.patch.object(files.fcntl, "fcntl", side_effect=OSError(errno.ENOTSUP, "no")):
            files.replace(self.path, b"x")
        with mock.patch.object(files.fcntl, "fcntl", side_effect=OSError(errno.EIO, "bad disk")), \
                self.assertRaises(OSError):
            files.replace(self.path, b"y")
        self.assertEqual(files.read(self.path, 9), b"x")            # and the old one still stands

    def test_links_pipes_and_folders_are_refused_at_once(self):
        victim = self.path + ".victim"
        files.create(victim, b"precious")
        os.symlink(victim, self.path + ".link")
        os.mkfifo(self.path + ".pipe")
        os.mkdir(self.path + ".dir")
        for kind in ("link", "pipe", "dir"):
            for flags in (os.O_RDONLY, os.O_RDWR, os.O_WRONLY | os.O_CREAT):
                begin = time.time()
                with self.assertRaises(files.NotOrdinary, msg=kind):
                    os.close(files.open_ordinary(f"{self.path}.{kind}", flags))
                self.assertLess(time.time() - begin, 1, "it hung")
        files.replace(self.path + ".link", b"new")                  # the link goes, not its target
        self.assertEqual(files.read(victim, 99), b"precious")
        with self.assertRaises(FileExistsError):
            files.create(victim, b"z")
        self.assertEqual(os.stat(self.path + ".link").st_mode & 0o777, 0o600)

    def test_pipes_planted_in_a_data_folder_do_not_hang_the_node(self):
        for name in ("LOCK", "blocks.dat", "blocks.dat.sealkey", "pool.dat"):
            folder = os.path.join(self.tmp.name, "n-" + name)
            os.makedirs(folder)
            os.mkfifo(os.path.join(folder, name))
            begin = time.time()
            try:
                Node(PARAMS, folder, clock=Clock()).stop()          # pool.dat is simply replaced
            except (RuntimeError, OSError):
                pass
            self.assertLess(time.time() - begin, 8, name)

    def test_failed_start_lets_go_of_the_folder(self):
        folder = os.path.join(self.tmp.name, "node")
        n = Node(PARAMS, folder, clock=Clock())
        extend(n.chain, MINER)
        n.stop()
        with open(os.path.join(folder, "blocks.dat.sealkey"), "wb") as f:
            f.write(b"short")
        with self.assertRaises(RuntimeError):
            Node(PARAMS, folder, clock=Clock())
        os.unlink(os.path.join(folder, "blocks.dat.sealkey"))
        n = Node(PARAMS, folder, clock=Clock())                     # not "in use by another node"
        self.assertEqual(n.chain.height, 1)
        n.stop()

    def test_nothing_accepted_is_lost_by_a_kill(self):
        """O35: the pool was written every two seconds; a node killed within
        them forgot what it had just accepted."""
        alice, folder = key("alice"), os.path.join(self.tmp.name, "node")
        n = Node(PARAMS, folder, clock=Clock())
        n.submit_block(__import__("hashchain.chain", fromlist=["mine"]).mine(
            n.chain.build_block(alice.addr), 0, 10**7), relay=False)
        for i in range(3):
            n.submit_tx(alice.pay(MINER, 5, i))
        n._close_files()                                            # killed: nothing was tidied up
        again = Node(PARAMS, folder, clock=Clock())
        self.addCleanup(again.stop)
        self.assertEqual(sorted(k[1] for k in again.pool.keys()), [0, 1, 2])


class Sockets(unittest.TestCase):
    def test_connections_are_closed_whatever_happens(self):
        """Descriptors that leak end a long-running node."""
        def junk(connection, _):
            connection.sendall(b"not http\r\n\r\n")

        server, url = raw_server(junk)
        self.addCleanup(lambda: (server.shutdown(), server.server_close()))
        count = lambda: len(os.listdir("/dev/fd"))                  # noqa: E731
        before = count()
        for _ in range(40):
            with self.assertRaises(OSError):
                http_json("GET", url + "/status")
        with socket.socket() as s:                                  # and one nobody listens on
            s.bind(("127.0.0.1", 0))
            dead = f"http://127.0.0.1:{s.getsockname()[1]}/"
        for _ in range(40):
            with self.assertRaises(OSError):
                http_json("GET", dead)
        self.assertTrue(wait_for(lambda: count() <= before + 4), (before, count()))


if __name__ == "__main__":
    unittest.main()
