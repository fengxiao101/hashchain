"""Finding peers. Real nodes on this machine, plus hostile ones that lie
about whom they know. (The table's own rules are attacked in test_peers.)"""

import time
import unittest
from unittest import mock

from hashchain import node as node_module
from hashchain.node import Node, http_json
from hashchain.peers import MAX_PER_SOURCE
from tests.helpers import PARAMS, Clock, extend
from tests.test_review import raw_server

MINER = bytes([7]) * 32


def wait_for(condition, seconds=10.0):
    deadline = time.time() + seconds
    while time.time() < deadline:
        if condition():
            return True
        time.sleep(0.05)
    return False


class Discovery(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(node_module, "SYNC_INTERVAL", 0.1)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.clock = Clock()

    def start(self, peers=(), discover=True, **kwargs):
        """A node that advertises the port it actually listens on."""
        n = Node(
            PARAMS,
            peers=peers,
            clock=self.clock,
            discover=discover,
            allow_private_peers=True,
            **kwargs,
        )
        self.addCleanup(n.stop)
        port = n.start()
        n.url = f"http://127.0.0.1:{port}"
        if discover:
            n.advertise = n.url
        return n

    def test_two_nodes_that_know_only_a_third_find_each_other(self):
        a = self.start()
        b, c = self.start([a.url]), self.start([a.url])
        self.assertTrue(
            wait_for(lambda: c.url in b.book and b.url in c.book),
            "the nodes never learned of each other",
        )
        # The node in the middle goes away. A block made on one side must
        # still reach the other.
        a.stop()
        block = extend(c.chain, MINER)
        self.assertTrue(
            wait_for(lambda: b.chain.tip == block.hash),
            "the block did not travel between the two discovered peers",
        )

    def test_discovery_is_off_unless_asked_for(self):
        n = self.start(discover=False)
        self.assertEqual(http_json("GET", n.url + "/peers")[0], 404)
        self.assertEqual(
            http_json("POST", n.url + "/hello", {"url": "http://127.0.0.1:9999"})[0], 404
        )
        self.assertEqual(len(n.book), 0)

    def test_a_node_may_only_announce_the_address_it_calls_from(self):
        n = self.start()
        for url in (
            "http://8.8.8.8:8001",
            "http://10.1.2.3:8001",
            "http://127.0.0.2:8001",
            "http://example.com:8001",
            "http://127.0.0.1:8001/admin",
            5,
            None,
            ["x"],
        ):
            status, _ = http_json("POST", n.url + "/hello", {"url": url})
            self.assertEqual(status, 400, url)
        self.assertEqual(len(n.book), 0)
        self.assertEqual(http_json("POST", n.url + "/hello", {})[0], 400)
        status, reply = http_json("POST", n.url + "/hello", {"url": "http://127.0.0.1:9001"})
        self.assertEqual((status, reply["added"]), (200, True))

    def test_announcements_from_one_address_fill_only_a_small_share(self):
        n = self.start()
        sizes = set()
        for port in range(9000, 9400):
            http_json("POST", n.url + "/hello", {"url": f"http://127.0.0.1:{port}"})
            # (it visits them meanwhile, finds nobody there, and lets some go)
            sizes.add(len(n.book))
        self.assertEqual(max(sizes), MAX_PER_SOURCE)  # (a private address: ports may differ)

    def test_peer_that_lists_thousands_of_addresses_or_junk(self):
        import json

        honest = self.start()
        for _ in range(2):
            extend(honest.chain, MINER)
        status = json.dumps(honest.handle_get("/status")[1]).encode()
        listings = [
            json.dumps(
                {"peers": [f"http://45.{i % 250}.{i // 250}.9:8001" for i in range(20_000)]}
            ).encode(),
            b'{"peers": "http://45.1.1.1:8001"}',
            b'{"peers": [5, null, {}, ["x"]]}',
            b'{"peers": {"a": 1}}',
            b"{}",
            b"[" * 50_000,
        ]

        for listing in listings:

            def respond(connection, request, listing=listing):
                body = (
                    listing
                    if b"/peers" in request
                    else status if b"/status" in request else b'{"headers": []}'
                )
                connection.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n"
                    b"Connection: close\r\n\r\n" % len(body) + body
                )

            server, url = raw_server(respond)
            self.addCleanup(lambda s=server: (s.shutdown(), s.server_close()))
            victim = self.start([url, honest.url])
            self.assertTrue(wait_for(lambda: victim.chain.height == 2))
            time.sleep(0.5)
            self.assertLessEqual(len(victim.book), MAX_PER_SOURCE + 1)
            # The operator's own peers are still used, first.
            self.assertEqual(victim.targets()[:2], [url, honest.url])
            victim.stop()

    def test_peer_on_another_network_is_not_kept_or_passed_on(self):
        from hashchain.chain import Params

        other = Node(
            Params(name="another", difficulty_bits=4),
            clock=self.clock,
            discover=True,
            allow_private_peers=True,
        )
        self.addCleanup(other.stop)
        other_url = f"http://127.0.0.1:{other.start()}"
        n = self.start()
        with n.lock:
            self.assertTrue(n.book.add(other_url, "someone"))
        self.assertTrue(
            wait_for(lambda: other_url not in n.book),
            "a node on another network stayed in the table",
        )
        self.assertEqual(n.book.share(), [])

    def test_a_node_does_not_list_or_visit_itself(self):
        a = self.start()
        b = self.start([a.url])
        self.assertTrue(wait_for(lambda: b.url in a.book))
        time.sleep(0.5)
        self.assertNotIn(b.url, b.book)
        self.assertNotIn(b.url, b.targets())


if __name__ == "__main__":
    unittest.main()
