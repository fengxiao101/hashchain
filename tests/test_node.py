"""Stage 3: nodes talking over HTTP on this machine, and hostile peers."""

import tempfile
import time
import unittest
import urllib.request
from dataclasses import replace

from hashchain import node as node_module
from hashchain.chain import Block
from hashchain.node import Node, http_json
from tests.helpers import PARAMS, forge, key

MINER = bytes([7]) * 32


def wait_until(condition, seconds=10):
    deadline = time.time() + seconds
    while time.time() < deadline:
        if condition():
            return True
        time.sleep(0.05)
    return False


class NodeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.a, cls.b = key("alice"), key("bob")

    def setUp(self):
        self.nodes = []

    def tearDown(self):
        for n in self.nodes:
            n.stop()

    def start(self, datadir=None):
        n = Node(PARAMS, datadir)
        n.url = f"http://127.0.0.1:{n.start()}"
        self.nodes.append(n)
        return n

    def test_two_nodes_agree_after_payment(self):
        one, two = self.start(), self.start()
        one.peers, two.peers = [two.url], [one.url]
        self.assertIsNotNone(one.mine_one(self.a.addr, max_tries=10**7))
        self.assertTrue(wait_until(lambda: two.chain.height == 1))  # pushed by node one

        tx = self.a.pay(self.b.addr, 250, nonce=0, fee=5)
        status, reply = http_json("POST", two.url + "/tx", {"tx": tx.encode().hex()})
        self.assertEqual((status, reply["txid"]), (200, tx.txid.hex()))
        self.assertTrue(wait_until(lambda: len(one.pool.items) == 1))  # relayed to node one

        self.assertIsNotNone(one.mine_one(MINER, max_tries=10**7))
        two.sync_once()
        self.assertEqual(one.chain.tip, two.chain.tip)
        for n in (one, two):
            self.assertEqual(n.chain.account(self.b.addr), (250, 0))
            self.assertEqual(n.chain.account(MINER), (PARAMS.reward + 5, 0))
            with n.lock:  # (the tip moves a moment before the pool is tidied)
                self.assertEqual(len(n.pool.items), 0)
        _, account = http_json("GET", f"{two.url}/account/{self.b.addr.hex()}")
        self.assertEqual(account["balance"], 250)

    def test_late_node_catches_up(self):
        one = self.start()
        for _ in range(3):
            one.mine_one(MINER, max_tries=10**7)
        two = self.start()
        two.peers = [one.url]
        two.sync_once()
        self.assertEqual((two.chain.height, two.chain.tip), (3, one.chain.tip))

    def test_chain_survives_restart_and_corrupt_tail(self):
        with tempfile.TemporaryDirectory() as datadir:
            one = self.start(datadir)
            one.mine_one(MINER, max_tries=10**7)
            one.mine_one(MINER, max_tries=10**7)
            tip = one.chain.tip
            one.stop()
            with open(datadir + "/blocks.dat", "ab") as f:
                f.write(b"\x00\x00\x10\x00garbage")
            again = Node(PARAMS, datadir)
            self.nodes.append(again)
            self.assertEqual((again.chain.height, again.chain.tip), (2, tip))

    def test_pool_rejects_bad_transactions(self):
        one = self.start()
        one.mine_one(self.a.addr, max_tries=10**7)
        good = self.a.pay(self.b.addr, 10, nonce=0)
        cases = {
            "forged": replace(good, outputs=((self.b.addr, 11),)),
            "overspend": self.a.pay(self.b.addr, PARAMS.reward + 1, nonce=0),
            "far nonce": self.a.pay(self.b.addr, 10, nonce=500),
            "no coins": self.b.pay(self.a.addr, 10, nonce=0),
        }
        for name, tx in cases.items():
            status, _ = http_json("POST", one.url + "/tx", {"tx": tx.encode().hex()})
            self.assertEqual(status, 400, name)
        self.assertEqual(len(one.pool.items), 0)
        self.assertEqual(http_json("POST", one.url + "/tx", {"tx": good.encode().hex()})[0], 200)
        self.assertEqual(http_json("POST", one.url + "/tx", {"tx": good.encode().hex()})[0], 400)

    def test_hostile_requests(self):
        one = self.start()
        tip = one.chain.tip
        bad_block = forge(one.chain, miner=MINER, height=9)
        requests = [
            ("POST", "/block", {"block": bad_block.encode().hex()}, 400),
            ("POST", "/block", {"block": "zz"}, 400),
            ("POST", "/block", {"block": "00" * 10}, 400),
            ("POST", "/block", {"nothing": 1}, 400),
            (
                "POST",
                "/block",
                {"block": forge(one.chain, prev=bytes([9]) * 32).encode().hex()},
                409,
            ),
            ("POST", "/tx", {"tx": "00" * 5000}, 400),
            ("POST", "/elsewhere", {}, 404),
            ("GET", "/block/hash/nothex", None, 400),
            ("GET", "/block/height/99", None, 404),
            ("GET", "/account/00", None, 400),
            ("GET", "/" + "a" * 500, None, 400),
        ]
        for method, path, payload, expected in requests:
            self.assertEqual(http_json(method, one.url + path, payload)[0], expected, path)
        request = urllib.request.Request(one.url + "/block", data=b"[1,2]", method="POST")
        with self.assertRaises(urllib.error.HTTPError):
            urllib.request.urlopen(request, timeout=5)
        request = urllib.request.Request(
            one.url + "/block", data=b"x", method="POST", headers={"Content-Length": str(10**9)}
        )
        with self.assertRaises(Exception):
            urllib.request.urlopen(request, timeout=5)
        self.assertEqual(one.chain.tip, tip)

    def test_lying_peer_cannot_move_the_chain(self):
        """A peer claims a huge height and serves blocks that are not what was asked for."""
        honest, victim = self.start(), self.start()
        honest.mine_one(MINER, max_tries=10**7)
        real = honest.chain.blocks[honest.chain.tip]
        fake_tip = bytes([5]) * 32
        victim.peers = ["http://liar"]
        replies = {
            "/status": {
                "chain_id": PARAMS.chain_id.hex(),
                "height": 10**9,
                "work": str(10**30),
                "tip": fake_tip.hex(),
            },
            "/block/hash/" + fake_tip.hex(): {"block": real.encode().hex()},
        }
        original = node_module.http_json
        node_module.http_json = lambda method, url, payload=None: (
            200,
            replies[url[len("http://liar") :]],
        )
        try:
            victim.sync_once()
        finally:
            node_module.http_json = original
        self.assertEqual(victim.chain.height, 0)


if __name__ == "__main__":
    unittest.main()
