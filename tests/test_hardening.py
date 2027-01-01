"""Attacks on a node's availability: lying peers, cheap old blocks, pool
flooding, free spam, connection floods, and shared data folders."""

import socket
import tempfile
import time
import unittest
from unittest import mock
from dataclasses import replace

from hashchain import net, pool
from hashchain import node as node_module
from hashchain.chain import Block, Chain, Invalid, mine
from hashchain.node import Node, http_json
from tests.helpers import PARAMS, Clock, forge, key, side_block

MINER = bytes([7]) * 32
OTHER = bytes([8]) * 32


def unsolved(header):
    """The same header with a nonce that fails its proof-of-work."""
    nonce = 0
    while int.from_bytes(replace(header, nonce=nonce).hash, "big") <= header.target:
        nonce += 1
    return replace(header, nonce=nonce)


class FakePeer:
    """Stands in for a peer by answering http_json, and records what was asked."""

    def __init__(self, replies):
        self.replies, self.asked = replies, []

    def __call__(self, method, url, payload=None, **_):
        path = url[len("http://fake") :]
        self.asked.append(path)
        reply = self.replies(path) if callable(self.replies) else self.replies[path]
        return 200, reply

    def __enter__(self):
        self._real = node_module.http_json
        node_module.http_json = self
        return self

    def __exit__(self, *exc):
        node_module.http_json = self._real


class HardeningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.a, cls.b, cls.c = key("alice"), key("bob"), key("carol")

    def setUp(self):
        self.nodes = []

    def tearDown(self):
        for n in self.nodes:
            n.stop()

    def node(self, blocks=0, miner=MINER, datadir=None, serve=False):
        n = Node(PARAMS, datadir, clock=Clock(5_000_000))
        self.nodes.append(n)
        for _ in range(blocks):
            n.mine_one(miner, max_tries=10**7)
        if serve:
            n.url = f"http://127.0.0.1:{n.start()}"
        return n

    def status(self, work, tip=b"\x05" * 32):
        return {
            "chain_id": PARAMS.chain_id.hex(),
            "height": 10**6,
            "work": str(work),
            "tip": tip.hex(),
        }

    # ---- sync ----

    def test_peer_claiming_work_without_doing_it_gets_no_downloads(self):
        victim = self.node(blocks=2)
        fake = unsolved(forge(victim.chain, miner=OTHER, solve=False).header)
        peer = FakePeer(
            {"/status": self.status(10**40), "/headers/from/3": {"headers": [fake.encode().hex()]}}
        )
        victim.peers = ["http://fake"]
        with peer:
            victim.sync_once()
        self.assertEqual(victim.chain.height, 2)
        self.assertFalse([p for p in peer.asked if p.startswith("/block/")])

    def test_peer_with_real_but_lighter_chain_gets_no_downloads(self):
        victim = self.node(blocks=3)
        lighter = Chain(PARAMS, Clock(5_000_000))
        block = mine(lighter.build_block(OTHER), 0, 10**7)
        lighter.add_block(block)

        def replies(path):
            if path == "/status":
                return self.status(10**40)
            height = int(path.rsplit("/", 1)[1])
            return {
                "headers": [
                    lighter.blocks[h].header.encode().hex()
                    for h in lighter.main[height : height + 500]
                ]
            }

        victim.peers = ["http://fake"]
        with FakePeer(replies) as peer:
            victim.sync_once()
        self.assertEqual(victim.chain.height, 3)
        self.assertFalse([p for p in peer.asked if p.startswith("/block/")])
        self.assertIn("/headers/from/1", peer.asked)  # it did look back to the fork

    def test_peer_whose_blocks_do_not_match_its_headers(self):
        honest, victim = self.node(blocks=3), self.node()
        decoy = forge(victim.chain, miner=OTHER)

        def replies(path):
            if path == "/status":
                return self.status(10**40)
            if path.startswith("/headers/from/"):
                height = int(path.rsplit("/", 1)[1])
                return {
                    "headers": [
                        honest.chain.blocks[h].header.encode().hex()
                        for h in honest.chain.main[height : height + 500]
                    ]
                }
            return {"block": decoy.encode().hex()}

        victim.peers = ["http://fake"]
        with FakePeer(replies):
            victim.sync_once()
        self.assertEqual(victim.chain.height, 0)

    def test_malformed_header_replies(self):
        victim = self.node(blocks=1)
        victim.peers = ["http://fake"]
        for reply in (
            {"headers": "nope"},
            {"headers": ["zz"]},
            {"headers": ["00" * 10]},
            {"headers": ["00"] * 501},
            {},
        ):
            with FakePeer({"/status": self.status(10**40), "/headers/from/2": reply}):
                victim.sync_once()
            self.assertEqual(victim.chain.height, 1)

    def test_node_on_a_losing_fork_switches_through_sync(self):
        winner, loser = self.node(blocks=5, serve=True), self.node(blocks=2, miner=OTHER)
        self.assertNotEqual(winner.chain.main[1], loser.chain.main[1])
        loser.peers = [winner.url]
        loser.sync_once()
        self.assertEqual(loser.chain.tip, winner.chain.tip)
        self.assertEqual(loser.chain.account(OTHER), (0, 0))

    # ---- cheap old blocks ----

    def test_old_side_block_is_refused_when_pushed_but_a_heavier_fork_syncs(self):
        real = node_module.MAX_PUSH_DEPTH
        node_module.MAX_PUSH_DEPTH = 2
        try:
            n = self.node(blocks=6, serve=True)
            old = side_block(n.chain, n.chain.main[1], OTHER)  # height 2, tip is 6
            with self.assertRaisesRegex(Invalid, "too far below the tip"):
                n.submit_block(old)
            status, _ = http_json("POST", n.url + "/block", {"block": old.encode().hex()})
            self.assertEqual(status, 400)
            self.assertNotIn(old.hash, n.chain.blocks)
            near = side_block(n.chain, n.chain.main[4], OTHER)  # height 5: close enough
            self.assertTrue(n.submit_block(near, relay=False))
            late = self.node()  # a new node still catches up
            late.peers = [n.url]
            late.sync_once()
            self.assertEqual(late.chain.tip, n.chain.tip)
        finally:
            node_module.MAX_PUSH_DEPTH = real

    # ---- pending pool ----

    def test_fee_floor_and_outbidding_when_full(self):
        n = self.node()
        for k in (self.a, self.b, self.c):
            n.mine_one(k.addr, max_tries=10**7)
        real_max = pool.MAX_COUNT
        n.pool.fee_rate, pool.MAX_COUNT = 1, 2
        try:
            with self.assertRaisesRegex(Invalid, "fee too low"):
                n.submit_tx(self.a.pay(MINER, 5, nonce=0, fee=7))  # about 7.9 kB needs 8
            n.submit_tx(self.a.pay(MINER, 5, nonce=0, fee=10))
            n.submit_tx(self.b.pay(MINER, 5, nonce=0, fee=20))
            with self.assertRaisesRegex(Invalid, "pool is full"):
                n.submit_tx(self.c.pay(MINER, 5, nonce=0, fee=9))
            with self.assertRaisesRegex(Invalid, "pool is full"):
                n.submit_tx(self.c.pay(MINER, 5, nonce=0, fee=10))  # a tie does not evict
            n.submit_tx(self.c.pay(MINER, 5, nonce=0, fee=30))
            self.assertEqual(sorted(t.fee for t in n.pool.payments()), [20, 30])
            self.assertEqual(len(n.pool.items), 2)
        finally:
            pool.MAX_COUNT = real_max

    # ---- connections, data folder, proofs ----

    def test_idle_connections_cannot_take_every_slot(self):
        patcher = mock.patch.object(net, "MAX_CONNECTIONS", 3)
        patcher.start()
        self.addCleanup(patcher.stop)
        n = self.node(serve=True)
        port = int(n.url.rsplit(":", 1)[1])
        idle = [socket.create_connection(("127.0.0.1", port), timeout=5) for _ in range(3)]
        time.sleep(0.3)
        extra = socket.create_connection(("127.0.0.1", port), timeout=5)
        extra.sendall(b"GET /status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        # (It was turned away until stage 27. Now the silent one that came first makes room.)
        self.assertIn(b"200 OK", extra.recv(200))
        self.assertLessEqual(len(n._server._places), 3)
        self.assertEqual(idle[0].recv(10), b"")
        extra.close()
        for s in idle:
            s.close()
        time.sleep(0.5)
        self.assertEqual(http_json("GET", n.url + "/status")[0], 200)  # slots came back

    def test_data_folder_cannot_be_shared(self):
        with tempfile.TemporaryDirectory() as datadir:
            first = self.node(blocks=1, datadir=datadir)
            with self.assertRaisesRegex(RuntimeError, "in use"):
                Node(PARAMS, datadir)
            first.stop()
            again = Node(PARAMS, datadir)
            self.nodes.append(again)
            self.assertEqual(again.chain.height, 1)

    def test_balance_proofs_only_for_recent_blocks_of_the_best_chain(self):
        real = node_module.PROOF_DEPTH
        node_module.PROOF_DEPTH = 2
        try:
            n = self.node(blocks=6)
            side = side_block(n.chain, n.chain.main[5], OTHER)
            n.submit_block(side, relay=False)
            addr = MINER.hex()
            self.assertEqual(n.handle_get(f"/proof/account/{addr}/{n.chain.main[5].hex()}")[0], 200)
            self.assertEqual(n.handle_get(f"/proof/account/{addr}/{n.chain.main[2].hex()}")[0], 404)
            self.assertEqual(n.handle_get(f"/proof/account/{addr}/{side.hash.hex()}")[0], 404)
        finally:
            node_module.PROOF_DEPTH = real


if __name__ == "__main__":
    unittest.main()
