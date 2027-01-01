"""One block shown many times over. Found while the counting of blocks that
follow later rules was being mended; the fault was older than that."""

import unittest
from unittest import mock

from hashchain import node as node_module
from hashchain.chain import Params, mine
from hashchain.light import LightClient
from hashchain.node import Node

P = Params(name="eighteenth", difficulty_bits=6)


class ShownAgainAndAgain(unittest.TestCase):
    """The work of one block, dated ahead, and a peer that shows it 500 times
    in a reply. The node said that a billion blocks were missing here, and a
    wallet that goes by it would not claim what was locked for its owner."""

    def setUp(self):
        self.now = 10**6
        self.node, liar = (Node(P, clock=lambda: self.now), Node(P, clock=lambda: self.now + 5000))
        for n in (self.node, liar):
            self.addCleanup(n.stop)
        for _ in range(30):
            self.now += 10
            block = mine(self.node.chain.build_block(bytes(32)), 0, 10**7)
            for n in (self.node, liar):
                n.submit_block(block, relay=False)
        liar.submit_block(mine(liar.chain.build_block(bytes(32)), 0, 10**7), relay=False)
        self.one = liar.chain.headers[liar.chain.tip].encode()
        self.work = liar.chain.total_work

    def shown(self, height):
        return [self.one] * 500 if height > self.node.chain.height else []

    def test_a_node(self):
        def http(method, url, *_, **__):
            path = url.split("//x")[1]
            if path == "/status":
                return 200, {"chain_id": P.chain_id.hex(), "work": str(self.work * 50)}
            return 200, {"headers": [h.hex() for h in self.shown(int(path.rsplit("/", 1)[1]))]}

        with mock.patch.object(node_module, "http_json", http):
            self.node._heard = True
            self.node._sync_round("http://x")
        status = self.node.handle_get("/status")[1]
        self.assertEqual((status["unseen"], status["clock_error"]), (1, None))

    def test_a_wallet(self):
        client = LightClient(P, lambda: self.now)
        chain = self.node.chain
        client.sync(
            lambda height: [chain.headers[h].encode() for h in chain.main[height:]]
            or self.shown(height)
        )
        client.sync(self.shown)
        self.assertEqual((client.height, client.unseen, client.newer), (30, 1, 0))


if __name__ == "__main__":
    unittest.main()
