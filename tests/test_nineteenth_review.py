"""Six ways found in the last review of the change of rules. Each is played
here as it was found, and lost."""

import os
import random
import tempfile
import unittest
from dataclasses import replace
from unittest import mock

from hashchain import chain as chain_module
from hashchain import light
from hashchain import node as node_module
from hashchain.chain import Edition, Params, mine
from hashchain.encoding import H
from hashchain.node import Node
from .helpers import cli
from tests.helpers import Clock
from tests.test_fourteenth_review import Lab

AT = 8
OLD = Params(name="nineteenth", difficulty_bits=4, block_seconds=2)


class ClaimsOnAnOldRelease(Lab):
    """The rules have changed, the user's own node has not. Its tip grows old,
    since it no longer mines, and others are far ahead."""

    def left_behind(self, ahead):
        patch = mock.patch.dict(chain_module.EDITIONS, {5: Edition()})
        patch.start()
        self.addCleanup(patch.stop)
        new = Node(replace(self.P, changes=((self.chain.height + 1, 5),)), clock=self.clock)
        self.addCleanup(new.stop)
        for h in self.chain.main[1:]:
            new.submit_block(self.chain.blocks[h], relay=False)
        for _ in range(ahead):
            self.now[0] += 10
            new.submit_block(mine(new.chain.build_block(bytes(32)), 0, 10**7), relay=False)
        self.url = f"http://127.0.0.1:{new.start()}"
        self.nodes[0]._heard = True
        self.nodes[0]._sync_round(self.url)
        self.assertTrue(self.nodes[0].newer())
        return new

    def test_an_old_tip_does_not_stop_a_claim_whose_secret_is_out(self):
        self.lock(blocks=2500)
        self.claim("--wait", 0)
        for n in self.nodes:
            n.pool.clear()
        self.shown.clear()
        self.left_behind(40)
        _, stop = self.claim("--wait", 30)
        self.assertTrue(self.shown, stop)
        self.assertIn("run the same claim again", stop)

    def test_but_any_other(self):
        self.lock(blocks=2500)
        self.left_behind(40)
        _, stop = self.claim("--wait", 30)
        self.assertEqual(self.shown, [])
        self.assertIn("others follow later rules", stop)

    def test_mined_where_nobody_is_any_more_is_not_done(self):
        """An old miner took the claim. In the chain that counts, the coin
        still waits, and goes back after the deadline."""
        self.lock(blocks=2500)
        self.claim("--wait", 0)
        claim = self.nodes[0].pool.payments()
        for n in self.nodes:
            n.pool.clear()
        new = self.left_behind(12)
        self.block(claim)
        self.block([])
        self.nodes[0]._rests.clear()
        self.nodes[0]._sync_round(self.url)
        self.assertTrue(self.nodes[0].newer())
        self.assertIn(chain_module.escrow_key(self.escrow), new.chain.state())
        for wait in (0, 30):
            out, stop = self.claim("--wait", wait)
            self.assertIn("only in a chain that others have left", stop or "", out)
            self.assertNotIn("claimed already", out)

    def test_looking_ends_in_an_error_too(self):
        self.lock(blocks=2500)
        issue = self.signed("me", (chain_module.ISSUE, b"gold", 1000))
        self.block([issue])
        self.left_behind(40)
        me = cli.format_address(self.addr("me"))
        for argv in (
            ("escrow", self.escrow.hex()),
            ("pool", H(b"token", issue.txid).hex()),
            ("pending", self.key("me")),
            ("verify-balance", me),
            ("history", me),
        ):
            out, stop = self.run_it(*argv)
            self.assertIn("do not go by this: from block", stop or "", (argv, out))

    def test_own_node_new_and_wallet_old(self):
        """The wallet remembers the branch that its node has left since. The
        new one is ahead of that by a block or two, and that is no matter:
        what the node shows is all there is to weigh."""
        for more in (1, 2, 3):
            self.block([], self.addr("me"), 2)
            old = self.nodes[0]
            fork = self.chain.height
            for h in range(5):
                self.block([])
            self.run_it("verify-balance", cli.format_address(self.addr("me")), "--confirmations", 0)
            with mock.patch.dict(chain_module.EDITIONS, {5: Edition()}):
                new = Node(replace(self.P, changes=((fork + 1, 5),)), clock=self.clock)
                self.addCleanup(new.stop)
                for h in old.chain.main[1 : fork + 1]:
                    new.submit_block(old.chain.blocks[h], relay=False)
                for _ in range(5 + more):
                    new.submit_block(mine(new.chain.build_block(bytes(32)), 0, 10**7), relay=False)
                self.nodes[0] = new
                _, stop = self.run_it(
                    "send", self.key("me"), cli.format_address(self.addr("other")), 5000
                )
                self.assertIn("others follow later rules", stop or "", more)
                self.assertEqual(new.pool.payments(), [])
            self.nodes[0] = old

    def test_many_blocks_ahead_are_not_taken_for_the_deadline(self):
        self.lock(blocks=2500)
        with (
            mock.patch.object(light, "MAX_HEADERS_PER_REPLY", 20),
            mock.patch.object(node_module, "MAX_HEADERS_PER_REPLY", 20),
        ):
            self.left_behind(45)  # more than was needed to know it
        self.assertLess(self.nodes[0].unseen(), 100)
        _, stop = self.claim("--force", "--wait", 30)
        self.assertTrue(self.shown, stop)


class TheNode(unittest.TestCase):
    def setUp(self):
        for patch in (
            mock.patch.dict(chain_module.EDITIONS, {4: Edition()}),
            mock.patch.object(light, "MAX_HEADERS_PER_REPLY", 5),
            mock.patch.object(node_module, "MAX_HEADERS_PER_REPLY", 5),
            mock.patch.object(node_module, "SYNC_RETRIES", (0, 0)),
        ):
            patch.start()
            self.addCleanup(patch.stop)
        clock = Clock()
        self.old, self.new = Node(OLD, clock=clock), Node(
            replace(OLD, changes=((AT, 4),)), clock=clock
        )
        for n in (self.old, self.new):
            self.addCleanup(n.stop)
        while self.new.chain.height < AT - 1:
            block = mine(self.new.chain.build_block(bytes(32)), 0, 10**7)
            for n in (self.old, self.new):
                n.submit_block(block, relay=False)
        for n, count in ((self.old, 60), (self.new, 90)):
            for _ in range(count):
                clock.now += 1
                n.submit_block(mine(n.chain.build_block(bytes(32)), 0, 10**7), relay=False)
        self.url = f"http://127.0.0.1:{self.new.start()}"

    def test_a_lost_answer_does_not_make_it_forget(self):
        real, rng = node_module.http_json, random.Random(3)
        self.old._sync_round(self.url)
        self.assertEqual(self.old.newer(), AT)
        lost = []

        def http(method, url, *args, **more):
            if "/headers/from/" in url and rng.random() < self.loss:
                lost.append(url)
                raise OSError("lost")
            return real(method, url, *args, **more)

        with mock.patch.object(node_module, "http_json", http):
            for self.loss in (0.05, 0.3, 0.6):
                for _ in range(15):
                    self.old._rests.clear()
                    self.old._sync_round(self.url)
                    self.assertEqual(self.old.newer(), AT, self.loss)
        self.assertGreater(len(lost), 30)

    def test_what_was_read_counts_as_read(self):
        """Cheap blocks, marked, are read by the thousand and weigh little."""
        read, real = [], node_module.Node._peer_headers

        def counted(node, *args):
            batch = real(node, *args)
            read.append(len(batch))
            return batch

        with mock.patch.object(node_module.Node, "_peer_headers", counted):
            tally = {"headers": 0, "blocks": 0, "strange": False}
            self.old._sync_from(self.url, tally)
        self.assertGreater(sum(read), 60)
        self.assertGreaterEqual(tally["headers"], sum(read))


class ALongFile(unittest.TestCase):
    def test_past_a_terabyte(self):
        """A file with a hole in it, so that it takes no room."""
        with tempfile.TemporaryDirectory() as folder:
            clock = Clock()
            n = Node(OLD, folder, clock=clock)
            n.submit_block(mine(n.chain.build_block(bytes(32)), 0, 10**7), relay=False)
            path = os.path.join(folder, "blocks.dat")
            try:
                os.truncate(path, 2**40 - 300)
            except OSError:
                n.stop()
                self.skipTest("this disk makes no files with holes")
            blocks = []
            for _ in range(5):
                blocks.append(mine(n.chain.build_block(bytes(32)), 0, 10**7))
                self.assertTrue(n.submit_block(blocks[-1], relay=False))
            self.assertGreater(os.path.getsize(path), 2**40)
            n.chain.blocks._cache.clear()
            for block in blocks:
                self.assertEqual(n.chain.blocks[block.hash], block)
            n.stop()


if __name__ == "__main__":
    unittest.main()
