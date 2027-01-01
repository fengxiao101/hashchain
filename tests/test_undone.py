"""History that changes: another chain takes the place of blocks that were
relied on. Each of these is what a double payment looks like to a shop."""

import unittest
from types import SimpleNamespace
from unittest import mock

from hashchain import node as nodes
from hashchain.node import Node

from .helpers import PARAMS, Clock, cli, extend, key, new_chain


class Undone(unittest.TestCase):
    def setUp(self):
        self.thief, self.other = key("alice"), key("carol")
        self.shop = key("bob").addr
        self.honest, self.rival = new_chain(), new_chain()
        self.node = Node(PARAMS, clock=Clock(2_000_000))
        self.addCleanup(self.node.stop)
        for _ in range(3):
            self.take(self.both())

    def both(self, txs=(), miner=None):
        block = extend(self.honest, miner or self.thief.addr, txs)
        self.assertTrue(self.rival.add_block(block))
        return block

    def take(self, *blocks):
        for block in blocks:
            self.node.submit_block(block, relay=False)

    def grow(self, chain, blocks, txs=(), miner=bytes(32)):
        return [extend(chain, miner, txs if not n else ()) for n in range(blocks)]

    def said(self):
        status = self.node.handle_get("/status")[1]
        return status["history_error"], status["undone"]

    def paid_twice(self, deep, late=0):
        """The shop is paid in a block that gets `deep` deep; then a longer
        chain comes in which the same coin goes back to the thief."""
        first = self.thief.pay(self.shop, 5000, 0)
        second = self.thief.pay(self.other.addr, 5000, 0)
        self.take(*self.grow(self.honest, deep, [first]))
        self.assertEqual(self.node.chain.state()[self.shop][0], 5000)
        self.assertIsNone(self.said()[0])
        if late:
            blocks = self.grow(self.rival, deep + late) + self.grow(self.rival, 1, [second])
        else:
            blocks = self.grow(self.rival, deep + 1, [second])
        self.take(*blocks)
        self.assertEqual(self.node.chain.tip, self.rival.tip)
        self.assertNotIn(self.shop, self.node.chain.state())
        return first

    def test_a_double_payment_is_named(self):
        first = self.paid_twice(7)
        said, undone = self.said()
        self.assertIn("another chain took the place of the last 7 blocks", said)
        self.assertIn(first.txid.hex(), said)
        self.assertEqual(undone, {first.txid.hex(): 7})

    def test_also_a_shallow_one(self):
        first = self.paid_twice(2)
        said, undone = self.said()
        self.assertNotIn("took the place", said)
        self.assertEqual(undone, {first.txid.hex(): 2})

    def test_also_if_the_second_payment_comes_after_the_switch(self):
        first = self.paid_twice(3, late=2)
        said, undone = self.said()
        self.assertIn("can never be mined again", said)
        self.assertEqual(undone, {first.txid.hex(): 3})

    def test_a_payment_whose_coin_was_taken_away_is_named(self):
        """The shop's customer was paid with coin that went elsewhere. No
        payment has taken the number of the customer's."""
        customer = self.other
        first = self.thief.pay(customer.addr, 5000, 0)
        onward = customer.pay(self.shop, 4000, 0)
        self.take(*self.grow(self.honest, 1, [first]), *self.grow(self.honest, 3, [onward]))
        self.assertEqual(self.node.chain.state()[self.shop][0], 4000)
        self.take(*self.grow(self.rival, 5, [self.thief.pay(self.thief.addr, 5000, 0)]))
        self.assertEqual(self.said()[1], {first.txid.hex(): 4})
        self.take(*self.grow(self.rival, nodes.UNDONE_LATE))
        said, _ = self.said()
        self.assertIn("have not been mined again so far: " + onward.txid.hex(), said)
        self.take(
            *self.grow(self.rival, 1, [self.thief.pay(customer.addr, 5000, 1)]),
            *self.grow(self.rival, 1, [onward]),
        )
        said, undone = self.said()  # it was, in the end
        self.assertNotIn(onward.txid.hex(), said)
        self.assertEqual(undone, {first.txid.hex(): 4})

    def test_a_payment_that_ran_out_of_time_is_named(self):
        first = self.thief.act((), 0, outputs=[(self.shop, 5000)], expires=9)
        self.take(*self.grow(self.honest, 3, [first]))
        self.take(*self.grow(self.rival, 4))
        self.assertIsNone(self.said()[0])  # it waits again
        self.take(*self.grow(self.rival, 4))
        self.assertEqual(self.said()[1], {first.txid.hex(): 3})

    def test_an_ordinary_race_says_nothing(self):
        paid = self.thief.pay(self.shop, 5000, 0)
        self.take(*self.grow(self.honest, 3, [paid]))
        self.take(*self.grow(self.rival, 1), *self.grow(self.rival, 3, [paid]))
        self.assertEqual(self.node.chain.tip, self.rival.tip)
        self.assertEqual(self.said(), (None, {}))
        self.assertEqual(self.node._undone_txs, {})

    def test_many_blocks_without_a_payment_lost(self):
        self.take(*self.grow(self.honest, 6))
        self.take(*self.grow(self.rival, 7))
        said, undone = self.said()
        self.assertIn("the last 6 blocks", said)
        self.assertEqual(undone, {})

    def test_a_small_one_does_not_hide_a_worse_one(self):
        first = self.paid_twice(7)
        fork = self.rival  # (now the best chain; two more go their own ways from here)
        self.honest = new_chain()
        for h in fork.main[1:]:
            self.honest.add_block(fork.blocks[h])
        again = key("alice").pay(self.shop, 1000, 1)
        self.take(*self.grow(self.honest, 2, [again]))
        self.take(*self.grow(fork, 3, [key("alice").pay(self.other.addr, 1000, 1)]))
        said, undone = self.said()
        self.assertEqual(undone, {first.txid.hex(): 7, again.txid.hex(): 2})
        self.assertIn("the last 7 blocks", said)
        self.assertLess(said.index(first.txid.hex()), said.index(again.txid.hex()))

    def test_it_is_told_for_a_day(self):
        self.paid_twice(7)
        real = nodes.time.monotonic
        with mock.patch.object(nodes.time, "monotonic", lambda: real() + nodes.UNDONE_SECONDS + 1):
            self.assertEqual(self.said(), (None, {}))


class CheapWork(unittest.TestCase):
    def test_said_where_others_can_reach_it(self):
        def args(host="127.0.0.1", peer=(), discover=False):
            return SimpleNamespace(host=host, peer=list(peer), discover=discover)

        for here in (
            args(),
            args("localhost"),
            args("::1"),
            args(peer=["http://127.0.0.1:8001", "http://localhost:1"]),
        ):
            self.assertFalse(cli._reachable(here), here)
        for far in (
            args("0.0.0.0"),
            args("192.168.1.4"),
            args(""),
            args("my-machine"),
            args(discover=True),
            args("::"),
            args(peer=["http://127.0.0.1:8001", "http://example.test:8001"]),
            args(peer=["http://10.0.0.1:1"]),
        ):
            self.assertTrue(cli._reachable(far), far)


if __name__ == "__main__":
    unittest.main()
