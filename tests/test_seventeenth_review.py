"""What the reviews of the exchange found, as attacks that must now fail.
(What concerns the arithmetic is in test_exchange.py, and what concerns the
wallet in test_pool_commands.py.)"""

import unittest
from unittest import mock

from hashchain import node as node_module
from hashchain.chain import DEPOSIT, ISSUE, ORDER, Params, address, mine
from hashchain.encoding import H
from hashchain.node import Node
from hashchain.state import pool_key
from tests.helpers import Clock
from tests.test_always import fast_signatures, signed

P = Params(
    name="seventeenth",
    difficulty_bits=4,
    entry_cost=2000,
    min_new_account=10,
    max_txs=64,
    reward=10**8,
)


def addr(who):
    return address(1, who.to_bytes(32, "big"))


class Undone(unittest.TestCase):
    def setUp(self):
        fast_signatures(self)
        clock = Clock()
        self.one, self.two = Node(P, clock=clock), Node(P, clock=clock)
        for n in (self.one, self.two):
            self.addCleanup(n.stop)

    def both(self, miner, txs=()):
        block = mine(self.one.chain.build_block(addr(miner), txs), 0, 10**7)
        for n in (self.one, self.two):
            n.submit_block(block, relay=False)

    def alone(self, node, miner, txs=()):
        block = mine(node.chain.build_block(addr(miner), txs), 0, 10**7)
        node.submit_block(block, relay=False)
        return block

    def begin(self, people):
        self.both(1)
        for i in range(0, len(people), 32):
            self.both(
                1, [signed(P, 1, i // 32, 900, [(addr(w), 10**6) for w in people[i : i + 32]])]
            )
        count = self.one.chain.account(addr(1))[1]
        issue = signed(P, 1, count, 900, (), (ISSUE, b"gold", 10**9))
        self.both(1, [issue])
        self.token = H(b"token", issue.txid)
        self.opening = signed(P, 1, count + 1, 900, (), (DEPOSIT, self.token, 10**6, 10**6, 1))

    def rivals(self, count):
        for block in [self.alone(self.two, 9) for _ in range(count)]:
            self.one.submit_block(block, relay=False)
        self.assertEqual(self.one.chain.tip, self.two.chain.tip)
        self.assertNotIn(pool_key(self.token), self.one.chain.state())

    def test_a_crowd_does_not_lose_its_payments(self):
        """A full pool: everybody has an order for one pool at the front of
        their queue. The block that opened it is undone, and mined again."""
        people = list(range(2, 66))
        self.begin(people)
        self.alone(self.one, 1, [self.opening])
        for i in range(16):
            for w in people:
                if len(self.one.pool) < 1000:
                    self.one.submit_tx(
                        signed(P, w, i, 900, (), (ORDER, self.token, True, 1000, 1))
                        if not i
                        else signed(P, w, i, 900, [(addr(1), 1000)])
                    )
        given = {t.txid for t in self.one.pool.payments()}
        self.assertEqual(len(given), 1000)
        self.rivals(2)
        self.assertEqual([t.txid for t in self.one.pool.payments()], [self.opening.txid])
        self.alone(self.one, 7, self.one.pool.payments())
        self.assertEqual({t.txid for t in self.one.pool.payments()}, given)
        self.one.pool.check(self.one.chain.state(), self.one.chain.height + 1)

    def test_what_was_mined_with_it_comes_back_too(self):
        self.begin([2, 3])
        self.alone(self.one, 9, [self.opening])
        first = signed(P, 2, 0, 900, (), (ORDER, self.token, True, 5000, 1))
        self.alone(self.one, 9, [first])
        behind = signed(P, 2, 1, 900, [(addr(3), 500)])
        self.one.submit_tx(behind)
        self.rivals(3)
        self.alone(self.one, 9, self.one.pool.payments())
        self.assertEqual({t.txid for t in self.one.pool.payments()}, {first.txid, behind.txid})

    def test_it_is_not_kept_for_ever(self):
        self.begin([2, 3])
        self.alone(self.one, 9, [self.opening])
        self.one.submit_tx(signed(P, 2, 0, 900, (), (ORDER, self.token, True, 5000, 1)))
        self.rivals(2)
        self.assertEqual(len(self.one._stranded), 1)
        for _ in range(node_module.STRANDED_BLOCKS + 1):
            self.alone(self.one, 9)
        self.assertEqual(len(self.one._stranded), 0)

    def test_what_was_kept_pushes_nobody_out_free(self):
        """Eve lets a crowd of her orders be stranded, and has them come back
        three blocks before they expire. They pushed a full pool of honest
        payments out, and paid for the few that were mined."""
        eve, good = list(range(2, 66)), list(range(100, 163))
        self.begin(eve + good)
        self.alone(self.one, 1, [self.opening])
        end, number = self.one.chain.height + 16, self.opening.nonce
        for i in range(16):
            for w in eve:
                if len(self.one.pool) < 1000:
                    self.one.submit_tx(
                        signed(P, w, i, 1000, (), (ORDER, self.token, True, 1000, 1), end)
                    )
        # the opener's number, for something else
        for txs in ([signed(P, 1, number, 900, [(addr(1), 1)])], []):
            self.one.submit_block(self.alone(self.two, 9, txs), relay=False)
        self.assertEqual(self.one.chain.tip, self.two.chain.tip)
        self.assertEqual((len(self.one._stranded), len(self.one.pool)), (1000, 0))
        used = dict.fromkeys(good, 0)

        def crowd():
            for _ in range(17):
                for w in good:
                    if (
                        len(self.one.pool) < 1000
                        and used[w] < self.one.chain.account(addr(w))[1] + 16
                    ):
                        self.one.submit_tx(signed(P, w, used[w], 900, [(addr(1), 1000)]))
                        used[w] += 1

        crowd()
        while self.one.chain.height < end - 3:
            self.alone(self.one, 9, self.one.pool.payments())
            crowd()
        before = {t.txid for t in self.one.pool.payments()}
        self.assertEqual(len(before), 1000)
        self.alone(
            self.one, 9, [signed(P, 1, number + 1, 900, (), (DEPOSIT, self.token, 10**6, 10**6, 1))]
        )
        self.assertEqual({t.txid for t in self.one.pool.payments()}, before)

    def test_an_earlier_fork_does_not_take_the_room(self):
        """What the last fork stranded is what comes back first."""
        self.begin(list(range(2, 40)))
        size = len(signed(P, 2, 0, 900).sig)
        self.alone(self.one, 1, [self.opening])
        old = [signed(P, w, 0, 900, (), (ORDER, self.token, True, 1000, 1)) for w in range(2, 32)]
        for tx in old:
            self.one.submit_tx(tx)
        with mock.patch.object(node_module, "STRANDED_BYTES", 30 * size):
            self.rivals(2)
            self.assertGreater(len(self.one._stranded), 25)
            new = [
                signed(P, w, 0, 900, (), (ORDER, self.token, True, 1000, 1)) for w in range(32, 40)
            ]
            self.alone(self.one, 9)
            self.one._strand(new)
        self.assertLessEqual({(t.sender, 0) for t in new}, set(self.one._stranded))

    def test_only_so_much_is_gathered(self):
        """All that a deep fork undid was held at once."""
        people = list(range(2, 66))
        self.begin(people)
        self.alone(self.one, 1, [self.opening])
        for i in range(20):
            self.alone(
                self.one,
                9,
                [signed(P, w, i, 900, (), (ORDER, self.token, True, 1000, 1)) for w in people],
            )
        gathered, real, size = [], self.one._strand, len(signed(P, 2, 0, 900).sig)
        with (
            mock.patch.object(node_module, "STRANDED_BYTES", 20 * size),
            mock.patch.object(
                self.one, "_strand", lambda undone: (gathered.append(len(undone)), real(undone))
            ),
        ):
            blocks = [self.alone(self.two, 9) for _ in range(22)]
            for block in blocks:
                self.one.submit_block(block, relay=False)
        self.assertEqual(self.one.chain.tip, self.two.chain.tip)
        self.assertLessEqual(max(gathered), 22)
        self.assertLessEqual(len(self.one._stranded), 22)

    def test_a_long_first_sync_is_no_silence(self):
        """`unheard` stood for more than a minute while blocks came."""
        for _ in range(60):
            self.alone(self.two, 9)
        now, seen = [1000.0], []
        with mock.patch.object(node_module, "stopwatch", lambda: now[0]):
            url = f"http://127.0.0.1:{self.two.start()}"
            node = Node(P, clock=self.two.chain._clock, peers=[url])
            self.addCleanup(node.stop)
            real = node.submit_block

            def slowly(block, **how):
                now[0] += 3
                seen.append(node.silent()[1])
                return real(block, **how)

            node.submit_block = slowly
            node._sync_from(url)
        self.assertEqual(node.chain.height, 60)
        self.assertLess(max(seen), 10)

    def test_no_network_can_have_more_coin_than_a_balance_holds(self):
        """There, one order that the pool took kept its miner from ever
        building a block again."""
        with self.assertRaisesRegex(ValueError, "more coin"):
            Params(name="much", reward=2**53)


if __name__ == "__main__":
    unittest.main()
