"""The pending pool and the node around it, attacked. Each test plays one
finding of the tenth review and loses. (What must hold after ANY history is
in test_always.py.)"""

import socket
import hashlib
import os
import tempfile
import threading
import time
import unittest
from dataclasses import replace
from unittest import mock

from hashchain import net
from hashchain import node as node_module
from hashchain import pool as pool_module
from hashchain.chain import (
    CLAIM,
    ISSUE,
    LOCK,
    REFUND,
    TRANSFER,
    ZERO_HASH,
    Chain,
    Invalid,
    Params,
    Tx,
    address,
    mine,
)
from hashchain.encoding import H
from hashchain.net import http_json
from hashchain.node import Node
from hashchain.pool import Pool
from tests.helpers import Clock
from tests.test_always import fast_signatures, fake_sig, signed

MINER = bytes([7]) * 32
SECRET = bytes(range(32))
HASHLOCK = hashlib.sha256(SECRET).digest()
PARAMS = Params(name="pool", difficulty_bits=4, min_new_account=1000, entry_cost=10_000, max_txs=8)


def addr(who: int) -> bytes:
    return address(1, who.to_bytes(32, "big"))


class Base(unittest.TestCase):
    def setUp(self):
        fast_signatures(self)
        patcher = mock.patch.object(pool_module, "MIN_LIFE", 10)
        patcher.start()
        self.addCleanup(patcher.stop)

    def node(self, people=6, folder=None, **options):
        with mock.patch.object(Node, "_self_test"):
            n = Node(PARAMS, folder, clock=Clock(), **options)
        self.addCleanup(n.stop)
        for who in range(1, people + 1):
            self.block(n, who=who)
        return n

    def block(self, n, txs=(), who=None):
        b = mine(n.chain.build_block(addr(who) if who else MINER, txs), 0, 10**7)
        self.assertTrue(n.submit_block(b, relay=False))
        self.assertEqual(len(b.txs), len(list(txs)))
        return b

    def pay(self, who, number=0, fee=10, to=MINER, amount=5000, **more):
        return signed(PARAMS, who, number, fee, [(to, amount)], **more)

    def lock(self, n, who, to, amount=100_000, blocks=50):
        tx = signed(
            PARAMS,
            who,
            n.chain.account(addr(who))[1],
            10,
            (),
            (LOCK, ZERO_HASH, amount, addr(to), HASHLOCK, n.chain.height + blocks),
        )
        self.block(n, [tx])
        return H(b"escrow", tx.txid)

    def claim(self, who, escrow, number=0, fee=100, **more):
        return signed(PARAMS, who, number, fee, (), (CLAIM, escrow, SECRET), **more)

    def refused(self, n, tx, words):
        before = n.pool.keys()
        with self.assertRaisesRegex(Invalid, words):
            n.submit_tx(tx)
        self.assertEqual(n.pool.keys(), before)


class CrowdsThatDieTogether(Base):
    """F1. A thousand payments of which eight could ever be mined held the
    pool, pushed out a swap claim, and cost under 1% of what it was worth."""

    def test_one_settlement_for_each_escrow(self):
        n = self.node()
        escrow = self.lock(n, 1, 2)
        n.submit_tx(self.claim(3, escrow, fee=100))  # a stranger, while nobody else does
        self.refused(n, self.claim(4, escrow, fee=100), "already being claimed")
        n.submit_tx(self.claim(4, escrow, fee=125))  # between strangers the better fee wins
        self.assertEqual(n.pool.keys(), [(addr(4), 0)])
        n.submit_tx(self.claim(2, escrow, fee=1))  # the payee's own always does
        self.assertEqual(n.pool.keys(), [(addr(2), 0)])
        self.refused(n, self.claim(3, escrow, fee=10**7), "already being claimed")
        n.submit_tx(self.claim(2, escrow, fee=50))  # which the payee may still raise
        self.assertEqual([t.fee for t in n.pool.payments()], [50])

    def test_a_stranger_wins_only_with_a_claim_that_will_be_mined(self):
        n = self.node()
        escrow = self.lock(n, 1, 2)
        n.submit_tx(self.claim(3, escrow, fee=100))
        n.submit_tx(self.pay(4, 0))
        self.refused(n, self.claim(4, escrow, number=1, fee=10**6), "already being claimed")
        self.refused(
            n, self.claim(5, escrow, fee=10**6, expires=n.chain.height + 1), "already being claimed"
        )

    def test_only_settlements_wait_behind_a_settlement(self):
        n = self.node()
        first, second = self.lock(n, 1, 2), self.lock(n, 1, 2)
        n.submit_tx(self.claim(2, first))
        self.refused(n, self.pay(2, 1), "must be mined first")
        n.submit_tx(self.claim(2, second, number=1))
        self.block(n, n.pool.payments())
        n.submit_tx(self.pay(2, 2))
        # Nor may one be slipped in under payments already waiting, unless it pays for them.
        third = self.lock(n, 1, 2)
        n.submit_tx(self.pay(2, 3, fee=1000))
        self.refused(n, self.claim(2, third, number=2, fee=900), "no longer be paid")
        n.submit_tx(self.claim(2, third, number=2, fee=1013))
        self.assertEqual(n.pool.keys(), [(addr(2), 2)])

    def token(self, n, who):
        tx = signed(PARAMS, who, n.chain.account(addr(who))[1], 10, (), (ISSUE, b"gold", 1000))
        self.block(n, [tx])
        return H(b"token", tx.txid)

    def test_a_token_payment_needs_the_storage_cost_to_spare(self):
        """The recipient can empty their entry at any moment, and then every
        payment to them costs 10,000 more. From senders without it, all of
        them died at a stroke."""
        n = self.node(3)
        token = self.token(n, 1)
        poor = 9
        self.block(n, [self.pay(1, 1, to=addr(poor), amount=11_000)])
        self.block(
            n, [signed(PARAMS, 1, 2, 10, [(addr(poor), 50), (addr(2), 1)], (TRANSFER, token))]
        )
        self.refused(
            n, signed(PARAMS, poor, 0, 1500, [(addr(2), 5)], (TRANSFER, token)), "to spare"
        )
        n.submit_tx(signed(PARAMS, poor, 0, 900, [(addr(2), 5)], (TRANSFER, token)))
        self.block(n, [signed(PARAMS, 2, 0, 10, [(addr(1), 1)], (TRANSFER, token))])  # emptied
        self.assertEqual(len(n.pool), 1)
        self.block(n, n.pool.payments())  # and it is mined all the same

    def test_settling_a_token_escrow_for_somebody_needs_it_too(self):
        """Eleventh review. Claims were left out of the rule above. A
        thousand of them, for one recipient, stayed in the pool while that
        recipient emptied and refilled their entry in every block; none was
        ever mined, and a claim worth two rewards was starved for half of one."""
        n = self.node(3)
        token = self.token(n, 1)
        poor = 9
        self.block(n, [self.pay(1, 1, to=addr(poor), amount=11_000)])
        self.block(n, [signed(PARAMS, 1, 2, 10, [(addr(2), 1)], (TRANSFER, token))])
        lock = signed(
            PARAMS, 1, 3, 10, (), (LOCK, token, 5, addr(2), HASHLOCK, n.chain.height + 40)
        )
        self.block(n, [lock])
        escrow = H(b"escrow", lock.txid)
        self.refused(n, self.claim(poor, escrow, fee=1500), "to spare")
        n.submit_tx(self.claim(poor, escrow, fee=900))

    def test_each_token_payment_needs_it_for_itself(self):
        """Found while fixing the last one. Counted once for each recipient,
        the cost was there for ONE payment of a queue: that one is mined,
        the recipient empties their entry again, and all behind it die."""
        n = self.node(3)
        token = self.token(n, 1)
        poor = 9
        self.block(n, [self.pay(1, 1, to=addr(poor), amount=24_000)])
        self.block(
            n, [signed(PARAMS, 1, 2, 10, [(addr(poor), 50), (addr(2), 1)], (TRANSFER, token))]
        )

        def give(number, fee=900):
            return signed(PARAMS, poor, number, fee, [(addr(2), 5)], (TRANSFER, token))

        n.submit_tx(give(0))
        n.submit_tx(give(1))
        self.refused(n, give(2), "needs 30000 coin to spare")
        n.submit_tx(give(1, fee=1800))  # a replacement is held to it as well
        self.refused(n, give(1, fee=3200), "to spare")
        # And after a block: what its sender spent elsewhere is not to spare any more.
        self.block(n, [signed(PARAMS, poor, 0, 10, [(addr(3), 13_000)])])
        self.assertEqual(n.pool.keys(), [])

    def test_token_payments_that_cannot_be_paid_any_more_leave(self):
        """Node review, 1. They were never looked at again: a pool full of
        them was shut for good, to any fee, and cost its maker nothing."""
        n = self.node(3)
        token = self.token(n, 1)
        self.block(n, [self.pay(1, 1, to=addr(9), amount=11_000)])
        self.block(n, [signed(PARAMS, 1, 2, 10, [(addr(9), 50), (addr(2), 1)], (TRANSFER, token))])
        with mock.patch.object(pool_module.Walk, "_entries", lambda *a: set()):  # let one in
            n.submit_tx(signed(PARAMS, 9, 0, 1500, [(addr(2), 5)], (TRANSFER, token)))
        self.block(n, [signed(PARAMS, 2, 0, 10, [(addr(1), 1)], (TRANSFER, token))])
        self.assertEqual(n.pool.keys(), [])

    def test_nothing_that_is_about_to_die(self):
        n = self.node(2)
        next_block = n.chain.height + 1
        self.refused(n, self.pay(1, expires=next_block), "expires too soon")
        self.refused(n, self.pay(1, expires=next_block + 8), "expires too soon")
        self.refused(
            n,
            signed(
                PARAMS, 1, 0, 10, (), (LOCK, ZERO_HASH, 5000, addr(2), HASHLOCK, next_block + 9)
            ),
            "expires too soon",
        )
        n.submit_tx(self.pay(1, expires=next_block + 9))
        with mock.patch.object(pool_module, "MAX_COUNT", 1):  # nor may it push out what lasts
            self.refused(
                n, self.pay(2, fee=10**6, expires=next_block + 9), "expire before its turn"
            )
            n.submit_tx(self.pay(2, fee=10**6, expires=next_block + 16))


class WhoMakesWay(Base):
    def test_one_dear_payment_does_not_shield_the_cheap_ones_before_it(self):
        """Node review, 2, and F1(b): places went by the last fee of a
        queue, blocks by its average."""
        n = self.node(3)
        with mock.patch.object(pool_module, "MAX_COUNT", 16):
            for number in range(16):
                n.submit_tx(self.pay(1, number, fee=10 if number < 15 else 5000))
            self.refused(n, self.pay(2, fee=300), "pool is full")  # the average is 321
            n.submit_tx(self.pay(2, fee=400))
            self.assertNotIn((addr(1), 15), n.pool)
            n.submit_tx(self.pay(3, fee=11))  # and now the rest is worth 10
            self.assertNotIn((addr(1), 14), n.pool)

    def test_nor_does_it_carry_its_sender_in(self):
        n = self.node(3)
        with mock.patch.object(pool_module, "MAX_COUNT", 4):
            for number in range(3):
                n.submit_tx(self.pay(1, number, fee=10))
            n.submit_tx(self.pay(2, fee=1500))
            self.refused(n, self.pay(1, 3, fee=5000), "pool is full")  # average 1,257
            self.assertIn((addr(2), 0), n.pool)

    def test_what_a_place_costs_is_what_the_node_says(self):
        """Following /fees must get a payment in."""
        n = self.node(4)
        with mock.patch.object(pool_module, "MAX_COUNT", 24):
            for who in (1, 2):
                for number in range(12):
                    n.submit_tx(self.pay(who, number, fee=100 if number < 11 else 9000))
            rate = n.handle_get("/fees")[1]["now"]
            size = len(self.pay(3).encode())
            n.submit_tx(self.pay(3, fee=-(-size * rate // 1000)))
            self.assertIn((addr(3), 0), n.pool)

    def test_a_replacement_pays_for_what_it_drops(self):
        """Node review, 4. Fifteen followers were checked and passed on by
        every node, then dropped by one cheap replacement in front."""
        n = self.node(1)
        # (the first of them opens an account)
        rest = n.chain.account(addr(1))[0] - PARAMS.entry_cost
        for number in range(4):
            n.submit_tx(self.pay(1, number, fee=1000))
        drain = self.pay(1, 0, fee=2000, amount=rest - 9000)
        self.refused(n, drain, "no longer be paid")
        n.submit_tx(self.pay(1, 0, fee=4250, amount=rest - 9000))
        self.assertEqual(n.pool.keys(), [(addr(1), 0)])

    def test_replacements_are_few(self):
        """F8. 62,578 versions of one payment, each checked and passed on by
        every node, could be had for one reward."""
        n = self.node(1)
        fee, versions = 800, 0
        n.submit_tx(self.pay(1, fee=fee))
        with mock.patch.object(n.pool, "fee_rate", 100):
            while fee + pool_module.raise_by(fee, 799) < PARAMS.reward - 5000:
                self.refused(
                    n, self.pay(1, fee=fee + pool_module.raise_by(fee, 799) - 1), "to replace it"
                )
                fee, versions = fee + pool_module.raise_by(fee, 799), versions + 1
                n.submit_tx(self.pay(1, fee=fee))
        self.assertLess(versions, 60)


class TheNodeAround(Base):
    def test_a_disk_that_fails_does_not_keep_a_block_from_peers(self):
        """Node review, 5. The block was stored and the tip moved, then the
        pool's file could not be written, and nobody was told."""
        with tempfile.TemporaryDirectory() as folder:
            n = self.node(2, folder)
            n.submit_tx(self.pay(1))
            told = []
            block = mine(n.chain.build_block(MINER, []), 0, 10**7)
            with (
                mock.patch.object(
                    node_module.files, "replace", side_effect=OSError(28, "No space left")
                ),
                mock.patch.object(n, "_tell_peers", lambda path, payload, **k: told.append(path)),
            ):
                n.submit_tx(self.pay(1, 1))
                self.assertTrue(n.submit_block(block))
            self.assertIn("/block", told)
            self.assertIn("No space left", n.handle_get("/status")[1]["disk_error"])
            self.block(n)  # room again: written, and said so
            self.assertIsNone(n.handle_get("/status")[1]["disk_error"])
            n.stop()
            again = Node(PARAMS, folder, clock=Clock(2_000_000))
            self.addCleanup(again.stop)
            self.assertEqual(sorted(again.pool.keys()), [(addr(1), 0), (addr(1), 1)])

    def test_the_file_of_the_pool_stays_small(self):
        with (
            tempfile.TemporaryDirectory() as folder,
            mock.patch.object(node_module, "POOL_FILE_MAX", 60_000),
        ):
            n = self.node(1, folder)
            for i in range(30):
                n.submit_tx(self.pay(1, fee=int(1000 * 1.3**i)))
                self.assertLess(os.path.getsize(os.path.join(folder, "pool.dat")), 80_000)

    def test_a_fork_switch_with_a_full_pool_loses_nobody(self):
        """Node review, 7. What came back from the losing blocks met a pool
        still full of payments the new blocks had used up."""
        n = self.node(3)
        other = self.node(3)
        self.assertEqual(n.chain.tip, other.chain.tip)
        with mock.patch.object(pool_module, "MAX_COUNT", 2):
            lost = self.pay(3, fee=1)
            self.block(n, [lost])
            taken = [self.pay(1, fee=500), self.pay(2, fee=500)]
            for tx in taken:
                n.submit_tx(tx)
            for block in (self.block(other, taken), self.block(other)):
                n.submit_block(block, relay=False)
            self.assertEqual(n.chain.tip, other.chain.tip)
            self.assertEqual(n.pool.keys(), [(addr(3), 0)])

    def test_after_stopping_nothing_is_taken(self):
        n = self.node(1)
        n.stop()
        with self.assertRaisesRegex(Invalid, "stopping"):
            n.submit_tx(self.pay(1))

    def test_a_stream_of_payments_does_not_stop_the_miner(self):
        """Node review, 6. Each payment made the miner start over: 28% of
        its hashing was left."""
        n = self.node(1)
        built, real, stop = [], n.chain.build_block, threading.Event()

        def counting(*args, **kwargs):
            built.append(1)
            return real(*args, **kwargs)

        def miner():
            while not stop.is_set():
                n.mine_one(MINER)

        n._running = True
        with (
            mock.patch.object(n.chain, "build_block", counting),
            mock.patch.object(node_module, "mine", lambda *args: time.sleep(0.005)),
        ):
            t = threading.Thread(target=miner, daemon=True)
            t.start()
            end = time.monotonic() + 3
            while time.monotonic() < end:
                with n.lock:
                    n.pool.version += 1  # as each accepted payment does
                time.sleep(0.01)
            self.assertIn(len(built), (2, 3))  # it does take them in, now and then
            n._running = False
            stop.set()
            t.join(5)


class TheServer(Base):
    def serve(self):
        n = self.node(1)
        return n, f"http://127.0.0.1:{n.start()}"

    def test_one_address_cannot_hold_every_place(self):
        server = net.make_server("127.0.0.1", 0, lambda p: (200, {}), lambda *a: (200, {}))
        self.addCleanup(server.server_close)

        def take(address, count=1):
            pairs = [socket.socketpair() for _ in range(count)]
            for pair in pairs:
                for end in pair:
                    self.addCleanup(end.close)
            return [ours for ours, _ in pairs if server._take_place(address, ours)]

        taken = take("203.0.113.9", net.MAX_CONNECTIONS)
        self.assertEqual(len(taken), net.MAX_PER_ADDRESS)
        self.assertTrue(take("203.0.113.10"))
        for sock in taken:
            server._leave_place(sock)
        self.assertTrue(take("203.0.113.9"))
        self.assertEqual(len(take("127.0.0.1", net.MAX_CONNECTIONS)), net.MAX_FROM_HERE)
        self.assertTrue(take("203.0.113.11"))  # still room for others

    def test_a_place_comes_back_when_no_thread_can_be_started(self):
        n, url = self.serve()
        import socketserver

        with mock.patch.object(
            socketserver.ThreadingMixIn, "process_request", side_effect=RuntimeError("no")
        ):
            for _ in range(3):
                with self.assertRaises(OSError):
                    http_json("GET", url + "/status")
        self.assertEqual(http_json("GET", url + "/status")[0], 200)
        time.sleep(0.2)
        self.assertEqual(n._server._places, {})

    def raw(self, url, request):
        import socket

        host, port = url.split("//")[1].split(":")
        with socket.create_connection((host, int(port)), timeout=5) as s:
            s.sendall(request)
            data = b""
            try:
                while chunk := s.recv(4096):
                    data += chunk
            except OSError:
                pass
        return data

    def test_a_name_is_not_an_address(self):
        """A web page whose name is made to mean 127.0.0.1 passes for our own
        page. The name still stands in Host."""
        _, url = self.serve()
        for host, status in (
            (b"evil.example", b"403"),
            (b"evil.example:80", b"403"),
            (b"localhost:1", b"200"),
            (b"127.0.0.1", b"200"),
            (b"[::1]:80", b"200"),
            (b"127.0.0.1.evil.example", b"403"),
        ):
            reply = self.raw(url, b"GET /status HTTP/1.0\r\nHost: " + host + b"\r\n\r\n")
            self.assertIn(status, reply[:20], host)

    def test_headers_are_limited_together(self):
        _, url = self.serve()
        many = b"".join(b"X-%d: %s\r\n" % (i, b"a" * 1000) for i in range(60))
        reply = self.raw(url, b"GET /status HTTP/1.0\r\n" + many + b"\r\n")
        self.assertIn(b"431", reply[:20])
        # Nor can what gives a web page away be hidden behind the limit.
        reply = self.raw(
            url, b"GET /status HTTP/1.0\r\n" + many + b"Origin: http://evil.example\r\n\r\n"
        )
        self.assertIn(b"431", reply[:20])
        self.assertEqual(http_json("GET", url + "/status")[0], 200)

    def test_an_outbox_survives_a_thread_that_could_not_start(self):
        got = []
        server = net.make_server(
            "127.0.0.1",
            0,
            lambda p: (200, {}),
            lambda path, p, s=None: (got.append(path), (200, {}))[1],
        )
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (server.shutdown(), server.server_close()))
        box = net.Outbox(f"http://127.0.0.1:{server.server_address[1]}")
        with mock.patch.object(
            threading.Thread, "start", side_effect=RuntimeError("can't start new thread")
        ):
            try:
                box.put("/tx", {})
            except RuntimeError:
                pass
        box.put("/tx", {})
        for _ in range(50):
            if len(got) == 2:
                break
            time.sleep(0.1)
        self.assertEqual(got, ["/tx", "/tx"])


if __name__ == "__main__":
    unittest.main()
