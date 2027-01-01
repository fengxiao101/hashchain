"""Attacks found by the independent review of 2026-12-26, each replayed here.

Node and network: signature-check flooding, a sync loop killed or stalled by
one peer, redirects, and cheap side chains. Every test plays the attacker.
"""

import json
import socket
import socketserver
import threading
import time
import unittest
from dataclasses import replace
from unittest import mock

from hashchain import net, pool, sig
from hashchain import node as node_module
from hashchain.chain import Header, Invalid, Params, Tx, compute_next_target, work_of
from hashchain.relay import unpack
from hashchain.node import Node, http_json
from tests.helpers import PARAMS, Clock, extend, key, side_block

MINER = bytes([7]) * 32


def raw_server(respond):
    """A hostile peer: `respond(connection, request_bytes)` writes whatever it likes."""

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            try:
                self.request.settimeout(5)
                respond(self.request, self.request.recv(65536))
            except OSError:
                pass

    class Server(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    server = Server(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def post(port, path, payload):
    return http_json("POST", f"http://127.0.0.1:{port}{path}", payload)


class SignatureFlood(unittest.TestCase):
    """Anyone can copy a public key from the chain and attach random bytes
    as a signature. Checking it must not freeze the node."""

    def setUp(self):
        self.alice = key("alice")
        self.node = Node(PARAMS, clock=Clock())
        self.addCleanup(self.node.stop)
        extend(self.node.chain, self.alice.addr)
        self.junk = replace(self.alice.pay(MINER, 5, 0), sig=bytes(7856))

    def test_node_stays_responsive_while_a_signature_is_being_checked(self):
        entered, release = threading.Event(), threading.Event()
        real = sig.verify

        def slow(*args):
            entered.set()
            release.wait(10)
            return real(*args)

        outcome = []
        with mock.patch.object(sig, "verify", slow):

            def attack():
                try:
                    self.node.submit_tx(self.junk)
                except Invalid as error:
                    outcome.append(str(error))

            thread = threading.Thread(target=attack)
            thread.start()
            self.assertTrue(entered.wait(5))
            # The check is in progress. Everything else must still work.
            answered = []
            other = threading.Thread(
                target=lambda: answered.append(self.node.handle_get("/status"))
            )
            other.start()
            other.join(2)
            self.assertEqual(len(answered), 1, "the node was frozen behind a signature check")
            self.assertEqual(answered[0][0], 200)
            release.set()
            thread.join(10)
        self.assertEqual(outcome, ["bad signature"])
        self.assertEqual(len(self.node.pool.items), 0)

    def test_only_a_few_checks_run_at_once_and_the_rest_are_turned_away(self):
        entered, release = threading.Event(), threading.Event()
        running, peak, guard = [0], [0], threading.Lock()

        def slow(*args):
            with guard:
                running[0] += 1
                peak[0] = max(peak[0], running[0])
            entered.set()
            release.wait(10)
            with guard:
                running[0] -= 1
            return False

        results, guard2 = [], threading.Lock()

        def attack():
            try:
                self.node.submit_tx(self.junk)
            except Invalid as error:
                with guard2:
                    results.append(str(error))

        with (
            mock.patch.object(sig, "verify", slow),
            mock.patch.object(node_module, "VERIFY_WAIT", 0.3),
        ):
            threads = [threading.Thread(target=attack) for _ in range(20)]
            for t in threads:
                t.start()
            self.assertTrue(entered.wait(5))
            time.sleep(1.0)
            release.set()
            for t in threads:
                t.join(10)
        self.assertLessEqual(peak[0], node_module.VERIFY_SLOTS)
        self.assertEqual(results.count("bad signature"), node_module.VERIFY_SLOTS)
        self.assertEqual(
            results.count("node is busy checking signatures; try again"),
            20 - node_module.VERIFY_SLOTS,
        )

    def test_free_checks_come_before_the_signature(self):
        # No balance, wrong nonce, wrong network: refused without any check at all.
        poor = key("bob")
        cases = [
            replace(poor.pay(MINER, 5, 0), sig=bytes(7856)),
            replace(self.alice.pay(MINER, 5, 40), sig=bytes(7856)),
            replace(
                self.alice.pay(MINER, 5, 0, params=Params(name="other", difficulty_bits=4)),
                sig=bytes(7856),
            ),
            replace(self.alice.pay(MINER, 5, 0), sig=b""),
        ]
        with mock.patch.object(sig, "verify", side_effect=AssertionError("checked")):
            for tx in cases:
                with self.assertRaises(Invalid):
                    self.node.submit_tx(tx)

    def test_sender_of_repeated_junk_is_moved_to_a_slow_lane_not_shut_out(self):
        """Senders are known only by address, and everyone on this machine
        shares 127.0.0.1. So junk earns a slow lane (one check at a time,
        apart from everyone else's four), never a ban: a ban would let any
        local program lock the owner's own wallet out. Found by review."""
        port = self.node.start()
        body = {"tx": self.junk.encode().hex()}
        for _ in range(node_module.STRIKES):
            status, reply = post(port, "/tx", body)
            self.assertEqual((status, reply["error"]), (400, "bad signature"))
        self.assertTrue(self.node.refused("127.0.0.1"))
        # While the slow lane is busy with junk, more junk from that address
        # is turned away at once, and the ordinary lanes stay free.
        entered, release = threading.Event(), threading.Event()
        real = sig.verify

        def slow(*args):
            entered.set()
            release.wait(10)
            return real(*args)

        with (
            mock.patch.object(sig, "verify", slow),
            mock.patch.object(node_module, "VERIFY_WAIT", 0.2),
        ):
            first = threading.Thread(target=post, args=(port, "/tx", body))
            first.start()
            self.assertTrue(entered.wait(5))
            status, reply = post(port, "/tx", body)
            self.assertEqual(status, 429)
            self.assertEqual(self.node._verify_slots._value, node_module.VERIFY_SLOTS)
            release.set()
            first.join(10)
        # An honest payment from the same address still gets through.
        good = self.alice.pay(MINER, 5, 0)
        self.assertEqual(post(port, "/tx", {"tx": good.encode().hex()})[0], 200)

    def test_blocks_without_proof_of_work_cost_nothing_and_lock_nobody_out(self):
        port = self.node.start()
        hard = side_block(self.node.chain, self.node.chain.tip, MINER)
        while int.from_bytes(hard.hash, "big") <= hard.header.target:
            hard = replace(hard, header=replace(hard.header, nonce=hard.header.nonce + 1))
        with mock.patch.object(sig, "verify", side_effect=AssertionError("checked")):
            for _ in range(3 * node_module.STRIKES):
                status, reply = post(port, "/block", {"block": hard.encode().hex()})
                self.assertEqual((status, reply["error"]), (400, "not enough proof-of-work"))
        self.assertFalse(self.node.refused("127.0.0.1"))
        good = self.alice.pay(MINER, 5, 0)
        self.assertEqual(post(port, "/tx", {"tx": good.encode().hex()})[0], 200)

    def test_one_mined_header_buys_no_signature_checks_for_a_swapped_body(self):
        """Found by review: mine one header with made-up roots, then send it
        again and again with fresh bodies of well-signed transactions from
        unfunded keys. Each cost the node a round of OpenSSL."""
        chain = self.node.chain
        honest = side_block(chain, chain.tip, MINER)
        strangers = [key(n).pay(MINER, 5, 0) for n in ("bob", "carol", "dave")]
        with mock.patch.object(sig, "verify", side_effect=AssertionError("checked")):
            # A body the header does not commit to.
            swapped = replace(honest, txs=tuple(strangers))
            with self.assertRaisesRegex(Invalid, "root mismatch"):
                self.node.submit_block(swapped)
            # A header that does commit to it, but whose payments cannot be
            # afforded: refused by the free rules, before any signature.
            from hashchain.chain import mine, tx_root, witness_commitment

            committed = replace(
                swapped,
                header=replace(
                    swapped.header,
                    tx_root=tx_root(swapped.txs),
                    wit_root=witness_commitment(swapped),
                ),
            )
            committed = mine(committed, 0, 10**7)
            with self.assertRaisesRegex(Invalid, "insufficient balance"):
                self.node.submit_block(committed)
            # And one whose payments are fine but whose state root is a lie.
            paying = replace(honest, txs=(self.alice.pay(MINER, 5, 0),))
            paying = mine(
                replace(
                    paying,
                    header=replace(
                        paying.header,
                        tx_root=tx_root(paying.txs),
                        wit_root=witness_commitment(paying),
                    ),
                ),
                0,
                10**7,
            )
            with self.assertRaisesRegex(Invalid, "state root"):
                self.node.submit_block(paying)
        self.assertEqual(self.node.chain.height, 1)


class SlowAndCostlyRequests(unittest.TestCase):
    """Second review: ways to hold the node's connections or its lock."""

    def setUp(self):
        self.node = Node(PARAMS, clock=Clock())
        self.addCleanup(self.node.stop)
        for _ in range(3):
            extend(self.node.chain, MINER)
        self.port = self.node.start()
        self.url = f"http://127.0.0.1:{self.port}"

    def test_dripped_request_headers_cannot_hold_every_connection(self):
        with mock.patch.object(net, "REQUEST_DEADLINE", 1.5):
            sockets = []
            for _ in range(net.MAX_CONNECTIONS):
                try:
                    connection = socket.create_connection(("127.0.0.1", self.port))
                    connection.sendall(b"GET /status HTTP/1.1\r\nX-A: ")
                except OSError:
                    continue
                sockets.append(connection)
            self.addCleanup(lambda: [c.close() for c in sockets])
            deadline, answered = time.time() + 12, None
            while time.time() < deadline and answered != 200:
                for connection in sockets:  # one more byte each: never idle
                    try:
                        connection.sendall(b"a")
                    except OSError:
                        pass
                try:
                    answered = http_json("GET", self.url + "/status")[0]
                except (OSError, ValueError):
                    answered = None
                time.sleep(0.3)
            self.assertEqual(answered, 200, "64 dripping connections kept the node unreachable")

    def test_peer_that_drips_its_response_headers_is_cut_off(self):
        def drip(connection, _):
            connection.sendall(b"HTTP/1.1 200 OK\r\nX-A: ")
            for _ in range(100):
                connection.sendall(b"a")
                time.sleep(0.2)

        server, url = raw_server(drip)
        self.addCleanup(lambda s=server: (s.shutdown(), s.server_close()))
        with mock.patch.object(net, "HTTP_DEADLINE", 1):
            start = time.time()
            with self.assertRaises((OSError, ValueError)):
                http_json("GET", url + "/status")
            self.assertLess(time.time() - start, 5)

    def test_header_requests_do_not_read_block_bodies(self):
        import tempfile

        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        n = Node(PARAMS, folder.name, clock=Clock())
        self.addCleanup(n.stop)
        for _ in range(30):
            extend(n.chain, MINER)
        n._store._cache.clear()
        with mock.patch.object(n._store, "get", side_effect=AssertionError("read a block body")):
            status, reply = n.handle_get("/headers/from/1")
        self.assertEqual((status, len(reply["headers"])), (200, 30))

    def test_stranger_junk_is_refused_before_the_full_pool_is_scanned(self):
        alice = key("alice")
        extend(self.node.chain, alice.addr)
        self.node.submit_tx(alice.pay(MINER, 5, 0, fee=3))
        junk = replace(key("dave").pay(MINER, 5, 0), sig=bytes(7856))  # no account at all
        with (
            mock.patch.object(pool, "MAX_COUNT", 1),
            mock.patch.object(self.node.pool, "_make_room", side_effect=AssertionError("scanned")),
        ):
            with self.assertRaisesRegex(Invalid, "insufficient balance"):
                self.node.submit_tx(junk)

    def test_pool_is_limited_in_bytes_as_well_as_in_count(self):
        alice, bob = key("alice"), key("bob")
        for k in (alice, bob):
            extend(self.node.chain, k.addr)
        first = alice.pay(MINER, 5, 0, fee=3)
        self.node.submit_tx(first)
        with mock.patch.object(pool, "MAX_BYTES", len(first.encode()) + 100):
            with self.assertRaisesRegex(Invalid, "pool is full"):
                self.node.submit_tx(bob.pay(MINER, 5, 0, fee=3))
            better = bob.pay(MINER, 5, 0, fee=9)
            self.node.submit_tx(better)
        self.assertEqual(list(self.node.pool.items), [(bob.addr, 0)])

    def test_pool_recheck_skips_what_cannot_have_changed(self):
        alice, bob = key("alice"), key("bob")
        for k in (alice, bob):
            extend(self.node.chain, k.addr)
        self.node.submit_tx(alice.pay(MINER, 5, 0))
        self.node.submit_tx(bob.pay(MINER, 5, 0))
        real, calls = pool.apply_tx, []

        def counting(state, tx, *args, **kwargs):
            calls.append(tx.sender)
            return real(state, tx, *args, **kwargs)

        with mock.patch.object(pool, "apply_tx", counting):
            block = mine_on(self.node, bytes([9]) * 32)  # touches neither sender
            self.node.submit_block(block, relay=False)
        self.assertEqual(calls, [])
        self.assertEqual(len(self.node.pool.items), 2)


class HostilePeers(unittest.TestCase):
    def setUp(self):
        self.honest = Node(PARAMS, clock=Clock())
        self.addCleanup(self.honest.stop)
        for _ in range(3):
            extend(self.honest.chain, MINER)
        self.honest_url = f"http://127.0.0.1:{self.honest.start()}"

    def victim_reaches_honest_height(self, hostile_url, wait=8.0):
        victim = Node(PARAMS, peers=[hostile_url, self.honest_url], clock=Clock())
        self.addCleanup(victim.stop)
        with mock.patch.object(node_module, "SYNC_INTERVAL", 0.1):
            victim.start()
            deadline = time.time() + wait
            while time.time() < deadline and victim.chain.height < 3:
                time.sleep(0.05)
        return victim.chain.height

    def test_reply_that_is_not_http(self):
        server, url = raw_server(lambda c, _: c.sendall(b"NOT-HTTP AT ALL\r\n\r\n"))
        self.addCleanup(lambda s=server: (s.shutdown(), s.server_close()))
        with self.assertRaises(OSError):
            http_json("GET", url + "/status")
        self.assertEqual(self.victim_reaches_honest_height(url), 3)

    def test_deeply_nested_json(self):
        body = b"[" * 200_000
        head = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body)
        server, url = raw_server(lambda c, _: c.sendall(head + body))
        self.addCleanup(lambda s=server: (s.shutdown(), s.server_close()))
        with self.assertRaises(ValueError):
            http_json("GET", url + "/status")
        self.assertEqual(self.victim_reaches_honest_height(url), 3)

    def test_wrong_types_everywhere(self):
        for body in (
            b'{"chain_id": 5, "work": []}',
            b'{"work": "x"}',
            b"[]",
            b"null",
            b'"s"',
            json.dumps({"chain_id": PARAMS.chain_id.hex(), "work": "9" * 400}).encode(),
        ):
            head = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body)
            server, url = raw_server(lambda c, _, h=head, b=body: c.sendall(h + b))
            self.addCleanup(lambda s=server: (s.shutdown(), s.server_close()))
            self.assertEqual(self.victim_reaches_honest_height(url), 3)

    def test_peer_that_drips_one_byte_at_a_time(self):
        def drip(connection, _):
            connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 3000000\r\n\r\n")
            for _ in range(200):
                connection.sendall(b"x")
                time.sleep(0.2)

        server, url = raw_server(drip)
        self.addCleanup(lambda s=server: (s.shutdown(), s.server_close()))
        with mock.patch.object(net, "HTTP_DEADLINE", 1):
            start = time.time()
            with self.assertRaises(OSError):
                http_json("GET", url + "/status")
            self.assertLess(time.time() - start, 5)
        # And while one peer stalls, the other is still followed.
        self.assertEqual(self.victim_reaches_honest_height(url), 3)

    def test_redirect_is_not_followed(self):
        seen = []
        inner, inner_url = raw_server(
            lambda c, request: (
                seen.append(request),
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"),
            )
        )
        self.addCleanup(lambda: (inner.shutdown(), inner.server_close()))
        redirect = (
            b"HTTP/1.1 302 Found\r\nLocation: "
            + inner_url.encode()
            + b"/admin/secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        outer, outer_url = raw_server(lambda c, _: c.sendall(redirect))
        self.addCleanup(lambda: (outer.shutdown(), outer.server_close()))
        for method, payload in (("GET", None), ("POST", {"tx": "00"})):
            try:
                status, _ = http_json(method, outer_url + "/status", payload)
                self.assertNotEqual(status, 200)
            except (OSError, ValueError):
                pass
        self.assertEqual(seen, [], "the node followed a redirect to another service")

    def test_slow_request_body_is_cut_off(self):
        port = int(self.honest_url.rsplit(":", 1)[1])
        with mock.patch.object(net, "BODY_DEADLINE", 1):
            connection = socket.create_connection(("127.0.0.1", port))
            self.addCleanup(connection.close)
            connection.sendall(b"POST /tx HTTP/1.1\r\nContent-Length: 100000\r\n\r\n")
            start = time.time()
            connection.settimeout(8)
            reply = b""
            try:
                for _ in range(40):
                    connection.sendall(b"x")
                    time.sleep(0.1)
                reply = connection.recv(200)
            except OSError:
                pass
            self.assertLess(time.time() - start, 7)
            self.assertTrue(reply == b"" or b" 408 " in reply)
        self.assertEqual(http_json("GET", self.honest_url + "/status")[0], 200)

    def test_nested_json_in_a_request_gets_a_plain_refusal(self):
        port = int(self.honest_url.rsplit(":", 1)[1])
        body = b"[" * 100_000
        connection = socket.create_connection(("127.0.0.1", port))
        self.addCleanup(connection.close)
        connection.sendall(b"POST /tx HTTP/1.1\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
        connection.settimeout(5)
        self.assertIn(b" 400 ", connection.recv(200))


class CheapSideChains(unittest.TestCase):
    """Height is not work: easy blocks must not be stored just for being tall."""

    def test_pushed_block_with_little_work_behind_it_is_refused(self):
        n = Node(PARAMS, clock=Clock())
        self.addCleanup(n.stop)
        for _ in range(node_module.MAX_PUSH_DEPTH + 30):
            extend(n.chain, MINER)
        stored = len(n.chain.headers)
        early = side_block(n.chain, n.chain.main[3], bytes([9]) * 32)
        early = replace(early, header=replace(early.header, height=4))
        # Re-date it to "now" so only the work rule can refuse it, and make
        # the height rule irrelevant by lowering the push depth check.
        with mock.patch.object(node_module, "MAX_PUSH_DEPTH", node_module.MAX_PUSH_DEPTH):
            with self.assertRaisesRegex(Invalid, "below the tip|too little work"):
                n.submit_block(early)
        self.assertEqual(len(n.chain.headers), stored)
        # A fork near the tip is real competition and is kept.
        near = side_block(n.chain, n.chain.main[-3], bytes([9]) * 32)
        self.assertTrue(n.submit_block(near))
        # Through sync, where the whole branch has shown more work, depth is no bar.
        self.assertTrue(n.submit_block(early, earned=True))

    def test_work_rule_alone_refuses_an_easy_chain_as_tall_as_ours(self):
        # A chain of easy blocks that keeps pace with our height. The height
        # rule cannot see it; the work rule must. Simulated with a chain
        # object whose recorded work makes the side branch light.
        n = Node(PARAMS, clock=Clock())
        self.addCleanup(n.stop)
        for _ in range(node_module.MAX_PUSH_DEPTH + 30):
            extend(n.chain, MINER)
        parent = n.chain.main[-2]
        block = side_block(n.chain, parent, bytes([9]) * 32)
        n.chain.work[parent] = 5  # as if everything under it had been easy
        with self.assertRaisesRegex(Invalid, "too little work"):
            n.submit_block(block)
        self.assertNotIn(block.hash, n.chain.headers)

    def test_difficulty_cannot_be_walked_down_to_nothing(self):
        params = Params(name="floor", difficulty_bits=20)
        self.assertEqual(work_of(params.easiest_target), work_of(params.initial_target) // 256)
        # The attacker dates each block a day after the last, for 400 blocks.
        headers, prev = {}, None
        cursor = Header(
            params.chain_id,
            0,
            bytes(32),
            bytes(32),
            bytes(32),
            bytes(32),
            0,
            params.initial_target,
            bytes(32),
            0,
        )
        headers[cursor.hash] = cursor
        easiest = 0
        for height in range(1, 400):
            target = compute_next_target(params, cursor, headers.get)
            easiest = max(easiest, target)
            cursor = Header(
                params.chain_id,
                height,
                cursor.hash,
                bytes(32),
                bytes(32),
                bytes(32),
                cursor.timestamp + 86_400,
                target,
                bytes(32),
                0,
            )
            headers[cursor.hash] = cursor
        self.assertEqual(easiest, params.easiest_target)
        # Holding the floor needs slow timestamps. Dated one second apart,
        # the blocks steadily become dearer, and within a few hundred are
        # dearer than honest ones.
        for height in range(400, 900):
            target = compute_next_target(params, cursor, headers.get)
            cursor = Header(
                params.chain_id,
                height,
                cursor.hash,
                bytes(32),
                bytes(32),
                bytes(32),
                cursor.timestamp + 1,
                target,
                bytes(32),
                0,
            )
            headers[cursor.hash] = cursor
        self.assertLess(compute_next_target(params, cursor, headers.get), params.initial_target)

    def test_no_block_may_be_dated_before_the_network_began(self):
        params = Params(name="dated", difficulty_bits=4, genesis_time=1_700_000_000)
        from hashchain.chain import Chain, mine

        chain = Chain(params, clock=lambda: 1_700_000_500)
        self.assertEqual(chain.genesis.header.timestamp, 1_700_000_000)
        self.assertNotEqual(params.chain_id, replace(params, genesis_time=0).chain_id)
        good = mine(chain.build_block(MINER), 0, 10**7)
        for stamp in (0, 1_000_000, 1_699_999_999, 1_700_000_000):
            early = mine(replace(good, header=replace(good.header, timestamp=stamp)), 0, 10**7)
            with self.assertRaisesRegex(Invalid, "timestamp"):
                chain.add_block(early)
        self.assertTrue(chain.add_block(good))


class RememberedChecks(unittest.TestCase):
    def test_a_signature_is_paid_for_once(self):
        alice = key("alice")
        n = Node(PARAMS, clock=Clock())
        self.addCleanup(n.stop)
        extend(n.chain, alice.addr)
        tx = alice.pay(MINER, 7, 0)
        n.submit_tx(tx)
        with (
            mock.patch.object(sig, "_run", side_effect=AssertionError("ran OpenSSL again")),
            mock.patch.object(sig, "_library", side_effect=AssertionError("asked OpenSSL again")),
        ):
            block = extend(n.chain, MINER, [tx])
            other = Node(PARAMS, clock=Clock())
            self.addCleanup(other.stop)
            other.chain.add_block(n.chain.blocks[n.chain.main[1]])
            self.assertTrue(other.submit_block(block))

    def test_remembered_check_does_not_cover_a_different_signature_or_message(self):
        alice = key("alice")
        tx = alice.pay(MINER, 7, 0)
        self.assertTrue(sig.verify(tx.suite, tx.pubkey, tx.signing_message(), tx.sig))
        flipped = bytearray(tx.sig)
        flipped[50] ^= 1
        self.assertFalse(sig.verify(tx.suite, tx.pubkey, tx.signing_message(), bytes(flipped)))
        other = Tx(tx.chain_id, tx.suite, tx.pubkey, 1, tx.fee, tx.outputs)
        self.assertFalse(sig.verify(tx.suite, tx.pubkey, other.signing_message(), tx.sig))


if __name__ == "__main__":
    unittest.main()


class RulesFoundByReview(unittest.TestCase):
    def test_old_proof_requests_do_not_make_the_node_replay_blocks(self):
        from hashchain import chain as chain_module

        n = Node(PARAMS, clock=Clock())
        self.addCleanup(n.stop)
        for _ in range(300):
            extend(n.chain, MINER)
        self.assertGreaterEqual(chain_module.STATE_CACHE, node_module.PROOF_DEPTH + 1)
        replays, real = [0], chain_module._apply_block

        def counting(*args, **kwargs):
            replays[0] += 1
            return real(*args, **kwargs)

        addr = MINER.hex()
        with mock.patch.object(chain_module, "_apply_block", counting):
            # The attacker asks for the oldest allowed blocks, newest first.
            for height in range(299, 300 - node_module.PROOF_DEPTH, -1):
                status, _ = n.handle_get(f"/proof/account/{addr}/{n.chain.main[height].hex()}")
                self.assertEqual(status, 200)
            self.assertEqual(replays[0], 0)
            # Even with every snapshot gone (as after a restart), the whole
            # sweep costs one pass over the blocks, not one pass per request.
            n.chain._recent.clear()
            for height in range(299, 300 - node_module.PROOF_DEPTH, -1):
                n.handle_get(f"/proof/account/{addr}/{n.chain.main[height].hex()}")
            self.assertLessEqual(replays[0], 300)
            n.chain.account(MINER)
            before = replays[0]
            for height in range(299, 300 - node_module.PROOF_DEPTH, -1):
                n.handle_get(f"/proof/account/{addr}/{n.chain.main[height].hex()}")
            n.chain.account(MINER)  # the node's own reads were not pushed out
            self.assertEqual(replays[0], before)

    def test_escrow_cannot_open_an_account_with_dust(self):
        from hashchain.chain import LOCK, ZERO_HASH, Chain, apply_tx
        import hashlib

        params = Params(name="dust", difficulty_bits=4, min_new_account=1000)
        alice = key("alice")
        chain = Chain(params, Clock())
        extend(chain, alice.addr)
        fresh, secret = bytes([0x55]) * 32, bytes(32)
        lock = (LOCK, ZERO_HASH, 1, fresh, hashlib.sha256(secret).digest(), 50)
        with self.assertRaisesRegex(Invalid, "too small to open"):
            apply_tx(chain.state().copy(), alice.act(lock, 0, params=params), params, height=2)
        # Enough to open an account, or to an account that exists: allowed.
        big = (LOCK, ZERO_HASH, 1000, fresh, hashlib.sha256(secret).digest(), 50)
        apply_tx(chain.state().copy(), alice.act(big, 0, params=params), params, height=2)
        to_self = (LOCK, ZERO_HASH, 1, alice.addr, hashlib.sha256(secret).digest(), 50)
        apply_tx(chain.state().copy(), alice.act(to_self, 0, params=params), params, height=2)

    def test_key_with_no_account_cannot_open_one_for_free(self):
        from hashchain.chain import REFUND, apply_tx

        nobody = key("carol")
        n = Node(PARAMS, clock=Clock())
        self.addCleanup(n.stop)
        extend(n.chain, MINER)
        state = n.chain.state().copy()
        root = state.root()
        for tx in (nobody.act((REFUND, bytes(32)), 0, fee=0), nobody.pay(MINER, 1, 0, fee=0)):
            with self.assertRaises(Invalid):
                apply_tx(state, tx, PARAMS, height=2)
        self.assertEqual(state.root(), root)
        self.assertNotIn(nobody.addr, state)

    def test_storage_cost_is_burned_and_cannot_be_dodged(self):
        from hashchain.chain import ISSUE, TRANSFER, Chain, apply_tx
        from hashchain.encoding import H

        params = Params(name="cost", difficulty_bits=4, entry_cost=700)
        alice, bob = key("alice"), key("bob")
        chain = Chain(params, Clock())
        extend(chain, alice.addr)
        state = chain.state().copy()

        def coin(s):
            return sum(v[0] for k, v in s.items() if len(k) == 32)

        start = coin(state)
        issue = alice.act((ISSUE, b"gold", 100), 0, fee=3, params=params)
        apply_tx(state, issue, params, height=2)
        token = H(b"token", issue.txid)
        # token + first balance; fee goes to a miner Paying two new holders burns twice; paying an
        # existing holder burns nothing.
        self.assertEqual(coin(state), start - 3 - 2 * 700)
        apply_tx(
            state,
            alice.act(
                (TRANSFER, token), 1, fee=0, params=params, outputs=[(bob.addr, 5), (MINER, 5)]
            ),
            params,
            height=2,
        )
        self.assertEqual(coin(state), start - 3 - 4 * 700)
        apply_tx(
            state,
            alice.act((TRANSFER, token), 2, fee=0, params=params, outputs=[(bob.addr, 5)]),
            params,
            height=2,
        )
        self.assertEqual(coin(state), start - 3 - 4 * 700)
        # A sender who cannot pay the burn is refused, and nothing changes.
        poor = state.copy()
        poor[alice.addr] = (699, 3)
        root = poor.root()
        with self.assertRaisesRegex(Invalid, "storage cost"):
            apply_tx(
                poor,
                alice.act(
                    (TRANSFER, token), 3, fee=0, params=params, outputs=[(bytes([1]) * 32, 5)]
                ),
                params,
                height=2,
            )
        self.assertEqual(poor.root(), root)
        # The cost is part of the network's identity.
        self.assertNotEqual(params.chain_id, replace(params, entry_cost=0).chain_id)


class PendingPoolStaysCurrent(unittest.TestCase):
    """O18: a pending claim or refund that can no longer succeed must not sit
    in the pool, blocking its sender's later payments."""

    def test_claim_that_missed_its_deadline_leaves_the_pool(self):
        import hashlib
        from hashchain.chain import CLAIM, LOCK, ZERO_HASH
        from hashchain.encoding import H

        alice, bob = key("alice"), key("bob")
        n = Node(PARAMS, clock=Clock())
        self.addCleanup(n.stop)
        for k in (alice, bob):
            n.submit_block(mine_on(n, k.addr), relay=False)
        secret = bytes(range(32))
        lock = alice.act((LOCK, ZERO_HASH, 500, bob.addr, hashlib.sha256(secret).digest(), 5), 0)
        n.submit_tx(lock)
        n.submit_block(mine_on(n, MINER, [lock]), relay=False)  # height 3
        claim = bob.act((CLAIM, H(b"escrow", lock.txid), secret), 0)
        n.submit_tx(claim)
        self.assertIn((bob.addr, 0), n.pool.items)
        # Miners ignore the claim until the deadline (block 5) has gone by.
        for _ in range(3):
            n.submit_block(mine_on(n, MINER), relay=False)
        self.assertEqual(n.chain.height, 6)
        self.assertNotIn((bob.addr, 0), n.pool.items)
        # Bob's place in line is free again, with no need to outbid the dead claim.
        pay = bob.pay(MINER, 5, 0, fee=claim.fee)
        n.submit_tx(pay)
        self.assertEqual(n.pool.items[(bob.addr, 0)].tx.txid, pay.txid)

    def test_payment_that_became_unaffordable_leaves_the_pool(self):
        alice = key("alice")
        n = Node(PARAMS, clock=Clock())
        self.addCleanup(n.stop)
        n.submit_block(mine_on(n, alice.addr), relay=False)
        spend_all = alice.pay(MINER, PARAMS.reward - 1, 0, fee=1)
        small, later = alice.pay(MINER, 10, 0, fee=1), alice.pay(MINER, 1000, 1, fee=1)
        n.submit_tx(small)
        n.submit_tx(later)  # valid on arrival: the balance covers both
        n.submit_block(mine_on(n, MINER, [spend_all]), relay=False)  # a rival for number 0 is mined
        self.assertEqual(n.pool.items, {})

    def test_valid_pending_payments_are_kept(self):
        alice = key("alice")
        n = Node(PARAMS, clock=Clock())
        self.addCleanup(n.stop)
        n.submit_block(mine_on(n, alice.addr), relay=False)
        first, second = alice.pay(MINER, 5, 0), alice.pay(MINER, 6, 1)
        n.submit_tx(first)
        n.submit_tx(second)
        n.submit_block(mine_on(n, MINER, [first]), relay=False)
        self.assertEqual(list(n.pool.items), [(alice.addr, 1)])


def mine_on(n, miner, txs=()):
    from hashchain.chain import mine

    return mine(n.chain.build_block(miner, txs), 0, 10**7)


class ThirdReview(unittest.TestCase):
    def test_one_block_with_a_junk_signature_cannot_be_replayed_for_more_checks(self):
        """One mined block whose single payment carries random bytes as its
        signature passed every free check, was never stored, and so could
        be sent again for ever: 1,384 OpenSSL runs in eight seconds."""
        from hashchain.chain import mine, tx_root, witness_commitment

        alice = key("alice")
        n = Node(PARAMS, clock=Clock())
        self.addCleanup(n.stop)
        extend(n.chain, alice.addr)
        port = n.start()
        honest = n.chain.build_block(MINER, [alice.pay(MINER, 5, 0)])
        junk = replace(honest, txs=(replace(honest.txs[0], sig=bytes(7856)),))
        junk = mine(
            replace(junk, header=replace(junk.header, wit_root=witness_commitment(junk))), 0, 10**7
        )
        self.assertEqual(junk.header.tx_root, tx_root(junk.txs))
        runs, real = [0], sig.verify

        def counting(*args):
            runs[0] += 1
            return real(*args)

        body = {"block": junk.encode().hex()}
        with mock.patch.object(sig, "verify", counting):
            for _ in range(30):
                status, reply = post(port, "/block", body)
                self.assertEqual((status, reply["error"]), (400, "bad signature"))
        self.assertEqual(runs[0], 1)
        self.assertTrue(n.refused("127.0.0.1"))  # and its sender is in the slow lane
        self.assertNotIn(junk.hash, n.chain.headers)
        # The refusal is short-lived, in case our own OpenSSL was at fault.
        with (
            mock.patch.object(node_module, "BAD_BLOCK_SECONDS", 0),
            mock.patch.object(sig, "verify", counting),
        ):
            post(port, "/block", body)
        self.assertEqual(runs[0], 2)
        # The honest block with the same payments is unaffected.
        self.assertTrue(n.submit_block(mine(honest, 0, 10**7), relay=False))


class FourthReview(unittest.TestCase):
    def test_peer_repeating_headers_we_hold_cannot_keep_sync_busy_for_ever(self):
        honest = Node(PARAMS, clock=Clock())
        self.addCleanup(honest.stop)
        for _ in range(3):
            extend(honest.chain, MINER)
        known = [honest.chain.headers[h].encode().hex() for h in honest.chain.main[1:]]
        status = json.dumps({"chain_id": PARAMS.chain_id.hex(), "work": str(10**30)}).encode()
        headers = json.dumps({"headers": (known * 200)[:500]}).encode()
        served = [0]

        def respond(connection, request):
            served[0] += 1
            body = status if b"/status" in request else headers
            connection.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n"
                b"Connection: close\r\n\r\n" % len(body) + body
            )

        server, url = raw_server(respond)
        self.addCleanup(lambda: (server.shutdown(), server.server_close()))
        done = []
        worker = threading.Thread(target=lambda: done.append(honest._sync_from(url)), daemon=True)
        worker.start()
        worker.join(60)
        self.assertFalse(worker.is_alive(), "sync never returned")
        self.assertLessEqual(served[0], 10)

    def test_block_whose_proof_fails_is_remembered_and_its_sender_slowed(self):
        """On the experimental network one mined block with junk proof bytes
        could be sent again without limit, each time costing a proof check
        and, in the default audit mode, a round of requests to every peer."""
        n = Node(PARAMS, clock=Clock())
        self.addCleanup(n.stop)
        extend(n.chain, MINER)
        port = n.start()
        block = side_block(n.chain, n.chain.tip, MINER)
        calls = [0]

        def failing(candidate, **kwargs):
            calls[0] += 1
            raise Invalid("aggregate proof does not cover the unsigned transactions")

        body = {"block": block.encode().hex()}
        with mock.patch.object(n.chain, "add_block", failing):
            for _ in range(20):
                status, reply = post(port, "/block", body)
                self.assertEqual(status, 400)
        self.assertEqual(calls[0], 1)
        self.assertTrue(n.refused("127.0.0.1"))
        with mock.patch.object(node_module, "BAD_BLOCK_SECONDS", 0):
            self.assertTrue(n.submit_block(block, relay=False))  # the block itself was fine

    def test_resending_a_merged_block_does_not_ask_every_peer_each_time(self):
        """Default audit mode looks for the signatures a proof replaced by
        asking peers. One block sent ten times cost eighty requests."""
        n = Node(PARAMS, clock=Clock(), audit="report")
        self.addCleanup(n.stop)
        extend(n.chain, MINER)
        block = replace(side_block(n.chain, n.chain.tip, MINER), proof=b"p")
        asked = []
        looked = []

        def lookup(block, source=None, ask_peers=True):
            looked.append(ask_peers)  # every call still tries our own pool, which is free
            if ask_peers:
                asked.append(1)

        with (
            mock.patch.object(n, "_find_witnesses", lookup),
            mock.patch.object(n.chain, "add_block", side_effect=Invalid("x")),
            mock.patch.object(node_module, "check_header"),
            mock.patch.object(
                node_module, "witness_commitment", return_value=block.header.wit_root
            ),
        ):
            for _ in range(10):
                with self.assertRaises(Invalid):
                    n.submit_block(block, relay=False)
            self.assertEqual(len(asked), 1)
            self.assertEqual(looked, [True] + [False] * 9)  # the pool was tried all ten times
            with mock.patch.object(node_module, "WITNESS_RETRY_SECONDS", 0):
                with self.assertRaises(Invalid):
                    n.submit_block(block, relay=False)
            self.assertEqual(len(asked), 2)  # a pause in looking, not a refusal


class FifthReview(unittest.TestCase):
    def test_node_on_a_long_fork_can_still_find_its_way_back(self):
        """The search for where a peer's chain joins ours can land well
        before the fork. Counting those known headers against the limit for
        new ones left a node on a long fork stuck for good."""
        clock = Clock()
        peer = Node(PARAMS, clock=clock)
        self.addCleanup(peer.stop)
        for _ in range(80):
            extend(peer.chain, MINER)
        ours = Node(PARAMS, clock=clock)
        self.addCleanup(ours.stop)
        for h in peer.chain.main[1:]:
            ours.chain.add_block(peer.chain.blocks[h])
        for _ in range(70):
            extend(ours.chain, bytes([8]) * 32)  # our own fork, 70 long
        for _ in range(85):
            extend(peer.chain, MINER)  # theirs is heavier
        url = f"http://127.0.0.1:{peer.start()}"
        # The search steps back 1, 2, 4... from height 151 and lands at 24:
        # 57 headers we already hold come before the 85 new ones.
        with (
            mock.patch.object(node_module, "MAX_HEADERS_PER_REPLY", 4),
            mock.patch.object(node_module, "SYNC_MAX_BLOCKS", 100),
        ):
            for _ in range(6):
                ours._sync_from(url)
        self.assertEqual(ours.chain.tip, peer.chain.tip)


class PendingPaymentsSurvive(unittest.TestCase):
    """From the soak test: a sixth of accepted payments were never mined,
    because a node that was killed forgot its pending pool."""

    def setUp(self):
        import tempfile

        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.alice = key("alice")

    def node(self, **kwargs):
        n = Node(PARAMS, self.folder.name, clock=Clock(), **kwargs)
        self.addCleanup(n.stop)
        return n

    def test_pool_is_read_back_after_a_kill(self):
        n = self.node()
        extend(n.chain, self.alice.addr)
        first, second = self.alice.pay(MINER, 5, 0), self.alice.pay(MINER, 6, 1)
        n.submit_tx(first)
        n.submit_tx(second)
        n._save_pool()
        n._store.close()  # a kill: no orderly stop, the lock file goes with the process
        n._close_files()
        again = self.node()
        self.assertEqual(sorted(again.pool.items), [(self.alice.addr, 0), (self.alice.addr, 1)])
        block = mine_on(again, MINER, list(again.pool.payments()))
        self.assertTrue(again.submit_block(block, relay=False))
        self.assertEqual(again.chain.account(self.alice.addr)[1], 2)

    def test_saved_pool_is_trusted_no_more_than_a_stranger(self):
        import os
        import struct

        n = self.node()
        extend(n.chain, self.alice.addr)
        good = self.alice.pay(MINER, 5, 0)
        forged = replace(self.alice.pay(MINER, 40_000_000, 1), sig=bytes(7856))
        unfunded = key("dave").pay(MINER, 5, 0)
        n.stop()
        with open(os.path.join(self.folder.name, "pool.dat"), "wb") as f:
            for raw in (forged.encode(), b"junk", good.encode(), unfunded.encode()):
                f.write(struct.pack(">I", len(raw)) + raw)
            f.write(struct.pack(">I", 10**9) + b"cut short")
        again = self.node()
        self.assertEqual(list(again.pool.items), [(self.alice.addr, 0)])
        self.assertEqual(again.pool.items[(self.alice.addr, 0)].tx.txid, good.txid)

    def test_pending_payments_are_offered_to_peers_again(self):
        miner = Node(PARAMS, clock=Clock())
        self.addCleanup(miner.stop)
        extend(miner.chain, self.alice.addr)
        url = f"http://127.0.0.1:{miner.start()}"
        with mock.patch.object(node_module, "POOL_RESEND_SECONDS", 0.3):
            holder = Node(PARAMS, clock=Clock())
            self.addCleanup(holder.stop)
            holder.chain.add_block(miner.chain.blocks[miner.chain.main[1]])
            holder.submit_tx(self.alice.pay(MINER, 5, 0))  # no peers yet: nobody else hears of it
            self.assertEqual(miner.pool.items, {})
            holder.peers = [url]  # the peer comes back
            holder.start()
            deadline = time.time() + 8
            while time.time() < deadline and not miner.pool.items:
                time.sleep(0.1)
        self.assertEqual(list(miner.pool.items), [(self.alice.addr, 0)])


class SixthReview(unittest.TestCase):
    def setUp(self):
        import tempfile

        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.alice = key("alice")

    def test_status_requests_do_not_choose_peers(self):
        n = Node(PARAMS, clock=Clock(), discover=True, peers=["http://203.0.113.5:8001"])
        self.addCleanup(n.stop)
        calls = []
        real = n.book.outbound
        n.book.outbound = lambda: (calls.append(1), real())[1]
        first = n.targets(choose=True)
        for _ in range(50):
            self.assertEqual(n.handle_get("/status")[0], 200)
            n._tell_peers("/tx", {"tx": "00"})
        self.assertEqual(len(calls), 1)
        self.assertEqual(n.targets(), first)

    def test_resend_is_small_and_in_order(self):
        """Found by the sixth review: the whole pool went to every peer at
        once, a thousand requests in a burst that pushed honest ones out."""
        got, lock = [], threading.Lock()

        def respond(connection, request):
            body = request
            while b"\r\n\r\n" not in body:
                body += connection.recv(65536)
            head, _, rest = body.partition(b"\r\n\r\n")
            length = int(
                [
                    line.split(b":")[1]
                    for line in head.split(b"\r\n")
                    if line.lower().startswith(b"content-length")
                ][0]
            )
            while len(rest) < length:
                rest += connection.recv(65536)
            asked, answer = json.loads(rest), b"{}"
            if b"/have" in head:
                answer = b'{"want": [0, 1]}'
            else:
                with lock:
                    got.extend(asked["txs"])
            connection.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s"
                % (len(answer), answer)
            )

        server, url = raw_server(respond)
        self.addCleanup(lambda: (server.shutdown(), server.server_close()))
        n = Node(PARAMS, clock=Clock())
        self.addCleanup(n.stop)
        extend(n.chain, self.alice.addr)
        ready = self.alice.pay(MINER, 5, 0)
        later = self.alice.pay(MINER, 6, 1)  # behind `ready`: a peer needs them in order
        for tx in (ready, later):
            n.submit_tx(tx)
        n.peers = [url]
        n._running = True
        with mock.patch.object(node_module, "RESEND_MAX", 40):
            n._offer_again()
        deadline = time.time() + 30
        while time.time() < deadline and not got:
            time.sleep(0.05)
        time.sleep(0.3)
        n._running = False
        # in number order
        self.assertEqual([unpack(text) for text in got], [ready.encode(), later.encode()])

    def test_payments_ahead_of_a_gap_cannot_be_parked_in_the_pool(self):
        """Sixth and seventh reviews: a payment numbered ahead of a gap can
        never be mined and pays no fee. Dropping such payments after an
        hour did not help: the same bytes were accepted again at once. They
        are now refused, and cleared if a gap opens under them."""
        n = Node(PARAMS, clock=Clock())
        self.addCleanup(n.stop)
        extend(n.chain, self.alice.addr)
        pays = [self.alice.pay(MINER, 5 + i, i) for i in range(4)]
        for gapped in (pays[1], pays[3]):
            with self.assertRaisesRegex(Invalid, "earlier payment from this sender is missing"):
                n.submit_tx(gapped)
        self.assertEqual(n.pool.items, {})
        for tx in pays:
            n.submit_tx(tx)  # in order, all four are welcome
        del n.pool.items[(self.alice.addr, 1)]  # number 1 is outbid and evicted
        n.submit_block(mine_on(n, MINER), relay=False)
        self.assertEqual(list(n.pool.items), [(self.alice.addr, 0)])
        with self.assertRaisesRegex(Invalid, "earlier payment"):
            n.submit_tx(pays[2])  # and cannot be put straight back

    def test_planted_links_in_the_data_folder_are_not_followed(self):
        import os

        victim = os.path.join(self.folder.name, "precious")
        with open(victim, "w") as f:
            f.write("precious data")
        data = os.path.join(self.folder.name, "data")
        os.makedirs(data)
        for name in ("LOCK", "blocks.dat"):
            link = os.path.join(data, name)
            os.symlink(victim, link)
            with self.assertRaises((OSError, RuntimeError)):
                Node(PARAMS, data, clock=Clock())
            os.unlink(link)
            with open(victim) as f:
                self.assertEqual(f.read(), "precious data", name)
            for leftover in os.listdir(data):
                os.unlink(os.path.join(data, leftover))


class SeventhReviewNode(unittest.TestCase):
    def setUp(self):
        import tempfile

        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)

    def test_largest_valid_block_can_still_be_fetched(self):
        """The reply that nodes and wallets fetch blocks with carried a
        summary of every payment; for the largest valid block it exceeded
        the size any reply may have, so nobody could sync past such a block."""
        from hashchain.chain import MAX_BLOCK_BYTES, Block, Tx

        n = Node(PARAMS, clock=Clock())
        self.addCleanup(n.stop)
        extend(n.chain, MINER)
        tip = n.chain.blocks[n.chain.tip]
        txs = tuple(
            Tx(
                PARAMS.chain_id,
                1,
                bytes(32),
                i,
                1,
                tuple((bytes([j]) * 32, 5) for j in range(32)),
                bytes(7856),
            )
            for i in range(108)
        )
        big = replace(tip, txs=txs)
        self.assertGreater(len(big.encode()), MAX_BLOCK_BYTES - 10_000)
        self.assertLessEqual(len(big.encode()), MAX_BLOCK_BYTES)
        n.chain.blocks[big.hash] = big
        port = n.start()
        status, reply = http_json("GET", f"http://127.0.0.1:{port}/block/raw/{big.hash.hex()}")
        self.assertEqual(status, 200)
        self.assertEqual(list(reply), ["block"])
        self.assertEqual(Block.decode(bytes.fromhex(reply["block"]), 512), big)
        self.assertLess(2 * MAX_BLOCK_BYTES + 100, net.MAX_BODY)

    def test_block_file_that_is_a_link_to_another_nodes_file_is_refused(self):
        import os

        first = os.path.join(self.folder.name, "a")
        n = Node(PARAMS, first, clock=Clock())
        self.addCleanup(n.stop)
        extend(n.chain, MINER)
        size = os.path.getsize(os.path.join(first, "blocks.dat"))
        second = os.path.join(self.folder.name, "b")
        os.makedirs(second)
        os.symlink(os.path.join(first, "blocks.dat"), os.path.join(second, "blocks.dat"))
        with self.assertRaisesRegex(RuntimeError, "link"):
            Node(PARAMS, second, clock=Clock())
        self.assertEqual(os.path.getsize(os.path.join(first, "blocks.dat")), size)

    def test_resend_does_not_pile_up_connections_to_a_slow_peer(self):
        open_now, peak, guard = [0], [0], threading.Lock()

        def slow(connection, request):
            with guard:
                open_now[0] += 1
                peak[0] = max(peak[0], open_now[0])
            time.sleep(1.5)
            with guard:
                open_now[0] -= 1
            connection.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
            )

        server, url = raw_server(slow)
        self.addCleanup(lambda: (server.shutdown(), server.server_close()))
        alice = key("alice")
        n = Node(PARAMS, clock=Clock())
        self.addCleanup(n.stop)
        extend(n.chain, alice.addr)
        n.submit_tx(alice.pay(MINER, 5, 0))
        n.peers, n._running = [url], True
        for _ in range(5):
            n._offer_again()
            time.sleep(0.2)
        n._running = False
        self.assertEqual(peak[0], 1)


class EighthReviewNode(unittest.TestCase):
    def test_outbidding_one_payment_cannot_clear_a_senders_whole_queue(self):
        """With gaps refused, evicting a sender's FIRST pending payment
        stranded all the others, so one outbid removed up to sixteen."""
        alice, bob = key("alice"), key("bob")
        n = Node(PARAMS, clock=Clock())
        self.addCleanup(n.stop)
        for k in (alice, bob):
            extend(n.chain, k.addr)
        queue = [alice.pay(MINER, 5, i, fee=2) for i in range(4)]
        for tx in queue:
            n.submit_tx(tx)
        with mock.patch.object(pool, "MAX_COUNT", 4):
            with self.assertRaisesRegex(Invalid, "pool is full"):
                n.submit_tx(bob.pay(MINER, 5, 0, fee=2))  # does not pay more
            n.submit_tx(bob.pay(MINER, 5, 0, fee=9))  # outbids one
            self.assertEqual(sorted(k[1] for k in n.pool.items if k[0] == alice.addr), [0, 1, 2])
            n.submit_block(mine_on(n, MINER), relay=False)  # a block passes: nothing more is lost
            self.assertEqual(sorted(k[1] for k in n.pool.items if k[0] == alice.addr), [0, 1, 2])
            # A sender's new payment never evicts that sender's own queue:
            # it must outbid someone else's last payment, or be refused.
            with self.assertRaisesRegex(Invalid, "pool is full"):
                n.submit_tx(alice.pay(MINER, 5, 3, fee=3))
            n.submit_tx(alice.pay(MINER, 5, 3, fee=50))
            self.assertEqual(sorted(k[1] for k in n.pool.items if k[0] == alice.addr), [0, 1, 2, 3])
            self.assertEqual(len(n.pool.items), 4)

    def test_payments_that_overtake_each_other_on_the_way_still_arrive(self):
        """A peer refuses a payment whose predecessor it lacks. Relayed on
        separate threads, number 1 could arrive before number 0, be refused,
        and not be offered again for a block or more."""
        alice = key("alice")
        a, b = Node(PARAMS, clock=Clock()), Node(PARAMS, clock=Clock())
        for n in (a, b):
            self.addCleanup(n.stop)
        extend(a.chain, alice.addr)
        b.chain.add_block(a.chain.blocks[a.chain.main[1]])
        a.peers = [f"http://127.0.0.1:{b.start()}"]
        first, second, third = (alice.pay(MINER, 5, i) for i in range(3))
        with mock.patch.object(a, "_tell_peers"):  # numbers 0 and 1 never reach B
            a.submit_tx(first)
            a.submit_tx(second)
        a.submit_tx(third)  # B refuses it: an earlier one is missing
        time.sleep(0.5)
        self.assertEqual(b.pool.keys(), [])
        a._offer_again()  # whole queues, in order
        deadline = time.time() + 8
        while time.time() < deadline and len(b.pool.items) < 3:
            time.sleep(0.05)
        self.assertEqual(sorted(k[1] for k in b.pool.items), [0, 1, 2])


class NinthReviewNode(unittest.TestCase):
    def test_a_queue_cannot_end_in_a_payment_it_cannot_afford(self):
        """Each queued payment used to be judged alone. A queue could end
        in a payment whose fee was nearly the whole balance: it would never
        be paid, and since only the last payment in a queue can be evicted,
        nobody could outbid it. Three such accounts locked a pool of 48
        against a fee of a million."""
        alice, bob = key("alice"), key("bob")
        n = Node(PARAMS, clock=Clock())
        self.addCleanup(n.stop)
        for k in (alice, bob):
            extend(n.chain, k.addr)
        n.submit_tx(alice.pay(MINER, 5, 0, fee=1))
        n.submit_tx(alice.pay(MINER, 5, 1, fee=1))
        unpayable = alice.pay(MINER, 5, 2, fee=PARAMS.reward - 8)  # fine alone, not after 0 and 1
        with self.assertRaisesRegex(Invalid, "insufficient balance"):
            n.submit_tx(unpayable)
        n.submit_tx(alice.pay(MINER, 5, 2, fee=1))
        with mock.patch.object(pool, "MAX_COUNT", 3):
            n.submit_tx(bob.pay(MINER, 5, 0, fee=2))  # an honest payer gets in for a little more
        self.assertIn((bob.addr, 0), n.pool.items)
        self.assertEqual(sorted(k[1] for k in n.pool.items if k[0] == alice.addr), [0, 1])

    def test_queue_is_rechecked_as_a_whole_after_a_block(self):
        alice = key("alice")
        n = Node(PARAMS, clock=Clock())
        self.addCleanup(n.stop)
        extend(n.chain, alice.addr)
        half = PARAMS.reward // 2
        queue = [alice.pay(MINER, half - 10, 0), alice.pay(MINER, 100, 1), alice.pay(MINER, 100, 2)]
        for tx in queue:
            n.submit_tx(tx)
        # another number 0 is mined instead
        rival = alice.pay(bytes([9]) * 32, PARAMS.reward - 150, 0)
        n.submit_block(mine_on(n, MINER, [rival]), relay=False)
        # Number 0 is used; number 1 (100) is still affordable from what is left; number 2 is not.
        self.assertEqual(sorted(k[1] for k in n.pool.items), [1])
