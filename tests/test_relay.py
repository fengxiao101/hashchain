"""What nodes send each other (`relay.py`): only what the other lacks, and
nothing of it believed."""

import random
import threading
import time
import unittest
from collections import Counter
from dataclasses import replace
from unittest import mock

from hashchain import net, sig
from hashchain import node as node_module
from hashchain import relay
from hashchain.chain import Params, Tx, address, mine
from hashchain.net import http_json
from hashchain.relay import mark, pack
from hashchain.node import Node
from tests.helpers import Clock
from tests.lines import Line
from tests.test_net import wait_for
from tests.test_always import fast_signatures, fake_sig

P = Params(name="relay", difficulty_bits=4, block_seconds=10)


def pay(who, number, fee=2000, end=b"\0"):
    pub = who.to_bytes(32, "big")
    tx = Tx(P.chain_id, 1, pub, number, fee, ((address(1, bytes(32)), 5),), b"")
    # (good whatever its end is)
    return replace(tx, sig=fake_sig(1, pub, tx.signing_message())[:7855] + end)


class Relay(unittest.TestCase):
    def setUp(self):
        fast_signatures(self)
        patch = mock.patch.object(
            sig, "verify", lambda s, pk, m, given: given[:7800] == fake_sig(s, pk, m)[:7800]
        )
        patch.start()
        self.addCleanup(patch.stop)
        self.clock = Clock()

    def node(self, **more):
        n = Node(P, clock=self.clock, **more)
        self.addCleanup(n.stop)
        n._sync_loop = lambda peer: None
        n.url = f"http://127.0.0.1:{n.start()}"
        return n

    def rich(self, *nodes, people=64):
        """A chain on all of them, in which `people` have coin."""
        for who in range(2, 2 + people):
            block = mine(nodes[0].chain.build_block(address(1, who.to_bytes(32, "big"))), 0, 10**7)
            for n in nodes:
                n.submit_block(block, relay=False)

    def test_a_node_on_a_narrow_line_gets_a_full_block(self):
        """1 MB, over a line that needs longer for it than one exchange may
        last. Whoever had such a line stood still at the first full block."""
        far, near = self.node(), self.node()
        self.rich(far, near)
        txs = [pay(2 + i, 0) for i in range(64)]
        far.submit_block(mine(far.chain.build_block(bytes(32), txs), 0, 10**7), relay=False)
        self.assertGreater(len(far.chain.blocks[far.chain.tip].encode()), 500_000)
        with (
            mock.patch.object(net, "HTTP_DEADLINE", 2),
            mock.patch.object(relay, "BATCH_BYTES", 60_000),
        ):
            # 10 s for 1 MB in hex; 2 are allowed
            line = Line(int(far.url.rsplit(":", 1)[1]), 0.0, 100_000, 0.0)
            near._sync_round(line.url)
        self.assertEqual(near.chain.tip, far.chain.tip)

    def met(self, people=6):
        """Two nodes with the same chain, a payment of each of three people
        at both, and a block of `far` with those and one that `near` lacks."""
        far, near = self.node(), self.node()
        self.rich(far, near, people=people)
        shared, secret = [pay(i, 0) for i in (2, 3, 4)], pay(5, 0)
        for tx in shared:
            near.submit_tx(tx)
        block = mine(far.chain.build_block(bytes(32), shared + [secret]), 0, 10**7)
        self.assertEqual(len(block.txs), 4)
        return far, near, block, secret

    def heard(self, near):
        """What `near` is asked, by path."""
        got, real = [], near.handle_post

        def listen(path, payload, source=None):
            got.append((path, payload))
            return real(path, payload, source)

        near.handle_post = listen
        near._server.shutdown()
        near._server.server_close()
        server = net.make_server("127.0.0.1", 0, near.handle_get, listen)
        near._server = server
        threading.Thread(target=server.serve_forever, daemon=True).start()
        near.url = f"http://127.0.0.1:{server.server_address[1]}"
        return got

    def test_only_what_is_lacking_is_sent(self):
        far, near, block, secret = self.met()
        got = self.heard(near)
        far.peers = [near.url]
        far.submit_block(block)
        self.assertTrue(wait_for(lambda: near.chain.tip == block.hash))
        self.assertEqual([path for path, _ in got], ["/short", "/short"])
        self.assertEqual(list(got[1][1]["txs"].values()), [pack(secret.encode())])
        # And the other way round it is told at once that nothing is new.
        got.clear()
        far._tell_peers("/block", relay.Parcel(block))
        self.assertTrue(wait_for(lambda: got))
        time.sleep(0.2)
        self.assertEqual([path for path, _ in got], ["/short"])

    # What the twentieth review found.

    def test_a_payment_that_left_the_pool_can_come_back(self):
        """Pushed out of a full pool, or seen in a block that lost: having
        seen it was taken for having it, and it was refused ever after."""
        _, near, _, _ = self.met()
        tx = pay(6, 0)
        offer = {"txs": [mark(tx.encode()).hex()]}
        near.submit_tx(tx)
        self.assertEqual(near._lacking([mark(tx.encode())]), [])
        near.pool._remove((tx.sender, 0))
        self.assertEqual(near.handle_post("/have", offer)[1]["want"], [0])
        self.assertEqual(
            near.handle_post("/txs", {"txs": [pack(tx.encode())]})[1], {"taken": 1, "seen": 1}
        )
        near.submit_block(
            mine(near.chain.build_block(bytes(32), near.pool.payments()), 0, 10**7), relay=False
        )
        self.assertEqual(near.handle_post("/have", offer)[1]["want"], [])  # it is in the chain

    def test_payments_from_a_shared_address_that_is_held_back(self):
        """Somebody else at the same address has sent junk. One payment of
        each message was looked at, and the others lost without a word."""
        far, near = self.node(), self.node()
        self.rich(far, near, people=20)
        far.peers = [near.url]
        for _ in range(node_module.STRIKES):
            near.strike("127.0.0.1")
        for i in range(20):
            far.submit_tx(pay(2 + i, 0))
        self.assertTrue(wait_for(lambda: len(near.pool.items) == 20), len(near.pool.items))

    def test_a_line_that_carries_only_little_at_a_time(self):
        """Each message that was too large waited for the next offer."""
        for most, reply in (
            (3, None),
            (3, OSError("cut")),
            (1, (408, {})),
            (2, (200, {"seen": 2})),
        ):
            got, calls = [], []

            def http(method, url, payload=None, **_):
                if url.endswith("/have"):
                    return 200, {"want": list(range(len(payload["txs"])))}
                calls.append(len(payload["txs"]))
                if len(payload["txs"]) > most:
                    if isinstance(reply, Exception) or reply is None:
                        raise reply or OSError("slow")
                    if reply[0] == 200:
                        got.extend(payload["txs"][:2])
                    return reply
                got.extend(payload["txs"])
                return 200, {"seen": len(payload["txs"])}

            with mock.patch.object(relay, "http_json", http):
                box = relay.Courier("http://127.0.0.1:1")
                txs = [pay(2 + i, 0) for i in range(40)]
                box._offer([{"tx": tx.encode().hex()} for tx in txs])
            self.assertEqual(got, [pack(tx.encode()) for tx in txs])
            self.assertLess(sum(calls), 80, calls)

    def test_who_takes_nothing_is_not_asked_for_ever(self):
        for answer in (
            (200, {"seen": 0}),
            (200, {"seen": True}),
            (200, {"seen": 10**9}),
            (429, {}),
            (503, {"seen": 1}),
            (408, {}),
            (200, {"seen": 1}),
        ):
            calls = []

            def http(method, url, payload=None, **_):
                if url.endswith("/have"):
                    return 200, {"want": list(range(len(payload["txs"])))}
                calls.append(len(payload["txs"]))
                return answer

            with mock.patch.object(relay, "http_json", http):
                relay.Courier("http://127.0.0.1:1")._offer(
                    [{"tx": pay(2 + i, 0).encode().hex()} for i in range(40)]
                )
            self.assertLess(sum(calls), 160, (answer, calls))  # four times what there is to send

    def test_far_behind_on_a_line_that_breaks(self):
        """An answer cut short ended the whole round: of 1,200 blocks, 38
        rounds were needed for what had been one."""
        far = self.node()
        self.rich(far, people=60)
        real = node_module.http_json
        for odds in (0.2, 0.6, 1):  # of a broken answer with many blocks
            near, rng, lost = self.node(), random.Random(1), []

            def breaks(method, url, payload=None, **more):
                if rng.random() < (
                    odds if url.endswith("/blocks") else 0.2 if "/block/" in url else 0
                ):
                    lost.append(url)
                    raise rng.choice(
                        (OSError("broken"), ValueError("half an answer"), KeyError("block"))
                    )
                return real(method, url, payload, **more)

            with (
                mock.patch.object(node_module, "http_json", breaks),
                mock.patch.object(relay, "AHEAD_FIRST", 20_000),
                mock.patch.object(relay, "AHEAD_BLOCKS", 3),
                mock.patch.object(node_module, "SYNC_RETRIES", (0, 0, 0, 0)),
            ):
                near._sync_round(far.url)
            self.assertGreater(len(lost), 0 if odds < 1 else 5)
            self.assertEqual(near.chain.tip, far.chain.tip)

    def test_an_answer_cut_short_loses_only_itself(self):
        txs = [pay(2 + i, 0) for i in range(16)]
        block = mine(self.met()[0].chain.build_block(bytes(32), []), 0, 10**7)
        given = Counter()

        def ask(method, path, message):
            if method == "GET":
                return 200, {"marks": [mark(tx.encode()).hex() for tx in txs]}
            if len(message["places"]) > 4 or len(given) in (4, 8) and rng.random() < 0.5:
                raise ValueError("half an answer")
            given.update(message["places"])
            return 200, {"txs": {str(i): pack(txs[i].encode()) for i in message["places"]}}

        rng = random.Random(3)
        self.assertEqual(relay.fetch(ask, block.header, relay.Recent(), Tx.decode, 64), tuple(txs))
        self.assertEqual(set(given.values()), {1})

    def test_a_block_that_was_put_together_is_measured_before_it_is_checked(self):
        _, near, block, _ = self.met()
        with (
            mock.patch.object(node_module, "MAX_BLOCK_BYTES", 20_000),
            mock.patch.object(
                node_module, "verify_tx", side_effect=AssertionError("checked a signature")
            ),
        ):
            with self.assertRaisesRegex(node_module.Invalid, "too large"):
                near.submit_block(block, earned=True)

    def test_one_payment_signed_twice_does_not_make_every_node_wait(self):
        """Every node lacks one payment of the block, and an attacker is the
        first to be asked for it by each: a second at every hop."""
        _, near, block, _ = self.met()
        short = relay.Parcel(block).short
        near.handle_post("/short", short)
        begun = time.monotonic()
        self.assertEqual(near.handle_post("/short", short)[1], {"want": [3]})
        self.assertLess(time.monotonic() - begun, 0.3)

    # What the twenty-first review found: three faults out of four were in the
    # rule that a payment is asked of one neighbour at a time. It is gone.

    def test_nobody_holds_a_payment_back_by_offering_it_first(self):
        far, near, _, _ = self.met()
        txs = [pay(6, i) for i in range(6)]
        for tx in txs:  # offered by one that never sends them
            near.handle_post("/have", {"txs": [mark(tx.encode()).hex()]}, "192.0.2.9")
        far.peers = [near.url]
        begun = time.monotonic()
        for tx in txs:  # (and they come in the order of their numbers)
            far.submit_tx(tx)
        self.assertTrue(wait_for(lambda: len(near.pool.queue(txs[0].sender, 0)) == 6))
        self.assertLess(time.monotonic() - begun, 1.5)

    def test_a_slow_neighbour_does_not_set_the_pace_of_a_first_sync(self):
        """Each round waited for what the other had asked for first: a block
        a second, for as long as the slow one went on."""
        far, near = self.node(), self.node()
        self.rich(far, people=60)
        slow = net.make_server(
            "127.0.0.1",
            0,
            lambda path: (time.sleep(0.9 * ("/block/" in path)), far.handle_get(path))[1],
            far.handle_post,
        )
        threading.Thread(target=slow.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (slow.shutdown(), slow.server_close()))
        first = threading.Thread(
            target=near._sync_round,
            args=(f"http://127.0.0.1:{slow.server_address[1]}",),
            daemon=True,
        )
        first.start()
        self.assertTrue(wait_for(lambda: near._coming or near.chain.height > 0))
        begun = time.monotonic()
        near._sync_round(far.url)
        self.assertEqual(near.chain.tip, far.chain.tip)
        self.assertLess(time.monotonic() - begun, 6)
        first.join(30)

    def test_a_block_is_sent_again_when_the_connection_breaks(self):
        """It used to wait for the other side's next look at our chain."""
        far, near, block, _ = self.met()
        real, fell = relay.http_json, []

        def breaks(method, url, payload=None, **more):
            if url.endswith("/short") and not fell:
                fell.append(url)
                raise OSError("broken")
            return real(method, url, payload, **more)

        far.peers = [near.url]
        with mock.patch.object(relay, "http_json", breaks):
            far.submit_block(block)
            self.assertTrue(wait_for(lambda: near.chain.tip == block.hash))
        self.assertTrue(fell)

    def test_payments_go_once_to_whoever_lacks_them(self):
        far, near = self.node(), self.node()
        self.rich(far, near, people=6)
        got = self.heard(near)
        far.peers = [near.url]
        for i in (2, 3, 4):
            far.submit_tx(pay(i, 0))
        self.assertTrue(wait_for(lambda: len(near.pool.items) == 3))
        got.clear()
        far._offer_again()
        self.assertTrue(wait_for(lambda: got))
        time.sleep(0.2)
        self.assertEqual([path for path, _ in got], ["/have"])

    def test_a_neighbour_of_an_older_release_gets_everything_whole(self):
        far, near, block, _ = self.met()
        real, seen = near.handle_post, []

        def old(path, payload, source=None):
            seen.append(path)
            return (
                (404, {"error": "not found"})
                if path in ("/have", "/txs", "/short", "/parts")
                else real(path, payload, source)
            )

        near.handle_post = old
        self.heard(near)
        far.peers = [near.url]
        far.submit_tx(pay(6, 0))
        self.assertTrue(wait_for(lambda: len(near.pool.items) == 4))
        far.submit_block(block)
        self.assertTrue(wait_for(lambda: near.chain.tip == block.hash))
        self.assertEqual(seen, ["/have", "/tx", "/block"])  # it is asked once, and not each time

    def test_a_block_is_the_first_thing_an_older_release_hears(self):
        far, near, block, _ = self.met()
        real, seen = near.handle_post, []

        def old(path, payload, source=None):
            seen.append(path)
            return (
                (404, {"error": "not found"}) if path == "/short" else real(path, payload, source)
            )

        near.handle_post = old
        self.heard(near)
        far.peers = [near.url]
        for _ in range(2):
            far._tell_peers("/block", relay.Parcel(block))
        self.assertTrue(wait_for(lambda: len(seen) == 3))
        self.assertEqual(seen, ["/short", "/block", "/block"])
        self.assertEqual(near.chain.tip, block.hash)

    def test_two_neighbours_with_a_new_block_send_its_parts_once(self):
        far, near = self.node(), self.node()
        self.rich(far, near, people=30)
        block = mine(far.chain.build_block(bytes(32), [pay(2 + i, 0) for i in range(30)]), 0, 10**7)
        short, answers = relay.Parcel(block).short, []
        self.assertIn("want", near.handle_post("/short", short)[1])  # the first is asked
        second = threading.Thread(target=lambda: answers.append(near.handle_post("/short", short)))
        second.start()
        time.sleep(0.1)
        near.handle_post(
            "/short",
            {**short, "txs": {str(i): pack(tx.encode()) for i, tx in enumerate(block.txs)}},
        )
        second.join(5)
        self.assertEqual(answers, [(200, {"new": False})])

    def test_a_message_holds_so_many_and_no_more(self):
        _, near, _, _ = self.met()
        one = pack(pay(6, 0).encode())
        for path, message in (
            ("/txs", {"txs": [one] * (relay.OFFER_MAX + 1)}),
            ("/have", {"txs": ["00" * 32] * (relay.OFFER_MAX + 1)}),
        ):
            with self.assertRaises(ValueError):
                near.handle_post(path, message)
        self.assertEqual(len(near.pool.items), 3)

    # ---- many blocks in one message ----

    def behind(self, blocks=60, each=2):
        """`near` has nothing; `far` has a chain with some payments in it."""
        far, near = self.node(), self.node()
        self.rich(far, people=8)
        numbers = [0] * 8
        for i in range(blocks - 8):
            txs = []
            for who in range(i % 4, i % 4 + each):
                txs.append(pay(2 + who, numbers[who]))
                numbers[who] += 1
            far.submit_block(mine(far.chain.build_block(bytes(32), txs), 0, 10**7), relay=False)
        self.assertEqual(far.chain.height, blocks)
        return far, near

    def asked(self, near):
        """What `near` asks others for, by path without the last part."""
        got, real = [], net.http_json

        def http(method, url, payload=None, **more):
            path = "/" + url.split("/", 3)[3]
            got.append(path if method == "POST" else path.rsplit("/", 1)[0])
            return real(method, url, payload, **more)

        patch = mock.patch.object(node_module, "http_json", http)
        patch.start()
        self.addCleanup(patch.stop)
        return got

    def test_a_node_far_behind_asks_for_many_blocks_at_once(self):
        far, near = self.behind()
        asked = self.asked(near)
        near._sync_round(far.url)
        self.assertEqual(
            (near.chain.tip, near.chain.state().root()), (far.chain.tip, far.chain.state().root())
        )
        self.assertNotIn("/block/raw", asked)
        self.assertLess(asked.count("/blocks"), 8)

    def test_and_one_by_one_of_an_older_release(self):
        far, near = self.behind(20)
        asked, real = self.asked(near), far.handle_post
        old = net.make_server(
            "127.0.0.1",
            0,
            far.handle_get,
            lambda path, *more: (
                (404, {"error": "not found"}) if path == "/blocks" else real(path, *more)
            ),
        )
        threading.Thread(target=old.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (old.shutdown(), old.server_close()))
        near._sync_round(f"http://127.0.0.1:{old.server_address[1]}")
        self.assertEqual(near.chain.tip, far.chain.tip)
        self.assertEqual((asked.count("/blocks"), asked.count("/block/raw")), (1, 20))

    def test_blocks_that_came_another_way_are_not_asked_for(self):
        far, near = self.behind()
        asked, real = self.asked(near), near.submit_block

        def other(block, *a, **k):  # each one brings the next, from somebody else
            done = real(block, *a, **k)
            if block.header.height % 20 == 1:
                for h in far.chain.main[block.header.height + 1 : block.header.height + 15]:
                    real(far.chain.blocks[h], relay=False)
            return done

        near.submit_block = other
        near._sync_round(far.url)
        self.assertEqual(near.chain.tip, far.chain.tip)
        self.assertNotIn("/block/raw", asked)

    def test_it_asks_for_what_the_line_carries(self):
        wishes, clock = [], [0.0]

        def line(rate):
            def ask(method, path, message):
                clock[0] += message["most"] / rate
                wishes.append(message["most"])
                if message["most"] / rate > 30:
                    raise TimeoutError
                size = max(1, min(len(message["hashes"]), message["most"] // 1000))
                return 200, {"blocks": [pack(bytes.fromhex(h)) for h in message["hashes"][:size]]}

            return ask

        hashes = [i.to_bytes(32, "big") for i in range(9000)]
        for rate, most in ((10**7, relay.AHEAD_BYTES), (3000, 62_500), (100, None)):
            wishes.clear()
            with mock.patch.object(relay.time, "monotonic", lambda: clock[0]):
                ahead = relay.Ahead(line(rate), hashes)
                got = [ahead.get(h) for h in hashes]
            if most is None:  # too narrow: one by one, or in parts
                self.assertEqual((set(got), len(wishes), ahead.known), ({None}, 3, False))
            else:
                self.assertEqual((got, max(wishes[3:])), (hashes, most))

    def test_a_neighbour_that_answers_with_nonsense(self):
        """Nothing of that can hold a node up or be believed."""
        hashes = [i.to_bytes(32, "big") for i in range(40)]
        good = [pack(h) for h in hashes]
        for reply in (
            {},
            [],
            None,
            {"blocks": None},
            {"blocks": 5},
            {"blocks": "abc"},
            {"blocks": [5]},
            {"blocks": ["!"]},
            {"blocks": good + good},
            {"blocks": []},
            {"blocks": {"a": 1}},
            {"blocks": [None]},
        ):
            asked = []
            ahead = relay.Ahead(lambda *a: (asked.append(a), (200, reply))[1], hashes)
            self.assertEqual([ahead.get(h) for h in hashes], [None] * 40, reply)
            self.assertLessEqual(len(asked), 40)

    def test_what_a_stranger_may_ask_for_at_once(self):
        far, _ = self.behind(20)
        names = [h.hex() for h in far.chain.main[1:]]
        # noqa: E731
        ask = lambda **more: far.handle_post(
            "/blocks", {"hashes": names, "most": 10**6, **more}, "192.0.2.9"
        )
        self.assertEqual(
            [relay.unpack(b) for b in ask()[1]["blocks"]],
            [far.chain.blocks[h].encode() for h in far.chain.main[1:]],
        )
        for most in (0, -5, 1):
            self.assertEqual(len(ask(most=most)[1]["blocks"]), 1)
        self.assertEqual(ask(hashes=["ab" * 32] + names), (200, {"blocks": []}))
        self.assertEqual(len(ask(hashes=names[:3] + ["ab" * 32] + names)[1]["blocks"]), 3)
        with mock.patch.object(node_module, "AHEAD_BYTES", 30_000):
            sent = sum(
                len(relay.unpack(b)) for b in ask(most=10**30, hashes=names[-1:] * 200)[1]["blocks"]
            )
            self.assertLessEqual(sent, 30_000)
        for wrong in (
            {"most": "5"},
            {"most": None},
            {"most": 1.5},
            {"most": True},
            {"hashes": names * 20},
            {"hashes": "ab"},
            {"hashes": [5]},
            {"hashes": ["zz"]},
            {"hashes": ["ab"]},
        ):
            with self.assertRaises((ValueError, TypeError)):
                ask(**wrong)

    def test_catching_up_with_an_older_release(self):
        far, near, block, _ = self.met()
        far.submit_block(block, relay=False)
        real = far.handle_get
        far._server.shutdown()
        far._server.server_close()
        far._server = net.make_server(
            "127.0.0.1",
            0,
            lambda path: (404, {}) if "marks" in path else real(path),
            far.handle_post,
        )
        threading.Thread(target=far._server.serve_forever, daemon=True).start()
        near._sync_round(f"http://127.0.0.1:{far._server.server_address[1]}")
        self.assertEqual(near.chain.tip, block.hash)

    def test_junk_with_an_honest_header_does_not_harm_the_honest_block(self):
        """The header of a good block, with the marks of other payments: were
        that held against the block, anybody could keep it from anybody."""
        far, near, block, secret = self.met()
        head = block.header.encode().hex()
        good = [mark(tx.encode()) for tx in block.txs]
        other = pay(6, 0)
        for marks, txs in (
            (good[:3], {}),
            (good[:3][::-1], {}),
            ([], {}),
            (good[:3] + good[:1], {}),
            (good[:3] + [mark(other.encode())], {"3": pack(other.encode())}),
        ):
            code, _ = near.handle_post(
                "/short",
                {"header": head, "marks": [m.hex() for m in marks], "txs": txs},
                "192.0.2.9",
            )
            self.assertEqual(code, 400)
        # a part that is not what its mark says (net.py answers 400)
        with self.assertRaises(ValueError):
            near.handle_post(
                "/short",
                {
                    "header": head,
                    "marks": [m.hex() for m in good],
                    "txs": {"3": pack(other.encode())},
                },
                "192.0.2.9",
            )
        self.assertFalse(near.refused("192.0.2.9"))
        self.assertEqual(
            near.handle_post(
                "/short",
                {
                    "header": head,
                    "marks": [m.hex() for m in good],
                    "txs": {"3": pack(secret.encode())},
                },
            )[0],
            200,
        )
        self.assertEqual(near.chain.tip, block.hash)

    def test_the_same_payment_signed_twice_is_not_mistaken(self):
        """Its id is the same and both signatures are good. The block commits
        to one of them, and the node holds the other."""
        far, near, _, _ = self.met()
        mine_, theirs = pay(6, 0), pay(6, 0, end=b"\1")
        self.assertEqual(mine_.txid, theirs.txid)
        near.submit_tx(mine_)
        block = mine(far.chain.build_block(bytes(32), [theirs]), 0, 10**7)
        far.peers = [near.url]
        far.submit_block(block)
        self.assertTrue(wait_for(lambda: near.chain.tip == block.hash))
        self.assertEqual(near.chain.blocks[block.hash].txs[-1].sig, theirs.sig)

    def test_without_work_nobody_is_answered(self):
        _, near, block, _ = self.met()
        lazy = block.header
        while int.from_bytes(lazy.hash, "big") <= lazy.target:
            lazy = replace(lazy, nonce=lazy.nonce + 1)
        with mock.patch.object(
            node_module, "put_together", side_effect=AssertionError("looked at the payments")
        ):
            code, reply = near.handle_post(
                "/short", {"header": lazy.encode().hex(), "marks": ["00" * 32]}
            )
        self.assertEqual(code, 400)
        self.assertNotIn("want", reply)
        self.assertFalse(near._coming)

    def test_who_asks_to_be_asked_and_sends_nothing_delays_a_block_once(self):
        far, near, block, _ = self.met()
        short = relay.Parcel(block).short
        self.assertIn("want", near.handle_post("/short", short)[1])  # and never sends it
        begun = time.monotonic()
        self.assertIn("want", near.handle_post("/short", short)[1])
        self.assertLess(time.monotonic() - begun, P.block_seconds / 10 + 0.5)
        begun = time.monotonic()
        for _ in range(20):
            self.assertIn("want", near.handle_post("/short", short)[1])
        self.assertLess(time.monotonic() - begun, 0.5)
        far.peers = [near.url]
        far.submit_block(block)
        self.assertTrue(wait_for(lambda: near.chain.tip == block.hash))

    def test_what_a_liar_asks_for(self):
        """It is given what it would have been given before, once."""
        far, _, block, _ = self.met()
        parcel = relay.Parcel(block)
        for answer in (
            {"want": [True]},
            {"want": [-1]},
            {"want": [9]},
            {"want": "all"},
            {"want": [0] * 9},
            {"want": [0, 1, 2, 3]},
            {"want": []},
            {"want": None},
            {"want": {"0": 1}},
            {},
        ):
            got = []

            def liar(path, payload, source=None):
                got.append((path, len(str(payload))))
                return 200, answer

            server = net.make_server("127.0.0.1", 0, lambda path: (404, {}), liar)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            box = relay.Courier(f"http://127.0.0.1:{server.server_address[1]}")
            box.put("/block", parcel)
            box.put("/tx", {"tx": block.txs[1].encode().hex()})
            self.assertTrue(wait_for(lambda: box.waiting() == 0))
            box.close()
            server.shutdown()
            server.server_close()
            whole = len(str(dict(parcel)))
            self.assertLess(sum(size for _, size in got), 2.2 * whole, (answer, got))
            self.assertLessEqual(len(got), 6, (answer, got))

    def test_false_payments_in_one_message_stop_where_they_would_alone(self):
        _, near, _, _ = self.met()
        false = [
            pack(replace(pay(6, 0, fee=2000 + i), sig=bytes([i]) * 7856).encode())
            for i in range(60)
        ]
        with mock.patch.object(node_module, "verify_tx", side_effect=lambda tx: False) as checks:
            near.handle_post("/txs", {"txs": false}, "192.0.2.9")
        self.assertLessEqual(checks.call_count, node_module.STRIKES + 1)
        self.assertTrue(near.refused("192.0.2.9"))

    def test_what_is_kept_has_an_end(self):
        held = relay.Recent(100_000)
        for i in range(40):
            held.add(pay(2, i))
        self.assertLessEqual(held._bytes, 100_000)
        self.assertEqual(held._bytes, sum(size for _, size in held._held.values()))
        self.assertIsNone(held.get(mark(pay(2, 0).encode())))
        self.assertIsNotNone(held.get(mark(pay(2, 39).encode())))

    def test_streams_of_junk(self):
        """Every message bent every way: nothing changes for it, and nothing
        but a refusal comes back."""
        seen = Counter()
        for seed in range(6):
            rng = random.Random(seed)
            far, near, block, secret = self.met()
            short = relay.Parcel(block).short
            good = {
                "/short": {**short, "txs": {"3": pack(secret.encode())}},
                "/have": {"txs": short["marks"]},
                "/txs": {"txs": [pack(secret.encode()), pack(pay(6, 0).encode())]},
                "/parts": {"block": near.chain.tip.hex(), "places": [0]},
            }

            def bend(value, deep=0):
                if isinstance(value, dict) and value and rng.random() < 0.8:
                    key = rng.choice(list(value))
                    return (
                        {**value, key: bend(value[key])}
                        if rng.random() < 0.8
                        else {k: v for k, v in value.items() if k != key}
                    )
                if isinstance(value, list) and value and rng.random() < 0.8:
                    at = rng.randrange(len(value))
                    return rng.choice(
                        (
                            value[:at] + [bend(value[at])] + value[at + 1 :],
                            value * 300,
                            value[::-1],
                            value[1:],
                        )
                    )
                if isinstance(value, str) and value and rng.random() < 0.8:
                    at = rng.randrange(len(value))
                    return rng.choice(
                        (
                            value[:at],
                            value[:at] + "0" + value[at + 1 :],
                            value + "00",
                            value[:at] + "\u0660" + value[at:],
                        )
                    )
                return rng.choice(
                    (None, True, -1, 2**70, 1.5, "", [], {}, [[]], "zz", {"0": 0}, {"-1": "AA=="})
                )

            for _ in range(250):
                path = rng.choice(list(good))
                message = bend(good[path])
                before = near.chain.tip, len(near.pool.items), len(near.chain.blocks)
                try:
                    code, reply = near.handle_post(path, message, "192.0.2.9")
                # what net.py answers with 400
                except (ValueError, KeyError, IndexError, TypeError):
                    code, reply = 400, {}
                seen[path, code] += 1
                near._strikes.clear()
                if code != 200 and path != "/txs":  # (there the good ones before a bad one count)
                    self.assertEqual(
                        before, (near.chain.tip, len(near.pool.items), len(near.chain.blocks))
                    )
                if near.chain.tip != before[0]:
                    self.assertEqual(near.chain.tip, block.hash)
            near.pool.check(near.chain.state(), near.chain.height + 1)
            if near.chain.tip != block.hash:
                self.assertEqual(near.handle_post("/short", good["/short"])[0], 200)
            self.assertEqual(near.chain.tip, block.hash)
        for path in ("/short", "/have", "/txs", "/parts"):
            self.assertGreater(seen[path, 400], 50, seen)
        self.assertLessEqual({code for _, code in seen}, {200, 400, 404, 409}, seen)


if __name__ == "__main__":
    unittest.main()
