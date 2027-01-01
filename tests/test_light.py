"""Balance proofs and the light client. A lying node must not fool a wallet
that holds only block headers."""

import contextlib
import copy
import os
import tempfile
import unittest
from dataclasses import replace

from hashchain.chain import (
    Block,
    Invalid,
    Orphan,
    account_key,
    account_proof,
    mine,
    state_root,
    verify_account_proof,
)
from hashchain.encoding import merkle_path, merkle_root, merkle_verify, u64
from hashchain.light import LightClient
from hashchain.node import Node, http_json
from tests.helpers import PARAMS, Clock, extend, key, new_chain

MINER = bytes([7]) * 32


def serve(chain):
    return lambda height: [chain.headers[h].encode() for h in chain.main[height : height + 500]]


class MerkleProofTests(unittest.TestCase):
    def test_every_leaf_of_every_small_tree(self):
        for size in range(1, 34):
            leaves = [bytes([i]) * 5 for i in range(size)]
            root = merkle_root(leaves)
            for index in range(size):
                path = merkle_path(leaves, index)
                self.assertTrue(merkle_verify(leaves[index], index, size, path, root))
                self.assertFalse(merkle_verify(b"other", index, size, path, root))
                self.assertFalse(
                    merkle_verify(leaves[index], index, size, path + [bytes(32)], root)
                )
                if path:
                    self.assertFalse(merkle_verify(leaves[index], index, size, path[:-1], root))
                    wrong = (index + 1) % size
                    self.assertFalse(merkle_verify(leaves[index], wrong, size, path, root))

    def test_hostile_proof_shapes(self):
        leaves = [b"a", b"b", b"c"]
        root = merkle_root(leaves)
        self.assertFalse(merkle_verify(b"a", -1, 3, [], root))
        self.assertFalse(merkle_verify(b"a", 3, 3, [], root))
        self.assertFalse(merkle_verify(b"a", 0, 0, [], root))
        self.assertFalse(merkle_verify(b"a", 0, 3, [b"short"] * 2, root))
        self.assertFalse(merkle_verify(b"a", 0, 2**60, [bytes(32)] * 65, root))


class AccountProofTests(unittest.TestCase):
    def setUp(self):
        self.state = {bytes([i]) * 32: (i * 10, i) for i in (2, 4, 6, 8)}
        self.root = state_root(self.state)

    def check(self, addr, proof=None):
        return verify_account_proof(self.root, addr, proof or account_proof(self.state, addr))

    def test_present_accounts(self):
        for addr, account in self.state.items():
            self.assertEqual(self.check(addr), account)

    def test_absent_accounts_everywhere(self):
        for i in (1, 3, 5, 7, 9):
            self.assertEqual(self.check(bytes([i]) * 32), (0, 0))
        empty_root = state_root({})
        self.assertEqual(verify_account_proof(empty_root, MINER, account_proof({}, MINER)), (0, 0))

    def test_node_cannot_inflate_a_balance(self):
        addr = bytes([4]) * 32
        proof = account_proof(self.state, addr)
        proof["leaf"] = (account_key(addr) + u64(10**9) + u64(4)).hex()
        with self.assertRaisesRegex(Invalid, "does not match"):
            self.check(addr, proof)

    def test_node_cannot_hide_an_existing_account(self):
        """Claim that account 4 is absent by showing another account's proof,
        an empty place, or a shortened walk. (tests/test_state.py attacks the
        proof format in depth.)"""
        addr = bytes([4]) * 32
        base = account_proof(self.state, addr)
        attempts = [account_proof(self.state, bytes([i]) * 32) for i in (2, 6, 5)]
        attempts += [
            dict(base, leaf=None),
            dict(base, siblings=base["siblings"][:-1], leaf=None),
            dict(base, siblings=[], leaf=None),
            dict(base, count=0, siblings=[], leaf=None),
        ]
        for proof in attempts:
            try:
                shown = self.check(addr, proof)
            except Invalid:
                continue
            self.assertEqual(shown, (40, 4))  # accepted only if it shows the truth

    def test_proof_for_another_state_or_garbage(self):
        addr = bytes([4]) * 32
        other = dict(self.state)
        other[addr] = (999, 0)
        with self.assertRaisesRegex(Invalid, "does not match"):
            self.check(addr, account_proof(other, addr))
        for junk in (
            {},
            {"count": "x"},
            {"count": 4, "tree_root": "zz", "siblings": [], "leaf": None},
            {"count": 4, "tree_root": "00" * 32, "siblings": [{"index": 0}], "leaf": None},
            {"count": 4, "tree_root": "00" * 32, "siblings": "nope", "leaf": None},
            None,
            [],
        ):
            with self.assertRaises(Invalid):
                verify_account_proof(self.root, addr, junk)


def headers_of(chain):
    return [chain.headers[h] for h in chain.main]


def serve_list(headers, batch=500):
    return lambda height: [h.encode() for h in headers[height : height + batch]]


def grow(headers, count, step=10, params=PARAMS, target=None, now=None, state_root=None):
    """Carry a list of headers on with valid proof-of-work, as anybody can."""
    from hashchain.chain import Header, compute_next_target, tx_root, wit_root

    by_hash = {h.hash: h for h in headers}
    for _ in range(count):
        parent = headers[-1]
        header = Header(
            params.chain_id,
            parent.height + 1,
            parent.hash,
            tx_root(()),
            wit_root(()),
            state_root or parent.state_root,
            parent.timestamp + step,
            compute_next_target(params, parent, by_hash.get),
            MINER,
            0,
            params.edition_at(parent.height + 1),
        )
        header = mine(Block(header), 0, 10**8).header
        headers.append(header)
        by_hash[header.hash] = header
    return headers


class LightClientTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.a, cls.b = key("alice"), key("bob")
        cls.chain = new_chain()
        extend(cls.chain, cls.a.addr)
        extend(cls.chain, MINER, [cls.a.pay(cls.b.addr, 4321, nonce=0)])
        for _ in range(8):
            extend(cls.chain, MINER)

    def client(self):
        client = LightClient(PARAMS, Clock(2_000_000))
        self.assertTrue(client.sync(serve(self.chain)))
        return client

    def proof_at(self, client, addr, confirmations):
        header = client.confirmed(confirmations)
        return account_proof(self.chain.state(header.hash), addr)

    def test_follows_headers_and_verifies_a_balance(self):
        client = self.client()
        self.assertEqual(
            (client.tip.hash, client.height, client.total_work),
            (self.chain.tip, 10, self.chain.total_work),
        )
        self.assertEqual(
            client.balance(self.b.addr, self.proof_at(client, self.b.addr, 6), 6), (4321, 0)
        )
        self.assertEqual(
            client.balance(bytes([9]) * 32, self.proof_at(client, bytes([9]) * 32, 6), 6), (0, 0)
        )
        # Before the payment was mined, bob had nothing: proofs are per block.
        self.assertEqual(
            client.balance(self.b.addr, self.proof_at(client, self.b.addr, 9), 9), (0, 0)
        )
        self.assertFalse(client.sync(serve(self.chain)))  # nothing new

    def test_lying_node_cannot_fake_a_balance(self):
        client = self.client()
        rich = dict(self.chain.state(client.confirmed(6).hash))
        rich[self.b.addr] = (10**12, 0)
        with self.assertRaisesRegex(Invalid, "does not match"):
            client.balance(self.b.addr, account_proof(rich, self.b.addr), 6)
        stale = self.proof_at(client, self.b.addr, 9)  # a true proof for an older block
        with self.assertRaisesRegex(Invalid, "does not match"):
            client.balance(self.b.addr, stale, 6)
        for depth in (11, -1):
            with self.assertRaisesRegex(Invalid, "shorter"):
                client.confirmed(depth)

    def test_rejects_headers_that_break_the_rules(self):
        good = headers_of(self.chain)
        tip = good[-1]
        unmined = replace(tip, height=11, prev=tip.hash, timestamp=tip.timestamp + 1, nonce=0)
        cases = {
            "not one chain": replace(unmined, height=12),
            "not after parent": replace(unmined, timestamp=tip.timestamp),
            "wrong difficulty": replace(unmined, target=tip.target // 2),
            "another chain": replace(unmined, chain_id=bytes(32)),
        }
        for reason, header in cases.items():
            client = self.client()
            with self.assertRaisesRegex(Invalid, reason):
                client.sync(serve_list(good + [mine(Block(header), 0, 10**7).header]))
            self.assertEqual(client.tip, tip)  # and nothing of it was kept
        with self.assertRaisesRegex(Invalid, "proof-of-work"):
            self.client().sync(serve_list(good + [replace(unmined, target=1)]))
        # One dated too far ahead is not taken either, but may be in a while:
        # it says nothing against those before it.
        limit = int(self.client()._clock()) + self.chain.params.max_future_seconds
        early = mine(Block(replace(unmined, timestamp=limit + 5)), 0, 10**7).header
        client = self.client()
        self.assertFalse(client.sync(serve_list(good + [early])))
        self.assertEqual(client.tip, tip)
        self.assertEqual(client.unseen, 1)  # and it is known that there is one
        # What breaks a rule besides counts for nothing.
        for fault in (
            {"target": unmined.target // 2},
            {"height": unmined.height + 1},
            {"prev": bytes(32)},
        ):
            wrong = mine(Block(replace(unmined, timestamp=limit + 500, **fault)), 0, 10**7).header
            client = self.client()
            with contextlib.suppress(Invalid, Orphan):
                client.sync(serve_list(good + [wrong]))
            self.assertEqual((client.tip, client.unseen), (tip, 0))
        # One bad header spoils the good ones after which it comes.
        bad = grow(list(good), 3)
        bad[12] = replace(bad[12], state_root=bytes(32))
        client = self.client()
        with self.assertRaises(Invalid):
            client.sync(serve_list(bad))
        self.assertEqual(client.tip, tip)

    def test_follows_a_heavier_fork_and_not_a_lighter_one(self):
        client = self.client()
        lighter = grow(headers_of(self.chain)[:5], 5)  # height 9 against 10
        self.assertFalse(client.sync(serve_list(lighter)))
        self.assertEqual(client.tip.hash, self.chain.tip)
        heavier = grow(list(lighter), 2)
        self.assertTrue(client.sync(serve_list(heavier)))
        self.assertEqual(client.tip, heavier[-1])
        self.assertFalse(client.sync(serve(self.chain)))  # and does not go back

    def test_hostile_replies(self):
        orphan = headers_of(self.chain)[5].encode()
        with self.assertRaisesRegex(Invalid, "do not start from"):
            LightClient(PARAMS, Clock(2_000_000)).sync(lambda height: [orphan])
        known = [h.encode() for h in headers_of(self.chain)[1:4]]
        with self.assertRaises(Invalid):
            self.client().sync(lambda height: known)  # the same headers for ever
        for reply in ([b"junk"], "nope", [b""] * 501, None, [5], [None]):
            with self.assertRaises(Invalid):
                LightClient(PARAMS, Clock(2_000_000)).sync(lambda height: reply)
        self.assertFalse(self.client().sync(lambda height: []))  # a node with nothing

    def test_memory_is_bounded_and_answers_do_not_depend_on_the_bound(self):
        from unittest import mock
        from hashchain import light

        headers = grow([headers_of(self.chain)[0]], 260)
        whole = LightClient(PARAMS, Clock(2_000_000))
        whole.sync(serve_list(headers))
        with mock.patch.object(light, "KEEP", 60):
            for batch in (7, 500):
                small = LightClient(PARAMS, Clock(2_000_000))
                small.sync(serve_list(headers, batch))
                self.assertEqual(
                    (small.tip, small.height, small.total_work), (whole.tip, 260, whole.total_work)
                )
                self.assertLessEqual(len(small.headers), 120)
                longer = grow(list(headers), 30)
                small.sync(serve_list(longer, batch))
                self.assertEqual(small.height, 290)
                self.assertLessEqual(len(small.headers), 120)
                # A fork inside what is remembered is followed if heavier...
                fork = grow(longer[:275], 40, step=9)
                self.assertTrue(small.sync(serve_list(fork, batch)))
                self.assertEqual(small.tip, fork[-1])
                full = LightClient(PARAMS, Clock(2_000_000))
                full.sync(serve_list(fork))
                self.assertEqual(small.total_work, full.total_work)
                # ...and one from before it is refused by name, not followed.
                with self.assertRaises(light.Disagreement):
                    small.sync(serve_list(grow(headers[:20], 330, step=5), batch))
                self.assertEqual(small.tip, fork[-1])

    def test_over_http(self):
        node = Node(PARAMS)
        for h in self.chain.main[1:]:
            node.chain._clock = Clock(2_000_000)
            node.chain.add_block(self.chain.blocks[h])
        url = f"http://127.0.0.1:{node.start()}"
        try:
            client = LightClient(PARAMS, Clock(2_000_000))
            client.sync(
                lambda height: [
                    bytes.fromhex(x)
                    for x in http_json("GET", f"{url}/headers/from/{height}")[1]["headers"]
                ]
            )
            header = client.confirmed(3)
            status, reply = http_json(
                "GET", f"{url}/proof/account/{self.b.addr.hex()}/{header.hash.hex()}"
            )
            self.assertEqual(status, 200)
            self.assertEqual(client.balance(self.b.addr, reply["proof"], 3), (4321, 0))
            for path in (
                "/proof/account/00/00",
                f"/proof/account/{self.b.addr.hex()}/{'11' * 32}",
                "/headers/from/-1",
                "/headers/from/x",
            ):
                self.assertIn(http_json("GET", url + path)[0], (400, 404))
            self.assertEqual(http_json("GET", url + "/headers/from/999")[1]["headers"], [])
        finally:
            node.stop()


class Remembering(unittest.TestCase):
    """The wallet's memory is what gives a header chain its weight."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "x.view")
        self.headers = grow([headers_of(new_chain())[0]], 40)

    def client(self, headers):
        client = LightClient(PARAMS, Clock(2_000_000))
        client.sync(serve_list(headers))
        return client

    def load(self):
        return LightClient.load(PARAMS, self.path, Clock(2_000_000))

    def test_what_is_saved_is_what_comes_back(self):
        client = self.client(self.headers)
        client.vouched = True
        client.save(self.path)
        back = self.load()
        self.assertEqual((back.headers, back.total_work), (client.headers, client.total_work))
        self.assertFalse(back.vouched, "a remembered chain vouched for itself")
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)
        back.sync(serve_list(grow(list(self.headers), 5)))
        self.assertEqual(back.height, 45)

    def test_a_lighter_chain_never_replaces_the_remembered_one(self):
        self.client(self.headers).save(self.path)
        self.client(self.headers[:20]).save(self.path)
        self.assertEqual(self.load().height, 40)
        made_up = grow(self.headers[:1], 30, step=1)
        remembered = self.load()
        self.assertFalse(remembered.sync(serve_list(made_up)))
        self.assertEqual(remembered.tip, self.headers[-1])

    def test_a_trusted_nodes_chain_is_followed_even_with_less_work(self):
        for theirs in (self.headers[:25], grow(self.headers[:30], 3, step=9)):
            client = self.client(self.headers)
            self.assertFalse(client.sync(serve_list(theirs)))
            self.assertTrue(client.sync(serve_list(theirs), whatever_its_work=True))
            self.assertEqual(client.tip, theirs[-1])
            whole = self.client(theirs)
            self.assertEqual((client.headers, client.total_work), (whole.headers, whole.total_work))

    def test_a_long_first_look_can_be_finished_in_several_runs(self):
        client, asked = LightClient(PARAMS, Clock(2_000_000)), []

        def stalls(height):
            asked.append(height)
            if len(asked) == 4:
                raise TimeoutError("out of time")
            return [h.encode() for h in self.headers[height : height + 5]]

        with self.assertRaises(TimeoutError):
            client.sync(stalls)
        self.assertEqual(client.height, 15)
        client.sync(serve_list(self.headers))
        self.assertEqual(client.tip, self.headers[-1])

    def test_damaged_foreign_or_missing_memory_is_not_used(self):
        self.client(self.headers).save(self.path)
        with open(self.path, "rb") as f:
            good = f.read()
        for position in range(0, len(good), 97):
            bad = bytearray(good)
            bad[position] ^= 1
            with open(self.path, "wb") as f:
                f.write(bad)
            self.assertIsNone(self.load(), position)
        for cut in (0, 1, 50, len(good) - 1, len(good) - 32):
            with open(self.path, "wb") as f:
                f.write(good[:cut])
            self.assertIsNone(self.load())
        with open(self.path, "wb") as f:
            f.write(good)
        from hashchain.chain import Params

        self.assertIsNone(LightClient.load(Params(name="other", difficulty_bits=4), self.path))
        os.unlink(self.path)
        self.assertIsNone(self.load())
        os.symlink("/etc/hosts", self.path)
        self.assertIsNone(self.load())


if __name__ == "__main__":
    unittest.main()
