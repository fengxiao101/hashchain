"""Stage 5: tokens and hash-time-locked escrow. Each test plays an attacker
against one rule in docs/history/stage5-plan.md and must lose."""

import hashlib
import random
import unittest
from dataclasses import replace

from hashchain import light as light_module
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
    apply_tx,
    entry_proof,
    escrow_key,
    mine,
    state_root,
    token_balance_key,
    token_key,
    verify_entry_proof,
)
from hashchain.encoding import DecodeError, H, U64_MAX
from hashchain.light import LightClient
from hashchain.node import Node, http_json
from tests.helpers import PARAMS, Clock, extend, forge, key, new_chain

MINER = bytes([7]) * 32
THIRD = bytes([9]) * 32
SECRET = b"open sesame".ljust(32, b".")  # a secret is exactly 32 bytes
LOCKHASH = hashlib.sha256(SECRET).digest()


def serve(chain):
    return lambda height: [
        chain.blocks[h].header.encode() for h in chain.main[height : height + 500]
    ]


def tokens_held(state, token):
    """All of a token that exists: in balances and in escrows."""
    held = sum(v for k, v in state.items() if len(k) == 65 and k[1:33] == token)
    return held + sum(
        v[1] for k, v in state.items() if len(k) == 33 and k[0] == 3 and v[0] == token
    )


def coin_held(state):
    held = sum(v[0] for k, v in state.items() if len(k) == 32)
    return held + sum(
        v[1] for k, v in state.items() if len(k) == 33 and k[0] == 3 and v[0] == ZERO_HASH
    )


class RuleTests(unittest.TestCase):
    """The rules themselves, applied directly to balances. Signatures are
    left out here (they are covered below), so hundreds of cases stay fast."""

    @classmethod
    def setUpClass(cls):
        cls.a, cls.b = key("alice"), key("bob")

    def setUp(self):
        self.state = {self.a.addr: (10_000, 0), self.b.addr: (10_000, 0)}
        self.nonce = {self.a: 0, self.b: 0}

    def do(self, who, action=(), outputs=(), height=10, fee=1):
        tx = who.act(action, self.nonce[who], fee=fee, outputs=outputs, sign=False)
        apply_tx(self.state, tx, PARAMS, check_sig=False, height=height)
        self.nonce[who] += 1
        return tx

    def refused(self, reason, who, action=(), outputs=(), height=10, fee=1):
        before = dict(self.state)
        with self.assertRaisesRegex(Invalid, reason):
            self.do(who, action, outputs, height, fee)
        self.assertEqual(self.state, before)  # a refused action changes nothing

    def issue(self, who=None, supply=1000, name=b"GOLD"):
        return H(b"token", self.do(who or self.a, (ISSUE, name, supply)).txid)

    def lock(self, who, asset, amount, recipient, deadline, height=10):
        return H(
            b"escrow",
            self.do(who, (LOCK, asset, amount, recipient, LOCKHASH, deadline), height=height).txid,
        )

    # ---- tokens ----

    def test_issue_gives_the_whole_supply_to_the_issuer(self):
        token = self.issue()
        self.assertEqual(self.state[token_key(token)], (self.a.addr, 1000, b"GOLD"))
        self.assertEqual(self.state[token_balance_key(token, self.a.addr)], 1000)
        self.assertEqual(self.state[self.a.addr], (9_999, 1))  # only the fee, in coin
        again = self.issue()  # same name, another token
        self.assertNotEqual(again, token)
        self.assertEqual(tokens_held(self.state, token), 1000)

    def test_bad_issues(self):
        self.refused("out of range", self.a, (ISSUE, b"X", 0))
        self.refused("out of range", self.a, (ISSUE, b"X" * 17, 5))
        self.refused("malformed", self.a, (ISSUE, b"X", 5), outputs=[(self.b.addr, 1)])
        self.refused("insufficient balance", self.a, (ISSUE, b"X", 5), fee=10_001)

    def test_transfers(self):
        token = self.issue()
        self.do(self.a, (TRANSFER, token), [(self.b.addr, 300), (THIRD, 200), (self.b.addr, 50)])
        self.assertEqual(self.state[token_balance_key(token, self.b.addr)], 350)
        self.assertEqual(self.state[token_balance_key(token, THIRD)], 200)
        self.assertEqual(self.state[token_balance_key(token, self.a.addr)], 450)
        self.assertNotIn(THIRD, self.state)  # no coin account was opened
        self.do(self.a, (TRANSFER, token), [(self.a.addr, 450)])  # to oneself: no change
        self.assertEqual(self.state[token_balance_key(token, self.a.addr)], 450)
        self.do(self.a, (TRANSFER, token), [(self.b.addr, 450)])
        self.assertNotIn(token_balance_key(token, self.a.addr), self.state)  # empty entries go
        self.assertEqual(tokens_held(self.state, token), 1000)

    def test_bad_transfers(self):
        token = self.issue()
        self.refused("insufficient token balance", self.a, (TRANSFER, token), [(self.b.addr, 1001)])
        self.refused(
            "insufficient token balance",
            self.a,
            (TRANSFER, token),
            [(self.b.addr, 600), (THIRD, 600)],
        )
        self.refused("insufficient token balance", self.b, (TRANSFER, token), [(self.a.addr, 1)])
        self.refused("unknown token", self.a, (TRANSFER, bytes(32)), [(self.b.addr, 1)])
        self.refused("unknown token", self.a, (TRANSFER, THIRD), [(self.b.addr, 1)])
        self.refused("malformed", self.a, (TRANSFER, token), [])
        self.refused("out of range", self.a, (TRANSFER, token), [(self.b.addr, 0)])
        # fees are coin, not tokens
        self.refused(
            "insufficient balance", self.a, (TRANSFER, token), [(self.b.addr, 1)], fee=10_000
        )

    def test_token_supply_is_conserved_under_random_use(self):
        rng = random.Random(5)
        token = self.issue(supply=10_000)
        people = [self.a, self.b]
        escrows = []
        for step in range(400):
            who = rng.choice(people)
            other = self.b if who is self.a else self.a
            height = 10 + step // 4
            try:
                choice = rng.randrange(5)
                if choice == 0:
                    self.do(who, (TRANSFER, token), [(other.addr, rng.randrange(1, 4000))], height)
                elif choice == 1:
                    asset = rng.choice([token, ZERO_HASH])
                    escrows.append(
                        self.lock(
                            who,
                            asset,
                            rng.randrange(1, 3000),
                            other.addr,
                            height + rng.randrange(1, 6),
                            height,
                        )
                    )
                elif choice == 2 and escrows:
                    self.do(who, (CLAIM, rng.choice(escrows), SECRET), height=height)
                elif choice == 3 and escrows:
                    self.do(who, (REFUND, rng.choice(escrows)), height=height)
                else:
                    self.do(who, outputs=[(other.addr, rng.randrange(1, 3000))], height=height)
            except Invalid:
                pass
            self.assertEqual(tokens_held(self.state, token), 10_000, step)
            fees = self.nonce[self.a] + self.nonce[self.b]
            self.assertEqual(coin_held(self.state), 20_000 - fees, step)

    # ---- escrow ----

    def test_lock_then_claim_pays_the_recipient_whoever_submits(self):
        escrow = self.lock(self.a, ZERO_HASH, 500, THIRD, deadline=20)
        self.assertEqual(self.state[self.a.addr], (9_499, 1))
        self.assertEqual(
            self.state[escrow_key(escrow)], (ZERO_HASH, 500, self.a.addr, THIRD, LOCKHASH, 20)
        )
        self.do(self.b, (CLAIM, escrow, SECRET), height=15)  # bob submits, THIRD is paid
        self.assertEqual(self.state[THIRD], (500, 0))
        self.assertEqual(self.state[self.b.addr], (9_999, 1))
        self.assertNotIn(escrow_key(escrow), self.state)

    def test_lock_then_refund_returns_to_the_locker_whoever_submits(self):
        token = self.issue()
        escrow = self.lock(self.a, token, 400, self.b.addr, deadline=20)
        self.assertEqual(self.state[token_balance_key(token, self.a.addr)], 600)
        self.do(self.b, (REFUND, escrow), height=21)
        self.assertEqual(self.state[token_balance_key(token, self.a.addr)], 1000)
        self.assertNotIn(token_balance_key(token, self.b.addr), self.state)

    def test_bad_locks(self):
        token = self.issue()
        lock = lambda asset, amount, deadline: (
            LOCK,
            asset,
            amount,
            self.b.addr,
            LOCKHASH,
            deadline,
        )
        self.refused("insufficient balance", self.a, lock(ZERO_HASH, 10_000, 20))
        self.refused("insufficient token balance", self.a, lock(token, 1001, 20))
        self.refused("insufficient token balance", self.b, lock(token, 1, 20))
        self.refused("unknown token", self.a, lock(THIRD, 1, 20))
        self.refused("malformed", self.a, lock(ZERO_HASH, 0, 20))
        self.refused("later block", self.a, lock(ZERO_HASH, 5, 10))  # deadline is this block
        self.refused("later block", self.a, lock(ZERO_HASH, 5, 3))
        self.refused("malformed", self.a, (LOCK, ZERO_HASH, 5, b"short", LOCKHASH, 20))
        self.refused("malformed", self.a, lock(ZERO_HASH, 5, 20), outputs=[(self.b.addr, 1)])
        with self.assertRaisesRegex(Invalid, "later block"):  # no height, no escrow
            apply_tx(
                self.state,
                self.a.act(lock(ZERO_HASH, 5, 20), self.nonce[self.a], sign=False),
                PARAMS,
                check_sig=False,
            )

    def test_bad_claims(self):
        escrow = self.lock(self.a, ZERO_HASH, 500, self.b.addr, deadline=20)
        self.refused("wrong secret", self.b, (CLAIM, escrow, b"guess".ljust(32, b".")))
        self.refused("wrong secret", self.b, (CLAIM, escrow, b"guess"))  # wrong length
        self.refused("wrong secret", self.b, (CLAIM, escrow, b""))
        self.refused("wrong secret", self.b, (CLAIM, escrow, LOCKHASH))  # the hash itself
        self.refused("wrong secret", self.b, (CLAIM, escrow, SECRET + bytes(60)))
        self.refused("deadline has passed", self.b, (CLAIM, escrow, SECRET), height=21)
        self.refused("unknown escrow", self.b, (CLAIM, THIRD, SECRET))
        self.refused("unknown escrow", self.b, (CLAIM, b"short", SECRET))
        self.do(self.b, (CLAIM, escrow, SECRET), height=20)  # the last block allowed
        self.refused("unknown escrow", self.b, (CLAIM, escrow, SECRET), height=20)  # not twice
        self.refused("unknown escrow", self.a, (REFUND, escrow), height=30)  # nor refunded after
        self.assertEqual(self.state[self.b.addr][0], 10_000 + 500 - 1)

    def test_bad_refunds(self):
        escrow = self.lock(self.a, ZERO_HASH, 500, self.b.addr, deadline=20)
        for height in (11, 19, 20):
            self.refused("deadline has not passed", self.a, (REFUND, escrow), height=height)
        self.refused("unknown escrow", self.a, (REFUND, THIRD), height=30)
        self.do(self.a, (REFUND, escrow), height=21)
        self.refused("unknown escrow", self.a, (REFUND, escrow), height=22)  # not twice
        self.refused("unknown escrow", self.b, (CLAIM, escrow, SECRET), height=22)

    def test_claim_and_refund_are_never_both_possible(self):
        for height in range(11, 40):
            outcomes = []
            for action in ((CLAIM, None, SECRET), (REFUND, None)):
                self.setUp()
                escrow = self.lock(self.a, ZERO_HASH, 500, self.b.addr, deadline=25)
                try:
                    self.do(self.b, (action[0], escrow) + action[2:], height=height)
                    outcomes.append(True)
                except Invalid:
                    outcomes.append(False)
            self.assertEqual(sum(outcomes), 1, height)  # exactly one, at every height
            self.assertEqual(outcomes[0], height <= 25)

    # ---- new accounts ----

    def test_dust_cannot_open_accounts_where_the_network_sets_a_minimum(self):
        strict = Params(name="dust", difficulty_bits=4, min_new_account=1000)
        self.assertNotEqual(strict.chain_id, replace(strict, min_new_account=0).chain_id)
        state = {self.a.addr: (10_000, 0), self.b.addr: (5, 0)}
        pay = lambda outputs, nonce: apply_tx(
            state,
            self.a.act((), nonce, params=strict, outputs=outputs, sign=False),
            strict,
            check_sig=False,
            height=10,
        )
        with self.assertRaisesRegex(Invalid, "too small to open"):
            pay([(THIRD, 999)], 0)
        with self.assertRaisesRegex(Invalid, "too small to open"):
            pay([(self.b.addr, 1), (THIRD, 1)], 0)
        pay([(self.b.addr, 1), (THIRD, 1000), (THIRD, 1)], 0)  # existing accounts take any amount
        self.assertEqual((state[self.b.addr][0], state[THIRD][0]), (6, 1001))


class SignedAndOnChainTests(unittest.TestCase):
    """The same rules through real blocks, with real signatures."""

    @classmethod
    def setUpClass(cls):
        cls.a, cls.b = key("alice"), key("bob")
        chain = cls.chain = new_chain()
        extend(chain, cls.a.addr)
        extend(chain, cls.b.addr)
        cls.issue = cls.a.act((ISSUE, b"GOLD", 1000), nonce=0)
        cls.token = H(b"token", cls.issue.txid)
        extend(chain, MINER, [cls.issue])
        cls.transfer = cls.a.act((TRANSFER, cls.token), nonce=1, outputs=[(cls.b.addr, 250)])
        cls.lock = cls.a.act((LOCK, cls.token, 100, cls.b.addr, LOCKHASH, 30), nonce=2)
        cls.escrow = H(b"escrow", cls.lock.txid)
        extend(chain, MINER, [cls.transfer, cls.lock])
        cls.fork_point = chain.tip

    def test_block_carries_actions_and_round_trips(self):
        c = self.chain
        self.assertEqual(c.token(self.token), (self.a.addr, 1000, b"GOLD"))
        self.assertEqual(c.token_balance(self.token, self.a.addr), 650)
        self.assertEqual(c.token_balance(self.token, self.b.addr), 250)
        self.assertEqual(c.escrow(self.escrow)[:2], (self.token, 100))
        for tx in (self.issue, self.transfer, self.lock):
            self.assertEqual(Tx.decode(tx.encode()), tx)
        self.assertEqual(tokens_held(c.state(), self.token), 1000)

    def test_action_changed_after_signing(self):
        c = self.chain
        thief = (LOCK, self.token, 100, MINER, LOCKHASH, 30)
        cases = [
            replace(self.lock, action=thief),
            replace(self.transfer, action=(TRANSFER, bytes(32))),
            replace(self.transfer, action=()),  # token payment turned into coin
            replace(self.issue, action=(ISSUE, b"GOLD", 10**9)),
        ]
        for tx in cases:
            state = dict(c.state(c.main[2]))
            if tx.kind is None or tx.nonce != state[self.a.addr][1]:
                state[self.a.addr] = (state[self.a.addr][0], tx.nonce)
            if tx.kind in (TRANSFER, LOCK):
                state[token_key(bytes(32))] = (self.a.addr, 5, b"")
                state[token_key(self.token)] = (self.a.addr, 1000, b"GOLD")
                state[token_balance_key(self.token, self.a.addr)] = 1000
                state[token_balance_key(bytes(32), self.a.addr)] = 1000
            with self.assertRaisesRegex(Invalid, "bad signature"):
                apply_tx(state, tx, PARAMS, height=5)

    def test_claim_with_a_real_signature_and_secret_visible_on_chain(self):
        chain = new_chain()
        for h in self.chain.main[1:]:
            chain.add_block(self.chain.blocks[h])
        claim = self.b.act((CLAIM, self.escrow, SECRET), nonce=0)
        block = extend(chain, MINER, [claim])
        self.assertEqual(chain.token_balance(self.token, self.b.addr), 350)
        self.assertIsNone(chain.escrow(self.escrow))
        self.assertEqual([t.action[2] for t in block.txs if t.kind == CLAIM], [SECRET])
        wrong = self.b.act((CLAIM, self.escrow, b"nope"), nonce=1)
        with self.assertRaisesRegex(Invalid, "unknown escrow|wrong secret|bad signature"):
            chain.add_block(forge(chain, [wrong]))

    def test_builder_drops_actions_that_are_not_yet_or_no_longer_valid(self):
        chain = new_chain()
        for h in self.chain.main[1:]:
            chain.add_block(self.chain.blocks[h])
        early_refund = self.a.act((REFUND, self.escrow), nonce=3)
        self.assertEqual(chain.build_block(MINER, [early_refund]).txs, ())
        while chain.height < 30:
            extend(chain, MINER)
        late_claim = self.b.act((CLAIM, self.escrow, SECRET), nonce=0)
        self.assertEqual(chain.build_block(MINER, [late_claim]).txs, ())  # height 31 > 30
        extend(chain, MINER, [early_refund])
        self.assertEqual(chain.token_balance(self.token, self.a.addr), 750)

    def test_decoding_hostile_actions(self):
        raw = self.lock.encode()
        body_len = len(self.lock.body())
        action_at = body_len - (1 + 32 + 8 + 32 + 32 + 8)
        self.assertEqual(raw[action_at], 3)
        for code in (6, 99, 255):
            with self.assertRaises(DecodeError):
                Tx.decode(raw[:action_at] + bytes([code]) + raw[action_at + 1 :])
        rng = random.Random(8)
        for tx in (self.issue, self.transfer, self.lock):
            good = tx.encode()
            for _ in range(600):
                data = bytearray(good)
                data[rng.randrange(len(tx.body()))] ^= 1 << rng.randrange(8)
                try:
                    decoded = Tx.decode(bytes(data))
                except DecodeError:
                    continue
                self.assertEqual(decoded.encode(), bytes(data))  # one encoding only
        long_name = self.a.act((ISSUE, b"x" * 16, 5), nonce=0, sign=False).body()
        self.assertIn(b"x" * 16, long_name)

    # ---- proofs ----

    def test_light_client_reads_tokens_and_escrows_by_proof(self):
        c = self.chain
        client = LightClient(PARAMS, Clock(2_000_000))
        client.sync(serve(c))
        state = c.state()

        def read(k):
            return client.entry(k, entry_proof(state, k), 0)

        self.assertEqual(read(token_key(self.token)), (self.a.addr, 1000, b"GOLD"))
        self.assertEqual(read(token_balance_key(self.token, self.b.addr)), 250)
        self.assertEqual(
            read(escrow_key(self.escrow)), (self.token, 100, self.a.addr, self.b.addr, LOCKHASH, 30)
        )
        self.assertIsNone(read(token_balance_key(self.token, THIRD)))
        self.assertIsNone(read(escrow_key(THIRD)))
        self.assertIsNone(read(token_key(THIRD)))

    def test_lying_node_cannot_fake_a_token_balance_or_an_escrow(self):
        c = self.chain
        root = c.blocks[c.tip].header.state_root
        rich = dict(c.state())
        rich[token_balance_key(self.token, THIRD)] = 10**9
        k = token_balance_key(self.token, THIRD)
        with self.assertRaisesRegex(Invalid, "does not match"):
            verify_entry_proof(root, k, entry_proof(rich, k))
        gone = dict(c.state())
        del gone[escrow_key(self.escrow)]  # pretend the escrow is settled
        k = escrow_key(self.escrow)
        with self.assertRaisesRegex(Invalid, "does not match"):
            verify_entry_proof(root, k, entry_proof(gone, k))
        # A true proof for one key, offered for another.
        other = token_balance_key(self.token, self.b.addr)
        with self.assertRaisesRegex(Invalid, "absent|malformed"):
            verify_entry_proof(root, k, entry_proof(c.state(), other))
        for bad_key in (b"", b"\x09" + bytes(32), b"\x02" + bytes(32), bytes(33)[:20]):
            with self.assertRaises(Invalid):
                verify_entry_proof(root, bad_key, entry_proof(c.state(), k))

    # ---- through a node ----

    def test_node_serves_and_pools_actions(self):
        node = Node(PARAMS, clock=Clock(2_000_000))
        for h in self.chain.main[1:]:
            node.chain.add_block(self.chain.blocks[h])
        url = f"http://127.0.0.1:{node.start()}"
        try:
            token, escrow = self.token.hex(), self.escrow.hex()
            self.assertEqual(http_json("GET", f"{url}/token/{token}")[1]["supply"], 1000)
            self.assertEqual(
                http_json("GET", f"{url}/tokenbalance/{token}/{self.b.addr.hex()}")[1],
                {"balance": 250},
            )
            info = http_json("GET", f"{url}/escrow/{escrow}")[1]
            self.assertEqual((info["amount"], info["deadline"]), (100, 30))
            for path in (
                f"/token/{'11' * 32}",
                f"/escrow/{'11' * 32}",
                "/token/zz",
                f"/tokenbalance/{token}/00",
                f"/proof/entry/{'07' * 33}/{self.chain.tip.hex()}",
            ):
                self.assertIn(http_json("GET", url + path)[0], (400, 404), path)
            key_hex = escrow_key(self.escrow).hex()
            proof = http_json("GET", f"{url}/proof/entry/{key_hex}/{self.chain.tip.hex()}")[1][
                "proof"
            ]
            root = self.chain.blocks[self.chain.tip].header.state_root
            self.assertIsNotNone(verify_entry_proof(root, escrow_key(self.escrow), proof))
            long_key = token_balance_key(self.token, self.b.addr)  # the longest path served
            status, reply = http_json(
                "GET", f"{url}/proof/entry/{long_key.hex()}/{self.chain.tip.hex()}"
            )
            self.assertEqual(status, 200)
            self.assertEqual(
                verify_entry_proof(root, long_key, reply["proof"]), (250).to_bytes(8, "big")
            )
            self.assertEqual(http_json("GET", url + "/" + "a" * 400)[0], 400)

            wrong = self.b.act((CLAIM, self.escrow, b"guess"), nonce=0)
            self.assertEqual(http_json("POST", url + "/tx", {"tx": wrong.encode().hex()})[0], 400)
            claim = self.b.act((CLAIM, self.escrow, SECRET), nonce=0)
            send = self.b.act((TRANSFER, self.token), nonce=1, outputs=[(THIRD, 10)])
            self.assertEqual(http_json("POST", url + "/tx", {"tx": claim.encode().hex()})[0], 200)
            status, reply = http_json("POST", url + "/tx", {"tx": send.encode().hex()})
            self.assertEqual(status, 400)  # nothing but settlements waits behind one
            self.assertIn("must be mined first", reply["error"])
            self.assertEqual(len(node.mine_one(MINER, max_tries=10**7).txs), 1)
            self.assertEqual(http_json("POST", url + "/tx", {"tx": send.encode().hex()})[0], 200)
            block = node.mine_one(MINER, max_tries=10**7)
            self.assertEqual(len(block.txs), 1)
            self.assertEqual(node.chain.token_balance(self.token, self.b.addr), 340)
            listed = [
                http_json("GET", f"{url}/block/height/{node.chain.height - back}")[1]["txs"]
                for back in (1, 0)
            ]
            self.assertEqual(
                [[t["secret"] for t in txs] for txs in listed], [[SECRET.hex()], [None]]
            )
        finally:
            node.stop()


if __name__ == "__main__":
    unittest.main()
