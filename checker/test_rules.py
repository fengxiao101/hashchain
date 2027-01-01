"""Tests from spec.md alone. Run in the folder above: python3 -m unittest checker.test_rules"""

import contextlib
import hashlib
import io
import os
import random
import subprocess
import sys
import tempfile
import unittest
from fractions import Fraction
from unittest import mock

from . import __main__ as command
from . import openssl_verify, rules
from .rules import Bad, Checker, Network

# ------------------------------------------------- helpers that do not use rules.py


def sha(data):
    return hashlib.sha256(data).digest()


def h(label, data):
    return sha(b"hashchain/v1/" + label + b"\0" + data)


def b4(n):
    return n.to_bytes(4, "big")


def b8(n):
    return n.to_bytes(8, "big")


Z = bytes(32)
KEY = {1: 32, 2: 48, 3: 64}
SIG = {1: 7856, 2: 16224, 3: 29792}


def fake_sign(suite, key, message):
    return (sha(bytes([suite]) + key + message) * 1000)[: SIG[suite]]


def fake_verify(suite, key, message, signature):
    return signature == fake_sign(suite, key, message)


class Who:
    """A single key, or a policy of `m` of several."""

    def __init__(self, name, suite=1):
        self.suite = suite
        self.key = (sha(name.encode()) * 2)[: KEY[suite]]
        self.address = h(b"address", bytes([suite]) + self.key)

    def sign(self, message):
        return fake_sign(self.suite, self.key, message)


class Policy(Who):
    def __init__(self, m, members, use):
        self.members = sorted(members, key=lambda w: bytes([w.suite]) + w.key)
        self.use = use
        self.suite = 5
        self.key = bytes([m, len(members)]) + b"".join(
            bytes([w.suite]) + w.key for w in self.members
        )
        self.address = h(b"address", b"\x05" + self.key)

    def sign(self, message):
        return b"".join(bytes([i]) + self.members[i].sign(message) for i in self.use)


NO_ACTION = b"\0"


def issue(name, supply):
    return b"\1" + bytes([len(name)]) + name + b8(supply)


def transfer(token):
    return b"\2" + token


def lock(asset, amount, recipient, hashlock, deadline):
    return b"\3" + asset + b8(amount) + recipient + hashlock + b8(deadline)


def claim(escrow, secret):
    return b"\4" + escrow + b"\x20" + secret


def refund(escrow):
    return b"\5" + escrow


def order(token, side, amount, least):
    return b"\6" + token + bytes([side]) + b8(amount) + b8(least)


def deposit(token, coin, tokens, least=0):
    return b"\7" + token + b8(coin) + b8(tokens) + b8(least)


def withdraw(token, shares, least_coin=0, least_tokens=0):
    return b"\x08" + token + b8(shares) + b8(least_coin) + b8(least_tokens)


def vault(asset, amount, rescuer, delay):
    return b"\x09" + asset + b8(amount) + rescuer + b8(delay)


def ask(key, amount, to):
    return b"\x0a" + key + b8(amount) + to


def pay(key):
    return b"\x0b" + key


def rescue(key):
    return b"\x0c" + key


SMALL = dict(
    name="test",
    difficulty_bits=4,
    block_seconds=10,
    retarget_window=5,
    reward=50_000_000,
    halving_interval=100,
    max_txs=64,
    min_new_account=1000,
    entry_cost=10_000,
    genesis_time=1000,
    memory_mb=0,
)


def network(**changes):
    return Network(**{**SMALL, **changes})


def body(net, who, nonce, action=NO_ACTION, outputs=(), fee=0, expires=0):
    return (
        b"\2"
        + net.chain_id
        + bytes([who.suite])
        + who.key
        + b8(nonce)
        + b8(fee)
        + b8(expires)
        + bytes([len(outputs)])
        + b"".join(to + b8(amount) for to, amount in outputs)
        + action
    )


def signed(who, the_body):
    return the_body + who.sign(b"hashchain/v1/txsig\0" + the_body)


def make_block(checker, txs=(), miner=Z, parent=None, **changes):
    """Mines a block of raw transactions. A bad transaction leaves the state root wrong,
    but is found before that is looked at."""
    net = checker.network
    parent = checker.blocks[parent or checker.tip]
    f = dict(
        version=net.rules,
        chain_id=net.chain_id,
        height=parent.height + 1,
        previous=parent.hash,
        timestamp=parent.timestamp + 10,
        target=checker.target_after(parent.hash),
        miner=miner,
        count=len(txs),
        after=b"",
        mined=True,
    )
    f.update((k, v) for k, v in changes.items() if k in f)
    try:
        parsed = [rules.read_transaction(rules.Reader(raw)) for raw in txs]
        roots = dict(tx_root=rules.tx_root(parsed), wit_root=rules.wit_root(parsed))
        roots["state_root"] = rules.state_root(
            rules.execute(net, checker.verify, parent.state, parsed, f["height"], miner)
        )
    except Bad:
        roots = {"tx_root": Z, "wit_root": Z, "state_root": Z, **locals().get("roots", {})}
    roots.update((k, v) for k, v in changes.items() if k in roots)
    front = (
        bytes([f["version"]])
        + f["chain_id"]
        + b8(f["height"])
        + f["previous"]
        + roots["tx_root"]
        + roots["wit_root"]
        + roots["state_root"]
        + b8(f["timestamp"])
        + f["target"].to_bytes(32, "big")
        + miner
    )
    nonce = 0
    while (rules.work_number(net, front + b8(nonce)) <= f["target"]) != f["mined"]:
        nonce += 1
    return front + b8(nonce) + b4(f["count"]) + b"".join(txs) + f["after"]


def coin_of(state, who):
    value = state.get(b"\0" + who.address)
    return None if value is None else int.from_bytes(value[:8], "big")


def tokens_of(state, token, who):
    return int.from_bytes(state.get(b"\2" + token + who.address, b""), "big")


def shares_of(state, token, who):
    return int.from_bytes(state.get(b"\5" + token + who.address, b""), "big")


def pool_of(state, token):
    value = state[b"\4" + token]
    return tuple(int.from_bytes(value[i : i + 8], "big") for i in (0, 8, 16))


# ----------------------------------------------------------------------- the tests


class Notation(unittest.TestCase):
    def test_merkle(self):
        leaf = lambda x: h(b"merkle-leaf", x)
        node = lambda a, b: h(b"merkle-node", a + b)
        a, b, c, d, e = (leaf(x) for x in (b"a", b"b", b"c", b"d", b"e"))
        self.assertEqual(rules.merkle_root([]), h(b"merkle-empty", b""))
        self.assertEqual(rules.merkle_root([b"a"]), a)
        self.assertEqual(rules.merkle_root([b"a", b"b"]), node(a, b))
        self.assertEqual(rules.merkle_root([b"a", b"b", b"c"]), node(node(a, b), c))
        self.assertEqual(rules.merkle_root([b"a", b"b", b"c", b"d"]), node(node(a, b), node(c, d)))
        self.assertEqual(
            rules.merkle_root([b"a", b"b", b"c", b"d", b"e"]), node(node(node(a, b), node(c, d)), e)
        )

    def test_scrypt(self):
        want = "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906"
        for f in (rules.scrypt, rules.plain_scrypt):  # RFC 7914, section 12
            self.assertEqual(f(b"", b"", 16, 1, 1, 64).hex(), want)
        self.assertEqual(
            rules.plain_scrypt(b"x", b"y", 64, 8, 2, 32), rules.scrypt(b"x", b"y", 64, 8, 2, 32)
        )


class Networks(unittest.TestCase):
    def test_chain_id(self):
        plain = b4(5) + b"test\0" + b4(4) + b4(10) + b4(5) + b8(50_000_000) + b8(100) + b4(64)
        none = network(min_new_account=0, entry_cost=0, genesis_time=0)
        self.assertEqual(none.chain_id, h(b"chain", plain))
        everything = network(memory_mb=2)
        self.assertEqual(
            everything.chain_id,
            h(
                b"chain",
                plain
                + b"\2min-new-account"
                + b8(1000)
                + b"\3entry-cost"
                + b8(10_000)
                + b"\4genesis-time"
                + b8(1000)
                + b"\5memory-mb"
                + b8(2),
            ),
        )
        self.assertEqual(network(max_new=0).chain_id, network().chain_id)
        self.assertEqual(
            network(entry_cost=0, max_new=4).chain_id,
            h(
                b"chain",
                plain
                + b"\2min-new-account"
                + b8(1000)
                + b"\4genesis-time"
                + b8(1000)
                + b"\6max-new"
                + b8(4),
            ),
        )

    def test_rules(self):
        """Rules 3 leave no trace in the chain id: these two were made by the checker as it was
        before there was such a setting."""
        for net in (network(max_new=4), network(max_new=4, rules=3)):
            self.assertEqual(
                net.chain_id.hex(),
                "5ce1efee62fa1ca93028f9e7a3977b9db3424f04a707fa4c63ec95ec2319ab73",
            )
            self.assertEqual(
                Checker(net, None).genesis_hash.hex(),
                "c84e9efb0c23fa6995ae4ff8d6690c1e7bee5ec0c51c36ab70c5a6d49fae26df",
            )
        plain = b4(5) + b"test\0" + b4(4) + b4(10) + b4(5) + b8(50_000_000) + b8(100) + b4(64)
        self.assertEqual(
            network(min_new_account=0, entry_cost=0, genesis_time=0, rules=4).chain_id,
            h(b"chain", plain + b"\7rules" + b8(4)),
        )
        self.assertEqual(
            network(memory_mb=2, max_new=4, rules=4).chain_id,
            h(
                b"chain",
                plain
                + b"\2min-new-account"
                + b8(1000)
                + b"\3entry-cost"
                + b8(10_000)
                + b"\4genesis-time"
                + b8(1000)
                + b"\5memory-mb"
                + b8(2)
                + b"\6max-new"
                + b8(4)
                + b"\7rules"
                + b8(4),
            ),
        )

    def test_targets(self):
        self.assertEqual(network().initial_target, 2**252 - 1)
        self.assertEqual(network().easiest_target, 2**252 - 1)
        self.assertEqual(network(difficulty_bits=20).initial_target, 2**236 - 1)
        self.assertEqual(network(difficulty_bits=20).easiest_target, 2**244 - 1)

    def test_ranges(self):
        for field, (low, high) in dict(
            difficulty_bits=(4, 240),
            block_seconds=(2, 86400),
            retarget_window=(2, 1000),
            reward=(0, 2**53),
            halving_interval=(1, 2**32),
            max_txs=(0, 10_000),
            min_new_account=(0, 2**53),
            entry_cost=(0, 2**53),
            genesis_time=(0, 2**40),
            memory_mb=(0, 64),
            max_new=(0, 32),
            rules=(3, 4),
        ).items():
            for value in (low, high):
                network(**{"reward": 1, "halving_interval": 1, field: value})
            for value in (low - 1, high + 1, 5.0, None, True):
                with self.assertRaises(ValueError):
                    network(**{"reward": 1, "halving_interval": 1, field: value})
        for wrong in (
            dict(memory_mb=3),
            dict(name="\ud800"),
            dict(name=b"x"),
            dict(reward=2**53, halving_interval=2**10),
        ):
            with self.assertRaises(ValueError):
                network(**wrong)
        network(reward=2**53 - 1, halving_interval=2**10)


class StateRoot(unittest.TestCase):
    def test_by_hand(self):
        leaf = lambda k, v: h(b"state-leaf", k + v)
        node = lambda a, b: h(b"state-node", a + b)
        self.assertEqual(rules.state_root({}), h(b"state", b8(0) + Z))
        self.assertEqual(rules.state_root({b"k": b"v"}), h(b"state", b8(1) + leaf(b"k", b"v")))

        # Find keys whose paths begin with given bits.
        def key(bits, skip=()):
            n = 0
            while True:
                k = b"%d" % n
                path = int.from_bytes(h(b"state-path", k), "big")
                if format(path, "0256b").startswith(bits) and k not in skip:
                    return k
                n += 1

        a, b = key("0"), key("1")
        self.assertEqual(
            rules.state_root({b: b"y", a: b"x"}),
            h(b"state", b8(2) + node(leaf(a, b"x"), leaf(b, b"y"))),
        )
        # Two that part at the third bit only, with nothing beside them.
        c, d = key("110"), key("111")
        deep = node(Z, node(Z, node(leaf(c, b"x"), leaf(d, b"y"))))
        self.assertEqual(rules.state_root({c: b"x", d: b"y"}), h(b"state", b8(2) + deep))
        # And with one more, which stays a leaf at depth 1.
        three = node(leaf(a, b"z"), node(Z, node(leaf(c, b"x"), leaf(d, b"y"))))
        self.assertEqual(rules.state_root({c: b"x", d: b"y", a: b"z"}), h(b"state", b8(3) + three))


class Difficulty(unittest.TestCase):
    def test_first_ones(self):
        net = network(difficulty_bits=20, retarget_window=3)
        start = net.initial_target
        for length in (1, 2, 3, 4):  # parent's height 0 to 3
            self.assertEqual(rules.next_target(net, [(i, 7) for i in range(length)]), start)
        self.assertNotEqual(rules.next_target(net, [(i, 7) for i in range(5)]), start)

    def test_by_hand(self):
        net = network(difficulty_bits=20, retarget_window=3)  # expected = 30

        def after(times, targets):
            return rules.next_target(net, list(zip(times, targets)))

        T = [99, 99, 1000, 2000, 3001]  # the last three: total 6001
        # Exactly on time: floor(6001 / 3) = 2000.
        self.assertEqual(after([0, 5, 15, 25, 35], T), 2000)
        # 3 seconds instead of 30: 30 + floor(-27 / 4) = 30 - 7 = 23; 2000 * 23 / 30 = 1533.3
        self.assertEqual(after([0, 5, 6, 7, 8], T), 1533)
        # 31 instead of 30: floor(1/4) = 0. 29: floor(-1/4) = -1, 2000 * 29 / 30 = 1933.3
        self.assertEqual(after([0, 5, 6, 7, 36], T), 2000)
        self.assertEqual(after([0, 5, 6, 7, 34], T), 1933)
        # 146 is the last below twice (59), 150 gives 60, and more changes nothing.
        self.assertEqual(after([0, 5, 6, 7, 5 + 149], T), 2000 * 59 // 30)
        self.assertEqual(after([0, 5, 6, 7, 5 + 150], T), 4000)
        self.assertEqual(after([0, 5, 6, 7, 5 + 99999], T), 4000)
        # Never below 1, never easier than the easiest.
        self.assertEqual(after([0, 5, 6, 7, 8], [1] * 5), 1)
        self.assertEqual(after([0, 5, 6, 7, 9999], [2**244 - 1] * 5), 2**244 - 1)

    def test_in_a_chain(self):
        checker = Checker(network(retarget_window=2), fake_verify)
        for height in range(1, 4):
            checker.add(make_block(checker, timestamp=1000 + height))
        start = 2**252 - 1
        # Parent 3 at 1003, two before it 1001: 2 instead of 20: 20 + floor(-18/4) = 15.
        with self.assertRaisesRegex(Bad, "target"):
            checker.add(make_block(checker, target=start))
        checker.add(make_block(checker, target=start * 15 // 20))
        self.assertEqual(checker.height, 4)
        self.assertEqual(checker.work(checker.tip), 3 * 16 + 2**256 // (start * 15 // 20 + 1))

    def test_memory(self):
        net = network(memory_mb=1)
        checker = Checker(net, fake_verify)
        raw = make_block(checker)
        checker.add(raw)
        header = raw[:-4]
        mixed = rules.scrypt(header, b"hashchain work", 1024, 8, 1, 32)
        n = int.from_bytes(h(b"work", h(b"block", header) + mixed), "big")
        self.assertLessEqual(n, net.initial_target)
        with self.assertRaisesRegex(Bad, "work"):
            checker.add(make_block(checker, mined=False))


class Blocks(unittest.TestCase):
    def setUp(self):
        self.net = network()
        self.checker = Checker(self.net, fake_verify)

    def bad(self, raw, why):
        before = (self.checker.tip, dict(self.checker.blocks))
        with self.assertRaisesRegex(Bad, why):
            self.checker.add(raw)
        self.assertEqual(before, (self.checker.tip, dict(self.checker.blocks)))

    def test_first_block(self):
        empty = h(b"merkle-empty", b"")
        header = (
            b"\3"
            + self.net.chain_id
            + b8(0)
            + Z
            + empty
            + empty
            + h(b"state", b8(0) + Z)
            + b8(1000)
            + (2**252 - 1).to_bytes(32, "big")
            + Z
            + b8(0)
        )
        self.assertEqual(self.checker.genesis_hash, h(b"block", header))
        self.assertEqual(self.checker.add(header + b4(0)), self.checker.genesis_hash)
        self.assertEqual((self.checker.height, self.checker.work(self.checker.tip)), (0, 0))
        self.bad(header + b4(0) + b"x", "left over")

    def test_first_byte(self):
        """It is the network's rules, the first block's too."""
        empty = h(b"merkle-empty", b"")
        for number, other in ((3, 4), (4, 3)):
            net = network(rules=number)
            c = Checker(net, fake_verify)
            self.assertEqual(
                c.genesis,
                bytes([number])
                + net.chain_id
                + b8(0)
                + Z
                + empty
                + empty
                + h(b"state", b8(0) + Z)
                + b8(1000)
                + (2**252 - 1).to_bytes(32, "big")
                + Z
                + b8(0)
                + b4(0),
            )
            self.assertEqual(c.genesis_hash, h(b"block", c.genesis[:-4]))
            for wrong in (other, 0, 5):
                with self.assertRaisesRegex(Bad, "first byte"):
                    c.add(make_block(c, version=wrong))
            raw = make_block(c)
            self.assertEqual(raw[0], number)
            c.add(raw)

    def test_miner_only(self):
        miner = Who("m")
        raw = make_block(self.checker, miner=miner.address)
        got = self.checker.add(raw)
        self.assertEqual(got, h(b"block", raw[:-4]))
        self.assertEqual(self.checker.state(), {b"\0" + miner.address: b8(50_000_000) + b8(0)})
        self.assertEqual(
            self.checker.state_root(),
            h(b"state", b8(1) + h(b"state-leaf", b"\0" + miner.address + b8(50_000_000) + b8(0))),
        )
        self.assertEqual(self.checker.work(got), 16)
        self.assertEqual(self.checker.add(raw), got)  # known already

    def test_faults(self):
        c = self.checker
        good = make_block(c)
        for why, raw in {
            "first byte": make_block(c, version=2),
            "other chain": make_block(c, chain_id=Z),
            "height": make_block(c, height=2),
            "unknown parent": make_block(c, previous=Z),
            "not later": make_block(c, timestamp=1000),
            "wrong target": make_block(c, target=2**252 - 2),
            "work": make_block(c, mined=False),
            "wrong tx_root": make_block(c, tx_root=Z),
            "wrong wit_root": make_block(c, wit_root=Z),
            "wrong state_root": make_block(c, state_root=Z),
            "too short": make_block(c, count=1),
            "left over": make_block(c, after=b"\0"),
            "too many": good[:-4] + b4(2**32 - 1),
            "too long": good + bytes(1_000_000),
        }.items():
            self.bad(raw, why)
        for size in range(len(good)):
            self.bad(good[:size], "too short")
        c.add(make_block(c, timestamp=1001))
        self.bad(b"", "too short")

    def test_length_limit(self):
        # 1,000,000 bytes is not too long (it fails for another reason).
        good = make_block(self.checker)
        self.bad(good + bytes(1_000_000 - len(good)), "left over")
        self.bad(good + bytes(1_000_001 - len(good)), "too long")

    def test_branches(self):
        c = self.checker
        a1 = c.add(make_block(c, miner=b"a" * 32))
        b1 = c.add(make_block(c, miner=b"b" * 32, parent=c.genesis_hash))
        self.assertEqual(c.tip, a1)  # the same work: the first
        b2 = c.add(make_block(c, miner=b"b" * 32, parent=b1))
        self.assertEqual((c.tip, c.height, c.work(b2)), (b2, 2, 32))
        self.assertEqual(c.state(a1), {b"\0" + b"a" * 32: b8(50_000_000) + b8(0)})
        self.assertEqual(c.state(), {b"\0" + b"b" * 32: b8(100_000_000) + b8(0)})
        self.assertEqual(c.state(c.genesis_hash), {})

    def test_halving(self):
        net = network(halving_interval=2, reward=7)
        self.assertEqual(
            [rules.block_reward(net, n) for n in (1, 2, 3, 4, 5, 6, 127, 128, 9999)],
            [7, 3, 3, 1, 1, 0, 0, 0, 0],
        )
        checker = Checker(network(reward=0), fake_verify)
        checker.add(make_block(checker))  # made, even with nothing
        self.assertEqual(checker.state(), {b"\0" + Z: b8(0) + b8(0)})

    def test_max_txs(self):
        who = Who("a")
        c = Checker(network(max_txs=2), fake_verify)
        c.add(make_block(c, miner=who.address))
        pay = [signed(who, body(c.network, who, n, outputs=[(who.address, 1)])) for n in range(3)]
        with self.assertRaisesRegex(Bad, "too many"):
            c.add(make_block(c, pay))
        c.add(make_block(c, pay[:2]))
        c.add(make_block(c, pay[2:]))


class WithCoin(unittest.TestCase):
    """A chain where A and B have mined 100,000,000 each and P (2 of 3) 50,000,000, and A
    has issued 1,000,000 GOLD (nonce 1 comes next; it cost 20,000)."""

    MAX_NEW = 0
    RULES = 3

    @classmethod
    def setUpClass(cls):
        cls.net = network(retarget_window=50, max_new=cls.MAX_NEW, rules=cls.RULES)
        cls.c = c = Checker(cls.net, fake_verify)
        cls.A, cls.B, cls.X = Who("a"), Who("b", 2), Who("x", 3)
        cls.P = Policy(2, [Who("p"), Who("q", 2), Who("r", 3)], [0, 2])
        for who in (cls.A, cls.A, cls.B, cls.B, cls.P):
            c.add(make_block(c, miner=who.address))
        the_issue = body(cls.net, cls.A, 0, issue(b"GOLD", 1_000_000))
        cls.gold = h(b"token", h(b"tx", the_issue))
        c.add(make_block(c, [signed(cls.A, the_issue)]))
        cls.base = c.tip  # height 6
        cls.a0 = 100_000_000 - 20_000

    def tx(self, who, nonce, *args, **kw):
        return signed(who, body(self.net, who, nonce, *args, **kw))

    def good(self, *txs, parent=None, miner=Z):
        got = self.c.add(make_block(self.c, txs, miner=miner, parent=parent or self.base))
        self.last = got
        return self.c.state(got)

    def bad(self, why, *txs, parent=None):
        raw = make_block(self.c, txs, parent=parent or self.base)
        count = len(self.c.blocks)
        with self.assertRaisesRegex(Bad, why):
            self.c.add(raw)
        self.assertEqual(count, len(self.c.blocks))


class Payments(WithCoin):
    def test_issue_made(self):
        state = self.c.state(self.base)
        self.assertEqual(coin_of(state, self.A), self.a0)
        self.assertEqual(state[b"\1" + self.gold], self.A.address + b8(1_000_000) + b"\4GOLD")
        self.assertEqual(state[b"\2" + self.gold + self.A.address], b8(1_000_000))
        self.assertEqual(len(state), 6)  # A, B, P, Z; token, balance

    def test_payment(self):
        state = self.good(
            self.tx(self.A, 1, outputs=[(self.X.address, 1000), (self.B.address, 1)], fee=7),
            miner=self.P.address,
        )
        self.assertEqual(state[b"\0" + self.A.address], b8(self.a0 - 11_008) + b8(2))  # X is new
        self.assertEqual(coin_of(state, self.X), 1000)
        self.assertEqual(coin_of(state, self.B), 100_000_001)
        self.assertEqual(coin_of(state, self.P), 100_000_007)

    def test_limits(self):
        X, A, B = self.X.address, self.A, self.B
        t = self.tx
        self.good(t(A, 1, outputs=[(B.address, self.a0)]))
        self.bad("not enough coin", t(A, 1, outputs=[(B.address, self.a0 + 1)]))
        self.bad("not enough coin", t(A, 1, outputs=[(B.address, self.a0)], fee=1))
        # A new account costs its sender 10,000 as well, once.
        state = self.good(t(A, 1, outputs=[(X, self.a0 - 10_001), (X, 1)]))
        self.assertEqual((coin_of(state, A), coin_of(state, self.X)), (0, self.a0 - 10_000))
        self.bad("new entries", t(A, 1, outputs=[(X, self.a0 - 9_999)]))
        state = self.good(t(A, 1, outputs=[(X, 1000), (Who("y").address, 1000)]))
        self.assertEqual(coin_of(state, A), self.a0 - 22_000)
        # What goes to oneself is there to pay with.
        self.good(t(A, 1, outputs=[(X, 1000), (A.address, self.a0 - 1000)]))
        self.bad("not enough coin", t(A, 1, outputs=[(X, 2**64 - 1)] * 2))
        self.bad("nonce", t(A, 0, outputs=[(X, 1000)]))
        self.bad("nonce", t(A, 2, outputs=[(X, 1000)]))
        self.bad("too little", t(A, 1, outputs=[(X, 999)]))
        self.good(t(A, 1, outputs=[(X, 1000), (X, 1)]))
        self.bad("too little", t(A, 1, outputs=[(X, 1), (X, 1000)]))
        self.good(t(A, 1, outputs=[(X, 1000)]), t(B, 0, outputs=[(X, 1)]))
        self.bad("of nothing", t(A, 1, outputs=[(X, 1000), (B.address, 0)]))
        self.bad("no outputs", t(A, 1))
        self.good(t(A, 1, outputs=[(B.address, 1)] * 32))
        self.bad("too many outputs", t(A, 1, outputs=[(B.address, 1)] * 33))
        self.bad("no account", t(self.X, 0, outputs=[(A.address, 1)]))
        self.good(t(A, 1, outputs=[(A.address, self.a0)]))  # to oneself: all of it
        for expires, why in ((0, None), (7, None), (8, None), (6, "expired")):
            pay = t(A, 1, outputs=[(B.address, 1)], expires=expires)
            self.bad(why, pay) if why else self.good(pay)

    def test_authority(self):
        pay = body(self.net, self.A, 1, outputs=[(self.B.address, 1)])
        self.bad("bad signature", pay + self.B.sign(b"")[:7856])
        self.bad("bad signature", pay + self.A.sign(pay))  # without the prefix
        for n, suite in ((33, 0), (33, 4), (33, 6)):
            self.bad("unknown suite", pay[:n] + bytes([suite]) + signed(self.A, pay)[n + 1 :])
        self.bad("first byte", b"\1" + signed(self.A, pay)[1:])
        other = body(network(name="other"), self.A, 1, outputs=[(self.B.address, 1)])
        self.bad("other chain", signed(self.A, other))
        self.good(self.tx(self.B, 0, outputs=[(self.A.address, 1)]))  # suite 2

    def test_policy(self):
        def pay(policy):
            return self.tx(policy, 0, outputs=[(self.A.address, 1)])

        P = self.P
        for use in ([0, 1], [0, 2], [1, 2]):
            P.use = use
            self.good(pay(P))
        for use, why in (
            ([0, 0], "position"),
            ([2, 0], "position"),
            ([0], "too short"),
            ([0, 1, 2], "left over|too short"),
        ):
            P.use = use
            self.bad(why, pay(P))
        P.use = [0, 2]
        self.bad(
            "position", self.tx(P, 0, outputs=[(self.A.address, 1)])[:-29793] + b"\3" + bytes(29792)
        )
        members = P.members
        for m, listed, why in (
            (0, members, "1 <= m"),
            (4, members, "1 <= m"),
            (1, members * 3, "1 <= m"),
            (1, members[::-1], "rise"),
            (1, [members[0]] * 2, "rise"),
        ):
            fake = Policy(m, listed, [0])
            fake.members = listed
            fake.key = bytes([m, len(listed)]) + b"".join(bytes([w.suite]) + w.key for w in listed)
            self.bad(why, pay(fake))
        eight = Policy(1, [Who(str(i)) for i in range(8)], [7])
        state = self.good(self.tx(self.A, 1, outputs=[(eight.address, 1000)]), pay(eight))
        self.assertEqual(coin_of(state, eight), 999)


class Tokens(WithCoin):
    def test_issue(self):
        a = self.A
        self.bad("no supply", self.tx(a, 1, issue(b"", 0)))
        state = self.good(self.tx(a, 1, issue(b"", 1)), self.tx(a, 2, issue(b"x" * 16, 2**64 - 1)))
        self.assertEqual(coin_of(state, a), self.a0 - 40_000)
        self.bad("too long", self.tx(a, 1, issue(b"x" * 17, 1)))
        self.bad("outputs with", self.tx(a, 1, issue(b"x", 1), [(a.address, 1)]))
        # 20,000 are needed after the fee.
        self.good(self.tx(a, 1, issue(b"x", 1), fee=self.a0 - 20_000))
        self.bad("new entries", self.tx(a, 1, issue(b"x", 1), fee=self.a0 - 19_999))

    def test_transfer(self):
        a, b, x, g = self.A, self.B, self.X, self.gold
        state = self.good(
            self.tx(a, 1, transfer(g), [(x.address, 1), (b.address, 2), (x.address, 3)])
        )
        self.assertEqual([tokens_of(state, g, w) for w in (a, b, x)], [999_994, 2, 4])
        self.assertEqual(coin_of(state, a), self.a0 - 20_000)  # two new entries
        self.assertIsNone(coin_of(state, x))
        state = self.good(self.tx(a, 1, transfer(g), [(b.address, 1_000_000)]))
        self.assertNotIn(b"\2" + g + a.address, state)
        self.bad("not enough tokens", self.tx(a, 1, transfer(g), [(b.address, 1_000_001)]))
        self.bad("not enough tokens", self.tx(a, 1, transfer(g), [(b.address, 2**64 - 1)] * 2))
        self.bad("not there", self.tx(a, 1, transfer(Z), [(b.address, 1)]))
        self.bad("no outputs", self.tx(a, 1, transfer(g)))
        # B has some, and gives all of it away before A's transfer: A pays for B's entry anew.
        give = self.tx(a, 1, transfer(g), [(b.address, 5)])
        more = self.tx(a, 2, transfer(g), [(b.address, 5)])
        state = self.good(give, more)
        self.assertEqual(coin_of(state, a), self.a0 - 10_000)
        state = self.good(give, self.tx(b, 0, transfer(g), [(a.address, 5)]), more)
        self.assertEqual(coin_of(state, a), self.a0 - 20_000)
        # All to oneself: the entry was there, and costs nothing.
        state = self.good(self.tx(a, 1, transfer(g), [(a.address, 1_000_000)]))
        self.assertEqual((coin_of(state, a), tokens_of(state, g, a)), (self.a0, 1_000_000))
        self.good(self.tx(a, 1, transfer(g), [(b.address, 1)], fee=self.a0 - 10_000))
        self.bad("new entries", self.tx(a, 1, transfer(g), [(b.address, 1)], fee=self.a0 - 9_999))


class Escrows(WithCoin):
    def locked(self, *args):
        raw = body(self.net, self.A, 1, lock(*args))
        state = self.good(signed(self.A, raw))
        return h(b"escrow", h(b"tx", raw)), state

    def test_lock(self):
        a, b, x, g, t = self.A, self.B, self.X, self.gold, self.tx
        key, state = self.locked(Z, 15_000, x.address, sha(b"s" * 32), 9)
        self.assertEqual(
            state[b"\3" + key], Z + b8(15_000) + a.address + x.address + sha(b"s" * 32) + b8(9)
        )
        self.assertEqual(coin_of(state, a), self.a0 - 25_000)
        key, state = self.locked(g, 1_000_000, x.address, Z, 8)
        self.assertEqual((coin_of(state, a), tokens_of(state, g, a)), (self.a0 - 10_000, 0))
        self.bad("deadline", t(a, 1, lock(Z, 5000, b.address, Z, 7)))
        self.good(t(a, 1, lock(Z, 1, b.address, Z, 8)))
        self.bad("of nothing", t(a, 1, lock(Z, 0, b.address, Z, 8)))
        self.good(t(a, 1, lock(Z, 11_000, x.address, Z, 8)))
        self.bad("too little", t(a, 1, lock(Z, 10_999, x.address, Z, 8)))
        self.good(t(a, 1, lock(g, 1, x.address, Z, 8)))
        self.bad("not enough tokens", t(a, 1, lock(g, 1_000_001, x.address, Z, 8)))
        self.bad("not there", t(a, 1, lock(b"n" * 32, 1, x.address, Z, 8)))
        self.good(t(a, 1, lock(Z, self.a0 - 10_000, x.address, Z, 8)))
        self.bad("new entries", t(a, 1, lock(Z, self.a0 - 9_999, x.address, Z, 8)))
        self.bad("not enough coin", t(a, 1, lock(Z, self.a0 + 1, x.address, Z, 8)))

    def test_claim_coin(self):
        x, b, t = self.X, self.B, self.tx
        secret = b"s" * 32
        key, _ = self.locked(Z, 15_000, x.address, sha(secret), 9)
        at7 = self.last
        # The recipient has no account; fee and the account's cost come from what it gets.
        state = self.good(t(x, 0, claim(key, secret), fee=4000), parent=at7)
        self.assertEqual(state[b"\0" + x.address], b8(1000) + b8(1))
        self.assertNotIn(b"\3" + key, state)
        self.bad("too little", t(x, 0, claim(key, secret), fee=4001), parent=at7)
        self.bad("too little", t(x, 0, claim(key, secret), fee=15_000), parent=at7)
        self.bad("not enough coin", t(x, 0, claim(key, secret), fee=15_001), parent=at7)
        self.bad("nonce", t(x, 1, claim(key, secret)), parent=at7)
        # Somebody else sends it: it goes to the recipient all the same.
        state = self.good(t(b, 0, claim(key, secret), fee=1), parent=at7)
        self.assertEqual((coin_of(state, x), coin_of(state, b)), (15_000, 99_989_999))
        self.bad("wrong secret", t(x, 0, claim(key, b"t" * 32)), parent=at7)
        self.bad("not 32", t(x, 0, b"\4" + key + b"\x1f" + secret), parent=at7)
        self.bad("not there", t(x, 0, claim(Z, secret)), parent=at7)
        self.bad("not there", t(x, 0, claim(key, secret)), t(b, 0, claim(key, secret)), parent=at7)
        # The deadline is 9: a claim is good in block 9, a refund from block 10.
        self.good(parent=at7)
        at8 = self.last
        self.good(t(x, 0, claim(key, secret)), parent=at8)
        self.bad("too early", t(b, 0, refund(key)), parent=at8)
        self.good(parent=at8)
        at9 = self.last
        self.bad("too late", t(x, 0, claim(key, secret)), parent=at9)
        state = self.good(t(b, 0, refund(key)), parent=at9)
        self.assertEqual(coin_of(state, self.A), self.a0 - 10_000)
        state = self.good(t(self.A, 2, refund(key), fee=3), parent=at9)
        self.assertEqual(coin_of(state, self.A), self.a0 - 10_003)
        self.bad("no account", t(x, 0, refund(key)), parent=at9)

    def test_smallest_lock(self):
        """The least that can be locked for a new account leaves its own claim no fee at
        all. If the account is opened before, all of it."""
        key, _ = self.locked(Z, 11_000, self.X.address, sha(Z), 9)
        at = self.last
        state = self.good(self.tx(self.X, 0, claim(key, Z)), parent=at)
        self.assertEqual(coin_of(state, self.X), 1000)
        self.bad("too little", self.tx(self.X, 0, claim(key, Z), fee=1), parent=at)
        self.good(
            self.tx(self.B, 0, outputs=[(self.X.address, 1000)]),
            self.tx(self.X, 0, claim(key, Z), fee=12_000),
            parent=at,
        )

    def test_claim_token(self):
        x, b, g, t = self.X, self.B, self.gold, self.tx
        key, _ = self.locked(g, 70, x.address, sha(Z), 9)
        self.bad("no account", t(x, 0, claim(key, Z)), parent=self.last)
        self.last = self.c.blocks[self.last].hash
        state = self.good(t(b, 0, claim(key, Z)), parent=self.last)
        self.assertEqual((tokens_of(state, g, x), coin_of(state, b)), (70, 99_990_000))

    def test_income_pays(self):
        """Income may be spent by the claim itself, fee over the old balance."""
        a, b, t = self.A, self.B, self.tx
        key, _ = self.locked(Z, 5000, b.address, sha(Z), 9)
        at = self.last
        state = self.good(t(b, 0, claim(key, Z), fee=100_005_000), parent=at)
        self.assertEqual(state[b"\0" + b.address], b8(0) + b8(1))
        self.bad("not enough coin", t(b, 0, claim(key, Z), fee=100_005_001), parent=at)


class Vaults(WithCoin):
    """A is the owner; B, with an account, or X, with none, the rescuer. The vault is made in
    block 7."""

    RULES = 4

    def made(self, asset, amount, rescuer, delay=3, fee=0):
        raw = body(self.net, self.A, 1, vault(asset, amount, rescuer.address, delay), fee=fee)
        state = self.good(signed(self.A, raw))
        return h(b"vault", h(b"tx", raw)), self.last, state

    def asked(self, asset, amount, rescuer, part, to, delay=1):
        """The same, and block 8 with A's `ask`: with a delay of 1 it is ready in block 9."""
        key, at, _ = self.made(asset, amount, rescuer, delay)
        self.good(self.tx(self.A, 2, ask(key, part, to)), parent=at)
        return key, self.last

    def value(self, asset, amount, rescuer, delay, asked=0, to=Z, ready=0):
        return (
            asset
            + b8(amount)
            + self.A.address
            + rescuer.address
            + b8(delay)
            + b8(asked)
            + to
            + b8(ready)
        )

    def test_vault_coin(self):
        a, b, x, t = self.A, self.B, self.X, self.tx
        key, _, state = self.made(Z, 15_000, x, 3, fee=7)
        self.assertEqual(state[b"\6" + key], self.value(Z, 15_000, x, 3))
        self.assertEqual(state[b"\0" + a.address], b8(self.a0 - 15_000 - 10_000 - 7) + b8(2))
        self.assertIsNone(coin_of(state, x))  # the rescuer gets no account
        self.assertEqual(len(state), 7)
        # At least 11,000, also when the rescuer has an account.
        for rescuer in (b, x):
            self.good(t(a, 1, vault(Z, 11_000, rescuer.address, 1)))
            self.bad("too little", t(a, 1, vault(Z, 10_999, rescuer.address, 1)))
        self.bad("of nothing", t(a, 1, vault(Z, 0, b.address, 1)))
        self.good(t(a, 1, vault(Z, self.a0 - 10_000, b.address, 1)))
        self.bad("new entries", t(a, 1, vault(Z, self.a0 - 9_999, b.address, 1)))
        self.good(t(a, 1, vault(Z, self.a0 - 10_005, b.address, 1), fee=5))
        self.bad("not enough coin", t(a, 1, vault(Z, self.a0 + 1, b.address, 1)))
        self.bad("not enough coin", t(a, 1, vault(Z, self.a0, b.address, 1), fee=1))
        self.bad("no account", t(x, 0, vault(Z, 11_000, b.address, 1)))
        self.bad("outputs with", t(a, 1, vault(Z, 11_000, b.address, 1), [(b.address, 1)]))

    def test_vault_of_little(self):
        """Without a least amount for new accounts and without cost, 1 is enough and 0 is not."""
        c = Checker(network(min_new_account=0, entry_cost=0, rules=4), fake_verify)
        at = c.add(make_block(c, miner=self.A.address))
        for amount in (0, 1):
            raw = make_block(
                c,
                [signed(self.A, body(c.network, self.A, 0, vault(Z, amount, self.B.address, 1)))],
                parent=at,
            )
            if amount:
                c.add(raw)
            else:
                with self.assertRaisesRegex(Bad, "of nothing"):
                    c.add(raw)

    def test_vault_delay_and_rescuer(self):
        a, b, t = self.A, self.B, self.tx
        for delay in (1, 2**32):
            self.good(t(a, 1, vault(Z, 11_000, b.address, delay)))
        for delay in (0, 2**32 + 1, 2**64 - 1):
            self.bad("delay", t(a, 1, vault(Z, 11_000, b.address, delay)))
        self.bad("rescuer is the sender", t(a, 1, vault(Z, 11_000, a.address, 1)))
        self.good(t(a, 1, vault(Z, 11_000, Z, 1)))  # nobody at all may be named
        key, at, _ = self.made(Z, 11_000, b, 2**32)
        state = self.good(t(a, 2, ask(key, 11_000, b.address)), parent=at)
        self.assertEqual(
            state[b"\6" + key], self.value(Z, 11_000, b, 2**32, 11_000, b.address, 8 + 2**32)
        )

    def test_vault_token(self):
        a, b, x, g, t = self.A, self.B, self.X, self.gold, self.tx
        key, _, state = self.made(g, 1, b)  # no least amount for a token
        self.assertEqual(state[b"\6" + key], self.value(g, 1, b, 3))
        self.assertEqual((coin_of(state, a), tokens_of(state, g, a)), (self.a0 - 10_000, 999_999))
        key, _, state = self.made(g, 1_000_000, b)  # all of it
        self.assertNotIn(b"\2" + g + a.address, state)
        self.assertEqual(coin_of(state, a), self.a0 - 10_000)
        self.bad("not enough tokens", t(a, 1, vault(g, 1_000_001, b.address, 1)))
        self.bad("not enough tokens", t(b, 0, vault(g, 1, a.address, 1)))
        self.bad("of nothing", t(a, 1, vault(g, 0, b.address, 1)))
        self.bad("not there", t(a, 1, vault(b"n" * 32, 1, b.address, 1)))
        # The rescuer of a token must have an account, though it be opened just before.
        take, opens = t(a, 1, vault(g, 5, x.address, 1)), t(b, 0, outputs=[(x.address, 1000)])
        self.bad("rescuer of a token", take)
        self.bad("rescuer of a token", take, opens)
        self.good(opens, take)

    def test_ask(self):
        a, b, x, t = self.A, self.B, self.X, self.tx
        key, at, before = self.made(Z, 15_000, b, 3)
        v = lambda *rest: self.value(Z, 15_000, b, 3, *rest)
        # Made in block 8, ready in 11. Nothing moves, and nothing but the fee is paid.
        state = self.good(t(a, 2, ask(key, 15_000, x.address), fee=5), parent=at, miner=b.address)
        self.assertEqual(state[b"\6" + key], v(15_000, x.address, 11))
        self.assertEqual(coin_of(state, a), coin_of(before, a) - 5)
        self.assertEqual(len(state), len(before))
        at8 = self.last
        self.bad("more than", t(a, 2, ask(key, 15_001, x.address)), parent=at)
        self.bad("more than", t(a, 2, ask(key, 2**64 - 1, Z)), parent=at)
        # 0 if and only if for nobody.
        self.bad("nobody", t(a, 2, ask(key, 0, x.address)), parent=at)
        self.bad("nobody", t(a, 2, ask(key, 15_000, Z)), parent=at)
        state = self.good(t(a, 2, ask(key, 0, Z)), parent=at)  # though nothing was asked
        self.assertEqual(state[b"\6" + key], v())
        # At least 1000 for one without an account, 1 for others.
        self.good(t(a, 2, ask(key, 1000, x.address)), parent=at)
        self.bad("too little", t(a, 2, ask(key, 999, x.address)), parent=at)
        for who in (a, b):
            self.good(t(a, 2, ask(key, 1, who.address)), parent=at)
        # "There" is after the transactions before it: B opens the account first.
        opens = t(b, 0, outputs=[(x.address, 1000)])
        self.good(opens, t(a, 2, ask(key, 1, x.address)), parent=at)
        self.bad("too little", t(a, 2, ask(key, 1, x.address)), opens, parent=at)
        # Only the owner, only what is there.
        self.bad("not for this", t(b, 0, ask(key, 1, b.address)), parent=at)
        self.bad("no account|not for this", t(x, 0, ask(key, 1000, x.address)), parent=at)
        self.bad("not there", t(a, 2, ask(Z, 1, b.address)), parent=at)
        self.bad("not there", t(a, 2, ask(Z, 0, Z)), parent=at)
        # Asked again: the new one counts, and its time begins anew; or it is taken back.
        state = self.good(t(a, 3, ask(key, 7, b.address)), parent=at8)
        self.assertEqual(state[b"\6" + key], v(7, b.address, 12))
        state = self.good(t(a, 3, ask(key, 0, Z)), parent=at8)
        self.assertEqual(state[b"\6" + key], v())
        self.bad("nothing is asked", t(a, 4, pay(key)), parent=self.last)

    def test_ask_leaves_enough(self):
        """Of coin nothing is left, or at least 11,000; whoever the rescuer and `to` are."""
        a, b, x, g, t = self.A, self.B, self.X, self.gold, self.tx
        for rescuer in (b, x):
            key, at, _ = self.made(Z, 15_000, rescuer)
            for to in (a, b, x):
                for amount in (4000, 15_000):
                    self.good(t(a, 2, ask(key, amount, to.address)), parent=at)
                for amount in (4001, 14_999):
                    self.bad("leaves too little", t(a, 2, ask(key, amount, to.address)), parent=at)
        # An ask of 0 is not held to it (here it leaves the least), nor is a token.
        key, at, _ = self.made(Z, 11_000, b)
        self.good(t(a, 2, ask(key, 0, Z)), parent=at)
        self.bad("leaves too little", t(a, 2, ask(key, 1, b.address)), parent=at)
        self.good(t(a, 2, ask(key, 11_000, b.address)), parent=at)
        key, at, _ = self.made(g, 100, b)
        for amount in (1, 99, 100):
            self.good(t(a, 2, ask(key, amount, x.address)), parent=at)
        self.bad("more than", t(a, 2, ask(key, 101, x.address)), parent=at)
        self.bad("nobody", t(a, 2, ask(key, 1, Z)), parent=at)

    def test_ask_of_nothing(self):
        """`to` is then zeros: that no account is there asks for no least amount."""
        a = self.A
        c = Checker(network(rules=4), fake_verify)
        at = c.add(make_block(c, miner=a.address))
        made = body(c.network, a, 0, vault(Z, 11_000, self.B.address, 1))
        key = h(b"vault", h(b"tx", made))
        got = c.add(
            make_block(
                c,
                [signed(a, made), signed(a, body(c.network, a, 1, ask(key, 0, Z)))],
                miner=a.address,
                parent=at,
            )
        )
        self.assertNotIn(b"\0" + Z, c.state(got))
        self.assertEqual(c.state(got)[b"\6" + key], self.value(Z, 11_000, self.B, 1))

    def test_ask_in_the_block_that_made_it(self):
        a, b, t = self.A, self.B, self.tx
        raw = body(self.net, a, 1, vault(Z, 11_005, b.address, 1))
        key = h(b"vault", h(b"tx", raw))
        state = self.good(signed(a, raw), t(a, 2, ask(key, 5, b.address)))
        self.assertEqual(state[b"\6" + key], self.value(Z, 11_005, b, 1, 5, b.address, 8))
        self.bad("too early", signed(a, raw), t(a, 2, ask(key, 5, b.address)), t(a, 3, pay(key)))
        self.bad("not there", t(a, 1, ask(key, 5, b.address)), signed(a, raw))
        # And rescued in it: only the cost of the vault is gone; it was never in a block's state.
        state = self.good(signed(a, raw), t(b, 0, rescue(key)))
        self.assertEqual((coin_of(state, a), coin_of(state, b)), (self.a0 - 21_005, 100_011_005))
        self.assertNotIn(b"\6" + key, state)

    def test_pay_when(self):
        a, b, t = self.A, self.B, self.tx
        key, at7, _ = self.made(Z, 15_000, b, 3)
        self.bad("nothing is asked", t(a, 2, pay(key)), parent=at7)
        self.good(t(a, 2, ask(key, 4000, b.address)), parent=at7)
        for height in (9, 10):
            self.bad("too early", t(a, 3, pay(key)), parent=self.last)
            self.good(parent=self.last)
        self.assertEqual(self.c.blocks[self.last].height, 10)
        at10 = self.last
        self.good(t(a, 3, pay(key)), parent=at10)  # block 11
        self.good(parent=at10)
        self.good(t(a, 3, pay(key)), parent=self.last)  # and any later one
        # Asked for the same once more, just before: it has to wait again.
        self.bad("too early", t(a, 3, ask(key, 4000, b.address)), t(a, 4, pay(key)), parent=at10)

    def test_pay_part_and_all(self):
        a, b, x, t = self.A, self.B, self.X, self.tx
        key, at = self.asked(Z, 16_000, x, 5000, b.address)
        before = self.c.state(at)
        state = self.good(t(a, 3, pay(key), fee=2), parent=at)
        self.assertEqual(state[b"\6" + key], self.value(Z, 11_000, x, 1))  # the least there can be
        self.assertEqual(coin_of(state, b), coin_of(before, b) + 5000)
        self.assertEqual(state[b"\0" + a.address], b8(coin_of(before, a) - 2) + b8(4))
        self.bad("nothing is asked", t(a, 3, pay(key)), t(a, 4, pay(key)), parent=at)
        # The rest may be asked for, and no more.
        rest = self.last
        self.bad("more than", t(a, 4, ask(key, 11_001, b.address)), parent=rest)
        self.bad("leaves too little", t(a, 4, ask(key, 1, b.address)), parent=rest)
        self.good(t(a, 4, ask(key, 11_000, b.address)), parent=rest)
        state = self.good(t(a, 5, pay(key)), parent=self.last)
        self.assertNotIn(b"\6" + key, state)
        self.assertEqual(coin_of(state, b), coin_of(before, b) + 16_000)
        # All at once.
        key, at = self.asked(Z, 15_000, b, 15_000, b.address)
        state = self.good(t(a, 3, pay(key)), parent=at)
        self.assertNotIn(b"\6" + key, state)
        self.bad("not there", t(a, 3, pay(key)), t(a, 4, pay(key)), parent=at)
        # Only the owner sends it, not the rescuer, who is paid by it.
        self.bad("not for this", t(b, 0, pay(key)), parent=at)
        self.bad("not there", t(a, 3, pay(Z)), parent=at)

    def test_pay_opens_an_account(self):
        a, x, t = self.A, self.X, self.tx
        key, at = self.asked(Z, 15_000, self.B, 1000, x.address)
        have = coin_of(self.c.state(at), a)
        state = self.good(t(a, 3, pay(key)), parent=at)
        self.assertEqual(state[b"\0" + x.address], b8(1000) + b8(0))
        self.assertEqual(coin_of(state, a), have - 10_000)  # the owner pays for the entry
        self.good(t(a, 3, pay(key), fee=have - 10_000), parent=at)
        self.bad("new entries", t(a, 3, pay(key), fee=have - 9_999), parent=at)
        # Not if somebody has opened it since.
        opens = t(self.B, 0, outputs=[(x.address, 1000)])
        state = self.good(opens, t(a, 3, pay(key)), parent=at)
        self.assertEqual((coin_of(state, x), coin_of(state, a)), (2000, have))

    def test_pay_to_oneself(self):
        """It is income: once, and good for the fee of the same transaction."""
        a, t = self.A, self.tx
        key, at = self.asked(Z, 16_000, self.B, 5000, a.address)
        have = coin_of(self.c.state(at), a)
        state = self.good(t(a, 3, pay(key), fee=3), parent=at)
        self.assertEqual(state[b"\0" + a.address], b8(have + 5000 - 3) + b8(4))
        self.assertEqual(state[b"\6" + key], self.value(Z, 11_000, self.B, 1))
        state = self.good(t(a, 3, pay(key), fee=have + 5000), parent=at)
        self.assertEqual(coin_of(state, a), 0)
        self.bad("not enough coin", t(a, 3, pay(key), fee=have + 5001), parent=at)
        # What goes to somebody else is no income.
        key, at = self.asked(Z, 16_000, self.B, 5000, self.B.address)
        self.good(t(a, 3, pay(key), fee=have), parent=at)
        self.bad("not enough coin", t(a, 3, pay(key), fee=have + 1), parent=at)

    def test_pay_token(self):
        a, b, x, g, t = self.A, self.B, self.X, self.gold, self.tx
        key, at = self.asked(g, 1_000_000, b, 1, x.address)  # 1, for one with no account
        have = coin_of(self.c.state(at), a)
        state = self.good(t(a, 3, pay(key)), parent=at)
        self.assertEqual((tokens_of(state, g, x), coin_of(state, x)), (1, None))
        self.assertEqual(coin_of(state, a), have - 10_000)  # a new balance
        self.assertEqual(state[b"\6" + key], self.value(g, 999_999, b, 1))
        # To oneself: no income, a balance that is made again.
        key, at = self.asked(g, 1_000_000, b, 1_000_000, a.address)
        state = self.good(t(a, 3, pay(key)), parent=at)
        self.assertEqual((tokens_of(state, g, a), coin_of(state, a)), (1_000_000, have - 10_000))
        self.assertNotIn(b"\6" + key, state)
        self.bad("not enough coin", t(a, 3, pay(key), fee=have + 1), parent=at)
        # And one that is there is added to, at no cost.
        key, at = self.asked(g, 400_000, b, 400_000, a.address)
        state = self.good(t(a, 3, pay(key)), parent=at)
        self.assertEqual((tokens_of(state, g, a), coin_of(state, a)), (1_000_000, have))

    def test_rescue(self):
        a, b, x, t = self.A, self.B, self.X, self.tx
        key, at7, _ = self.made(Z, 15_000, b, 2**32)
        for who, nonce in ((a, 2), (self.P, 0), (x, 0)):
            self.bad("not for this", t(who, nonce, rescue(key)), parent=at7)
        self.bad("not there", t(b, 0, rescue(Z)), parent=at7)
        state = self.good(t(b, 0, rescue(key), fee=4), parent=at7)  # nothing need be asked
        self.assertEqual(state[b"\0" + b.address], b8(100_015_000 - 4) + b8(1))
        self.assertNotIn(b"\6" + key, state)
        self.good(t(b, 0, rescue(key), fee=100_015_000), parent=at7)
        self.bad("not enough coin", t(b, 0, rescue(key), fee=100_015_001), parent=at7)
        self.bad("not there", t(b, 0, rescue(key)), t(b, 1, rescue(key)), parent=at7)
        # While something is asked, and when it is ready: whichever comes first in the block.
        key, at8 = self.asked(Z, 16_000, b, 5000, self.P.address)
        state = self.good(t(b, 0, rescue(key)), parent=at8)
        self.assertEqual(coin_of(state, b), 100_016_000)
        self.bad("not there", t(b, 0, rescue(key)), t(a, 3, pay(key)), parent=at8)
        state = self.good(t(a, 3, pay(key)), t(b, 0, rescue(key)), parent=at8)
        self.assertEqual((coin_of(state, b), coin_of(state, self.P)), (100_011_000, 50_005_000))
        self.assertNotIn(b"\6" + key, state)

    def test_rescuer_without_account(self):
        a, x, t = self.A, self.X, self.tx
        key, at, _ = self.made(Z, 15_000, x)
        state = self.good(t(x, 0, rescue(key), fee=4000), parent=at)
        self.assertEqual(state[b"\0" + x.address], b8(1000) + b8(1))
        self.bad("too little", t(x, 0, rescue(key), fee=4001), parent=at)
        self.bad("nonce", t(x, 1, rescue(key)), parent=at)
        # The least vault leaves no fee.
        key, at, _ = self.made(Z, 11_000, x)
        self.assertEqual(coin_of(self.good(t(x, 0, rescue(key)), parent=at), x), 1000)
        self.bad("too little", t(x, 0, rescue(key), fee=1), parent=at)
        # What a payment leaves of a vault is always enough to open the account with.
        key, at = self.asked(Z, 15_000, x, 4000, self.B.address)
        state = self.good(t(a, 3, pay(key)), t(x, 0, rescue(key)), parent=at)
        self.assertEqual(coin_of(state, x), 1000)

    def test_rescuer_of_a_token(self):
        """Has an account, but needs coin for the balance as well: tokens are no income."""
        a, x, g, t = self.A, self.X, self.gold, self.tx
        raw = body(self.net, a, 1, vault(g, 500, x.address, 1))
        key = h(b"vault", h(b"tx", raw))
        self.good(t(self.B, 0, outputs=[(x.address, 1000)]), signed(a, raw))
        at = self.last
        gives = lambda n: t(self.B, 1, outputs=[(x.address, n)])
        self.bad("new entries", t(x, 0, rescue(key)), parent=at)
        self.bad("new entries", gives(8_999), t(x, 0, rescue(key)), parent=at)
        state = self.good(gives(9_000), t(x, 0, rescue(key)), parent=at)
        self.assertEqual((coin_of(state, x), tokens_of(state, g, x)), (0, 500))
        self.assertNotIn(b"\6" + key, state)

    def test_bytes(self):
        a, t = self.A, self.tx
        for action in (vault(Z, 11_000, self.B.address, 1), ask(Z, 0, Z), pay(Z), rescue(Z)):
            self.bad("too short|left over", t(a, 1, action[:-1]))
            self.bad("too short|left over", t(a, 1, action + b"\0"))
        self.bad("unknown action", t(a, 1, b"\x0d" + Z))


class NoVaults(WithCoin):
    """With rules 3 all four are refused; one made for rules 4 is not valid here either."""

    def test_refused(self):
        for action in (vault(Z, 11_000, self.B.address, 1), ask(Z, 0, Z), pay(Z), rescue(Z)):
            self.bad("no vaults", self.tx(self.A, 1, action))
        self.good(self.tx(self.A, 1, lock(Z, 11_000, self.B.address, Z, 8)))
        other = network(retarget_window=50, max_new=self.MAX_NEW, rules=4)
        self.bad(
            "other chain", signed(self.A, body(other, self.A, 1, outputs=[(self.B.address, 1)]))
        )


class HowMany(WithCoin):
    """max_new = 4: so many new accounts for a payment, so many others for a transfer. Block 7: A
    opens a pool of 500,000 and 500,000 and gives 1000 GOLD each to B and to H0 ... H2, then 1000 to
    H3 and H4."""

    MAX_NEW = 4

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.H = [Who("h%d" % i) for i in range(5)]
        give = [(w.address, 1000) for w in [cls.B] + cls.H]
        coin = [(w.address, 50_000) for w in cls.H]
        cls.at = cls.c.add(
            make_block(
                cls.c,
                [
                    signed(cls.A, body(cls.net, cls.A, n, *what))
                    for n, what in enumerate(
                        (
                            (deposit(cls.gold, 500_000, 500_000),),
                            (transfer(cls.gold), give[:4]),
                            (transfer(cls.gold), give[4:]),
                            (NO_ACTION, coin[:4]),
                            (NO_ACTION, coin[4:]),
                        ),
                        1,
                    )
                ],
                parent=cls.base,
            )
        )
        cls.left = 1_000_000 - 500_000 - 6000  # A's GOLD; its nonce is 6

    def new(self, n, amount=1000, mark=""):
        return [(Who("n%d%s" % (i, mark)).address, amount) for i in range(n)]

    def test_payment(self):
        t, a, at = self.tx, self.A, self.at
        size = len(self.c.state(at))
        old = [(w.address, 1) for w in self.H]  # those that are there do not count
        state = self.good(t(a, 6, outputs=old + self.new(4)), parent=at, miner=b"m" * 32)
        self.assertEqual(len(state), size + 5)  # nor does the miner's own
        self.bad("too many new accounts", t(a, 6, outputs=self.new(5)), parent=at)
        self.good(t(a, 6, outputs=self.new(4) + [(a.address, 1)]), parent=at)
        # Each transaction for itself; one that is there by now does not count.
        self.good(t(a, 6, outputs=self.new(4)), t(a, 7, outputs=self.new(4, mark="b")), parent=at)
        self.good(t(a, 6, outputs=self.new(1)), t(a, 7, outputs=self.new(5)), parent=at)
        # The same address twice is one entry.
        self.good(t(a, 6, outputs=self.new(4) * 2), parent=at)

    def test_transfer(self):
        t, a, at, g = self.tx, self.A, self.at, transfer(self.gold)
        why = "too many others"
        # Holders or not, they count all the same; the sender and a second time do not.
        for others in (
            self.new(5),
            [(w.address, 1) for w in self.H],
            self.new(4) + [(self.B.address, 1)],
        ):
            self.bad(why, t(a, 6, g, others), parent=at)
            self.good(t(a, 6, g, others[:4]), parent=at)
            self.good(t(a, 6, g, others[:4] * 2 + [(a.address, 1)]), parent=at)
        # Nor does giving away everything make room for one more.
        self.good(t(a, 6, g, self.new(3) + self.new(4, self.left - 3000)[3:]), parent=at)
        self.bad(why, t(a, 6, g, self.new(4) + self.new(5, self.left - 4000)[4:]), parent=at)

    def test_what_others_can_do(self):
        """Recipients who empty their balance first, or a token sent to the sender, cannot make
        a transfer break the rule; the first still makes it dearer, by 40,000 at most."""
        t, a, at, g = self.tx, self.A, self.at, transfer(self.gold)
        give = t(a, 6, g, [(w.address, 1) for w in self.H[:4]])
        empty = [t(w, 0, g, [(self.B.address, 1000)]) for w in self.H]
        before = coin_of(self.c.state(at), a)
        self.assertEqual(coin_of(self.good(give, parent=at), a), before)
        self.assertEqual(coin_of(self.good(*empty, give, parent=at), a), before - 40_000)
        everything = t(a, 6, g, self.new(3) + self.new(4, self.left - 3000)[3:])
        self.good(t(self.B, 0, g, [(a.address, 1)]), everything, parent=at)

    def test_account_that_is_not_there_after_all(self):
        """A payment that leans on an account somebody else opens just before it."""
        t, a, at = self.tx, self.A, self.at
        opens, pay = t(self.B, 0, outputs=self.new(1)), t(a, 6, outputs=self.new(5))
        self.good(opens, pay, parent=at)
        self.bad("too many new accounts", pay, parent=at)
        self.bad("too many new accounts", pay, opens, parent=at)

    def test_other_kinds(self):
        """With max_new = 1 a token can be issued and its pool opened, which add two each."""
        a = self.A
        c = Checker(network(max_new=1), fake_verify)
        c.add(make_block(c, miner=a.address))
        first = body(c.network, a, 0, issue(b"x", 10_000))
        token = h(b"token", h(b"tx", first))
        at = c.add(
            make_block(
                c, [signed(a, first), signed(a, body(c.network, a, 1, deposit(token, 5000, 5000)))]
            )
        )
        for action, why in (
            (NO_ACTION, "too many new accounts"),
            (transfer(token), "too many others"),
        ):
            with self.assertRaisesRegex(Bad, why):
                c.add(
                    make_block(
                        c, [signed(a, body(c.network, a, 2, action, self.new(2)))], parent=at
                    )
                )
            c.add(make_block(c, [signed(a, body(c.network, a, 2, action, self.new(1)))], parent=at))


class Trades(WithCoin):
    """Block 7: A opens the pool with 500,000 coin and 500,000 GOLD."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        opening = signed(cls.A, body(cls.net, cls.A, 1, deposit(cls.gold, 500_000, 500_000)))
        cls.pooled = cls.c.add(make_block(cls.c, [opening], parent=cls.base))
        cls.a1 = cls.a0 - 520_000

    def test_open(self):
        a, b, g, t = self.A, self.B, self.gold, self.tx
        state = self.c.state(self.pooled)
        self.assertEqual(pool_of(state, g), (500_000, 500_000, 500_000))
        self.assertEqual(shares_of(state, g, a), 499_000)
        self.assertEqual(tokens_of(state, g, a), 500_000)
        self.assertEqual(coin_of(state, a), self.a1)  # two new entries
        # s = 1000 is too small, 1001 is enough for one share.
        self.bad("too few", t(a, 1, deposit(g, 1000, 1000)))
        self.bad("too few", t(a, 1, deposit(g, 1001, 1000)))  # root 1000.49
        state = self.good(t(a, 1, deposit(g, 1001, 1001, 1)))
        self.assertEqual((pool_of(state, g), shares_of(state, g, a)), ((1001, 1001, 1001), 1))
        self.bad("too few", t(a, 1, deposit(g, 1001, 1001, 2)))
        self.bad("is 0", t(a, 1, deposit(g, 0, 1001)))
        self.bad("is 0", t(a, 1, deposit(g, 1001, 0)))
        self.bad("not enough tokens", t(a, 1, deposit(g, 1001, 1_000_001)))
        self.bad("not enough coin", t(a, 1, deposit(g, self.a0 + 1, 1001)))
        for action in (order(g, 1, 10, 1), withdraw(g, 1)):
            self.bad("no pool", t(a, 1, action))
        self.bad("not there", t(a, 1, deposit(Z, 2000, 2000)))
        # An order may follow in the same block; not go before.
        self.good(t(a, 1, deposit(g, 5000, 5000)), t(b, 0, order(g, 1, 100, 1)))
        self.bad("no pool", t(b, 0, order(g, 1, 100, 1)), t(a, 1, deposit(g, 5000, 5000)))

    def test_one_buyer(self):
        b, g = self.B, self.gold
        # Brings 997. Price 500,997 / 500,000, 997 / 1.001994 = 995.01...
        state = self.good(self.tx(b, 0, order(g, 1, 1000, 995)), parent=self.pooled)
        self.assertEqual(pool_of(state, g), (501_000, 499_005, 500_000))
        self.assertEqual(tokens_of(state, g, b), 995)
        self.assertEqual(coin_of(state, b), 100_000_000 - 1000 - 10_000)
        # For 996 the limit is 997/996 = 1.001004: only a part of it trades.
        # room = floor(500,000 * 997/996) - 500,000 = 502; got = floor(502 * 996 / 997) = 501;
        # used = floor(501 * 1000 / 996) = 503.
        state = self.good(self.tx(b, 0, order(g, 1, 1000, 996)), parent=self.pooled)
        self.assertEqual(pool_of(state, g), (500_503, 499_499, 500_000))
        self.assertEqual(tokens_of(state, g, b), 501)
        self.assertEqual(coin_of(state, b), 100_000_000 - 503 - 10_000)
        # For 998 the limit is below the price of the pool: all comes back, also what was
        # set aside.
        state = self.good(self.tx(b, 0, order(g, 1, 1000, 998), fee=5), parent=self.pooled)
        self.assertEqual(coin_of(state, b), 100_000_000 - 5)
        self.assertEqual(tokens_of(state, g, b), 0)
        self.assertEqual(pool_of(state, g), (500_000, 500_000, 500_000))

    def test_one_seller(self):
        a, g = self.A, self.gold
        # Price 500,000 / 500,997; 997 * that = 995.01...
        state = self.good(self.tx(a, 2, order(g, 0, 1000, 995)), parent=self.pooled)
        self.assertEqual(pool_of(state, g), (499_005, 501_000, 500_000))
        self.assertEqual((coin_of(state, a), tokens_of(state, g, a)), (self.a1 + 995, 499_000))

    def test_order_limits(self):
        a, b, g, t = self.A, self.B, self.gold, self.tx
        at = self.pooled
        self.bad("amount or least", t(b, 0, order(g, 1, 0, 1)), parent=at)
        self.bad("amount or least", t(b, 0, order(g, 1, 1, 0)), parent=at)
        self.bad("side", t(b, 0, order(g, 2, 1, 1)), parent=at)
        state = self.good(t(b, 0, order(g, 1, 1, 1)), parent=at)  # brings 0
        self.assertEqual(coin_of(state, b), 100_000_000)
        self.good(t(b, 0, order(g, 1, 99_990_000, 1)), parent=at)
        self.bad("set aside", t(b, 0, order(g, 1, 99_990_001, 1)), parent=at)
        self.bad("not enough coin", t(b, 0, order(g, 1, 100_000_001, 1)), parent=at)
        self.good(t(a, 2, order(g, 0, 500_000, 1)), parent=at)
        self.bad("not enough tokens", t(a, 2, order(g, 0, 500_001, 1)), parent=at)
        self.good(t(b, 0, order(g, 1, 2, 2**64 - 1)), parent=at)

    def test_new_entry_once(self):
        """Two orders of one sender: both set aside, only one entry is made."""
        b, g, t = self.B, self.gold, self.tx
        two = [t(b, n, order(g, 1, 1000, 1)) for n in (0, 1)]
        state = self.good(*two, parent=self.pooled)
        self.assertEqual(coin_of(state, b), 100_000_000 - 2000 - 10_000)
        # Somebody gives B a first GOLD after the order: nothing is left to pay.
        state = self.good(
            t(b, 0, order(g, 1, 1000, 1)),
            t(self.A, 2, transfer(g), [(b.address, 1)]),
            parent=self.pooled,
        )
        self.assertEqual(coin_of(state, b), 100_000_000 - 1000)
        self.assertEqual(coin_of(state, self.A), self.a1 - 10_000)

    def test_withdraw(self):
        a, b, g, t = self.A, self.B, self.gold, self.tx
        at = self.pooled
        state = self.good(t(a, 2, withdraw(g, 499_000)), parent=at)
        self.assertEqual(pool_of(state, g), (1000, 1000, 1000))
        self.assertEqual((coin_of(state, a), tokens_of(state, g, a)), (self.a1 + 499_000, 999_000))
        self.assertNotIn(b"\5" + g + a.address, state)
        self.bad("not enough shares", t(a, 2, withdraw(g, 499_001)), parent=at)
        self.bad("no shares", t(a, 2, withdraw(g, 0)), parent=at)
        for least in ((10, 11), (11, 10)):
            state = self.good(t(a, 2, withdraw(g, 10, *least)), parent=at)
            self.assertEqual((shares_of(state, g, a), coin_of(state, a)), (499_000, self.a1))
        state = self.good(t(a, 2, withdraw(g, 10, 10, 10)), parent=at)
        self.assertEqual(shares_of(state, g, a), 498_990)

    def test_deposit(self):
        a, b, g, t = self.A, self.B, self.gold, self.tx
        give = t(a, 2, transfer(g), [(b.address, 1000)])
        # The pool goes to (501,000, 499,005, 500,000) by B's order; then a deposit of 1000 and
        # 1000 of A: 1000 * 500,000 / 501,000 = 998.003, 1000 * 500,000 / 499,005 = 1001.99: 998
        # shares for ceil(998 * 501,000 / 500,000 = 999.996) = 1000 coin and
        # ceil(998 * 499,005 / 500,000 = 996.01...) = 997 tokens.
        buy = t(b, 0, order(g, 1, 1000, 1))
        state = self.good(t(a, 2, deposit(g, 1000, 1000, 998)), buy, parent=self.pooled)
        self.assertEqual(pool_of(state, g), (502_000, 500_002, 500_998))
        self.assertEqual(shares_of(state, g, a), 499_998)
        self.assertEqual((coin_of(state, a), tokens_of(state, g, a)), (self.a1 - 1000, 499_003))
        state = self.good(t(a, 2, deposit(g, 1000, 1000, 999)), buy, parent=self.pooled)
        self.assertEqual(pool_of(state, g), (501_000, 499_005, 500_000))
        self.assertEqual((coin_of(state, a), tokens_of(state, g, a)), (self.a1, 500_000))
        # B gives all its tokens: that entry was there; only the shares are new.
        state = self.good(give, t(b, 0, deposit(g, 5000, 1000)), parent=self.pooled)
        self.assertEqual((shares_of(state, g, b), coin_of(state, b)), (1000, 99_989_000))
        self.assertNotIn(b"\2" + g + b.address, state)
        self.bad("is 0", give, t(b, 0, deposit(g, 5000, 0)), parent=self.pooled)

    def test_all_at_once(self):
        """Orders, then withdrawals, then deposits, whatever their order in the block."""
        a, b, g, t = self.A, self.B, self.gold, self.tx
        state = self.good(
            t(a, 2, deposit(g, 1000, 1000)),
            t(a, 3, withdraw(g, 100_000)),
            t(b, 0, order(g, 1, 1000, 1)),
            parent=self.pooled,
        )
        # (501,000, 499,005, 500,000), then a fifth leaves: (400,800, 399,204, 400,000).
        # Deposit: 1000 * 400 / 400.8 = 998.003: 998 shares, ceil(999.996) = 1000 coin,
        # ceil(998 * 399,204 / 400,000 = 996.01...) = 997 tokens.
        self.assertEqual(pool_of(state, g), (401_800, 400_201, 400_998))
        self.assertEqual(coin_of(state, a), self.a1 - 1000 + 100_200)
        self.assertEqual(tokens_of(state, g, a), 500_000 - 997 + 99_801)


# "In nothing else do the two differ": the older rules once more, in a network with rules 4.


class Payments4(Payments):
    RULES = 4


class Tokens4(Tokens):
    RULES = 4


class Escrows4(Escrows):
    RULES = 4


class HowMany4(HowMany):
    RULES = 4


class Trades4(Trades):
    RULES = 4


class Orders(unittest.TestCase):
    """Section 9's orders alone. An order is (sender, side, amount, least)."""

    M = 1_000_000

    def test_none(self):
        self.assertEqual(rules.settle_orders(5, 6, []), (5, 6, {}))
        self.assertEqual(rules.settle_orders(5, 6, [(b"a", 1, 1, 1)]), (5, 6, {}))

    def test_meeting(self):
        """Both bring 997, the price stays 1, each gets 997."""
        got = rules.settle_orders(self.M, self.M, [(b"a", 1, 1000, 900), (b"b", 0, 1000, 900)])
        self.assertEqual(got, (self.M + 3, self.M + 3, {0: (1000, 997), 1: (1000, 997)}))

    def test_exactly_at_the_limit(self):
        """The seller brings floor(1004 * .997) = 1000 and wants 1000: the price is
        2000 / (1000 + 1000) = 1, its limit exactly."""
        self.assertEqual(
            rules.settle_orders(2000, 1000, [(b"a", 0, 1004, 1000)]),
            (1000, 2004, {0: (1004, 1000)}),
        )

    def test_in_part(self):
        # Limit 1.994, room 1,994,000 - 1,000,000 = 994,000 of 997,000.
        got = rules.settle_orders(self.M, self.M, [(b"a", 1, 1_000_000, 500_000)])
        self.assertEqual(got, (1_996_990, 501_505, {0: (996_990, 498_495)}))
        # The same from the other side.
        got = rules.settle_orders(self.M, self.M, [(b"a", 0, 1_000_000, 500_000)])
        self.assertEqual(got, (501_505, 1_996_990, {0: (996_990, 498_495)}))

    def test_edge(self):
        """Three buyers with the limit 1.994. The smallest trades whole, then one in part,
        the last is too late and is taken out; then the same again without it."""
        big, small = (b"a", 1, 1_000_000, 500_000), (b"z", 1, 1000, 500)
        got = rules.settle_orders(self.M, self.M, [big, (b"b",) + big[1:], small])
        # room 994,000 - 997 = 993,003; got = floor(993,003 * 500,000 / 997,000) = 497,995;
        # used = 995,990. The small one gets 997 / 1.994 = 500.
        self.assertEqual(got[2], {2: (1000, 500), 0: (995_990, 497_995)})
        self.assertEqual(got[:2], (1_996_990, 501_505))

    def test_random(self):
        """What must hold for every outcome."""
        rng = random.Random(1)
        parts = traded = 0
        for _ in range(6000):
            top = rng.choice((3, 30, 3000, 10**6, 2**64 - 1))
            C, T = rng.randint(1, top), rng.randint(1, top)
            orders = []
            for _ in range(rng.randint(0, 9)):
                amount = rng.randint(1, max(2, top // rng.choice((1, 2, 10))))
                side = rng.randint(0, 1)
                fair = amount * T // C if side == 1 else amount * C // T
                least = max(1, min(2**64 - 1, fair * rng.randint(50, 110) // 100))
                orders += [(bytes([rng.randint(0, 3)]), side, amount, least)] * rng.choice(
                    (1, 1, 2)
                )
            C2, T2, outcome = rules.settle_orders(C, T, orders)
            self.assertGreaterEqual(C2 * T2, C * T)
            self.assertTrue(C2 >= 1 and T2 >= 1)
            coin = tokens = 0
            for i, (used, got) in outcome.items():
                _, side, amount, least = orders[i]
                traded += 1
                self.assertTrue(1 <= used <= amount and got >= 1)
                if used == amount:
                    self.assertGreaterEqual(got, least)
                else:
                    parts += 1
                    self.assertGreaterEqual(used * least, got * (amount * 997 // 1000))
                    # In part it still gets no worse than what it named.
                    self.assertGreaterEqual(Fraction(got, used), Fraction(least, amount))
                coin += used if side == 1 else -got
                tokens += used if side == 0 else -got
            self.assertEqual((C2, T2), (C + coin, T + tokens))
            # The order in which they are given changes nothing.
            mixed = list(range(len(orders)))
            rng.shuffle(mixed)
            again = rules.settle_orders(C, T, [orders[i] for i in mixed])
            self.assertEqual(again[:2], (C2, T2))
            self.assertEqual(
                sorted((orders[mixed[i]], v) for i, v in again[2].items()),
                sorted((orders[i], v) for i, v in outcome.items()),
            )
        self.assertGreater(traded, 1000)
        self.assertGreater(parts, 100)


class Hostile(WithCoin):
    def test_changed_bytes(self):
        """Nothing but Bad, whatever the bytes; and no changed block is good, but one that has
        only another time or nonce, and by luck (1 in 16) its work done: that is a block."""
        fixed = lambda data: (data[:169], data[177:241], data[249:])
        a, b, g, t = self.A, self.B, self.gold, self.tx
        txs = [
            t(a, 1, deposit(g, 5000, 5000)),
            t(b, 0, order(g, 1, 100, 1)),
            t(self.P, 0, outputs=[(a.address, 5)]),
            t(a, 2, lock(Z, 5000, b.address, Z, 9)),
            t(a, 3, transfer(g), [(b.address, 5)]),
            t(a, 4, issue(b"x", 5)),
            t(b, 1, withdraw(g, 1)),
            t(b, 2, claim(Z, Z)),
            t(b, 3, refund(Z)),
        ]
        if self.RULES == 4:
            made = body(self.net, a, 1, vault(Z, 11_005, b.address, 1))
            key = h(b"vault", h(b"tx", made))
            txs = [
                signed(a, made),
                t(a, 2, ask(key, 5, b.address)),
                t(b, 0, rescue(key)),
                t(a, 3, vault(g, 5, b.address, 9)),
                t(self.P, 0, outputs=[(a.address, 5)]),
                t(b, 1, outputs=[(a.address, 5)]),
                t(a, 4, pay(key)),
                t(b, 2, rescue(Z)),
            ]
        raw = make_block(self.c, txs[:6], parent=self.base)
        self.c.add(raw)
        rest = make_block(self.c, txs, parent=self.base)
        rng = random.Random(2)
        for n in range(3000):
            data = bytearray(rng.choice((raw, rest)))
            before = bytes(data)
            how = n % 4
            at = rng.choice((rng.randrange(400), rng.randrange(len(data))))
            if how == 0:
                data[at] ^= 1 << rng.randrange(8)
            elif how == 1:
                del data[at : at + rng.choice((1, 8, 5000))]
            elif how == 2:
                data[at:at] = rng.randbytes(rng.choice((1, 4, 40)))
            else:
                data = bytearray(bytes([self.RULES]) + rng.randbytes(rng.randrange(600)))
            try:
                self.c.add(bytes(data))
            except Bad:
                continue
            self.assertEqual(fixed(bytes(data)), fixed(before))
            self.assertLessEqual(rules.work_number(self.net, data[:249]), 2**252 - 1)

    def test_changed_transactions(self):
        """Random transactions in blocks that are otherwise right: Bad or good, never another
        exception; and coin, tokens and shares add up after every good one."""
        rng = random.Random(3)
        net = network(retarget_window=1000, halving_interval=5, max_new=4, rules=self.RULES)
        c = Checker(net, fake_verify)
        people = [Who(n) for n in "abcde"]
        nonces, tokens, locks, vaults = {w: 0 for w in people}, [], [], []
        n64 = lambda: rng.choice(
            (
                0,
                1,
                2,
                999,
                1000,
                1001,
                2**64 - 1,
                rng.randrange(20_000),
                rng.randrange(10**6),
                rng.randrange(5000, 10**5),
            )
        )
        for w in people:
            c.add(make_block(c, miner=w.address))
        # A opens two pools, and everybody has some of both tokens.
        for n in range(2):
            raw = body(net, people[0], nonces[people[0]], issue(b"T", 10**9))
            token = h(b"token", h(b"tx", raw))
            first = nonces[people[0]] + 1
            c.add(
                make_block(
                    c,
                    [
                        signed(people[0], raw),
                        signed(
                            people[0], body(net, people[0], first, deposit(token, 10**5, 10**6))
                        ),
                        signed(
                            people[0],
                            body(
                                net,
                                people[0],
                                first + 1,
                                transfer(token),
                                [(w.address, 10**7) for w in people[1:]],
                            ),
                        ),
                    ],
                )
            )
            nonces[people[0]] += 3
            tokens.append(token)
        good, seen, full = 0, {}, 0
        for step in range(5000):
            txs, used = [], dict(nonces)
            new_tokens, new_locks, new_vaults, kinds = [], [], [], set()
            for _ in range(rng.choice((1, 1, 2, 5))):
                w = rng.choice(people)
                kind = rng.choice((0, 1, 2, 3, 4, 5, 6, 6, 6, 7, 7, 8, 8))
                box = owner = helper = Z
                if self.RULES == 4 and rng.random() < 0.5:
                    kind = rng.choice((9, 9, 10, 10, 10, 11, 11, 11, 12))
                    if vaults and kind > 9:
                        box, owner, helper = rng.choice(vaults[-6:])
                        if rng.random() < 0.9:
                            w = helper if kind == 12 else owner
                token = rng.choice(tokens[:2] * 4 + tokens + [Z])
                to = lambda: rng.choice(people + [Who(str(rng.random()))]).address
                other = rng.choice(people)
                key, secret = rng.choice(locks[-6:]) if locks else (Z, Z)
                action = [
                    lambda: NO_ACTION,
                    lambda: issue(b"T", n64()),
                    lambda: transfer(token),
                    lambda: lock(
                        rng.choice((Z, token)),
                        n64(),
                        to(),
                        sha(b"s" * 32),
                        c.height + rng.choice((0, 1, 2, 3, 40)),
                    ),
                    lambda: claim(key, secret),
                    lambda: refund(key),
                    lambda: order(token, rng.randrange(2), n64(), n64()),
                    lambda: deposit(token, n64(), n64(), rng.choice((0, n64()))),
                    lambda: withdraw(token, n64()),
                    lambda: vault(
                        rng.choice((Z, token)), n64(), other.address, rng.choice((0, 1, 1, 2, 3))
                    ),
                    lambda: ask(box, *rng.choice(((0, Z), (n64(), to()), (n64(), to())))),
                    lambda: pay(box),
                    lambda: rescue(box),
                ][kind]()
                outputs = (
                    [(to(), n64()) for _ in range(rng.randrange(1, 4))] if kind in (0, 2) else []
                )
                if outputs and rng.random() < 0.1:  # many new entries
                    outputs = [
                        (Who(str(rng.random())).address, 1000) for _ in range(rng.randrange(3, 7))
                    ]
                raw = body(net, w, used[w], action, outputs, fee=rng.choice((0, 0, 50)))
                used[w] += 1
                txs.append(signed(w, raw))
                name = h(b"tx", raw)
                if kind == 1:
                    new_tokens.append(h(b"token", name))
                if kind == 3:
                    new_locks.append((h(b"escrow", name), b"s" * 32))
                if kind == 9:
                    new_vaults.append((h(b"vault", name), w, other))
                kinds.add(kind)
            old = c.state()
            try:
                c.add(make_block(c, txs, miner=rng.choice(people).address))
            except Bad as why:
                full += "too many" in str(why)
                continue
            good += 1
            for kind in kinds:
                seen[kind] = seen.get(kind, 0) + 1
            nonces, tokens, locks = used, tokens + new_tokens, locks + new_locks
            vaults += new_vaults
            self.check_sums(c)
            self.assertLessEqual(len(c.state()) - len(old), 4 * len(txs))
        self.assertGreater(good, 300)
        self.assertGreater(full, 0)
        self.assertTrue(
            all(seen.get(kind, 0) >= 10 for kind in range(9 if self.RULES == 3 else 13)), seen
        )

    def check_sums(self, c):
        state = c.state()
        num = lambda v: int.from_bytes(v, "big")
        coin, tokens, shares = 0, {}, {}
        for k, v in state.items():
            if k[0] == 0:
                coin += num(v[:8])
            elif k[0] == 2:
                tokens[k[1:33]] = tokens.get(k[1:33], 0) + num(v)
                self.assertGreater(num(v), 0)
            elif k[0] in (3, 6) and v[:32] == Z:
                coin += num(v[32:40])
            elif k[0] in (3, 6):
                tokens[v[:32]] = tokens.get(v[:32], 0) + num(v[32:40])
            elif k[0] == 4:
                coin += num(v[:8])
                tokens[k[1:]] = tokens.get(k[1:], 0) + num(v[8:16])
                shares[k[1:]] = shares.get(k[1:], 0) - num(v[16:]) + 1000
                self.assertGreaterEqual(num(v[:8]) * num(v[8:16]), num(v[16:]) ** 2)
            elif k[0] == 5:
                shares[k[1:33]] = shares.get(k[1:33], 0) + num(v)
                self.assertGreater(num(v), 0)
            if k[0] == 6:
                held, asked, to, ready = num(v[32:40]), num(v[112:120]), v[120:152], num(v[152:])
                self.assertTrue(held >= (11_000 if v[:32] == Z else 1) and asked <= held)
                self.assertTrue(v[:32] != Z or held - asked == 0 or held - asked >= 11_000)
                self.assertTrue(v[:32] == Z or b"\0" + v[72:104] in state)
                self.assertTrue((asked == 0) == (to == Z) == (ready == 0))
        paid = sum(rules.block_reward(c.network, n) for n in range(1, c.height + 1))
        self.assertLessEqual(coin, paid)
        self.assertEqual((paid - coin) % 10_000, 0)  # only entry costs are gone
        self.assertEqual(tokens, {k[1:]: num(v[32:40]) for k, v in state.items() if k[0] == 1})
        self.assertTrue(all(v == 0 for v in shares.values()))


class Hostile4(Hostile):
    RULES = 4


class Command(unittest.TestCase):
    def run_it(self, data, *more):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "blocks")
            with open(path, "wb") as file:
                file.write(data)
            out = io.StringIO()
            with (
                contextlib.redirect_stdout(out),
                mock.patch.object(command, "OpenSSL", lambda: fake_verify),
            ):
                code = command.main([path, "--name", "test", "--bits", "4", *more])
        return code, out.getvalue()

    def test_defaults(self):
        _, net = command.arguments(["f", "--name", "n"])
        self.assertEqual(
            (
                net.difficulty_bits,
                net.block_seconds,
                net.retarget_window,
                net.reward,
                net.halving_interval,
                net.max_txs,
                net.min_new_account,
                net.entry_cost,
                net.genesis_time,
                net.memory_mb,
                net.max_new,
                net.rules,
            ),
            (12, 10, 17, 50_000_000, 12_623_040, 64, 1000, 10_000, 1_798_243_200, 2, 4, 4),
        )
        self.assertEqual(command.arguments(["f", "--name", "n", "--rules", "3"])[1].rules, 3)
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            command.arguments(["f", "--name", "n", "--rules", "5"])
        self.assertEqual(command.arguments(["f", "--name", "n", "--max-new", "0"])[1].max_new, 0)
        _, net = command.arguments(["f", "--name", "n", "--memory", "0"])
        self.assertEqual((net.difficulty_bits, net.memory_mb), (20, 0))

    def test_files(self):
        _, net = command.arguments(["f", "--name", "test", "--bits", "4"])
        checker = Checker(net, fake_verify)
        blocks = [checker.genesis]
        for _ in range(2):
            blocks.append(make_block(checker, miner=b"m" * 32))
            checker.add(blocks[-1])
        data = b"".join(b4(len(b)) + b for b in blocks)
        code, out = self.run_it(data)
        self.assertEqual(code, 0)
        for part in (checker.tip.hex(), checker.state_root().hex(), " 100000000 ", "3 of 3"):
            self.assertIn(part, out)
        self.assertEqual(self.run_it(data, "--rules", "3")[0], 1)  # another network
        for wrong in (data[:-1], data + b"\0", data + b4(1) + b"\4"):
            code, out = self.run_it(wrong)
            self.assertEqual(code, 1)
            self.assertRegex(out, "block [23] ")


class RealSignatures(unittest.TestCase):
    def test_openssl(self):
        try:
            verify = openssl_verify.OpenSSL()
        except RuntimeError as error:
            self.skipTest(str(error))
        run = lambda *a: subprocess.run(
            [verify.program, *a], check=True, capture_output=True
        ).stdout
        for suite, name in ((1, "128s"), (2, "192s"), (3, "256s")):
            with tempfile.TemporaryDirectory() as folder:
                key, message, out = (os.path.join(folder, n) for n in ("key", "message", "out"))
                run("genpkey", "-algorithm", "SLH-DSA-SHA2-" + name, "-out", key)
                der = run("pkey", "-in", key, "-pubout", "-outform", "DER")
                public = der[-KEY[suite] :]
                self.assertEqual(openssl_verify.public_key_der(suite, public), der)
                with open(message, "wb") as file:
                    file.write(b"the message")
                run("pkeyutl", "-sign", "-inkey", key, "-rawin", "-in", message, "-out", out)
                with open(out, "rb") as file:
                    signature = file.read()
            self.assertEqual(len(signature), SIG[suite])
            self.assertTrue(verify(suite, public, b"the message", signature))
            self.assertFalse(verify(suite, public, b"the messagE", signature))
            self.assertFalse(
                verify(suite, public, b"the message", bytes([signature[0] ^ 1]) + signature[1:])
            )
            self.assertFalse(verify(suite, public, b"the message", signature + b"\0"))
            self.assertFalse(verify(suite, bytes(KEY[suite]), b"the message", signature))
            self.assertFalse(verify(4, public, b"the message", signature))

    def test_whole_program(self):
        """A file with one really signed payment, through `python3 -m checker` itself."""
        try:
            program = openssl_verify.find_openssl()
        except RuntimeError as error:
            self.skipTest(str(error))
        run = lambda *a: subprocess.run([program, *a], check=True, capture_output=True).stdout
        with tempfile.TemporaryDirectory() as folder:
            key, message, out, path = (os.path.join(folder, n) for n in ("k", "m", "s", "blocks"))
            run("genpkey", "-algorithm", "SLH-DSA-SHA2-128s", "-out", key)
            who = Who("real")
            who.key = run("pkey", "-in", key, "-pubout", "-outform", "DER")[-32:]
            who.address = h(b"address", b"\1" + who.key)

            def sign(data):
                with open(message, "wb") as file:
                    file.write(data)
                run("pkeyutl", "-sign", "-inkey", key, "-rawin", "-in", message, "-out", out)
                with open(out, "rb") as file:
                    return file.read()

            who.sign = sign
            _, net = command.arguments(["f", "--name", "real", "--bits", "4"])
            checker = Checker(net, lambda *a: True)
            blocks = [make_block(checker, miner=who.address)]
            checker.add(blocks[0])
            pay = signed(who, body(net, who, 0, outputs=[(Z, 1000)]))
            blocks.append(make_block(checker, [pay]))
            blocks.append(make_block(checker, [pay[:-1] + bytes([pay[-1] ^ 1])]))
            checker.add(blocks[1])
            for take, code, words in (([0, 1], 0, "2 of 2"), ([0, 2, 1], 1, "bad signature")):
                with open(path, "wb") as file:
                    file.write(b"".join(b4(len(blocks[i])) + blocks[i] for i in take))
                done = subprocess.run(
                    [sys.executable, "-m", "checker", path, "--name", "real", "--bits", "4"],
                    cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(done.returncode, code, done.stdout + done.stderr)
                self.assertIn(words, done.stdout)
                self.assertIn(checker.state_root().hex(), done.stdout)


if __name__ == "__main__":
    unittest.main()
