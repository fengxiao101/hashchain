"""Tests from section 11 of spec.md alone. Run in the folder above:
python3 -m unittest checker.test_notaries"""

import contextlib
import hashlib
import io
import json
import os
import random
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from . import __main__ as blocks_command
from . import notaries as command
from . import openssl_verify
from .notaries import outcome, read_vote
from .rules import Bad

# ------------------------------------------------- helpers that do not use notaries.py


def sha(data):
    return hashlib.sha256(data).digest()


def h(label, data):
    return sha(b"hashchain/v1/" + label + b"\0" + data)


def b8(n):
    return n.to_bytes(8, "big")


KEY = {1: 32, 2: 48, 3: 64}
SIG = {1: 7856, 2: 16224, 3: 29792}
CHAIN = sha(b"a chain")


def fake_sign(suite, key, message):
    return (sha(bytes([suite]) + key + message) * 1000)[: SIG[suite]]


def fake_verify(suite, key, message, signature):
    return signature == fake_sign(suite, key, message)


def other_verify(suite, key, message, signature):
    """As if a key had many good signatures: only the first byte says whether it is good."""
    return signature[:1] == b"\1"


class Verify:
    """fake_verify that keeps what it was asked."""

    def __init__(self):
        self.asked = []

    def __call__(self, *what):
        self.asked.append(what)
        return fake_verify(*what)


class Who:
    def __init__(self, name, suite=1):
        self.suite = suite
        self.key = (sha(name.encode()) * 2)[: KEY[suite]]
        self.address = h(b"address", bytes([suite]) + self.key)

    def sign(self, message):
        return fake_sign(self.suite, self.key, message)


def circle_of(addresses, m):
    return h(b"notaries", bytes([m]) + b"".join(sorted(addresses)))


def B(height, name=""):
    """A block: its height and a made-up hash."""
    return height, sha(b"block %d %s" % (height, name.encode()))


def link_of(source, target):
    return b8(source[0]) + source[1] + b8(target[0]) + target[1]


def make(who, circle, source, target, chain=CHAIN, sign=None, rules=None):
    # (4: what the command goes by)
    link = bytes([rules or (3 if chain == CHAIN else 4)]) + link_of(source, target)
    signed = b"hashchain/v1/notary" + b"\0" + chain + circle + link
    return b"\1" + bytes([who.suite]) + who.key + circle + link + (sign or who.sign)(signed)


class Case(unittest.TestCase):
    """Four notaries, of whom 3 are enough."""

    N = 4
    M = 3

    def setUp(self):
        self.all = [Who("notary %d" % i, 1 + i % 3) for i in range(self.N)]
        self.addresses = [w.address for w in self.all]
        self.circle = circle_of(self.addresses, self.M)

    def vote(self, i, source, target, **more):
        return make(self.all[i], self.circle, source, target, **more)

    def votes(self, who, source, target):
        return [self.vote(i, source, target) for i in who]

    def judge(self, votes, needed=None, verify=fake_verify, chain=CHAIN):
        return outcome(chain, self.addresses, needed, votes, verify)

    def expect(self, votes, agreed=None, final=None, contradicting=(), counted=None):
        found = self.judge(votes)
        self.assertEqual(found.agreed, agreed)
        self.assertEqual(found.final, final)
        self.assertEqual(found.contradicting, {self.addresses[i] for i in contradicting})
        self.assertEqual(found.counted, len(votes) if counted is None else counted)
        return found


class Reading(Case):
    def test_fields(self):
        for i, suite in ((0, 1), (1, 2), (2, 3)):
            raw = self.vote(i, B(5), B(10))
            self.assertEqual(len(raw), 2 + KEY[suite] + 32 + 1 + 80 + SIG[suite])
            vote = read_vote(raw)
            self.assertEqual(
                (vote.suite, vote.public_key, vote.circle), (suite, self.all[i].key, self.circle)
            )
            self.assertEqual((vote.link.source_height, vote.link.source_hash), B(5))
            self.assertEqual((vote.link.target_height, vote.link.target_hash), B(10))
            self.assertEqual(vote.signature, raw[-SIG[suite] :])

    def test_bad(self):
        for i in range(3):
            raw = self.vote(i, B(5), B(10))
            wrong = [b"", b"\1", raw[:-1], raw + b"\0", raw + raw, raw[1:], raw[: len(raw) // 2]]
            wrong += [bytes([first]) + raw[1:] for first in (0, 2, 255)]
            wrong += [raw[:1] + bytes([suite]) + raw[2:] for suite in (0, 4, 5, 255)]
            # The lengths go with the suite.
            wrong += [
                raw[:1] + bytes([suite]) + raw[2:]
                for suite in (1, 2, 3)
                if suite != self.all[i].suite
            ]
            for bad in wrong:
                with self.assertRaises(Bad):
                    read_vote(bad)
                self.expect([bad], counted=0)

    def test_heights_are_not_part_of_reading(self):
        vote = read_vote(self.vote(0, B(2**64 - 1), B(3)))
        self.assertEqual((vote.link.source_height, vote.link.target_height), (2**64 - 1, 3))


class TheNotaries(unittest.TestCase):
    def judge(self, n, needed=None):
        return outcome(CHAIN, [sha(b"%d" % i) for i in range(n)], needed, [], fake_verify)

    def test_how_many(self):
        for n in (1, 2, 16):
            self.assertEqual(self.judge(n)[:4], (None, None, set(), 0))
        for n in (0, 17):
            for needed in (None, 1, 9, 16):
                with self.assertRaises(ValueError):
                    self.judge(n, needed)

    def test_which_numbers(self):
        for n in range(1, 17):
            allowed = set()
            for m in range(-1, 20):
                try:
                    self.judge(n, m)
                    allowed.add(m)
                except ValueError:
                    pass
            self.assertEqual(allowed, {m for m in range(1, 17) if n < 2 * m and m <= n})
        for m in (3.0, "3", True):
            with self.assertRaises(ValueError):
                self.judge(1 if m is True else 4, m)

    def test_default_number(self):
        numbers = [1, 2, 3, 3, 4, 5, 5, 6, 7, 7, 8, 9, 9, 10, 11, 11]
        for n, m in enumerate(numbers, 1):
            everybody = [Who("n%d" % i) for i in range(n)]
            addresses = [w.address for w in everybody]
            votes = [make(w, circle_of(addresses, m), B(0), B(5)) for w in everybody]
            for needed in (None, m):
                found = outcome(CHAIN, addresses, needed, votes[:m], fake_verify)
                self.assertEqual((found.agreed, found.counted), (B(5), m))
                found = outcome(CHAIN, addresses, needed, votes[1:m], fake_verify)
                self.assertEqual((found.agreed, found.counted), (None, m - 1))

    def test_addresses(self):
        a, b = sha(b"a"), sha(b"b")
        for wrong in ([a, a], [a, b, a], [a, b[:31]], [a, b + b"\0"], [b""], [a.hex()]):
            with self.assertRaises(ValueError):
                outcome(CHAIN, wrong, None, [], fake_verify)


class Counting(Case):
    def test_circle(self):
        good = self.vote(0, B(0), B(5))
        self.expect([good])
        who, addresses = self.all[0], self.addresses
        unsorted = sorted(addresses, reverse=True)
        for circle in (
            circle_of(addresses, 4),  # another number
            circle_of(addresses[:3], 3),  # other notaries
            h(b"notaries", b"\3" + b"".join(unsorted)),
            h(b"notaries", b"".join(sorted(addresses))),
            bytes(32),
        ):
            self.expect([make(who, circle, B(0), B(5))], counted=0)

    def test_order_of_the_notaries(self):
        votes = self.votes([0, 1, 2], B(0), B(5))
        for addresses in (self.addresses[::-1], sorted(self.addresses)):
            found = outcome(CHAIN, addresses, 3, votes, fake_verify)
            self.assertEqual((found.agreed, found.counted), (B(5), 3))

    def test_the_number_is_part_of_the_circle(self):
        votes = self.votes([0, 1, 2, 3], B(0), B(5))
        self.assertEqual(self.judge(votes, 3).counted, 4)
        self.assertEqual(self.judge(votes, 4).counted, 0)

    def test_not_a_notary(self):
        self.expect([make(Who("somebody"), self.circle, B(0), B(5))], counted=0)
        # The same key under another suite is another address.
        other = Who("notary 0", 1)
        other.suite = 2
        other.key = other.key + bytes(16)
        self.expect([make(other, self.circle, B(0), B(5))], counted=0)

    def test_heights(self):
        good = [(0, 5), (0, 10), (5, 10), (5, 1000), (0, 2**63 - 3), (2**63 - 8, 2**63 - 3)]
        bad = [
            (0, 0),
            (5, 5),
            (10, 5),
            (5, 0),
            (0, 1),
            (0, 4),
            (0, 6),
            (1, 5),
            (4, 5),
            (1, 6),
            (5, 11),
            (6, 10),
            (0, 2**63 - 1),
            (0, 2**63),
            (0, 2**63 + 2),
            (2**63 - 3, 2**63 + 2),
            (2**63 + 2, 2**63 + 7),
            (0, 2**64 - 1),
            (2**64 - 1, 5),
        ]
        self.assertEqual([(2**63 - 3) % 5, (2**63 + 2) % 5, (2**64 - 1) % 5], [0, 0, 0])
        for source, target in good:
            self.expect([self.vote(0, B(source), B(target))])
        for source, target in bad:
            self.expect([self.vote(0, B(source, "s"), B(target))], counted=0)

    def test_signature(self):
        raw = self.vote(0, B(0), B(5))
        for place in (2, 34, 66, 74, 106, 114, 146, len(raw) - 1):
            self.expect([raw[:place] + bytes([raw[place] ^ 1]) + raw[place + 1 :]], counted=0)
        self.expect([self.vote(0, B(0), B(5), chain=sha(b"another chain"))], counted=0)
        self.assertEqual(self.judge([raw], chain=sha(b"another chain")).counted, 0)

    def test_what_is_signed(self):
        verify = Verify()
        self.judge([self.vote(1, B(5), B(10))], verify=verify)
        ((suite, key, message, signature),) = verify.asked
        self.assertEqual((suite, key), (2, self.all[1].key))
        self.assertEqual(
            message,
            b"hashchain/v1/notary\x00"
            + CHAIN
            + self.circle
            + b"\3"
            + b8(5)
            + B(5)[1]
            + b8(10)
            + B(10)[1],
        )
        self.assertEqual(len(signature), 16224)

    def test_same_vote_again(self):
        votes = self.votes([0, 1], B(0), B(5))
        verify = Verify()
        found = self.judge(votes * 5, verify=verify)
        self.assertEqual((found.agreed, found.counted, len(verify.asked)), (None, 2, 2))

    def test_same_link_with_other_signatures(self):
        def vote(i, first, last):
            sign = lambda m: bytes([first]) + bytes(SIG[self.all[i].suite] - 2) + bytes([last])
            return self.vote(i, B(0), B(5), sign=sign)

        # Good and bad ones together, all by one notary: once.
        votes = [vote(0, 1, 0), vote(0, 1, 1), vote(0, 0, 0), vote(0, 0, 1)]
        for order in (votes, votes[::-1]):
            found = self.judge(order, verify=other_verify)
            self.assertEqual((found.counted, found.agreed, found.contradicting), (1, None, set()))
        self.assertEqual(self.judge(votes[2:], verify=other_verify).counted, 0)

    def test_cheap_things_first(self):
        verify = Verify()
        raw = self.vote(0, B(0), B(5))
        votes = [
            raw + b"\0",
            raw[:-1],
            b"junk",
            make(Who("somebody"), self.circle, B(0), B(5)),
            make(self.all[0], bytes(32), B(0), B(5)),
            self.vote(0, B(0), B(6)),
            self.vote(0, B(5), B(5)),
            self.vote(0, B(0), B(2**63 + 2)),
        ]
        self.assertEqual(self.judge(votes, verify=verify).counted, 0)
        self.assertEqual(verify.asked, [])


class Agreed(Case):
    def test_enough(self):
        self.expect(self.votes([0, 1], B(0), B(5)))
        self.expect(self.votes([0, 1, 3], B(0), B(5)), agreed=B(5))
        self.expect(self.votes([0, 1, 2, 3], B(0), B(5)), agreed=B(5))
        self.expect([])

    def test_sources_are_not_added_up(self):
        self.expect(self.votes([0, 1], B(0), B(10)) + self.votes([2, 3], B(5), B(10)))
        self.expect(self.votes([0, 1], B(5, "x"), B(10)) + self.votes([2, 3], B(5, "y"), B(10)))
        # nor the hashes of a target
        self.expect(self.votes([0, 1], B(5), B(10, "x")) + self.votes([2, 3], B(5), B(10, "y")))

    def test_source_need_not_be_agreed(self):
        self.expect(self.votes([0, 1, 2], B(100), B(200)), agreed=B(200))

    def test_block_0_is_not_compared(self):
        self.expect(self.votes([0, 1, 2], B(0, "x"), B(5)), agreed=B(5))
        # Two different ones are different sources all the same.
        self.expect(self.votes([0, 1], B(0, "x"), B(5)) + self.votes([2, 3], B(0, "y"), B(5)))
        self.expect(
            self.votes([0], B(0, "x"), B(5)) + self.votes([0], B(0, "y"), B(5)), contradicting=[0]
        )

    def test_highest(self):
        votes = (
            self.votes([0, 1, 2], B(0), B(5))
            + self.votes([1, 2, 3], B(5), B(20))
            + self.votes([0, 1], B(20), B(25))
        )
        self.expect(votes, agreed=B(20), final=None)
        self.expect(votes[::-1], agreed=B(20), final=None)

    def test_two_links_to_one_block_are_no_tie(self):
        found = self.expect(
            self.votes([0, 1, 2], B(0), B(10)) + self.votes([1, 2, 3], B(5), B(10)),
            agreed=B(10),
            final=B(5),
            contradicting=[1, 2],
        )
        self.assertEqual(found.agreed_tie, ())

    def test_tie(self):
        votes = (
            self.votes([0, 1, 2], B(0), B(5))
            + self.votes([0, 1, 2], B(5), B(15, "x"))
            + self.votes([1, 2, 3], B(5), B(15, "y"))
        )
        for order in (votes, votes[::-1]):
            found = self.expect(order, agreed=None, final=None, contradicting=[1, 2])
            self.assertEqual(found.agreed_tie, tuple(sorted([B(15, "x"), B(15, "y")])))
        # A tie below the highest does not matter.
        self.expect(
            votes + self.votes([0, 1, 3], B(15, "x"), B(25)), agreed=B(25), contradicting=[1, 2]
        )


class Final(Case):
    def test_exactly_5_higher(self):
        self.expect(self.votes([0, 1, 2], B(5), B(10)), agreed=B(10), final=B(5))
        self.expect(self.votes([0, 1, 2], B(5), B(15)), agreed=B(15))
        self.expect(self.votes([0, 1], B(5), B(10)))

    def test_not_block_0(self):
        self.expect(self.votes([0, 1, 2], B(0), B(5)), agreed=B(5))

    def test_one_link(self):
        """Votes for links from it to two different blocks are not added up."""
        self.expect(self.votes([0, 1], B(5), B(10, "x")) + self.votes([2, 3], B(5), B(10, "y")))

    def test_highest(self):
        votes = (
            self.votes([0, 1, 2], B(5), B(10))
            + self.votes([0, 1, 2], B(10), B(15))
            + self.votes([0, 1, 3], B(15), B(30))
        )
        self.expect(votes, agreed=B(30), final=B(10))
        self.expect(votes[::-1], agreed=B(30), final=B(10))

    def test_ties(self):
        # Two final blocks of one height: two agreed ones as well.
        x = self.votes([0, 1, 2], B(5, "x"), B(10, "x"))
        found = self.expect(x + self.votes([1, 2, 3], B(5, "y"), B(10, "y")), contradicting=[1, 2])
        self.assertEqual(found.final_tie, tuple(sorted([B(5, "x"), B(5, "y")])))
        self.assertEqual(found.agreed_tie, tuple(sorted([B(10, "x"), B(10, "y")])))
        # One final block with two agreed after it: only these tie.
        found = self.expect(
            x + self.votes([1, 2, 3], B(5, "x"), B(10, "y")), final=B(5, "x"), contradicting=[1, 2]
        )
        self.assertEqual((found.final_tie, len(found.agreed_tie)), ((), 2))


class Contradicting(Case):
    def pair(self, a, b, yes):
        """Two links, each two blocks, both by notary 0 or by two notaries."""
        for first, second in ((a, b), (b, a)):
            self.expect(
                [self.vote(0, *first), self.vote(0, *second)], contradicting=[0] if yes else []
            )
            self.expect([self.vote(0, *first), self.vote(1, *second)])

    def test_same_target_height(self):
        self.pair((B(0), B(10)), (B(5), B(10)), True)
        self.pair((B(5), B(10, "x")), (B(5), B(10, "y")), True)
        self.pair((B(5, "x"), B(10)), (B(5, "y"), B(10)), True)

    def test_around(self):
        self.pair((B(5), B(20)), (B(10), B(15)), True)
        self.pair((B(0), B(15)), (B(5), B(10)), True)

    def test_none(self):
        self.pair((B(0), B(5)), (B(5), B(10)), False)  # one after the other
        self.pair((B(0), B(5)), (B(10), B(15)), False)
        self.pair((B(0), B(10)), (B(5), B(15)), False)  # they overlap
        self.pair((B(5), B(10)), (B(5), B(15)), False)  # the same source
        self.pair((B(5, "x"), B(10)), (B(5, "y"), B(15)), False)  # the same source height

    def test_only_votes_that_count(self):
        good = self.vote(0, B(0), B(10))
        self.expect([good, self.vote(0, B(5), B(10))[:-1] + b"\0"], counted=1)
        self.expect([good, make(self.all[0], circle_of(self.addresses, 4), B(5), B(10))], counted=1)
        self.expect([good, good], counted=1)

    def test_its_votes_count_all_the_same(self):
        votes = self.votes([0, 1, 2], B(0), B(10)) + self.votes([0], B(0), B(10, "y"))
        self.expect(votes, agreed=B(10), contradicting=[0])


class Together(Case):
    def test_order_and_repeats(self):
        dice = random.Random(34)
        for _ in range(150):
            blocks = [B(height, name) for height in (0, 5, 6, 10, 15) for name in "xy"]
            votes = [
                self.vote(dice.randrange(4), dice.choice(blocks[:-2]), dice.choice(blocks[2:]))
                for _ in range(dice.randrange(30))
            ]
            votes += [b"junk", votes[0][:-1] if votes else b""]
            first = self.judge(votes)
            again = votes + dice.choices(votes, k=10)
            dice.shuffle(again)
            self.assertEqual(self.judge(again), first)

    def test_a_tie_shows_enough_false_notaries(self):
        """What the text says of ties: at least 2 * M - N notaries contradict themselves."""
        dice, ties = random.Random(35), 0
        for _ in range(400):
            blocks = [B(height, name) for height in (0, 5, 10) for name in "xy"]
            links = [(s, t) for s in blocks for t in blocks if s[0] < t[0]]
            likely = dice.sample(links, 3)
            votes = [self.vote(i, *k) for i in range(4) for k in likely if dice.random() < 0.8]
            found = self.judge(votes)
            if found.agreed_tie or found.final_tie:
                ties += 1
                self.assertGreaterEqual(len(found.contradicting), 2 * self.M - self.N)
        self.assertGreater(ties, 20)


class Command(Case):
    # The chain id for --name test --bits 4, taken from the other command.
    NET = ["--name", "test", "--bits", "4"]

    def setUp(self):
        super().setUp()
        self.chain = blocks_command.arguments(["f"] + self.NET)[1].chain_id
        self.names = [a.hex() for a in self.addresses]

    def run_it(self, content, *more, notaries=None):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "votes")
            with open(path, "wb") as file:
                file.write(content if type(content) is bytes else json.dumps(content).encode())
            out, err = io.StringIO(), io.StringIO()
            with (
                contextlib.redirect_stdout(out),
                contextlib.redirect_stderr(err),
                mock.patch.object(command, "OpenSSL", lambda: fake_verify),
            ):
                try:
                    code = command.main(
                        [path] + self.NET + ["--notary"] + (notaries or self.names) + list(more)
                    )
                except SystemExit as end:
                    code = end.code
        return code, out.getvalue(), err.getvalue()

    def file(self, *votes):
        return {"statements": [v.hex() for v in votes], "something": "else"}

    def test_good(self):
        votes = [self.vote(i, B(5), B(10), chain=self.chain) for i in range(3)]
        code, out, _ = self.run_it(self.file(*votes, b"junk", b""))
        self.assertEqual(code, 0)
        self.assertIn("10 " + B(10)[1].hex(), out)
        self.assertIn("5 " + B(5)[1].hex(), out)
        self.assertIn("3 different, of 5 statements", out)
        # Addresses with 8 digits more, capitals, and --notary several times.
        longer = [name.upper() + "0123abcd" for name in self.names]
        again = [x for name in longer[1:] for x in ("--notary", name)]
        self.assertEqual(
            self.run_it(self.file(*votes, b"junk", b""), *again, notaries=longer[:1])[:2],
            (code, out),
        )
        # Another number, or another network: none of them counts.
        for more in (["--needed", "4"], ["--rules", "3"], ["--memory", "0"]):
            code, out, _ = self.run_it(self.file(*votes), *more)
            self.assertEqual(code, 0)
            self.assertIn("0 different", out)

    def test_contradicting(self):
        votes = [self.vote(0, B(5), B(10, name), chain=self.chain) for name in "xy"]
        code, out, _ = self.run_it(self.file(*votes))
        self.assertEqual(code, 1)
        self.assertRegex(out, "contradicting +" + self.names[0])
        self.assertNotIn(self.names[1], out)

    def test_tie(self):
        votes = [
            self.vote(i, B(0), B(10, name), chain=self.chain) for i in range(3) for name in "xy"
        ]
        code, out, _ = self.run_it(self.file(*votes))
        self.assertEqual(code, 1)
        self.assertRegex(out, "agreed +nothing is said")
        self.assertRegex(out, "final +none")

    def test_unusable(self):
        for content in (
            b"",
            b"{",
            b"\xff",
            b"[" * 100_000,
            [],
            {},
            {"statements": {}},
            "text",
            {"statements": [1]},
            {"statements": ["0"]},
            {"statements": ["xy"]},
            {"statements": ["00 11"]},
            {"statements": [None]},
        ):
            code, out, err = self.run_it(content)
            self.assertEqual(
                (code, out), (2, ""), content[:20] if type(content) is bytes else content
            )
            self.assertTrue(err)
        good = self.file()
        self.assertEqual(self.run_it(good)[0], 0)
        for names in (
            self.names + self.names[:1],
            [self.names[0], self.names[0] + "00000000"],
            ["00"],
            ["g" * 64],
            [self.names[0] + "0000"],
            [self.names[0] + "zzzzzzzz"],
            ["%064x" % i for i in range(17)],
        ):
            self.assertEqual(self.run_it(good, notaries=names)[0], 2, names)
        for more in (
            ["--needed", "2"],
            ["--needed", "5"],
            ["--needed", "0"],
            ["--needed", "x"],
            ["--rules", "5"],
        ):
            self.assertEqual(self.run_it(good, *more)[0], 2, more)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(
                command.main(["/no/such/file"] + self.NET + ["--notary"] + self.names), 2
            )
            for argv in (["f"] + self.NET, ["f", "--notary", self.names[0]]):
                with self.assertRaises(SystemExit) as end:
                    command.main(argv)
                self.assertEqual(end.exception.code, 2)


class RealSignatures(unittest.TestCase):
    def test_openssl(self):
        """Three notaries, one of each suite, through the function and the program itself."""
        try:
            verify = openssl_verify.OpenSSL()
        except RuntimeError as error:
            self.skipTest(str(error))
        run = lambda *a: subprocess.run(
            [verify.program, *a], check=True, capture_output=True
        ).stdout
        net = ["--name", "real", "--bits", "4"]
        chain = blocks_command.arguments(["f"] + net)[1].chain_id
        with tempfile.TemporaryDirectory() as folder:
            message, out, path = (os.path.join(folder, n) for n in ("m", "s", "votes"))
            everybody = []
            for suite, name in ((1, "128s"), (2, "192s"), (3, "256s")):
                who = Who("real", suite)
                pem = os.path.join(folder, name)
                run("genpkey", "-algorithm", "SLH-DSA-SHA2-" + name, "-out", pem)
                who.key = run("pkey", "-in", pem, "-pubout", "-outform", "DER")[-KEY[suite] :]
                who.address = h(b"address", bytes([suite]) + who.key)

                def sign(data, pem=pem):
                    with open(message, "wb") as file:
                        file.write(data)
                    run("pkeyutl", "-sign", "-inkey", pem, "-rawin", "-in", message, "-out", out)
                    with open(out, "rb") as file:
                        return file.read()

                who.sign = sign
                everybody.append(who)
            addresses = [w.address for w in everybody]
            circle = circle_of(addresses, 3)
            votes = [make(w, circle, B(5), B(10), chain=chain) for w in everybody]
            broken = votes[2][:-1] + bytes([votes[2][-1] ^ 1])
            twice = make(everybody[0], circle, B(5), B(10, "other"), chain=chain)

            found = outcome(chain, addresses, None, votes, verify, 4)
            self.assertEqual(found[:4], (B(10), B(5), set(), 3))
            found = outcome(chain, addresses, None, votes[:2] + [broken], verify, 4)
            self.assertEqual(found[:4], (None, None, set(), 2))
            for given, code, words in (
                (votes, 0, "10 " + B(10)[1].hex()),
                (votes[:2] + [broken], 0, "2 different, of 3"),
                (votes + [twice], 1, everybody[0].address.hex()),
            ):
                with open(path, "w") as file:
                    json.dump({"statements": [v.hex() for v in given]}, file)
                done = subprocess.run(
                    [sys.executable, "-m", "checker.notaries", path, *net, "--notary"]
                    + [a.hex() for a in addresses],
                    cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(done.returncode, code, done.stdout + done.stderr)
                self.assertIn(words, done.stdout)


if __name__ == "__main__":
    unittest.main()
