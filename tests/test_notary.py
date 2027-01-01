"""Notaries: enough of those the user named sign a block, and no work undoes it."""

import fcntl
import json
import os
import random
import shutil
import subprocess
import tempfile
import threading
import time
import types
import unittest
from collections import Counter
from dataclasses import replace
from unittest import mock

from hashchain import files, light, net
from hashchain import node as node_module
from hashchain import notary as notary_module
from hashchain import sig, wallet
from hashchain.chain import Chain, Invalid, address, mine
from hashchain.encoding import H
from hashchain.light import LightClient, Way
from hashchain.node import Node
from hashchain.notary import (
    EVERY,
    MOST_WORDS,
    Book,
    Notaries,
    Roll,
    Statement,
    Word,
    circle_of,
    decode_all,
    most_common_needed,
)
from .helpers import cli, patched
from tests.helpers import PARAMS, fresh_wallet, key, side_block
from tests.test_anchor import HONEST, THIEF, Steady, build
from tests.test_wallet import run

real_sleep = time.sleep
RUNS = int(os.environ.get("HASHCHAIN_NOTARY_RUNS", "1500"))


class RuleTests(unittest.TestCase):
    """The rule in notary.py, played with a tree of blocks instead of a chain
    and without signatures, so that it can be played often. Every block of
    the tree stands for EVERY blocks: one that can be voted on."""

    def life(self, rng, broken=None):
        """One network. Whoever is evil decides what each notary gets to see,
        and when, what the false ones say, and who is started again."""
        w = types.SimpleNamespace()
        w.count = rng.randrange(1, 8)
        w.needed = rng.randrange(w.count // 2 + 1, w.count + 1)
        false = (
            2 * w.needed - w.count
            if broken == "too many"
            else rng.randrange(0, 2 * w.needed - w.count)
        )
        w.false = min(w.count, false)
        w.keys = [bytes([i]) * 32 for i in range(w.count)]
        w.who = [address(1, k) for k in w.keys]
        w.circle = circle_of(w.who, w.needed)
        w.parent, w.height, w.signs = {0: None}, {0: 0}, 0.95
        w.said, w.books, w.disk, w.agreed, votes = [], [], [], {(0, bytes(32))}, {}

        def block(number):
            return w.height[number] * EVERY, number.to_bytes(32, "big")

        def has(tip, named) -> bool:
            while w.height[tip] * EVERY > named[0]:
                tip = w.parent[tip]
            return block(tip) == named

        def grow(on) -> int:
            new = len(w.parent)
            w.parent[new], w.height[new] = on, w.height[on] + 1
            return new

        def start(i):
            w.books[i] = Book(
                w.disk[i], lambda kept: w.disk.__setitem__(i, json.loads(json.dumps(kept)))
            )

        def say(i, source, target):
            w.said.append(Statement(1, w.keys[i], w.circle, source, target))
            votes.setdefault((source, target), set()).add(i)
            if len(votes[source, target]) >= w.needed:
                w.agreed.add(target)

        def vote(i, tip, source, broken=None):
            """An honest one, asked to vote from there to there."""
            book, target = w.books[i], block(tip)
            if source[0] >= target[0]:
                return
            if (
                broken == "twice"
                and target[0] <= book.target
                and source[0] >= book.source
                or broken == "from below"
                and target[0] > book.target
                and source[0] < book.source
            ):
                say(i, source, target)
            # (or it stopped before it signed)
            elif book.may_vote(source, target) and rng.random() < w.signs:
                say(i, source, target)

        w.block, w.has, w.grow, w.vote = block, has, grow, vote
        for i in range(w.count - w.false):
            w.books.append(None), w.disk.append(None)
            start(i)
        # Two branches. Which one a notary sees, and which of the agreed blocks on it that one has
        # heard of, the evil one chooses each time. That covers whatever messages can do: come late,
        # get lost, or be kept back.
        tips = [0, 0]
        for _ in range(rng.randrange(6, 30)):
            side = rng.randrange(2)
            if rng.random() < 0.1:
                tips[side] = tips[1 - side]
            if rng.random() < 0.1 and tips[side]:
                tips[side] = w.parent[tips[side]]
            tips[side] = grow(tips[side])
            tip = tips[side]
            known = [
                a
                for a in map(block, w.parent)
                if (a in w.agreed or broken == "from any") and has(tip, a) and a != block(tip)
            ]
            source = rng.choice(known[-2:] if rng.random() < 0.7 else known)
            for i in rng.sample(
                range(len(w.books)),
                rng.randrange(len(w.books) + 1) if rng.random() < 0.6 else len(w.books),
            ):
                if rng.random() < 0.05:
                    start(i)
                vote(i, tip, source, broken)
            # the false ones say yes to everything, on both sides
            for i in range(len(w.books), w.count):
                say(i, source, block(tip))
        return w

    def finals(self, w) -> set:
        """Every block that could be shown to somebody as final."""
        votes = {}
        for s in w.said:
            votes.setdefault((s.source, s.target), set()).add(s.pubkey)
        return {
            a
            for (a, b), who in votes.items()
            if len(who) >= w.needed and b[0] == a[0] + EVERY and a[0]
        }

    def parted(self, w) -> bool:
        finals = self.finals(w)
        numbers = {w.block(n): n for n in w.parent}
        return any(a[0] <= b[0] and not w.has(numbers[b], a) for a in finals for b in finals)

    def setUp(self):
        for what in (mock.patch.object(Statement, "holds", lambda s, chain_id: True),):
            what.start()
            self.addCleanup(what.stop)

    def test_no_two_histories_can_both_be_final(self):
        rng, got = random.Random(32), 0
        for run_ in range(RUNS):
            w = self.life(rng)
            self.assertFalse(self.parted(w), run_)
            got += len(self.finals(w)) > 1
        self.assertGreater(got, RUNS // 20)  # (or nothing was tried)

    def test_each_part_of_the_rule_is_needed(self):
        """Without any one of them this same play finds two histories."""
        for broken in ("twice", "from below", "from any", "too many"):
            rng = random.Random(33)
            self.assertTrue(
                any(self.parted(self.life(rng, broken)) for _ in range(40 * RUNS)), broken
            )

    def test_honest_ones_never_get_stuck(self):
        """Whatever happened before: once all hear each other again and see
        one chain, blocks become final, with the false ones silent."""
        rng, tried = random.Random(34), 0
        for run_ in range(RUNS):
            w = self.life(rng)
            if len(w.books) < w.needed:
                continue
            tried += 1
            heard = Notaries(b"", w.who, w.needed)
            for s in w.said:
                heard.add(s, hurried=False)
            self.assertEqual((heard.agreed or w.block(0))[0], max(w.agreed)[0])
            before = max([a[0] for a in self.finals(w)], default=0)
            tip = int.from_bytes(max(w.agreed)[1], "big")
            top, w.signs = max(book.target for book in w.books) // EVERY, 1.0
            # (the longest wait: until it is past all that was voted on)
            while w.height[tip] < top + 3:
                tip, begun = w.grow(tip), len(w.said)
                for i in range(len(w.books)):
                    w.vote(i, tip, heard.agreed or w.block(0))
                for s in w.said[begun:]:
                    heard.add(s, hurried=False)
            self.assertGreater(heard.signed[0], before, run_)
        self.assertGreater(tried, RUNS // 3)

    def test_nor_if_each_heard_other_things(self):
        """Each with a node of its own, and a random part of what is said gets
        to it, late or never; two false ones tell everybody something else.
        Then all are connected again, and one branch goes on. (One node for
        all, as above, hid that a proof whose votes came one by one could
        find no room, for good: nobody false, and 14 of 400 were stuck.)"""
        rng, clock = random.Random(33), [0.0]
        with (
            mock.patch.object(Statement, "holds", lambda s, chain_id: True),
            mock.patch.object(
                notary_module, "time", types.SimpleNamespace(monotonic=lambda: clock[0])
            ),
        ):
            for run_ in range(RUNS // 5):
                count = rng.randrange(1, 9)
                needed = rng.randrange(count // 2 + 1, count + 1)
                false = min(run_ % 3, 2 * needed - count - 1, count - needed)
                self.apart(rng, clock, count, needed, false, run_)

    def apart(self, rng, clock, count, needed, false, run_):
        keys = [bytes([i + 1]) * 32 for i in range(count)]
        who, honest = [address(1, k) for k in keys], range(count - false)
        circle, parent, height = circle_of(who, needed), {0: None}, {0: 0}
        views, books, finals = (
            [Notaries(b"", who, needed) for _ in honest],
            [Book(None, lambda kept: None) for _ in honest],
            set(),
        )

        def block(b):
            return height[b] * EVERY, b.to_bytes(32, "big")

        def has(tip, named):
            while tip is not None and height[tip] * EVERY > named[0]:
                tip = parent[tip]
            return block(tip) == named

        def grow(on):
            b = len(parent)
            parent[b], height[b] = on, height[on] + 1
            return b

        def hear(i, statements):
            views[i].take(statements, True)
            finals.update([views[i].signed] if views[i].signed else [])

        def vote(i, tip):
            source, target = views[i].agreed or block(0), block(tip)
            if has(tip, source) and target[0] > source[0] and books[i].may_vote(source, target):
                return [Statement(1, keys[i], circle, source, target)]
            return []

        tips = [0, 0]
        for _ in range(rng.randrange(5, 60)):
            clock[0] += rng.choice((0, 1, 10, 50))
            side = rng.randrange(2)
            if rng.random() < 0.15:
                tips[side] = tips[1 - side]
            tips[side] = grow(tips[side])
            for i in honest:
                if rng.random() < 0.7:
                    said = vote(i, tips[side if rng.random() < 0.8 else 1 - side])
                    for j in honest:
                        if j == i or rng.random() < 0.6:
                            hear(j, said)
            for k in range(len(honest), count):
                for _ in range(rng.randrange(6)):
                    a, b = sorted(rng.sample(range(len(parent)), 2))
                    target = (
                        block(b)
                        if rng.random() < 0.7
                        else (rng.randrange(1, 400) * EVERY, bytes([rng.randrange(3)]) * 32)
                    )
                    source = rng.choice([block(a), *(v.agreed for v in views if v.agreed)])
                    if source[0] < target[0]:
                        for j in rng.sample(honest, rng.randrange(1, len(honest) + 1)):
                            hear(j, [Statement(1, keys[k], circle, source, target)])
            for i in honest:
                if rng.random() < 0.2:
                    hear(i, views[rng.choice(honest)].brief())

        def exchange():
            for _ in range(3):
                clock[0] += 61
                for i in honest:
                    for j in honest:
                        hear(i, views[j].brief())

        exchange()
        real = [b for b in parent if block(b) in finals]
        self.assertEqual(len(real), len(finals))
        self.assertFalse(
            [1 for a in real for b in real if height[a] <= height[b] and not has(b, block(a))], run_
        )
        self.assertEqual(len({v.agreed for v in views}), 1, run_)
        before = max((h for h, _ in finals), default=0)
        tip = next(b for b in parent if block(b) == (views[0].agreed or block(0)))
        for _ in range(max(book.target for book in books) // EVERY - height[tip] + 3):
            tip = grow(tip)
            clock[0] += 50
            said = [s for i in honest for s in vote(i, tip)]
            for j in honest:
                hear(j, said)
            exchange()
        self.assertTrue(all(v.signed and v.signed[0] > before for v in views), run_)

    def test_the_draft_that_got_stuck(self):
        """Two of four voted on one branch, two on the other, and then all see
        the second. (The first draft of this never came out of it.)"""
        keys = [bytes([i]) * 32 for i in range(4)]
        heard = Notaries(b"", [address(1, k) for k in keys])
        books = [Book(None, lambda kept: None) for _ in keys]

        def block(branch, height):
            return height, bytes([branch, height]) * 16

        def all_vote(target, who=range(4)):
            for i in who:
                source = heard.agreed or block(0, 0)
                if books[i].may_vote(source, target):
                    heard.add(Statement(1, keys[i], heard.circle, source, target))

        all_vote(block(1, 5), (0, 1))
        all_vote(block(2, 5), (2, 3))
        self.assertIsNone(heard.agreed)
        for height in (10, 15):
            all_vote(block(2, height))
        self.assertEqual((heard.agreed, heard.signed), (block(2, 15), block(2, 10)))


_signed = {}


def says(
    name: str,
    source: tuple,
    target: tuple,
    chain_id: bytes = None,
    names="abcd",
    needed=3,
    rules=None,
) -> Statement:
    """What that notary signed. (Signing takes a while: each once.)"""
    who, circle = key(name), circle_of(addresses(names), needed)
    chain_id = chain_id or PARAMS.chain_id
    s = Statement(
        who.suite,
        who.pub,
        circle,
        source,
        target,
        rules=rules or (WALLET if chain_id == WALLET.chain_id else PARAMS).rules,
    )
    if (s, chain_id) not in _signed:
        _signed[s, chain_id] = replace(s, sig=sig.sign(who.file, s.message(chain_id)))
    return _signed[s, chain_id]


def addresses(names) -> list:
    return [key(name).addr for name in names]


def word(
    name: str,
    to: str,
    count: int,
    nonce=b"n",
    agreed=0,
    vote: Statement = None,
    chain_id=None,
    names="abcd",
    needed=3,
) -> Word:
    """A question (`to` itself) or an answer of that notary, signed."""
    who = key(name)
    w = Word(
        who.suite,
        who.pub,
        circle_of(addresses(names), needed),
        key(to).addr,
        count,
        nonce.ljust(32, b"."),
        agreed,
        vote.encode() if vote else b"",
    )
    return replace(w, sig=sig.sign(who.file, w.message(chain_id or PARAMS.chain_id)))


GENESIS = 0, bytes(32)


class BookTests(unittest.TestCase):
    RECORD = {"votes": [[3, [5, HONEST.hex()], [10, HONEST.hex()]]]}

    def test_what_may_be_voted(self):
        book = Book(self.RECORD, lambda kept: None)
        for source, target, may in (
            (5, 10, False),
            (5, 5, False),
            (0, 15, False),
            (15, 15, False),
            (5, 15, True),
            (10, 15, False),
            (10, 20, True),
            (5, 25, False),
            (20, 25, True),
        ):
            self.assertEqual(book.may_vote((source, THIEF), (target, THIEF)), may, (source, target))

    def test_what_others_show_of_this_key_counts(self):
        """An old copy of the record. Whoever has what was signed since shows it."""
        kept = []
        book = Book(self.RECORD, kept.append)
        self.assertFalse(book.seen(says("a", (0, HONEST), (10, THIEF))))
        self.assertTrue(book.seen(says("a", (5, HONEST), (20, HONEST))))
        self.assertEqual(
            (book.source, book.target, book.vote[1], kept[-1]["votes"][-1][2][0]),
            (5, 20, (20, HONEST), 20),
        )
        self.assertTrue(book.seen(says("a", (10, HONEST), (15, HONEST))))
        self.assertEqual((book.source, book.target, book.vote[1]), (10, 20, (20, HONEST)))
        self.assertTrue(book.seen(says("a", (5, HONEST), (25, HONEST))))
        self.assertEqual((book.source, book.target, book.vote[0]), (10, 25, (5, HONEST)))
        again = Book(json.loads(json.dumps(kept[-1])), None)
        self.assertEqual(
            (again.source, again.target, again.vote), (book.source, book.target, book.vote)
        )

    def test_nothing_changes_if_it_cannot_be_written(self):
        def full(entry):
            raise OSError(28, "No space left on device")

        book = Book(self.RECORD, full)
        for act in (
            lambda: book.may_vote((10, THIEF), (20, THIEF)),
            lambda: book.seen(says("a", (10, HONEST), (20, HONEST))),
        ):
            with self.assertRaises(OSError):
                act()
            self.assertEqual((book.source, book.target, book.vote[1]), (5, 10, (10, HONEST)))


class CountingTests(unittest.TestCase):
    def notaries(self, needed=None, names="abcd") -> Notaries:
        return Notaries(PARAMS.chain_id, addresses(names), needed)

    def test_a_second_program_comes_to_the_same(self):
        """`checker/notaries.py` was made from docs/spec.md by somebody who
        had not seen notary.py, and looks at all votes at once. Here they
        come in any order, in parts, with forged ones among them, to nodes
        that keep few of them, and that tell each other the rest."""
        from checker import notaries as second

        rng, got, chain_id = random.Random(35), Counter(), bytes(range(32))

        def good(suite, pubkey, message, signature):
            return signature == H(b"test", pubkey + message) * 245 + bytes(16)

        with (
            mock.patch.object(sig, "verify", good),
            mock.patch.object(notary_module, "BURST", 10**9),
        ):
            for run_ in range(RUNS // 3):
                count = rng.randrange(1, 8)
                needed = rng.randrange(count // 2 + 1, count + 1)
                keys = [H(b"key", bytes([i])) for i in range(count + 1)]  # (the last is a stranger)
                who = [address(1, k) for k in keys[:-1]]
                circles = [circle_of(who, needed)] * 30 + [bytes(32)]
                likely = [
                    ((a, H(b"b", bytes([a, x]))), (b, H(b"b", bytes([b, y]))))
                    for a, b, x, y in (
                        (
                            EVERY * rng.randrange(0, 8),
                            EVERY * rng.randrange(0, 9),
                            rng.random() < 0.1,
                            rng.random() < 0.1,
                        )
                        for _ in range(6)
                    )
                ]
                likely += [
                    (b, (b[0] + EVERY, H(b"b", bytes([b[0] + EVERY, 0])))) for _, b in likely[:3]
                ]
                votes = []
                for _ in range(rng.randrange(5, 25 * count)):
                    link = rng.choice(likely)
                    if rng.random() < 0.15:
                        link = tuple(
                            (rng.randrange(0, 60), H(b"b", bytes([rng.randrange(60)])))
                            for _ in "ab"
                        )
                    k = rng.choice(keys if rng.random() < 0.1 else keys[:-1])
                    s = Statement(1, k, rng.choice(circles), *link)
                    votes.append(
                        replace(
                            s,
                            sig=(
                                H(b"test", k + s.message(chain_id)) * 245 + bytes(16)
                                if rng.random() < 0.97
                                else bytes(7856)
                            ),
                        )
                    )
                # Later votes that come first, and leave little room for these.
                full = [
                    Statement(1, k, circles[0], (0, bytes(32)), (100 + EVERY * i, k))
                    for k in keys[:-1]
                    for i in range(run_ % 2 * 10)
                ]
                full = [
                    replace(s, sig=H(b"test", s.pubkey + s.message(chain_id)) * 245 + bytes(16))
                    for s in full
                ]
                if needed > 1:  # (one alone is not enough for its own)
                    votes = full + votes
                they = second.outcome(chain_id, who, needed, [s.encode() for s in votes], good)
                if they.agreed_tie or they.final_tie:
                    got["tie"] += 1
                    continue
                nodes = [Notaries(chain_id, who, needed) for _ in range(3)]
                for s in votes:
                    if s.sig != bytes(7856):
                        for n in nodes:
                            if rng.random() < 0.7:
                                n.take([s], True)
                nodes[0].take(
                    sorted((s for s in votes if s.sig != bytes(7856)), key=lambda s: rng.random()),
                    True,
                )
                nodes[0].take([s for s in votes if s.sig == bytes(7856)][:1], True)
                for n in nodes[1:]:
                    n.take(decode_all([s.encode().hex() for s in nodes[0].brief()]), True)
                for n in nodes:
                    self.assertEqual((n.agreed, n.signed), (they.agreed, they.final), run_)
                    self.assertLessEqual(set(n.foul), they.contradicting)
                got["agreed"] += they.agreed is not None
                got["final"] += they.final is not None
                got["false"] += bool(nodes[0].foul)
        self.assertGreater(
            min(got[x] for x in ("agreed", "final", "false", "tie")), RUNS // 300, got
        )

    def test_a_proof_is_taken_as_one(self):
        """However little room and however few turns are left, also if parts of
        it are here already; and if one vote of it is forged nothing is."""
        real = build(PARAMS, 30, HONEST)

        def votes(source, target, names="abc"):
            return [
                says(name, (source, real.main[source]), (target, real.main[target]))
                for name in names
            ]

        junk = [
            says(name, (0, real.main[0]), (1000 + 5 * i, bytes([i]) * 32))
            for name in "ab"
            for i in range(notary_module.WAITING)
        ]
        for held in ("", "a", "c", "ac"):
            n = Notaries(PARAMS.chain_id, addresses("abcd"))
            n.take(votes(5, 10, held))
            n.take(junk)
            n._turns = {w: (0.0, time.monotonic()) for w in n.who}
            forged = votes(5, 10)
            forged[2] = replace(forged[2], target=(10, bytes(32)))
            if "c" not in held:  # (else the other two are enough with it)
                n.take(forged, True)
            self.assertIsNone(n.agreed)
            bad = [
                replace(s, sig=bytes(len(s.sig)))
                for s in votes(5, 10)
                if s.link not in n.votes[s.who]
            ]
            self.assertGreater(len(bad), 1)
            self.assertIsNotNone(n.take(bad, True)[1])
            self.assertIsNone(n.agreed)
            news, wrong = n.take(votes(5, 10), True)
            self.assertIsNone(wrong)
            self.assertEqual((n.agreed, n.signed), ((10, real.main[10]), (5, real.main[5])), held)
            self.assertEqual(n.take(votes(5, 10), True), ([], None))
        # What is final is heard of also after a later block that was agreed on.
        n = Notaries(PARAMS.chain_id, addresses("abcd"))
        n.take(votes(10, 20))
        n.take(junk)
        n.take(votes(5, 10), True)
        self.assertEqual((n.agreed[0], n.signed[0]), (20, 5))
        # Also if a vote for it was here, and a higher proof in the same answer takes its place.
        n = Notaries(PARAMS.chain_id, addresses("abcd"))
        n.take(votes(10, 20) + votes(5, 10, "c"))
        n.take(
            [
                says(name, (0, real.main[0]), (1000 + 5 * i, H(b"junk", name.encode())))
                for name in "abc"
                for i in range(notary_module.WAITING - (name == "c"))
            ]
        )
        self.assertIn(votes(5, 10, "c")[0].link, n.votes[key("c").addr])
        # (from 10 to 20 proves nothing any more, and takes up room)
        n.take(votes(20, 30) + votes(5, 10), True)
        self.assertEqual((n.agreed[0], n.signed and n.signed[0]), (30, 5))
        # And proofs that came so do not pile up.
        n = Notaries(PARAMS.chain_id, addresses("abcd"))
        for i in range(2, 20):
            self.assertEqual(
                len(
                    n.take(
                        [says(name, (0, real.main[0]), (5 * i, bytes([i]) * 32)) for name in "abc"],
                        True,
                    )[0]
                ),
                3,
            )
        self.assertEqual({len(v) for w, v in n.votes.items() if v}, {notary_module.WAITING + 1})

    def test_how_many(self):
        self.assertEqual([most_common_needed(n) for n in range(1, 8)], [1, 2, 3, 3, 4, 5, 5])
        for needed in (0, 1, 2, 5, -1):  # of four, two and two would be two histories
            with self.assertRaises(ValueError):
                self.notaries(needed)
        for who in ([], [bytes([i]) * 32 for i in range(17)]):
            with self.assertRaises(ValueError):
                Notaries(PARAMS.chain_id, who)

    def test_what_is_agreed_and_what_is_final(self):
        n = self.notaries()
        for name in "ab":
            self.assertTrue(n.add(says(name, (5, HONEST), (10, HONEST))))
            self.assertFalse(n.add(says(name, (5, HONEST), (10, HONEST))))
        # another block, another beginning: neither counts for it
        self.assertTrue(n.add(says("c", (5, HONEST), (10, THIEF))))
        self.assertTrue(n.add(says("d", GENESIS, (10, HONEST))))
        self.assertEqual((n.agreed, n.signed), (None, None))
        self.assertTrue(n.add(says("d", (5, HONEST), (10, HONEST))))
        self.assertEqual((n.agreed, n.signed), ((10, HONEST), (5, HONEST)))
        for name in "abc":  # not to the very next: agreed, and no more than that
            n.add(says(name, (10, HONEST), (20, HONEST)))
        self.assertEqual((n.agreed, n.signed), ((20, HONEST), (5, HONEST)))
        for name in "abc":
            n.add(says(name, (20, HONEST), (30, HONEST)))
        self.assertEqual((n.agreed, n.signed), ((30, HONEST), (5, HONEST)))
        for name in "abc":  # these come late, and still say that 20 is final
            n.add(says(name, (20, HONEST), (25, HONEST)))
        self.assertEqual((n.agreed, n.signed), ((30, HONEST), (20, HONEST)))
        # what lies below is of no use any more Somebody else comes to the same from what this one
        # has.
        self.assertFalse(n.add(says("a", (5, HONEST), (15, THIEF))))
        other = self.notaries()
        other.take(decode_all(json.loads(json.dumps([s.encode().hex() for s in n.brief()]))))
        self.assertEqual((other.signed, other.agreed), (n.signed, n.agreed))

    def test_only_whoever_was_named_counts(self):
        n = self.notaries(2, "abc")
        # noqa: E731
        of = lambda name, *link, **more: says(name, *link, names="abc", needed=2, **more)
        link = (5, HONEST), (10, HONEST)
        good = of("a", *link)
        for other in (
            of("d", *link),
            says("a", *link, names="abcd", needed=2),
            says("a", *link, names="abc", needed=3),
            of("a", (5, HONEST), (12, HONEST)),
            of("a", (6, HONEST), (10, HONEST)),
            of("a", (10, HONEST), (5, HONEST)),
            of("a", (5, HONEST), (2**63 + 2, HONEST)),
        ):
            self.assertFalse(n.add(other))
        for wrong in (
            replace(good, sig=good.sig[:-1] + bytes([good.sig[-1] ^ 1])),
            replace(good, target=(15, HONEST)),
            replace(good, target=(10, THIEF)),
            replace(good, source=(0, HONEST)),
            of("a", *link, chain_id=H(b"another", b"network")),
            replace(of("b", *link), pubkey=good.pubkey),
        ):
            with self.assertRaises(Invalid):
                n.add(wrong)
        self.assertEqual(n.all(), [])
        raw = good.encode()
        self.assertEqual(Statement.decode(raw), good)
        for wrong in (
            raw[:-1],
            raw + b"x",
            b"",
            bytes([9]) + raw[1:],
            raw[:1] + bytes([4]) + raw[2:],
        ):
            with self.assertRaises(ValueError):
                Statement.decode(wrong)

    def test_votes_among_other_people_say_nothing_here(self):
        """The same three, asked by others under another number. (Counted
        here, they made two histories final without one false notary.)"""
        for names, needed in (("abce", 3), ("abcd", 4)):
            n = self.notaries()
            for name in "abc":
                other = says(name, (5, THIEF), (10, THIEF), names=names, needed=needed)
                self.assertFalse(n.add(other))
                with self.assertRaises(Invalid):  # (nor if somebody writes our name on it)
                    n.add(replace(other, circle=n.circle))
            self.assertEqual((n.agreed, n.signed, n.foul), (None, None, {}))

    def test_whoever_contradicts_itself_is_named(self):
        for one, other in (
            (((5, HONEST), (10, HONEST)), ((5, HONEST), (10, THIEF))),
            (((5, HONEST), (20, HONEST)), ((10, HONEST), (15, HONEST))),
            (((10, HONEST), (15, HONEST)), ((5, HONEST), (20, HONEST))),
        ):
            n = self.notaries()
            n.add(says("a", *one))
            self.assertEqual(n.foul, {})
            self.assertTrue(n.add(says("a", *other)))
            self.assertEqual(list(n.foul), [key("a").addr])
            other = self.notaries()  # the proof of it goes on
            other.take(n.brief())
            self.assertEqual(list(other.foul), list(n.foul))
        n = self.notaries()  # this is no contradiction
        for link in (
            ((5, HONEST), (10, HONEST)),
            ((5, HONEST), (15, HONEST)),
            ((15, HONEST), (20, HONEST)),
        ):
            n.add(says("a", *link))
        self.assertEqual(n.foul, {})

    def test_the_proof_of_foul_play_is_of_use_however_late(self):
        n = self.notaries()
        for name in "bcd":
            n.add(says(name, (20, HONEST), (25, HONEST)))
        pair = [says("a", GENESIS, (10, HONEST)), says("a", GENESIS, (10, THIEF))]
        self.assertEqual(n.take(pair[:1] + pair[:1]), ([], None))
        self.assertEqual(n.take(pair), (pair, None))
        self.assertEqual(n.take(pair), ([], None))
        self.assertEqual(list(n.foul), [key("a").addr])
        for bad in (
            [pair[0], replace(says("b", GENESIS, (10, HONEST)), source=(5, HONEST))],
            [replace(pair[0], sig=pair[1].sig), pair[1]],
            [
                says("b", GENESIS, (10, HONEST)),
                replace(says("b", GENESIS, (10, HONEST)), target=(10, THIEF)),
            ],
        ):
            m = self.notaries()
            for name in "bcd":
                m.add(says(name, (20, HONEST), (25, HONEST)))
            m.take(bad)
            self.assertEqual(m.foul, {})

    def test_all_come_to_the_same_whatever_a_false_one_says(self):
        """The votes of a false one count, or who knows of it and who does not
        would go by different blocks, and honest ones wait for each other."""
        votes = [says(name, GENESIS, (5, HONEST)) for name in "abc"] + [
            says("a", GENESIS, (5, THIEF))
        ]
        for order in ((0, 1, 2, 3), (3, 0, 1, 2), (0, 3, 1, 2), (3, 2, 1, 0)):
            n = self.notaries()
            for i in order:
                n.add(votes[i])
            self.assertEqual(
                (n.agreed, n.signed, list(n.foul)), ((5, HONEST), None, [key("a").addr])
            )

    def test_the_proof_gets_through_beside_much_else_of_a_false_one(self):
        for false in "abcd":
            rest = [name for name in "abcd" if name != false][:2]
            much = [says(false, GENESIS, (1000 + 5 * i, HONEST)) for i in range(8)] + [
                says(false, GENESIS, (1000, THIEF))
            ]
            n, other = self.notaries(), self.notaries()
            n.take([says(name, GENESIS, (5, HONEST)) for name in (false, *rest)])
            for m in (n, other):
                m.take(much)
            self.assertEqual((n.agreed, other.agreed), ((5, HONEST), None))
            n.agreed = None  # (counted once more, now that it is known to be false)
            n._count(says(rest[0], GENESIS, (5, HONEST)))
            other.take(n.brief())
            self.assertEqual(other.agreed, (5, HONEST), false)

    def test_one_who_says_much_has_no_more_room_or_time(self):
        n, asked = self.notaries(), []
        with mock.patch.object(Statement, "holds", lambda s, chain_id: asked.append(s) or True):
            a, b = says("a", GENESIS, (10, HONEST)), says("b", GENESIS, (10, HONEST))
            for height in range(5, 5000, 5):
                n.add(replace(a, target=(height, HONEST)))
            self.assertLess(len(asked), 25)
            self.assertLessEqual(len(n.votes[key("a").addr]), notary_module.WAITING)
            self.assertTrue(n.add(b))  # and it does not cost the others their turn

    def test_old_votes_said_again_cost_nothing(self):
        """Whoever collects what an honest one has said, and says it again
        without end, must not use up its turns."""
        n, asked = self.notaries(), []
        old = [says("a", GENESIS, (5 * i, HONEST)) for i in range(1, 13)]
        n.take(old)
        with mock.patch.object(Statement, "holds", lambda s, chain_id: asked.append(s) or True):
            for _ in range(50):
                self.assertEqual(n.take(old, hurried=True), ([], None))
            self.assertEqual(asked, [])
            self.assertTrue(n.add(replace(old[0], target=(65, HONEST))))

    def test_one_vote_more_than_enough_is_no_news_for_ever(self):
        """A fourth vote for what three have made agreed, and too many later
        ones of the same notary to keep it. It was news each time it came, and
        honest nodes said it to each other without end."""
        n, checked = self.notaries(), []
        n.take([says(name, GENESIS, (10, HONEST)) for name in "abc"])
        for height in range(15, 60, 5):
            n.take([says(name, (10, HONEST), (height, HONEST)) for name in "ad"])
        late, real = says("d", GENESIS, (10, HONEST)), Statement.holds
        with mock.patch.object(
            Statement, "holds", lambda s, chain_id: checked.append(s) or real(s, chain_id)
        ):
            for hurried in (True, False):
                self.assertFalse(n.add(late, hurried))
                self.assertEqual(n.take([late], hurried), ([], None))
        self.assertEqual((checked, n.foul), ([], {}))
        # Whatever is news is kept, or shows that its author is false.
        rng = random.Random(1)
        with mock.patch.object(Statement, "holds", lambda s, chain_id: True):
            for _ in range(60):
                n, cast = self.notaries(), []
                for _ in range(150):
                    source = 5 * rng.randrange(12)
                    vote = replace(
                        says(rng.choice("abcd"), GENESIS, (5, HONEST)),
                        source=(source, HONEST),
                        target=(
                            source + 5 * rng.randrange(1, 4),
                            rng.choice((HONEST, HONEST, THIEF)),
                        ),
                    )
                    foul = len(n.foul)
                    cast.append(vote)
                    if n.add(vote, hurried=False):
                        self.assertTrue(
                            vote in n.all()
                            or vote in n.carrying[vote.who].values()
                            or len(n.foul) > foul,
                            vote.link,
                        )
                        self.assertFalse(n.add(vote, hurried=False))
                # However often all of it is said again, in whatever order, it comes to an end.
                said, news = list(cast), []
                for _ in range(4):
                    rng.shuffle(said)
                    news.append(sum(n.add(v, hurried=False) for v in said))
                self.assertEqual(news[-1], 0, news)

    def test_whoever_is_told_all_knows_who_is_false(self):
        """One of the two votes that prove it was among the live ones too, so
        its partner stood alone in what is told, and said nothing."""
        block = lambda h: (h, bytes([h % 251]) * 32)
        pair = [says("a", block(10), block(15)), says("a", block(5), (5 * 2**40, HONEST))]
        self.told(pair, block)
        self.told(pair[::-1], block)
        # Whatever two votes prove it, it is the same, and nobody asks again for ever.
        a, b = self.notaries(), self.notaries()
        a.take(pair)
        b.take([says("a", block(20), block(25)), says("a", block(15), block(30))])
        self.assertEqual(a.digest(), b.digest())
        self.assertNotEqual(a.digest(), self.notaries().digest())

    def told(self, pair, block):
        a = self.notaries()
        a.take(pair)
        self.assertEqual(list(a.foul), [key("a").addr])
        for s in (20, 40, 60):
            a.take(
                [says(x, block(s), block(s + 5)) for x in "bcd"]
                + [says(x, block(s + 5), block(s + 20)) for x in "bc"]
            )
            for told in (a.all(), a.brief()):
                for hurried in (True, False):
                    b = self.notaries()
                    b.take(told, hurried)
                    self.assertEqual(
                        (list(b.foul), b.signed, b.agreed), (list(a.foul), a.signed, a.agreed)
                    )
                    self.assertEqual(b.digest(), a.digest())

    def test_the_highest_vote_of_each_is_told_first(self):
        n, block = self.notaries(), lambda h: (h, HONEST)
        n.take([says(x, block(10), block(15)) for x in "abc"])
        n.take(
            [
                says(x, block(15), block(20 + 5 * i))
                for i in range(1, 8)
                for x in "abcd"[: 2 if i > 1 else 4]
            ]
        )
        size = len(says("a", block(10), block(15)).sig) + 200
        with mock.patch.object(notary_module, "MOST_AT_ONCE", 10 * size):
            told = n.brief()
        self.assertEqual((len(told), len(n.all()) > 15), (10, True))
        for who, votes in n.votes.items():
            self.assertIn(max(votes.values(), key=lambda v: v.target), told)
        self.assertEqual(len(n.all()), len(set(n.all())))

    # ---- questions and answers -------------------------------------------

    def test_only_an_answer_of_a_notary_to_this_question_counts(self):
        roll, vote = Roll(self.notaries()), says("a", GENESIS, (25, HONEST))
        ask = word("a", "a", 7)
        self.assertEqual(roll.take([word("b", "a", 7)]), ([], None))  # (no question yet)
        good = word("b", "a", 7, agreed=5, vote=vote)
        self.assertEqual(Word.decode(good.encode()), good)
        self.assertEqual(roll.take([good, ask]), ([ask, good], None))  # (in whatever order)
        self.assertEqual(roll.take([good, ask]), ([], None))
        for other in (
            word("c", "a", 7, nonce=b"other"),
            word("c", "a", 6),
            word("e", "a", 7),
            word("c", "e", 7),
            word("c", "a", 7, names="abc"),
            word("b", "a", 7),
            word("a", "a", 7, nonce=b"other"),
            word("a", "a", 6),
            word("d", "d", 1, agreed=5),
        ):
            self.assertEqual(roll.take([other]), ([], None))
        for bad in (
            replace(word("c", "a", 7), sig=good.sig),
            replace(word("c", "a", 7), agreed=10),
            word("c", "a", 7, chain_id=b"x" * 32),
            word("c", "a", 7, vote=says("b", GENESIS, (25, HONEST))),
            word("c", "a", 7, vote=replace(vote, target=(30, HONEST))),
            replace(word("d", "d", 1), sig=ask.sig),
        ):
            news, wrong = roll.take([bad])
            self.assertEqual(news, [])
            self.assertIsInstance(wrong, Invalid)
        self.assertEqual(roll.all(), [ask, good])

    def test_a_later_question_takes_the_place_of_the_earlier(self):
        roll = Roll(self.notaries())
        first, second = word("a", "a", 7), word("a", "a", 8, nonce=b"m")
        roll.take([first, word("b", "a", 7), word("b", "b", 3), word("a", "b", 3)])
        self.assertEqual(roll.take([second]), ([], None))  # (nobody asks as often as they like)
        self.assertTrue(roll.add(second, hurried=False))
        self.assertEqual(
            {(w.who, w.to) for w in roll.all()},
            {(key(x).addr, key(y).addr) for x, y in ("aa", "bb", "ab")},
        )
        with mock.patch.object(notary_module, "ASK_PAUSE", 0):
            self.assertEqual(roll.take([word("a", "a", 9, nonce=b"k")])[1], None)
        self.assertEqual(roll.asked[key("a").addr].count, 9)

    def test_no_more_than_one_message_can_carry(self):
        roll = Roll(self.notaries())
        words = [word("a", "a", 7), word("b", "a", 7), word("c", "a", 7)]
        roll.take(words)
        with mock.patch.object(notary_module, "MOST_AT_ONCE", 2 * len(words[0].sig) + 1000):
            self.assertEqual(roll.but(set()), words[:2])
            self.assertEqual(roll.but({w.id for w in words[:2]}), words[2:])

    def test_far_ahead_hides_nothing(self):
        """Eight votes for blocks that nobody ever sees, and then two for one height."""
        n = self.notaries()
        n.take([says("a", GENESIS, (2**62 - 2**62 % 5 + 5 * i, HONEST)) for i in range(8)])
        self.assertEqual(n.foul, {})
        # (that one alone lies within the others)
        n.take([says("a", (5, HONEST), (10, HONEST))], hurried=True)
        self.assertEqual(list(n.foul), [key("a").addr])

    def test_the_vote_that_makes_enough_needs_no_turn(self):
        n = self.notaries()
        n.take([says(name, GENESIS, (5, HONEST)) for name in "bc"])
        with mock.patch.object(Statement, "holds", lambda s, chain_id: True):
            for i in range(200):
                n.add(replace(says("a", GENESIS, (5, HONEST)), target=(1000 + 5 * i, THIEF)))
            self.assertIsNone(n.agreed)
            self.assertTrue(n.add(says("a", GENESIS, (5, HONEST))))
        self.assertEqual(n.agreed, (5, HONEST))


class NodeTests(unittest.TestCase):
    """A node that goes by four notaries, three of them needed."""

    def setUp(self):
        fresh_wallet()
        Steady.now = 1_000_000

    def node(self, chain=None, folder=None, names="abcd", needed=None, **more) -> Node:
        n = Node(
            more.pop("params", PARAMS),
            folder,
            clock=Steady(),
            notaries=Notaries(PARAMS.chain_id, addresses(names), needed) if names else None,
            **more,
        )
        self.addCleanup(n.stop)
        for h in chain.main[1:] if chain else ():
            n.chain.add_block(chain.blocks[h])
        return n

    def chains(self, long: int = 30, rival: int = 60) -> tuple:
        """The real chain and a rival, the same for ten blocks. The rival has more work."""
        real = build(PARAMS, 10, HONEST)
        false = Chain(PARAMS, Steady())
        for h in real.main[1:]:
            false.add_block(real.blocks[h])
        at = Steady.now
        build(PARAMS, long - 10, HONEST, chain=real)
        Steady.now = at
        build(PARAMS, rival - 10, THIEF, seconds=1, chain=false)
        Steady.now = 1_000_000 + 10 * long + 100
        assert false.total_work > real.total_work
        return real, false

    def settle(self, n, chain, height, names="abc") -> None:
        n.hear(self.votes(chain, height, height + EVERY, names))

    def votes(self, chain, source, target, names="abc") -> list:
        return [
            says(name, (source, chain.main[source]), (target, chain.main[target])) for name in names
        ]

    def feed(self, n, chain) -> None:
        for h in chain.main[1:]:
            if h not in n.chain.headers:
                n.submit_block(chain.blocks[h], earned=True)

    def test_no_work_undoes_what_they_signed(self):
        real, false = self.chains()
        for names in ("abcd", None):
            n = self.node(real, names=names)
            self.settle(n, real, 20)
            self.feed(n, false)
            self.assertEqual(n.chain.tip, real.tip if names else false.tip)
        self.assertEqual(n.handle_get("/status")[1]["settled"], 0)

    def test_what_they_agreed_on_holds_until_they_agree_on_more(self):
        """Not final yet: no work undoes it, but they may still go on elsewhere,
        on a branch that this node does not even have."""
        real, false = self.chains()
        n = self.node(real)
        n.hear(self.votes(real, 0, 20))
        self.assertEqual((n.chain.settled, n.chain.firm), (0, 20))
        n._sync_round(f"http://127.0.0.1:{self.node(false, names=None).start()}")
        for h in false.main[11:]:
            n.chain.add_block(false.blocks[h])  # (not even for a moment)
            self.assertEqual(n.chain.tip, real.tip)
        m = self.node(real)
        # (no honest one is barred from that)
        m.hear(self.votes(real, 0, 20) + self.votes(false, 0, 40))
        self.assertEqual(m.notaries.foul, {})
        self.assertEqual(m.chain.tip, real.tip)
        m._sync_round(f"http://127.0.0.1:{self.node(false, names=None).start()}")
        self.assertEqual((m.chain.tip, m.split), (false.tip, None))

    def test_what_they_have_not_signed_goes_by_work(self):
        real, false = self.chains()
        n = self.node(real)
        self.settle(n, real, 20, "ab")  # not enough
        self.settle(n, real, 5)  # and before the two part
        self.assertEqual((n.chain.settled, n.chain.firm), (5, 10))
        self.feed(n, false)
        self.assertEqual(n.chain.tip, false.tip)

    def test_a_node_on_the_false_chain_comes_back(self):
        """The rival was quicker; then the notaries speak."""
        real, false = self.chains()
        n = self.node(real)
        payment = key("payer").pay(THIEF, 5, 0)
        self.feed(n, false)
        self.assertEqual(n.chain.tip, false.tip)
        self.settle(n, real, 20)
        self.assertEqual((n.chain.tip, n.chain.settled), (real.tip, 20))
        self.assertEqual(n.chain.state().root(), n.chain.headers[real.tip].state_root)
        self.assertTrue(n.undone)  # and says that history changed
        self.assertEqual(payment.nonce, 0)

    def test_a_block_that_is_not_here_yet_is_fetched_whatever_its_work(self):
        real, false = self.chains()
        n = self.node(false)
        good = self.node(real)
        liar = self.node(false, names=None)
        self.settle(n, real, 20)
        self.assertEqual((n.chain.tip, n.chain.settled), (false.tip, 0))
        self.assertTrue(n.handle_get("/status")[1]["astray"])
        n._sync_round(f"http://127.0.0.1:{liar.start()}")
        self.assertEqual(n.chain.tip, false.tip)
        n._sync_round(f"http://127.0.0.1:{good.start()}")
        self.assertEqual((n.chain.main[:21], n.chain.settled), (real.main[:21], 20))
        self.assertFalse(n.handle_get("/status")[1]["astray"])
        n._sync_round(f"http://127.0.0.1:{good.start()}")
        self.assertEqual(n.chain.tip, real.tip)

    def test_what_they_said_goes_round(self):
        """From one to its neighbours, and to one that asks later."""
        real, _ = self.chains()
        far, late = self.node(real), self.node()
        near = self.node(real, peers=[f"http://127.0.0.1:{far.start()}"])
        self.settle(near, real, 20)
        end = time.monotonic() + 10
        while far.chain.settled != 20 and time.monotonic() < end:
            time.sleep(0.02)
        self.assertEqual(far.chain.settled, 20)
        late._sync_round(f"http://127.0.0.1:{far.start()}")
        self.assertEqual((late.chain.tip, late.chain.settled), (real.tip, 20))

    def test_it_is_remembered(self):
        real, false = self.chains()
        with tempfile.TemporaryDirectory() as folder:
            n = self.node(real, folder)
            self.settle(n, real, 20)
            n.stop()
            for damage in (False, True):
                path = os.path.join(folder, "notary.dat")
                if damage:
                    with open(path, "r+b") as f:
                        f.truncate(1000)
                n = self.node(folder=folder)
                self.assertEqual(n.chain.settled, 0 if damage else 20)
                self.assertEqual(bool(n.troubles()["notary_error"]), damage)
                if not damage:
                    self.feed(n, false)
                    self.assertEqual(n.chain.tip, real.tip)
                n.stop()
            # others are named now: what these said counts for nothing
            n = self.node(folder=folder, names="efg")
            self.assertEqual(n.chain.settled, 0)

    def test_what_was_final_stays_so_after_a_restart(self):
        """The word for a later block came before that block did. Then the
        votes on the disk say nothing of the one that was final."""
        real, false = self.chains(long=45)
        with tempfile.TemporaryDirectory() as folder:
            n = self.node(folder=folder)
            for h in real.main[1:26]:
                n.chain.add_block(real.blocks[h])
            self.settle(n, real, 20)
            self.settle(n, real, 40)
            self.feed(n, false)
            self.assertEqual((n.chain.settled, n.chain.tip), (20, real.main[25]))
            self.assertTrue(n.handle_get("/status")[1]["astray"])
            n.stop()
            n = self.node(folder=folder)
            self.assertEqual((n.chain.settled, n.chain.tip), (20, real.main[25]))
            self.feed(n, real)
            # these blocks came after the word for them
            self.assertEqual((n.chain.settled, n.chain.firm), (40, 45))
            n.stop()
            with mock.patch.object(Notaries, "take", lambda *_, **__: ([], None)):
                self.assertEqual(self.node(folder=folder).chain.settled, 40)

    def test_a_split_is_not_forgotten(self):
        real, false = self.chains()
        with tempfile.TemporaryDirectory() as folder:
            n = self.node(real, folder)
            self.settle(n, real, 20)
            self.feed(n, false)
            self.settle(n, false, 40)
            for _ in range(2):
                self.assertEqual((n.chain.tip, n.chain.settled), (real.tip, 20))
                self.assertIn("Honest ones never do that", n.troubles()["notary_error"])
                n.stop()
                n = self.node(folder=folder)

    def test_a_slow_neighbour_is_no_split(self):
        """While it takes its time to show the way to block 25, others bring
        that one, and all agree on later ones."""
        real, _ = self.chains(long=45)
        n = self.node()
        for h in real.main[1:16]:
            n.chain.add_block(real.blocks[h])
        self.settle(n, real, 20)
        way = n._wanted()
        self.assertEqual(way.goal[0], 25)

        def slowly(peer, start):
            headers = [real.headers[h] for h in real.main[start:26]]
            self.feed(n, real)
            self.settle(n, real, 40)
            return headers

        with mock.patch.object(n, "_peer_headers", slowly):
            n._learn(way, "http://127.0.0.1:9")
        self.assertIsNone(n.split)
        self.assertEqual((n.chain.settled, n.chain.tip), (40, real.tip))

    def test_no_more_of_a_rival_is_fetched(self):
        """We hold some of its branch from before."""
        real, false = self.chains()
        n = self.node(real)
        for h in false.main[11:14]:
            n.chain.add_block(false.blocks[h])
        self.settle(n, real, 20)
        n._sync_round(f"http://127.0.0.1:{self.node(false, names=None).start()}")
        self.assertNotIn(false.main[14], n.chain.headers)

    def test_a_better_branch_after_the_last_agreed_block_is_found(self):
        """Wherever the two part: whoever looks for the place steps back by
        ever more, and past the agreed block. (A node of an endurance run
        stopped there, and stayed by itself for good.)"""
        real, _ = self.chains()
        begin = Steady.now
        for at in (26, 27, 29):
            better = Chain(PARAMS, Steady())
            for h in real.main[1 : at + 1]:
                better.add_block(real.blocks[h])
            build(PARAMS, 25, THIEF, seconds=1, chain=better)
            n = self.node(real)
            self.settle(n, real, 20)
            n._sync_round(f"http://127.0.0.1:{self.node(better, names=None).start()}")
            self.assertEqual(n.chain.tip, better.tip, at)
            Steady.now = begin

    def test_a_node_far_behind_gets_there_while_they_go_on(self):
        """A round brings only so many blocks. Meanwhile they agree on later
        ones: the way that was begun is of the past, and all that was learnt
        of it counts."""
        real = build(PARAMS, 120, HONEST)
        Steady.now += 100
        good, late = self.node(real), self.node()
        url, get, asked = f"http://127.0.0.1:{good.start()}", good.handle_get, []
        good.handle_get = lambda path: (asked.append(path), get(path))[1]
        with (
            mock.patch.object(node_module, "SYNC_MAX_BLOCKS", 20),
            mock.patch.object(node_module, "MAX_HEADERS_PER_REPLY", 30),
        ):
            for i in range(8):
                self.settle(good, real, 60 + 5 * i)
                late._rests.clear()
                late._heard_all.clear()
                late._sync_round(url)
                self.assertGreaterEqual(late.chain.height, min(120, 20 * (i + 1)))
                # (once a goal is reached, the way to the next one is new)
                if late.chain.height < 60:
                    self.assertEqual((late._way.goal[0], late._way.low), (60 + 5 * i + 5, 1))
        self.assertEqual(late.chain.tip, real.tip)

    def test_a_way_goes_on_from_another(self):
        real, false = self.chains(60, 60)

        def named(chain, height):
            return height, chain.main[height]

        def learn(way, chain, low, high):
            way.add([chain.headers[h] for h in chain.main[low : high + 1]])

        for below, met in ((named(real, 30), True), (named(false, 30), False)):
            old = Way(below)
            learn(old, real if met else false, 5, 30)
            self.assertEqual(old.low, 5)
            between = Way(named(false, 40), old)  # (one that leads nowhere does not hide the first)
            learn(between, false, 38, 40)
            way = Way(named(real, 50), between)
            learn(way, real, 40, 50)
            self.assertEqual(way.low, 40)
            learn(way, real, 25, 39)
            self.assertEqual(way.low, 5 if met else 25)
            self.assertEqual(way.next, real.main[way.low - 1])
            self.assertEqual([way.at(h) for h in range(way.low, 51)], real.main[way.low : 51])
        # The later one stands right after the earlier: nothing is asked again.
        way = Way(named(real, 31), old := Way(named(real, 30)))
        learn(old, real, 1, 30)
        learn(way, real, 31, 31)
        self.assertEqual((way.low, way.next), (1, real.main[0]))
        self.assertEqual([way.at(h) for h in range(1, 32)], real.main[1:32])

    def test_silence_is_told(self):
        real, false = self.chains(rival=70)
        n = self.node(false)
        self.assertIn("nothing is final yet: 3 of your 4", n.troubles()["notary_error"])
        self.settle(n, false, 20)
        self.assertIsNone(n.troubles()["notary_error"])

    def test_votes_push_no_block_out(self):
        box = net.Outbox("http://127.0.0.1:9")
        box._running = True  # (nobody sends anything)
        box.put("/block", {})
        for _ in range(50):
            box.put("/notary", {})
        self.assertEqual(box._take()[0], "/block")
        self.assertLess(box.waiting(), 10)

    def test_both_learn_whoever_named_the_other(self):
        """One is named by the other and knows of nobody. Both get what the
        other has, by visits of the one alone."""
        real, _ = self.chains()
        named, names = self.node(real), self.node(real)
        url = f"http://127.0.0.1:{named.start()}"
        named.hear(self.votes(real, 0, 10))
        named.roll.take([word("b", "b", 1)])
        names.hear(self.votes(real, 10, 15) + self.votes(real, 15, 20, "d"))
        names.roll.take([word("a", "a", 1), word("c", "a", 1)])
        names._hear_from(url, named.handle_get("/status")[1])
        for n in (named, names):
            self.assertEqual((n.chain.settled, n.chain.firm), (10, 15))
            self.assertEqual(
                {(w.who, w.to) for w in n.roll.all()},
                {(key(x).addr, key(y).addr) for x, y in ("aa", "bb", "ca")},
            )
        self.assertEqual(
            {(s.who, s.link) for s in named.notaries.all()},
            {(s.who, s.link) for s in names.notaries.all()},
        )
        with mock.patch.object(node_module, "http_json", side_effect=AssertionError):
            names._hear_from(url, named.handle_get("/status")[1])  # (nothing is left to say)
            # Nor is there with one that goes by others, or by nobody.
            for names_ in ("bcde", None):
                names._hear_from(url, self.node(real, names=names_).handle_get("/status")[1])

    def test_what_strangers_say_of_questions(self):
        n, m = self.node(), self.node(names=None)
        ask = word("a", "a", 1)
        self.assertEqual(
            n.handle_post("/words", {"words": [ask.encode().hex()], "have": None}, "192.0.2.1"),
            (200, {"news": 1}),
        )
        self.assertEqual(
            n.handle_post("/words", {"words": [], "have": [ask.id, "x"]}, "192.0.2.1"),
            (200, {"words": [], "lacks": ["x"]}),
        )
        self.assertEqual(
            n.handle_post("/words", {"words": [], "have": []}, "192.0.2.1")[1]["words"],
            [ask.encode().hex()],
        )
        self.assertEqual(
            m.handle_post("/words", {"words": [ask.encode().hex()], "have": []}, "192.0.2.1"),
            (200, {"words": [], "lacks": []}),
        )
        self.assertEqual(
            m.handle_post("/words", {"words": [ask.encode().hex()], "have": None}, "192.0.2.1"),
            (200, {"news": 0}),
        )
        for bad in (
            {},
            {"words": []},
            {"words": 1, "have": None},
            {"words": ["zz"], "have": None},
            {"words": [], "have": [1]},
            {"words": [], "have": ["x"] * (MOST_WORDS + 1)},
            {"words": [], "have": "x"},
            {"words": ["00"], "have": []},
            {
                "words": [replace(ask, sig=bytes(len(ask.sig)), count=2).encode().hex()],
                "have": None,
            },
        ):
            with mock.patch.object(notary_module, "ASK_PAUSE", 0):
                try:
                    status = n.handle_post("/words", bad, "192.0.2.1")[0]
                except (KeyError, TypeError, ValueError):  # (answered with a 400: see net.py)
                    status = 400
                self.assertGreaterEqual(status, 400, bad)
        self.assertEqual(n.roll.all(), [ask])

    def test_a_check_without_an_answer_loses_nothing(self):
        real, _ = self.chains()
        with tempfile.TemporaryDirectory() as folder:
            n = self.node(real, folder)
            n.hear(self.votes(real, 20, 25))
            n.stop()
            with mock.patch.object(Statement, "holds", side_effect=sig.CannotCheck("too busy")):
                with self.assertRaisesRegex(RuntimeError, "too busy"):
                    self.node(None, folder)
            self.assertEqual(self.node(None, folder).notaries.signed, (20, real.main[20]))

    def test_an_older_state_is_never_written_last(self):
        """Two threads hear something at once."""
        real, _ = self.chains()
        with tempfile.TemporaryDirectory() as folder:
            n = self.node(real, folder)
            votes = [v for h in (5, 10, 15, 20) for v in self.votes(real, h, h + 5)]
            helpers = [threading.Thread(target=n.hear, args=([v],)) for v in votes]
            for t in helpers:
                t.start()
            for t in helpers:
                t.join()
            n.stop()
            self.assertEqual(self.node(folder=folder).chain.settled, 20)

    def test_false_statements_from_strangers(self):
        real, _ = self.chains()
        n = self.node(real)
        good, wrong = self.votes(real, 20, 25, "ab")
        wrong = replace(wrong, target=(25, THIEF))
        status, _ = n.handle_post(
            "/notary", {"statements": [good.encode().hex(), wrong.encode().hex()]}, "9.9.9.9"
        )
        self.assertEqual(status, 400)
        self.assertEqual(n.notaries.all(), [good])  # what was good before it counts
        self.assertEqual(n._strikes["9.9.9.9"][0], 1)
        for junk in (None, "x", [1], ["zz"], ["00"] * 10_000, {"a": 1}):
            with self.assertRaises(ValueError):  # (which net.py answers with 400)
                n.handle_post("/notary", {"statements": junk}, "9.9.9.9")
        self.assertEqual(
            self.node(names=None).handle_post(
                "/notary", {"statements": [good.encode().hex()]}, "9.9.9.9"
            ),
            (200, {"news": 0}),
        )

    def test_two_histories_signed(self):
        """More of them are false than can be borne. The node stays with what
        was settled first, and says so."""
        real, false = self.chains()
        for known in (True, False):  # whether it holds the other one already
            n = self.node(real)
            self.settle(n, real, 20)
            if known:
                self.feed(n, false)
            self.settle(n, false, 40)
            if not known:
                n._sync_round(f"http://127.0.0.1:{self.node(false, names=None).start()}")
            self.assertEqual((n.chain.tip, n.chain.settled), (real.tip, 20))
            self.assertIn("Honest ones never do that", n.troubles()["notary_error"])
            self.assertIsNone(n._wanted())  # nor does it go on asking for the other
            self.settle(n, real, 25)
            self.assertEqual(n.chain.settled, 20)

    def test_the_best_chain_after_the_signed_block_is_taken(self):
        real, false = self.chains()
        n = self.node(real)
        parent, others = real.main[26], []
        for _ in range(12):  # a third branch, after what they signed, heavier than the real one
            Steady.now += 1
            block = side_block(n.chain, parent, bytes([3]) * 32)
            n.chain.add_block(block)
            parent = block.hash
            others.append(parent)
        self.assertEqual(n.chain.tip, parent)
        self.feed(n, false)
        self.assertEqual(n.chain.tip, false.tip)
        self.settle(n, real, 20)
        self.assertEqual(n.chain.tip, parent)
        self.assertEqual(n.chain.main, real.main[:27] + others)

    def test_an_anchor_and_notaries_together(self):
        real, false = self.chains()
        n = self.node(params=replace(PARAMS, anchor=(15, real.main[15])))
        self.settle(n, false, 40)  # they and the anchor say different things
        for chain in (false, real, false):
            for _ in range(2):
                n._sync_round(f"http://127.0.0.1:{self.node(chain, names=None).start()}")
        self.assertEqual((n.chain.tip, n.chain.settled), (real.tip, 15))
        self.assertTrue(n.troubles()["notary_error"])
        n = self.node(params=replace(PARAMS, anchor=(15, real.main[15])))
        self.settle(n, real, 20)
        for chain in (false, real):
            for _ in range(2):
                n._sync_round(f"http://127.0.0.1:{self.node(chain, names=None).start()}")
        self.assertEqual(
            (n.chain.tip, n.chain.settled, n.troubles()["notary_error"]), (real.tip, 20, None)
        )


WALLET = cli.cli_params("wallet-test", 4, 10)


class CommandTests(unittest.TestCase):
    """The wallet, and the notary's own command, with real keys and nodes."""

    def setUp(self):
        fresh_wallet()
        now = int(time.time())
        real, false = Chain(WALLET), Chain(WALLET)
        self.grow(real, 10, HONEST, now - 400, now - 300)
        for h in real.main[1:]:
            false.add_block(real.blocks[h])
        self.real, self.false = real, false
        self.grow(real, 20, HONEST, now - 290, now)
        self.grow(false, 45, THIEF, now - 290, now)
        self.assertGreater(false.total_work, real.total_work)
        for what in (patched(cli, "CATCH_UP", 0),):
            what.start()
            self.addCleanup(what.stop)
        self.named = [
            x for name in "abcd" for x in ("--notary", cli.format_address(key(name).addr))
        ]

    def grow(self, chain, count, miner, begin, end):
        for i in range(1, count + 1):
            chain._clock = lambda at=begin + (end - begin) * i // count: at
            chain.add_block(mine(chain.build_block(miner), 0, 10**7))

    def node(self, chain, notaries=True) -> Node:
        n = Node(
            WALLET,
            notaries=(
                Notaries(WALLET.chain_id, addresses("abcd"), None, WALLET.edition_at)
                if notaries
                else None
            ),
        )
        self.addCleanup(n.stop)
        for h in chain.main[1:]:
            n.chain.add_block(chain.blocks[h])
        n.url = f"http://127.0.0.1:{n.start()}"
        return n

    def passes_on(self, n, statements) -> None:
        """It tells others of them, and does not go by them itself."""
        n.notaries = Notaries(WALLET.chain_id, addresses("abcd"), None, WALLET.edition_at)
        for s in statements:
            n.notaries.add(s)

    def said(self, chain, height, names="abc") -> list:
        """Votes that make the block of that height final."""
        return [
            says(
                name,
                (height, chain.main[height]),
                (height + 5, chain.main[height + 5]),
                WALLET.chain_id,
            )
            for name in names
        ]

    def balance(self, *nodes, named=True, who=HONEST, extra=()):
        urls = [x for n in nodes for x in ("--node", n.url)]
        return run(
            *(self.named if named else ()),
            "verify-balance",
            cli.format_address(who),
            *urls,
            *extra,
            trust=False,
        )

    def test_a_wallet_goes_by_what_they_signed(self):
        good, liar = self.node(self.real), self.node(self.false, notaries=False)
        good.hear(self.said(self.real, 25))
        out, code = self.balance(liar, named=False)  # (without them: the one with more work)
        self.assertIn("as of height 49", out)
        out, code = self.balance(good, liar)
        self.assertIsNone(code)
        self.assertIn("as of height 25 (final)", out)
        self.assertIn("enough of your notaries signed, up to block 25", out)
        self.assertNotIn("could still be undone", out)
        # It is remembered, and the liar alone gets nowhere.
        out, code = self.balance(liar, named=False)
        self.assertIn("not the one that your notaries signed", str(code))
        self.assertNotIn("balance:", out)

    def test_what_they_signed_is_kept_even_if_the_chain_is_not_shown(self):
        """A node passes on what they said, yet shows the false chain. Next
        time it says nothing of them."""
        liar = self.node(self.false, notaries=False)
        self.passes_on(liar, self.said(self.real, 25))
        for named in (True, False):
            out, code = self.balance(liar, named=named)
            self.assertIn("not the one that your notaries signed", out + str(code))
            self.assertNotIn("balance:", out)
            liar.notaries = None

    def test_a_liar_beside_it_changes_nothing(self):
        """Two nodes are asked, and the second shows less than was signed."""
        good = self.node(self.real)
        good.hear(self.said(self.real, 25))
        short = Chain(WALLET)
        for h in self.real.main[1:24]:
            short.add_block(self.real.blocks[h])
        out, _ = self.balance(good, self.node(short, notaries=False))
        self.assertIn("as of height 25 (final)", out)
        self.assertNotIn("NOT VOUCHED", out)

    def test_a_final_block_below_all_that_is_kept(self):
        """The wallet followed a false chain for long, and only then hears."""
        liar = self.node(self.false, notaries=False)
        with mock.patch.object(light, "KEEP", 20):
            self.balance(liar)
            params = replace(WALLET, notaries=wallet.notaries_of(WALLET))
            self.assertGreater(LightClient.load(params, wallet.view_path(params)).base, 25)
            self.passes_on(liar, self.said(self.real, 25))
            out, code = self.balance(liar, named=False)
            self.assertIn("not the one that your notaries signed", out + str(code))
            self.assertNotIn("(final)", out)
            # Nor is half a look at that chain gone on with, from before.
            path, half = wallet.view_path(params), LightClient(params)
            half.sync(
                lambda height: [
                    self.false.headers[h].encode() for h in self.false.main[height : height + 500]
                ]
            )
            self.assertGreater(half.base, 25)
            os.unlink(path) if os.path.exists(path) else None
            half.watch, half.watched = 0, None
            half.save_part(f"{path}.{H(b'part', liar.url.encode()).hex()[:16]}.part")
            self.assertNotIn("(final)", self.balance(liar, named=False)[0])

    def test_what_they_signed_is_known_whatever_else_is_named(self):
        good, liar = self.node(self.real), self.node(self.false, notaries=False)
        good.hear(self.said(self.real, 25))
        self.balance(good)
        out, code = run(
            "--anchor",
            f"5:{self.real.main[5].hex()}",
            "verify-balance",
            cli.format_address(HONEST),
            "--node",
            liar.url,
            trust=False,
        )
        self.assertIn("not the one that your notaries signed", out + str(code))

    def test_two_commands_at_once_lose_nothing(self):
        """The slower one heard less."""
        params, said = replace(WALLET, notaries=(tuple(addresses("abcd")), 3)), []
        slow, quick = (
            Notaries(WALLET.chain_id, *params.notaries, WALLET.edition_at) for _ in range(2)
        )
        path = wallet._said_path(params, slow)
        for signers, height in ((quick, 25), (slow, 15)):
            signers.take(self.said(self.real, height))
            signers.before = signers.signed
            wallet._keep_said(signers, path, said.append)
        votes, had = wallet._read_said(path, WALLET.edition_at)
        self.assertEqual((had, slow.signed), ((25, self.real.main[25]), (25, self.real.main[25])))
        with mock.patch.object(
            files, "replace", side_effect=OSError(28, "No space left on device")
        ):
            wallet._keep_said(quick, path, said.append)
        self.assertEqual(len(said), 1)
        self.assertIn("cannot be kept", said[0])

    def test_mined_after_what_they_signed(self):
        """A payment that this wallet cannot see mined yet is not called lost."""
        alice = key("alice")
        n = self.node(self.real)
        self.grow_node(n, 10, alice.addr)
        n.hear(self.said(n.chain, 35))
        send = (*self.named, "send", alice.file, cli.format_address(THIEF), 100000, "--node", n.url)
        run(*send, trust=False)
        self.assertTrue(
            n.submit_block(mine(n.chain.build_block(THIEF, n.pool.payments()), 0, 10**7))
        )
        self.assertEqual(n.pool.payments(), [])
        out, code = run(*send, trust=False)
        self.assertIn("may well be mined already, in a block after 35", str(code))

    def test_two_histories_signed_stop_the_wallet(self):
        good, liar = self.node(self.real), self.node(self.false, notaries=False)
        good.hear(self.said(self.real, 20))
        self.assertIn("(final)", self.balance(good)[0])
        self.passes_on(liar, self.said(self.false, 40, "bcd"))
        for _ in range(2):
            out, code = self.balance(liar, named=False)
            self.assertIn("STOPPED", str(code))

    def test_final_only_in_the_chain_that_has_it(self):
        for chain, final in ((self.real, 25), (self.false, 0)):
            c = LightClient(replace(WALLET, signed=(25, self.real.main[25])))
            c._set([chain.headers[h] for h in chain.main], 0)
            self.assertEqual(
                (c.final, c.confirmed(3).height), (final, max(final, chain.height - 3))
            )

    def test_each_set_of_notaries_has_its_own_view(self):
        who = tuple(addresses("abc"))
        paths = [
            wallet.view_path(replace(WALLET, notaries=n))
            for n in (None, (who, 2), (who, 3), (who[:2], 2), (who[::-1], 2))
        ]
        self.assertEqual(len(set(paths)), 4)
        self.assertEqual(paths[1], paths[4])  # (whatever the order they are named in)

    def test_a_node_that_knows_it_is_wrong_vouches_for_nothing(self):
        """The wallet names nobody, but its own node does."""
        n = self.node(self.false)
        ask = ("verify-balance", cli.format_address(THIEF), "--trust-node", n.url)
        self.assertNotIn("NOT VOUCHED", run(*ask, trust=False)[0])
        n.hear(self.said(self.real, 25))
        out, code = run(*ask, trust=False)
        self.assertIn("NOT VOUCHED FOR", out)

    def test_a_node_that_is_a_moment_behind_is_waited_for(self):
        """The notaries agreed on a block that the user's own node has not
        fetched yet. The command stopped at once, and worked a second later."""
        behind = Chain(WALLET)
        for h in self.real.main[1:21]:
            behind.add_block(self.real.blocks[h])
        ask = (*self.named, "verify-balance", cli.format_address(HONEST), "--trust-node")
        final = self.said(self.real, 25)
        agreed = [
            says(name, (0, self.real.main[0]), (25, self.real.main[25]), WALLET.chain_id)
            for name in "abc"
        ]
        for catches_up, votes in ((True, agreed), (False, agreed), (True, final), (False, final)):
            fresh_wallet()
            n, slept = self.node(behind), []
            n.hear(votes)

            def then(seconds):
                if threading.current_thread() is not threading.main_thread():
                    return real_sleep(seconds)  # (a thread of the node)
                slept.append(seconds)
                if catches_up:
                    for h in self.real.main[21:]:
                        n.submit_block(self.real.blocks[h], relay=False)
                real_sleep(0.05)

            with patched(cli, "CATCH_UP", 3), mock.patch.object(cli.time, "sleep", then):
                out, _ = run(*ask, n.url, trust=False)
            self.assertEqual(out.count("waiting a few seconds"), 1)
            said = [
                line
                for line in out.split("\n")
                if line.startswith(("NOTE: " + wallet.UNSURE, "NOTE: the chain shown has"))
            ]
            self.assertEqual(bool(said), not catches_up, out)
            self.assertEqual(len(said), len(set(said)))
            self.assertEqual("NOT VOUCHED" in out, not catches_up)
            self.assertEqual(slept, [1] * (1 if catches_up else 3))

    def test_a_final_payment_is_not_waited_for_any_longer(self):
        n, alice = self.node(self.real), key("alice")
        for _ in range(3):
            n.submit_block(mine(n.chain.build_block(alice.addr), 0, 10**7))

        def soon():
            while not n.pool.payments():
                time.sleep(0.05)
            while n.chain.height < 40:
                n.submit_block(mine(n.chain.build_block(THIEF, n.pool.payments()), 0, 10**7))
            n.hear(self.said(n.chain, 35))

        helper = threading.Thread(target=soon)
        helper.start()
        self.addCleanup(helper.join)
        out, code = run(
            *self.named,
            "send",
            alice.file,
            cli.format_address(THIEF),
            100000,
            "--trust-node",
            n.url,
            "--wait",
            40,
            "--wait-confirmations",
            500,
            trust=False,
        )
        self.assertIn("it is final", out + str(code))

    def test_naming_them(self):
        a, b = (cli.format_address(key(n).addr) for n in "ab")
        good = self.node(self.real)
        ask = ("balance", cli.format_address(HONEST), "--node", good.url)
        self.assertIn(
            "half", run("--notary", a, "--notary", b, "--notaries-needed", 1, *ask)[1] or ""
        )
        self.assertIsNone(wallet.notaries_of(WALLET))
        out, code = run("--notary", a, "--notary", b, *ask)
        self.assertIn("2 of these 2", out)
        self.assertEqual(wallet.notaries_of(WALLET), (tuple(sorted(addresses("ab"))), 2))
        self.assertNotIn("from now on", run("--notary", b, "--notary", a, *ask)[0])
        self.assertIn("--notary none before the first", run("--notary", a, *ask)[1])
        self.assertIn("--notary", run("--notaries-needed", 2, *ask)[1])
        self.assertEqual(wallet.notaries_of(WALLET)[1], 2)
        run("--notary", "none", *ask)
        self.assertIsNone(wallet.notaries_of(WALLET))
        with open(os.path.join(wallet.home(), "notaries.json"), "w") as f:
            f.write("{")
        self.assertIn("cannot be read", run(*ask)[1])

    def sign(self, name, n, *extra, first=True, named=None, alone=True):
        return run(
            *(self.named if named is None else named),
            "notary",
            key(name).file,
            "--depth",
            3,
            "--time",
            1,
            "--trust-node",
            n.url,
            *(["--first-time"] if first else []),
            *(["--alone"] if alone else []),
            *extra,
            trust=False,
        )

    def record(self, name) -> str:
        path = key(name).file + ".notary"
        self.addCleanup(lambda: os.path.exists(path) and os.unlink(path))
        return path

    def test_three_notaries_settle_a_block(self):
        n = self.node(self.real)
        for name in "abc":
            self.record(name)
            self.assertEqual(n.chain.firm, 0)
            self.assertIn("signed block 25", self.sign(name, n)[0])
        self.assertEqual((n.chain.settled, n.chain.firm), (0, 25))
        self.grow_node(n, 5, HONEST)
        for name in "bca":
            self.assertEqual(n.chain.settled, 0)
            self.assertIn("signed block 30", self.sign(name, n, first=False)[0])
        self.assertEqual((n.chain.settled, n.chain.firm), (25, 30))

    def test_a_notary_that_voted_on_one_side_goes_on_with_the_other(self):
        """It has voted from 25 to 30 on one branch, and never does so again on
        the other. Once enough agreed there on a higher block, it goes on."""
        n, m = self.node(self.real), self.node(self.false)
        self.record("a")
        self.assertIn("signed block 25", self.sign("a", n)[0])
        n.stop()
        other = "--forget-node", n.url
        # (from the first block of all, so nothing is spanned)
        self.assertIn("signed block 50", self.sign("a", m, *other, first=False)[0])
        self.assertEqual(m.notaries.foul, {})
        self.assertIsNone(m.notaries.agreed)
        m.hear(
            [
                says(name, (0, self.false.main[0]), (55, self.false.main[55]), WALLET.chain_id)
                for name in "bcd"
            ]
        )
        # (nothing is 3 deep after 55 yet)
        self.assertNotIn("signed block", self.sign("a", m, first=False)[0])
        self.grow_node(m, 10)
        self.assertIn("from block 55 on", self.sign("a", m, first=False)[0])

    def test_a_notary_whose_node_lags_or_errs_stays_silent(self):
        m = self.node(self.false)
        self.record("a")
        self.passes_on(m, self.said(self.real, 25))  # it shows another chain than was agreed on
        out, _ = self.sign("a", m)
        self.assertIn("cannot sign now", out)
        self.assertNotIn("signed block", out)
        fresh_wallet()
        # this key voted from 40 on, and nobody knows more of it
        with open(key("a").file + ".notary", "w") as f:
            json.dump(
                {
                    f"{WALLET.chain_id.hex()}.{circle_of(addresses('abcd'), 3).hex()}": {
                        "votes": [[4, [40, "00" * 32], [45, "00" * 32]]]
                    }
                },
                f,
            )
        out, _ = self.sign("a", self.node(self.false), first=False)
        self.assertIn("has voted from block 40 on", out)
        self.assertNotIn("signed block", out)

    def test_a_notary_finds_the_last_agreed_block_however_old(self):
        """They were silent for longer than headers are kept here. A node that
        shows another history must not get it to vote from a block that is not in it."""
        votes = [
            says(name, (0, self.real.main[0]), (15, self.real.main[15]), WALLET.chain_id)
            for name in "bcd"
        ]
        with mock.patch.object(light, "KEEP", 12):
            for chain, may in ((self.real, True), (self.false, False)):
                fresh_wallet()
                path = self.record("a")
                n = self.node(chain)
                n.notaries.take(votes)
                # (a node that says all is well)
                n._settle, n._lacking_signed = (lambda: []), (lambda: None)
                out, _ = self.sign("a", n)
                self.assertEqual("from block 15 on" in out, may, out)
                self.assertEqual("signed block" in out, may)
                if os.path.exists(path):
                    os.unlink(path)

    def grow_node(self, n, count, miner=THIEF):
        for _ in range(count):
            self.assertTrue(n.submit_block(mine(n.chain.build_block(miner, []), 0, 10**7)))

    def test_the_record_comes_first(self):
        """No record, a damaged one, an old copy, one that cannot be written."""
        n, path = self.node(self.real), self.record("a")
        name = f"{WALLET.chain_id.hex()}.{circle_of(addresses('abcd'), 3).hex()}"
        self.assertIn("--first-time", self.sign("a", n, first=False)[1])
        with open(path, "w") as f:
            f.write("{nonsense")
        self.assertIn("cannot be read", self.sign("a", n)[1])
        x = "00" * 32
        for wrong in (
            {},
            [],
            {"votes": []},
            {"votes": None},
            *(
                {"votes": [vote]}
                for vote in (
                    [3, [0, x], [5, "00"]],
                    [3, [5, x], [5, x]],
                    [3, [0, x]],
                    [3, [0, x], None],
                    ["3", [0, x], [5, x]],
                    [3, [0, x], ["5", x]],
                )
            ),
        ):
            with open(path, "w") as f:
                json.dump({name: wrong}, f)
            self.assertIn("makes no sense", str(self.sign("a", n, first=False)[1]), wrong)
        self.assertIn("has a record already", self.sign("a", n)[1])
        os.unlink(path)
        with mock.patch.object(
            files, "replace", side_effect=OSError(28, "No space left on device")
        ):
            self.sign("a", n)
        self.assertEqual(n.notaries.all(), [])
        # The record is lost, but the node still has what this key said.
        n.hear(self.said(self.real, 20, "a"))
        out, _ = self.sign("a", n)
        self.assertIn("the record here did not have it", out)
        self.assertEqual(json.load(open(path))[name]["votes"][-1][2][0], 25)

    def test_only_its_own_node_and_only_once(self):
        n = self.node(self.real)
        self.record("a")
        self.assertIn(
            "--trust-node",
            run(*self.named, "notary", key("a").file, "--node", n.url, "--first-time", trust=False)[
                1
            ],
        )
        wallet.remember_notaries(WALLET, None)
        self.assertIn("name them all here", self.sign("a", n, named=())[1])
        wallet.remember_notaries(WALLET, (tuple(addresses("bcd")), 3))
        self.assertIn("name them all here", self.sign("a", n, named=())[1])
        wallet.remember_notaries(WALLET, None)
        fresh_wallet()
        # Its own node is away, and somebody else's shows a chain.
        out, _ = run(
            *self.named,
            "notary",
            key("a").file,
            "--depth",
            3,
            "--time",
            1,
            "--first-time",
            "--trust-node",
            "http://127.0.0.1:9",
            "--node",
            self.node(self.false).url,
            trust=False,
        )
        self.assertIn("your own node does not answer", out)
        self.assertNotIn("signed block", out)
        lock = os.open(key("a").file + ".notary.lock", os.O_RDWR | os.O_CREAT)
        self.addCleanup(os.close, lock)
        fcntl.flock(lock, fcntl.LOCK_EX)
        self.assertIn("in another window", self.sign("a", n)[1])
        self.assertEqual(n.notaries.all(), [])

    # ---- living with them ------------------------------------------------

    def test_it_does_not_end_over_a_passing_fault(self):
        n = self.node(self.real)
        self.record("a")
        real, left = sig.sign, [
            subprocess.TimeoutExpired("openssl", 1),
            sig.SignatureError("no OpenSSL"),
            KeyError("x"),
        ]

        def sign(*args, **more):
            if left:
                raise left.pop()
            return real(*args, **more)

        with (
            mock.patch.object(sig, "sign", sign),
            mock.patch.object(cli.time, "sleep", lambda s: real_sleep(0.05)),
        ):
            out, code = self.sign("a", n, "--time", 3)
        self.assertIsNone(code, out)
        for name in ("TimeoutExpired", "SignatureError", "KeyError"):
            self.assertIn(f"cannot sign now ({name})", out)
        self.assertEqual([s.target[0] for s in n.notaries.all()], [25])

    # ---- the second review -----------------------------------------------

    def answers(self, n, names, agreed=0, vote=None, first=None) -> None:
        """Whoever asks at that node is answered by those notaries."""
        hear = n.hear_words

        def answer(words, source=None):
            news = hear(words, source)
            for w in words:
                if w.asks and n.roll.asked.get(w.who) == w:
                    for name in names:
                        a = Word(
                            key(name).suite,
                            key(name).pub,
                            w.circle,
                            w.to,
                            w.count,
                            w.nonce,
                            agreed,
                            vote.encode() if vote else b"",
                        )
                        hear(
                            [replace(a, sig=sig.sign(key(name).file, a.message(WALLET.chain_id)))],
                            source,
                        )
            return news

        n.hear_words = answer

    def test_all_put_back_from_a_copy(self):
        """The record, the wallet and the node's folder of one moment. Only
        other notaries know what this key has signed since."""
        self.record("a")
        # (it starts four times here within seconds)
        pause = mock.patch.object(notary_module, "ASK_PAUSE", 0.0)
        pause.start()
        self.addCleanup(pause.stop)
        real = self.real
        # (after the copy was made)
        cast = says("a", (15, real.main[15]), (25, real.main[25]), WALLET.chain_id)
        n, judge = self.node(real), self.node(real)
        n.hear(self.said(real, 5))
        judge.hear([*self.said(real, 5), *self.said(real, 10), cast])
        out, _ = self.sign("a", n, alone=False)
        self.assertIn("0 of the 2 needed have answered. Not yet: ", out)
        self.assertIn(cli.format_address(key("b").addr), out)
        # A neighbour that has the same, for it has all of it from here, says nothing. Nor does one
        # of two who are needed.
        new = self.node(real)
        for _ in range(2):
            new._hear_from(n.url, n.handle_get("/status")[1])
            n._hear_from(new.url, new.handle_get("/status")[1])
        self.assertEqual(new._digest(), n._digest())
        self.answers(n, "b", 15, cast)
        out, _ = self.sign("a", n, "--time", 6, first=False, alone=False)
        self.assertEqual(len(n.roll.answers), 1)
        # (that one knows of a later agreed block than is known here)
        self.assertIn("0 of the 2 needed", out)
        self.assertNotIn("1 of the 2 needed", out)
        n.hear(self.said(real, 10))
        out, _ = self.sign("a", n, "--time", 12, first=False, alone=False)
        self.assertIn("1 of the 2 needed", out)
        self.assertIn("this key signed block 25, as another notary shows", out)
        self.assertFalse(any(s.who == key("a").addr and s.target[0] > 15 for s in n.notaries.all()))
        # With enough of them it goes on, after what it did sign.
        self.answers(n, "c", 15)
        self.grow_node(n, 5)
        out, _ = self.sign("a", n, "--time", 14, first=False, alone=False)
        self.assertIn("signed block 30", out)
        judge.hear(n.notaries.all())
        self.assertEqual(judge.notaries.foul, {})
        self.assertIn(
            (15, 30),
            {(s.source[0], s.target[0]) for s in judge.notaries.all() if s.who == key("a").addr},
        )

    def test_a_record_that_was_put_back_needs_an_answer_of_all(self):
        """Two of three answer, and neither knows of a vote that made nothing
        final: only the third does. So they are enough only for a record that
        is the last one for certain."""
        real, path = self.real, self.record("a")
        pause = mock.patch.object(notary_module, "ASK_PAUSE", 0.0)
        pause.start()
        self.addCleanup(pause.stop)
        self.addCleanup(lambda: os.path.exists(path + ".mark") and os.unlink(path + ".mark"))
        n = self.node(real)
        n.hear(self.said(real, 5))
        self.assertIn("signed block 25", self.sign("a", n)[0])
        copy_ = os.path.join(wallet.home(), "copy")
        shutil.copy2(path, copy_)
        self.grow_node(n, 5)
        self.answers(n, "bc", 10)
        out, _ = self.sign("a", n, "--time", 10, first=False, alone=False)  # (an ordinary restart)
        self.assertIn("signed block 30", out)
        for how in (
            lambda: shutil.copyfile(copy_, path),
            lambda: os.replace(shutil.copy2(copy_, copy_ + "2"), path),
        ):
            how()
            self.grow_node(n, 5)
            for _ in range(2):  # (the doubt outlasts a restart, though it writes there)
                out, _ = self.sign("a", n, "--time", 5, first=False, alone=False)
                self.assertIn("is not the file that was written here last", out)
                self.assertIn(cli.format_address(key("d").addr), out[out.index("Not yet") :])
                self.assertNotIn(cli.format_address(key("c").addr), out[out.rindex("Not yet") :])
                self.assertNotRegex(out, r":\d\d signed block")
        self.answers(n, "d", 10)
        out, _ = self.sign("a", n, "--time", 12, first=False, alone=False)
        self.assertRegex(out, r":\d\d signed block")
        with open(path) as f:
            self.assertNotIn("doubt", json.load(f))
        shutil.copy2(path, copy_)  # (the same to the last byte and the same date)
        os.replace(copy_, path)
        self.assertIn(
            "is not the file that was written here last",
            self.sign("a", self.node(real), "--forget-node", n.url, first=False, alone=False)[0],
        )
        self.assertEqual(n.notaries.foul, {})

    def test_it_names_its_own_node_if_that_is_the_cause(self):
        n = self.node(self.real, notaries=False)
        self.record("a")
        self.assertIn(
            "your own node does not go by these notaries", self.sign("a", n, alone=False)[0]
        )

    def test_an_old_question_of_its_own_is_no_other_program(self):
        n = self.node(self.real)
        path = self.record("a")
        old = word("a", "a", 2**62, nonce=b"old", chain_id=WALLET.chain_id)
        self.sign("a", n)
        with open(path) as f:
            kept = json.load(f)
        self.assertEqual(len(kept["asked"]), 1)
        with open(path, "w") as f:
            json.dump({**kept, "asked": [old.nonce.hex(), *kept["asked"]]}, f)
        seen = []

        def then(s):
            if threading.current_thread() is threading.main_thread():
                seen.append(s)
                if len(seen) == 1:
                    n.roll.add(old, hurried=False)
            real_sleep(0.05)

        self.grow_node(n, 5)
        with mock.patch.object(cli.time, "sleep", then):
            out, _ = self.sign("a", n, "--time", 6, first=False)
        self.assertEqual(n.roll.asked[key("a").addr], old)
        self.assertNotIn("another place", out)

    def test_it_answers_and_gives_way_to_a_later_start(self):
        n = self.node(self.real)
        for name in "ab":
            self.record(name)
        n.hear(self.said(self.real, 20))
        vote = says("b", (25, self.real.main[25]), (30, self.real.main[30]), WALLET.chain_id)
        n.hear([vote])
        n.hear_words([word("b", "b", 5, chain_id=WALLET.chain_id)])
        self.sign("a", n, alone=False)  # (it answers though it may not sign yet)
        (answer,) = (w for w in n.roll.all() if not w.asks)
        self.assertEqual((answer.who, answer.to, answer.agreed), (key("a").addr, key("b").addr, 25))
        self.assertEqual(Statement.decode(answer.vote), vote)
        # The same key is started once more, somewhere else, while this one runs.
        later = word("a", "a", 2**62, chain_id=WALLET.chain_id)
        seen = []

        def then(s):
            # (The node's own threads sleep too. Were it told by one of them before the command has
            # asked, the command would be the later start of the two.)
            if threading.current_thread() is threading.main_thread():
                seen.append(s)
                if len(seen) == 1:
                    n.roll.add(later, hurried=False)
            real_sleep(0.05)

        self.grow_node(n, 5)
        with mock.patch.object(cli.time, "sleep", then):
            out, _ = self.sign("a", n, "--time", 6, first=False)
        self.assertIn("this key was started in another place after it was started here", out)

    def test_one_passing_fault_does_not_let_a_rival_in(self):
        """The wallet knows what is final. In one command one check gives no
        answer. It went on as if nothing were known."""
        for keep in (20, 5000):
            fresh_wallet()
            with (
                mock.patch.object(light, "KEEP", keep),
                patched(wallet, "host_of", lambda url: url),
            ):
                good, *bad = (
                    self.node(self.real),
                    self.node(self.false, notaries=False),
                    self.node(self.false, notaries=False),
                )
                good.hear(self.said(self.real, 25))
                self.balance(good)
                real, left = sig.verify, [1]

                def verify(*args, **more):
                    if left:
                        left.pop()
                        raise sig.CannotCheck("too busy")
                    return real(*args, **more)

                with mock.patch.object(sig, "verify", verify):
                    out, code = self.balance(*bad, who=THIEF)
                self.assertIn("cannot be checked just now", str(code))
                self.assertNotIn("balance:", out)
                self.assertIn(
                    "not the one that your notaries signed", str(self.balance(*bad, who=THIEF)[1])
                )
                self.assertIn("up to block 25", self.balance(good, *bad)[0])

    def test_what_was_final_is_not_held_of_the_chain_that_replaced_it(self):
        c = LightClient(replace(WALLET, signed=(20, self.real.main[20])))
        shown = lambda chain: lambda height: [
            chain.headers[h].encode() for h in chain.main[height : height + 500]
        ]
        c.sync(shown(self.real))
        self.assertEqual(c.held, (20, self.real.main[20]))
        c.params = WALLET  # (what is final is not known today)
        c.sync(shown(self.false))
        self.assertEqual(c.tip.hash, self.false.tip)
        self.assertIsNone(c.held)

    def test_looking_again_and_again_at_a_node_that_is_behind(self):
        """What was known begins above the final block, and the node is not as
        far yet. Every second look found the right chain wanting."""
        now, real, short = int(time.time()), Chain(WALLET), Chain(WALLET)
        self.grow(real, 130, HONEST, now - 1300, now)
        for h in real.main[1:127]:
            short.add_block(real.blocks[h])
        params = replace(WALLET, notaries=(tuple(sorted(addresses("abcd"))), 3))
        with mock.patch.object(light, "KEEP", 80):
            n = self.node(real)
            look = lambda n, client=None: wallet.open_view(
                params,
                wallet.Nodes([n.url], [n.url]),
                [n.url],
                False,
                client,
                None,
                lambda text: None,
            )
            self.assertEqual(look(n).vouched, "your own node")
            n, client = self.node(short), None
            n.hear(self.said(real, 5))
            for _ in range(4):
                client = look(n, client)
                self.assertEqual(
                    (client.vouched, client.anchored, client.height), ("your own node", True, 126)
                )

    def test_a_deceived_wallet_is_told_though_the_look_begins_anew(self):
        for keep in (5000, 30):
            fresh_wallet()
            with (
                mock.patch.object(light, "KEEP", keep),
                patched(wallet, "host_of", lambda url: url),
            ):
                good, *bad = (
                    self.node(self.real),
                    self.node(self.false, notaries=False),
                    self.node(self.false, notaries=False),
                )
                self.assertIn("two nodes on different hosts", self.balance(*bad)[0])
                good.hear(self.said(self.real, 20))
                self.assertIn(
                    "another that replaced it" if keep == 30 else "has been replaced by another",
                    self.balance(good)[0],
                )

    def test_what_cannot_be_read_stops_and_says_so(self):
        good, liar = self.node(self.real), self.node(self.false, notaries=False)
        good.hear(self.said(self.real, 25))
        self.balance(good)
        (path,) = (
            os.path.join(wallet.home(), f) for f in os.listdir(wallet.home()) if f.endswith(".said")
        )
        with open(path) as f:
            kept = json.load(f)
        kept["statements"][0] = kept["statements"][0][:-4] + "0000"
        with open(path, "w") as f:
            json.dump(kept, f)
        self.assertIn(f"{path} cannot be read", str(self.balance(liar)[1]))
        with open(path, "rb+") as f:
            f.truncate(os.path.getsize(path) - 5)
        for out, code in (
            self.balance(liar),
            run(
                "--notary",
                "none",
                "verify-balance",
                cli.format_address(HONEST),
                "--node",
                liar.url,
                trust=False,
            ),
        ):
            self.assertIn(f"{path} cannot be read", str(code))
            self.assertNotIn("balance:", out)
        self.assertEqual(wallet.notaries_of(WALLET)[1], 3)
        os.unlink(path)
        self.assertIn("up to block 25", self.balance(good)[0])

    def test_whoever_only_runs_a_node_keeps_what_was_final(self):
        """The wallet was never used. Only the node's folder knows."""
        real = self.real

        def start(*options):
            """The node of `node --data`, not running."""
            made = []

            class Made(Node):
                def __init__(self, *args, **more):
                    super().__init__(*args, **more)
                    made.append(self)
                    raise wallet.Stop("enough")

            with patched(cli, "Node", Made):
                out, code = run(*options, "node", "--data", folder, trust=False)
            for n in made:
                n.stop()
            return made[0] if made else None, out, str(code)

        for options, kept in (
            ((), 25),
            (("--anchor", "none"), None),
            (("--anchor", f"15:{real.main[15].hex()}"), 15),
        ):
            fresh_wallet()
            with tempfile.TemporaryDirectory() as folder:
                n = Node(
                    WALLET,
                    folder,
                    notaries=Notaries(WALLET.chain_id, addresses("abcd"), None, WALLET.edition_at),
                )
                for h in real.main[1:]:
                    n.chain.add_block(real.blocks[h])
                n.hear(self.said(real, 25))
                n.stop()
                self.assertIsNone(wallet.last_final(WALLET, (tuple(addresses("abcd")), 3)))
                n, out, _ = start(*options)
                self.assertEqual(
                    wallet.anchor_of(WALLET), (kept, real.main[kept]) if kept else None
                )
                self.assertEqual("stays so" in out, kept == 25)
                self.assertEqual(n.params.anchor, wallet.anchor_of(WALLET))
        # Damaged: nothing is lost without a word. Of another network: nothing is taken from it.
        fresh_wallet()
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "notary.dat")
            # (one vote damaged: the others show that it is of this network)
            votes = self.said(real, 25)
            for spoilt, kept in ((1, (25, real.main[25])), (3, None)):
                with open(path, "w") as f:
                    json.dump(
                        {
                            "statements": [
                                (replace(v, sig=bytes(len(v.sig))) if i < spoilt else v)
                                .encode()
                                .hex()
                                for i, v in enumerate(votes)
                            ],
                            "final": [25, real.main[25].hex(), 4],
                        },
                        f,
                    )
                _, _, code = start()
                self.assertEqual(wallet.anchor_of(WALLET), kept)
                self.assertEqual("cannot be read" in code, kept is None)
                fresh_wallet()
            with open(path, "w") as f:
                json.dump(
                    {
                        "statements": [v.encode().hex() for v in votes],
                        "final": [25, real.main[25].hex(), 4],
                    },
                    f,
                )
            with patched(
                wallet, "remember_anchor", side_effect=PermissionError(13, "Permission denied")
            ):
                self.assertIn("cannot be kept (Permission denied)", start()[2])
            with open(path, "w") as f:
                f.write("{")
            n, _, code = start()
            self.assertIsNone(n)
            self.assertIn("cannot be read", code)
            other = [says(name, (25, HONEST), (30, HONEST)) for name in "abc"]
            with open(path, "w") as f:
                json.dump(
                    {"statements": [v.encode().hex() for v in other], "final": [25, HONEST.hex()]},
                    f,
                )
            start()
            self.assertIsNone(wallet.anchor_of(WALLET))

    def test_a_half_look_from_before_is_no_proof(self):
        """What was kept of a rival's chain begins above the final block, so
        nobody can see there that it does not have that one."""
        with mock.patch.object(light, "KEEP", 20):
            good, *bad = (
                self.node(self.real),
                self.node(self.false, notaries=False),
                self.node(self.false, notaries=False),
            )
            busy = [True]
            for n in bad:

                def handle(path, get=n.handle_get):
                    if (
                        busy[0]
                        and path.startswith("/headers/from/")
                        and int(path.split("/")[-1]) > self.false.height
                    ):
                        return 503, {"error": "busy"}
                    return get(path)

                n.handle_get = handle
            with patched(wallet, "host_of", lambda url: url):
                self.assertIn("What was looked at is kept", str(self.balance(*bad)[1]))
                busy[0] = False
                good.hear(self.said(self.real, 25))
                self.assertIn("as of height 25 (final)", self.balance(good)[0])
                out, code = self.balance(*bad)
                self.assertIn("not the one that your notaries signed", out + str(code))

    def test_the_final_block_is_remembered_when_the_chain_has_gone_past(self):
        """And only for the chain that had it."""
        with mock.patch.object(light, "KEEP", 20):
            n = self.node(self.real)
            n.hear(self.said(self.real, 25))
            for _ in range(2):
                self.assertIn(
                    "as of height",
                    run(
                        *self.named,
                        "verify-balance",
                        cli.format_address(HONEST),
                        "--trust-node",
                        n.url,
                        trust=False,
                    )[0],
                )
                self.grow_node(n, 40)
            asked, get = [], n.handle_get
            n.handle_get = lambda path: (asked.append(path), get(path))[1]
            out, code = run(
                "verify-balance", cli.format_address(HONEST), "--trust-node", n.url, trust=False
            )
            self.assertIsNone(code, out)
            self.assertNotIn("/headers/from/1", asked)
            self.assertFalse(
                [p for p in asked if p.startswith("/headers/from/") and int(p.split("/")[-1]) < 50],
                asked,
            )
            # The same if all of it is seen in one look.
            fresh_wallet()
            for _ in range(2):
                out, code = run(
                    *self.named,
                    "verify-balance",
                    cli.format_address(HONEST),
                    "--trust-node",
                    n.url,
                    trust=False,
                )
                self.assertIn("your own node shows", out + str(code))

    def test_the_own_node_is_on_a_branch_that_they_left(self):
        n, real = self.node(self.false), self.real
        for a, b in ((5, 10), (10, 25)):
            n.hear(
                [
                    says(name, (a, real.main[a]), (b, real.main[b]), WALLET.chain_id)
                    for name in "abc"
                ]
            )
        self.assertTrue(n.handle_get("/status")[1]["astray"])
        ask = ("verify-balance", cli.format_address(THIEF), "--trust-node", n.url)
        for named in (self.named, (), ("--notary", "none"), ("--anchor", "none")):
            out, code = run(*named, *ask, trust=False)
            self.assertNotIn("your own node shows", out, named)
        # The node goes by nobody, and has no doubts. The wallet heard of it elsewhere.
        fresh_wallet()
        plain, other = self.node(self.false, notaries=False), self.node(real)
        other.hear(
            [says(name, (0, real.main[0]), (25, real.main[25]), WALLET.chain_id) for name in "abc"]
        )
        ask = (
            "verify-balance",
            cli.format_address(THIEF),
            "--trust-node",
            plain.url,
            "--node",
            other.url,
        )
        self.assertNotIn("your own node shows", run(*self.named, *ask, trust=False)[0])

    def test_junk_of_two_false_ones_does_not_blind_a_wallet(self):
        names, first = "abcdefg", (0, self.real.main[0])
        who = addresses(names)
        named = [x for name in names for x in ("--notary", cli.format_address(key(name).addr))]

        def says_(name, source, target):
            return says(name, source, target, WALLET.chain_id, names=names, needed=5)

        liar, good = (Node(WALLET, notaries=Notaries(WALLET.chain_id, who)) for _ in range(2))
        for n, chain in ((liar, self.false), (good, self.real)):
            for h in chain.main[1:]:
                n.chain.add_block(chain.blocks[h])
            self.addCleanup(n.stop)
            n.url = f"http://127.0.0.1:{n.start()}"
        liar.hear(
            [says_(name, first, (1000 + 5 * i, bytes([i]) * 32)) for name in "fg" for i in range(8)]
        )
        good.hear([says_(name, first, (20, self.real.main[20])) for name in "abcfg"])
        good.hear(
            [says_(name, (20, self.real.main[20]), (25, self.real.main[25])) for name in "abcfg"]
        )
        run(*named, "verify-balance", cli.format_address(HONEST), "--node", liar.url, trust=False)
        out, code = run(
            *named, "verify-balance", cli.format_address(HONEST), "--node", good.url, trust=False
        )
        self.assertIn("as of height 20 (final)", out + str(code))

    def test_nothing_is_lost_between_two_sets(self):
        """The rival waits for the moment in which nobody is named, or the
        new ones have not signed yet."""
        good, liar = self.node(self.real), self.node(self.false, notaries=False)
        good.hear(self.said(self.real, 25))
        self.balance(good)
        ask = ("verify-balance", cli.format_address(HONEST), "--node", liar.url)
        out, code = run("--notary", "none", *ask, trust=False)
        self.assertIn("block 25, the last that they made final, stays so", out)
        self.assertIn("not the one that was named", out + str(code))
        new = [x for name in "bcde" for x in ("--notary", cli.format_address(key(name).addr))]
        out, code = run(*new, *ask, trust=False)
        self.assertIn("not the one that was named", out + str(code))
        self.assertEqual(wallet.anchor_of(WALLET), (25, self.real.main[25]))
        # A later anchor is not replaced by it, and an earlier one is.
        good = self.node(self.real)
        good.hear(self.said(self.real, 20))
        for before, after in ((23, 23), (5, 20)):
            fresh_wallet()
            wallet.remember_anchor(WALLET, (before, self.real.main[before]))
            self.balance(good)
            self.assertEqual(wallet.last_final(WALLET, wallet.notaries_of(WALLET))[0], 20)
            out, _ = run(
                "verify-balance", cli.format_address(HONEST), "--node", good.url, trust=False
            )
            self.assertIn(
                "signed, up to block 20"
                + (", and on block 23, which you named" if before == 23 else "\n"),
                out,
            )
            self.assertNotIn("NOT VOUCHED", out)
            out, _ = run(
                "--notary",
                "none",
                "verify-balance",
                cli.format_address(HONEST),
                "--node",
                good.url,
                trust=False,
            )
            self.assertEqual(wallet.anchor_of(WALLET)[0], after)
            self.assertEqual("stays so" in out, after == 20)
        # Who names an anchor in the same breath, or none, is taken at that word.
        for said, after in (
            ("none", None),
            (f"5:{self.real.main[5].hex()}", (5, self.real.main[5])),
        ):
            fresh_wallet()
            self.balance(good)
            out, _ = run(
                "--notary",
                "none",
                "--anchor",
                said,
                "verify-balance",
                cli.format_address(HONEST),
                "--node",
                good.url,
                trust=False,
            )
            self.assertEqual(wallet.anchor_of(WALLET), after)
            self.assertNotIn("stays so", out)

    def test_nor_on_a_node(self):
        real, false = self.real, self.false
        with tempfile.TemporaryDirectory() as folder:
            for names in ("abcd", "bcde"):
                n = Node(WALLET, folder, notaries=Notaries(WALLET.chain_id, addresses(names)))
                self.addCleanup(n.stop)
                for h in real.main[1:]:
                    if h not in n.chain.headers:
                        n.chain.add_block(real.blocks[h])
                n.hear(self.said(real, 20))
                self.assertEqual(n.chain.settled, 20)
                for h in false.main[11:]:
                    n.submit_block(false.blocks[h], relay=False)
                self.assertEqual(n.chain.tip, real.tip)
                n.stop()

    def test_who_is_away_is_shown(self):
        good = self.node(self.real)
        ask = ("notaries", "--node", good.url)
        self.assertIn("you have named no notaries", run(*ask)[1])
        out, _ = run(*self.named, *ask)
        self.assertEqual(out.count("no signature of late   <- away"), 4)
        self.assertIn("too few of them sign", out)
        good.hear(self.said(self.real, 20, "abc"))
        out, code = run(*ask)
        self.assertIsNone(code)
        lines = {
            name: next(
                line for line in out.splitlines() if cli.format_address(key(name).addr) in line
            )
            for name in "abcd"
        }
        self.assertTrue(
            all(
                "last signed block 25" in lines[name] and "away" not in lines[name]
                for name in "abc"
            ),
            out,
        )
        self.assertIn("away", lines["d"])
        self.assertIn("if one more is away, nothing becomes final any more", out)
        self.assertIn(f"newest block final: 20, {self.real.main[20].hex()}", out)
        good.hear(
            [
                says("d", (0, chain.main[0]), (25, chain.main[25]), WALLET.chain_id)
                for chain in (self.real, self.false)
            ]
        )
        out, _ = run(*ask)
        self.assertIn("1 more may be away", out)
        self.assertEqual(out.count("HAS SIGNED TWO HISTORIES"), 1)
        # Two of four are too few, and whoever signed long ago is away.
        other = self.node(self.real)
        other.hear(
            [
                says(name, (0, self.real.main[0]), (25, self.real.main[25]), WALLET.chain_id)
                for name in "ab"
            ]
        )
        fresh_wallet()
        out, _ = run(*self.named, "notaries", "--node", other.url)
        self.assertEqual((out.count("last signed block 25"), out.count("<- away")), (2, 2), out)
        self.assertIn("too few of them sign", out)
        self.grow_node(other, 35)
        out, _ = run("notaries", "--node", other.url)
        self.assertEqual(
            (out.count("last signed block 25   <- away"), out.count("<- away")), (2, 4), out
        )

    def test_waiting_until_it_is_final(self):
        n, alice = self.node(self.real), key("alice")
        send = ("send", alice.file, cli.format_address(THIEF), 100000, "--trust-node", n.url)
        self.grow_node(n, 5, alice.addr)
        self.assertIn("you have named none", run(*send, "--wait", 5, "--final", trust=False)[1])
        self.assertIn("goes with --wait", run(*self.named, *send, "--final", trust=False)[1])
        self.assertEqual(n.pool.payments(), [])

        def mines(signs):
            while not n.pool.payments():
                time.sleep(0.02)
            while n.chain.height % 5 or n.pool.payments():
                n.submit_block(mine(n.chain.build_block(THIEF, n.pool.payments()), 0, 10**7))
            self.grow_node(n, 5)
            if signs:
                n.hear(self.said(n.chain, n.chain.height - 5))

        for signs, says_ in ((False, "NOT FINAL after"), (True, "it is final")):
            helper = threading.Thread(target=mines, args=(signs,))
            helper.start()
            out, code = run(*send, "--again", "--wait", 30 if signs else 6, "--final", trust=False)
            helper.join()
            self.assertIn(says_, out + str(code))


if __name__ == "__main__":
    unittest.main()
