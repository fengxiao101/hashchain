"""Notaries: a few people, named by the user, who sign blocks.

Once enough of them have, whoever named them goes back behind such a block no
more, whatever work another chain has. They cannot take or make coin, nor make
a block valid that is not: all they can say is which of two valid histories
counts. Without them, or if they fall silent, work decides.

The rule is Casper FFG (V. Buterin and V. Griffith, "Casper the Friendly
Finality Gadget", 2017), with named people in place of deposits. Only every
EVERYth block is voted on. A vote goes from one of them to a later one on the
same branch:

  agreed   the first block of all is; and any block to which enough of them
           voted from one and the same agreed block
  final    an agreed block from which enough of them voted to the very next

An honest notary (`Book`)

 1. never votes twice to the same height, and
 2. never casts a vote that spans another one of its own: here, its votes go
    to ever higher blocks, and never from a lower one than before.

Why two final blocks are never on different branches: enough is more than
half, so any two such sets have members in common. By 1 there is one agreed
block of each height. Say A is final, with B the next, and another branch gets
a final one further up. The votes that lead there must pass the heights of A
and B somewhere. Not by stopping at either; so by a vote from below A to above
B. Whoever is in both sets voted from A to B as well, which 2 forbids. That
holds however late messages come, as long as fewer than 2 * needed - all of
them are false.

All of that is about one set of notaries and one number that is enough. So
these are part of what is signed (`circle`): a vote cast among other people, or
under another number, says nothing here.

And each vote names the edition of the rules that its author holds to be in
force at the target. Only votes under the same rules as ours count. So when
the rules change, and most notaries have yet to get the newer release, what
they say of the branch that others left binds nobody who has it: it did, and
froze everybody for good.

Why honest ones never get stuck: they may always vote from the highest agreed
block to one that is higher than all voted on so far. So everybody goes by the
branch with the highest agreed block, before work is asked. (An earlier draft
had them sign one block at a time, each after the last. That was as safe, and
a change of branch between two signatures silenced them for good.)
"""

import contextlib
import threading
import time
from dataclasses import dataclass

from . import sig
from .chain import FIRST_EDITION, CannotCheck, Invalid, address
from .encoding import H, HASH_LEN, PREFIX, DecodeError, Reader, u8, u32, u64

VERSION = 1
EVERY = 5  # the blocks that can be voted on: those whose height can be divided by this
MOST_NOTARIES = 16
MOST_WORDS = MOST_NOTARIES**2  # a question of each, and an answer of each other one
VOTES_KEPT = 20_000  # of its own, by a notary: 100,000 blocks
WAITING = 8  # votes kept of each notary, besides those that prove something
# of each notary: how many new ones at once, and then one in so many seconds
BURST, SECONDS_EACH = (20, 2.0)
MOST_FILE = 32 * 1024 * 1024
MOST_AT_ONCE = 1200 * 1024  # bytes of votes in one answer (twice that in hex)
ASK_PAUSE = 10.0  # seconds before another question of the same notary is taken
ASK_AFRESH = 120.0  # after so long, if somebody answered with a block that is not agreed on here


@dataclass(frozen=True)
class Statement:
    """One notary's vote from a block to a later one."""

    suite: int
    pubkey: bytes
    circle: bytes  # among whom, see `circle_of`
    source: tuple  # (height, hash)
    target: tuple
    sig: bytes = b""
    # the edition by which the target is made, as far as its author knows
    rules: int = FIRST_EDITION

    @property
    def who(self) -> bytes:
        return address(self.suite, self.pubkey)

    @property
    def link(self) -> tuple:
        return self.source, self.target

    @property
    def key(self) -> tuple:
        return self.who, self.rules, self.link

    def _what(self) -> bytes:
        return u8(self.rules) + b"".join(
            u64(height) + block_hash for height, block_hash in (self.source, self.target)
        )

    def message(self, chain_id: bytes) -> bytes:
        return PREFIX + b"notary\x00" + chain_id + self.circle + self._what()

    def encode(self) -> bytes:
        return u8(VERSION) + u8(self.suite) + self.pubkey + self.circle + self._what() + self.sig

    @staticmethod
    def decode(data: bytes) -> "Statement":
        r = Reader(data)
        if r.u8() != VERSION:
            raise DecodeError("unknown statement version")
        suite = sig.SUITES.get(r.u8())
        if suite is None or suite.id == sig.LEAN_SUITE:
            raise DecodeError("unknown signature suite")
        pubkey, circle, rules = r.take(suite.pk_len), r.take(HASH_LEN), r.u8()
        found = Statement(
            suite.id,
            pubkey,
            circle,
            (r.u64(), r.take(HASH_LEN)),
            (r.u64(), r.take(HASH_LEN)),
            r.take(suite.sig_len),
            rules,
        )
        r.done()
        return found

    def holds(self, chain_id: bytes) -> bool:
        """Raises sig.CannotCheck if that cannot be found out here."""
        return sig.verify(self.suite, self.pubkey, self.message(chain_id), self.sig)

    def against(self, other: "Statement") -> bool:
        """Whether no honest notary casts both of these."""
        (a, _), (b, _) = self.source, self.target
        (c, _), (d, _) = other.source, other.target
        return b == d and self.link != other.link or a < c and d < b or c < a and b < d


def most_common_needed(count: int) -> int:
    """More than two thirds: with 4 one may be missing or false, with 7 two."""
    return 2 * count // 3 + 1


def circle_of(who, needed: int) -> bytes:
    return H(b"notaries", bytes([needed]) + b"".join(sorted(who)))


class Notaries:
    """Whom the user named, how they voted, and what came of it. Its calls
    may come from any thread."""

    def __init__(self, chain_id: bytes, who, needed: int = None, rules=None):
        """`rules(height)`: the edition of the rules at a height."""
        self.chain_id, self.who = chain_id, frozenset(who)
        self.rules = rules or (lambda height: FIRST_EDITION)
        self.needed = most_common_needed(len(self.who)) if needed is None else needed
        if not 0 < len(self.who) <= MOST_NOTARIES:
            raise ValueError(f"1 to {MOST_NOTARIES} notaries")
        if not len(self.who) < 2 * self.needed <= 2 * len(self.who):
            raise ValueError(
                "more than half of the notaries must be needed, or two histories could both have "
                "enough"
            )
        self.circle = circle_of(self.who, self.needed)
        # (height, hash) of the highest final block (the first of all is not counted)
        self.signed = None
        self.agreed = None  # and of the highest agreed one
        self._proofs = {}  # "signed", "agreed" -> the votes that show it
        self.votes = {w: {} for w in self.who}  # who -> (source, target) -> Statement
        # the same, for those that found no room there, but that later votes stand on
        self.carrying = {w: {} for w in self.who}
        self.foul = {}  # who -> two votes that no honest one casts both of
        self.later = {}  # who -> its lowest vote seen under later rules than are known here
        self._turns = {w: (float(BURST), time.monotonic()) for w in self.who}
        self._lock = threading.Lock()

    def _proper(self, s: Statement) -> bool:
        """Whether it is a vote of one of them, among them, under the rules
        that are in force here, if it is signed."""
        return self._formed(s) and s.rules == self.rules(s.target[0])

    def _formed(self, s: Statement) -> bool:
        return (
            s.circle == self.circle
            and s.who in self.who
            and 0 <= s.source[0] < s.target[0] < 2**63
            and not s.source[0] % EVERY
            and not s.target[0] % EVERY
        )

    def _is_later(self, s: Statement) -> bool:
        """Whether it tells that its author goes by rules that came after those known here, and
        lower than was known. (Of two for the same height one goes before the other, so that all who
        have heard both keep the same one.)"""
        return (
            self._formed(s)
            and s.rules > self.rules(s.target[0])
            and (
                s.who not in self.later
                or (s.target[0], s._what())
                < (self.later[s.who].target[0], self.later[s.who]._what())
            )
        )

    @property
    def moved(self) -> int:
        """The height from which enough of them go by later rules than are
        known here, as far as their votes show; or 0."""
        with self._lock:
            heights = sorted(s.target[0] for s in self.later.values())
        return heights[self.needed - 1] if len(heights) >= self.needed else 0

    def _of_use(self, s: Statement) -> bool:
        """Whether it could tell us anything, by itself. (Enough votes always
        have an honest one among them. So a vote need not be held against the
        votes that made its source agreed: that one has done so.)"""
        return (
            self._is_later(s)
            or self._proper(s)
            and (self.signed is None or s.target[0] > self.signed[0])
            and s.link not in self.votes[s.who]
            and s.link not in self.carrying[s.who]
        )

    def _same(self, s: Statement) -> list:
        """The votes of others for the same."""
        return [v for who in self.who if who != s.who and (v := self._held(who, s.link))]

    def _held(self, who: bytes, link: tuple) -> Statement:
        return self.votes[who].get(link) or self.carrying[who].get(link)

    def _carries(self, s: Statement) -> bool:
        """Whether a vote that is held here starts from the block it goes to,
        which is not agreed on yet, and it is among the highest of its author that do.

        (After a late upgrade notaries say such old votes again, each by
        itself, while they have cast many later ones. Dropped for want of room,
        they would never come together. They are no part of what nodes
        compare, for who has which depends on what came first.)"""
        mine = self.carrying[s.who]
        return (
            self._tells(s.link)
            and (
                len(mine) < WAITING or s.target[0] > min(b for (b, _) in (link[1] for link in mine))
            )
            and any(v.source == s.target for votes in self.votes.values() for v in votes.values())
        )

    def add(self, s: Statement, hurried: bool = True) -> bool:
        """Whether this was news. Raises Invalid if it is not signed by whom
        it names. (`hurried`: from others, so each notary has its turns. One
        more vote that makes enough needs no turn: a false one that says much
        could else keep its own from some, and they would not know what the
        rest go by.)"""
        who = s.who
        with self._lock:
            if not self._of_use(s):
                return False
            later = self._is_later(s)
            enough = not later and self._enough_with(s)
            if not enough and not later and not self._room(s) and not self._carries(s):
                # (before it costs anybody anything: old ones could be said again without end)
                return False
            hurried = hurried and not enough
            if hurried:
                left, at = self._turns[who]
                now = time.monotonic()
                left = min(float(BURST), left + (now - at) / SECONDS_EACH)
                if left < 1:
                    return False  # (it will come again)
        if not s.holds(self.chain_id):
            raise Invalid("bad signature")
        with self._lock:
            if not self._of_use(s):  # (another thread was quicker)
                return False
            if hurried:  # only what it did sign counts against it
                self._turns[who] = left - 1, now
            if later:
                self.later[who] = s
                return True
            if not self._enough_with(s) and not self._room(s):
                if not self._carries(s):
                    return False
                mine = self.carrying[who]
                mine[s.link] = s
                for link in sorted(mine, key=lambda link: link[1])[:-WAITING]:
                    del mine[link]
                return True
            self._put(s)
            self._count(s)
            self._thin(who)
            return True

    def _enough_with(self, s: Statement) -> bool:
        """Whether it makes enough for something that is not known yet. (If that
        is known, it is one old vote more, and has to find room as any other.
        Else it was taken, thrown out again for want of room, and was news the
        next time as well: honest nodes said it to each other without end.)"""
        return len(self._same(s)) >= self.needed - 1 and self._tells(s.link)

    def _idle(self, who: bytes) -> list:
        """Its votes that prove nothing so far, the lowest first."""
        proof = {id(v) for votes in self._proofs.values() for v in votes}
        return sorted(
            (link for link, v in self.votes[who].items() if id(v) not in proof),
            key=lambda link: (link[1], link[0]),
        )

    def _room(self, s: Statement) -> bool:
        """Whether it would be kept, or shows that its author is false."""
        idle = self._idle(s.who)
        return (
            len(idle) < WAITING
            or (s.link[1], s.link[0]) > idle[-WAITING][::-1]
            or s.who not in self.foul
            and any(s.against(other) for other in self.votes[s.who].values())
        )

    def expose(self, one: Statement, other: Statement) -> bool:
        """Two votes that show a false notary, however long ago. Whether that was news."""
        who = one.who
        if (
            who in self.foul
            or who != other.who
            or not self._proper(one)
            or not self._proper(other)
            or not one.against(other)
        ):
            return False
        if not one.holds(self.chain_id) or not other.holds(self.chain_id):
            raise Invalid("bad signature")
        with self._lock:
            self.foul.setdefault(who, (one, other))
        return True

    def take(self, statements: list, hurried: bool = False, guard=contextlib.nullcontext) -> tuple:
        """(those that were news, what was wrong with the first false one or
        None). What came before a false one counts. `guard()` is held while
        one is checked."""
        news = []
        try:
            for held, new in self._proofs_in(statements):
                news += self._add_together(held, new, guard)
        except Invalid as error:
            return news, error
        except sig.CannotCheck as error:
            return news, CannotCheck(str(error))
        for i, s in enumerate(statements):
            try:
                with guard():
                    if self.add(s, hurried):
                        news.append(s)
                    if i + 1 < len(statements) and self.expose(s, statements[i + 1]):
                        news += statements[i : i + 2]
            except Invalid as error:
                return news, error
            except sig.CannotCheck as error:
                return news, CannotCheck(str(error))
        return news, None

    def _tells(self, link: tuple) -> bool:
        """Whether enough votes for that would tell us anything new."""
        (a, _), (b, _) = link
        return (
            self.agreed is None
            or b > self.agreed[0]
            or b == a + EVERY
            and a > (self.signed[0] if self.signed else 0)
        )

    def _proofs_in(self, statements: list):
        """The votes among these that make enough for one and the same, with
        those held here; the highest first.

        They are taken together. One by one some might find no room, or have
        no turn left, for so few are kept of each notary. Then this proof
        would never be understood here, however often it is shown, and
        honest notaries who go by different blocks wait for each other for
        good. (That is what happened, with nobody false.)"""
        offered = {}
        with self._lock:
            for s in statements:
                if self._proper(s) and self._tells(s.link):
                    offered.setdefault(s.link, {})[s.who] = s
            found = []
            for link, votes in offered.items():
                held = {w: v for w in self.who if (v := self._held(w, link))}
                if len(votes | held) >= self.needed:
                    found.append(
                        (list(held.values()), [s for w, s in votes.items() if w not in held])
                    )
        return sorted(found, key=lambda votes: -(votes[0] + votes[1])[0].target[0])

    def _add_together(self, held: list, new: list, guard) -> list:
        """(`held` were here when this began. A higher proof that came first
        may have pushed them out since, so they are put back with the rest.)"""
        link = (held + new)[0].link
        with self._lock:
            if not self._tells(link):
                return []  # a higher one has said it by now
        for s in new:
            with guard():
                if not s.holds(self.chain_id):
                    raise Invalid("bad signature")
        with self._lock:
            if not self._tells(link):  # (another thread may have been quicker)
                return []
            for s in held + new:
                if link not in self.votes[s.who]:
                    self._put(s)
            self._count(new[0] if new else held[0])
            for s in held + new:
                self._thin(s.who)
        return new

    def _put(self, s: Statement) -> None:
        mine = self.votes[s.who]
        if s.who not in self.foul:
            before = next((other for other in mine.values() if s.against(other)), None)
            if before is not None:
                self.foul[s.who] = (before, s)
        mine[s.link] = s

    def _thin(self, who: bytes) -> None:
        """Keep its latest ones; an honest one goes up only."""
        for link in self._idle(who)[:-WAITING]:
            del self.votes[who][link]

    def _count(self, s: Statement) -> None:
        """(Those of a false one count as well. Not all have heard of what it
        did, and they must come to the same as we do, or honest ones would
        wait for each other for good. The rule bears it: see above.)"""
        same = [*self._same(s), s]
        if len(same) < self.needed:
            return
        if self.agreed is None or s.target[0] > self.agreed[0]:
            self.agreed, self._proofs["agreed"] = s.target, same
        # (the first block of all needs no votes)
        if s.target[0] == s.source[0] + EVERY and s.source[0]:
            self.signed, self._proofs["signed"] = s.source, same
            for who, votes in self.votes.items():
                self.votes[who] = {
                    link: v for link, v in votes.items() if v.target[0] > self.signed[0]
                }
                self.carrying[who] = {
                    link: v
                    for link, v in self.carrying[who].items()
                    if v.target[0] > self.signed[0]
                }

    def all(self) -> list:
        """What somebody else needs to come to the same, the most needed
        first, for not all of it may fit: the proofs; the highest vote of each
        (it is what one asks for who was put back from an old copy); two votes
        of each false one, always side by side, for so they are understood;
        and then the second highest of each, and so on."""
        with self._lock:
            row = {
                who: sorted(
                    self.votes[who].values(), key=lambda v: (-v.target[0], -v.source[0], v.link)
                )
                for who in sorted(self.who)
            }
            ranks = [
                [votes[i] for votes in row.values() if i < len(votes)]
                for i in range(max(map(len, row.values())))
            ]
            first = [v for what in ("signed", "agreed") for v in self._proofs.get(what, ())] + (
                ranks[0] if ranks else []
            )
            pairs = [v for who in sorted(self.foul) for v in self.foul[who]]
            rest = [self.later[who] for who in sorted(self.later)] + [
                v for rank in ranks[1:] for v in rank
            ]
            first = list(dict.fromkeys(first))
            seen = {*first, *pairs}
            return first + pairs + [v for v in dict.fromkeys(rest) if v not in seen]

    def digest(self) -> bytes:
        """The same for two who need nothing of each other. (Of a false one
        any two votes will do, and they may have others.)"""
        with self._lock:
            votes = {
                v
                for some in (*self._proofs.values(), *(m.values() for m in self.votes.values()))
                for v in some
            }
            return H(
                b"heard",
                self.circle
                + b"".join(sorted(v.who + v._what() for v in votes if v.who not in self.foul))
                + b"false"
                + b"".join(sorted(self.foul))
                + b"later"
                + b"".join(who + self.later[who]._what() for who in sorted(self.later)),
            )

    def brief(self) -> list:
        """As much of that as one answer can carry."""
        found, size = [], 0
        for s in self.all():
            size += len(s.sig) + 200
            if size > MOST_AT_ONCE:
                break
            found.append(s)
        return found


def decode_all(raw, most: int = MOST_NOTARIES * (WAITING + 6), kind=Statement) -> list:
    """Statements (or Words) out of a list of hex strings, or ValueError."""
    if not isinstance(raw, list) or len(raw) > most or not all(isinstance(s, str) for s in raw):
        raise ValueError("malformed list of statements")
    return [kind.decode(bytes.fromhex(s)) for s in raw]


@dataclass(frozen=True)
class Word:
    """What notaries say to each other when one of them starts: a question
    ("what do you know that I signed?", `to` is the author) or the answer.

    A notary whose computer was put back from an old copy does not know what
    it signed since, and to sign against that is the one thing it must never
    do. A neighbour that has the same votes proves nothing: it may have them
    from this very node. So the others themselves answer, signed, to a number
    drawn by lot for this start, and nobody else can."""

    suite: int
    pubkey: bytes
    circle: bytes
    to: bytes  # the address of the one who asks
    count: int  # which question of that one: a later one has a higher number
    nonce: bytes  # drawn by that one
    agreed: int = (
        # an answer: the highest block agreed on that the author knows of. A vote older than that is
        # not shown any more
        0
    )
    vote: bytes = b""  # an answer: the highest vote of `to` that the author knows, encoded
    sig: bytes = b""

    @property
    def who(self) -> bytes:
        return address(self.suite, self.pubkey)

    @property
    def asks(self) -> bool:
        return self.to == self.who

    @property
    def id(self) -> str:
        return H(b"word", self.who + self.circle + self._what()).hex()[:16]

    def _what(self) -> bytes:
        return (
            self.to
            + u64(self.count)
            + self.nonce
            + u64(self.agreed)
            + u32(len(self.vote))
            + self.vote
        )

    def message(self, chain_id: bytes) -> bytes:
        return PREFIX + b"notaries' word\x00" + chain_id + self.circle + self._what()

    def encode(self) -> bytes:
        return u8(VERSION) + u8(self.suite) + self.pubkey + self.circle + self._what() + self.sig

    @staticmethod
    def decode(data: bytes) -> "Word":
        r = Reader(data)
        if r.u8() != VERSION:
            raise DecodeError("unknown version")
        suite = sig.SUITES.get(r.u8())
        if suite is None or suite.id == sig.LEAN_SUITE:
            raise DecodeError("unknown signature suite")
        found = Word(
            suite.id,
            r.take(suite.pk_len),
            r.take(HASH_LEN),
            r.take(HASH_LEN),
            r.u64(),
            r.take(HASH_LEN),
            r.u64(),
            r.take(r.u32()),
            r.take(suite.sig_len),
        )
        r.done()
        return found

    def holds(self, chain_id: bytes) -> bool:
        return sig.verify(self.suite, self.pubkey, self.message(chain_id), self.sig)


class Roll:
    """The newest question of each notary, and the answers to it."""

    def __init__(self, notaries: Notaries, pause: float = None):
        self.of, self._pause = notaries, pause  # (None: ASK_PAUSE)
        self.asked, self.answers = {}, {}  # who -> Word; (who asked, who answered) -> Word
        self._at, self._lock = {}, threading.Lock()

    def _news(self, w: Word) -> bool:
        if w.circle != self.of.circle or w.who not in self.of.who or w.to not in self.of.who:
            return False
        asked = self.asked.get(w.to)
        if w.asks:
            return not w.vote and not w.agreed and (asked is None or w.count > asked.count)
        return (
            asked is not None
            and (w.count, w.nonce) == (asked.count, asked.nonce)
            and (w.to, w.who) not in self.answers
        )

    def add(self, w: Word, hurried: bool = True) -> bool:
        """Whether it was news. Raises Invalid if it is not signed by whom it
        names, or passes off as a vote what is none. (`hurried`: from others,
        who may not ask as often as they like.)"""
        now, pause = time.monotonic(), ASK_PAUSE if self._pause is None else self._pause
        with self._lock:
            if (
                not self._news(w)
                or hurried
                and w.asks
                and w.who in self._at
                and now - self._at[w.who] < pause
            ):
                return False  # (it will come again)
        chain_id = self.of.chain_id
        if not w.holds(chain_id):
            raise Invalid("bad signature")
        if w.vote:
            try:
                vote = Statement.decode(w.vote)
            except DecodeError:
                raise Invalid("an answer without a vote in it") from None
            if vote.who != w.to or not self.of._formed(vote) or not vote.holds(chain_id):
                raise Invalid("an answer with a false vote in it")
        with self._lock:
            if not self._news(w):  # (another thread was quicker)
                return False
            if w.asks:
                self._at[w.who] = now
                self.asked[w.who] = w
                self.answers = {pair: a for pair, a in self.answers.items() if pair[0] != w.who}
            else:
                self.answers[w.to, w.who] = w
            return True

    def take(self, words: list, guard=contextlib.nullcontext) -> tuple:
        """(those that were news, what was wrong with the first false one or None)."""
        news = []
        # (an answer says nothing before its question)
        for w in sorted(words, key=lambda w: not w.asks):
            try:
                with guard():
                    if self.add(w):
                        news.append(w)
            except Invalid as error:
                return news, error
            except sig.CannotCheck as error:
                return news, CannotCheck(str(error))
        return news, None

    def all(self) -> list:
        with self._lock:
            return [*self.asked.values(), *self.answers.values()]

    def but(self, known) -> list:
        """As many of those whose ids are not `known` as one message can carry."""
        found, size = [], 0
        for w in self.all():
            if w.id in known:
                continue
            size += len(w.vote) + len(w.sig) + 200
            if size > MOST_AT_ONCE and found:
                break
            found.append(w)
        return found


class TooLate(ValueError):
    """So many votes by rules that are none here that those before them are not in the record any
    more."""


class Book:
    """What one notary has voted, and so what it may vote next. That is
    written down, and made sure of on the disk, before anything is signed.

    `write(dict)` keeps it, and must not return before it is kept for good.

    Each vote is kept, not only how far they went: when the rules change, some
    of them may turn out to have been cast by the old ones, for a branch that
    others had left. Those count for nobody who has the newer release, so they
    must not keep this key from voting there. They do count for whoever has
    not, so nothing is ever voted under those rules that contradicts them."""

    def __init__(self, known: dict, write, rules=None):
        """`known`: what `write` was given last. None: this key never voted."""
        # [(edition, source, target)]
        self._write, self._rules, self.votes = (write, rules or (lambda height: FIRST_EDITION), [])
        if known is not None:
            for edition, *vote in known["votes"]:
                source, target = (
                    (height, bytes.fromhex(block_hash)) for height, block_hash in vote
                )
                if (
                    not all(type(n) is int for n in (edition, source[0], target[0]))
                    or not 0 <= source[0] < target[0]
                    or not len(source[1]) == len(target[1]) == HASH_LEN
                ):
                    raise ValueError("not a notary's record")
                self.votes.append((edition, source, target))
            if not self.votes:
                raise ValueError("not a notary's record")
            if len(self.votes) >= VOTES_KEPT and not self._under():
                raise TooLate

    def _under(self, edition: int = None) -> list:
        """Those that count here, and those cast under that edition."""
        return [v for v in self.votes if v[0] in (edition, self._rules(v[2][0]))]

    def _highest(self, edition: int = None) -> tuple:
        votes = self._under(edition)
        return max((v[1][0] for v in votes), default=0), max((v[2][0] for v in votes), default=0)

    @property
    def source(self) -> int:
        return self._highest()[0]

    @property
    def target(self) -> int:
        return self._highest()[1]

    @property
    def vote(self) -> tuple:
        """The last one that counts here: (source, target), or None."""
        return max(
            (v[1:] for v in self._under()), key=lambda vote: (vote[1][0], vote[0][0]), default=None
        )

    def leading_to(self, heights, above: int) -> list:
        """Those that count here and go to one of these heights, the highest first."""
        return sorted(
            (v[1:] for v in self._under() if v[2][0] in heights and v[2][0] > above),
            key=lambda vote: -vote[1][0],
        )

    def _keep(self, vote: tuple) -> None:
        votes = [*self.votes, vote][-VOTES_KEPT:]
        self._write(
            {
                "votes": [
                    [edition, *([height, block_hash.hex()] for height, block_hash in link)]
                    for edition, *link in votes
                ]
            }
        )
        self.votes = votes

    def may_vote(self, source: tuple, target: tuple) -> bool:
        """Whether that vote may be cast, and if so it counts as cast from now
        on. (`source` is agreed and `target` comes after it: the caller saw to that.)"""
        edition = self._rules(target[0])
        lowest, highest = self._highest(edition)
        if target[0] <= highest or source[0] < lowest or source[0] >= target[0]:
            return False
        self._keep((edition, source, target))
        return True

    def seen(self, s: Statement) -> bool:
        """A vote that this key did cast, shown by others. Whether the record
        did not have it: then it was lost, or is an old copy."""
        source, target = self._highest(s.rules)
        if s.target[0] <= target and s.source[0] <= source:
            return False
        self._keep((s.rules, s.source, s.target))
        return True
