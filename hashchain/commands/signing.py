"""A notary at work."""

import contextlib
import dataclasses
import fcntl
import json
import os
import random
import re
import subprocess
import time

from .. import files, sig, wallet
from ..chain import Invalid, Params, address
from ..light import MAX_HEADERS_PER_REPLY, OUTDATED, LightClient, Way, decode_header, steady
from ..net import http_json
from ..notary import (
    ASK_AFRESH,
    ASK_PAUSE,
    EVERY,
    MOST_NOTARIES,
    MOST_WORDS,
    WAITING,
    Book,
    Notaries,
    Roll,
    Statement,
    TooLate,
    Word,
    circle_of,
    decode_all,
)
from ..wallet import Nodes, Stop
from .common import _nodes, _own, _params, _passphrase, _view, format_address


def cmd_notary(args):
    """Sign blocks for those who named this key with --notary."""
    params, nodes, own, view = _params(args), _nodes(args), _own(args), _view(args)
    passphrase = _passphrase(args)
    suite, pubkey = sig.public_key(args.keyfile, passphrase)
    if suite == sig.LEAN_SUITE:
        raise Stop("error: a notary needs one of NIST's signatures, not leanSPHINCS")
    me = address(suite, pubkey)
    if not own:
        raise Stop("error: a notary signs what its own node shows. Name that with --trust-node")
    if not params.notaries or me not in params.notaries[0]:
        raise Stop(
            "error: a notary votes on from what all of them agreed on. So name them all here too, "
            f"with --notary: this one ({format_address(me)}) and the others, and as many "
            "--notaries-needed as everybody else"
        )
    path = args.keyfile + ".notary"
    lock = files.open_ordinary(path + ".lock", os.O_RDWR | os.O_CREAT)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(lock)
        raise Stop("error: this key signs already, in another window") from None
    try:
        _Signer(args, params, view, nodes, own, (suite, pubkey, passphrase), path).run()
    except KeyboardInterrupt:
        raise Stop("\nstopped. This key signs nothing until it is started again") from None
    finally:
        os.close(lock)


def _mark_of(path: str) -> list:
    found = os.stat(path)
    return [found.st_ino, found.st_ctime_ns, found.st_size]


def _read_mark(path: str):
    with contextlib.suppress(OSError, ValueError, RecursionError):
        return json.loads(files.read(path + ".mark", 1000))
    return None


def _goes_by(own: list, circle: bytes) -> bool:
    """Whether one of the user's own nodes goes by those notaries (or does not say)."""
    for url in own:
        with contextlib.suppress(OSError, ValueError, AttributeError):
            if http_json("GET", url + "/status", limit=5)[1].get("circle") != circle.hex()[:16]:
                return False
    return True


class _Signer:
    """A notary at work: what it signed, whom it has heard, and what it says next."""

    def __init__(self, args, params: Params, view, nodes: Nodes, own: list, signer: tuple, path):
        self.args, self.params, self.view, self.nodes, self.own = args, params, view, nodes, own
        self.suite, self.pubkey, self.passphrase = signer
        self.path = path
        self.me, self.circle = address(self.suite, self.pubkey), circle_of(*params.notaries)
        self.name = f"{params.chain_id.hex()}.{self.circle.hex()}"
        self._open_record()
        self.client, self.said = None, {"elsewhere": False}
        self.end = steady() + args.time if args.time else float("inf")
        self.first, self.start = (0, LightClient(params).tip.hash), None
        # What this key signed last may be known to one other only, if it made nothing final. So if
        # the record may be old, all must answer. If it is the last, there is nothing to learn from
        # them but for a copy of the whole machine.
        self.roll = Roll(
            Notaries(self.params.chain_id, *self.params.notaries, self.params.edition_at), 0
        )
        self.others_needed = (
            self.params.notaries[1] - 1 if self.untouched else len(self.params.notaries[0]) - 1
        )
        self.nonce = os.urandom(32)

    # ---- its record ----------------------------------------------------

    def _open_record(self) -> None:
        try:
            self.kept = json.loads(files.read(self.path, 1 << 26))
            known = self.kept.get(self.name)
        except FileNotFoundError:
            self.kept, known = {}, None
        except (OSError, ValueError, AttributeError, RecursionError):
            raise Stop(
                f"error: {self.path} cannot be read. It says what this key has signed, and to sign "
                "two histories is the one thing that a notary must never do. Put it back from a "
                "copy, or have the others name another key"
            ) from None
        if known is None and not self.args.first_time:
            others = any(
                isinstance(n, str) and n.startswith(self.params.chain_id.hex()) for n in self.kept
            )
            raise Stop(
                f"error: there is no record ({self.path}) of what this key signed among these "
                "notaries on this network. "
                + (
                    "It signed among others before; these are a new set, and each of them begins "
                    "anew. "
                    if others
                    else ""
                )
                + "If it never signed among these, say --first-time. If it did, on another "
                "machine, "
                "bring that file, and stop the other one"
            )
        if known is not None and self.args.first_time:
            raise Stop(
                "error: this key has a record already. Leave --first-time out: should the record "
                "ever be lost, you must be told"
            )

        # Whether the record is the very file that was written here last. If it was put back or
        # copied, the system gave it another time of change, which no program can choose.
        self.untouched = (
            known is None
            or _mark_of(self.path) == _read_mark(self.path)
            and not self.kept.get("doubt")
        )
        if not self.untouched:
            # until it is settled: what is written below makes it look untouched
            self.kept["doubt"] = True
        try:
            self.book = Book(known, self._write, self.params.edition_at)
        except TooLate:
            raise Stop(
                "error: this key went on signing by the old rules for so long after they changed "
                "that its record does not say any more what it signed before. The record is in "
                "order, but this key cannot be used among these notaries again. Agree with the "
                "others on a new set, with another key of yours"
            ) from None
        except (ValueError, TypeError, KeyError, AttributeError):
            raise Stop(f"error: {self.path} makes no sense. Put it back from a copy") from None

    def _keep(self) -> None:
        files.replace(self.path, json.dumps(self.kept).encode())
        files.replace(self.path + ".mark", json.dumps(_mark_of(self.path)).encode())

    def _write(self, entry) -> None:
        self.kept[self.name] = entry
        self._keep()

    def _say(self, text: str) -> None:
        # ("... is 71 seconds old", and so on each second)
        same = re.sub(r"[0-9]+", "", text) if text.startswith("cannot") else text
        if self.said.get("last") != same:
            self.said["last"] = same
            print(f"{time.strftime('%H:%M:%S')} {text}", flush=True)

    # ---- what the others know of it ------------------------------------

    def _reached(self) -> int:
        return self.client.signers.agreed[0] if self.client.signers.agreed else 0

    def _exchange(self, words: list) -> None:
        for url in self.nodes.urls:
            with contextlib.suppress(OSError, ValueError, KeyError, TypeError):
                # (With nothing to say: only what the node has and this one has not.)
                reply = http_json(
                    "POST",
                    url + "/words",
                    {
                        "words": [w.encode().hex() for w in words],
                        "have": [w.id for w in self.roll.all()],
                    },
                    limit=5,
                )[1]
                self.roll.take(decode_all(reply["words"], MOST_WORDS, Word))
                lacks = set(reply["lacks"])
                if lacks:
                    http_json(
                        "POST",
                        url + "/words",
                        {
                            "words": [
                                w.encode().hex()
                                for w in random.sample(self.roll.all(), len(self.roll.all()))
                                if w.id in lacks
                            ][:8],
                            "have": None,
                        },
                        limit=5,
                    )

    def _signed(self, word):
        return dataclasses.replace(
            word,
            sig=sig.sign(self.args.keyfile, word.message(self.params.chain_id), self.passphrase),
        )

    def _meet(self) -> dict:
        """Ask the other notaries what they know that this key signed, and
        answer those who ask. Returns who has answered: {who: vote or None}.
        One who knows of a later agreed block than is known here counts only
        when that is known here too, for he shows no votes older than that.

        If all here was put back from a copy, the record too, only others
        know what this key has signed since. With fewer of them than it takes
        for anything to become final, nothing is lost by waiting."""
        self._exchange([])
        new = self._ask() + self._reply()
        if new:
            self._exchange(new)
        mine = self.roll.asked.get(self.me)
        self.said["elsewhere"] = (
            self.start is not None
            and mine is not None
            and mine.count > self.said.get("count", 0)
            and mine.nonce.hex() not in self.kept.get("asked", [])
        )
        if mine is None or mine.nonce != self.nonce:
            return {}
        return {
            who: Statement.decode(a.vote) if a.vote else None
            for (asker, who), a in list(self.roll.answers.items())
            if asker == self.me and a.agreed <= self._reached()
        }

    def _ask(self) -> list:
        """The question to all others, if it is time for one."""
        if (
            self.start is None
            and steady() - self.said.get("asked", steady()) > ASK_AFRESH
            and any(
                asker == self.me and a.agreed > self._reached()
                for (asker, _), a in list(self.roll.answers.items())
            )
        ):
            # (it went by older rules then, or by a branch that is none any more, and knows better
            # by now)
            self.nonce = os.urandom(32)
        new, mine = [], self.roll.asked.get(self.me)
        if (
            self.start is None
            and (mine is None or mine.nonce != self.nonce)
            and steady() - self.said.get("asked", -1e9) > ASK_PAUSE
        ):
            count = max(int(time.time() * 1000), mine.count + 1 if mine else 0)
            new.append(
                self._signed(Word(self.suite, self.pubkey, self.circle, self.me, count, self.nonce))
            )
            self.said["asked"], self.said["count"] = steady(), count
            self.kept["asked"] = [*self.kept.get("asked", []), self.nonce.hex()][-20:]
            # (or an old question of its own, said again, looks like that of another program)
            self._keep()
            self.roll.add(new[0], hurried=False)
        return new

    def _reply(self) -> list:
        """Answers to those who asked this one."""
        new = []
        for who, asked in list(self.roll.asked.items()):
            if who != self.me and (who, self.me) not in self.roll.answers:
                known = max(
                    self.client.signers.votes[who].values(), key=lambda v: v.target[0], default=None
                )
                answer = self._signed(
                    Word(
                        self.suite,
                        self.pubkey,
                        self.circle,
                        who,
                        asked.count,
                        asked.nonce,
                        self._reached(),
                        known.encode() if known else b"",
                    )
                )
                if self.roll.add(answer):
                    new.append(answer)
        return new

    # ---- what it says --------------------------------------------------

    def _follows(self, height: int, block_hash: bytes) -> bool:
        """Whether that block is in the chain our node shows."""
        if height > self.client.height:
            return False
        if height >= self.client.base:
            return self.client.hash_at(height) == block_hash
        # Older than what is kept here (they were silent for thousands of blocks). From what is kept
        # down to it, each header names the one before: nobody can lead us to another one.
        way = Way((self.client.base, self.client.hash_at(self.client.base)))
        while way.low > height:
            low = way.low
            for url in self.own:
                with contextlib.suppress(OSError, ValueError, KeyError, TypeError):
                    raw = http_json(
                        "GET", f"{url}/headers/from/{max(height, low - MAX_HEADERS_PER_REPLY)}"
                    )[1]["headers"]
                    way.add([decode_header(bytes.fromhex(h)) for h in raw])
            if way.low == low:
                raise OSError(
                    "the node does not show how its chain got from the last agreed block to here"
                )
        return way.at(height) == block_hash

    def _tell(self, sign_too: bool = True) -> None:
        """Say again what was said last, and what others said: a node may
        have been away, or have lost it."""
        if not sign_too:
            if steady() - self.said.get("told", -1e9) > 60:
                for url in self.nodes.urls:
                    with contextlib.suppress(OSError, ValueError):
                        http_json(
                            "POST",
                            url + "/notary",
                            {
                                "statements": [
                                    v.encode().hex()
                                    for v in self.client.signers.brief()[: 3 * MOST_NOTARIES]
                                ]
                            },
                            limit=5,
                        )
                self.said["told"] = steady()
            return
        old, mine = self.said.get("signed", {}), {}
        for vote in self._due():
            s = old.get(vote)
            if s is None:
                s = Statement(
                    self.suite,
                    self.pubkey,
                    self.circle,
                    *vote,
                    rules=self.params.edition_at(vote[1][0]),
                )
                s = dataclasses.replace(
                    s,
                    sig=sig.sign(
                        self.args.keyfile, s.message(self.params.chain_id), self.passphrase
                    ),
                )
            mine[vote] = s
        if not mine:
            return
        self.said["signed"] = mine
        for url in self.nodes.urls:
            with contextlib.suppress(OSError, ValueError):
                http_json(
                    "POST",
                    url + "/notary",
                    {
                        "statements": [
                            v.encode().hex()
                            for v in (
                                *mine.values(),
                                *self.client.signers.brief()[: 2 * MOST_NOTARIES],
                            )
                        ]
                    },
                    limit=5,
                )
        self.said["told"] = steady()

    def _due(self) -> list:
        """The votes in the record that others may need from this key now: the
        last one, and those for the blocks that later votes stand on, its own
        and those of others. (After a late change to newer software nobody may
        have these any more. Then no block is agreed on, and all wait for the
        others for good, if none says again what it said long ago.)"""
        if self.book.vote is None:
            return []
        stands = {s.source[0] for s in self.client.signers.all()} | {self.book.source}
        final = self.client.signers.signed[0] if self.client.signers.signed else 0
        return list(dict.fromkeys([self.book.vote, *self.book.leading_to(stands, final)[:WAITING]]))

    # ---- its work ------------------------------------------------------

    def run(self) -> None:
        print(
            f"notary {format_address(self.me)}: signs every {EVERY}th block once it is "
            f"{self.args.depth} deep. Others go by it with --notary {format_address(self.me)}",
            flush=True,
        )
        if self.args.alone:
            print(
                "NOTE: --alone: nobody is asked what this key has signed. If the record here is "
                "an old copy, and one of the others knows of a later vote, this key counts as "
                "false from then on",
                flush=True,
            )
        while True:
            self._check_others()
            try:
                self._turn()
            except (Stop, OSError, Invalid) as error:
                self._say(f"cannot sign now: {error}")
            except (
                sig.SignatureError,
                subprocess.SubprocessError,
                ValueError,
                KeyError,
                RuntimeError,
                TypeError,
                AttributeError,
                IndexError,
            ) as error:
                # Whatever it is, the others count on this one tomorrow too. (What it may have begun
                # is written down first, and said again later: to go on is never a second vote.)
                self._say(f"cannot sign now ({type(error).__name__}): {error}")
            if steady() > self.end:
                return
            time.sleep(max(0.0, min(self.args.spacing / 2, 5, self.end - steady())))

    def _check_others(self) -> None:
        """Whoever goes by other notaries now needs this one no more."""
        try:
            others_now = wallet.notaries_of(self.params) != self.params.notaries
        except (Stop, OSError, ValueError):
            others_now = False  # (it cannot be read just now: that says nothing)
        if others_now:
            raise Stop(
                "you go by other notaries now, or by none, so this ends: what it signs would "
                "count for nobody who does as you do. If this key is one of the new ones, start "
                "it again, with --first-time"
            )

    def _turn(self) -> None:
        self.client = self.view(self.client, None, lambda text: None)
        if self.client.vouched != "your own node":
            raise Stop("your own node does not answer, or is not to be gone by")
        for s in self.client.signers.all():  # what this key said, though the record may not know it
            if s.who == self.me and self.book.seen(s):
                self._say(
                    f"WARNING: this key signed block {s.target[0]}, and the record here did not "
                    "have it. Is it in use on another machine, or is the record an old copy? One "
                    "key must sign in one place only"
                )
        agreed = self.client.signers.agreed or self.first
        height = (self.client.height - self.args.depth) // EVERY * EVERY
        answers = self._meet()
        for s in answers.values():
            if s and self.book.seen(s):
                self._say(
                    f"WARNING: this key signed block {s.target[0]}, as another notary shows, and "
                    "the record here did not have it. Is it in use on another machine, or is the "
                    "record an old copy? One key must sign in one place only"
                )
        if self.start is None and (self.args.alone or len(answers) >= self.others_needed):
            self.start = steady()
            if self.kept.pop("doubt", None):
                self._keep()
        if self.start is None:
            self._wait_for_others(answers)
        else:
            self._sign(agreed, height)

    def _wait_for_others(self, answers: dict) -> None:
        # (what was signed before is no second vote, and others may lack it)
        self._tell(sign_too=False)
        away = ", ".join(
            format_address(who)
            for who in sorted(self.params.notaries[0])
            if who != self.me and who not in answers
        )
        if not _goes_by(self.own, self.circle):
            self._say(
                "SILENT: your own node does not go by these notaries. Start it again, with the "
                "same --notary and --notaries-needed before the word node"
            )
        elif self.untouched:
            self._say(
                "SILENT: asking the other notaries what they know that this key has signed. "
                f"{len(answers)} of the {self.others_needed} needed have answered. Not yet: {away}"
            )
        else:
            self._say(
                f"SILENT: {self.path} is not the file that was written here last: it was put back, "
                "moved or copied. What this key signed since may be known to one of the others "
                f"only, so all of them must answer. Not yet: {away}. (If nobody can bring those "
                "back, --alone goes on without them. Should they come back and know of such a "
                "vote, this key counts as false from then on, and you need another)"
            )

    def _sign(self, agreed: tuple, height: int) -> None:
        """Sign that block, or say why not."""
        if self.client.newer:
            self._say(
                f"SILENT: {OUTDATED.format(self.client.newer)}. What this key signs now would be "
                "of use to nobody"
            )
        elif self.said["elsewhere"]:
            self._say(
                "SILENT: this key was started in another place after it was started here. One key "
                "must sign in one place only. Stop the other one, then start this again"
            )
        elif self.me in self.client.signers.foul:
            self._say(
                "SILENT: this key has cast votes that contradict each other, and everybody can "
                "see that. It was in use in two places, or somebody else has it. The others need "
                "another key from you"
            )
        elif agreed[0] < height and not self._follows(*agreed):
            self._say(
                f"SILENT: block {agreed[0]}, on which enough notaries agreed, is not in the chain "
                "that your node shows. It will come to it, if it was started with --notary too"
            )
        elif agreed[0] < self.book.source:
            self._say(
                f"SILENT: this key has voted from block {self.book.source} on, and what the others "
                "said of that is not here yet"
            )
            if steady() - self.said.get("told", -1e9) > 60 or not set(self._due()) <= set(
                self.said.get("signed", ())
            ):
                self._tell()
        elif height > agreed[0] and self.book.may_vote(
            agreed, (height, self.client.hash_at(height))
        ):
            self._tell()
            self._say(
                f"signed block {height}, {self.client.hash_at(height).hex()[:16]}, from block "
                f"{agreed[0]} on"
            )
        elif steady() - self.said.get("told", -1e9) > 60:
            self._tell()
