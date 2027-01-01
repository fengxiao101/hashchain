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
from ..notary import (ASK_AFRESH, ASK_PAUSE, EVERY, MOST_NOTARIES, MOST_WORDS, WAITING, Book, Notaries, Roll, Statement, TooLate, Word, circle_of,
                      decode_all)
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
        raise Stop(f"error: a notary votes on from what all of them agreed on. So name them all here too, with --notary: "
                   f"this one ({format_address(me)}) and the others, and as many --notaries-needed as everybody else")
    path = args.keyfile + ".notary"
    lock = files.open_ordinary(path + ".lock", os.O_RDWR | os.O_CREAT)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(lock)
        raise Stop("error: this key signs already, in another window") from None
    try:
        _sign_blocks(args, params, view, nodes, own, (suite, pubkey, passphrase), path)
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


def _sign_blocks(args, params: Params, view, nodes: Nodes, own: list, signer: tuple, path: str) -> None:
    suite, pubkey, passphrase = signer
    me, circle = address(suite, pubkey), circle_of(*params.notaries)
    name = f"{params.chain_id.hex()}.{circle.hex()}"
    try:
        kept = json.loads(files.read(path, 1 << 26))
        known = kept.get(name)
    except FileNotFoundError:
        kept, known = {}, None
    except (OSError, ValueError, AttributeError, RecursionError):
        raise Stop(f"error: {path} cannot be read. It says what this key has signed, and to sign two histories is the one thing that "
                   f"a notary must never do. Put it back from a copy, or have the others name another key") from None
    if known is None and not args.first_time:
        others = any(isinstance(n, str) and n.startswith(params.chain_id.hex()) for n in kept)
        raise Stop(f"error: there is no record ({path}) of what this key signed among these notaries on this network. "
                   + ("It signed among others before; these are a new set, and each of them begins anew. " if others else "")
                   + "If it never signed among these, say --first-time. If it did, on another machine, bring that file, and stop the "
                     "other one")
    if known is not None and args.first_time:
        raise Stop("error: this key has a record already. Leave --first-time out: should the record ever be lost, you must be told")

    # Whether the record is the very file that was written here last. If it was put back or copied, the system gave it
    # another time of change, which no program can choose.
    untouched = known is None or _mark_of(path) == _read_mark(path) and not kept.get("doubt")
    if not untouched:
        kept["doubt"] = True              # until it is settled: what is written below makes it look untouched

    def keep():
        files.replace(path, json.dumps(kept).encode())
        files.replace(path + ".mark", json.dumps(_mark_of(path)).encode())

    def write(entry):
        kept[name] = entry
        keep()
    try:
        book = Book(known, write, params.edition_at)
    except TooLate:
        raise Stop("error: this key went on signing by the old rules for so long after they changed that its record does not say any "
                   "more what it signed before. The record is in order, but this key cannot be used among these notaries again. Agree "
                   "with the others on a new set, with another key of yours") from None
    except (ValueError, TypeError, KeyError, AttributeError):
        raise Stop(f"error: {path} makes no sense. Put it back from a copy") from None

    def say(text):
        same = re.sub(r"[0-9]+", "", text) if text.startswith("cannot") else text       # ("... is 71 seconds old", and so on each second)
        if said.get("last") != same:
            said["last"] = same
            print(f"{time.strftime('%H:%M:%S')} {text}", flush=True)
    client, said, end = None, {"elsewhere": False}, steady() + args.time if args.time else float("inf")
    first, start = (0, LightClient(params).tip.hash), None

    # What this key signed last may be known to one other only, if it made nothing final. So if the record may be old, all
    # must answer. If it is the last, there is nothing to learn from them but for a copy of the whole machine.
    roll = Roll(Notaries(params.chain_id, *params.notaries, params.edition_at), 0)
    others_needed = params.notaries[1] - 1 if untouched else len(params.notaries[0]) - 1
    nonce, reached = os.urandom(32), lambda: client.signers.agreed[0] if client.signers.agreed else 0

    def meet():
        """Ask the other notaries what they know that this key signed, and
        answer those who ask. Returns who has answered: {who: vote or None}.
        One who knows of a later agreed block than is known here counts only
        when that is known here too, for he shows no votes older than that.

        If all here was put back from a copy, the record too, only others
        know what this key has signed since. With fewer of them than it takes
        for anything to become final, nothing is lost by waiting."""
        def exchange(words):
            for url in nodes.urls:
                with contextlib.suppress(OSError, ValueError, KeyError, TypeError):
                    # (With nothing to say: only what the node has and this one has not.)
                    reply = http_json("POST", url + "/words", {"words": [w.encode().hex() for w in words],
                                                               "have": [w.id for w in roll.all()]}, limit=5)[1]
                    roll.take(decode_all(reply["words"], MOST_WORDS, Word))
                    lacks = set(reply["lacks"])
                    if lacks:
                        http_json("POST", url + "/words", {"words": [w.encode().hex() for w in random.sample(roll.all(), len(roll.all())) if w.id in lacks][:8],
                                                           "have": None}, limit=5)

        def signed(word):
            return dataclasses.replace(word, sig=sig.sign(args.keyfile, word.message(params.chain_id), passphrase))
        nonlocal nonce
        exchange([])
        if start is None and steady() - said.get("asked", steady()) > ASK_AFRESH \
                and any(asker == me and a.agreed > reached() for (asker, _), a in list(roll.answers.items())):
            nonce = os.urandom(32)          # (it went by older rules then, or by a branch that is none any more, and knows better by now)
        new, mine = [], roll.asked.get(me)
        if start is None and (mine is None or mine.nonce != nonce) and steady() - said.get("asked", -1e9) > ASK_PAUSE:
            count = max(int(time.time() * 1000), mine.count + 1 if mine else 0)
            new.append(signed(Word(suite, pubkey, circle, me, count, nonce)))
            said["asked"], said["count"] = steady(), count
            kept["asked"] = [*kept.get("asked", []), nonce.hex()][-20:]
            keep()                              # (or an old question of its own, said again, looks like that of another program)
            roll.add(new[0], hurried=False)
        for who, asked in list(roll.asked.items()):
            if who != me and (who, me) not in roll.answers:
                known = max(client.signers.votes[who].values(), key=lambda v: v.target[0], default=None)
                answer = signed(Word(suite, pubkey, circle, who, asked.count, asked.nonce, reached(),
                                     known.encode() if known else b""))
                if roll.add(answer):
                    new.append(answer)
        if new:
            exchange(new)
        mine = roll.asked.get(me)
        said["elsewhere"] = start is not None and mine is not None and mine.count > said.get("count", 0) \
            and mine.nonce.hex() not in kept.get("asked", [])
        if mine is None or mine.nonce != nonce:
            return {}
        return {who: Statement.decode(a.vote) if a.vote else None for (asker, who), a in list(roll.answers.items())
                if asker == me and a.agreed <= reached()}

    def follows(height, block_hash):
        """Whether that block is in the chain our node shows."""
        if height > client.height:
            return False
        if height >= client.base:
            return client.hash_at(height) == block_hash
        # Older than what is kept here (they were silent for thousands of blocks). From what is kept down to it, each
        # header names the one before: nobody can lead us to another one.
        way = Way((client.base, client.hash_at(client.base)))
        while way.low > height:
            low = way.low
            for url in own:
                with contextlib.suppress(OSError, ValueError, KeyError, TypeError):
                    raw = http_json("GET", f"{url}/headers/from/{max(height, low - MAX_HEADERS_PER_REPLY)}")[1]["headers"]
                    way.add([decode_header(bytes.fromhex(h)) for h in raw])
            if way.low == low:
                raise OSError("the node does not show how its chain got from the last agreed block to here")
        return way.at(height) == block_hash

    def tell(sign_too=True):
        """Say again what was said last, and what others said: a node may
        have been away, or have lost it."""
        if not sign_too:
            if steady() - said.get("told", -1e9) > 60:
                for url in nodes.urls:
                    with contextlib.suppress(OSError, ValueError):
                        http_json("POST", url + "/notary", {"statements": [v.encode().hex() for v in client.signers.brief()[:3 * MOST_NOTARIES]]},
                                  limit=5)
                said["told"] = steady()
            return
        old, mine = said.get("signed", {}), {}
        for vote in due():
            s = old.get(vote)
            if s is None:
                s = Statement(suite, pubkey, circle, *vote, rules=params.edition_at(vote[1][0]))
                s = dataclasses.replace(s, sig=sig.sign(args.keyfile, s.message(params.chain_id), passphrase))
            mine[vote] = s
        if not mine:
            return
        said["signed"] = mine
        for url in nodes.urls:
            with contextlib.suppress(OSError, ValueError):
                http_json("POST", url + "/notary", {"statements": [v.encode().hex() for v in (*mine.values(), *client.signers.brief()[:2 * MOST_NOTARIES])]},
                          limit=5)
        said["told"] = steady()

    def due() -> list:
        """The votes in the record that others may need from this key now: the
        last one, and those for the blocks that later votes stand on, its own
        and those of others. (After a late change to newer software nobody may
        have these any more. Then no block is agreed on, and all wait for the
        others for good, if none says again what it said long ago.)"""
        if book.vote is None:
            return []
        stands = {s.source[0] for s in client.signers.all()} | {book.source}
        final = client.signers.signed[0] if client.signers.signed else 0
        return list(dict.fromkeys([book.vote, *book.leading_to(stands, final)[:WAITING]]))
    print(f"notary {format_address(me)}: signs every {EVERY}th block once it is {args.depth} deep. Others go by it with "
          f"--notary {format_address(me)}", flush=True)
    if args.alone:
        print("NOTE: --alone: nobody is asked what this key has signed. If the record here is an old copy, and one of the others "
              "knows of a later vote, this key counts as false from then on", flush=True)
    while True:
        try:
            others_now = wallet.notaries_of(params) != params.notaries
        except (Stop, OSError, ValueError):
            others_now = False              # (it cannot be read just now: that says nothing)
        if others_now:
            raise Stop("you go by other notaries now, or by none, so this ends: what it signs would count for nobody who does as "
                       "you do. If this key is one of the new ones, start it again, with --first-time")
        try:
            client = view(client, None, lambda text: None)
            if client.vouched != "your own node":
                raise Stop("your own node does not answer, or is not to be gone by")
            for s in client.signers.all():      # what this key said, though the record may not know it
                if s.who == me and book.seen(s):
                    say(f"WARNING: this key signed block {s.target[0]}, and the record here did not have it. Is it in use on another "
                        f"machine, or is the record an old copy? One key must sign in one place only")
            agreed = client.signers.agreed or first
            height = (client.height - args.depth) // EVERY * EVERY
            answers = meet()
            for s in answers.values():
                if s and book.seen(s):
                    say(f"WARNING: this key signed block {s.target[0]}, as another notary shows, and the record here did not have it. "
                        f"Is it in use on another machine, or is the record an old copy? One key must sign in one place only")
            if start is None and (args.alone or len(answers) >= others_needed):
                start = steady()
                if kept.pop("doubt", None):
                    keep()
            if start is None:
                tell(sign_too=False)    # (what was signed before is no second vote, and others may lack it)
                away = ", ".join(format_address(who) for who in sorted(params.notaries[0]) if who != me and who not in answers)
                if not _goes_by(own, circle):
                    say("SILENT: your own node does not go by these notaries. Start it again, with the same --notary and "
                        "--notaries-needed before the word node")
                elif untouched:
                    say(f"SILENT: asking the other notaries what they know that this key has signed. {len(answers)} of the "
                        f"{others_needed} needed have answered. Not yet: {away}")
                else:
                    say(f"SILENT: {path} is not the file that was written here last: it was put back, moved or copied. What this key "
                        f"signed since may be known to one of the others only, so all of them must answer. Not yet: {away}. (If "
                        f"nobody can bring those back, --alone goes on without them. Should they come back and know of such a vote, "
                        f"this key counts as false from then on, and you need another)")
            elif client.newer:
                say(f"SILENT: {OUTDATED.format(client.newer)}. What this key signs now would be of use to nobody")
            elif said["elsewhere"]:
                say("SILENT: this key was started in another place after it was started here. One key must sign in one place only. "
                    "Stop the other one, then start this again")
            elif me in client.signers.foul:
                say("SILENT: this key has cast votes that contradict each other, and everybody can see that. It was in use in two "
                    "places, or somebody else has it. The others need another key from you")
            elif agreed[0] < height and not follows(*agreed):
                say(f"SILENT: block {agreed[0]}, on which enough notaries agreed, is not in the chain that your node shows. It will "
                    f"come to it, if it was started with --notary too")
            elif agreed[0] < book.source:
                say(f"SILENT: this key has voted from block {book.source} on, and what the others said of that is not here yet")
                if steady() - said.get("told", -1e9) > 60 or not set(due()) <= set(said.get("signed", ())):
                    tell()
            elif height > agreed[0] and book.may_vote(agreed, (height, client.hash_at(height))):
                tell()
                say(f"signed block {height}, {client.hash_at(height).hex()[:16]}, from block {agreed[0]} on")
            elif steady() - said.get("told", -1e9) > 60:
                tell()
        except (Stop, OSError, Invalid) as error:
            say(f"cannot sign now: {error}")
        except (sig.SignatureError, subprocess.SubprocessError, ValueError, KeyError, RuntimeError, TypeError, AttributeError,
                IndexError) as error:
            # Whatever it is, the others count on this one tomorrow too. (What it may have begun is written down first, and
            # said again later: to go on is never a second vote.)
            say(f"cannot sign now ({type(error).__name__}): {error}")
        if steady() > end:
            return
        time.sleep(max(0.0, min(args.spacing / 2, 5, end - steady())))
