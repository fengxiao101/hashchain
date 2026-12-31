"""Command line: python3 -m hashchain <command>. See docs/guide.md."""

import argparse
import contextlib
import dataclasses
import fcntl
import getpass
import hashlib
import ipaddress
import json
import os
import random
import re
import shlex
import signal
import subprocess
import sys
import termios
import time
import urllib.parse
from math import isqrt
from urllib.parse import urlsplit

from . import checkup, effort, exchange, files, history, keep, line, net, networks, paper, people, release, sig, vaults, wallet
from .chain import (ASK, CLAIM, DEPOSIT, EDITIONS, FIRST_EDITION, ISSUE, LATEST_EDITION, LOCK, MAX_DELAY, MULTI_SUITE,
                    ON_VAULTS, ORDER, PAY, REFUND, RESCUE, TRADES, TRANSFER, VAULT, WITHDRAW, ZERO_HASH, Block, Invalid, Params, Tx, address, encode_multi_sig, encode_policy, escrow_key, parse_policy,
                    pool_key, share_key, token_balance_key, trade_outcome, tx_root, verify_tx)
from .encoding import H, HASH_LEN, DecodeError, Reader
from .light import MAX_HEADERS_PER_REPLY, OUTDATED, LightClient, Way, decode_header, steady
from .net import http_json
from .networks import ENTRY_COST, GENESIS_TIME, MAX_NEW, MEMORY, MIN_NEW_ACCOUNT, cli_params
from .notary import ASK_AFRESH, ASK_PAUSE, EVERY, MOST_NOTARIES, MOST_WORDS, WAITING, Book, Notaries, Roll, Statement, TooLate, Word, circle_of, decode_all
from .node import KEEP_LEAST, Node
from .pool import raise_by
from .wallet import Entry, Nodes, Sender, Shared, Stop, need_vouched, open_view
from .wallet import safe as _safe

SUITE_NAMES = {"128s": 1, "192s": 2, "256s": 3, "lean": 4}
POOR_PRICE = 5              # percent worse than the pool's price: not traded without being asked for
MOVED = 3                   # percent that a pool's price may have moved of late, before the user is asked
LOOK_BACK = (1, 6, 15, 30, 60)     # blocks ago, at which it is compared
SLIP = 0.5                  # percent worse than now that a trade may turn out, if the user names nothing
STALE = 5                   # percent less than the price of the day, that a trade made earlier may still take
TRADE_DAYS = 7              # for how long a draft of a trade may be good, for this wallet to sign it
DRAFT_SLIP = 2.0            # the same for a draft, which others have to sign first
CLAIM_MARGIN = 8            # blocks that must remain before a deadline for a claim to be sent
SWAP_MIN_BLOCKS = 30        # the shortest deadline swap-respond will set on its own side
DRAFT_EXPIRES_IN = wallet.DRAFT_EXPIRES_IN


format_address, parse_address = wallet.show_address, wallet.parse_address


_typed = []                 # addresses that the user gave, and that have not been looked at yet


def _addr(text: str) -> bytes:
    """An address, or @name for one that the user has named."""
    try:
        _typed.append(people.of(text[1:]) if text.startswith("@") else parse_address(text))
        return _typed[-1]
    except (ValueError, Stop) as error:
        raise argparse.ArgumentTypeError(str(error)) from None


def _at_a_screen() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()


def _look_at_notaries(args, given, kept) -> None:
    """They are gone by from now on, whatever the command does itself. Those that are `kept` already were looked at then."""
    for addr in given:
        _typed.remove(addr)
    people.look(getattr(args, "keyfile", None))
    people.compare([addr for addr in given if addr not in kept], args.compared)


def _look_at_typed(args) -> list:
    """Before anything is done: is one of them another than the user thinks? Returns those that may be. (Commands that only show
    something go on, and so do those that a script starts and that have to run.)"""
    typed, _typed[:] = list(_typed), []
    if not typed:
        return []
    people.look(getattr(args, "keyfile", None))
    if args.run in ONLY_SHOW:
        for addr in typed:
            if people.who(addr) != format_address(addr):
                print(f"note: {people.who(addr)}", file=sys.stderr, flush=True)
        return []
    if args.run in (cmd_node, cmd_vault_watch):         # (whoever is paid once by the user could else keep these from starting)
        doubtful = []
        try:
            for addr in typed:
                other = people.known(addr, seen=False)[2]       # (nor does a file that lies here make a guard cry out for the user's own address)
                if other and not args.compared:
                    people.warn(people.about(addr, other) + " This goes on all the same.")
                    doubtful.append(addr)
        except people.Damaged as stop:
            people.warn(stop)
        people.learn([addr for addr in typed if addr not in doubtful])      # (the user's own: so that one like it is not paid)
        return doubtful
    new = people.compare(typed, args.compared)
    if args.run in PAY_WHOM and not args.compared:
        for addr in new:
            _say_new(addr)
            if _at_a_screen() and not getattr(args, "yes", False) \
                    and not _confirm("Compare ALL of it with what they gave you. Is it the same? type yes: "):
                raise Stop("Nothing was sent.")
    return []


def _say_new(addr: bytes) -> None:
    text = format_address(addr)
    print(f"This wallet has not paid this address before:\n  {' '.join(text[i:i + 8] for i in range(0, len(text), 8))}", file=sys.stderr, flush=True)


def _new_address(text: str) -> bytes:
    """An address that is to have a name (`people.add` looks at it itself)."""
    try:
        return parse_address(text)
    except ValueError as error:
        raise argparse.ArgumentTypeError(str(error)) from None


def _publisher(text: str) -> str:
    try:
        release.parse_key(text)
        return text
    except ValueError as error:
        raise argparse.ArgumentTypeError(str(error)) from None


def _id(text: str) -> bytes:
    """A token id, escrow id or hash: 64 hex characters. A mistake here is
    refused by the chain (unknown token, unknown escrow), so no check is added."""
    if not re.fullmatch(r"[0-9a-fA-F]{64}", text):
        raise argparse.ArgumentTypeError("expected 64 hex characters")
    return bytes.fromhex(text)


def _amount(text: str) -> int:
    """Plain digits only: no signs, underscores, exponents or foreign digits."""
    if not re.fullmatch(r"[0-9]{1,20}", text, re.ASCII) or not 0 < int(text) < 2**64:
        raise argparse.ArgumentTypeError("expected a whole number above zero, digits only")
    return int(text)


def _percent(text: str) -> float:
    if not re.fullmatch(r"[0-9]{1,2}(\.[0-9]{1,2})?", text, re.ASCII):
        raise argparse.ArgumentTypeError("expected a percentage below 100, such as 1 or 0.5")
    return float(text)


def _network_name(text: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,40}", text) or text.startswith("-"):
        raise argparse.ArgumentTypeError("letters, digits, dots and dashes, at most 40")
    return text


def _count(least: int, most: int):
    """An argument that is a plain number within sensible limits."""
    def parse(text: str) -> int:
        if not re.fullmatch(r"[0-9]{1,12}", text, re.ASCII) or not least <= int(text) <= most:
            raise argparse.ArgumentTypeError(f"expected a whole number from {least} to {most}")
        return int(text)
    return parse


_seconds, _blocks = _count(0, 10**6), _count(1, 10**7)


def _fee(text: str) -> int:
    if not re.fullmatch(r"[0-9]{1,20}", text, re.ASCII) or int(text) >= 2**64:
        raise argparse.ArgumentTypeError("expected a whole number, digits only")
    return int(text)




SETTINGS = networks.OPTIONS


def _settle(args) -> None:
    """Put in what is kept of the network that the user means, and of the other one of a swap."""
    args.network_note = args.network_trouble = ""
    for before in ("", "their_"):
        if getattr(args, before + "network", None) is None and (before or not hasattr(args, "network")):
            continue
        said = {key: getattr(args, before + key, None) for key in SETTINGS}
        said = {key: value for key, value in said.items() if value is not None and value is not False}
        try:
            name, whole, note = networks.settle(getattr(args, before + "network"), said, before.replace("_", "-"))
            if before and whole["aggregate"]:
                raise Stop("error: there are no swaps with a network of --aggregate")
        except Stop as stop:                # (for whoever needs it: a command that speaks of no network goes on)
            args.network_trouble = args.network_trouble or str(stop)
            name, whole, note = getattr(args, before + "network") or networks.DEFAULT, networks.fill(said), ""
        setattr(args, before + "network", name)
        for key in SETTINGS:
            setattr(args, before + key, whole[key])
        args.network_note = "\n".join(filter(None, (args.network_note, note)))


def _no_time(args) -> bool:
    """A rescue with --force. (Not a claim with it: that shows a secret.)"""
    return args.run is cmd_vault_rescue and args.force


def _known(args) -> None:
    """Whatever needs to know the network passes here first."""
    if getattr(args, "network_trouble", ""):
        if not (_no_time(args) and args.network_said):
            raise Stop(args.network_trouble)
        # A rescue for which there is no time. On a wrong network there is no such vault, and it can pay nobody but its own key.
        print(f"WARNING: {args.network_trouble}\n(--force: it goes on with what you typed)", file=sys.stderr, flush=True)
        args.network_trouble = ""
    if getattr(args, "network_note", ""):
        print(args.network_note, file=sys.stderr, flush=True)
        args.network_note = ""


def _their_params(args) -> Params:
    """The other network of a swap."""
    _known(args)
    params = cli_params(args.their_network, args.their_bits, args.their_spacing, memory=args.their_memory,
                        rules=args.their_rules)
    return dataclasses.replace(params, anchor=wallet.anchor_of(params), notaries=wallet.notaries_of(params))


def _named(args) -> str:
    """The network, as the user must name it in every command."""
    params = cli_params(args.network, args.bits, args.spacing, args.aggregate, args.memory, args.rules)
    return (f"'{_safe(params.name)}' (--bits {params.difficulty_bits} --spacing {params.block_seconds} --memory {params.memory_mb}"
            + (f" --rules {params.rules}" if params.rules != LATEST_EDITION else "") + (" --aggregate" if args.aggregate else "") + ")")


def _on_this(args) -> str:
    """What a command that is given for later must begin with: another network may be in use by then."""
    try:
        kept = args.network in networks.load()[1]
    except Stop:
        kept = False
    return f"--network {shlex.quote(args.network)} " + ("" if kept else networks.words({key: getattr(args, key) for key in SETTINGS}) + " ")


def _params(args) -> Params:
    """The network the user means, with the anchor that they named for it."""
    _known(args)
    params = cli_params(args.network, args.bits, args.spacing, args.aggregate, args.memory, args.rules)
    if args.anchor is not None and not getattr(args, "anchor_kept", False):
        known, args.anchor_kept = wallet.anchor_of(params), True
        if args.anchor != (known or ()):
            if known and args.anchor:
                raise Stop(f"error: chains of this network are held against another block already, {known[0]}:{known[1].hex()}. "
                           + ("One of the two is wrong. " if args.anchor[0] == known[0] else "")
                           + "If the new one is to take its place, say --anchor none first")
            try:
                wallet.remember_anchor(params, args.anchor or None)
            except OSError as error:
                raise Stop(f"error: the anchor cannot be kept ({error.strerror})") from None
            print(f"(from now on every command here holds chains of the network {_named(args)} against block {args.anchor[0]}; "
                  f"--anchor none ends that)" if args.anchor else f"(no anchor any more for the network {_named(args)})")
            if args.run is not cmd_node:
                print("(a node that is running does not know of this: start it again)")
    if (args.notary or args.notaries_needed is not None) and not getattr(args, "notaries_kept", False):
        args.notaries_kept = True
        _go_by_notaries(args, params)
    return dataclasses.replace(params, anchor=wallet.anchor_of(params), notaries=wallet.notaries_of(params))


def _go_by_notaries(args, params: Params) -> None:
    """Remember whom the user names with --notary, or that it is nobody."""
    named, needed, known = args.notary, args.notaries_needed, wallet.notaries_of(params)
    instead = bool(named) and named[0] == "none"       # of those named before: nobody, or whoever is named after it
    if named == ["none"]:
        new = None
    else:
        try:
            given = [_addr(a) for a in (named or ())[instead:]]
            _look_at_notaries(args, given, known[0] if known else ())
            who = tuple(sorted(set(given)))
            twice = next((a for a in who if given.count(a) > 1), None)
            if twice:
                raise ValueError(f"you named {format_address(twice)} twice. Is another one missing?")
            if not who:
                raise ValueError("--notaries-needed goes with --notary ADDRESS, once for each of them")
            new = who, Notaries(params.chain_id, who, needed).needed
        except (ValueError, argparse.ArgumentTypeError) as error:
            raise Stop(f"error: {error}") from None
    if new == known:
        return
    if new and known and not instead:
        raise Stop(f"error: you go by other notaries for this network already ({known[1]} of {len(known[0])}: "
                   f"{', '.join(map(format_address, known[0]))}). If these are to take their place, say --notary none before the first --notary")
    # (Whoever names an anchor in the same breath, or none, has said what is to hold.)
    settled, anchor = wallet.last_final(params, known) if known and args.anchor is None else None, wallet.anchor_of(params)
    try:
        if settled and (anchor is None or settled[0] > anchor[0]):      # first: between the two, neither would hold
            wallet.remember_anchor(params, settled)
        try:
            wallet.remember_notaries(params, new)
        except networks.Busy:
            raise Stop("error: another window is changing what you named for a network. The notaries were not changed" + (
                f"; block {settled[0]}, the last that they made final, is the anchor now" if settled and (anchor is None or settled[0] > anchor[0]) else "") + ". Say the same again") from None
    except OSError as error:
        raise Stop(f"error: that cannot be kept ({error.strerror})") from None
    if new is None:
        print(f"(no notaries any more for the network {_named(args)}: work decides)")
    if known:
        if settled and (anchor is None or settled[0] > anchor[0]):
            print(f"(block {settled[0]}, the last that they made final, stays so: it is the anchor now. If you do not trust "
                  f"them on that either, say --anchor none)")
    if new:
        count, borne = len(new[0]), 2 * new[1] - len(new[0]) - 1
        print(f"(from now on every command here goes by what {new[1]} of these {count} notaries sign, on the network {_named(args)}. "
              f"{'Not one of them may be' if not borne else f'Up to {borne} may be'} false, and "
              f"{count - new[1] or 'none'} may be away. --notary none ends that)")
        print(f"(this set has the mark {circle_of(*new).hex()[:16]}. Ask the others for theirs: it must be the same with everybody)")
    if args.run is not cmd_node:
        print("(a node that is running, or a 'notary' in another window, does not know of this: start it again)")


def _anchor(text: str):
    """(height, hash), or () for none at all."""
    try:
        return () if text == "none" else wallet.read_anchor(text)
    except ValueError as error:
        raise argparse.ArgumentTypeError(str(error)) from None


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


def cmd_anchor(args):
    """A block to hold other chains against, for a new node or wallet."""
    client = _view(args)()
    wallet.need_vouched(client, "an anchor", "None was made. Name your own node with --trust-node.")
    height = client.height - args.confirmations
    if height < 1:
        raise Stop(f"error: the chain has {client.height} blocks, and an anchor should be {args.confirmations} deep")
    print(f"--anchor {height}:{client.hash_at(height).hex()}")
    print(f"This is block {height}, {args.confirmations} deep, of the chain that {client.vouched} shows. Whoever says that once "
          f"to their node and their wallet will follow no chain without it, however much work is in that one. It helps only "
          f"if they get it from somebody they trust, and by a way on which nobody can change it")
    print(f"They need the network too, in every command: {_named(args)}"
          + (f", and your {len(client.params.notaries[0])} notaries, {client.params.notaries[1]} needed" if client.params.notaries else ""))


def _ask(prompt: str) -> str:
    """Ask for something secret without showing it. Needs a terminal."""
    try:
        return getpass.getpass(prompt)
    except (EOFError, OSError, termios.error):
        raise Stop("error: there is no terminal to ask on. Nothing was sent.") from None


def _passphrase(args):
    """Ask for the key file's passphrase once per command, if it has one.
    It is typed at a prompt, never given as an argument, where it would be
    left in the shell's history and visible to other programs."""
    if getattr(args, "passphrase", None) is None and sig.is_encrypted(args.keyfile):
        args.passphrase = _ask("passphrase for the key file: ")
    return getattr(args, "passphrase", None)


def _neighbour(url: str) -> str:
    """The same for one that a node is to follow: it may be behind a path of another server."""
    try:
        path = urllib.parse.urlsplit(url).path.rstrip("/") if "//" in url else ""
        return net.name_of(url) + path if path else wallet.same_url(url)
    except ValueError:
        raise Stop(f"error: {_safe(url)} is not a node's address (http://HOST:PORT)") from None


def _by_name(url: str) -> bool:
    try:
        return not ipaddress.ip_address(urllib.parse.urlsplit(url).hostname)
    except ValueError:
        return True


def _nodes(args) -> Nodes:
    """The nodes to talk to: those the user named, and always their own."""
    net.OPEN_LINE = bool(getattr(args, "open_line", False))
    own = _own(args)
    if not own and not args.node and not getattr(args, "fallback_said", False) and wallet.has_other_nodes(_params(args)):
        args.fallback_said = True
        print(f"NOTE: you have named no node of yours for the network {_named(args)}, so http://127.0.0.1:8001 is asked. For another "
              f"network you have. Did you leave out --network, --bits, --spacing or --memory?")
    proven = wallet.node_secrets()
    hidden = [u for u in own if u in proven and _by_name(u)]
    others = [u for u in map(wallet.same_url, args.node or ()) if u not in own and u not in proven]
    if hidden and others and not getattr(args, "names_said", False):
        args.names_said = True
        print(f"NOTE: {', '.join(others)} may be asked in plain, so that others on the way can read it. If that is your own node "
              f"{' or '.join(hidden)}, leave --node out")
    return Nodes(own + (args.node or ([] if own else ["http://127.0.0.1:8001"])), own)


OPEN_LINE = ("NOTE: {} is on another machine, and what it says will be believed. Whoever is on the line between can change "
             "that. Make a file with 'node-secret FILE', start the node with --answer-secret FILE, bring a copy here by a "
             "safe way, and say --node-secret FILE once with --trust-node")


def _remember(params: Params, own: list) -> None:
    """These are the user's from now on. The first time: whether anybody
    could speak in their place."""
    known, proven = wallet.own_nodes(params), wallet.node_secrets()
    wallet.remember_own_nodes(params, own)
    for url in own:
        if url not in known and url not in proven and not wallet.is_here(url):
            print(OPEN_LINE.format(url), flush=True)


def _own(args) -> list:
    params, named = _params(args), [wallet.same_url(u) for u in args.trust_node or ()]
    if args.forget_node:
        gone = [wallet.same_url(u) for u in args.forget_node]
        wallet.forget_own_nodes(params, gone)
        still = [u for u in gone if wallet.owned_anywhere(u)]
        wallet.remember_secrets([u for u in gone if u not in still], None)
        if still:
            print(f"(it stays your node for another network, so what it shares with you is kept: {', '.join(still)})")
        print(f"(no longer a node of yours: {', '.join(gone)})")
        args.forget_node = None
    if args.node_secret and len(named) != 1:
        raise Stop("error: --node-secret goes with one --trust-node: the node that was started with that file")
    if args.node_secret:
        wallet.remember_secrets(named, wallet.read_secret(args.node_secret))
    if named:
        _remember(params, named)
    try:
        known = wallet.own_nodes(params)
    except Stop as stop:
        if not (_no_time(args) and args.node):
            raise
        if not getattr(args, "own_said", False):
            args.own_said = True
            print(f"WARNING: {stop}\n(--force: it goes on with the --node that you named)", file=sys.stderr, flush=True)
        known = []
    return known + [u for u in named if u not in known]     # (if they could not be written down)


CATCH_UP = 10               # how often a command looks again, a second apart, if the user's own node lacks a block that it must have


def _view(args):
    """A function giving the chain to go by, brought up to date."""
    params, nodes, own = _params(args), _nodes(args), _own(args)

    def view(client=None, deadline=None, say=print):
        if client is not None or deadline is not None or say is not print:
            return open_view(params, nodes, own, args.allow_stale, client, deadline, say)
        # The first look of a command. Notaries may have agreed on a block a moment ago that the user's own node is
        # fetching just now. To give up at once would only have the user type the same again.
        notes, told = [], set()

        def hear(text):
            if text.lower().startswith("note:"):        # (how things stand: that of the last look counts)
                notes.append(text)
            elif text not in told:
                told.add(text)
                say(text)
        for left in range(CATCH_UP, -1, -1):
            notes.clear()
            client = open_view(params, nodes, own, args.allow_stale, client, None, hear)
            if not getattr(client, "unsure", False) or not left:
                break
            hear("(your own node lacks a block that it must have. It may be fetching it: waiting a few seconds)")
            time.sleep(1)
        for text in notes:
            say(text)
        return client
    return view


def _confirm(prompt: str) -> bool:
    try:
        return input(prompt).strip() == "yes"
    except EOFError:
        return False


def _sender(args) -> Sender:
    return Sender(args.keyfile, _passphrase(args), _params(args), _nodes(args), _view(args),
                  Node.MIN_FEE_RATE)


def _await(args, entry: Entry, known: set, view=None):
    """Returns the height it was mined at, or None if nobody waited."""
    wallet.note_if_alone(_own(args))
    if (args.wait or 0) <= 0:
        print("accepted by the node, NOT yet mined; add --wait SECONDS to watch for the block")
        return
    return wallet.await_mined(entry, known, _params(args), _nodes(args), view or _view(args), args.wait,
                              max(1, args.wait_confirmations))


def _submit(args, outputs=(), action=(), **more) -> tuple:
    """Sign and send. Returns (entry, blocks known at sending) for `_await`."""
    entry, known = _sender(args).send(
        outputs, action, fee=more.pop("fee", args.fee),
        allow_high_fee=more.pop("allow_high_fee", args.allow_high_fee),
        expires_in=args.expires_in, again=args.again, **more)
    return entry, known


def _not_the_one(client) -> str:
    """Why this chain is not to be gone by, if an anchor is the reason."""
    if not client.anchored:
        return wallet.why_not(client)
    return wallet.UNSURE if getattr(client, "unsure", False) else ""


def _how_sure(client) -> str:
    """What a checked answer rests on, in plain words."""
    if client.vouched:
        return (f"the chain that {client.vouched} signed, up to block {client.final}"
                + (f", and on block {client.height}, which you named with --anchor" if client.height > client.final else "")
                if client.params.signed and client.vouched == wallet.BY_NOTARIES else f"the chain that {client.vouched} shows, {client.height} blocks")
    why = _not_the_one(client)
    if why:
        return f"NOT VOUCHED FOR: {why}"
    return f"the heaviest chain this wallet has been shown, {client.height} blocks, {wallet.FIRST_LOOK}"


def cmd_wallet_new(args):
    passphrase = None
    if not args.no_passphrase and args.suite != "lean":
        passphrase = _new_passphrase()
    sig.generate_key(args.keyfile, SUITE_NAMES[args.suite], passphrase)
    suite_id, pubkey = sig.public_key(args.keyfile, passphrase)
    if passphrase is None:
        print("WARNING: this key file is NOT protected by a passphrase; anyone who can read "
              "it can spend its coins")
    else:
        print("the key file is encrypted; a forgotten passphrase cannot be recovered")
    print("key file:", args.keyfile, "(keep it secret; losing it loses the coins: copy it onto paper with 'backup')")
    print("address: ", format_address(address(suite_id, pubkey)))


def cmd_backup(args):
    """The key as lines to copy by hand onto paper."""
    if not sys.stdout.isatty() and not args.piped:
        raise Stop("error: this prints the key itself, and it is not going to a screen but to a file or another "
                   "program. If that is meant (a printer, say), pass --piped. Nothing was printed.")
    suite_id, raw = sig.raw_key(args.keyfile, _passphrase(args))
    sig.try_key(args.keyfile, _passphrase(args))            # a damaged file would give a sheet of no use
    print("WHOEVER READS THIS HAS THE COINS. Write it on paper; do not photograph it or save it.\n")
    print(f"hashchain key for {format_address(address(*sig.public_key(args.keyfile, _passphrase(args))))}")
    for number, line in enumerate(paper.lines_of(suite_id, raw), 1):
        print(f"{number:3}  {line}")
    print("\nThe passphrase of the key file is not on it, and is not needed with it. Then try it: 'restore' it "
          "under another name, and compare the address. (What a shared account needs besides is its policy.)")
    if suite_id == sig.LEAN_SUITE:
        print("Not on it: how many signatures this experimental key has made. Move the coin on to a new key soon "
              "after restoring it.")


def cmd_restore(args):
    """A key file from such a sheet."""
    try:
        _restore(args)
    except KeyboardInterrupt:
        raise Stop("\ninterrupted. "
                   + ("The key file was written." if os.path.lexists(args.keyfile) else "No key was written.")) from None


def _restore(args):
    if os.path.lexists(args.keyfile):
        raise Stop(f"error: there is something at {args.keyfile} already. Nothing was changed.")
    folder = os.path.dirname(os.path.abspath(args.keyfile))
    if not os.access(folder, os.W_OK | os.X_OK):
        raise Stop(f"error: no file can be written in {folder}. Nothing was changed.")

    def ask(number, take):
        while True:
            try:
                text = input(f"line {number}: ")
            except EOFError:
                raise Stop("\nerror: the sheet has more lines than that. No key was written.") from None
            try:
                return take(text)
            except paper.BadLine as error:
                print(f"  line {number} is not right: {error}. Type that line again (Ctrl-C to stop)")
    print("Type the sheet line by line, without the numbers. Capitals and spaces do not matter.")
    sheet, number = ask(1, paper.Sheet), 1
    while sheet.size():
        number += 1
        ask(number, sheet.add)
    try:
        raw = sheet.finish()
    except paper.BadLine as error:
        raise Stop(f"error: {error}. No key was written.") from None
    passphrase = None
    while not args.no_passphrase and sheet.kind != sig.LEAN_SUITE:
        passphrase = _ask("choose a passphrase for the key file (8 characters or more): ")
        try:                                        # (nobody should have to type the sheet again for this)
            sig.check_passphrase(passphrase)
            if _ask("type it again: ") == passphrase:
                break
            print("the two did not match")
        except sig.SignatureError as error:
            print(f"{error}")
    try:
        sig.write_key(args.keyfile, sheet.kind, raw, passphrase)
    except (sig.SignatureError, OSError) as error:
        raise Stop(f"error: {error}. No key was written. Every check on the sheet itself was right, so KEEP IT: this "
                   f"machine could not write or try the key") from None
    print(f"key file: {args.keyfile}" + ("" if passphrase else "  (NOT protected by a passphrase)"))
    print(f"address:  {format_address(address(*sig.public_key(args.keyfile, passphrase)))}")
    print("Compare that with the address on the sheet. The lines are still on this screen: clear it.")
    print("What this key has sent from elsewhere is not known here. If that was in the last days, wait until it "
          "is mined or has expired before you send the same again.")


def _new_passphrase() -> str:
    passphrase = _ask("choose a passphrase for the key file (8 characters or more): ")
    if _ask("type it again: ") != passphrase:
        sys.exit("error: the two did not match; no key was made")
    return passphrase


def cmd_address(args):
    print(format_address(address(*sig.public_key(args.keyfile, _passphrase(args)))))


def _other_network(args, status: dict) -> None:
    """Say so if the node that answers is of another network than was named."""
    if status.get("chain_id") not in (None, _params(args).chain_id.hex()):
        print(f"WARNING: that node is of another network, '{_safe(str(status.get('name')))}', than this command names: {_named(args)}. "
              f"What was said here about anchors and notaries does not hold for it")


def cmd_status(args):
    status = _nodes(args).ask("/status")
    for key, value in status.items():
        print(f"{_safe(key)}: {_safe(value)}")
    _other_network(args, status)


def cmd_check(args):
    """What of all the protections is in place. Changes and sends nothing."""
    count = dict.fromkeys((checkup.GOOD, checkup.LOOK, checkup.BAD), 0)
    for grade, seen, do in checkup.everything(lambda: _params(args), lambda name: not RANDOM_END.search(name), args.keyfiles):
        count[grade] += 1
        print(f"{grade:4}  {seen}" + (f"\n      -> {do}" if do else ""), flush=True)
    if not args.keyfiles:
        print("(no key was looked at: name your key files after 'check')")
    print(checkup.UNSEEN)
    print(f"{count[checkup.GOOD]} good, {count[checkup.LOOK]} to look at, {count[checkup.BAD]} bad")
    if count[checkup.BAD]:
        sys.exit(1)


def cmd_notaries(args):
    """Who of them signs, and what came of it."""
    client = _view(args)()
    signers = client.signers
    if signers is None:
        raise Stop("you have named no notaries for this network. See --notary")
    here = max(client.height, client.likely_height)
    print(f"{signers.needed} of these {len(signers.who)} are enough. The chain has {client.height} blocks"
          + (f", and should be at about {here} by now" if here > client.height + 6 else ""))
    away = 0
    for who in sorted(signers.who):
        last = max((s.target[0] for s in signers.votes[who].values()), default=None)
        if who in signers.later:
            print(f"  {format_address(who)}: signed block {signers.later[who].target[0]} by LATER RULES than this software knows"
                  + ("   <- HAS SIGNED TWO HISTORIES: agree on somebody else" if who in signers.foul else ""))
            away += 1
            continue
        late = last is None or here - last > 6 * EVERY
        away += late
        print(f"  {format_address(who)}: " + ("no signature of late" if last is None else f"last signed block {last}")
              + ("   <- away, or what they sign does not get here" if late else "")
              + ("   <- HAS SIGNED TWO HISTORIES: agree on somebody else" if who in signers.foul else ""))
    for what, named in (("agreed on", signers.agreed), ("final", signers.signed)):
        print(f"newest block {what}: " + (f"{named[0]}, {named[1].hex()}" if named else "none"))
    last = client.final
    if client.height - last > 6 * EVERY:
        print(f"nothing has become final for {client.height - last} blocks (some 16 to 26 are usual)")
    spare = len(signers.who) - signers.needed - away
    print("too few of them sign: nothing becomes final, and work decides" if spare < 0 else
          "if one more is away, nothing becomes final any more" if spare == 0 else f"{spare} more may be away")
    if away:
        print("(a node can keep signatures back, but it cannot make any. Ask another one too, with --node. Or the others have agreed on "
              "another set: ask them for its mark)")
    print(f"the mark of this set: {signers.circle.hex()[:16]}")


def cmd_balance(args):
    reply = _nodes(args).ask(f"/account/{args.address.hex()}")
    with contextlib.suppress(Stop):
        status = _nodes(args).ask("/status")
        _other_network(args, status)
        if status.get("anchor_error"):
            print(f"NOTE: {_safe(str(status['anchor_error']))}")
    print(f"balance: {_safe(reply.get('balance'))}  nonce: {_safe(reply.get('nonce'))}  "
          f"pending: {_safe(reply.get('pending'))}  (the node's word; use verify-balance to check)")


MARK = "   <- NOT VOUCHED FOR, see above"


def cmd_verify_balance(args):
    """Check a balance without believing any node: headers and a proof only."""
    client, nodes = _view(args)(), _nodes(args)
    header = client.confirmed(args.confirmations)

    def held(deep):
        if args.token:
            return nodes.entry(client, token_balance_key(args.token, args.address), deep) or 0, None
        return nodes.account(client, args.address, deep)
    amount, nonce = held(args.confirmations)
    result = f"token balance: {amount}" if args.token else f"balance: {amount}  nonce: {nonce}"
    if args.confirmations:
        try:
            newest = held(0)[0]
        except (Stop, OSError):             # the answer asked for stands without it
            result += "\nwhat the newest block says could not be checked"
        else:
            if newest != amount:
                result += (f"\nin the newest block it is {newest}: the difference is less than {args.confirmations} "
                           f"blocks deep and could still be undone. 'history' shows what it was")
    if client.params.notaries and header.height > client.final:
        try:
            result += (f"\nNOT FINAL: your notaries have signed up to block {client.final}, and there it was "
                       f"{held(client.height - client.final)[0]}" if client.final else
                       "\nNOT FINAL: your notaries have made no block final yet")
        except (Stop, OSError, Invalid):
            result += f"\nNOT FINAL: your notaries have signed up to block {client.final}"
    print(f"by proof, as of height {header.height} ({'final' if header.height <= client.final else f'{args.confirmations} confirmations'}); newest "
          f"block is {client.age} seconds old")
    print(f"this rests on {_how_sure(client)}")
    print(result if client.vouched else result.replace("\n", MARK + "\n", 1) + (MARK if "\n" not in result else ""))
    _not_outdated(client, args)
    if _not_the_one(client):
        _go_by(client, args)


SHALLOW = 6                 # blocks: anything less deep may still be undone (see docs/guide.md, "Known limits")


def cmd_history(args):
    """Who paid an address and what it paid, out of whole blocks."""
    client, nodes, params = _view(args)(), _nodes(args), _params(args)
    top = client.height if args.to is None else min(args.to, client.height)
    low = max(1, top - args.blocks + 1 if args.since is None else args.since)
    if low > top:
        raise Stop(f"error: there is no block {low} yet; the chain is at {client.height}" if low > client.height else
                   f"error: --since {low} is above --to {top}")
    search = wallet.Search(nodes, params, client, args.address)
    search.end = steady() + args.time

    def block_of(header):
        with contextlib.suppress(Stop):
            return nodes.block(params, header, max(0.0, search.end - steady()))
    headers, height = {}, top           # from the newest down: each names the one before it
    try:
        while height >= low:
            headers[height] = search._header(height, headers[height + 1].prev if height + 1 in headers else None)
            height -= 1
    except Stop:
        raise Stop(f"error: no node would show the headers below block {height + 1}. Try again, or ask for less "
                   f"with --since") from None
    events, missing = history.read(headers.__getitem__, block_of, params, args.address, low, top)
    print(f"blocks {low} to {top}, by {_how_sure(client)}")
    unsure, paid = 0, sorted({e.other for e in events if e.other and e.what in ("out", "locked", "given", "refunded", "asked", "vault-out")})
    for e in events:
        if e.what in ("claim?", "vault?") and e.other != args.address:
            unsure += 1
            continue
        deep = client.height - e.height + 1
        unit = "(coin or a token: these blocks do not say)" if e.asset is None else "coin" if e.asset == wallet.ZERO_HASH else f"of token {e.asset.hex()}"
        other = e.other and people.who(e.other, args.address, *paid)
        text = {"mined": f"MINED     {e.amount} coin",
                "in": f"RECEIVED  {e.amount} {unit} from {other}",
                "out": f"paid      {e.amount} {unit} to {other}",
                "locked": f"locked    {e.amount} {unit} by {other} (not received: it can be claimed or go back)",
                "claimed": f"RECEIVED  {e.amount} {unit} that {other} had locked",
                "given": f"paid      {e.amount} {unit} to {other}, who claimed what was locked for them",
                "refunded": f"CAME BACK {e.amount} {unit} that was locked for {other}",
                "lost": f"went back {e.amount} {unit} to {other}, who had locked it for this address",
                "vaulted": f"vault     {e.amount} {unit} put under two keys, the other is {other}",
                "asked": f"asked     {e.amount or 0} {unit} of a vault for {other}" if e.amount else "asked     nothing of a vault any more",
                "vault-in": f"RECEIVED  {e.amount} {unit} from a vault of {other}",
                "vault-out": f"paid      {e.amount} {unit} from its vault to {other}",
                "rescued": f"RESCUED   {e.amount} {unit} from the vault of {other}",
                "unpaid": f"rescued   {e.amount} {unit} from its vault, by {other}",
                "vault?": f"{e.tx.kind} a vault that was made before these blocks, or in one that is missing" if e.tx else "",
                "claim?": "claim or refund of what was locked before these blocks, or in one that is missing"}.get(
                    e.what) or f"sent      {wallet.describe(e.tx, args.address)}"
        seen_final = e.height <= client.final
        print(f"block {e.height}: {text}" + (f"; id {e.tx.txid.hex()}" if e.tx else "")
              + (f"; {'vault' if e.tx.kind in (VAULT, *ON_VAULTS) else 'escrow'} {e.escrow.hex()}" if e.escrow else "")
              + ("   (final)" if seen_final else "   <- NOT FINAL: your notaries have not signed so far" if params.notaries else
                 f"   <- only {deep} deep, may still be undone" if deep < SHALLOW else ""))
    if not events:
        print("nothing")
    if events:
        print("(fees, and what it costs to open an account or an entry, are not in this list)")
    if unsure:
        print(f"NOTE: {unsure} claims, refunds, or things done with vaults, here are of what was put away before block {low}. If any of it was for "
              f"this address, it is not shown; ask from further back with --since")
    if any(e.what == "trade" for e in events):
        print("NOTE: a block does not say what a trade brought; 'verify-balance' shows what there is now")
    if missing:
        raise Stop(f"NOT WHOLE: no node showed block {history.ranges(missing)} in time. What is in there is not known. "
                   f"Ask again, name another --node, or give it longer with --time")
    _go_by(client, args)


def cmd_explore(args):
    """Pages about the chain, for a browser on this machine."""
    from . import explore
    explorer = explore.Explorer(_params(args), _nodes(args), _view(args), _how_sure,
                                lambda client: OUTDATED.format(client.newer) if client.newer else None)
    try:
        server = explore.serve(explorer, args.port)
    except OSError as error:
        raise Stop(f"error: cannot use port {args.port}: {error.strerror}. Name another with --port") from None
    print(f"open http://127.0.0.1:{server.server_port}/ in a browser on this machine. Ctrl-C ends it.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def _not_outdated(client, args) -> None:
    """End in an error if what was printed is not to be gone by: a program
    that reads it looks at that, and not at a warning far above."""
    if client.newer:
        raise Stop(f"do not go by this: {OUTDATED.format(client.newer)}")
    wallet.note_if_alone(_own(args))


def _go_by(client, args) -> None:
    _not_outdated(client, args)
    if not client.vouched:
        raise Stop(f"do not go by this: {_not_the_one(client) or wallet.FIRST_LOOK}")


def _pairs(args) -> tuple:
    if len(args.pay) % 2 or not args.pay:
        sys.exit("give pairs of ADDRESS AMOUNT")
    try:
        pairs = tuple((_addr(to), _amount(amount)) for to, amount in zip(args.pay[::2], args.pay[1::2]))
    except argparse.ArgumentTypeError as error:
        sys.exit(f"error: {error}")
    _look_at_typed(args)
    return pairs


def _all_of_it(args) -> str:
    """What a payment of all that a key's address holds comes to."""
    try:
        to = _addr(args.pay[0])
    except argparse.ArgumentTypeError as error:
        raise Stop(f"error: {error}") from None
    _look_at_typed(args)
    client, nodes, params, sender = _view(args)(), _nodes(args), _params(args), _sender(args)
    if any(e.state == "waiting" for e in sender.waiting()[0]):
        raise Stop("STOPPED: payments from this key are waiting to be mined, so it is not known what will be left. Nothing was sent. Try "
                   "again after the next block or two")
    if args.token:
        held = nodes.entry(client, token_balance_key(args.token, sender.address))
        if not held:
            raise Stop("error: this key holds none of that token. Nothing was sent.")
        return str(held)
    if args.fee is None:
        args.fee = sender.fee_for(((to, 1),), (), None, args.allow_high_fee)
    has = nodes.account(client, sender.address)[0]
    rest = has - args.fee - wallet.opening_cost(nodes, client, params, sender.address, ((to, 1),), (), print)
    if rest <= 0:
        raise Stop(f"error: this key holds {has} coin, and that is not enough for the fee. Nothing was sent.")
    print(f"sends {rest} coin: all that this key holds, but for a fee of {args.fee}")
    return str(rest)


def cmd_send(args):
    if len(args.pay) == 2 and args.pay[1] == "all":
        args.pay[1] = _all_of_it(args)
    _await(args, *_submit(args, _pairs(args), (TRANSFER, args.token) if args.token else ()))


def cmd_issue(args):
    entry, known = _submit(args, action=(ISSUE, args.name.encode(), args.supply))
    print("token id:", H(b"token", entry.tx.txid).hex())
    _await(args, entry, known)


def _pool(args, nodes, client):
    """The pool of `args.token` as of now, by proof."""
    found = nodes.entry(client, pool_key(args.token))
    return None if found is None else exchange.Pool(*found)


def _at_least(expected: int, slip: float) -> int:
    """What to insist on, if the market may move by `slip` percent."""
    return max(1, expected * int(10_000 - 100 * slip) // 10_000)


def _price(pool) -> str:
    return f"{pool.coin / pool.tokens:.6g} coin for one of the token"


def _moved(args, nodes, client, pool, bad) -> None:
    """Stop if the pool's price is not what it was a while ago. Somebody can
    push it just before the user looks, and take it back after they traded:
    what is "expected" then is reckoned from a price that never was one.
    `bad(ratio)`: whether that change, now over then, is one that costs."""
    worst, unknown = None, []
    for ago in LOOK_BACK:
        if client.height - ago < max(1, client.base):
            break
        try:
            then = nodes.entry(client, pool_key(args.token), ago)
        except Stop:
            unknown.append(ago)
            continue
        if then is None:
            print(f"NOTE: this pool was opened less than {ago} blocks ago. Its price is what somebody said, "
                  f"and few have had the time to disagree")
            break
        then = exchange.Pool(*then)
        ratio = pool.coin * then.tokens / (pool.tokens * then.coin)
        change = 100 * max(ratio - 1, 1 / ratio - 1)
        if bad(ratio) and (worst is None or change > worst[0]):
            worst = change, ago, then
    if unknown:
        words = (f"no node says what the price was {' and '.join(map(str, unknown))} blocks ago, so it is not known "
                 f"whether somebody has just pushed it")
        if not args.yes:
            raise Stop(f"error: {words}. Ask another --node, or pass --yes. Nothing was sent.")
        print(f"NOTE: {words}")
    if worst and worst[0] > min(MOVED, args.slip):
        change, ago, then = worst
        words = (f"{ago} block{'s' * (ago > 1)} ago the price was {_price(then)}, and now it is {_price(pool)}: "
                 f"{change:.1f}% apart. If somebody pushed it, to take it back after you, that is lost on top "
                 f"of what --slip allows")
        if change > MOVED and not args.yes:
            raise Stop(f"error: {words}. Look again in some minutes. If it was your own trade, or you take that "
                       f"price, " + ("say what you take with --least" if hasattr(args, "sell_coin") else "pass --yes")
                       + ". Nothing was sent.")
        print(f"NOTE: {words}")


def _new_entries(args, nodes, client, me: bytes, keys) -> int:
    """What storing them costs, once: those of `keys` that are not there yet."""
    return _params(args).entry_cost * sum(nodes.entry(client, key(args.token, me)) is None for key in keys)


def cmd_pool(args):
    client, nodes = _view(args)(), _nodes(args)
    pool = _pool(args, nodes, client)
    if pool is None:
        print("this token has no pool; the first deposit opens one and sets the price")
    else:
        print(f"the pool holds {pool.coin} coin and {pool.tokens} of the token: {_price(pool)}")
        print(f"shares: {pool.shares}, of which {exchange.LOCKED} belong to nobody")
        if args.address:
            shares = nodes.entry(client, share_key(args.token, args.address)) or 0
            print(f"held by that address: {shares}, worth {shares * pool.coin // pool.shares} coin and "
                  f"{shares * pool.tokens // pool.shares} of the token")
    print("this holds by proof, in", _how_sure(client))
    _not_outdated(client, args)


def _trader(args) -> bytes:
    """Whose trade it is: the key's, or the shared account's."""
    if hasattr(args, "policy"):
        return address(MULTI_SUITE, _policy(args.policy))
    return address(*sig.public_key(args.keyfile, _passphrase(args)))


def cmd_trade(args):
    """Sell coin for a token, or the token for coin, to the token's pool."""
    _traded(args, *_submit(args, action=_order(args)))


def cmd_multisig_trade(args):
    _draft(args, (), lambda height, action=_order(args): action)


def _order(args) -> tuple:
    client, nodes = _view(args)(), _nodes(args)
    need_vouched(client, "trading")
    pool = _pool(args, nodes, client)
    if pool is None:
        raise Stop("error: this token has no pool to trade with. Nothing was sent.")
    sells_coin = args.sell_coin is not None
    amount = args.sell_coin if sells_coin else args.sell_token
    alone = exchange.trade(pool, [exchange.Order(sells_coin, amount, 1)])[1][0]
    if alone is None:
        raise Stop("error: that is too little to get anything for. Nothing was sent.")
    expected = alone[1]
    least = _at_least(expected, args.slip) if args.least is None else args.least
    unit = "of the token" if sells_coin else "coin"
    here, there = (pool.coin, pool.tokens) if sells_coin else (pool.tokens, pool.coin)
    worse = 100 - 100 * expected * here / (amount * there)
    print(f"now this would bring {expected} {unit}: {worse:.1f}% less than at the price the pool stands at "
          f"({_price(pool)}). 0.3% is the pool's fee, the rest is because the pool is not endless")
    if worse > POOR_PRICE and args.least is None and not args.yes:
        raise Stop("error: that is a poor price: the pool is small for this amount. Trade less at a time, name the "
                   "--least you take, or pass --yes. Nothing was sent.")
    if args.least is None:
        _moved(args, nodes, client, pool, (lambda ratio: ratio > 1) if sells_coin else (lambda ratio: ratio < 1))
    if sells_coin:
        storage = _new_entries(args, nodes, client, _trader(args), (token_balance_key,))
        if storage:
            print(f"NOTE: this account has none of the token yet. The first costs {storage} coin more, once, for storage, "
                  f"even if only a small part is traded")
        if storage * 100 > amount * POOR_PRICE and not args.yes:
            raise Stop(f"error: that is much for a trade of {amount}. Trade more, or pass --yes. Nothing was sent.")
    print(f"it trades only at a price that brings at least {least} for all of it. If that is to be had for a part, "
          f"a part is traded; what is not comes back. Everybody in a block trades at one price")
    if least > expected:
        print("NOTE: that is more than it would bring now, so it trades only if the price moves your way")
    elif least < expected:
        print(f"others see an order before it is mined, and can trade just before it and back after it. From "
              f"now on that can cost you no more than what you allow: {expected - least} {unit}. A smaller --slip "
              f"allows less")
    return ORDER, args.token, sells_coin, amount, least


def cmd_pool_deposit(args):
    _traded(args, *_submit(args, action=_deposit(args)))


def cmd_multisig_pool_deposit(args):
    _draft(args, (), lambda height, action=_deposit(args): action)


def _deposit(args) -> tuple:
    client, nodes = _view(args)(), _nodes(args)
    need_vouched(client, "a deposit")
    pool, coin, tokens = _pool(args, nodes, client), args.coin, args.tokens
    if pool is None:
        opened = exchange.opening(coin, tokens)
        if opened is None:
            raise Stop("error: that is too little to open a pool with. Nothing was sent.")
        if not args.open:
            raise Stop(f"error: this token has no pool. This deposit would open it and SET THE PRICE, at "
                       f"{_price(opened)}. If others know a better price, they take the difference from you at "
                       f"once. Pass --open if you mean it. Nothing was sent.")
        expected = opened.shares - exchange.LOCKED
        print(f"opening the pool at {_price(opened)}; {exchange.LOCKED} of its shares belong to nobody, for ever")
    else:
        if args.open:
            raise Stop(f"error: this token has a pool already, at {_price(pool)}: there is nothing to open. If that "
                       f"is a price you would trade at, deposit without --open. Nothing was sent.")
        ratio = pool.coin * tokens / (pool.tokens * coin)
        if not 1 - POOR_PRICE / 100 < ratio < 1 + POOR_PRICE / 100 and not args.yes:
            raise Stop(f"error: these two amounts make {coin / tokens:.6g} coin for one of the token, but the pool "
                       f"stands at {_price(pool)}. If the pool is wrong, whoever sets it right takes the "
                       f"difference from those who hold its shares: from you. If it is right, name amounts that "
                       f"fit it, or pass --yes. Nothing was sent.")
        _moved(args, nodes, client, pool, lambda ratio: True)
        got = exchange.deposit(pool, [(coin, tokens, 0)])[1][0]
        if got is None:
            raise Stop("error: that is too little for one share. Nothing was sent.")
        # Only what goes in at this price is offered. With more of one than
        # fits, whoever pushes the price toward that one makes the deposit
        # larger, not smaller, and no least number of shares forbids it.
        expected, coin, tokens = got
        print(f"at the price now ({_price(pool)}) {coin} coin and {tokens} of the token go in; no more than that is "
              f"offered")
        storage = _new_entries(args, nodes, client, _trader(args), (share_key,))
        if storage:
            print(f"NOTE: the first shares cost {storage} coin more, once, for storage")
    print("a share gains the fees of all trades, and loses against simply holding both if the price moves away "
          "and stays there")
    least = _at_least(expected, args.slip) if args.least is None else args.least
    return DEPOSIT, args.token, coin, tokens, least


def cmd_pool_withdraw(args):
    _traded(args, *_submit(args, action=_withdrawal(args)))


def cmd_multisig_pool_withdraw(args):
    _draft(args, (), lambda height, action=_withdrawal(args): action)


def _withdrawal(args) -> tuple:
    client, nodes = _view(args)(), _nodes(args)
    need_vouched(client, "a withdrawal")
    pool, me = _pool(args, nodes, client), _trader(args)
    held = nodes.entry(client, share_key(args.token, me)) or 0
    shares = held if args.shares is None else args.shares
    if pool is None or not 0 < shares <= held:
        raise Stop(f"error: this account holds {held} shares of that pool. Nothing was sent.")
    worth = shares * pool.coin // pool.shares, shares * pool.tokens // pool.shares
    print(f"{shares} shares are worth {worth[0]} coin and {worth[1]} of the token now")
    leasts = [_at_least(n, args.slip) if n else 0 for n in worth]
    return WITHDRAW, args.token, shares, *leasts


def _traded(args, entry, known) -> None:
    """Wait for it, and then say what it came to: worked out here, from the
    pool as proved in the block before, and the block itself."""
    height = _await(args, entry, known)
    if height is None:
        return
    nodes, tx = _nodes(args), entry.tx
    try:
        client = _view(args)()
        block = nodes.block(_params(args), client.at(height), wallet.ROUND_SECONDS)
        before = nodes.entry(client, pool_key(tx.action[1]), client.height - height + 1)
        ours = next(t for t in block.txs if t.sender == tx.sender and t.nonce == tx.nonce)
        done, coin, tokens, shares = trade_outcome(before, block.txs, ours.txid)
    except (Stop, OSError, ValueError, KeyError, TypeError, StopIteration):
        print("what it came to cannot be looked up just now: see 'verify-balance'")
        return
    if done and tx.kind == ORDER and (coin and tokens):
        sold, back, brought = ("coin", coin, f"{tokens} of the token") if tx.action[2] else (
            "of the token", tokens, f"{coin} coin")
        print(f"done IN PART, at the price you named: {tx.action[3] - back} {sold} brought {brought}. For the rest "
              f"there was no room at that price: {back} {sold} came back. To sell that as well, name {back}, not the whole again")
        return
    got = [f"{n} {what}" for n, what in ((coin, "coin"), (tokens, "of the token"), (shares, "shares")) if n]
    print(("done; it brought " if done else "NO TRADE: the least you named was not to be had. Back came ")
          + ", ".join(got) + ("" if done else ". To try the same again, pass --again"))


def cmd_pending(args):
    """What this key has sent that may still be mined."""
    _show_pending(_sender(args), args)


def cmd_multisig_pending(args):
    """What this wallet drafted, signed or sent from a shared account."""
    _show_pending(Shared(_policy(args.policy), _params(args), _nodes(args), _view(args)), args)


def _show_pending(account, args) -> None:
    entries, client = account.waiting()
    if not client.vouched:
        print(f"what is finished cannot be told from this chain. {wallet.FIRST_LOOK}")
    waiting = [e for e in entries if e.state == "waiting"]
    if not waiting:
        print(f"nothing from {account.whose} is waiting to be mined (chain at block {client.height})")
    held, free = {e.tx.nonce for e in waiting}, account.count
    while free in held:
        free += 1
    if free is not None and any(number > free for number in held):
        print(f"number {free} stands empty, and no later one can be mined until it is used: the next "
              f"payment sent will take it (one coin to yourself will do)")
    notes = {"waiting": "", "refused": "REFUSED by nodes, but could still turn up: ",
             "replaced": "replaced by a later version, but could still win: ",
             "beaten": "BEATEN by another with its number, and dead for good once a few more blocks pass: ",
             "lapsed": "EXPIRED, and dead for good once a few more blocks pass: ",
             "drafted": "DRAFTED or signed here, and possible once somebody sends it with enough "
                        "signatures: ",
             "unclear": "NOT KNOWN YET what became of it: "}
    if _params(args).notaries:
        notes = {state: text.replace("once a few more blocks pass", "once your notaries have signed so far") for state, text in notes.items()}
    for e in sorted(entries, key=lambda e: e.tx.nonce):
        tx = e.tx
        print(f"{notes[e.state]}number {tx.nonce}: {wallet.describe(tx, tx.sender)}; fee {tx.fee}; "
              + (f"possible up to block {tx.expires} (chain at {client.height})" if tx.expires
                 else "never expires") + f"; id {tx.txid.hex()}")
        if e.state == "waiting" and tx.kind == CLAIM:
            print("  ITS SECRET IS OUT: if no 'claim' is running for it, run the same claim again now, and leave it running")
    _not_outdated(client, args)


def _still_fits(args, tx: Tx, client) -> None:
    """A trade was reckoned from the price when it was signed or drafted.
    Sent now, it is an offer to everybody to take the difference. Not only
    the price of this moment counts: somebody may have pushed it back to
    what it was, for just as long as this takes. (A withdrawal loses nothing
    by a pushed price: the two reserves are worth least at the true one.)"""
    if tx.kind not in (ORDER, DEPOSIT):
        return
    nodes, offer, best, unknown = _nodes(args), tx.action[2:], None, False
    for ago in (0,) + LOOK_BACK:
        if ago and client.height - ago < max(1, client.base):
            break
        try:
            found = nodes.entry(client, pool_key(tx.action[1]), ago)
        except Stop:
            unknown = True
            continue
        if found is None:
            break
        held = exchange.Pool(*found)
        if tx.kind == ORDER:
            got = exchange.trade(held, [exchange.Order(*offer[:2], 1)])[1][0]
            best = max(best or (0, 0), (got[1] if got else 0, ago))
            continue
        got = exchange.deposit(held, [(*offer[:2], 0)])[1][0]
        best = max(best or (0, 0), (got[0] if got else 0, ago))
        ratio = held.coin * offer[1] / (held.tokens * offer[0])
        if not 1 - POOR_PRICE / 100 < ratio < 1 + POOR_PRICE / 100:
            _or_yes(args, f"it offers {offer[0]} coin and {offer[1]} of the token, which does not fit the pool's price "
                          f"{_when(ago)}, {_price(held)}: others can make more of one go in than you mean")
            break
    if unknown:
        _or_yes(args, "no node says what the price was a while ago, so it is not known whether somebody has just "
                      "pushed it")
    if best and offer[2] * 100 < best[0] * (100 - STALE):
        unit = "shares" if tx.kind == DEPOSIT else "of the token" if offer[0] else "coin"
        _or_yes(args, f"{_when(best[1])} it would have brought {best[0]} {unit}, but it takes as little as {offer[2]}, "
                      f"{100 - 100 * offer[2] / best[0]:.1f}% less: the price has moved since it was made, or that much "
                      f"was allowed then. Others can take that difference")


def _when(ago: int) -> str:
    return f"{ago} block{'s' * (ago > 1)} ago" if ago else "now"


def _or_yes(args, words: str) -> None:
    if not args.yes:
        raise Stop(f"error: {words}. Make a new one at the price of today, or pass --yes. Nothing was sent.")
    print(f"NOTE: {words}")


def cmd_bump(args):
    sender = _sender(args)

    def look(tx, client):
        _still_fits(args, tx, client)
        if tx.kind == CLAIM:
            found = _nodes(args).entry(client, escrow_key(tx.action[1]))
            return None if found is None else _claim_most(_nodes(args), client, sender, found)[0]
    entry, known = sender.replace(args.number, look=look, fee=args.fee,
                                         allow_high_fee=args.allow_high_fee,
                                         expires_in=args.expires_in)
    (_traded if entry.tx.kind in TRADES else _await)(args, entry, known)


def cmd_cancel(args):
    print("offering a payment of nothing to nobody with the same number. If a miner takes it "
          "first, the original can never be mined; if not, the original stands.")
    _await(args, *_sender(args).replace(args.number, cancel=True, fee=args.fee,
                                        allow_high_fee=args.allow_high_fee,
                                        expires_in=args.expires_in))


def cmd_token(args):
    reply = _nodes(args).ask(f"/token/{args.token.hex()}")
    name = bytes.fromhex(str(reply.get("name"))).decode("ascii", "replace")
    issuer = bytes.fromhex(str(reply.get("issuer")))
    if len(issuer) != HASH_LEN:
        raise Stop("error: the node's answer makes no sense")
    print(f"name: {name!r}  supply: {_safe(reply.get('supply'))}  issuer: {format_address(issuer)}")
    print("names are not unique; only the id identifies a token")


def cmd_token_balance(args):
    reply = _nodes(args).ask(f"/tokenbalance/{args.token.hex()}/{args.address.hex()}")
    print("token balance:", _safe(reply.get("balance")))


def cmd_new_secret(args):
    secret = os.urandom(32)
    print("secret (keep it until you claim):", secret.hex())
    print("hash (give it to the other party):", hashlib.sha256(secret).hexdigest())


def cmd_node_secret(args):
    try:
        files.create(args.file, os.urandom(32).hex().encode() + b"\n")
    except OSError as error:
        raise Stop(f"error: cannot make {args.file}: {error.strerror}") from None
    print(f"made {args.file}. Start your node with --answer-secret {args.file}, and bring a copy to your wallet's machine "
          f"by a safe way. There, once: --trust-node http://HOST:PORT --node-secret FILE. From then on every answer of "
          f"that node must prove itself. Who has the file can speak for your node: one for each node, and show it to nobody")


def cmd_lock(args):
    client = _view(args)()
    need_vouched(client, "locking coins")
    deadline = client.height + args.blocks
    asset = args.token or ZERO_HASH
    entry, known = _submit(args, action=(LOCK, asset, args.amount, args.recipient, args.hash,
                                         deadline))
    print("escrow id:", H(b"escrow", entry.tx.txid).hex())
    print(f"claimable with the secret up to and including block {deadline}; "
          f"refundable to you after it")
    print("the secret must be exactly 32 bytes; if the other side of a swap is another kind "
          "of chain, make sure it enforces the same")
    print("in a swap, the party who does not know the secret must set the EARLIER deadline, "
          "with a wide margin")
    _await(args, entry, known)


def _their_side(args, claimer: tuple, payees: dict, nothing: str = "Nothing was locked.") -> tuple:
    """The other party's escrow, read by proof from their network: that it
    is there, deep enough, pays one of `payees` {address: name}, and that `claimer` (suite,
    public key) can pay for the claim. Returns (escrow, seconds in which it
    can be claimed, less the margin for doing so)."""
    their_params = _their_params(args)
    trusted = [wallet.same_url(u) for u in args.trust_their_node or ()]
    if trusted:
        _remember(their_params, trusted)
    own = wallet.own_nodes(their_params)
    own += [u for u in trusted if u not in own]
    their_nodes = Nodes(own + (args.their_node or []))
    if not their_nodes.urls:
        raise Stop(f"error: name a node of the other network with --their-node. {nothing}")
    their_chain = open_view(their_params, their_nodes, own, args.their_allow_stale)
    need_vouched(their_chain, "answering their escrow", f"{nothing} The node named with "
                 f"--their-node may well be the other party's own, and it can make up a whole "
                 f"chain with an escrow in it in seconds. Name a second one (--their-node again) "
                 f"run by somebody else, or your own with --trust-their-node http://HOST:PORT.")
    found = their_nodes.entry(their_chain, escrow_key(args.their_escrow), args.confirmations)
    if found is None:
        raise Stop(f"error: no such escrow on the other network with {args.confirmations} "
                   f"confirmations. {nothing}")
    asset, amount, sender, recipient, hashlock, deadline = found
    if recipient not in payees:
        raise Stop(f"error: that escrow does not pay {' or '.join(payees.values())}, but "
                   f"{format_address(recipient)}. {nothing}")
    # Being paid is worth nothing if the claim cannot be paid for. A coin
    # escrow covers its own claim's fee; a token escrow does not, and it
    # also costs an entry here if this key holds none of that token yet.
    size = _claim_size(their_params, *claimer)
    me = address(*claimer)
    balance, _ = their_nodes.account(their_chain, me)
    least = -(-size * Node.MIN_FEE_RATE // 1000)
    fee = wallet.claim_fee(amount, asset, least, size, least)
    burn = _claim_burn(their_nodes, their_chain, their_params, asset, recipient)
    if asset == ZERO_HASH and recipient == me:
        enough = amount >= fee + burn + MIN_NEW_ACCOUNT
    else:
        enough = balance >= fee + burn
    if not enough:
        raise Stop(f"error: claiming their escrow will cost about {fee + burn} coin on the other "
                   f"network, and the key that is to claim it has {balance} there. {nothing} Get some "
                   f"coin there first: once they claim yours, a claim you cannot pay for is a swap you have lost.")
    # Counted from where their chain should be by now, not from the newest
    # block we were shown: a node can keep back minutes of blocks for free.
    # Our own claim must still have its margin at the end, so that much of
    # their time does not count; of the rest we give them at most half.
    unseen = wallet.blocks_unseen(their_chain, own)
    if unseen is None:
        raise Stop(f"error: on the other network {wallet.NOT_KNOWN}. {nothing}")
    if unseen >= wallet.CLOCK_WRONG:
        raise Stop(f"error: on the other network {wallet.why_unseen(their_chain)} {nothing}")
    if unseen >= wallet.CLOCK_SLOW:
        print(f"NOTE: on the other network {wallet.why_unseen(their_chain)}")
    blocks_left = deadline - wallet.blocks_gone(their_chain, their_params, unseen)
    seconds_left = blocks_left * args.their_spacing
    usable = (blocks_left - CLAIM_MARGIN) * args.their_spacing
    what = "coin" if asset == ZERO_HASH else f"token {asset.hex()}"
    print(f"their escrow, checked by proof ({args.confirmations} confirmations): "
          f"pays {amount} of {what} to {payees[recipient]}, {people.who(recipient)}")
    print(f"  it can be claimed for about {seconds_left} more seconds (to block {deadline} there)")
    if asset != ZERO_HASH:
        print(_token_warning(fee, size, their_params))
    return found, usable


def _swap_blocks(args, usable: int) -> int:
    """How long our own escrow may last: half of what theirs has left."""
    nothing, seconds_left = "Nothing was locked.", usable + CLAIM_MARGIN * args.their_spacing
    # Blocks come at random. With few of them "half the time" means little:
    # at 24 against 12, one swap in six left less than the margin with
    # nobody cheating at all. Counted on both sides, since either may be
    # the one with the slow blocks.
    if usable // 2 // args.spacing < SWAP_MIN_BLOCKS or usable < 2 * SWAP_MIN_BLOCKS * args.their_spacing:
        need = CLAIM_MARGIN + max(2 * SWAP_MIN_BLOCKS,
                                  -(-2 * SWAP_MIN_BLOCKS * args.spacing // args.their_spacing))
        raise Stop(f"error: the other escrow has only {max(seconds_left, 0)} seconds left, too "
                   f"little to lock against safely. {nothing} Ask for one with at least {need} "
                   f"blocks to go once it is {args.confirmations} blocks deep; more is better.")
    return usable // 2 // args.spacing


def _swap_warning(args) -> None:
    print("WHAT THIS CANNOT CHECK: who mines the other network. The more of its mining the other "
          "party has, the faster its deadline can come, and the better their chance of undoing "
          f"the lock you have just seen: with 30% of the mining, about one try in eight at 6 blocks "
          f"deep and one in three at 2 (this one was checked at {args.confirmations}). Ask for more "
          "--confirmations when more is at stake, and do not swap against a network they control.")


def cmd_swap_respond(args):
    """The second half of a swap across two networks, for the party who
    does NOT know the secret. That party carries the risk: if their own
    escrow outlives the other's, the secret-holder can refund one side and
    claim the other. So nothing here is left to judgement. The other
    party's escrow is read by proof from the other network, and this side's
    deadline is set from it: half the time the other escrow has left.
    """
    me = sig.public_key(args.keyfile, _passphrase(args))
    found, usable = _their_side(args, me, {address(*me): "this key"})
    sender, hashlock = found[2], found[4]
    blocks = _swap_blocks(args, usable)
    nothing = "Nothing was locked."
    ours = _view(args)()
    need_vouched(ours, "locking coins here", f"{nothing} {wallet.FIRST_LOOK}")
    my_deadline = ours.height + blocks
    to = args.recipient or sender
    mine_what = f"token {args.token.hex()}" if args.token else "coin"
    print(f"locking {args.amount} of {mine_what} here for {people.who(to)}")
    print(f"  behind the same hash, claimable for about {blocks * args.spacing} seconds "
          f"(to block {my_deadline} here): under half their time, so that once they claim and "
          f"reveal the secret, you still have as long again to claim theirs")
    _swap_warning(args)
    if not args.yes and not _confirm("lock? type yes: "):
        raise Stop("nothing was locked")
    entry, known = _submit(args, action=(LOCK, args.token or ZERO_HASH, args.amount, to, hashlock,
                                         my_deadline))
    print("escrow id:", H(b"escrow", entry.tx.txid).hex())
    print(f"next: run {_on_this(args)}find-secret with this escrow id and --wait. When they claim it, that gives "
          "you the secret; claim theirs at once")
    _await(args, entry, known)


def _claim_size(params: Params, suite: int, pubkey: bytes) -> int:
    return wallet.tx_size(Tx(params.chain_id, suite, pubkey, 0, 0, (), b"",
                             (CLAIM, ZERO_HASH, ZERO_HASH)), sig.SUITES[suite].sig_len)


def _claim_burn(nodes: Nodes, client, params: Params, asset: bytes, payee: bytes) -> int:
    """The storage cost of settling an escrow: what a payee without an
    account, or without an entry for that token, adds to the state."""
    if asset == ZERO_HASH:
        there = nodes.account(client, payee) != (0, 0)
    else:
        there = nodes.entry(client, token_balance_key(asset, payee)) is not None
    return 0 if there else params.entry_cost


def _claim_most(nodes: Nodes, client, sender, found: tuple) -> tuple:
    """(the highest fee that a claim of this escrow can pay, what it burns,
    what the account holds with what the claim brings)."""
    account = nodes.account(client, sender.address)
    has = account[0] + wallet.refund_or_claim_income(found, sender.address, CLAIM)
    burn = _claim_burn(nodes, client, sender.params, found[0], found[3])
    # (An account that is there may be left empty. One that this opens may not.)
    return has - burn - (MIN_NEW_ACCOUNT if account == (0, 0) else 0), burn, has


def _token_warning(fee: int, size: int, params: Params) -> str:
    cost = wallet.starving_cost(fee, size, CLAIM_MARGIN, params)
    return (f"NOTE: this wallet cannot know what a token is worth. A claim paying {fee} can be kept "
            f"out of {CLAIM_MARGIN} blocks for about {cost} coin; if the tokens are worth more than "
            f"that, claim early and pay more with --fee.")


def cmd_find_secret(args):
    """Watch for the claim that opens an escrow here, and show the secret it
    revealed. In a swap this is the moment the clock starts for you."""
    nodes, params, view = _nodes(args), _params(args), _view(args)
    deadline, looked, unread, client = steady() + args.wait, set(), set(), None
    while True:
        try:
            client = view(client, None if client is None else steady() + wallet.ROUND_SECONDS)
            unread = set()
            for height in range(client.height, max(client.base, client.height - args.back, 0), -1):
                header = client.at(height)
                if header.hash in looked:
                    continue
                try:
                    block = nodes.block(params, header, wallet.ROUND_SECONDS)
                except Stop:
                    unread.add(height)          # asked for again next round
                    continue
                looked.add(header.hash)
                for tx in block.txs:
                    if tx.kind == CLAIM and tx.action[1] == args.escrow:
                        print(f"claimed in block {height}. secret: {tx.action[2].hex()}")
                        if not client.vouched:
                            print(f"this chain is {wallet.FIRST_LOOK}")
                        return
        except Stop as stop:
            if steady() >= deadline:
                raise
            print(f"still trying: {stop}")      # a node away or restarting must not end the watch
        if steady() >= deadline:
            raise Stop(f"error: no claim of that escrow in the {len(looked)} blocks read (chain at "
                       f"{client.height})" + (f". {len(unread)} blocks could NOT be read, among them "
                       f"{max(unread)}: ask other nodes" if unread else ""))
        time.sleep(min(2, args.spacing / 2))


def _secret(args) -> bytes:
    """From the prompt unless given: on the command line it is visible to
    every program on this machine and kept in the shell's history."""
    text = args.secret or _ask("the secret, in hex: ").strip()
    try:
        return bytes.fromhex(text)
    except ValueError:
        raise Stop("error: the secret must be hex") from None


def cmd_claim(args):
    """Sending a claim publishes the secret, whether or not the claim
    succeeds. So before anything leaves this machine, check by proof that
    the claim can still succeed with time to spare, on a chain there is
    reason to believe, and pay enough that keeping it out costs more than
    it is worth."""
    args.secret = _secret(args).hex()           # asked for once: nobody may be there the next time
    if args.wait == 0:
        try:
            _claim_once(args)
        except wallet.Done as stop:
            print(stop)
            return
        print("WATCH THIS ONE: it has been given to nodes once, and can be pushed out of their "
              "pending pools. Run the same claim again until it is mined: that is safe, because an "
              "escrow can be settled only once. 'bump' pays more for it.")
        print("accepted by the node, NOT yet mined")
        return
    def out() -> bool:
        return _sender(args).has_shown((CLAIM, args.escrow, bytes.fromhex(args.secret)))
    print("this stays until the claim is mined or its deadline has passed, and gives it to the "
          "nodes again as long as it is not (--wait 0 to leave at once)")
    wallet.see_through(
        lambda: _claim_once(args),
        lambda entry, known, seconds, offered: wallet.await_mined(
            entry, known, _params(args), _nodes(args), _view(args), seconds,
            max(1, args.wait_confirmations), offered=offered),
        10**6 if args.wait is None else args.wait,
        shown=out(), out=out)


NOT_YET = "If they go on with another chain, the claim can still be mined there"


def _past(client, deadline: int) -> bool:
    """Whether that is so for good, as far as anybody can know."""
    return (client.final if client.params.notaries else client.height) >= deadline


def _reached(client, shown: bool) -> int:
    """The height by which it is counted how long an escrow has been missing: for a secret that is out, only what is final."""
    return client.final if client.params.notaries and shown else client.height


def _claim_once(args) -> tuple:
    """Check, sign and send. Returns (entry, blocks known at sending)."""
    secret, nodes, key = _secret(args), _nodes(args), escrow_key(args.escrow)
    sender, action = _sender(args), (CLAIM, args.escrow, secret)
    shown = sender.has_shown(action)        # then nothing is left to protect but the coin
    not_sent = ("The secret is out already, from an earlier claim." if shown else
                "Your own node was given the claim before and did not answer, so the secret MAY be out; it "
                "was not sent again." if sender.may_have_shown(action) else "The secret was NOT sent.")
    client = _view(args)()
    need_vouched(client, "showing the secret", f"{not_sent} {wallet.FIRST_LOOK}", out=shown or args.force)
    found = nodes.entry(client, key)
    if found is None:
        mined, last = sender.claimed_at(action)     # (also one that nobody confirmed having)
        if mined is not None and client.newer:
            raise Stop(f"error: this claim was mined in block {mined}, but only in a chain that others have left, and "
                       f"there it brings nothing: {OUTDATED.format(client.newer)}. With the newer release, run the "
                       f"same claim again at once: whoever locked this can take it back after the deadline")
        if mined is not None:
            deep, need = client.height - mined + 1, max(1, args.wait_confirmations)
            if deep < need and mined > client.final and args.wait != 0:
                raise wallet.Shallow(f"claimed: this claim was mined in block {mined}. Waiting until it is "
                                     f"{need} blocks deep, as asked for")
            raise wallet.Done(f"claimed already: this claim was mined in block {mined}, {deep} deep")
        text = ("error: no such escrow at the chain tip (not mined yet, never made, undone, or already settled"
                + (", perhaps by another claim: whoever sends one, it pays the same person, so "
                   "look at the balance). " if shown else "). ") + not_sent)
        if (wallet.blocks_unseen(client, _own(args)) or 0) >= wallet.CLOCK_SLOW:
            text += " But " + wallet.why_unseen(client)
        if shown and last and _past(client, last):
            raise wallet.Over(text)             # no block could take it any more, were it to come back
        raise wallet.Gone(text, _reached(client, shown))
    asset, amount, _, recipient, hashlock, deadline = found
    if hashlib.sha256(secret).digest() != hashlock:
        raise Stop(f"error: that secret does not open this escrow. {not_sent}")
    if shown and client.height >= deadline and not _past(client, deadline):
        raise Stop(f"error: the chain shown has passed the deadline (block {deadline}), but your notaries have not signed so far. {NOT_YET}")
    if client.height >= deadline:       # before anything that can fail, and be tried again for ever
        raise wallet.Over(f"error: the deadline (block {deadline}) has passed: the chain is at "
                          f"{client.height}. No block could take the claim. {not_sent}")

    remaining = 0

    def last_look(fresh, waiting, rivals):
        """Run just before the claim is signed, after everything that can
        take time. A claim that would queue behind other payments is not
        sent: it could miss the deadline while the secret is already out."""
        need_vouched(fresh, "showing the secret", f"{not_sent} {wallet.FIRST_LOOK}", out=shown or args.force)
        nonlocal remaining
        now = nodes.entry(fresh, key)
        if now is None:
            raise wallet.Gone(f"error: the escrow is not there now. {not_sent}", _reached(fresh, shown))
        # Counted from where the chain should be by NOW, after all that was
        # asked on the way here: a node can keep back minutes of blocks, or
        # its answers, at no cost.
        unseen = wallet.blocks_unseen(fresh, _own(args))
        remaining = max(-1, now[5] - wallet.blocks_gone(fresh, sender.params, unseen or 0))
        known, unseen = unseen is not None, unseen or 0
        if unseen >= wallet.CLOCK_WRONG and not (shown or args.force):
            raise Stop(f"error: {wallet.why_unseen(fresh)} {not_sent} (Or pass --force, if you know that there is "
                       f"time.)")
        if not fresh.newer:
            wallet.note_clock(unseen)
        why = wallet.objection(shown, args.force, remaining, args.margin, fresh.height, deadline,
                               rivals, waiting)
        if why == "over" and fresh.height < deadline and unseen >= wallet.CLOCK_SLOW:
            # (Not final: it is a count, and a clock can be put right.)
            raise Stop(f"error: as far as can be counted no block remains before the deadline (block "
                       f"{deadline}), for {wallet.why_unseen(fresh)} {not_sent}")
        if why == "over" and shown and not _past(fresh, deadline) and fresh.params.notaries:
            raise Stop(f"error: the chain shown has passed the deadline (block {deadline}), but your notaries have not signed so far. "
                       f"{NOT_YET}")
        if why == "over":
            raise wallet.Over(f"error: the deadline (block {deadline}) has passed or is passing: the "
                              f"chain is at {fresh.height}, and its newest block is {fresh.age} seconds "
                              f"old. No block could take the claim"
                              + (". " if shown else ", so it would only give the secret away. ") + not_sent)
        if why:
            raise Stop({
                "late": f"error: only about {remaining} blocks remain before the deadline (block "
                        f"{deadline}); a claim that misses it reveals the secret for nothing. "
                        f"{not_sent} If it is public already, pass --force to send anyway.",
                "rivals": f"error: {rivals} earlier payment(s) from this key were signed and turned down, "
                          f"and whoever kept them could have them mined in place of the claim, which "
                          f"would then take up to {rivals} blocks more. Only about {remaining} remain. "
                          f"{not_sent} Pass --force to send anyway.",
                "waiting": f"error: {waiting} earlier payments from this key are still waiting to be "
                           f"mined, and the claim would have to wait behind them. {not_sent} Try "
                           f"again once they are mined, or pass --force.",
            }[why])
        if not (known or shown or args.force):              # (asked again for as long as there is time)
            raise wallet.NotShown(f"error: {wallet.NOT_KNOWN}. About {remaining} blocks remain before the "
                                  f"deadline, or fewer. {not_sent} Pass --force to go on without.")
        print(f"escrow checked by proof: pays {format_address(recipient)}, "
              + (f"at most {remaining} blocks before the deadline (others follow later rules, and more of their "
                 f"blocks may be there than were counted)" if remaining > 0 and fresh.newer else
                 f"{remaining} blocks before the deadline" if remaining > 0 else
                 "and the deadline is at hand"))
        if recipient != sender.address:
            print("that is NOT this key: this key only pays" + (" the costs" if burn else " the fee") + ", and gets nothing")

        def still():
            left = now[5] - wallet.blocks_gone(fresh, sender.params, unseen)
            if wallet.objection(False, args.force, left, args.margin, fresh.height, deadline, rivals=rivals):
                raise Stop(f"error: only about {left} blocks remain before the deadline (block "
                           f"{deadline}): asking your own node took too long. No other node was shown "
                           f"the claim.")
        return still

    size = sender.size_of((), action)
    usual = sender.fee_for((), action, None, True)
    income = wallet.refund_or_claim_income(found, sender.address, CLAIM)
    most, burn, has = _claim_most(nodes, client, sender, found)
    least = -(-size * sender.floor_rate // 1000)
    own_fee = min(wallet.claim_fee(amount, asset, usual, size, least), most)
    fee = own_fee if args.fee is None else args.fee
    high = most if args.allow_high_fee else min(most, max(wallet.HIGH_FEE_FACTOR * max(least, 1), 10 * own_fee))
    if shown and (args.fee is None or not least <= fee <= high):
        # The secret is out. A slip of the pen must not let the coin go, nor
        # pay away all there is.
        fee = max(least, own_fee)
        if args.fee is not None:
            print(f"NOTE: a fee of {args.fee} is not from {least} to {high}. Going on with {fee}, what this "
                  f"wallet would pay, because the secret is out"
                  + (". To offer more, pass --allow-high-fee as well" if args.fee > high else ""))
    elif fee > most or fee < least:
        raise Stop(f"error: this key cannot pay for the claim: it has {has} coin counting "
                   f"what the escrow pays, storage takes {burn}, and the least fee is "
                   f"{least}. {not_sent}")
    if args.fee is None:
        print(f"paying a fee of {fee} (an ordinary payment would pay {usual}; --fee sets another): once the secret is out, whoever locked this gains by "
              f"keeping the claim out of every block until the deadline, and has to outbid it")
    if burn:
        print(f"besides the fee it costs {burn} coin, once: to open "
              + ("an account" if asset == ZERO_HASH else "an entry for that token")
              + f" for {'this key' if recipient == sender.address else people.who(recipient)}. This key pays that too")
    if asset != ZERO_HASH:
        print(_token_warning(fee, size, sender.params))
    try:
        entry, known = _submit(args, action=action, expires=deadline, fee=fee,
                               allow_high_fee=args.allow_high_fee or shown or fee != args.fee,
                               income=income, burn=burn, before_signing=last_look, regardless=args.force)
        if args.fee is not None and entry.tx.fee != args.fee:
            print(f"NOTE: the claim on its way pays {entry.tx.fee}, not {args.fee}. 'bump' raises it")
        return entry, known
    except wallet.NotShown as stop:
        spare = remaining - (1 if args.force else args.margin)
        stop.until = steady() + spare * sender.params.block_seconds
        raise


def cmd_refund(args):
    client, nodes = _view(args)(), _nodes(args)
    found = nodes.entry(client, escrow_key(args.escrow))
    if found is None:
        raise Stop("error: no such escrow at the chain tip (never made, or already settled)")
    if client.height + 1 <= found[5]:
        raise Stop(f"error: the deadline is block {found[5]} and the chain is at {client.height}; "
                   f"a refund is possible from block {found[5] + 1}")
    income = wallet.refund_or_claim_income(found, _sender(args).address, REFUND)
    _await(args, *_submit(args, action=(REFUND, args.escrow), income=income, burn=_claim_burn(
        nodes, client, _params(args), found[0], found[2])))


def cmd_escrow(args):
    """Read an escrow by proof against block headers, not on a node's word."""
    client, nodes = _view(args)(), _nodes(args)
    found = nodes.entry(client, escrow_key(args.escrow), args.confirmations)
    print(f"by proof; this rests on {_how_sure(client)}")
    if found is None:
        print(f"no such escrow as of {args.confirmations} confirmations "
              f"(never made, not yet confirmed, or already settled). 'history' with the address it paid, or "
              f"the one that made it, shows what became of it")
        _not_outdated(client, args)
        return
    asset, amount, sender, recipient, hashlock, deadline = found
    print(f"asset: {'coin' if asset == ZERO_HASH else asset.hex()}  amount: {amount}")
    print(f"from: {people.who(sender)}\nto:   {people.who(recipient)}")
    print(f"hash: {hashlock.hex()}")
    print(f"deadline: block {deadline} (chain is at {client.height}, newest block "
          f"{client.age} seconds old)")
    _not_outdated(client, args)


# ---- coin under two keys and a waiting time ------------------------------

def _act(args, action: tuple, **more):
    """Send it with a key; or, for a shared account, write the draft."""
    if hasattr(args, "policy"):
        return _draft(args, (), lambda height: action, **more), None
    return _submit(args, action=action, **more)


def _vault(args) -> tuple:
    """(chain, nodes, the vault), or Stop."""
    client, nodes = _view(args)(), _nodes(args)
    found = vaults.look(nodes, client, args.vault)
    if found is None:
        raise Stop("error: no such vault at the chain tip (never made, not mined yet, or emptied: 'history' with the "
                   "address of its owner or rescuer shows which)")
    return client, nodes, found


def _done(args, entry, known) -> None:
    if known is not None:
        _await(args, entry, known)


def cmd_vault_new(args):
    blocks = args.delay or max(1, vaults.DAY // args.spacing)
    me = address(MULTI_SUITE, _policy(args.policy)) if hasattr(args, "policy") else _sender(args).address
    if args.rescue == me:
        raise Stop("error: the rescue key must be another one than the key that asks, or a thief has both. Make one with "
                   "'wallet-new', put it on paper with 'backup', and keep it away from this machine. Nothing was sent.")
    least = MIN_NEW_ACCOUNT + ENTRY_COST + wallet.CLAIM_ROOM
    if not args.token and args.amount < least:
        raise Stop(f"error: a vault should hold at least {least} coin: a new rescue key pays its fee, and for its account, out "
                   f"of what it rescues. Nothing was sent.")
    client = _view(args)()
    need_vouched(client, "filling a vault")
    if args.token:
        holds = _nodes(args).account(client, args.rescue)[0]
        if holds < ENTRY_COST + wallet.CLAIM_ROOM:
            raise Stop(f"error: a rescue of tokens is paid for in coin, and the rescue key's address holds {holds}. Send it "
                       f"{ENTRY_COST + wallet.CLAIM_ROOM - holds} first, and leave that there. More is better: a thief can keep a "
                       f"rescue out by paying miners more than it can. Nothing was sent.")
        print(f"NOTE: a rescue of tokens is paid for in coin that the rescue key's address holds: {ENTRY_COST + wallet.CLAIM_ROOM} for "
              f"EACH vault of tokens it is to rescue. It holds {holds}")
    has = _nodes(args).account(client, me)[0] - (0 if args.token else args.amount) - ENTRY_COST
    if 0 <= has < wallet.CLAIM_ROOM:
        print(f"NOTE: this leaves some {has} coin outside. To ask for anything, and to have it paid, costs an ordinary fee each time, "
              f"and that is paid from outside the vault")
    print(f"filling it costs {ENTRY_COST} coin besides the fee, once")
    if blocks < 60:
        print(f"NOTE: {blocks} blocks are few: whoever has much of the mining power can ask and be paid in blocks they show only "
              f"afterwards, before anybody sees it. A day is the usual waiting time")
    if blocks * args.spacing < 6 * 3600:
        print(f"NOTE: {vaults.about(blocks, args.spacing)} is all the time you will have to see that somebody else asks, and to "
              f"fetch the rescue key")
    print(f"{people.who(args.rescue)} will be able to take ALL of it at any moment. That must be a key of YOURS")
    entry, known = _act(args, (VAULT, args.token or ZERO_HASH, args.amount, args.rescue, blocks))
    tx = getattr(entry, "tx", entry)
    print("vault id:", H(b"vault", tx.txid).hex())
    print("write that id down beside the rescue key: 'vault-rescue' needs both (should it be lost: 'history' with either address and "
          f"--since {max(1, client.height)} finds it)")
    print("now have it watched: 'vault-watch' with that id. A vault that nobody watches only makes a thief wait")
    _done(args, entry, known)


def cmd_vault(args):
    """Read a vault by proof."""
    client, _, v = _vault(args)
    print(f"by proof; this rests on {_how_sure(client)}")
    print(f"holds {vaults.amount(v.amount, v.asset)}")
    print(f"asks:    {people.who(v.owner)}\nrescues: {people.who(v.rescuer)}")
    print(f"waiting time: {v.delay} blocks, {vaults.about(v.delay, args.spacing)}")
    print(vaults.request(v, wallet.height_by_now(client), args.spacing))
    if v.asked:
        print(f"if that is not your doing: {_on_this(args)}vault-rescue RESCUE_KEYFILE {args.vault.hex()}")
    _not_outdated(client, args)


def cmd_vault_ask(args):
    client, _, v = _vault(args)
    if args.amount > v.amount:
        raise Stop(f"error: that vault holds {vaults.amount(v.amount, v.asset)}. Nothing was sent.")
    if v.asked and not args.replace:
        raise Stop(f"STOPPED: {vaults.request(v, wallet.height_by_now(client), args.spacing)}. A vault keeps one request, so this would take its "
                   f"place, and the waiting time would begin again. Say --replace if you mean that. IF THE FIRST IS NOT YOURS, "
                   f"somebody has your key: {_on_this(args)}vault-rescue RESCUE_KEYFILE {args.vault.hex()}. Nothing was sent.")
    rest = v.amount - args.amount
    if v.asset == ZERO_HASH and 0 < rest < MIN_NEW_ACCOUNT + ENTRY_COST + wallet.CLAIM_ROOM:
        raise Stop(f"error: that would leave {rest} coin in the vault, too little to be rescued. Ask for all {v.amount}, or leave "
                   f"at least {MIN_NEW_ACCOUNT + ENTRY_COST + wallet.CLAIM_ROOM}. Nothing was sent.")
    print(f"it can be paid about {v.delay} blocks after this is mined ({vaults.about(v.delay, args.spacing)}): run '{_on_this(args)}vault-pay' then")
    _done(args, *_act(args, (ASK, args.vault, args.amount, args.to)))


def cmd_vault_unask(args):
    _, _, v = _vault(args)
    if not v.asked:
        raise Stop("nothing is asked of that vault. Nothing was sent.")
    print("NOTE: if you did not ask, somebody has your key and can ask again: then only 'vault-rescue' helps")
    _done(args, *_act(args, (ASK, args.vault, 0, ZERO_HASH)))


def cmd_vault_pay(args):
    client, nodes, v = _vault(args)
    if not v.asked:
        raise Stop("error: nothing is asked of that vault: 'vault-ask' comes first. Nothing was sent.")
    if wallet.height_by_now(client) + 1 < v.ready:
        raise Stop(f"error: too early: {vaults.request(v, wallet.height_by_now(client), args.spacing)}. Nothing was sent.")
    print(f"has it pay {vaults.amount(v.asked, v.asset)} to {people.who(v.to)}")
    _done(args, *_act(args, (PAY, args.vault), burn=_claim_burn(nodes, client, _params(args), v.asset, v.to),
                      income=v.asked if v.asset == ZERO_HASH and v.to == v.owner else 0))


def cmd_vault_rescue(args):
    """Everything to the rescue key's own address, now."""
    client, nodes, v = _vault(args)
    if not client.vouched and not args.force:
        raise Stop("STOPPED: nobody this wallet has reason to believe shows this chain, so the vault may not be what it seems. Name "
                   "a node of yours with --trust-node, or two nodes run by different people, each with --node. IF THERE IS NO TIME "
                   "for that, say --force: a rescue shows no secret and can pay nobody but the rescue key. It then offers an "
                   "ordinary fee, unless you give one with --fee and --allow-high-fee. Nothing was sent.")
    coin, action, params = v.asset == ZERO_HASH, (RESCUE, args.vault), _params(args)
    account, burn = nodes.account(client, v.rescuer), _claim_burn(nodes, client, params, v.asset, v.rescuer)
    most = account[0] + (v.amount if coin else 0) - burn - (MIN_NEW_ACCOUNT if account == (0, 0) else 0)
    left = v.ready - wallet.height_by_now(client) - 1 if v.asked else wallet.NEAR + 1      # blocks before the one that can pay the other
    shared = hasattr(args, "policy")
    sender = None if shared else _sender(args)
    if (address(MULTI_SUITE, _policy(args.policy)) if shared else sender.address) != v.rescuer:
        raise Stop(f"error: this is not that vault's rescue key. It is the key of {format_address(v.rescuer)}. "
                   f"Nothing was sent.")
    print(f"takes {vaults.amount(v.amount, v.asset)} to {people.who(v.rescuer)}")
    if burn:
        print(f"besides the fee it costs {burn} coin, once: to open an entry for the rescue key")
    if v.asked and left <= wallet.NEAR:
        print("HURRY: what is asked of it can be paid " + ("NOW" if left <= 0 else f"in {left} block{'s' * (left > 1)}")
              + ". Whichever pays miners more is taken first")

    def fee_at(size, usual, least, before=0):
        if not client.vouched:              # (the amount may be made up, and a share of it would be all there is)
            return max(least, min(usual, most))
        fee = wallet.rescue_fee(v.amount, v.asset, usual, size, least, left, before, most)
        if fee > usual:
            print(f"offers a fee of {fee} (an ordinary payment would pay {usual}; --fee sets another): whoever wants it kept out has "
                  f"to outbid it")
        elif fee < usual:
            print(f"offers a fee of {fee}, half of what is in it, though it may take {usual} to be mined soon. To offer more: --fee")
        return fee
    if shared:
        tx, _ = _act(args, action, income=v.amount if coin else 0, burn=burn, fee_at=fee_at)
        if tx.fee > wallet.HIGH_FEE_FACTOR * max(1, _multi_fee_floor(tx, parse_policy(tx.pubkey))):
            print("that fee is meant: whoever signs has to say --allow-high-fee")
        return
    size, least = sender.size_of((), action), 0
    least = -(-size * Node.MIN_FEE_RATE // 1000)
    waiting = sender.on_its_way(action, account[1])
    before = waiting.tx.fee if waiting else 0
    fee = args.fee if args.fee is not None else fee_at(size, sender.fee_for((), action, None, True), least, before)
    entry = known = None
    if waiting and (args.fee is not None and fee != before or fee >= before + raise_by(before, least)) and client.vouched:
        try:
            entry, known = sender.replace(waiting.tx.nonce, fee=fee, allow_high_fee=args.allow_high_fee or args.fee is None,
                                          expires_in=args.expires_in)
            print(f"it was on its way with a fee of {before}, and now offers {fee}")
        except Stop as stop:
            if args.fee is not None:
                raise
            print(stop)
    elif waiting:
        print(f"it is on its way already, with a fee of {before}. To offer more: --fee")
    if entry is None:
        entry, known = _submit(args, action=action, income=v.amount if coin else 0, burn=burn, fee=fee,
                               allow_high_fee=args.allow_high_fee or args.fee is None, anybody=args.force)
    if args.wait != 0 and client.vouched:
        # "Sent" is not "rescued", and there may be no second evening to find that out.
        if args.wait is None:
            args.wait = 20 * args.spacing
            print(f"watching until it is mined, {args.wait} seconds at the most (--wait 0 to leave at once)")
        try:
            _await(args, entry, known)
        except Stop as stop:
            if vaults.look(nodes, _view(args)(), args.vault) is None:
                raise Stop(f"{stop} The vault is empty now, so it was rescued or paid: 'history {format_address(v.rescuer)}' shows "
                           f"which") from None
            raise Stop(f"{stop} THE VAULT IS NOT RESCUED YET. Run the same command again: it goes on, and offers more when time is "
                       f"short") from None
    else:
        print("accepted by the node, NOT yet mined, so NOT rescued yet. Run the same command again until it says that the vault is "
              "not there")
    print(f"whoever has the other key can still take what its own address holds, and ask for what is in its OTHER VAULTS, if there are "
          f"any. Rescue those too ('history {format_address(v.owner)}' lists them, with --since to look further back), then empty the "
          f"address with 'send KEYFILE NEW_ADDRESS all', and use that key no more")


def _no_guard(why) -> None:
    print(f"\aALARM: this guard CANNOT SEE anything, so nobody stands guard: {why}", flush=True)
    sys.exit(4)


def cmd_vault_watch(args):
    """Stand guard. The exit code tells a script what happened."""
    def alone():
        said = []
        wallet._told.discard(wallet.ALONE)
        wallet.note_if_alone(own, said.append)
        return said[0] if said else None
    try:                # (whatever keeps it from its post, a script that waits for 3 or 4 must hear of it)
        doubtful = _look_at_typed(args)
        if doubtful:        # (a guard that does not start guards nothing, and one that looks away from a thief's address nothing either)
            print("It stands guard all the same, and calls out if something goes to that address too", flush=True)
        view, nodes, own = _view(args), _nodes(args), _own(args)
        guard = vaults.Guard(args.vaults, [a for a in args.expect or () if a not in doubtful], args.spacing)
        client = view()
        need_vouched(client, "standing guard", "It would show you whatever a stranger's node makes up")
        found = [(name, vaults.look(nodes, client, name)) for name in args.vaults]
    except (Stop, OSError, ValueError, KeyError, TypeError) as stop:
        _no_guard(stop)
    for name, v in found:
        if v and v.owner in guard.expected:
            raise Stop("error: --expect with the address of the key that asks would hide a thief who has that key. Have it "
                       "paid to an address with another key, or leave --expect out")
        print(f"vault {name.hex()}: " + (f"holds {vaults.amount(v.amount, v.asset)}; "
                                         f"{vaults.request(v, wallet.height_by_now(client), args.spacing)}" if v else
                                         "not there. If it was made just now, it will be in a block or two"), flush=True)
    print("watching. It ends with 3 when somebody asks or something leaves, and with 4 when it cannot see", flush=True)
    code = vaults.watch(guard, lambda c: view(c, steady() + wallet.ROUND_SECONDS), nodes, alone,
                        steady() + args.time if args.time else float("inf"), lambda text: print(text, flush=True))
    if code == 3 and guard.last_seen:
        print(f"if that is not your doing, somebody has your key: run {_on_this(args)}vault-rescue with the rescue key's file and that id NOW")
    sys.exit(code)


# ---- accounts that need several signatures ------------------------------

def cmd_pubkey(args):
    suite_id, pubkey = sig.public_key(args.keyfile, _passphrase(args))
    print(f"{suite_id}:{pubkey.hex()}")
    print("give this to the others to build a shared account; it is not secret")


def _member(text: str):
    match = re.fullmatch(r"([123]):([0-9a-fA-F]+)", text)
    if not match or len(match.group(2)) != 2 * sig.SUITES[int(match.group(1))].pk_len:
        sys.exit("error: expected public keys as printed by the pubkey command")
    return int(match.group(1)), bytes.fromhex(match.group(2))


def _policy(text: str) -> bytes:
    try:
        raw = bytes.fromhex(text)
    except ValueError:
        raw = b""
    if parse_policy(raw) is None:
        sys.exit("error: that is not a policy as printed by multisig-new")
    return raw


def cmd_multisig_new(args):
    try:
        policy = encode_policy(args.needed, [_member(text) for text in args.pubkeys])
    except ValueError as error:
        sys.exit(f"error: {error}")
    m, members = parse_policy(policy)
    print(f"shared account needing {m} of {len(members)} signatures")
    print("address:", format_address(address(MULTI_SUITE, policy)))
    print("policy: ", policy.hex())
    print("every owner should keep the policy: it is needed to spend, and anyone can "
          "check that it gives this address")


def _read_draft(path: str):
    """(transaction without signatures, {member position: signature}). The
    file may come from anyone, so nothing in it is believed."""
    try:
        draft = json.loads(files.read(path, 8 * 1024 * 1024))
        r = Reader(bytes.fromhex(draft["body"]))
        tx = Tx.read(r, signed=False)
        r.done()
        signatures = {int(i): bytes.fromhex(s) for i, s in draft["signatures"].items()}
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, DecodeError):
        sys.exit("error: that file is not a transaction draft")
    policy = parse_policy(tx.pubkey) if tx.suite == MULTI_SUITE else None
    if policy is None or tx.kind not in (None, TRANSFER, LOCK, VAULT, *ON_VAULTS, *TRADES) or (
            tx.kind not in (None, TRANSFER) and tx.outputs):
        sys.exit("error: that file is not a shared-account payment")
    if tx.kind in TRADES and not all(tx.action[2:3] if tx.kind == WITHDRAW else
                                     tx.action[3:5] if tx.kind == ORDER else tx.action[2:4]):
        sys.exit("error: that draft trades nothing, or names nothing for it: no block could take it")
    message, good = tx.signing_message(), {}
    for index, signature in signatures.items():     # keep only signatures that verify
        if 0 <= index < len(policy[1]) and sig.verify(*policy[1][index], message, signature):
            good[index] = signature
    return tx, policy, good


def _swap_note(path: str):
    """What the draft says of the escrow it answers, or None. Not believed:
    it says only where to look, before the draft is sent."""
    try:
        return json.loads(files.read(path, 8 * 1024 * 1024)).get("swap")
    except (OSError, ValueError, AttributeError, RecursionError):
        return None


def _write_draft(path: str, tx: Tx, signatures: dict, swap: dict = None) -> None:
    files.replace(path, json.dumps({
        "body": tx.body().hex(), **({"swap": swap} if swap is not None else {}),
        "signatures": {str(i): s.hex() for i, s in sorted(signatures.items())}}).encode())


def _multi_fee_floor(tx: Tx, policy) -> int:
    m, members = policy
    size = len(tx.body()) + sum(sorted(1 + sig.SUITES[suite].sig_len for suite, _ in members)[-m:])
    return -(-size * Node.MIN_FEE_RATE // 1000)


def _describe(args, tx: Tx, policy, signatures: dict) -> None:
    m, members = policy
    if tx.kind == LOCK:
        _describe_lock(tx)
        print(f"signatures: {len(signatures)} of the {m} needed")
        return
    unit = f"of token {tx.action[1].hex()}" if tx.kind == TRANSFER else "coin"
    print(f"from shared account {people.who(tx.sender)}  (payment number {tx.nonce})")
    if tx.kind in TRADES:
        _describe_trade(tx)
    if tx.kind == VAULT or tx.kind in ON_VAULTS:
        print(f"  {wallet.describe(tx)}")
        if tx.kind in ON_VAULTS:
            print(f"  A draft cannot prove what that vault holds, nor what is asked of it now. See for yourself before you sign: vault "
                  f"{tx.action[1].hex()}")
        if tx.kind == VAULT:
            print("  Whoever has the key of that address can take all of it. Make sure, on a screen you trust, that it is yours")
    for to, amount in tx.outputs:
        print(f"  pays {amount} {unit} to {people.who(to)}")
    print(f"  fee {tx.fee} coin; " + (f"can be mined up to block {tx.expires}" if tx.expires
                                       else "NEVER EXPIRES"))
    params, others = _params(args), len({to for to, _ in tx.outputs if to != tx.sender})
    if others and params.entry_cost and tx.kind in (None, TRANSFER):
        most = min(others, params.max_new or others)
        print(f"  and {params.entry_cost} coin more for each of them that holds nothing"
              + (" of it" if tx.kind else "") + f" yet: up to {most * params.entry_cost}")
    print(f"signatures: {len(signatures)} of the {m} needed")


def _describe_trade(tx: Tx) -> None:
    """What it brings comes to this same account, whoever drafted it. So the
    price is all there is to judge, and no machine that signs can know it."""
    print(f"  {wallet.describe(tx)}")
    if tx.kind == ORDER:
        _, _, sells_coin, amount, least = tx.action
        coin, tokens = (amount, least) if sells_coin else (least, amount)
        print(f"  so at the worst it {'pays' if sells_coin else 'gets'} {coin / tokens:.6g} coin for one of the token")
    elif tx.kind == DEPOSIT:
        _, _, coin, tokens, least = tx.action
        most = isqrt(coin * tokens)
        print(f"  these amounts make {coin / tokens:.6g} coin for one of the token. If the token has no "
              f"pool by then, that SETS THE PRICE")
        print(f"  they are worth {most} shares in a new pool, and fewer in one that has earned fees; it accepts "
              f"{least}, {100 * least / max(1, most):.3g}% of that")
        if least < most * 0.9:
            print("  WARNING: that is little. If the pool is not an old one, whoever wrote this can push the price "
                  "as it goes in, and take the difference. Do not sign unless you know why it is so")
    elif tx.kind == WITHDRAW:
        print("  Those two amounts are the least it brings. What it brings is the shares' part of the pool then")
        return
    print("  Compare that with the price today, on a screen you trust: whoever wrote this draft may be on the "
          "other side of the trade")


def _describe_lock(tx: Tx) -> None:
    """All a signer must judge. Their screen may be the only one that has
    not been tampered with."""
    _, asset, amount, recipient, hashlock, deadline = tx.action
    what = "coin" if asset == ZERO_HASH else f"of token {asset.hex()}"
    print(f"from shared account {people.who(tx.sender)}  (payment number {tx.nonce})")
    print(f"  LOCKS {amount} {what}")
    print(f"  for {people.who(recipient)}, who gets it by showing a secret, up to block {deadline}")
    print(f"  hash of the secret: {hashlock.hex()}")
    print(f"  not claimed by then, it can be sent back to this account")
    until = f"can be mined up to block {tx.expires}" if tx.expires else "NEVER EXPIRES"
    print(f"  fee {tx.fee} coin; {until}; escrow id {H(b'escrow', tx.txid).hex()}")
    print("  In a swap, compare that hash with the one in THEIR escrow, on a screen you trust. If it is "
          "another, they can take this and you learn nothing that opens theirs.")


def cmd_multisig_draft(args):
    outputs, action = _pairs(args), ((TRANSFER, args.token) if args.token else ())
    _draft(args, outputs, lambda height: action)


def cmd_multisig_lock(args):
    """An escrow from a shared account, or from a key that is never online.
    Claims and refunds need no such thing: whoever sends one, what is locked
    goes where the escrow says. So any everyday key can send them."""
    tx = _draft(args, (), lambda height: (LOCK, args.token or ZERO_HASH, args.amount, args.recipient,
                                          args.hash, height + args.blocks))
    print(f"the deadline is block {tx.action[5]}, counted from now: what signing takes comes off it. "
          f"Once it is mined, look at it with 'escrow'. A 'refund' after the deadline can be sent with "
          f"any key: the coin comes back to the shared account.")


def _claimer(args) -> tuple:
    return sig.public_key(args.claim_key, None if not sig.is_encrypted(args.claim_key) else
                          _ask("passphrase for the claim key's file: "))


def cmd_multisig_swap(args):
    """The second half of a swap, from a shared account or a key that is
    never online. The same checks as `swap-respond`, and again just before
    it is sent: signing takes hours, and their escrow may be gone by then."""
    policy = _policy(args.policy)
    claimer = _claimer(args)
    shared = address(MULTI_SUITE, policy)
    found, usable = _their_side(args, claimer, {
        shared: "the shared account", address(*claimer): "the claim key"}, "No draft was written.")
    blocks, to = _swap_blocks(args, usable), args.recipient or found[2]
    note = {"network": args.their_network, "bits": _their_params(args).difficulty_bits,
            "spacing": args.their_spacing, "memory": args.their_memory, "rules": args.their_rules,
            "escrow": args.their_escrow.hex(), "confirmations": args.confirmations,
            "claimer": [claimer[0], claimer[1].hex()]}
    tx = _draft(args, (), lambda height: (LOCK, args.token or ZERO_HASH, args.amount, to, found[4],
                                          height + blocks), note)
    print(f"claimable for about {blocks * args.spacing} seconds from now (to block {tx.action[5]} here), "
          f"under half the time theirs has: sign and send it soon, for they need some of it. Their "
          f"escrow is looked at again when this is sent")
    _swap_warning(args)


def _check_lock(args, tx: Tx, shared: Shared) -> dict:
    """Before a lock is sent: what is it for, and does that still stand? The
    draft has been through many hands. What it says of the other escrow is
    signed by nobody, so it is believed only if this wallet wrote it. From
    anybody else it says where to look, and the user says the rest."""
    state, noted = shared.standing(tx)
    written = _swap_note(args.file)
    if noted == {} and written:         # drafted here as one that answers nothing. Then what is this?
        noted = None
    if noted and noted != written:
        print("NOTE: what the draft now says about the escrow it answers is not what this wallet wrote. "
              "Somebody changed it. Going by what this wallet wrote.")
    note, ours = (written, False) if noted is None else (noted, True)
    if note is None and noted is None:
        print("NOT CHECKED: this draft was not written here, and does not say that it answers an escrow of "
              "theirs. That is right only for the FIRST half of a swap, whose secret is yours. If it is the "
              "second, stop: somebody took the note out, and what you lock can be taken for nothing.")
    if note or note is not None and not ours:
        try:
            _check_swap(args, tx, note, ours)
        except Stop as stop:
            if state in ("waiting", "unclear", "settled"):
                raise Stop(f"{stop}\nBUT THIS LOCK WAS SENT EARLIER, and may be mined, or be already. "
                           f"{_next_in_swap(args, tx, note)}") from None
            raise
    if not ours and not args.yes and not _confirm("send this lock? type yes: "):
        raise Stop("Nothing was sent.")
    return note


def _next_in_swap(args, tx: Tx, note: dict) -> str:
    mine_id, theirs = H(b"escrow", tx.txid).hex(), f"network {_safe(note.get('network'))}"
    with contextlib.suppress(Stop, ValueError, KeyError, TypeError):
        whole = networks.fill({key: int(str(note[key])) for key in SETTINGS[:4] if key in note})
        if note["network"] not in networks.load()[1]:       # (then the name alone means another one)
            theirs += f" ({networks.words(whole)})"
    return (f"Next: run '{_on_this(args)}find-secret {mine_id} --wait 100000' and leave it running. As soon as "
            f"they claim, it shows the secret: then claim theirs AT ONCE with the claim key, escrow "
            f"{_safe(note.get('escrow'))} on {theirs}. If they never claim, refund yours from block "
            f"{tx.action[5] + 1} on")


def _check_swap(args, tx: Tx, note: dict, ours: bool) -> None:
    """Whether what the draft answers is still there, with time enough."""
    nothing = "Nothing was sent."
    try:
        args.their_network, args.their_bits, args.their_spacing = str(note["network"]), *(
            _count(1, 10**6)(str(note[name])) for name in ("bits", "spacing"))
        args.their_memory = int(str(note.get("memory", 0)))         # (drafts from before had none)
        args.their_rules = int(str(note.get("rules", FIRST_EDITION)))
        args.their_escrow = _id(str(note["escrow"]))
        if not ours and not networks.plain(args.their_network):
            raise ValueError("its name could change what is shown here")
        confirmations = _count(1, 10**6)(str(note["confirmations"]))
        claimer = int(note["claimer"][0]), bytes.fromhex(note["claimer"][1])
        if claimer[0] not in sig.SUITES:
            raise ValueError("unknown kind of key")
        _their_params(args)                     # (raises if there can be no such network)
    except (KeyError, ValueError, TypeError, IndexError, argparse.ArgumentTypeError):
        raise Stop(f"error: the draft's note about their escrow cannot be read. {nothing}") from None
    said = {key: getattr(args, "their_" + key) for key in SETTINGS[:4]}
    whole = networks.settle(args.their_network, said, "their-", who="the draft says")[1]
    if whole["aggregate"]:
        raise Stop(f"error: the draft says that their escrow is on a network of --aggregate. There are no swaps with those. {nothing}")
    if not ours:
        # Whoever can change the note could name a key of their own, an
        # escrow with fewer confirmations, or one they made on this network.
        if not args.claim_key or args.their_amount is None:
            raise Stop(f"error: this wallet did not write what the draft says about their escrow, so that "
                       f"is only somebody's word. Name the key that is to claim theirs (--claim-key KEYFILE) and "
                       f"what they are to pay (--their-amount N, and --their-token ID if it is a token), "
                       f"and it is checked against that. {nothing}")
        claimer = _claimer(args)
        if _their_params(args).chain_id == tx.chain_id:
            raise Stop(f"error: the draft says that their escrow is on this same network. {nothing}")
        if args.their_network not in networks.load()[1]:
            # With the right name and easier work it would be a chain that whoever changed the note made alone.
            raise Stop(f"error: this wallet did not write the draft, and it says that their escrow is on the network "
                       f"'{_safe(args.their_network)}', number {networks.number(args.their_network, whole)}. That is only somebody's word. Ask "
                       f"somebody on that network for its name and number. If both are the same, keep it once: --network "
                       f"{shlex.quote(args.their_network)} {networks.words(whole)} network-keep. {nothing}")
        confirmations = max(confirmations, 6)
    args.confirmations = max(confirmations, args.confirmations or 0)
    found, usable = _their_side(args, claimer, {
        tx.sender: "the shared account", address(*claimer): "the claim key"}, nothing)
    if not ours and (found[0] != (args.their_token or ZERO_HASH) or found[1] < args.their_amount):
        raise Stop(f"error: their escrow does not hold the {args.their_amount} of "
                   f"{args.their_token.hex() if args.their_token else 'coin'} that you say they are to pay. "
                   f"{nothing}")
    if tx.kind != LOCK or found[4] != tx.action[4]:
        raise Stop(f"error: their escrow opens with another secret than this one. {nothing}")
    ours = _view(args)()
    need_vouched(ours, "locking coins here", nothing)
    left = (tx.action[5] - ours.height) * args.spacing
    # Drafted at half. Blocks come at random, so a little less will do; what
    # counts is how long we have once they have claimed at the last moment.
    if usable - left < max(SWAP_MIN_BLOCKS * args.their_spacing, 3 * left // 4):
        raise Stop(f"error: their escrow can be claimed for {max(usable, 0)} more seconds and this one for "
                   f"{left}: too little would be left to claim theirs after they claim this. {nothing} "
                   f"Draft it again.")


def _draft(args, outputs: tuple, action_at, swap: dict = None, income: int = 0, burn: int = 0, fee_at=None) -> Tx:
    """`fee_at(size, usual, least)`: what to pay, unless the user said."""
    policy = _policy(args.policy)
    m, members = parse_policy(policy)
    params, nodes = _params(args), _nodes(args)

    def build(client, free, number, waiting):
        here = wallet.height_by_now(client)
        action = action_at(here)
        size = (len(Tx(params.chain_id, MULTI_SUITE, policy, number, 0, outputs, b"", action).body())
                + sum(sorted(1 + sig.SUITES[suite].sig_len for suite, _ in members)[-m:]))
        fee = wallet.choose_fee(size, args.fee, nodes.fee_rates(), Node.MIN_FEE_RATE,
                                args.allow_high_fee, print)
        if fee_at and args.fee is None:
            fee = fee_at(size, fee, -(-size * Node.MIN_FEE_RATE // 1000))
        last = here + args.expires_in
        if action[:1] == (LOCK,):
            last = min(last, action[5] - 1)     # no block can take it from its deadline on
        elif action[:1] and action[0] in TRADES:
            last = min(last, here + TRADE_DAYS * 86_400 // params.block_seconds)      # or nobody signs it
        tx = Tx(params.chain_id, MULTI_SUITE, policy, number, fee, outputs, b"", action, last)
        if wallet.coin_needed(tx, params) + wallet.opening_cost(nodes, client, params, address(MULTI_SUITE, policy),
                                                                outputs, action, print, waiting) + burn > free + income:
            raise Stop(f"error: insufficient balance: the account has {free} to spare. No draft was "
                       f"written.")
        return tx
    tx = Shared(policy, params, nodes, _view(args)).draft(build, args.again, swap or {})
    _write_draft(args.file, tx, {}, swap)
    _describe(args, tx, (m, members), {})
    print(f"draft written to {args.file}; pass it to {m} of the owners to sign")
    return tx


def cmd_multisig_sign(args):
    """Show exactly what the draft would do, then add this key's signature.
    The draft may have been written by someone else: read it before agreeing."""
    tx, policy, signatures = _read_draft(args.file)
    if tx.chain_id != _params(args).chain_id:
        sys.exit("error: this draft is for a different network (check --network, --bits, --spacing, --memory, --rules)")
    suite_id, pubkey = sig.public_key(args.keyfile, _passphrase(args))
    if (suite_id, pubkey) not in policy[1]:
        sys.exit("error: this key is not one of the shared account's owners")
    _describe(args, tx, policy, signatures)
    note = _swap_note(args.file)
    if tx.kind == LOCK:
        print("  the draft says that it answers their escrow "
              f"{wallet.safe(note.get('escrow'))} on network {wallet.safe(note.get('network'))}. This machine "
              f"cannot check that: look at that escrow on another screen" if isinstance(note, dict) else
              "  the draft does not say that it answers an escrow of theirs: right only for the first half of "
              "a swap, whose secret is yours")
    floor = _multi_fee_floor(tx, policy)
    if tx.fee > wallet.HIGH_FEE_FACTOR * max(floor, 1) and not args.allow_high_fee:
        sys.exit(f"error: this draft's fee of {tx.fee} is more than {wallet.HIGH_FEE_FACTOR} times the "
                 f"usual minimum ({floor}). Not signed. Pass --allow-high-fee if you mean it.")
    if tx.kind in TRADES and tx.expires and not args.never_expires:
        spacing = _params(args).block_seconds
        now = args.chain_height or max(0, int(time.time()) - _params(args).genesis_time) // spacing
        if tx.expires > now + (TRADE_DAYS + 1) * 86_400 // spacing:
            sys.exit(f"error: this trade could still be sent in {(tx.expires - now) * spacing // 86_400} days, at a "
                     f"price of today: whoever holds the draft would wait until that is good for them. Not signed. "
                     f"Ask for one that ends sooner. (How many blocks there are now is reckoned from this machine's "
                     f"clock; if you know better, give --chain-height.) Or pass --never-expires if you mean it.")
    if not tx.expires and not args.never_expires:
        sys.exit("error: this draft never expires, so whoever holds it could send it years from now. "
                 "Not signed. Ask for one that does, or pass --never-expires if you mean it.")
    params = _params(args)
    most = 1000 + 4 * max(0, int(time.time()) - params.genesis_time) // params.block_seconds
    if args.chain_height > most:
        sys.exit(f"error: --chain-height {args.chain_height} cannot be right: by this machine's clock the "
                 f"chain has {most // 4} blocks or so. Not signed.")
    shared = Shared(tx.pubkey, params)
    shared.about_to_sign(tx, args.again, args.chain_height)
    people.look(args.keyfile)
    for addr in people.compare([to for to in wallet.recipients(tx) if to != tx.sender], args.compared):
        _say_new(addr)
    if not args.yes:
        if not _confirm("sign this payment? type yes: "):
            sys.exit("not signed")
    shared.signed(tx, args.again, args.chain_height)
    index = policy[1].index((suite_id, pubkey))
    signatures[index] = sig.sign(args.keyfile, tx.signing_message(), _passphrase(args))
    _write_draft(args.file, tx, signatures, _swap_note(args.file))
    print(f"signed; the draft now has {len(signatures)} of the {policy[0]} signatures needed")


def cmd_multisig_send(args):
    tx, policy, signatures = _read_draft(args.file)
    if tx.chain_id != _params(args).chain_id:
        sys.exit("error: this draft is for a different network")
    _describe(args, tx, policy, signatures)
    if len(signatures) < policy[0]:
        sys.exit(f"error: {policy[0] - len(signatures)} more valid signatures are needed")
    chosen = dict(sorted(signatures.items())[:policy[0]])
    full = Tx(tx.chain_id, tx.suite, tx.pubkey, tx.nonce, tx.fee, tx.outputs,
              encode_multi_sig(chosen), tx.action, tx.expires)
    if not verify_tx(full):
        sys.exit("error: the assembled transaction does not verify")
    shared = Shared(tx.pubkey, _params(args), _nodes(args), _view(args))
    people.look()
    for addr in people.compare([to for to in wallet.recipients(tx) if to != tx.sender], args.compared):
        _say_new(addr)
    note = _check_lock(args, tx, shared) if tx.kind == LOCK else None
    if tx.kind in TRADES:
        client = shared.view()
        need_vouched(client, "sending a trade")
        _still_fits(args, tx, client)
    try:
        entry, known = shared.send(full, args.again)
        print(f"sent; transaction id: {full.txid.hex()}")
        if tx.kind in TRADES:
            _traded(args, entry, known)
        else:
            _await(args, entry, known)
    finally:
        # However it ended, if anybody may have it: whoever does not watch
        # for the secret now loses all that is locked.
        with contextlib.suppress(Stop, OSError):
            if note and shared.standing(tx)[0] in ("waiting", "unclear", "settled", "refused"):
                print(_next_in_swap(args, tx, note))


CHEAP_WORK = ("NOTE: others can reach this network, and with --memory 0 its proof of work is plain SHA-256. One graphics "
              "card makes as many tries as thousands of these nodes, and whoever makes most of the tries can undo "
              "payments. A network started without that takes most of the advantage away. (It is part of what a "
              "network is: this one cannot be changed.)")


RANDOM_END = re.compile(r"-[0-9a-f]{16}\Z")
GUESSED = ("NOTE: others can reach this network, and its name can be guessed. A chain begins at its name. So anybody can have "
           "mined one for it in advance, for as long as they liked, and show it when yours is young: then payments of its "
           "first hours or days are undone. For a network with others, make a name with 'network-new' and use it everywhere")


def cmd_network_new(args):
    """A name that nobody can have known before."""
    name = f"{args.name}-{os.urandom(8).hex()}"
    print(f"{name}\nGive this name to every node and wallet: --network {name}\nOr say it once on each machine, and with it --bits, "
          f"--spacing and --memory if you choose others: --network {name} network-use\nNobody can have prepared a chain for it. "
          f"So start mining soon after you show it to others")


def _keep(args, use: bool):
    if not args.network_said:
        raise Stop(f"error: which one? --network NAME goes before '{'network-use' if use else 'network-keep'}', and its settings if they are not "
                   f"the usual ones ('networks' shows what is kept)")
    if args.network_trouble:
        raise Stop(args.network_trouble)
    name, whole = args.network, {key: getattr(args, key) for key in SETTINGS}
    with networks.changing() as (used, kept):
        if kept.get(name, whole) != whole:      # (another window was quicker)
            raise Stop(f"error: the network '{_safe(name)}' is kept with other settings already. Nothing was changed")
        new, first = name not in kept, not use and not kept and name != networks.DEFAULT
        if first:                               # (whoever goes by the usual one must not be stopped by this)
            used, kept = networks.DEFAULT, {networks.DEFAULT: networks.fill({})}
        networks.save(name if use else used, {**kept, name: whole})
    if use:
        print(f"from now on commands on this machine that name no network speak of '{_safe(name)}'"
              + (f" (and no more of '{_safe(used)}'; that one is kept)" if used not in (None, name) else ""))
    else:
        print(f"'{_safe(name)}' is kept: its name is enough from now on"
              + (f". Commands that name no network speak of '{networks.DEFAULT}', as before" if first else ""))
    print(f"settings: {networks.words(whole)}{' (kept)' if new else ' (as before)'}")
    print(f"number of this network: {networks.number(name, whole)}. Everybody on it must see the same name and the same number. If "
          f"somebody does not, a letter or a setting differs")
    print(f"for the others: python3 -m hashchain --network {shlex.quote(name)} {networks.words(whole)} network-use")


def cmd_network_use(args):
    """Keep this network, and go by it from now on."""
    _keep(args, True)


def cmd_release_sign(args):
    """The publisher's part."""
    line_, count, into = release.make(args.archive, args.keyfile, _passphrase(args), args.number, args.words)
    print(f"signed: release {args.number}, {count} files. Put the two files in {_safe(into)} into the project, and publish them with it\n"
          f"your key as users need it (the same for every release; say it in other places than the one where the program is, since a thief of "
          f"one place has that alone):\n{line_}")


def cmd_release_check(args):
    number, words, count, into = release.check(args.source, args.by or "", args.into or "")
    print(f"GENUINE: release {number} ({_safe(words)}), {count} files signed by the publisher you go by.\nIt is in the new folder {_safe(into)}: use "
          f"that, and delete what you downloaded, which may hold more than was signed\n(who published it is known now, not that it is free of faults)")


def cmd_keep_copy(args):
    """What this wallet was told, for another machine."""
    held = keep.make(args.file, args.keyfile, _passphrase(args))
    print(f"written: {_safe(args.file)}, signed with this key. In it: {len(held['networks'])} networks, notaries of {len(held['notaries'])}, "
          f"{len(held['anchors'])} anchors, {len(held['names'])} names, and whom you paid. Keep it on another disk, and make a new one when any of "
          f"that changes.\nNot in it: your keys ('backup'), what they paid (the .sent file beside each), and which nodes are your own.\n"
          f"It is not encrypted: whoever finds it can read whom you know.")
    if keep.same_disk(args.file):
        print("NOTE: that file is on the same disk as what it is a copy of. It would be gone with this machine: write one to another disk", file=sys.stderr)
    for path in keep.shared_records():
        print(f"What a shared account paid is not in it either. Copy this file too, into the same folder on the new machine, or it will not notice "
              f"when the same is paid twice: {_safe(path)}")
    for number in keep.nameless(held):
        print(f"WARNING: notaries or an anchor are kept for a network whose name and settings are not: number {number[:16]}. Without these they will "
              f"be of no use. Say 'network-keep' for it, and make the copy again", file=sys.stderr)


def cmd_take_copy(args):
    """Show it, and with --take add it to what is here."""
    found = keep.read(args.file, args.keyfile, _passphrase(args))
    print(f"signed with this key. Made on {time.strftime('%d %B %Y, %H:%M', time.localtime(found['made']))}. In it:")
    for text in keep.lines(found):
        print(f"  {_safe(text)}")
    if not args.take:
        print("Nothing was changed. If the notaries were replaced since that day, or you have a newer copy, do not take this one. To take it: the same "
              "command with --take")
        return
    doubtful, used = keep.take(found, args.compared), networks.load()[0]
    print("taken. Your own nodes are not in it (name each with --trust-node), nor what a key or a shared account has paid (the .sent files)")
    if found["used"] and used != found["used"]:
        print(f"Commands here that name no network speak of '{_safe(used)}', as before, and not of '{_safe(found['used'])}': 'network-use' changes that")
    for addr, other in doubtful:
        print(f"WARNING: this was paid or named on this machine, and looks like one that you knew before, and is another:\n  here       {people.who(addr)}\n"
              f"  known      {format_address(other)}\nCompare all of it with what they gave you", file=sys.stderr)


def cmd_name_add(args):
    people.look()
    paid = people.known(args.address)[1]
    people.add(args.name, args.address, args.compared)
    if not paid:
        print("(No payment to it is known here. If you paid them with a key that lies in another folder, that was not looked at: compare all of "
              "the address with what they gave you)")
    print(f"kept: @{args.name.lower().removeprefix('@')} is {format_address(args.address)}")


def cmd_name_forget(args):
    people.forget(args.name)
    print("forgotten")


def cmd_names(args):
    people.look()
    names, used = people.load()
    for name in sorted(names):
        print(f"@{name}  {format_address(names[name])}")
    others = [a for a in used if a not in names.values()]
    for addr in others if args.all else ():
        print(people.who(addr))
    print(f"{len(names) or 'no'} names; {len(others)} more addresses are known because you paid or used them" + ("" if args.all or not others else
          " (--all shows them)"))


def cmd_network_keep(args):
    """Keep it, and go by the same one as before."""
    _keep(args, False)


def cmd_network_forget(args):
    if not args.network_said:
        raise Stop("error: which one? --network NAME goes before 'network-forget'")
    with networks.changing() as (used, kept):
        if args.network_said not in kept:
            raise Stop(f"error: no network '{_safe(args.network_said)}' is kept here")
        del kept[args.network_said]
        networks.save(None if used == args.network_said else used, kept)
    print(f"'{_safe(args.network_said)}' is not kept any more. No coin, key, anchor, notary or node of yours was touched")
    if used == args.network_said:
        print("Name the network in every command now, or say 'network-use' for another one" if kept else
              f"Commands that name no network speak of '{networks.DEFAULT}' now")


def cmd_networks(args):
    used, kept = networks.load()
    if not kept:
        print("none is kept (see 'network-use')")
    for name, whole in kept.items():
        print(f"{'* ' if name == used else '  '}{_safe(name)}  {networks.words(whole)}  number {networks.number(name, whole)}")
    if used:
        print("(* : the one for commands that name none)")


def _reachable(args) -> bool:
    """Whether the node has to do with other machines."""
    def here(host) -> bool:
        try:
            return host == "localhost" or ipaddress.ip_address(host or "").is_loopback
        except ValueError:
            return False
    return args.discover or not here(args.host) or not all(here(urlsplit(url).hostname) for url in args.peer)


def _left_by_notaries(args, params: Params) -> bool:
    """A node that went by notaries and does not any more: what they made
    final stays so. Its folder may know a later block than the wallet did, or
    be the only one that knows any. Whether there was such a record."""
    if not os.path.exists(os.path.join(args.data, "notary.dat")):
        return False
    try:
        final, anchor = wallet.final_in(params, args.data), wallet.anchor_of(params)
        if final and args.anchor is None and (anchor is None or final[0] > anchor[0]):
            try:
                wallet.remember_anchor(params, final)
            except OSError as error:
                raise Stop(f"error: that block {final[0]} is final cannot be kept ({error.strerror}). Nothing was changed") from None
            print(f"(block {final[0]}, the last that your notaries made final as far as this node knew, stays so: it is the anchor "
                  f"now. If you do not trust them on that, say --anchor none)")
        print("WARNING: this node went by notaries when it ran last, and goes by none now: nothing new becomes final. If that is not "
              "what you want, name them again with --notary (they are kept in the wallet's own folder, see the guide: 'What to keep a "
              "copy of')")
    except wallet.NOT_READ as error:
        raise Stop(f"STOPPED: {os.path.join(args.data, 'notary.dat')} cannot be read ({type(error).__name__}). It says which block your "
                   f"notaries made final last. If you do not need that, delete it") from None
    return True


class Told:
    """Whether a signal has come. Not a threading.Event: to set one takes a lock, which `wait` holds for a moment itself.
    A signal in that moment made the node wait for itself, for ever, and no other signal could end it."""
    yes = False

    def now(self, *_) -> None:
        self.yes = True

    def wait(self, seconds: float) -> bool:
        end = time.monotonic() + seconds
        while not self.yes and (left := end - time.monotonic()) > 0:
            time.sleep(min(0.1, left))
        return self.yes


def cmd_node(args):
    if args.keep_signatures is not None and (args.keep_signatures < KEEP_LEAST or args.aggregate or not args.data):
        raise Stop(f"error: --keep-signatures takes at least {KEEP_LEAST} blocks and needs --data"
                   + (", and does not go together with --aggregate" if args.aggregate else ""))
    params = _params(args)
    named = [(wallet.same_url(url), wallet.read_secret(path)) for url, path in args.peer_secret]
    friends, peers = dict(named), list(dict.fromkeys([*map(_neighbour, args.peer), *(url for url, _ in named)]))
    secrets = [secret for _, secret in named] + ([wallet.read_secret(args.answer_secret)] if args.answer_secret else [])
    if len(friends) < len(named):
        raise Stop("error: --peer-secret names one neighbour twice")
    if len(set(secrets)) < len(secrets):
        raise Stop("error: one file is given for two. Each neighbour, and your wallet, needs a file of its own (node-secret): or one of them "
                   "could be taken for the other")
    if (friends or args.answer_secret) and not line.available():
        if friends:
            raise Stop("error: --peer-secret needs OpenSSL's library beside its program (libssl.so.3, or libssl.3.dylib), and it is not "
                       "there. Nothing was started: that neighbour would be asked in plain otherwise")
        print("NOTE: OpenSSL's library is not beside its program, so this node cannot close a line. Wallets that can will not speak to it")
    left = _left_by_notaries(args, params) if args.data and not params.notaries else False
    if left:
        params = dataclasses.replace(params, anchor=wallet.anchor_of(params))
    node = Node(params, args.data, peers, aggregate_min=args.aggregate_min,
                audit=args.audit, prove_first=args.prove_first, discover=args.discover,
                advertise=args.advertise, allow_private_peers=args.allow_private_peers,
                full_check=args.full_check, keep_signatures=args.keep_signatures,
                mining_threads=args.mining_threads,
                answer_secret=wallet.read_secret(args.answer_secret) if args.answer_secret else None,
                notaries=Notaries(params.chain_id, *params.notaries, params.edition_at) if params.notaries else None, peer_secrets=friends)
    if left:
        path = os.path.join(args.data, "notary.dat")
        with contextlib.suppress(OSError):          # (handed over once: from now on the anchor says it, or the user)
            os.replace(path, path + ".before")
    if node.unchecked:
        print(f"NOTE: {len(node.unchecked)} old blocks have no signatures here any more, so --full-check cannot check them. "
              + ("They are believed because this folder says that a node here checked them. If you are not sure of "
                 "that, start once without --keep-signatures: then they are left out and fetched again"
                 if args.keep_signatures is not None else
                 "They are left out, now and at later starts, with every block after the first of them, and are "
                 "fetched again from neighbours that have kept the signatures. (If there are none, put "
                 "blocks.dat.sealkey.before-full-check back as blocks.dat.sealkey: then they are believed as before)"),
              flush=True)
    if node._store and node._store.repaired == "start":
        print("WARNING: the first bytes of the block file were damaged, and have been put right from "
              "their second copy. The disk may be failing: make a backup", flush=True)
    elif node._store and node._store.repaired:
        print("WARNING: the block file ended in a cut-short record (a crash during a write); "
              "it has been trimmed", flush=True)
    if node.other_rules:
        print(f"NOTE: {len(node.other_rules)} stored blocks do not follow the rules of their height and are left "
              f"out: they were made without a change of the rules that this release knows. They stay in the "
              f"file, and others are fetched from peers", flush=True)
    if node._store and node._store.skipped > len(node.other_rules) and not node.unchecked:
        print(f"WARNING: {node._store.skipped - len(node.other_rules)} stored blocks did not validate and were skipped "
              f"(they remain in the file). If this machine's clock is wrong, fix it and "
              f"restart; otherwise they will be fetched again from peers.", flush=True)
    # A program started in the background by a script is told to ignore
    # Ctrl-C, and SIGTERM ends a program where it stands. Either way this
    # one is to stop as it should, whenever it is told. (It was an exception
    # once. In the moment before the loop below nothing caught it.)
    told = Told()
    for stop in (signal.SIGINT, signal.SIGTERM):
        signal.signal(stop, told.now)
    port = node.start(args.host, args.port, args.mine)
    print(f"node on http://{args.host}:{port}  network={args.network} bits={node.params.difficulty_bits} "
          f"spacing={args.spacing}s "
          f"height={node.chain.height}" + ("  mining" if args.mine else ""), flush=True)
    for url in peers if friends else ():
        print(f"neighbour {url}: " + ("on a closed line" if net.name_of(url) in friends else "in plain: others on the way can read"), flush=True)
    if friends and args.discover:
        print("NOTE: with --discover this node also finds strangers, and tells them in plain what it tells your friends: which "
              "payments it passes on can be read there", flush=True)
    if args.memory and args.mine and node.params.difficulty_bits > 18:
        print(f"NOTE: {node.params.difficulty_bits} bits are for --memory 0. With memory for each try the first blocks take "
              f"hours; without --bits it starts at 12", flush=True)
    if not args.memory and _reachable(args):
        print(CHEAP_WORK, flush=True)
    if not RANDOM_END.search(args.network) and _reachable(args):
        print(GUESSED, flush=True)
    last, said = None, {}
    while not told.wait(1):
        for kind, trouble in node.troubles().items():
            if trouble != said.get(kind):
                print(f"WARNING: {trouble}" if trouble else f"({kind}: over)", flush=True)
            said[kind] = trouble
        if node.chain.tip != last:
            last = node.chain.tip
            print(f"height {node.chain.height}  tip {last.hex()[:16]}  "
                  f"pending {len(node.pool)}", flush=True)
    node.stop()


ONLY_SHOW = (cmd_balance, cmd_verify_balance, cmd_token_balance, cmd_history, cmd_pool)     # (these take addresses and pay nobody)
PAY_WHOM = (cmd_send, cmd_lock, cmd_vault_ask, cmd_multisig_draft, cmd_multisig_lock)       # (and these pay whoever is named)


class Output:
    """Where all commands write. If that is on a disk that is full, or whoever read it is gone, the words are lost and the command is
    not: a claim whose secret is out ended for a word that it could not say, and so did a node."""

    def __init__(self, stream):
        self._stream, self.lost = stream, False
        with contextlib.suppress(AttributeError, OSError, ValueError):
            stream.reconfigure(errors="backslashreplace")           # (a letter that this log cannot show must not take the line with it)

    def write(self, text: str) -> int:
        try:
            self._stream.write(text)
        except (OSError, ValueError):
            self.lost = True
        return len(text)

    def flush(self) -> None:
        try:
            self._stream.flush()
        except (OSError, ValueError):
            self.lost = True

    def __getattr__(self, name):
        return getattr(self._stream, name)


def main():
    parser = argparse.ArgumentParser(prog="hashchain")
    parser.add_argument("--network", metavar="NAME",
                        help=f"the network to speak of. Say it once with 'network-use' and leave it out from then on ({networks.DEFAULT}, "
                             f"if none is kept)")
    parser.add_argument("--bits", type=int,
                        help="starting proof-of-work difficulty (12, or 20 with --memory 0); all nodes must agree")
    parser.add_argument("--memory", type=int, choices=effort.SIZES, metavar="MB",
                        help=f"MB of memory that each try at a block needs ({MEMORY}), so that graphics cards do not "
                             f"out-mine everybody; 0 is plain SHA-256, for tests on one machine. All nodes must agree")
    parser.add_argument("--spacing", type=_count(2, 86_400),
                        help="seconds between blocks that difficulty aims for (10); all nodes must agree")
    parser.add_argument("--rules", type=int, choices=sorted(EDITIONS), metavar="N",
                        help=f"edition of the rules that the network began with ({LATEST_EDITION}; 3 for one made before there were "
                             f"vaults); all nodes must agree")
    parser.add_argument("--compared", action="store_true", help="you have compared all of an address that looks like another one")
    parser.add_argument("--anchor", type=_anchor, metavar="HEIGHT:HASH",
                        help="a block that you know to be right, from somebody you trust ('anchor' shows one): no chain "
                             "without it is followed, whatever its work. Remembered for this network; 'none' ends that")
    parser.add_argument("--notary", action="append", metavar="ADDRESS",
                        help="somebody you trust to sign blocks (see the command 'notary'); once for each. What enough of them "
                             "signed is not undone for you, whatever its work. Remembered for this network; 'none' ends that")
    parser.add_argument("--notaries-needed", type=int, metavar="N",
                        help="how many of them are enough: more than half (more than two thirds, if you do not say)")
    parser.add_argument("--aggregate", action="store_true",
                        help="EXPERIMENTAL network: allows leanSPHINCS keys (wallet-new --suite "
                             "lean) and one proof per block in place of their signatures; "
                             "needs the project's .venv Python; all nodes must agree")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("wallet-new", help="create a key file and print its address")
    p.add_argument("keyfile")
    p.add_argument("--suite", choices=SUITE_NAMES, default="128s")
    p.add_argument("--no-passphrase", action="store_true",
                   help="leave the key file unencrypted (for tests and throwaway keys)")
    p.set_defaults(run=cmd_wallet_new)

    p = sub.add_parser("backup", help="show the key as lines to write down on paper")
    p.add_argument("keyfile")
    p.add_argument("--piped", action="store_true", help="also if it goes to a file or another program")
    p.set_defaults(run=cmd_backup)

    p = sub.add_parser("restore", help="make a key file again from what 'backup' showed")
    p.add_argument("keyfile", help="where to write it; must not exist yet")
    p.add_argument("--no-passphrase", action="store_true", help="leave the key file unencrypted")
    p.set_defaults(run=cmd_restore)

    p = sub.add_parser("address", help="print the address of a key file")
    p.add_argument("keyfile")
    p.set_defaults(run=cmd_address)

    p = sub.add_parser("network-new", help="make a name for a new network that nobody can have guessed")
    p.add_argument("name", type=_network_name, help="how it begins, for people to know it by")
    p.set_defaults(run=cmd_network_new)
    for name, command, text in (
            ("network-use", cmd_network_use, "keep the network named with --network and its settings, and go by it from now on"),
            ("network-keep", cmd_network_keep, "keep it without going by it: for the other network of a swap"),
            ("network-forget", cmd_network_forget, "do not keep that network any more"),
            ("networks", cmd_networks, "show the networks that are kept")):
        p = sub.add_parser(name, help=text)
        p.set_defaults(run=command)

    p = sub.add_parser("node", help="run a node")
    p.add_argument("--host", default="127.0.0.1", help="the address to listen on. As it is, only this machine gets an answer; "
                   "0.0.0.0 lets others in")
    p.add_argument("--port", type=int, default=8001)
    p.add_argument("--data", help="folder for the chain; omit to keep it in memory")
    p.add_argument("--peer", action="append", default=[], help="http://host:port, repeatable")
    p.add_argument("--mine", type=_addr, help="mine, paying rewards to this address")
    p.add_argument("--mining-threads", type=_count(1, 1024), default=max(1, (os.cpu_count() or 2) // 2), metavar="N",
                   help="with --mine on a network with --memory: how many tries at once (half the cores)")
    p.add_argument("--answer-secret", metavar="FILE",
                   help="a file made by 'node-secret'. Your wallet on another machine, told of it with --node-secret, "
                        "then speaks to this node on a line that nobody on the way can read or change")
    p.add_argument("--peer-secret", nargs=2, action="append", default=[], metavar=("URL", "FILE"),
                   help="a neighbour of whom you know the owner, and a file made by 'node-secret' that both of you have. "
                        "Your nodes then speak on a closed line, and never otherwise (repeatable)")
    p.add_argument("--full-check", action="store_true",
                   help="on start, verify every stored signature again instead of relying "
                        "on this node's own record of having checked them (slow). Blocks whose signatures "
                        "were let go are fetched again, unless --keep-signatures is given too")
    p.add_argument("--keep-signatures", type=int, metavar="BLOCKS",
                   help="save disk space: forget the signatures of blocks deeper than this (at least 1000). "
                        "They were checked when they came. Nodes that start from nothing need others that "
                        "keep them, so leave this out if you have the space")
    p.add_argument("--discover", action="store_true",
                   help="learn of more peers from the ones given with --peer")
    p.add_argument("--advertise", metavar="http://IP:PORT",
                   help="with --discover: the address other nodes can reach this one at")
    p.add_argument("--allow-private-peers", action="store_true",
                   help="with --discover: accept loopback and private addresses "
                        "(for a test network on one machine or one LAN)")
    p.add_argument("--prove-first", action="store_true",
                   help="with --aggregate: wait for a proof before mining, instead of mining "
                        "an ordinary block in the meantime")
    p.add_argument("--audit", choices=("off", "report", "strict"), default="report",
                   help="with --aggregate: off trusts proofs alone; report also checks the "
                        "replaced signatures when it can get them; strict refuses any block "
                        "whose replaced signatures it cannot check")
    p.add_argument("--aggregate-min", type=int, default=34,
                   help="with --aggregate: merge signatures into a proof once a block has "
                        "this many (a proof is about as large as 33 signatures)")
    p.set_defaults(run=cmd_node)

    def client(name, run, help_text):
        p = sub.add_parser(name, help=help_text)
        p.set_defaults(run=run)
        return p

    def signer(p):
        p.add_argument("keyfile")
        return p

    def their_nodes(p):
        p.add_argument("--their-node", action="append", metavar="URL",
                       help="repeatable; use nodes the other party does not run")
        p.add_argument("--trust-their-node", action="append", metavar="URL",
                       help="a node of the other network that is YOURS; remembered")
        p.add_argument("--their-allow-stale", action="store_true",
                       help="accept that the other network's newest block is old")

    def their_side(p):
        p.add_argument("--their-escrow", type=_id, required=True)
        their_nodes(p)
        p.add_argument("--their-network", required=True)
        p.add_argument("--their-bits", type=int, help="its --bits (12, or 20 with memory 0)")
        p.add_argument("--their-memory", type=int, choices=effort.SIZES, metavar="MB", help="its --memory")
        p.add_argument("--their-rules", type=int, choices=sorted(EDITIONS), metavar="N", help="its --rules")
        p.add_argument("--their-spacing", type=_count(2, 86_400), help="its --spacing (10)")
        p.add_argument("--confirmations", type=_count(1, 10**6), default=6,
                       help="how deep their escrow must be before you lock")

    def common(p, signing=False):
        if signing:
            p.add_argument("--fee", type=_fee, default=None,
                           help="default: what nodes say the next block takes, within limits")
            p.add_argument("--allow-high-fee", action="store_true")
            p.add_argument("--wait", type=_seconds, default=0, metavar="SECONDS",
                           help="after sending, watch the chain this long for the payment "
                                "to be mined, and fail loudly if it is not")
            p.add_argument("--wait-confirmations", type=_blocks, default=2, metavar="N",
                           help="with --wait: how many blocks deep the payment must be")
            p.add_argument("--final", action="store_true", help="with --wait: until it is final, that is, enough of your notaries "
                                                                "have signed what came of it")
            p.add_argument("--expires-in", type=_count(wallet.pool.MIN_LIFE + 2, 10**7),
                           default=wallet.EXPIRES_IN, metavar="BLOCKS",
                           help="how many blocks the payment has to be mined; after that it is "
                                "certainly dead (default %(default)s)")
            p.add_argument("--again", action="store_true",
                           help="send a payment identical to one still waiting to be mined")
        p.add_argument("--node", action="append", metavar="URL",
                       help="repeatable: ask several nodes, follow the heaviest chain, send to "
                            "all (default: your --trust-node, or http://127.0.0.1:8001 if you named none)")
        p.add_argument("--trust-node", action="append", metavar="URL",
                       help="a node that is YOURS. Its chain is the one to go by, whatever others "
                            "show. Say it once: it is remembered and always asked")
        p.add_argument("--node-secret", metavar="FILE",
                       help="with --trust-node, for a node on another machine: the file it was started with "
                            "(--answer-secret). From then on the two speak on a closed line only. Say it once: it is remembered")
        p.add_argument("--open-line", action="store_true",
                       help="if OpenSSL's library is missing on this machine: ask a node with --node-secret in plain. Others can read "
                            "what you ask then (a claim's secret too), but not change what it answers")
        p.add_argument("--forget-node", action="append", metavar="URL",
                       help="this node is not yours any more: undoes --trust-node")
        p.add_argument("--allow-stale", action="store_true",
                       help="accept a chain whose newest block is old (an idle network)")

    p = sub.add_parser("name-add", help="give an address a name; then @NAME will do wherever an address goes")
    p.add_argument("name")
    p.add_argument("address", type=_new_address)
    p.set_defaults(run=cmd_name_add)
    p = sub.add_parser("name-forget", help="forget a name")
    p.add_argument("name")
    p.set_defaults(run=cmd_name_forget)
    p = sub.add_parser("names", help="show the names that you gave to addresses")
    p.add_argument("--all", action="store_true", help="and whom you paid without a name")
    p.set_defaults(run=cmd_names)

    p = sub.add_parser("keep-copy", help="write your networks, notaries, anchors, and names to one file, for the day when this machine is gone")
    p.add_argument("file", help="a file that is not there yet")
    p.add_argument("keyfile", help="a key of yours, which signs it. You need the same one to take it back")
    p.set_defaults(run=cmd_keep_copy)
    p = sub.add_parser("take-copy", help="show what is in such a file, if your key signed it; with --take, add it to what is here")
    p.add_argument("file")
    p.add_argument("keyfile", help="the key that signed it ('restore' brings it back from its sheet)")
    p.add_argument("--take", action="store_true", help="add it to what is kept here. Where the two differ, nothing is taken")
    p.set_defaults(run=cmd_take_copy)

    p = sub.add_parser("release-check", help="take a release out of what you downloaded, if its publisher signed it. Runs and unpacks nothing else")
    p.add_argument("source", help="the archive (.zip, .tar.gz) or folder that you downloaded")
    p.add_argument("--by", type=_publisher, metavar="KEY", help="the publisher's key, known to you from elsewhere (once; it is remembered)")
    p.add_argument("--into", metavar="FOLDER", help="where to put it: a folder that is not there yet (hashchain-NUMBER in your home folder)")
    p.set_defaults(run=cmd_release_check)

    p = sub.add_parser("release-sign", help="for the publisher: sign a release")
    p.add_argument("keyfile")
    p.add_argument("archive", help="the file that 'git archive' wrote. It is not unpacked")
    p.add_argument("--number", type=int, required=True, help="higher than that of every release before")
    p.add_argument("--words", required=True, help="what it is, in a few words")
    p.set_defaults(run=cmd_release_sign)

    p = sub.add_parser("check", help="see which protections are in place on this machine, and which are not. Sends and changes nothing")
    p.add_argument("keyfiles", nargs="*", metavar="KEYFILE", help="your key files (no passphrase is asked for)")
    p.set_defaults(run=cmd_check)

    p = client("status", cmd_status, "show a node's view of the chain")
    common(p)
    p = client("balance", cmd_balance, "ask a node for a coin balance (trusts the node)")
    p.add_argument("address", type=_addr)
    common(p)
    p = client("history", cmd_history, "who paid an address and what it paid, from blocks checked here")
    p.add_argument("address", type=_addr)
    p.add_argument("--blocks", type=_count(1, 10**7), default=360, help="how many of the newest to read")
    p.add_argument("--since", type=_count(1, 10**12), default=None, metavar="HEIGHT", help="the first block to read")
    p.add_argument("--to", type=_count(1, 10**12), default=None, metavar="HEIGHT", help="the last block to read")
    p.add_argument("--time", type=_count(1, 10**6), default=120, metavar="SECONDS", help="how long it may take")
    common(p)
    p = client("explore", cmd_explore, "show the chain in a browser on this machine")
    p.add_argument("--port", type=_count(1, 65_535), default=8600)
    common(p)
    p = client("verify-balance", cmd_verify_balance,
               "check a coin or token balance by proof, without trusting the node")
    p.add_argument("address", type=_addr)
    p.add_argument("--token", type=_id)
    p.add_argument("--confirmations", type=_count(0, 10**6), default=6)
    common(p)
    common(client("notaries", cmd_notaries, "who of your notaries signs, and which block is final"))
    p = signer(client("notary", cmd_notary, "sign blocks for those who go by this key (see --notary)"))
    p.add_argument("--depth", type=_count(1, 10**4), default=6, help="how deep a block must be first (6)")
    p.add_argument("--first-time", action="store_true", help="this key never signed blocks of this network")
    p.add_argument("--alone", action="store_true",
                   help="sign without asking the other notaries first what they know that this key signed. If the record here is an "
                        "old copy, that is then not found out")
    p.add_argument("--time", type=_seconds, default=0, metavar="SECONDS", help="end after so long")
    common(p)
    p = client("anchor", cmd_anchor, "show a block to hold other chains against, for a new node or wallet (see --anchor)")
    p.add_argument("--confirmations", type=_count(1, 10**6), default=100,
                   help="how deep it should be (100): one that is undone later is worse than none")
    common(p)
    p = signer(client("send", cmd_send, "pay coin, or a token with --token"))
    p.add_argument("pay", nargs="+", metavar="ADDRESS AMOUNT",
                   help="one or more recipient/amount pairs, paid with one signature. To send everything to one: ADDRESS all")
    p.add_argument("--token", type=_id, help="pay in this token instead of coin")
    common(p, signing=True)
    p = signer(client("issue", cmd_issue, "create a token with a fixed supply, all of it yours"))
    p.add_argument("name", help="up to 16 characters; not unique")
    p.add_argument("supply", type=_amount)
    common(p, signing=True)
    p = client("token", cmd_token, "show a token's name, supply and issuer")
    p.add_argument("token", type=_id)
    common(p)
    p = client("token-balance", cmd_token_balance, "ask a node for a token balance")
    p.add_argument("token", type=_id)
    p.add_argument("address", type=_addr)
    common(p)
    p = client("pool", cmd_pool, "show what a token's exchange pool holds, by proof")
    p.add_argument("token", type=_id)
    p.add_argument("--address", type=_addr, help="show the shares of this address too")
    common(p)

    def drafter(p):
        p.add_argument("policy", help="the policy printed by multisig-new")
        p.add_argument("file", help="where to write the draft")
        return p

    def trading(p, shared):
        slip = DRAFT_SLIP if shared else SLIP       # signing takes hours, and the price does not wait
        p.add_argument("--slip", type=_percent, default=slip, metavar="PERCENT",
                       help=f"how much worse than now it may turn out (default {slip})")
        p.add_argument("--yes", action="store_true", help="also at a price that is poor, or has just moved")
        common(p, signing=True)
        if shared:
            p.set_defaults(expires_in=DRAFT_EXPIRES_IN)

    for shared, who, before, does in ((False, signer, "", ""), (True, drafter, "multisig-", "write a draft to ")):
        p = who(client(before + "trade", cmd_multisig_trade if shared else cmd_trade,
                       does + "sell coin for a token, or a token for coin, to the token's pool"))
        p.add_argument("token", type=_id)
        side = p.add_mutually_exclusive_group(required=True)
        side.add_argument("--sell-coin", type=_amount, metavar="AMOUNT")
        side.add_argument("--sell-token", type=_amount, metavar="AMOUNT")
        p.add_argument("--least", type=_amount, help="trade only for at least this much (instead of --slip)")
        trading(p, shared)
        p = who(client(before + "pool-deposit", cmd_multisig_pool_deposit if shared else cmd_pool_deposit,
                       does + "put coin and a token in its pool, for a share of the fees"))
        p.add_argument("token", type=_id)
        p.add_argument("coin", type=_amount)
        p.add_argument("tokens", type=_amount)
        p.add_argument("--least", type=_amount, help="the fewest shares to take (instead of --slip)")
        p.add_argument("--open", action="store_true", help="open the pool, at the price these two amounts make")
        trading(p, shared)
        p = who(client(before + "pool-withdraw", cmd_multisig_pool_withdraw if shared else cmd_pool_withdraw,
                       does + "take coin and tokens out of a pool"))
        p.add_argument("token", type=_id)
        p.add_argument("--shares", type=_amount, help="how many (default: all)")
        trading(p, shared)
    client("node-secret", cmd_node_secret, "make the file by which your own node proves to your wallet that it "
           "is the one").add_argument("file")
    client("new-secret", cmd_new_secret, "make a secret and its hash, for an escrow")
    p = signer(client("lock", cmd_lock, "put coin or a token in escrow behind a hash and a deadline"))
    p.add_argument("recipient", type=_addr)
    p.add_argument("amount", type=_amount)
    p.add_argument("--hash", type=_id, required=True, help="SHA-256 of the 32-byte secret")
    p.add_argument("--blocks", type=_count(wallet.pool.MIN_LIFE + 2, 10**7), required=True, help=f"deadline, in blocks from now ({wallet.pool.MIN_LIFE + 2} or more)")
    p.add_argument("--token", type=_id, help="lock this token instead of coin")
    common(p, signing=True)
    p = signer(client("claim", cmd_claim, "pay an escrow to its recipient by revealing the secret"))
    p.add_argument("escrow", type=_id)
    p.add_argument("secret", nargs="?", help="the secret, in hex; asked for if left out, which "
                                             "keeps it out of the shell's history")
    p.add_argument("--margin", type=_blocks, default=CLAIM_MARGIN,
                   help="refuse to reveal the secret with fewer blocks than this left")
    p.add_argument("--force", action="store_true", help="send even inside the margin, and where others follow later rules: for a secret "
                        "that is public already")
    common(p, signing=True)
    p.set_defaults(wait=None)
    p = signer(client("swap-respond", cmd_swap_respond,
                      "second half of a swap across two networks: checks the other party's "
                      "escrow by proof and sets a safe deadline for yours"))
    p.add_argument("amount", type=_amount, help="what you lock on this network")
    p.add_argument("--token", type=_id, help="lock this token instead of coin")
    p.add_argument("--recipient", type=_addr,
                   help="who may claim yours (default: whoever made their escrow)")
    their_side(p)
    p.add_argument("--yes", action="store_true", help="lock without asking (for scripts)")
    common(p, signing=True)
    p = client("find-secret", cmd_find_secret,
               "show the secret that a claim of an escrow revealed (for the second half of a swap)")
    p.add_argument("escrow", type=_id)
    p.add_argument("--wait", type=_seconds, default=0, metavar="SECONDS", help="keep watching this long")
    p.add_argument("--back", type=_blocks, default=2000, metavar="BLOCKS", help="how far back to look")
    common(p)
    p = signer(client("pending", cmd_pending, "show what this key has sent that may still be mined"))
    common(p)
    for name, run, text in (("bump", cmd_bump, "pay more for a payment that is still waiting"),
                            ("cancel", cmd_cancel, "replace a waiting payment by one that pays nobody")):
        p = signer(client(name, run, text))
        p.add_argument("number", type=_fee, help="the payment's number, from 'pending'")
        if name == "bump":
            p.add_argument("--yes", action="store_true", help="also a trade whose price is out of date")
        common(p, signing=True)
    p = signer(client("refund", cmd_refund, "return an expired escrow to its sender"))
    p.add_argument("escrow", type=_id)
    common(p, signing=True)
    for shared, who, before, does in ((False, signer, "", ""), (True, drafter, "multisig-", "write a draft to ")):
        def one(name, run, text):
            p = who(client(before + name, run, does + text))
            if name != "vault-new":
                p.add_argument("vault", type=_id)
            return p
        p = one("vault-new", cmd_vault_new, "put coin or a token in a vault: one key asks and must wait, another can take it all back")
        p.add_argument("amount", type=_amount)
        p.add_argument("--rescue", type=_addr, required=True, metavar="ADDRESS",
                       help="address of the rescue key, which can take all of it at any moment. Yours, and kept offline")
        p.add_argument("--delay", type=_count(1, MAX_DELAY), metavar="BLOCKS",
                       help="how long whoever asks must wait (default: a day)")
        p.add_argument("--token", type=_id, help="keep this token instead of coin")
        ways = [p]
        p = one("vault-ask", cmd_vault_ask, "ask for some of what is in a vault")
        p.add_argument("amount", type=_amount)
        p.add_argument("to", type=_addr)
        p.add_argument("--replace", action="store_true", help="take the place of what is asked already, and wait anew")
        ways += [p, one("vault-unask", cmd_vault_unask, "take back what was asked of a vault"),
                 one("vault-pay", cmd_vault_pay, "have what was asked paid, once the waiting time is over"),
                 one("vault-rescue", cmd_vault_rescue, "take ALL that is in a vault, at once, with its rescue key")]
        ways[-1].add_argument("--force", action="store_true", help="also on a chain that nobody you know vouches for")
        for p in ways:
            common(p, signing=True)
            if shared:
                p.set_defaults(expires_in=DRAFT_EXPIRES_IN)
        ways[-1].set_defaults(wait=None)
    p = client("vault", cmd_vault, "show a vault, by proof")
    p.add_argument("vault", type=_id)
    common(p)
    p = client("vault-watch", cmd_vault_watch, "stand guard over vaults: say so when somebody asks, or when it cannot see")
    p.add_argument("vaults", type=_id, nargs="+", metavar="VAULT")
    p.add_argument("--expect", type=_addr, action="append", metavar="ADDRESS", help="say nothing of requests for this address: yours, with ANOTHER key than the one that asks")
    p.add_argument("--time", type=_seconds, default=0, metavar="SECONDS", help="how long (default: for ever)")
    common(p)
    p = signer(client("pubkey", cmd_pubkey, "print a key's public half, for a shared account"))
    p = client("multisig-new", cmd_multisig_new,
               "make a shared account that needs several of its owners' signatures")
    p.add_argument("needed", type=_amount, help="how many signatures a payment needs")
    p.add_argument("pubkeys", nargs="+", help="each owner's public key, from the pubkey command")
    p = client("multisig-draft", cmd_multisig_draft, "write an unsigned payment from a shared account")
    p.add_argument("policy", help="the policy printed by multisig-new")
    p.add_argument("file", help="where to write the draft")
    p.add_argument("pay", nargs="+", metavar="ADDRESS AMOUNT")
    p.add_argument("--token", type=_id, help="pay in this token instead of coin")
    common(p, signing=True)
    p.set_defaults(expires_in=DRAFT_EXPIRES_IN)
    p = client("multisig-lock", cmd_multisig_lock, "write an unsigned escrow from a shared account")
    p.add_argument("policy", help="the policy printed by multisig-new")
    p.add_argument("file", help="where to write the draft")
    p.add_argument("recipient", type=_addr)
    p.add_argument("amount", type=_amount)
    p.add_argument("--hash", type=_id, required=True, help="SHA-256 of the 32-byte secret")
    p.add_argument("--blocks", type=_count(wallet.pool.MIN_LIFE + 2, 10**7), required=True,
                   help=f"deadline, in blocks from now ({wallet.pool.MIN_LIFE + 2} or more)")
    p.add_argument("--token", type=_id, help="lock this token instead of coin")
    common(p, signing=True)
    p.set_defaults(expires_in=DRAFT_EXPIRES_IN)
    p = client("multisig-swap", cmd_multisig_swap,
               "second half of a swap across two networks, from a shared account: write the draft")
    p.add_argument("policy", help="the policy printed by multisig-new")
    p.add_argument("file", help="where to write the draft")
    p.add_argument("amount", type=_amount, help="what the shared account locks on this network")
    p.add_argument("--claim-key", required=True, metavar="KEYFILE",
                   help="the everyday key that will claim theirs; it pays that fee")
    p.add_argument("--token", type=_id, help="lock this token instead of coin")
    p.add_argument("--recipient", type=_addr, help="who may claim yours (default: whoever made their escrow)")
    their_side(p)
    common(p, signing=True)
    p.set_defaults(expires_in=DRAFT_EXPIRES_IN)
    p = signer(client("multisig-sign", cmd_multisig_sign,
                      "show a draft and add this key's signature to it"))
    p.add_argument("file")
    p.add_argument("--yes", action="store_true", help="sign without asking (for scripts)")
    p.add_argument("--again", action="store_true", help="a second identical payment is intended")
    p.add_argument("--allow-high-fee", action="store_true")
    p.add_argument("--never-expires", action="store_true", help="sign a draft that never expires")
    p.add_argument("--chain-height", type=_count(0, 10**9), default=0, metavar="N",
                   help="on a machine that is never online: how many blocks there are now, as you read "
                        "it on another screen. Drafts whose time ended before that are over")
    p = client("multisig-send", cmd_multisig_send, "send a draft once it has enough signatures")
    p.add_argument("file")
    their_nodes(p)
    p.add_argument("--claim-key", metavar="KEYFILE", help="for a swap drafted by somebody else: the key "
                                                          "that will claim theirs")
    p.add_argument("--their-amount", type=_amount, metavar="N", help="and how much their escrow must hold")
    p.add_argument("--their-token", type=_id, metavar="ID", help="and of which token, if not of coin")
    p.add_argument("--confirmations", type=_count(1, 10**6), help="how deep their escrow must be, at least")
    p.add_argument("--yes", action="store_true", help="send without asking (for scripts)")
    p.add_argument("--again", action="store_true", help="a second identical payment is intended")
    p.add_argument("--wait", type=_seconds, default=0, metavar="SECONDS")
    p.add_argument("--wait-confirmations", type=_blocks, default=2, metavar="N")
    p.add_argument("--final", action="store_true", help="with --wait: until it is final (see --notary)")
    common(p)
    p = client("multisig-pending", cmd_multisig_pending,
               "show what this wallet drafted, signed or sent from a shared account")
    p.add_argument("policy", help="the policy printed by multisig-new")
    common(p)
    p = client("escrow", cmd_escrow, "show an escrow, checked by proof")
    p.add_argument("escrow", type=_id)
    p.add_argument("--confirmations", type=_count(0, 10**6), default=1)
    common(p)

    _typed.clear()
    args = parser.parse_args()
    args.network_said = args.network
    # (None: it was closed at the start)
    sys.stdout, sys.stderr = (stream if stream is None or isinstance(stream, Output) else Output(stream) for stream in (sys.stdout, sys.stderr))
    _settle(args)
    if args.run is not cmd_node:
        # A closed terminal is like Ctrl-C: what is on record must be put right first.
        with contextlib.suppress(ValueError, AttributeError):       # (only the main thread may; not on Windows)
            if signal.getsignal(signal.SIGHUP) is not signal.SIG_IGN:
                signal.signal(signal.SIGHUP, signal.default_int_handler)
    try:
        if args.anchor is not None or args.notary or args.notaries_needed is not None:             # (whatever the command: it is said once, and must not be lost)
            try:
                _params(args)
            except (Stop, OSError, ValueError) as stop:
                if args.run is cmd_vault_watch:
                    _no_guard(stop)
                raise
        if getattr(args, "final", False):           # (before anything is sent)
            if not _params(args).notaries:
                raise Stop("error: only notaries make a payment final, and you have named none for this network (see --notary). "
                           "Nothing was sent")
            if not args.wait:
                raise Stop("error: --final goes with --wait SECONDS. Nothing was sent")
            args.wait_confirmations = wallet.UNTIL_FINAL
        if args.run is not cmd_vault_watch:         # (it does so itself: whatever keeps a guard from its post is an alarm)
            _look_at_typed(args)
        args.run(args)
        for stream in filter(None, (sys.stdout, sys.stderr)):
            stream.flush()
        if any(stream and stream.lost for stream in (sys.stdout, sys.stderr)) and args.run not in (cmd_node, cmd_notary):
            if sys.stderr:
                print("NOTE: this was done, but not all that it said could be written", file=sys.stderr, flush=True)
            sys.exit(120)               # (what Python itself ends with then)
    except Stop as stop:
        sys.exit(str(stop))
    except KeyboardInterrupt:
        sys.exit("\ninterrupted. Anything already sent is on record and may still be mined: "
                 "'pending' shows it.")
    except FileNotFoundError as error:
        lost = error.filename and error.filename == getattr(args, "keyfile", None)
        sys.exit(f"error: there is no file {error.filename}"
                 + (". If the key is on paper, 'restore' writes it again" if lost else ""))
    except FileExistsError as error:
        sys.exit(f"error: {error.filename} is there already, and is left as it is. Give another name")
    except (sig.SignatureError, Invalid, OSError, ValueError, KeyError, RuntimeError,
            TypeError, AttributeError, OverflowError, subprocess.SubprocessError) as error:
        sys.exit(f"error: {error}")


if __name__ == "__main__":
    main()
