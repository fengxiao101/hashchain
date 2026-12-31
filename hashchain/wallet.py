"""What a wallet knows, and how it sends.

Three things live here:

- `Nodes`: one or more nodes, none of them believed. Questions are answered
  by whichever gives an answer that checks out; payments go to all of them.
- `open_view`: which chain to go by, and who vouches for it (see light.py).
  Nothing is signed, locked, revealed or given up on a chain that nobody
  vouches for in this very run.
- `Record` and `send`: what this key has sent and may still happen.

**Every payment names the last block it may be mined in.** So each one ends
in one of two ways, and the wallet can tell which from headers and proofs
alone: it is mined, or it is dead. While neither is certain the wallet
keeps it, gives it to nodes again, and numbers new payments around it.
There is nothing to guess, and no node whose word is needed.
"""

import contextlib
import copy
import fcntl
import json
import os
import hashlib
import ipaddress
import re
import stat
import subprocess
import sys
import time
import urllib.parse
from dataclasses import dataclass, replace

from . import files, net, pool, sig
from .chain import (ASK, CLAIM, DEPOSIT, ISSUE, LOCK, MULTI_SUITE, ON_VAULTS, ORDER, PAY, REFUND, RESCUE, TRADES, TRANSFER,
                    VAULT, WITHDRAW, ZERO_HASH, Block, Invalid, Params, Tx, address, escrow_key, parse_policy, pool_key, sign_tx, tx_root, vault_key, verify_tx)
from .encoding import HASH_LEN, DecodeError, H, Reader
from .light import MAX_HEADERS_PER_REPLY, OUTDATED, Disagreement, LightClient, Marks, decode_header, steady
from .net import NotConnected, http_json
from .notary import MOST_FILE, CannotCheck, Notaries, decode_all
from .state import share_key, token_balance_key

STALE_INTERVALS = 30        # a chain whose newest block is older than this many intervals is stale
OWN_LOOK_SECONDS = 1200          # longest spent on the chain of one of the user's own, if most of that is our own work
CLAIM_ROOM = 20_000         # coin for the claim's own fee, raised a few times, that an escrow must hold for somebody
                            # who has none to pay it with
SAY_SECONDS = 15            # and how often it is said how far that is
OUT_OF_TIME = "out of time following this node's headers"
LOOK_SECONDS = 300          # longest spent following nodes' headers in one command
DEAD_DEPTH = 10             # blocks past its last one before an unmined payment is called dead
EXPIRES_IN = 120            # blocks a payment has to be mined, unless told otherwise
HIGH_FEE_FACTOR = 100       # a fee above this many times the least needs saying so
CONGESTED_FACTOR = 20       # the most nodes' advice can raise the default fee above our own least
UNTIL_FINAL = 10**9         # confirmations: never so many, so only what notaries signed counts
AGREE_WITHIN = 12           # two nodes "agree" if they part no further below the tip than this
LOOK_BACK = 100             # blocks before signing that are also searched (reorganisations)
DATED_AHEAD = 12            # intervals by which a block's time may be ahead of the clock
OTHERS_SECONDS = 5          # longest spent on other nodes, in all, once the user's own has answered
OWN_TRIES = 3               # times a claim is given to the user's own node before others see its secret
ROUND_SECONDS = 30          # longest one look at the chain may take while watching it
SLOW = 2                    # a node that took longer than this is asked last from then on
SMALLEST_PAYMENT = 7_988    # bytes of the smallest payment there can be
SEARCH_SECONDS = 60         # longest spent looking through blocks for what used a number
LOCK_WAIT = 30              # seconds one wallet run waits for another using the same key
OFFER_AGAIN = 15            # seconds between giving nodes the payment again while waiting
DRAFT_EXPIRES_IN = 2000     # blocks the owners of a shared account have to sign and send a draft
OWN_SECONDS = 20            # longest spent, in all those times, on the user's own nodes
FAR_DEPTH = 100             # blocks after which a mined payment is remembered without its signature
MAX_RECORD = 256 * 1024 * 1024      # bytes of one account's record
MAX_REMEMBERED = 64         # payments kept in one key's record


class Stop(Exception):
    """The command ends here. The text is for the user, and says what was
    and was not done."""


class Moved(Stop):
    """A node says that the number of a waiting payment is used: most likely
    it was mined since the chain was read. Nothing was signed."""


class SecretOut(Stop):
    """A claim was signed and shown, and no node has said that it holds it.
    An escrow can be settled only once, so giving it out again, as often as
    it takes, is safe, and stopping is what loses the coin."""

    def __init__(self, text: str, entry, known: set, refused: bool = False):
        super().__init__(text)
        self.entry, self.known, self.refused = entry, known, refused


class NotShown(Stop):
    """A claim was signed, but nobody is known to have it."""
    until = 0.0                 # when trying again stops being wise


class NumberTaken(Stop):
    """Another payment with this one's number was mined."""


class Shallow(Stop):
    """Mined, but not yet as deep as was asked for."""


class Refused(Stop):
    """A claim given out again is not taken as it stands."""


class Over(Stop):
    """Nothing that is tried again can change this."""


class Gone(Over):
    """The escrow is not there. That may be because the block it was made in
    was undone, and then it comes back."""

    def __init__(self, text: str, height: int):
        super().__init__(text)
        self.height = height


class Done(Stop):
    """There is nothing left to do. The text says why."""


def safe(value) -> str:
    """Text from a node, made harmless to print: a hostile node must not be
    able to move the cursor or forge lines of wallet output."""
    text = value if isinstance(value, str) else repr(value)
    return "".join(c if " " <= c <= "~" else "?" for c in text)[:200]


def same_url(url: str) -> str:
    """One spelling for one node."""
    try:
        parts = urllib.parse.urlsplit(url if "//" in url else "http://" + url)
        if parts.path.strip("/") or parts.query:
            raise ValueError
        return net.name_of(url)
    except ValueError:
        raise Stop(f"error: {safe(url)} is not a node's address (http://HOST:PORT)") from None


def host_of(url: str) -> str:
    """Who a node counts as when two are asked to agree: its host. (On this
    machine itself, each port: those are the user's own.)"""
    host = urllib.parse.urlsplit(url).hostname
    return url if host.startswith("127.") else host


def is_here(url: str) -> bool:
    """Whether a node is on this machine, so that nobody is on the line."""
    try:
        return ipaddress.ip_address(urllib.parse.urlsplit(url).hostname).is_loopback
    except ValueError:                      # a name can mean another machine tomorrow
        return False


# ---- nodes -----------------------------------------------------------------

class Nodes:
    own_said = None         # what the user's own nodes answered to the last offer, if clearly
    own_reason = ""         # and if they refused, why
    exposed = True          # whether some node has it now, or somebody else's was sent it
    asked = False           # whether a node of the user's own was sent it and gave no answer

    def __init__(self, urls: list, own: list = ()):
        self.urls = list(dict.fromkeys(same_url(u) for u in urls))
        self.own = [u for u in self.urls if u in own]
        net.SECRETS = node_secrets()            # (here, because nobody asks a node anything without one of these)
        self._slow = set()
        self.rested()

    def rested(self) -> None:
        """Other nodes may be waited for again, OTHERS_SECONDS in all."""
        self._spare = OTHERS_SECONDS

    def _in_turn(self) -> list:
        """The user's own first, however slow they once were; then the quick
        ones: a node that answers just inside the time limit would otherwise
        cost that much again for every question."""
        return sorted(self.urls, key=lambda u: (u not in self.own, u in self._slow))

    def _http(self, method: str, url: str, path: str, payload=None, limit: float = None, connected=None):
        began = steady()
        try:
            return http_json(method, url + path, payload, limit=limit,
                             **({} if connected is None else {"connected": connected})) if payload is not None else \
                http_json(method, url + path, limit=limit)
        finally:
            (self._slow.add if steady() - began > SLOW else self._slow.discard)(url)

    def ask(self, path: str, limit: float = None) -> dict:
        """The first plain answer any node gives. Its content is unchecked."""
        problem = None
        for url in self._in_turn():
            try:
                status, reply = self._http("GET", url, path, limit=limit)
            except (OSError, ValueError) as error:
                problem = problem or f"error: {url} does not answer ({safe(str(error))}). Is that node running?"
                continue
            if status == 200:
                return reply
            problem = f"error: node refused: {safe(reply.get('error', status))}"
        raise Stop(problem or "error: no node was named")

    def prove(self, client: LightClient, kind: str, key: bytes, confirmations: int, check):
        """`check(proof)` of the first proof, from any node, that holds
        against our own view of the chain. Anything else is ignored."""
        block_hash = client.confirmed(confirmations).hash.hex()
        problem = "no node answered"
        for url in self._in_turn():
            try:
                status, reply = self._http("GET", url, f"/proof/{kind}/{key.hex()}/{block_hash}")
                if status != 200:
                    problem = f"node refused: {safe(reply.get('error', status))}"
                    continue
                return check(reply.get("proof"))
            except (OSError, ValueError, Invalid) as error:
                problem = safe(str(error))
        raise Stop(f"error: no node gave a proof that holds: {problem}")

    def account(self, client: LightClient, addr: bytes, confirmations: int = 0) -> tuple:
        return self.prove(client, "account", addr, confirmations,
                          lambda proof: client.balance(addr, proof, confirmations))

    def entry(self, client: LightClient, key: bytes, confirmations: int = 0):
        return self.prove(client, "entry", key, confirmations,
                          lambda proof: client.entry(key, proof, confirmations))

    def offer(self, tx: Tx, limit: float = None, showing=None, sending=None) -> tuple:
        """Give a payment to every node. Returns (outcome, reason):
        "taken", "held" (it was there already), "refused" by all that
        answered, "unclear" if one that did not answer may have it, or
        "away" if none was even reached. When it was taken but some node
        refused, the reason says so. `own_said`, `exposed` and `asked` tell
        more. `showing()` is called just before anybody but the user's own
        nodes is asked, and `sending()` when such a one has answered the call
        and is about to be sent it. Both may raise to prevent it.

        The user's own nodes come first, and pass it on. A claim shows its
        secret to whoever is asked, so a busy node of the user's own is
        asked a few times before anybody else is."""
        self.exposed = self.asked = False
        self.own_said, self.own_reason = None, ""
        if tx.kind == CLAIM and self.own:
            end = steady() + (OWN_SECONDS if limit is None else min(OWN_SECONDS, limit))
            for attempt in range(OWN_TRIES):
                if attempt:
                    time.sleep(1)
                answers = self._offer_to(self.own, tx, max(0.05, end - steady()), {})
                if {"taken", "held"} & set(answers) or steady() >= end - 1:
                    break
        else:
            answers = self._offer_to(self.own, tx, limit, {})
        self.own_said = next((o for o in ("taken", "held", "refused") if o in answers), None)
        self.own_reason = safe(answers.get("refused", ""))
        others = [u for u in self._in_turn() if u not in self.own]
        if others and showing is not None:
            showing()
        self._offer_to(others, tx, limit, answers, sending)
        for outcome in ("taken", "held", "unclear", "refused", "away"):
            if outcome in answers:
                return outcome, safe(answers.get("refused", ""))
        return "unclear", ""

    def _offer_to(self, urls: list, tx: Tx, limit: float, answers: dict, sending=None) -> dict:
        """Adds to `answers`: {"taken", "held", "unclear", "refused" or
        "away": reason}."""
        payload = {"tx": tx.encode().hex()}
        for url in urls:
            own = url in self.own
            extra = not own and (self.own_said is not None or bool({"taken", "held"} & set(answers)))
            if extra:                                   # no long waits for these, however many
                if self._spare < 0.2:
                    break
                limit = self._spare if limit is None else min(limit, self._spare)
            began, before, reached = steady(), (self.exposed, self.asked), []

            def connected():
                """It has answered the call and is about to be sent it: from
                here on it may have it, if this is interrupted at any moment.
                (Not before: a call that nobody answers shows nothing.)"""
                if sending is not None and not own:
                    sending()
                reached.append(url)
                if own:
                    self.asked = True
                else:
                    self.exposed = True
            try:
                status, reply = self._http("POST", url, "/tx", payload, limit=limit, connected=connected)
                if status == 429 and tx.kind == CLAIM:
                    status = 503            # too busy to look at it is not a no
            except Stop:                        # from `sending`: it was not sent
                self.exposed, self.asked = before
                raise
            except (NotConnected, ConnectionRefusedError):
                self.exposed, self.asked = before
                answers["away"] = ""
                continue
            except (OSError, ValueError) as error:
                # (An address that cannot be one is never called.)
                answers["away" if isinstance(error, ValueError) and not reached else "unclear"] = ""
                continue
            finally:
                if extra:
                    self._spare -= steady() - began
            if status == 200:
                answers["taken"] = ""
            elif status >= 500:
                answers["unclear"] = ""
            else:
                reason = str(reply.get("error", status))
                answers["held" if reason == pool.SAME else "refused"] = reason
            if own:
                self.asked = before[1]
                # The user's own keeps nothing that it refuses, or is too
                # busy or too broken to check.
                self.exposed = before[0] or status == 200 or 400 <= status < 500 and reason == pool.SAME
        return answers

    def block(self, params: Params, header, limit: float = None) -> Block:
        """A block of our own chain, from whichever node gives the right
        one: it must match the header we already hold. Raises Stop if none
        does. (Taking the first answer let one bad node hide a block that
        an honest one, asked next, would have shown.)"""
        deadline = None if limit is None else steady() + limit
        for url in self._in_turn():
            left = None if deadline is None else deadline - steady()
            if left is not None and left <= 0:
                break
            try:
                # Without the signatures, which we would not check: a
                # fiftieth of the bytes. (Older nodes do not know of that.)
                status, reply = (404, {}) if params.aggregation else \
                    self._http("GET", url, f"/block/slim/{header.hash.hex()}", limit=left)
                if status == 200:
                    block = Block.read_slim(bytes.fromhex(reply["slim"]), params.max_txs)
                else:
                    left = None if deadline is None else max(0.05, deadline - steady())
                    status, reply = self._http("GET", url, f"/block/raw/{header.hash.hex()}", limit=left)
                    if status != 200:
                        continue
                    block = Block.decode(bytes.fromhex(reply["block"]), params.max_txs, params.aggregation)
                if block.hash == header.hash and tx_root(block.txs) == header.tx_root:
                    return block
            except (OSError, ValueError, KeyError, TypeError, Invalid):
                continue
        raise Stop(f"error: no node would show block {header.height}")

    def headers_below(self, low: int, high: int, top: bytes, limit: float) -> dict:
        """{height: header} for `low` to `high`, known to be of our chain
        because they link up to `top`, the hash of the one at `high`."""
        end = steady() + limit
        for url in self._in_turn():
            left = end - steady()
            if left <= 0:
                break
            try:
                status, reply = self._http("GET", url, f"/headers/from/{low}", limit=left)
                batch = [decode_header(bytes.fromhex(h)) for h in reply["headers"]][:high - low + 1]
                if status == 200 and len(batch) == high - low + 1 and batch[-1].hash == top \
                        and all(h.height == low + i for i, h in enumerate(batch)) \
                        and all(b.prev == a.hash for a, b in zip(batch, batch[1:])):
                    return {h.height: h for h in batch}
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                continue
        raise Stop("error: no node would show the old blocks")

    def fee_rates(self) -> tuple:
        """(least, going rate) per 1,000 bytes: what the user's own nodes
        say, or if none answers the highest that any names. Advice only; the
        caller caps what it will act on. (To ask a stranger just before
        signing would also tell them when.)"""
        return self._rates(self.own) or self._rates(self.urls) or (0, 0)

    def _rates(self, urls: list):
        least, now, answered = 0, 0, False
        for url in urls:
            try:
                status, reply = self._http("GET", url, "/fees", limit=5)
            except (OSError, ValueError):
                continue
            a, b = reply.get("least"), reply.get("now")
            if status == 200 and type(a) is int and type(b) is int and 0 <= a <= b < 2**50:
                least, now, answered = max(least, a), max(now, b), True
        return (least, now) if answered else None


# ---- the wallet's own view of the chain -------------------------------------

def _home() -> str:
    return os.environ.get("HASHCHAIN_HOME") or os.path.join(os.path.expanduser("~"), ".hashchain")


found_open = ""             # what `home` found and mended, if so


def home() -> str:
    """The wallet's own folder. What is in it is believed (it says which
    nodes are the user's), so nobody else may be able to write there."""
    path = _home()
    os.makedirs(path, mode=0o700, exist_ok=True)
    info = os.stat(path)
    if info.st_uid != os.getuid():
        raise Stop(f"error: {path} belongs to another user of this machine")
    if stat.S_IMODE(info.st_mode) & 0o077:
        os.chmod(path, 0o700)
        if stat.S_IMODE(info.st_mode) & 0o022:
            global found_open
            found_open = f"other users of this machine could write in {path}, and what is there is believed. It is closed to them now"
            print(f"WARNING: {found_open}. If there are others, look at what is kept: 'check', 'networks', and your nodes, notaries and anchor",
                  file=sys.stderr)
    return path


def view_path(params: Params) -> str:
    """Where the chain is remembered: with an anchor in a place of its own,
    where nothing gets that was not held against it."""
    of = ""
    if params.anchor or params.notaries:
        height, block_hash = params.anchor or (0, bytes(HASH_LEN))
        who, needed = params.notaries or ((), 0)
        of = H(b"anchor", height.to_bytes(8, "big") + block_hash
               + (bytes([needed]) + b"".join(sorted(who)) if who else b"")).hex()[:16] + "."
    return os.path.join(home(), params.chain_id.hex()[:32] + "." + of + "view")


def _named(name: str, what: str, option: str, read) -> dict:
    """What the user named once, for each network. If that cannot be read
    they must know, or they would go on as if it still held."""
    if not os.path.lexists(_home()):        # (a node needs none, and may have no place to make one)
        return {}
    path = os.path.join(home(), name)
    try:
        stored = json.loads(files.read(path, 1 << 20))
        for kept in stored.values():
            read(kept)
        return stored
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, AttributeError, TypeError, KeyError, RecursionError):
        raise Stop(f"error: {path} cannot be read, and with it {what} that you named with {option}. Delete it, "
                   f"and say {option} again") from None


SHARED = re.compile("shared-[0-9a-f]{64}[.]sent")       # the record of a shared account, in the wallet's own folder
TOLD = "told"               # who changes the notaries or the anchors has this lock


def _name(name: str, read_all, params: Params, value) -> None:
    """Raises OSError or Stop if it cannot be kept: who relies on it must know."""
    from . import networks                  # (which needs this module)
    with networks.changing(TOLD, "what you named for a network"):
        stored = {k: v for k, v in read_all().items() if k != params.chain_id.hex()}
        if value:
            stored[params.chain_id.hex()] = value
        files.replace(os.path.join(home(), name), json.dumps(stored).encode())


def _read_notaries(kept: dict) -> tuple:
    who = tuple(sorted(bytes.fromhex(a) for a in kept["who"]))
    if len(set(who)) != len(who) or not all(len(a) == HASH_LEN for a in who):
        raise ValueError("not a list of notaries")
    Notaries(bytes(HASH_LEN), who, kept["needed"])          # raises ValueError if that is no set of them
    return who, kept["needed"]


def _all_notaries() -> dict:
    return _named("notaries.json", "the people", "--notary", _read_notaries)


def notaries_of(params: Params):
    """(addresses, how many are needed) of those the user goes by, or None."""
    kept = _all_notaries().get(params.chain_id.hex())
    return None if kept is None else _read_notaries(kept)


def remember_notaries(params: Params, notaries) -> None:
    """From now on every command goes by them. None: by nobody."""
    _name("notaries.json", _all_notaries, params,
          notaries and {"who": [a.hex() for a in sorted(notaries[0])], "needed": notaries[1]})


def _anchors() -> dict:
    return _named("anchors.json", "the block", "--anchor", read_anchor)


def read_anchor(text: str) -> tuple:
    """(height, hash) from HEIGHT:HASH, or ValueError."""
    found = re.fullmatch(r"([1-9][0-9]{0,17}):([0-9a-fA-F]{64})", text, re.ASCII) if isinstance(text, str) else None
    if not found:
        raise ValueError("an anchor looks like HEIGHT:HASH, as 'anchor' shows it")
    return int(found[1]), bytes.fromhex(found[2])


def anchor_of(params: Params):
    """The anchor that the user named for this network, or None."""
    text = _anchors().get(params.chain_id.hex())
    return None if text is None else read_anchor(text)


def remember_anchor(params: Params, anchor) -> None:
    """From now on it holds for every command. None: no more."""
    _name("anchors.json", _anchors, params, anchor and f"{anchor[0]}:{anchor[1].hex()}")


def _all_own() -> dict:
    """For all networks. If it is damaged the user must know: to name one of them anew would lose the others."""
    return _named("own-nodes.json", "the nodes of yours", "--trust-node", lambda urls: [net.name_of(u) for u in urls])


def own_nodes(params: Params) -> list:
    """The nodes the user has said are their own, for this network."""
    return [same_url(u) for u in _all_own().get(params.chain_id.hex(), ())]


def has_other_nodes(params: Params) -> bool:
    """Whether the user has named nodes for other networks, and none for this."""
    try:
        stored = json.loads(files.read(os.path.join(home(), "own-nodes.json"), 1 << 20))
        return any(urls and name != params.chain_id.hex() for name, urls in stored.items())
    except (OSError, ValueError, AttributeError, RecursionError, Stop):
        return False


def remember_own_nodes(params: Params, urls: list) -> None:
    path, stored, known = os.path.join(home(), "own-nodes.json"), _all_own(), own_nodes(params)
    if set(urls) <= set(known):
        return                      # (said every time; a full disk must not matter then)
    stored[params.chain_id.hex()] = known + [u for u in urls if u not in known]
    try:
        files.replace(path, json.dumps(stored).encode())
    except OSError as error:
        print(f"NOTE: cannot write {path} ({error.strerror}), so your own node is not remembered: name it "
              f"again the next time")          # no reason to hold up a claim


def read_secret(path: str) -> bytes:
    """What a node and its owner's wallet share, from its file."""
    try:
        fd = files.open_ordinary(path, os.O_RDONLY)
        with os.fdopen(fd, "rb") as f:
            open_to, raw = stat.S_IMODE(os.fstat(f.fileno()).st_mode) & 0o077, f.read(200)
    except OSError as error:
        raise Stop(f"error: cannot read {path}: {error.strerror}") from None
    if open_to:
        raise Stop(f"error: other users of this machine can read or change {path}. Run: chmod 600 {path}")
    if not re.fullmatch(rb"[0-9a-f]{64}\s*", raw):
        raise Stop(f"error: {path} is not a file made by 'node-secret'")
    return bytes.fromhex(raw.decode())


def node_secrets() -> dict:
    """{node: what it shares with this wallet}. Whoever cannot read them
    must not go on as if there were none: a node that has to prove itself
    would be believed without."""
    path = os.path.join(home(), "node-secrets.json")
    try:
        stored = json.loads(files.read(path, 1 << 20))
        held = {net.name_of(url): bytes.fromhex(secret) for url, secret in stored.items()}
        if any(len(secret) != 32 for secret in held.values()):
            raise ValueError("cut short")
        return held
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, AttributeError, TypeError, RecursionError):
        raise Stop(f"error: {path} cannot be read. It holds what your nodes prove themselves with. Remove it, and name "
                   f"each of them again with --trust-node and --node-secret") from None


def remember_secrets(urls: list, secret: bytes) -> None:
    """From now on these must prove every answer; with None, no more."""
    known = node_secrets()
    held = {**known, **dict.fromkeys(urls, secret)}
    held = {url: secret for url, secret in held.items() if secret}
    if held != known:
        path = os.path.join(home(), "node-secrets.json")
        try:
            files.replace(path, json.dumps({url: secret.hex() for url, secret in held.items()}).encode())
        except OSError as error:
            raise Stop(f"error: cannot write {path} ({error.strerror}), so the next command would believe that node "
                       f"without a proof") from None


def owned_anywhere(url: str) -> bool:
    """Whether it is one of the user's own for any network. If that cannot be read: yes."""
    try:
        stored = json.loads(files.read(os.path.join(home(), "own-nodes.json"), 1 << 20))
        return any(url in map(same_url, urls) for urls in stored.values())
    except FileNotFoundError:
        return False
    except (OSError, ValueError, AttributeError, TypeError, RecursionError, Stop):
        return True


def forget_own_nodes(params: Params, urls: list) -> None:
    path = os.path.join(home(), "own-nodes.json")
    kept = [u for u in own_nodes(params) if u not in urls]
    try:
        stored = json.loads(files.read(path, 1 << 20))
        stored[params.chain_id.hex()] = kept
        files.replace(path, json.dumps(stored).encode())
    except (OSError, ValueError, TypeError, AttributeError, RecursionError) as error:
        raise Stop(f"error: cannot change {path} ({safe(str(error))})") from None


def open_view(params: Params, nodes: Nodes, own: list = (), allow_stale: bool = False,
              client: LightClient = None, deadline: float = None, say=print) -> LightClient:
    """The chain to go by, brought up to date from every node, and
    `client.vouched`: whether anybody shows it whom the user has reason to
    believe. Decided afresh each time; see light.py for why.

    If one of the user's `own` nodes answers, its chain is the one, whatever
    others show (with several of them, the one with the most work). Otherwise it is the heaviest shown or remembered, and it is
    vouched for only as far as two nodes on different hosts show the same.
    """
    path, begun = view_path(params), steady()
    signers = _ask_notaries(params, nodes, say) if params.notaries else None
    if signers:                             # (what a chain gone by did have was checked then)
        params = replace(params, signed=max((g for g in (signers.signed, signers.before) if g), key=lambda g: g[0], default=None))
    patient = deadline is None              # with the user's own node: see below
    deadline = begun + LOOK_SECONDS if deadline is None else deadline
    if client is None:
        client = LightClient.load(params, path) or _held_against(params, say) or LightClient(params)
    # A final block that lies below all that is kept of a chain: nobody can say whether that chain has it, unless it was
    # seen when the chain went past it. Then all is looked at from the first block.
    told, known = client.short_told, client.short_of or client
    client = copy.copy(known)
    client.params = params
    if client.untold:
        client = LightClient(params)
    client.beyond, client.told_newer, client.short_of, client.short_told, client.unsure, client.whole = None, 0, None, False, False, None
    client.params, client.signers = params, signers
    client.marks = marks = Marks(path + ".work") if params.memory_mb else None
    client.watch = _watch(known)            # (the user is told if that one is replaced, though the look begins anew)
    client.watched = known.hash_at(client.watch)
    before = copy.copy(known)

    def reader(url, others_left=0, is_own=False):
        """Asks one node for headers. One that stalls may use up only its own
        share of the time. Of the user's own only the waiting counts, up to a
        limit: to check a long chain takes minutes, and that is no fault of its."""
        started = said = done = steady()
        share, waited = max(0.0, deadline - started) / (others_left + 1), 0.0

        def fetch(height):
            nonlocal said, waited, done, deadline
            asked = steady()
            spent = asked - started
            if is_own and patient and spent < OWN_LOOK_SECONDS:
                spent = waited
                deadline += asked - done        # nor is it the fault of whoever is asked after it
            if spent >= share:
                raise TimeoutError(OUT_OF_TIME)
            if asked - said > SAY_SECONDS:
                said = asked
                if marks:
                    marks.save()
                if is_own:
                    say(f"looking at your node's chain: {height - 1} blocks so far")
            try:
                status, reply = http_json("GET", f"{url}/headers/from/{height}", limit=share - spent)
                if status >= 500:           # busy, which anybody can make it: that says nothing of its chain
                    raise OSError(f"it is busy ({status})")
            except ValueError:
                raise OSError("its answer was cut short or made no sense") from None
            finally:
                done = steady()
                waited += done - asked
            headers = reply.get("headers")
            if status != 200 or not isinstance(headers, list) \
                    or not all(isinstance(h, str) for h in headers):
                raise Invalid("malformed header reply")
            return [bytes.fromhex(h) for h in headers]
        return fetch

    def follow(client, url, others_left, is_own):
        """What to go by after a look at one node's chain: that, or `client`.

        A look that is cut short changes nothing of what we go by. How far it
        got is kept apart, for each node by itself, and the next look at that
        node goes on from there. (Kept as if it were the chain we knew, nobody
        would be told that it replaced that one; not kept at all, a long chain
        on a slow line was never seen to its end. And in one place for all, a
        liar's would push out an honest one's.)"""
        ask, part = reader(url, others_left, is_own), f"{path}.{H(b'own' if is_own else b'part', url.encode()).hex()[:16]}.part"
        kept = LightClient.load_part(params, part, client.watch, client._clock)
        if kept is not None and (kept.sampled and not is_own or kept.untold):
            kept = None                     # (some of its work was never checked)
        start = other = kept or client
        try:
            starts = [client]
            if kept is not None:                # first the further one that is on its chain
                starts = sorted((c for c in (client, kept) if c.on_the_way(ask)), key=lambda c: -c.height) or [kept, client]
            for start in (*starts, LightClient(params, client._clock)):
                other = copy.copy(start)
                other.beyond = client.beyond            # what others showed today counts, wherever this look began
                other.marks, other.watch, other.against = marks, client.watch, client.to_outweigh
                with contextlib.suppress(Disagreement):         # (it left that one further back than we remember)
                    other.sync(ask, whatever_its_work=True, own=is_own)
                    break
        except OSError:
            if other.tip != start.tip:
                with contextlib.suppress(OSError):
                    other.save_part(part)
                    kept_some.append(url)
            if not other.sampled:           # (nor may a half of such a one outweigh anybody)
                halves.append(other)
            raise
        # (What was kept stays if the answers did not fit together: a block that is replaced between two of them is
        # enough for that, and all that is kept was checked.)
        _forget(part)
        if is_own or other.standing > client.standing:
            return other
        client = copy.copy(client)
        client.heed(other)
        if other.beyond and other.beyond[0] > client.total_work:
            client.beyond = max(client.beyond or (0, 0, 0), other.beyond)
        return client

    answered, problems, halves, kept_some, own_view, own_shown, answered_at = [], [], [], [], None, None, steady()
    own = [u for u in own if u in nodes.urls]
    order = own + [u for u in nodes.urls if u not in own]
    for position, url in enumerate(order):
        others = len(order) - 1 - position
        try:
            if url in own:                  # its chain, whatever is remembered or shown elsewhere
                shown = follow(client, url, others, True)
                if own_view is None or shown.standing > own_view.standing:
                    own_view, shown, own_shown = shown, own_view, url
                if shown is not None:       # an old program among them must not hide what a new one says
                    own_view.heed(shown)
                answered.append(url)
                continue
            if own_view is not None:        # others are only compared with it, and briefly
                deadline = min(deadline, answered_at + OTHERS_SECONDS)
                other = follow(own_view, url, others, False)
                own_view.heed(other)
                if other.total_work > own_view.total_work and other.height > own_view.height + 6:
                    say(f"note: {url} shows a chain with more work than your own node's, "
                        f"{other.height} blocks against {own_view.height}. Your node may be cut "
                        f"off from the network, or that one may be lying.")
                continue
            if client.sampled:
                # Its work was taken from the user's own node, and that is not here now. Weighed against what others
                # show, false work in it would keep the real chain out for good. So all is checked, from the start.
                say(f"NOTE: your own node does not answer, and of the {client.height} blocks that it showed only some were "
                    f"checked for their work. Without it all are, which can take a while")
                blank = LightClient(params, client._clock)
                blank.marks, blank.watch, blank.beyond = marks, client.watch, client.beyond
                client = blank
            client = follow(client, url, others, False)
            answered.append(url)
        except (OSError, ValueError, Invalid) as error:
            problems.append(f"{url}: {safe(str(error))}")
        finally:
            answered_at = steady() if url in own else answered_at
            if marks:
                marks.save()
    if own_view is not None:
        client = own_view
        if client.height == 0 and not allow_stale:
            raise Stop("error: your own node has no blocks yet. Try again when it has caught up "
                       "with its network." if client.unseen < CLOCK_SLOW else f"error: {SLOW_CLOCK}")
    if not answered:
        raise Stop("error: no node gave a chain that holds: " + "; ".join(problems) + "."
                   + (" What was looked at is kept: run the command again to go on from there."
                      if kept_some else "")
                   + (f" {START_IT}" if any("refused" in p for p in problems) else ""))
    if own_view is None:                    # half of a heavier chain says more than the whole of a lighter one
        client = max([client, *halves], key=lambda c: c.standing)
    for problem in problems:
        say(f"note: a node was not followed. {problem}")
    client.vouched = "your own node" if own_view is not None else False
    client.own_quiet = own if own_view is None else []
    # What enough notaries agreed on, and is not in this chain: then it is one that they left, or far behind.
    agreed = signers.agreed if signers else None
    left = agreed is not None and (client.height < agreed[0] or client.base <= agreed[0] and client.hash_at(agreed[0]) != agreed[1])
    if own_view is not None:
        said = {url: _says(url, params.anchor is not None) for url in own if url in answered}
        client.told_newer = max((newer for newer, _ in said.values()), default=0)
        if said[own_shown][1] or left:
            client.vouched, client.unsure = False, True
            say(f"NOTE: {UNSURE}")
    if signers:             # (whoever holds enough votes by later rules needs no node to say so)
        client.told_newer = max(client.told_newer, signers.moved)
    # The block named with --anchor is known to be right, and all before it. Whatever is cut off a chain that has it, it stays.
    sure = params.anchor[0] if params.anchor and client.anchored else 0
    if not client.vouched and not left and len({host_of(u) for u in answered}) > 1:
        height = _agreed(client, answered, reader)
        final = client.params.signed[0] if client.params.signed and client.anchored else 0
        if height is not None and client.height - height <= AGREE_WITHIN and height >= final:   # (below that, see the next)
            # Go by no more than both show: the blocks above may be one
            # node's invention, and what is read is read at the tip.
            if not client.newer and client.beyond:      # (what did not outweigh the whole of this chain does
                client.beyond = *client.beyond[:2], 0   # not come to by looking at less of it)
            client.cut(max(height, sure))
            client.vouched = "two nodes on different hosts"
    if not client.vouched and params.signed and client.anchored and params.signed[0] >= client.base \
            and time.time() - client.at(max(params.signed[0], sure)).timestamp <= STALE_INTERVALS * params.block_seconds:
        # What enough notaries signed needs nobody else to vouch for it. What lies above may be one node's invention.
        client.whole = copy.copy(client)
        client.cut(max(params.signed[0], sure))
        client.vouched, client.unsure = BY_NOTARIES, False
    if not client.anchored:
        client.vouched = False
        say(f"NOTE: {why_not(client)}")
    elif signers:
        _keep_signed(client, signers, _said_path(params, signers), say)
    if client.newer:
        note_newer(client, say)
    else:
        note_clock(client.unseen, say)
    replaced = _replaced(before, client)
    if replaced:
        say(LEFT_BEHIND)
    elif replaced is None:
        say(f"WARNING: this chain has {client.height} blocks, and the one this wallet knew had {before.height}. It may "
            f"be the same one, not caught up yet, or another that replaced it: that cannot be told from here. If it "
            f"is another, payments you saw mined may be undone.")
    if replaced is False and before.base <= client.height < before.height \
            and client.tip.hash == before.hash_at(client.height):
        # The same chain, not as far. Taken for all we knew, it could go on as another, and nobody would be told (nor
        # if it lost a few blocks at a time).
        client.short_of, client.short_told = before, told
        if client.height < client.watch and not told:                        # (said once, however often it is looked at while waiting)
            client.short_told = True
            say(f"NOTE: this chain has {client.height} blocks so far, and the wallet has seen it with {before.height}. "
                f"What came after is not shown now")
    else:
        _save_view(client, path, client.vouched)
    client.age = max(0, int(time.time()) - client.tip.timestamp)    # a little ahead is not "old"
    # (Where others follow later rules nothing here is new, and nobody is kept
    # from knowing it. That stops all but a claim whose secret is out: see
    # need_vouched. This would stop that too, and lose the coin.)
    if client.age > STALE_INTERVALS * params.block_seconds and not allow_stale and not client.newer:
        raise Stop(f"error: the newest block shown is {client.age} seconds old. The node "
                   f"may be withholding recent blocks, so nothing it shows can be relied on. "
                   f"Try another node, or pass --allow-stale if the network is known to be idle.")
    # Where the real chain has probably got to by now, block or no block
    # shown: deadlines are judged by this, not by what a node lets us see.
    client.read_at = answered_at
    client.likely_height = likely_now(client, params)
    return client


def _says(url: str, anchored: bool = False) -> tuple:
    """What a node of the user's own says of itself: from which height others
    follow later rules (0: from none, or it does not answer), and whether it
    has yet to get to the block that was named to it with --anchor (if the
    wallet is `anchored` it sees that for itself), or that its notaries signed."""
    try:
        status = http_json("GET", url + "/status", limit=5)[1]
        height, unsure = status.get("newer"), bool(status.get("astray") or status.get("anchor_error") and not anchored)
    except (OSError, ValueError, AttributeError):
        return 0, False
    return height if type(height) is int and 0 < height < MANY_BLOCKS else 0, unsure


UNSURE = ("your own node has not got to the block that was named to it with --anchor, or that its notaries signed. So it "
          "is not known whether what it shows is the real chain")


def _held_against(params: Params, say=print):
    """The chain that was remembered before there was this anchor, if it can
    be gone on from. (Else the next look begins at the first block.)"""
    if params.anchor is None and params.notaries is None:
        return None
    known = LightClient.load(params, view_path(replace(params, anchor=None, notaries=None)))
    if known is None or params.signed and params.signed[0] < known.base:
        return None
    if params.anchor is None:
        return known                        # (if it lacks what the notaries signed, it is seen to be replaced)
    height, block_hash = params.anchor
    if height < known.base:
        return None                         # (not seen any more: that block is looked for afresh)
    if height > known.height or known.hash_at(height) == block_hash:
        return known
    # (Said until there is a record of the other one, which is once if all goes well.)
    say(f"WARNING: the chain this wallet knew has another block {height} than the one named with --anchor. If the anchor is "
        f"right, that chain was a false one, and payments you saw mined on it are undone")
    return None


LEFT_BEHIND = ("WARNING: the chain this wallet knew has been replaced by another that splits off "
               "far below its tip. Payments you saw mined may be undone.")
NO_ANCHOR = ("the chain shown has {} blocks and does not get to block {}, which was named with --anchor. So it is not known "
             "to be the real one. Either the node has not caught up yet, or it shows another chain")


BY_NOTARIES = "enough of your notaries"
NOT_SIGNED = ("the chain shown has {} blocks and does not have block {}, which enough of your notaries signed. So it is not "
              "the real one, or the node has not caught up yet")


def why_not(client: LightClient) -> str:
    """Why a chain that lacks a block it must have is not to be gone by."""
    lacks = client.lacks
    return (NO_ANCHOR if lacks == client.params.anchor else NOT_SIGNED).format(client.height, lacks[0])


def _said_path(params: Params, signers: Notaries) -> str:
    """Of a network and a set of notaries, whatever else the user names."""
    return os.path.join(home(), params.chain_id.hex()[:32] + "." + signers.circle.hex()[:16] + ".said")


def _read_said(path: str, rules, name: str = "had") -> tuple:
    """(statements, the newest final block that a chain gone by did have).
    `rules(height)`: a block that was final under other rules than are in
    force there now, before the newer release came, is not final for us."""
    kept = json.loads(files.read(path, MOST_FILE))
    final = kept[name]
    if final and final[2] != rules(int(final[0])):
        final = None
    return decode_all(kept["statements"]), final and (int(final[0]), bytes.fromhex(final[1]))


def last_final(params: Params, notaries: tuple):
    """The newest final block, (height, hash), by these notaries, that a chain
    gone by did have. Or None."""
    path = _said_path(params, Notaries(params.chain_id, *notaries))
    try:
        return _read_said(path, params.edition_at)[1]
    except FileNotFoundError:
        return None
    except NOT_READ:
        raise _not_read(path) from None


def final_in(params: Params, folder: str):
    """The newest final block that a node knew when it stopped, if what is
    kept in its folder is of this network. Or None."""
    try:
        said, final = _read_said(os.path.join(folder, "notary.dat"), params.edition_at, "final")
    except FileNotFoundError:
        return None
    try:
        if final and not any(s.holds(params.chain_id) for s in said):
            raise ValueError("no vote in it is one of this network")
        return final
    except sig.CannotCheck as error:
        raise Stop(f"STOPPED: what your notaries signed cannot be checked just now ({error}). Try again") from None


def _not_read(path: str) -> Stop:
    return Stop(f"STOPPED: {path} cannot be read. It says what your notaries have settled so far, and without it a false history could "
                f"be taken for the real one. Put it back from a copy. If there is none, delete it: then only what a node shows now counts")


NOT_READ = (OSError, ValueError, RecursionError, KeyError, TypeError, AttributeError, IndexError)


def _ask_notaries(params: Params, nodes: Nodes, say) -> Notaries:
    """What the notaries said, as far as was known here and as any node shows
    it. Each statement is checked, so it does not matter who shows it."""
    signers = Notaries(params.chain_id, *params.notaries, params.edition_at)
    signers.before, path, news = None, _said_path(params, signers), False
    try:
        said, signers.before = _read_said(path, signers.rules)
        wrong = signers.take(said)[1]
    except FileNotFoundError:
        wrong = None
    except NOT_READ:
        raise _not_read(path) from None
    if isinstance(wrong, CannotCheck):
        raise Stop(f"STOPPED: what your notaries signed cannot be checked just now ({wrong}). Try again")
    if wrong:
        raise _not_read(path)
    for url in nodes.urls:
        with contextlib.suppress(OSError, ValueError, KeyError, TypeError, AttributeError):
            news |= bool(signers.take(decode_all(http_json("GET", url + "/notary", limit=15)[1]["statements"]))[0])
    if signers.foul:
        say(f"WARNING: {len(signers.foul)} of your notaries cast votes that contradict each other, which honest ones never do: "
            + ", ".join(show_address(who) for who in sorted(signers.foul)) + ". Agree with the others on somebody else in their place")
    if not signers.signed and not signers.before:
        say(f"NOTE: no node has shown a block that {signers.needed} of your {len(signers.who)} notaries signed, so work decides")
    if news:                                # at once: the next node that is asked may keep it from us
        _keep_said(signers, path, say)
    return signers


def _keep_said(signers: Notaries, path: str, say) -> None:
    try:
        lock = files.open_ordinary(path + ".lock", os.O_RDWR | os.O_CREAT)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX)
            with contextlib.suppress(*NOT_READ):    # another command may have heard more meanwhile
                said, had = _read_said(path, signers.rules)
                signers.take(said)
                signers.before = max((h for h in (had, signers.before) if h), default=None)
            had = signers.before and [signers.before[0], signers.before[1].hex(), signers.rules(signers.before[0])]
            files.replace(path, json.dumps({"statements": [s.encode().hex() for s in signers.all()], "had": had}).encode())
        finally:
            os.close(lock)
    except OSError as error:
        say(f"WARNING: what your notaries signed cannot be kept here ({error.strerror}). The next command knows nothing of it, and a "
            f"node that keeps it back could then show another history")


def _keep_signed(client: LightClient, signers: Notaries, path: str, say) -> None:
    """This chain has the newest final block. It must have the one we went by
    before, too."""
    old = signers.before
    if old and old[0] >= client.base and client.hash_at(old[0]) != old[1]:
        raise Stop(f"STOPPED: your notaries signed block {client.params.signed[0]} of a history that leaves the one which they settled "
                   f"before, at block {old[0]}. Honest ones never do that. Go by nothing until you know from them what happened")
    if client.params.signed and client.params.signed != old:
        signers.before = client.params.signed
        _keep_said(signers, path, say)


def _forget(path: str) -> None:
    with contextlib.suppress(OSError):
        os.unlink(path)


def _save_view(client: LightClient, path: str, whatever_its_work=False) -> None:
    """What is saved only shortens the next look. A full disk must not end a
    claim whose secret is out."""
    try:
        client.save(path, whatever_its_work=whatever_its_work)
    except OSError as error:
        print(f"note: what was read of the chain could not be saved ({error.strerror})")


def height_by_now(client: LightClient) -> int:
    """How far the chain has got: more than is looked at, if that ends at the
    last block that the notaries made final."""
    return max(client.whole.height, client.likely_height) if client.vouched == BY_NOTARIES and client.whole else client.height


def likely_now(client: LightClient, params: Params) -> int:
    """Where the chain should be at this moment, however long ago it was read.

    A block's time is its miner's word, and may be up to 12 intervals ahead:
    a tip dated so would hide that newer blocks are kept back. So the two
    before it are asked as well, and the clock since the chain was read. The
    older ones count for no more than a false date could have hidden, or one
    long pause would look like many blocks."""
    spacing, height, read = params.block_seconds, client.height, steady()

    def since(moment, now=time.time()) -> int:
        return max(0, int(now - moment)) // spacing
    tip = client.at(height).timestamp
    best = max(getattr(client, "likely_height", 0), height + since(tip),
               height + since(getattr(client, "read_at", read), read), height + since(getattr(client, "silent_since", read), read))
    most = height + since(tip - DATED_AHEAD * spacing)
    for back in (1, 2):
        if height - back >= max(client.base, 1):
            best = max(best, min(most, height - back + since(client.at(height - back).timestamp)))
    return best


def _watch(client: LightClient) -> int:
    """The height by which `_replaced` decides: any chain that differs there
    left this one well below its tip (an ordinary reorganisation changes only
    the last few blocks)."""
    return max(client.base, client.height - AGREE_WITHIN)


def _replaced(before: LightClient, now: LightClient):
    """Whether the chain we knew has been left well below its tip. None if
    that cannot be told: `now` ends below the oldest block we remember.
    `now.watch` is `_watch(before)`."""
    if now.watch == 0:                      # a chain of a few blocks
        return False
    if now.height >= now.watch:
        return now.watched != before.hash_at(now.watch)
    if now.height < before.base:
        return None
    return now.hash_at(now.height) != before.hash_at(now.height)


def _agreed(client: LightClient, urls: list, reader):
    """The highest block of `client` that two nodes on different hosts show."""
    window = 4 * AGREE_WITHIN
    first = max(client.base, client.height - window)
    ours = client.hashes[first - client.base:]
    tops = {}                               # host -> how many of `ours` it shows, from the first on
    for url in urls:
        try:
            shown = [decode_header(raw).hash for raw in reader(url)(first)[:window + 1]]
        except (OSError, ValueError, Invalid, TypeError):       # DecodeError is a ValueError
            continue
        same = 0
        while same < min(len(ours), len(shown)) and ours[same] == shown[same]:
            same += 1
        tops[host_of(url)] = max(same, tops.get(host_of(url), 0))
    best = sorted(tops.values(), reverse=True)
    return first + best[1] - 1 if len(best) > 1 and best[1] else None


OFFLINE_HINT = (" (on a machine that is never online: sign with --chain-height and the height you read "
                "on another screen)")

START_IT = "Is the node running? Start it as before, with the same --data, and try again."

FIRST_LOOK = ("NOT VOUCHED FOR: nobody this wallet has reason to believe shows this chain, and a "
              "false one can be made in seconds. If you run a node, name it once with --trust-node "
              "http://HOST:PORT (it is remembered). Otherwise name two nodes run by different "
              "people, each with --node.")


def need_vouched(client: LightClient, what: str, hint: str = None, out: bool = False) -> None:
    """Stop unless there is reason to go by this chain. (`out`: a secret is
    out already, and to stop now would lose what it opens.)"""
    if client.newer and not out:
        raise Stop(f"STOPPED: {what} rests on the chain that everybody goes by, and {OUTDATED.format(client.newer)}. "
                   f"{(hint or 'Nothing was sent.').replace(FIRST_LOOK, '').strip()}")
    if not client.anchored:
        raise Stop(f"STOPPED: {what} rests on the chain being the real one, and {why_not(client)}. "
                   f"{(hint or 'Nothing was sent.').replace(FIRST_LOOK, '').strip()}")
    if getattr(client, "unsure", False):
        raise Stop(f"STOPPED: {what} rests on the chain being the real one, and {UNSURE}. "
                   f"{(hint or 'Nothing was sent.').replace(FIRST_LOOK, '').strip()}")
    if not client.vouched and getattr(client, "own_quiet", None):
        raise Stop(f"STOPPED: {what} rests on the chain being the real one, and your own node "
                   f"({', '.join(client.own_quiet)}) does not answer. "
                   f"{(hint or 'Nothing was sent.').replace(FIRST_LOOK, '').strip()} {START_IT} "
                   f"If it is yours no longer, --forget-node takes it off the list.")
    if not client.vouched:
        raise Stop(f"STOPPED: {what} rests on the chain being the real one. {hint or FIRST_LOOK}")


# ---- what this key has sent --------------------------------------------------

@dataclass
class Entry:
    """A payment this key signed.

    waiting  it may still be mined, and nodes were last willing to take it
    refused  every node that answered turned it down; it holds no number,
             but it was signed and shown, so it could still turn up
    replaced a later version with the same number was offered instead
    lapsed   its last block has passed. A reorganisation of the last few
             blocks could still bring it back, so it is remembered; but its
             number may be used again at once, since only one payment per
             number can ever be mined
    unclear  its number has been used, and no node would show the blocks
             that tell by what. Asked again every time, and never let go
             of until answered
    settled  it was seen in a block (`at`). Kept for EXPIRES_IN blocks after
             that was found out or repeating it was last refused, so that a
             command given again, or a script that keeps trying, is noticed
    beaten   its number was used by another payment, in the block `at`. Until
             that block is DEAD_DEPTH deep it may be undone, and this one
             mined after all, so until then it is not called dead and
             repeating it is refused
    drafted  (shared accounts) written or signed here, never sent from here.
             Whoever holds the draft may complete and send it, so it is
             possible; but it holds no number
    """
    tx: Tx
    state: str = "waiting"
    since: int = 0              # height of the chain when it was signed (-1: not known)
    rivals: tuple = ()          # ids of earlier versions with the same number (bumped, cancelled)
    at: tuple = None            # (height, hash) of the block in which its number was used
    asked: int = 0              # height when it was found settled, or repeating it last refused
    read: tuple = None          # (low, high, hash of high, hash below low): blocks known not to
                                # hold anything with its number
    offered: bool = False       # given to nodes, as far as this run knows (not kept in the file)
    swap: dict = None           # (locks drafted here) what it answers; {}: nothing. None: not drafted here
    chosen: bool = False        # (shared accounts) drafted or signed here. What was only sent on for others says nothing of whom the user knows.
                                # None: an older release wrote it, which did not say
    fresh: bool = False         # drafted or signed by this very command (not kept in the file)


OUT, MAYBE = "out", "maybe"     # what is known of a secret: see Record.known


def _checksum(whole: dict) -> str:
    """Against damage, not against people: whoever can write the file can
    write this too."""
    return hashlib.sha256(json.dumps(whole, sort_keys=True).encode()).hexdigest()


STATES = ("waiting", "refused", "replaced", "lapsed", "unclear", "settled", "beaten", "drafted")


def _sure(client: LightClient) -> int:
    """Whatever this chain shows below that block stays so."""
    return client.final if client.params.notaries else client.height - DEAD_DEPTH


class Record:
    """The payments one account has sent: in a file beside the key, or for a
    shared account in the wallet's own folder.

    It holds only what was already shown to a network. It is still not
    believed: an entry counts only if it decodes, is this sender's, and its
    signature verifies. `with Record(...)` holds a lock, so two wallet runs
    for one key take turns; otherwise both would use the same number.
    """

    def __init__(self, base: str, chain_id: bytes, sender: bytes, say=print, keep: int = None, shared: bool = False):
        self.shared = shared        # whether it is a shared account's. (Said by the account: to see it by the path failed twice)
        self.keep = keep or EXPIRES_IN      # blocks a settled payment is remembered
        self.told = 0               # a height the user gave, good for this command only
        self.path = base + ".sent"
        self.chain_id, self.sender, self._say = chain_id, sender, say
        self.entries, self._others = [], []
        self.secrets = {}           # hash of a secret -> OUT or MAYBE, for good. The one place where it
                                    # is known whether a claim may still be held back (see `out`)
        self.seen = 0               # height of the last chain somebody vouched for
        self.sure = -DEAD_DEPTH     # what could only be mined up to a block below this never will be: see `settle`
        self.final_only = False     # whether nothing after the newest final block could be looked at

    @classmethod
    def sound(cls, base: str, sender: bytes = b"") -> bool:
        """Raises Stop if the wallet would not go by the record there, so far as that shows; more of it shows if the
        key's address is known. Returns whether what is in it is of that key."""
        record = cls(base, b"", sender)
        record._load()
        if not sender:
            return True
        for e in record._others:                # (of whatever network: `_load` looks at one)
            if e.state != "settled" and e.tx.sig and not verify_tx(e.tx):
                raise Stop(f"STOPPED: the record of payments sent, {record.path}, is damaged: it holds a payment that this key never signed")
        return bool(record._others) or not json.loads(files.read(record.path, MAX_RECORD))["sent"]

    def look(self, client: LightClient) -> None:
        self.height, self.final_only = client.height, client.vouched == BY_NOTARIES

    def __enter__(self):
        try:
            self._lock = files.open_ordinary(self.path + ".lock", os.O_WRONLY | os.O_CREAT)
        except OSError as error:
            raise Stop(f"error: cannot keep a record of payments at {self.path} "
                       f"({error.strerror}). Nothing was sent.") from None
        deadline, told = steady() + LOCK_WAIT, False
        while True:
            try:
                fcntl.flock(self._lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if steady() > deadline:
                    os.close(self._lock)
                    raise Stop("error: another wallet run for this key has not finished. "
                               "Nothing was sent. Try again when it has.") from None
                if not told:
                    self._say("waiting for another wallet run for this key to finish...")
                    told = True
                time.sleep(0.2)
        try:
            self._load()
        except BaseException:
            os.close(self._lock)
            raise
        return self

    def __exit__(self, *exc):
        os.close(self._lock)
        self._teach()

    def _teach(self) -> None:
        """Whom this account paid is known from now on. This is the only place where that is learned from payments: here it is certain whose
        they are. No file can say so. What lies beside a key, a stranger may have put there, and written in it what they liked; so a payment
        counts by its signature. A shared account's counts if it was drafted or signed here as well, and not if it was only sent on: whoever
        drafted that may be anybody. (A draft without signatures counts in the command that makes it. Later, or where nothing says who made
        it, it only leaves known what is known: that file too may have come on a stick from another machine.)"""
        from . import people                # (which needs this module)
        shared, done, hoped = self.shared, {}, {}
        for e in self._others + self.entries:
            into = done if e.state == "settled" else hoped if e.state in ("waiting", "unclear", "drafted") else None
            if into is None or (e.chosen is False if shared else not e.tx.sig):
                continue
            tx = e.tx if not shared or e.fresh or e.chosen and e.tx.sig else None       # (None: it teaches nothing new)
            for addr in (e.tx.sender, *recipients(e.tx)):
                if tx or addr not in into:
                    into.pop(addr, None)
                    into[addr] = tx
        # What `_load` looked at already, or was made just now.
        certain = {id(e.tx) for e in self.entries if e.fresh or e.state != "settled" and e.tx.sig}
        people.paid(self.sender, done, hoped, verify_tx, lambda tx: id(tx) in certain,
                    wait=1.0 if any(e.fresh for e in self.entries) else 0)      # (a draft teaches only now, and is never as urgent as a claim)

    def _load(self) -> None:
        """A record that cannot be read whole is not an empty one: what is
        missing from it could be paid again."""
        damaged = Stop(f"STOPPED: the record of payments sent, {self.path}, is damaged. Nothing was "
                       f"sent. Something may still be waiting that this wallet no longer knows of. "
                       f"Look at the balance; if you are sure nothing is, move that file away.")
        try:
            whole = json.loads(files.read(self.path, MAX_RECORD))
            stored, self.seen = whole["sent"], int(whole.get("seen", 0))
            self.sure = int(whole.get("sure", self.seen - DEAD_DEPTH))
            if "sum" in whole and whole.pop("sum") != _checksum(whole):
                raise damaged
            secrets = whole.get("secrets", [])
            before = not isinstance(secrets, dict)      # written before stage 15, when each claim had its own
            self.secrets = {bytes.fromhex(h): OUT if before else secrets[h] for h in secrets}
            if not set(self.secrets.values()) <= {OUT, MAYBE}:
                raise damaged
        except FileNotFoundError:
            return
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            raise damaged from None
        if not isinstance(stored, list):
            raise damaged
        for item in stored:
            try:
                if item["state"] == "drafted" or item.get("unsigned"):
                    r = Reader(bytes.fromhex(item["tx"]))
                    tx = Tx.read(r, signed=False)
                    r.done()
                else:
                    tx = Tx.decode(bytes.fromhex(item["tx"]))
                at, read = item.get("at"), item.get("read")
                entry = Entry(tx, item["state"] if item["state"] in STATES else "waiting",
                              max(-1, int(item["since"])),
                              tuple(bytes.fromhex(r) for r in item["rivals"][:64]),
                              (int(at[0]), bytes.fromhex(at[1])) if at else None,
                              int(item.get("asked", 0)),
                              (int(read[0]), int(read[1]), bytes.fromhex(read[2]),
                               bytes.fromhex(read[3])) if read else None, offered=True,
                              swap=item.get("swap") if isinstance(item.get("swap"), dict) else None,
                              chosen=item["chosen"] is True if "chosen" in item else None)
            except (ValueError, TypeError, KeyError, IndexError, AttributeError, DecodeError):
                raise damaged from None
            if tx.sender != self.sender:
                continue                            # another key's: not ours to judge
            if before and tx.kind == CLAIM and not self.out(tx.action):
                # Where nothing was said it counts as out: held back, the
                # coin would be lost if it was.
                known = OUT if item.get("out") is not False else MAYBE if item.get("maybe") is True else None
                self.learn(tx.action, known or self.known(tx.action))
            if tx.chain_id != self.chain_id:
                self._others.append(entry)
            elif entry.state == "settled" or tx.suite == MULTI_SUITE and not tx.sig or verify_tx(tx):
                # (A draft, or what was mined, can only make this wallet more
                # careful; and there may be hundreds of the latter.)
                self.entries.append(entry)
            else:
                raise damaged

    def save(self) -> None:
        # Nothing that may still be mined is ever dropped to save space:
        # `room()` stops new payments first. Only finished ones make way.
        def finished(e) -> bool:
            return e.state == "settled" or e.state == "drafted" and bool(e.tx.expires) \
                and e.tx.expires < self.sure
        live = [e for e in self.entries if not finished(e) or e.state == "settled"]
        done = [e for e in self.entries if e.state != "settled" and finished(e)][-MAX_REMEMBERED:]
        kept = self._others + done + live
        # (What is settled is let go by age, in `settle`, never by number: a
        # repeat of it would pay twice.)
        for e in live:
            if e.state == "settled" and e.tx.sig and e.at[0] + FAR_DEPTH - DEAD_DEPTH < self.sure:
                # Too deep to be undone, so never to be given out again. Its
                # signatures are nearly all of its size, and a busy account
                # has thousands of these.
                e.tx, e.at = replace(e.tx, sig=b""), (e.at[0], b"")
        whole = {"seen": self.seen, "sure": self.sure, "secrets": {h.hex(): what for h, what in self.secrets.items()}, "sent": [
            {"tx": (e.tx.encode() if e.tx.sig else e.tx.body()).hex(), "unsigned": not e.tx.sig,
             "state": e.state, "since": e.since,
             "rivals": [r.hex() for r in e.rivals],
             "at": [e.at[0], e.at[1].hex()] if e.at else None, "asked": e.asked,
             "read": [*e.read[:2], e.read[2].hex(), e.read[3].hex()] if e.read else None,
             **({} if e.swap is None else {"swap": e.swap}), **({} if e.chosen is None else {"chosen": e.chosen})}
            for e in kept]}
        text = json.dumps({**whole, "sum": _checksum(whole)}).encode()
        if len(text) > MAX_RECORD:
            raise Stop(f"STOPPED: the record of payments sent, {self.path}, would grow past what can "
                       f"be read back. Nothing new was sent.")
        files.replace(self.path, text)

    def known(self, action: tuple) -> str:
        """Of a claim's secret: OUT if anybody has it, or may (by this claim,
        or by one of another escrow that the same secret opens); MAYBE if the
        user's own node was sent it and has not answered; None if it has not
        left this machine. Signed is not shown: until it is OUT, every check
        that comes before showing a secret is made again each time."""
        return self.secrets.get(hashlib.sha256(action[2]).digest()) if action[:1] == (CLAIM,) else None

    def out(self, action: tuple) -> bool:
        return self.known(action) == OUT

    def learn(self, action: tuple, what: str) -> None:
        """`what` as `known` gives it."""
        hashed = hashlib.sha256(action[2]).digest()
        if what is None:
            self.secrets.pop(hashed, None)
        else:
            self.secrets[hashed] = what

    def over(self, e: Entry) -> bool:
        """Its time ended well before the last chain somebody vouched for:
        whatever became of it, it cannot happen now."""
        return bool(e.tx.expires) and e.tx.expires < max(self.sure, self.told - DEAD_DEPTH)

    def room(self, whose: str = "this key", secret_out: bool = False) -> None:
        """Stop, before anything is signed, if there is no place for more.
        (Never for a claim whose secret is out, unless no node would take it.)"""
        waiting = len(self.live())
        if waiting >= pool.WINDOW:
            raise Stop(f"STOPPED: {waiting} payments from {whose} are waiting to be mined, the most "
                       f"a node takes. Nothing new was sent. Try again once some are mined.")
        if not secret_out and sum(e.state not in ("settled", "unclear") and not self.over(e)
                                  for e in self.entries) >= MAX_REMEMBERED:
            shared = whose != "this key"
            raise Stop(f"STOPPED: too many payments from {whose} were refused, replaced or signed and "
                       f"could still turn up. Nothing new was signed or sent. They run out once their "
                       f"last blocks have passed, and if you go by notaries once those have signed so far (if they never "
                       f"will again, --notary none goes by work alone). Run '{'multisig-pending' if shared else 'pending'}', "
                       f"which looks at the chain and shows them"
                       + (OFFLINE_HINT if shared else "") + ".")

    def settle(self, client: LightClient, count: int, find_used) -> tuple:
        """Bring entries up to date with the sender's proven count. Returns
        (dead, news): entries that now never can be mined, and
        [(mined, height, others), ...] for numbers just found to have been
        used, where `mined` is the version that was, or None if the number
        went to a payment this record does not know.

        Nothing is assumed: `find_used({number: lowest height it was signed
        at})` looks through the blocks and returns {number: (id, height)}
        for what it found, with id None if every block that any version
        could be in was read and none was in them. (A cancelled payment may have won its race, and
        another copy of this key may have used the number.) Numbers not
        found stay open. And nothing is final before it is DEAD_DEPTH blocks
        deep: a reorganisation of a block or two is ordinary, and brings
        back what an undone block had beaten. Whoever goes by notaries has
        better than that: what these made final. Then depth says nothing. A
        node that was cut off from them can show hundreds of blocks that they
        never signed, and what was lost there is mined all the same where
        they are. (To send it again on such a word paid it twice.)
        """
        horizon, self.seen = _sure(client), client.height
        self.sure = horizon
        for e in self.entries:
            if e.since < 0 and e.tx.nonce >= count:
                e.since = client.height     # its number is unused so far: no block below holds it

        def stands(at) -> bool:
            # One below what we hold is looked up again: it may have been
            # undone while nobody was looking. (No hash: it was already that
            # deep when it was found.)
            return at is not None and (not at[1] or (
                client.base <= at[0] <= client.height and client.hash_at(at[0]) == at[1]))
        for e in self.entries:
            if e.state in ("settled", "beaten") and not stands(e.at):
                e.state, e.at = "waiting" if e.state == "settled" else "replaced", None
        for e in self.entries:
            if e.state == "lapsed" and e.tx.expires > client.height and e.tx.nonce >= count:     # another chain now, and shorter
                e.state = "replaced" if any(o.state == "waiting" and o.tx.nonce == e.tx.nonce for o in self.entries) else "waiting"
        freed = {}                          # numbers given back that several versions claim
        for e in self.entries:
            if e.state == "unclear" and e.tx.nonce >= count:
                if e.tx.nonce in freed:
                    freed[e.tx.nonce].state = "replaced"
                e.state, freed[e.tx.nonce] = "waiting", e
        open_numbers = {}
        for e in self.entries:
            if e.at is None and e.tx.nonce < count:
                open_numbers[e.tx.nonce] = min(e.since, open_numbers.get(e.tx.nonce, e.since))
        news, used = [], find_used(open_numbers) if open_numbers else {}
        for number in sorted(open_numbers):
            versions = [e for e in self.entries if e.tx.nonce == number]
            if number not in used:
                for e in versions:
                    e.state = "unclear"
                continue
            txid, height = used[number]
            for e in versions:
                e.state = "settled" if e.tx.txid == txid else "beaten"      # (txid may be None)
                if e.state == "settled" and e.tx.kind == CLAIM:
                    self.learn(e.tx.action, OUT)            # there for all to read
                e.at = (height, client.hash_at(height) if height >= client.base else b"")
                e.asked = client.height     # known from now on, however long ago it was
            news.append((next((e for e in versions if e.state == "settled"), None),
                         height if txid else None,
                         [e for e in versions if e.state == "beaten"]))
        dead, kept = [], []
        for e in self.entries:
            past = bool(e.tx.expires) and e.tx.expires < horizon
            if e.state == "waiting" and e.tx.expires and e.tx.expires <= client.height:
                e.state = "lapsed"
            if e.state == "beaten" and (past or e.at[0] <= horizon and e.tx.kind != CLAIM):
                # (That a claim's secret is out is remembered to its deadline.)
                dead.append(e)
            elif e.state == "lapsed" and past:
                dead.append(e)
            elif e.state == "settled":
                if any(e is mined for mined, _, _ in news) or \
                        max(e.at[0], e.asked) + self.keep >= horizon + DEAD_DEPTH:
                    kept.append(e)
            elif e.state == "unclear" or not past:
                kept.append(e)
        self.entries = kept
        return dead, news

    def live(self) -> list:
        """What may still be mined and nodes were last willing to take, by number."""
        return sorted((e for e in self.entries if e.state == "waiting"), key=lambda e: e.tx.nonce)

    def twins(self, outputs: tuple, action: tuple, number: int, but: bytes = None) -> list:
        """Entries that pay exactly this under another number, so that both
        could be mined. (One that holds no number and had this very one is
        no danger: only one payment per number can ever be mined. A replaced
        one counts: it may still win. `but` is the payment itself.)"""
        if action[:1] and action[0] in pool.HINDERS:
            return []                       # an escrow is settled once, whatever is sent; and to ask, or have paid
                                            # what was asked, a second time brings nobody anything more
        def deed(outs, act):
            # In whatever order or parts the same people get the same. And a
            # lock's deadline is counted from the newest block, so typing the
            # same command a block later gives another one. So does the
            # least that a trade takes: it is reckoned from the price now.
            each = {}
            for to, amount in outs:
                each[to] = each.get(to, 0) + amount
            return each, act[:{LOCK: 5, ORDER: 4, DEPOSIT: 2, WITHDRAW: 3}.get(act[0])] if act else act

        def near(act):
            # A deposit offers what fits the price now, so its amounts move
            # with the price. Those of about the same size are taken for one.
            return action[:1] != (DEPOSIT,) or all(abs(a - b) * 10 <= max(a, b) for a, b in zip(act[2:4], action[2:4]))
        return [e for e in self.entries if deed(e.tx.outputs, e.tx.action) == deed(outputs, action)
                and near(e.tx.action)
                and e.tx.txid != but
                and not (e.state in ("refused", "lapsed", "drafted") and e.tx.nonce == number)]

    def next_number(self, count: int) -> int:
        """The lowest number no live payment holds. (Not always one past the
        last: if one in the middle died, its number must be used, or nothing
        after it could ever be mined.)"""
        taken = {e.tx.nonce for e in self.live()}
        while count in taken:
            count += 1
        return count

    def put(self, entry: Entry) -> list:
        """Add an entry. A waiting one with the same number is now replaced
        (and still remembered: it was shown, and may yet win the race).
        Returns those."""
        put_aside = [e for e in self.entries if e.state == "waiting" and e.tx.nonce == entry.tx.nonce]
        for e in put_aside:
            e.state = "replaced"
        self.entries.append(entry)
        return put_aside


# ---- what became of a number ---------------------------------------------------

class Search:
    """Finds what used a number, by reading blocks from the newest down. How
    far it got is kept with the entries (`Entry.read`), so a search too long
    for one command is finished by later ones."""

    def __init__(self, nodes: Nodes, params: Params, client: LightClient, sender: bytes):
        self.nodes, self.params, self.client, self.sender = nodes, params, client, sender
        self.end = steady() + SEARCH_SECONDS
        self._ours = {}             # height -> [(number, id)] of this sender's payments there
        self._old = {}              # height -> header, below what `client` holds

    def _header(self, height: int, expected: bytes):
        """The header at `height`. `expected`: its hash, if already known."""
        client = self.client
        if height >= client.base:
            return client.at(height)
        while height not in self._old:
            if expected is not None:
                high, top = height, expected
            else:                   # down from the lowest one that links up to what we hold
                high = min((h for h in self._linked), default=client.base) - 1
                top = (self._old[high + 1] if high + 1 in self._old else client.headers[0]).prev
            low = max(1, high - MAX_HEADERS_PER_REPLY + 1)
            batch = self.nodes.headers_below(low, high, top, self.end - steady())
            self._old.update(batch)
            if expected is None:
                self._linked.update(batch)
        return self._old[height]

    @property
    def _linked(self) -> set:
        return self.__dict__.setdefault("_links", set())

    def _in_block(self, header) -> list:
        if header.height not in self._ours:
            block = self.nodes.block(self.params, header, self.end - steady())
            self._ours[header.height] = [(t.nonce, t.txid) for t in block.txs if t.sender == self.sender]
        return self._ours[header.height]

    def what_used(self, entries: list):
        """(id, height) of the payment that used these versions' number; or
        (None, our height) if every block that any of them could be in was
        read, in this run or before, and none has it; or None: not known."""
        client, number = self.client, entries[0].tx.nonce
        final = client.height - DEAD_DEPTH          # what was read above this is read again
        high = max(min(e.tx.expires or client.height, client.height) for e in entries)
        low = 1 if any(e.since < 0 for e in entries) else max(1, min(e.since for e in entries) - LOOK_BACK)
        done = next((e.read for e in entries if e.read), None)
        if done and client.base <= done[1] and (done[1] > client.height
                                                or client.hash_at(done[1]) != done[2]):
            done = None                             # it was undone
        height, expected, whole, top = high, None, True, None
        while height >= low:
            if done and height <= done[1]:          # joined to what was read before
                if top is None:
                    top = done[1], done[2]
                height, expected, done = done[0] - 1, done[3], None
                continue
            try:
                header = self._header(height, expected)
            except Stop:
                whole = False
                break
            try:
                hit = next((txid for n, txid in self._in_block(header) if n == number), None)
                if hit is not None:
                    return hit, height
            except Stop:                            # nobody would show this one: look on, but it
                whole = False                       # may be there, so nothing below it counts
                if steady() > self.end:
                    break
            if whole and height <= final:
                top = top or (height, header.hash)
                for e in entries:
                    e.read = height, *top, header.prev
            height, expected = height - 1, header.prev
        return (None, client.height) if whole else None


# ---- fees --------------------------------------------------------------------

def tx_size(tx: Tx, sig_len: int) -> int:
    return len(tx.body()) + sig_len + 1


def choose_fee(size: int, given: int, rates: tuple, floor_rate: int, allow_high: bool, say) -> int:
    """The fee to pay. Unless given one: what nodes say it takes to be mined
    next, but never more than a set multiple of the least on their word."""
    own_least = -(-size * floor_rate // 1000)
    most = own_least * CONGESTED_FACTOR         # nodes' words alone never take us past this
    least = min(max(own_least, -(-size * rates[0] // 1000)), max(most, own_least))
    if given is None:
        going = -(-size * rates[1] // 1000)
        if going > most:
            say(f"the network is busy: a node says {going} would be needed to be mined next. "
                f"Paying {most}; use --fee to offer more.")
        return max(least, min(going, most))
    if given > HIGH_FEE_FACTOR * max(own_least, 1) and not allow_high:
        raise Stop(f"error: a fee of {given} is more than {HIGH_FEE_FACTOR} times the usual "
                   f"minimum ({own_least}). Pass --allow-high-fee if you mean it. Nothing was sent.")
    return given


def coin_needed(tx: Tx, params: Params) -> int:
    """Coin a payment takes from its sender. (What it burns for storage
    depends on the state, where it does: see `opening_cost`.)"""
    need = tx.fee + (sum(a for _, a in tx.outputs) if tx.kind is None else 0)
    if tx.kind in (LOCK, VAULT):
        need += params.entry_cost + (tx.action[2] if tx.action[1] == ZERO_HASH else 0)
    if tx.kind == ISSUE:
        need += 2 * params.entry_cost
    if tx.kind == DEPOSIT or tx.kind == ORDER and tx.action[2]:
        need += tx.action[2 if tx.kind == DEPOSIT else 3]
    return need


def leaving(sender: bytes, outputs: tuple, action: tuple) -> dict:
    """{key of an entry of the sender: how much} that a payment takes out of
    it. (Coin is not in here: see `coin_needed`.)"""
    kind = action[0] if action else None
    if kind == TRANSFER:
        return {token_balance_key(action[1], sender): sum(a for to, a in outputs if to != sender)}
    if kind in (LOCK, VAULT) and action[1] != ZERO_HASH:
        return {token_balance_key(action[1], sender): action[2]}
    if kind == ORDER and not action[2]:
        return {token_balance_key(action[1], sender): action[3]}
    if kind == DEPOSIT:
        return {token_balance_key(action[1], sender): action[3]}
    return {share_key(action[1], sender): action[2]} if kind == WITHDRAW else {}


def opened(nodes, client, params: Params, sender: bytes, payments) -> list:
    """For each of these (outputs, action), mined in this order: the entries
    that are not stored yet, so that it burns the price of each. Accounts;
    for a gift of tokens entries of that token; for a trade those that it may
    need of the sender's own. (What `coin_needed` counts is not in here.)"""
    held, found = {}, []                    # key -> how much is in it by then

    def there(key, account=False):
        if key not in held:
            held[key] = nodes.account(client, key) != (0, 0) if account else nodes.entry(client, key) or 0
        return held[key]
    for outputs, action in payments if params.entry_cost else [((), ())] * len(payments):
        kind, new = action[0] if action else None, []
        if kind in (None, TRANSFER):
            for to in dict.fromkeys(addr for addr, _ in outputs if addr != sender):
                key = token_balance_key(action[1], to) if kind else to
                if not there(key, not kind):
                    new.append(key)
                    held[key] = 1
        elif kind in TRADES:
            tokens, shares, pool = (at(action[1]) for at in (lambda t: token_balance_key(t, sender),
                                                             lambda t: share_key(t, sender), pool_key))
            if kind == DEPOSIT and not there(pool):
                new += [key for key in (pool, shares) if not there(key)]
                held[pool] = held[shares] = 1
            else:                           # (set aside, and given back if it comes to nothing: so not there for sure)
                new += [key for key in ([tokens] if kind == ORDER else [tokens, shares]) if not there(key)]
        for key, amount in leaving(sender, outputs, action).items():
            if there(key):
                held[key] = max(0, held[key] - amount)
        found.append(new)
    return found


class Proven:
    """The balances as this wallet can prove them, for the rules to be tried
    on (chain.apply_tx, pool.Walk): each is looked up when they ask for it."""

    def __init__(self, look, changed=()):
        self._look, self._changed = look, dict(changed)

    @staticmethod
    def of(nodes, client) -> "Proven":
        found = {}

        def look(key):
            if key not in found:
                found[key] = nodes.entry(client, key) if len(key) != HASH_LEN else nodes.account(client, key)
                if found[key] == (0, 0):
                    found[key] = None       # (an account that is there has paid or been paid)
            return found[key]
        return Proven(look)

    def copy(self) -> "Proven":
        return Proven(self._look, self._changed)

    def get(self, key, default=None):
        value = self._changed[key] if key in self._changed else self._look(key)
        return default if value is None else value

    def __contains__(self, key) -> bool:
        return self.get(key) is not None

    def __getitem__(self, key):
        value = self.get(key)
        if value is None:
            raise KeyError(key)
        return value

    def __setitem__(self, key, value) -> None:
        self._changed[key] = value

    def pop(self, key, default=None):
        value = self.get(key, default)
        self._changed[key] = None
        return value


def not_taken(nodes, client, params: Params, waiting: list, tx: Tx, behind: list = ()):
    """Why a node that has those `waiting` would not take this payment after
    them, by the very check that nodes use; None if it would. Then the same
    for those `behind` it: (reason, number) of the first that fails. Raises
    Stop if it cannot be told from here.

    (The wallet used to have sums of its own for this. Four reviews found
    four cases in which they were not the node's.)"""
    if tx.kind not in pool.AFTER and any(e.tx.kind in pool.HINDERS for e in waiting):
        return "a claim or refund from this account, or what it does with a vault, is waiting, and must be mined first", tx.nonce
    walk = pool.Walk(params, Proven.of(nodes, client), client.height + 1)
    try:
        for entry in waiting:
            walk.step(entry.tx)
    except Invalid as error:
        raise Stop(f"error: number {entry.tx.nonce}, still waiting, may never be mined: {error}") from None
    for each in (tx, *(e.tx for e in behind)):
        try:
            walk.step(each)
        except Invalid as error:
            return str(error), each.nonce
    return None


def held_back(nodes, client, params: Params, sender: bytes, waiting: list, spare: int) -> int:
    """Coin that payments still waiting take, less what they bring. What they burn is looked up
    only if it could matter: if `spare` would not bear the most it can be."""
    held = sum(coin_needed(e.tx, params) - (0 if e.tx.action else sum(a for to, a in e.tx.outputs if to == sender))
               for e in waiting)
    for e in waiting:
        if e.tx.kind in (CLAIM, REFUND):
            with contextlib.suppress(Stop):
                found = nodes.entry(client, escrow_key(e.tx.action[1]))
                held -= refund_or_claim_income(found, sender, e.tx.kind) if found else 0
        if e.tx.kind == RESCUE:
            with contextlib.suppress(Stop):
                found = nodes.entry(client, vault_key(e.tx.action[1]))
                held -= found[1] if found and found[0] == ZERO_HASH else 0
    worst = params.entry_cost * sum(len(e.tx.outputs) + 2 * (e.tx.kind in TRADES) for e in waiting)
    if worst and held + worst > spare:
        held += params.entry_cost * sum(map(len, opened(nodes, client, params, sender,
                                                        [(e.tx.outputs, e.tx.action) for e in waiting])))
    return held


def opening_cost(nodes, client, params: Params, sender: bytes, outputs: tuple, action: tuple, say=None,
                 waiting=()) -> int:
    """What a payment, a gift of tokens or a trade burns for what is not
    stored yet, once those `waiting` have been mined."""
    kind = action[0] if action else None
    if not params.entry_cost or kind not in (None, TRANSFER, *TRADES):
        return 0
    to, name = {addr for addr, _ in outputs} - {sender}, action[1] if action else None
    # (Of those waiting only what has to do with the same people, or the same token, is looked at.)
    before = [(e.tx.outputs, e.tx.action) for e in waiting if action and e.tx.action[1:2] == (name,)] if action else [
        ([o for o in e.tx.outputs if o[0] in to], ()) for e in waiting if not e.tx.action]
    new = opened(nodes, client, params, sender, [*before, (outputs, action)])[-1]
    if kind in TRADES:
        return params.entry_cost * len(new)         # (the commands say it in their own words)
    if params.max_new and len(new if not action else to) > params.max_new:
        raise Stop(f"error: one payment can go to at most {params.max_new} "
                   + ("others if it is of a token" if action else f"who hold nothing yet, and {len(new)} of these do")
                   + ". Pay the others with another. Nothing was sent.")
    if new and say:
        what = "hold none of that token yet" if action else "hold nothing yet"
        say(f"NOTE: {len(new)} of those you pay {what}. To open an entry for each costs {params.entry_cost} coin "
            f"more, once: {params.entry_cost * len(new)} in all")
    return params.entry_cost * len(new)


# ---- sending -------------------------------------------------------------------

class Account:
    """An address, and what is on record about its payments. (`Sender` is one
    held by a single key, `Shared` one that needs several signatures.)"""
    whose = "this key"
    another = "Is another copy of this key in use?"
    count = None                # numbers used, as of the last look at the chain
    keep = None                 # blocks a settled payment is remembered (None: the usual)

    def record(self) -> Record:
        return Record(self.record_base, self.params.chain_id, self.address, self.say, self.keep, isinstance(self, Shared))

    def _believed_view(self, what: str, out: bool = False, anybody: bool = False) -> LightClient:
        try:
            client = self.view()
        except Stop as stop:
            raise Stop(f"{stop} Nothing was sent.") from None
        if not anybody:
            need_vouched(client, what, f"Nothing was sent. {FIRST_LOOK}", out=out)
        self._note_retiring(client)
        return client

    def suites(self) -> set:
        """The kinds of signatures that open this account."""
        return {suite for suite, _ in parse_policy(self.policy)[1]} if self.suite == MULTI_SUITE else {self.suite}

    def _note_retiring(self, client: LightClient) -> None:
        """A kind of signature that is given up takes with it whatever its
        keys still hold on that day."""
        kinds = self.suites()
        height = self.params.retiring(kinds)
        if height is None:
            return
        left = height - 1 - client.height
        some = "" if len(kinds) == 1 else " (at least one of those of this account)"
        self.say(f"WARNING: from block {height} on, keys of this kind{some} no longer count"
                 + (f": {left} blocks from now, about {left * self.params.block_seconds // 86_400} days. Move what "
                    f"this one holds, tokens and shares too, to an address of another kind before then."
                    if left > 0 else ". No block takes a payment signed with one any more."))

    def _settle(self, record: Record, client: LightClient) -> tuple:
        balance, count = self.nodes.account(client, self.address)
        self.count = count
        search = Search(self.nodes, self.params, client, self.address)
        dead, news = record.settle(client, count, lambda numbers: {
            n: hit for n in sorted(numbers) if (hit := search.what_used(
                [e for e in record.entries if e.tx.nonce == n])) is not None})
        for mined, height, others in news:
            if height is None:
                for e in others:
                    self.say(f"payment number {e.tx.nonce} (id {e.tx.txid.hex()[:16]}...) was beaten: "
                             f"another payment from {self.whose} has used that number, and this one is "
                             f"in none of the blocks it could be in. It was: "
                             f"{describe(e.tx, self.address)}")
                continue
            deep = client.height - height + 1
            if mined is not None:
                self.say(f"payment number {mined.tx.nonce} (id {mined.tx.txid.hex()[:16]}...) is "
                         f"settled: it was mined in block {height}, {deep} deep"
                         + (f" ({len(others)} other version(s) of it lost)" if others else "")
                         + f": {describe(mined.tx, self.address)}")
                continue
            for e in others:
                self.say(f"payment number {e.tx.nonce} (id {e.tx.txid.hex()[:16]}...) was beaten: "
                         f"block {height}, {deep} deep, holds a different payment from {self.whose} with "
                         f"that number. {self.another} It was: "
                         f"{describe(e.tx, self.address)}")
        self._drop_settled_escrows(record, client, count)
        unclear = sorted({e.tx.nonce for e in record.entries if e.state == "unclear"})
        if unclear:
            self.say(f"it is NOT KNOWN what became of payment number(s) "
                     f"{', '.join(map(str, unclear))}: the numbers are used, and the blocks that tell "
                     f"by what have not all been read" + self._how_far(record) +
                     ". Each command reads on from there. Do not pay them again yet.")
        for e in dead:
            why = f"was not mined by its last block, {e.tx.expires}," if e.state == "lapsed" else \
                "was beaten by another payment with its number"
            self.say(f"payment number {e.tx.nonce} (id {e.tx.txid.hex()[:16]}..., "
                     f"{describe(e.tx, self.address)}) {why} and now never can be mined. It is "
                     f"forgotten" + ("." if e.tx.kind == CLAIM else "; send it again if it is still wanted."))
        return balance, count

    @staticmethod
    def _how_far(record: Record) -> str:
        reads = [e.read for e in record.entries if e.state == "unclear" and e.read]
        return f" (so far blocks {min(r[0] for r in reads)} to {max(r[1] for r in reads)})" if reads else ""

    def _drop_settled_escrows(self, record: Record, client: LightClient, count: int) -> None:
        """Anyone may settle an escrow; the coin goes where it should all
        the same. But then our own claim can never be mined, though its
        number is unused. Left waiting it would block every later payment
        until the deadline, for the price of one small fee.

        An escrow that is not there may also have been UNDONE, with the
        block it was made in, and come back. Then a claim whose secret is
        out must go out again at once."""
        for e in record.entries:
            # What was in a vault can be rescued, or paid, while this waited.
            if e.tx.kind in ON_VAULTS and e.tx.nonce >= count and e.state == "waiting" \
                    and self.nodes.entry(client, vault_key(e.tx.action[1])) is None:
                e.state = "refused"
                self.say(f"payment number {e.tx.nonce} (id {e.tx.txid.hex()[:16]}..., {describe(e.tx, self.address)}) cannot be "
                         f"mined now: that vault is not there. All it held was paid or rescued, or the block it was made in was "
                         f"undone. The number is free again.")
        for e in list(record.entries):
            if e.tx.kind not in (CLAIM, REFUND) or e.tx.nonce < count \
                    or e.state not in ("waiting", "refused") or (e.state, e.tx.kind) == ("refused", REFUND):
                continue
            there = self.nodes.entry(client, escrow_key(e.tx.action[1])) is not None
            label = f"payment number {e.tx.nonce} (id {e.tx.txid.hex()[:16]}..., " \
                    f"{describe(e.tx, self.address)})"
            if not there and e.state == "waiting":
                e.state = "refused"             # remembered: it may come back
                self.say(f"{label} cannot be mined now: that escrow is gone. Either somebody else "
                         f"settled it, and what it held went where its rules say; or the block it "
                         f"was made in was undone, and it may be made again. Look at the balance. "
                         f"The number is free again.")
            elif there and e.state == "refused":
                if any(o.tx.nonce == e.tx.nonce for o in record.live()):
                    self.say(f"NOTE: the escrow of {label} is there again, but its number has been "
                             f"given to another payment. ITS SECRET IS OUT: claim it again now.")
                else:
                    e.state = "waiting"
                    self.say(f"the escrow of {label} is there again, so it is offered again")

    def _too_little(self, client, outputs: tuple, action: tuple, waiting: list) -> str:
        """Why this would leave somebody without an account with too little to
        open one, or None. (The chain would not take it.)"""
        lock = action[:2] == (LOCK, ZERO_HASH)
        least = self.params.min_new_account
        if lock:                            # the claim opens it, and its fee comes out of the escrow too
            least += self.params.entry_cost + CLAIM_ROOM
        paid = {}
        for to, amount in outputs if not action else [(action[3], action[2])] if lock else ():
            paid[to] = paid.get(to, 0) + amount
        coming = {to for e in waiting for to, _ in ([] if e.tx.action else e.tx.outputs)}     # opened by then
        for to, amount in paid.items():
            if amount >= least or to == self.address or to in coming:
                continue
            has, count = self.nodes.account(client, to)
            if lock and (has or count) and has + amount < CLAIM_ROOM:
                return (f"{show_address(to)} holds {has or 'no'} coin, so the fee of their claim comes out of the escrow: it "
                        f"must hold at least {CLAIM_ROOM - has} coin")
            if not has and not count:
                return (f"{show_address(to)} holds nothing yet, and "
                        + (f"an escrow for such a one must hold at least {least} coin: to claim it opens an account, "
                           f"which costs {self.params.entry_cost}, and the fee comes out of it too" if lock else
                           f"the first payment to an address must be at least {least} coin"))
        return None

    def _refuse_twin(self, record: Record, outputs: tuple, action: tuple, number: int,
                     but: bytes = None, twins: list = None) -> None:
        twins = record.twins(outputs, action, number, but) if twins is None else twins
        if not twins:
            return
        for e in twins:
            if e.state == "settled":
                e.asked = record.seen       # whoever keeps repeating it must keep being told
        e = min(twins, key=lambda e: e.state == "settled")      # first what may still happen
        record.save()
        until = f", possible up to block {e.tx.expires}" if e.tx.expires else ""
        raise Stop(
            f"STOPPED: {'a deposit of about this size' if e.tx.kind == DEPOSIT else 'this exact payment'} is "
            f"already on record: number {e.tx.nonce}, "
            + ("and it was mined, or may have been" if e.state in ("settled", "unclear") else
               "replaced or cancelled but still possible" if e.state == "replaced" else
               f"beaten by another version or payment by block {e.at[0]}, though until "
               + ("your notaries have signed so far" if self.params.notaries else f"that is {DEAD_DEPTH} blocks deep")
               + " it could be undone" if e.state == "beaten" else
               ("expired, though your notaries have not signed so far, so it can still turn out to be mined" if self.params.notaries else
                "expired, though for a few more blocks a reorganisation could bring it back")
               if e.state == "lapsed" else
               f"drafted or signed here, and whoever has the draft may send it{until}"
               if e.state == "drafted" else f"not mined yet{until}")
            + ". Sending another could pay twice. Nothing new was sent. "
            + ("" if self.suite == MULTI_SUITE else
               "To pay more for one still waiting use 'bump'; ")
            + "pass --again only if a second identical payment is really intended."
            + (f" If you know that the first is long over, let this wallet see it: run "
               f"'multisig-pending' with a node{OFFLINE_HINT}." if e.state == "drafted" else ""))

    def _offer_waiting(self, record: Record, below: int = None) -> None:
        """Give nodes every payment that may still be mined. If one is
        turned down, stop: a later one could not be mined before it."""
        free = self.count
        for e in record.live():
            if below is not None and e.tx.nonce >= below:
                break
            if not e.tx.sig:
                continue                    # seen mined once, but only its draft is held here
            if e.tx.kind == CLAIM and not record.out(e.tx.action):
                raise Stop(f"STOPPED: the claim of escrow {e.tx.action[1].hex()} was signed as payment "
                           f"number {e.tx.nonce}, but no node is known to have it: its secret is still "
                           f"yours. Giving it out is for 'claim' to do, which first checks that there "
                           f"is time. Run that claim again, or 'cancel {e.tx.nonce}'. Nothing was sent.")
            outcome, reason = self.nodes.offer(e.tx)
            label = f"payment number {e.tx.nonce} (id {e.tx.txid.hex()[:16]}...)"
            if outcome == "held":
                self.say(f"{label}, sent earlier, is still waiting to be mined")
            elif outcome == "taken":
                self.say(f"{label}, sent earlier, is not mined yet; the node did not have it "
                         f"and has been given it")
            elif outcome == "refused" and pool.GAP in reason and free is not None and e.tx.nonce > free:
                raise Stop(f"STOPPED: number {free} stands empty: what had it is dead, or no node would "
                           f"take it. {label} and any later one can only be mined once it is used. The "
                           f"next payment sent takes it (one coin to yourself will do). Nothing was sent.")
            else:
                raise (Moved if outcome == "refused" and pool.USED in reason else Stop)(
                    f"STOPPED: {label} was sent earlier, is not mined, and "
                    + ("the node will not take it now: " + reason if outcome == "refused"
                       else "no node gave a clear answer about it")
                    + f". Nothing new was sent, because it would have to wait behind it. "
                    + (f"BUT it may well be mined already, in a block after {record.height}: your notaries have not signed so "
                       f"far yet, and this wallet goes by no more. Look again in some minutes, before anything else. "
                       if record.final_only and outcome == "refused" else "")
                    + (f"It can be mined up to block {e.tx.expires} (the chain is at "
                       f"{record.height}); after that this wallet moves on by itself. "
                       if e.tx.expires else "")
                    + "To settle it sooner: another node, or 'bump' to pay more, or 'cancel'.")
            if free is not None:
                free = max(free, e.tx.nonce + 1)

    def waiting(self) -> tuple:
        """(entries that may still be mined, client). What is finished is
        forgotten only on a chain somebody vouches for."""
        with self.record() as record:
            client = self.view()
            if client.vouched:
                self._settle(record, client)
                record.save()
            return [e for e in record.entries if e.state != "settled"], client


def record_base(keyfile: str) -> str:
    """One key, one record, whatever name the file is reached by."""
    base = os.path.realpath(keyfile)
    folder, name = os.path.split(os.path.abspath(keyfile))
    beside = os.path.join(os.path.realpath(folder), name)
    if beside != base and os.path.lexists(beside + ".sent"):
        raise Stop(f"STOPPED: there is a record of payments beside the link {keyfile}, and the "
                   f"record of this key belongs beside {base}. Nothing was sent. If "
                   f"there is none there yet, move it there. If there is, what is in the other may "
                   f"still be waiting: remove that one only once its last blocks have passed.")
    return base


@dataclass
class Sender(Account):
    """A key, and everything needed to send from it."""
    keyfile: str
    passphrase: str
    params: Params
    nodes: Nodes
    view: object                # () or (client,) or (client, deadline) -> LightClient, up to date
    floor_rate: int
    say: object = print

    def __post_init__(self):
        self.suite, self.pubkey = sig.public_key(self.keyfile, self.passphrase)
        self.address = address(self.suite, self.pubkey)
        self.record_base = record_base(self.keyfile)

    def _sign(self, number: int, outputs: tuple, action: tuple, fee: int, expires: int) -> Tx:
        if action[:1] == (LOCK,):
            # No block can take a lock from its deadline on. Left to expire
            # later than that, it would be waited behind for nothing.
            expires = min(expires, action[5] - 1)
        return sign_tx(Tx(self.params.chain_id, self.suite, self.pubkey, number, fee, outputs, b"",
                          action, expires), self.keyfile, self.passphrase)

    def size_of(self, outputs: tuple, action: tuple) -> int:
        return tx_size(Tx(self.params.chain_id, self.suite, self.pubkey, 0, 0, outputs, b"", action),
                       sig.SUITES[self.suite].sig_len)

    def fee_for(self, outputs, action, given, allow_high) -> int:
        return choose_fee(self.size_of(outputs, action), given, self.nodes.fee_rates(),
                          self.floor_rate, allow_high, self.say)

    def send(self, *args, **more):
        """Sign and send: see `_send`. If a block came between the look at the
        chain and the look at what still waits, all is done again from the
        start, once. (It was said that the node "will not take" a payment
        that had just been mined. Nothing is signed before that.)"""
        return self._again_if_moved(self._send, *args, **more)

    def replace(self, *args, **more):
        """As `_replace`, and as in `send`."""
        return self._again_if_moved(self._replace, *args, **more)

    def _again_if_moved(self, work, *args, **more):
        try:
            return work(*args, **more)
        except Moved:
            return work(*args, **more)

    def _send(self, outputs=(), action=(), fee: int = None, allow_high_fee: bool = False,
              expires_in: int = EXPIRES_IN, expires: int = None, again: bool = False,
              income: int = 0, burn: int = 0, before_signing=None, regardless: bool = False, anybody: bool = False):
        """Sign and send. Returns (entry, blocks known at sending).

        `before_signing(client, number waiting, rivals)` runs last, after
        everything that can take time and before anything is signed. (Rivals:
        see `_rivals`.) What it returns, if anything, is called once more
        just before a claim's secret is first shown to a stranger.

        `regardless`: go on where others follow later rules (the user says
        that the secret is out already, by somebody else's claim).

        `anybody`: go by a chain that nobody vouches for. Only for what is as
        good on any other: a rescue shows no secret, and pays its own signer.

        A claim or refund that is already on its way is given out again and
        returned, not made twice.
        """
        outputs, action = tuple(outputs), tuple(action)
        settles = action[:1] in ((CLAIM,), (REFUND,))
        once = bool(action) and action[0] in pool.HINDERS       # a second one would change nothing
        with self.record() as record:
            # The chain is read AFTER the lock is held: another run may have
            # had payments mined while this one waited.
            client = self._believed_view("sending", out=regardless or record.out(action), anybody=anybody)
            balance, count = self._settle(record, client)
            record.look(client)
            on_its_way = next((e for e in record.live() if once and e.tx.action == action), None)
            secret_out = record.out(action)
            number = self._way_through(record, count, on_its_way) if secret_out \
                else record.next_number(count)
            if on_its_way is not None and number >= on_its_way.tx.nonce:
                if not secret_out:
                    self._offer_waiting(record, below=on_its_way.tx.nonce)
                still = None
                if not secret_out and before_signing is not None:
                    before = sum(e.tx.nonce < on_its_way.tx.nonce for e in record.live())
                    still = before_signing(client, before, self._rivals(record, on_its_way.tx.nonce, client))
                self.say(f"already on its way as payment number {on_its_way.tx.nonce}; giving it to the "
                         f"nodes again")
                known = set(client.hashes)
                self._offer_one(record, on_its_way, None, known, still)
                return on_its_way, known
            record.room(secret_out=secret_out)
            if not secret_out:
                self._offer_waiting(record, below=number)
            if not again:
                self._refuse_twin(record, outputs, action, number)
            if action[:1] not in [(kind,) for kind in pool.AFTER] and any(
                    e.tx.kind in pool.HINDERS and e.tx.nonce < number for e in record.live()):
                record.save()
                raise Stop("STOPPED: a claim or refund from this key is waiting to be mined, or what it does with a vault, and "
                           "nodes take nothing else behind one. Nothing new was sent. Try again "
                           "after the next block or two.")
            fee = self.fee_for(outputs, action, fee, allow_high_fee)
            draft = Tx(self.params.chain_id, self.suite, self.pubkey, number, fee, outputs, b"", action)
            waiting = [e for e in record.live() if e.tx.nonce < number]
            burn += opening_cost(self.nodes, client, self.params, self.address, outputs, action, self.say, waiting)
            need = coin_needed(draft, self.params) + burn
            held = held_back(self.nodes, client, self.params, self.address, waiting, balance + income - need)
            why = self._refused(client, waiting, draft)
            if need + held > balance + income and why != "":
                record.save()
                paid = coin_needed(draft, self.params) - fee
                raise Stop(f"error: insufficient balance: this needs {need} ({paid} and a fee of {fee}"
                           + (f", and {burn} for storage" if burn else "") + ")"
                           + (f", and payments still waiting need {held}" if held > 0 else "")
                           + f", but the account holds {balance}. Nothing was sent.")
            if not settles:
                self._refuse_lacking(record, client, outputs, action, waiting)
            if why and not (settles and (secret_out or regardless)):
                record.save()
                raise Stop(f"error: nodes would not take this now: {why}. Nothing was sent.")
            still = None
            if before_signing is not None:
                still = before_signing(client, len(waiting), self._rivals(record, number, client))
            last = expires if expires is not None else height_by_now(client) + expires_in
            tx = self._sign(number, outputs, action, fee, last)
            for e in record.entries:
                if e.state in ("refused", "lapsed") and e.tx.nonce == number:
                    self.say(f"note: an earlier payment with this number, "
                             f"{'refused then' if e.state == 'refused' else 'now expired'}, was signed "
                             f"and shown to a node (id {e.tx.txid.hex()[:16]}...). Only one of the "
                             f"two can ever be mined.")
            entry = Entry(tx, since=client.height)
            known = set(client.hashes)
            self._put_and_offer(record, entry, None, known, still)
        return entry, known

    def _refused(self, client, waiting: list, tx: Tx, behind: list = ()):
        """Why no node would take it, "" if they would, None if it cannot be
        told. Behind a claim or a refund only what is known to be fine is."""
        try:
            why = not_taken(self.nodes, client, self.params, waiting, tx, behind)
        except (Stop, OSError):
            return None
        return why[0] if why and why[1] == tx.nonce else ""

    def _refuse_lacking(self, record, client, outputs: tuple, action: tuple, waiting: list) -> None:
        """Stop before anything is signed if the chain is known not to take
        this: a payment that a node has seen and refused could still turn up,
        and that is hard to explain to anybody. What cannot be looked up is
        left for the node to say."""
        if any(e.tx.kind in (ISSUE, *pool.HINDERS) for e in waiting):
            return                      # what those bring counts already, and is not looked up here
        try:
            why = self._lacks(client, outputs, action, waiting)
        except (Stop, OSError):
            return
        if why:
            record.save()
            raise Stop(f"error: {why}. Nothing was sent.")

    def _lacks(self, client, outputs: tuple, action: tuple, waiting: list) -> str:
        for key, amount in leaving(self.address, outputs, action).items():
            what = "shares of that pool" if action[0] == WITHDRAW else "of that token"
            held = self.nodes.entry(client, key) or 0
            before = sum(leaving(self.address, e.tx.outputs, e.tx.action).get(key, 0) for e in waiting)
            if amount + before > held:
                return (f"this needs {amount} {what}, and the account holds {held}"
                        + (f", of which {before} are in payments still waiting to be mined" if before else ""))
        return self._too_little(client, outputs, action, waiting)

    def _way_through(self, record: Record, count: int, claim: Entry) -> int:
        """The number for a claim whose secret is out: the first at which it
        can be mined. That is its own if it has one and nothing before it is
        in the way. But a payment before it may have died, and its number
        stands empty; or no node will take one of those that wait. Stopping
        there, as for any other payment, would let the deadline pass."""
        waiting = {e.tx.nonce: e for e in reversed(record.live())}
        said = {}
        if claim is not None:
            outcome, _ = self.nodes.offer(claim.tx)             # first: it is what matters
            if (self.nodes.own_said or outcome) in ("held", "taken"):
                return claim.tx.nonce       # whatever else, a node has it
        for n, e in sorted(waiting.items()):
            if e.tx.kind == CLAIM and not record.out(e.tx.action):
                said[n] = ("unshown", "")
            elif claim is None or n < claim.tx.nonce:
                outcome, reason = self.nodes.offer(e.tx)        # the user's own node knows best
                said[n] = (self.nodes.own_said or outcome, reason)
        number = count
        while number in waiting and waiting[number] is not claim:
            e, (outcome, reason) = waiting[number], said[number]
            if outcome == "unshown":
                self.say(f"NOTE: the claim of escrow {e.tx.action[1].hex()} was signed but never shown. "
                         f"This one takes its number. Run that claim again after it.")
                break
            if outcome == "refused" and e.tx.kind not in (CLAIM, REFUND):
                self.say(f"NOTE: payment number {number} (id {e.tx.txid.hex()[:16]}..., "
                         f"{describe(e.tx, self.address)}) is in the way of a claim whose secret is out, "
                         f"and the node will not take it ({reason}). The claim takes its number. Look at "
                         f"'pending' later, and send it again if it is still wanted.")
                break
            number += 1
        return number

    def claimed_at(self, action: tuple) -> tuple:
        """(block in which our claim was mined or None, last block that
        could take it)."""
        with self.record() as record:
            client = self.view()
            last = max((e.tx.expires for e in record.entries if e.tx.action == action), default=0)
            if not client.vouched:
                return None, last
            self._settle(record, client)
            record.save()
            return next((e.at[0] for e in record.entries
                         if e.tx.action == action and e.state == "settled"), None), last

    def may_have_shown(self, action: tuple) -> bool:
        """Whether the user's own node was sent it, and gave no answer."""
        with self.record() as record:
            return record.known(tuple(action)) == MAYBE

    def on_its_way(self, action: tuple, count: int):
        """The payment that does this and still waits, or None. `count`: the next number the chain takes."""
        with self.record() as record:
            return next((e for e in record.live() if e.tx.action == tuple(action) and e.tx.nonce >= count), None)

    def has_shown(self, action: tuple) -> bool:
        """Whether this claim's secret has already left this machine."""
        with self.record() as record:
            return record.out(tuple(action))

    @staticmethod
    def _rivals(record: Record, number: int, client: LightClient) -> int:
        """How many numbers from this one on are also those of payments that
        were signed, shown and turned down. Whoever kept them can have one
        mined, and what was sent with its number must be signed again: one
        block lost for each."""
        count = 0
        while any(e.tx.nonce == number + count and e.tx.sig and e.state != "waiting"
                  and not (e.tx.expires and e.tx.expires <= client.height) for e in record.entries):
            count += 1
        return count

    def _put_and_offer(self, record: Record, entry: Entry, instead_of: Entry, known: set, still=None) -> None:
        """Record first, then send. If the record cannot be written nothing
        is sent; if no answer comes, the record still has it."""
        record.put(entry)
        try:
            self._keep(record, entry)
        except OSError as error:
            raise Stop(f"error: cannot keep a record beside the key file ({error.strerror}). "
                       f"Nothing was sent.") from None
        self._offer_one(record, entry, instead_of, known, still)

    def _keep(self, record: Record, entry: Entry) -> None:
        """Save the record. If that fails, a claim whose secret is out is sent
        all the same: it can be settled only once, and waiting loses it."""
        try:
            record.save()
        except OSError as error:
            if entry.tx.kind != CLAIM or not record.out(entry.tx.action):
                raise
            self.say(f"WARNING: the record of payments cannot be written ({error.strerror}). Going on, "
                     f"because the secret is out.")

    def _first_showing(self, record: Record, entry: Entry, new: bool, still) -> tuple:
        """Offer a claim whose secret nobody has yet. Raises NotShown if
        nobody has it afterwards either."""
        nodes, action = self.nodes, entry.tx.action
        before = record.known(action)
        try:                                    # on record before it leaves: this may be killed at any moment
            record.learn(action, MAYBE)
            record.save()
        except OSError as error:
            record.learn(action, before)
            raise Stop(f"error: cannot keep a record beside the key file ({error.strerror}). "
                       f"The secret was not sent.") from None

        def sending():
            """Another node is there, and is about to be sent it. (Not on
            record any sooner: killed while it was being called, the wallet
            took a secret for out that nobody had seen.)"""
            if record.out(action):
                return
            if still is not None:
                still()                         # calling it may have taken a while too
            record.learn(action, OUT)
            try:
                record.save()
            except OSError as error:
                record.learn(action, before)
                raise Stop(f"error: cannot keep a record beside the key file ({error.strerror}). "
                           f"No other node was shown the claim.") from None

        def showing():
            if nodes.exposed:                   # it is out by the user's own node: nothing to hold back for,
                record.learn(action, OUT)       # but on record before the others are asked
                with contextlib.suppress(OSError):
                    record.save()
                return
            if nodes.own_said == "refused":     # whoever knows the chain best says it cannot be mined
                raise NotShown("")
            if still is not None:
                still()                         # asking the user's own may have taken a while
        try:
            outcome = nodes.offer(entry.tx, showing=showing, sending=sending)
        except NotShown:
            outcome = None
        finally:
            # Also when interrupted, or out of time: what is on record is
            # what is known, neither more nor less.
            now = OUT if nodes.exposed else MAYBE if nodes.asked else before
            record.learn(action, now)
            if now != OUT and new and not nodes.asked or now is None and nodes.own_said == "refused":
                record.entries.remove(entry)    # it never left this machine, or came to nothing
            elif now != OUT and nodes.own_said == "refused":
                entry.state = "refused"         # not held now; but it was sent before, and not answered
            try:
                record.save()
            except OSError:
                if now != OUT:
                    raise
        if now == OUT:
            return outcome
        raise NotShown("error: your own node " + (
            f"refused the claim: {nodes.own_reason}" if nodes.own_said == "refused" else
            "was sent the claim and has not answered, so it may have it" if nodes.asked else
            "cannot be reached, or is too busy to look at the claim") + (
            ". Nobody else has seen it." if nodes.asked else
            ". It was sent that secret before and gave no answer, so it may have passed it on." if now == MAYBE else
            ". Nobody has seen it, so the secret is still yours alone."))

    def _offer_one(self, record: Record, entry: Entry, instead_of: Entry, known: set, still=None) -> None:
        tx, new = entry.tx, not entry.offered
        entry.offered = True
        if tx.kind == CLAIM and not record.out(tx.action):
            outcome, reason = self._first_showing(record, entry, new, still)
        else:
            outcome, reason = self.nodes.offer(tx)
        if outcome == "away" and new and tx.kind != CLAIM:
            record.entries.remove(entry)
            if instead_of is not None:
                instead_of.state = "waiting"
            record.save()
            raise Stop("error: no node could be reached. Nothing was sent.")
        outcome = "unclear" if outcome == "away" else outcome
        if tx.kind == CLAIM and self.nodes.own_said == "refused":
            outcome = "refused"             # a stranger's yes does not make up for that
        if tx.kind == CLAIM and outcome in ("refused", "unclear"):
            # Its secret is out, whatever was answered. Nothing helps now but
            # getting it mined, and nothing is lost by trying again.
            if instead_of is not None and outcome == "refused":
                entry.state, instead_of.state, entry = "replaced", "waiting", instead_of
            self._keep(record, entry)
            raise SecretOut(
                f"THE SECRET IS OUT, and " + (f"the node refused the claim: {reason}" if reason else
                                              "no node has said that it holds the claim")
                + f". It must be mined by block {tx.expires}. If this command ends here, run the same "
                  f"claim AGAIN AT ONCE, with another --node if you can. That is safe: an escrow can be "
                  f"settled only once. ('bump' pays more for it.)", entry, known, outcome == "refused")
        if outcome == "refused":
            # It was signed and shown, so it is remembered; but it holds no
            # number, and whatever it was to replace stands.
            entry.state = "refused"
            if instead_of is not None:
                instead_of.state = "waiting"
            record.save()
            raise Stop(f"error: node refused: {reason}. "
                       + ("The earlier version still stands." if instead_of else
                          "It was shown to the node, so it could still turn up until "
                          f"{'block ' + str(tx.expires) if tx.expires else 'its number is used'}; the "
                          "next payment takes the same number, so only one of them can happen."))
        if outcome == "unclear":
            raise Stop(
                f"UNCERTAIN: no clear answer came. This payment (number {tx.nonce}, id "
                f"{tx.txid.hex()[:16]}..., {describe(tx, self.address)}) MAY have been sent. It is on record: it will be given "
                f"to a node again at the next command that sends, and "
                + (f"can only be mined up to block {tx.expires}." if tx.expires else "stays possible.")
                + " Do NOT repeat it: that could pay twice.")
        self.say(f"sent as payment number {tx.nonce} with fee {tx.fee}"
                 + (f", to be mined by block {tx.expires}" if tx.expires else "")
                 + f"; transaction id: {tx.txid.hex()}")
        made = made_id(tx)
        if instead_of is not None and made:
            self.say(f"NOTE: its {made[0]} id has changed with it, to {made[1]}")
        if reason:
            self.say(f"note: one of the nodes refused it: {reason}")

    # ---- changing one's mind ----------------------------------------------

    def _replace(self, number: int, cancel: bool = False, fee: int = None, allow_high_fee=False,
                expires_in: int = EXPIRES_IN, look=None):
        """Offer a new version of a waiting payment: the same with a higher
        fee, or (cancel) one that pays nobody. It takes the same number, so
        whatever happens, only one version can ever be mined.
        `look(payment, client)` may raise to prevent it, or return the
        highest fee that the chain would take for it."""
        with self.record() as record:
            client = self._believed_view("replacing a payment", out=any(
                e.tx.nonce == number and record.out(e.tx.action) for e in record.live()))
            balance, _ = self._settle(record, client)
            record.look(client)
            old = next((e for e in record.live() if e.tx.nonce == number), None)
            if old is None:
                record.save()
                raise Stop(f"error: this wallet has no payment number {number} waiting to be mined")
            if old.tx.kind == CLAIM and not record.out(old.tx.action) and not cancel:
                record.save()
                raise Stop("error: no node is known to have this claim: its secret is still yours. "
                           "Run the claim again, with --fee, and it is checked that there is time.")
            if old.tx.kind == CLAIM and record.out(old.tx.action) and cancel:
                raise Stop("error: a claim has already shown its secret; cancelling it only helps "
                           "the other side. Use 'bump'.")
            most = look(old.tx, client) if look else None
            sooner = [e for e in record.live() if e.tx.nonce < number]
            if most is not None and sooner:
                most -= held_back(self.nodes, client, self.params, self.address, sooner, 0)
            outputs, action = (((self.address, 1),), ()) if cancel else (old.tx.outputs, old.tx.action)
            size = self.size_of(outputs, action)
            asked, least = fee, old.tx.fee + pool.raise_by(old.tx.fee, -(-size * self.floor_rate // 1000))
            if fee is None:
                fee = max(self.fee_for(outputs, action, None, True), least, old.tx.fee * 3 // 2)
            elif fee < least:
                raise Stop(f"error: to replace a payment with fee {old.tx.fee} the new fee must be "
                           f"at least {least}")
            else:
                fee = self.fee_for(outputs, action, fee, allow_high_fee)
            if most is not None and fee > most:
                if asked is not None or most < least:
                    record.save()
                    raise Stop(f"error: this claim can pay a fee of {max(0, most)} at the most: there is no more in the "
                               f"escrow and in this account, once its entry is paid for. "
                               + (f"It pays {old.tx.fee} already, and a new one would have to pay {least}. "
                                  if most < least else "") + f"The one that was sent still stands.")
                fee = most
                self.say(f"NOTE: {fee} is all that this claim can pay")
            if old.tx.kind not in (CLAIM, REFUND):
                need = coin_needed(replace(old.tx, outputs=outputs, action=action, fee=fee), self.params) + opening_cost(
                    self.nodes, client, self.params, self.address, outputs, action, None, sooner)
                held = held_back(self.nodes, client, self.params, self.address, sooner, balance - need)
                why = self._refused(client, sooner, replace(old.tx, outputs=outputs, action=action, fee=fee))
                if need + held > balance and why != "":
                    record.save()
                    raise Stop(f"error: insufficient balance: with a fee of {fee} it needs {need}"
                               + (f", and payments before it need {held}" if held > 0 else "")
                               + f", but the account holds {balance}. Nothing was sent, and the earlier one still stands.")
            new = replace(old.tx, outputs=outputs, action=action, fee=fee)
            why = self._refused(client, sooner, new)
            if why and (cancel or old.tx.kind != CLAIM):
                record.save()
                raise Stop(f"error: nodes would not take this now: {why}. Nothing was sent, and the earlier one still stands.")
            with contextlib.suppress(Stop, OSError):
                later = not_taken(self.nodes, client, self.params, sooner, new, [e for e in record.live() if e.tx.nonce > number])
                if later and later[1] != number:
                    self.say(f"NOTE: after this, nodes let go of payment number {later[1]}, which waits behind it: {later[0]}. "
                             f"Cancel that one, or send it again when there is enough")
            self._offer_waiting(record, below=number)
            last = old.tx.expires if old.tx.kind == CLAIM else height_by_now(client) + expires_in
            entry = Entry(self._sign(number, outputs, action, fee, last), since=client.height,
                          rivals=old.rivals + (old.tx.txid,))
            known = set(client.hashes)
            self._put_and_offer(record, entry, old, known)
        return entry, known


@dataclass
class Shared(Account):
    """An account that needs several signatures. Each owner's wallet keeps
    its own record of what it drafted, signed or sent from it, by address,
    because no single key file stands for it."""
    policy: bytes
    params: Params
    nodes: Nodes = None
    view: object = None
    say: object = print
    suite = MULTI_SUITE
    whose = "this shared account"
    keep = DRAFT_EXPIRES_IN     # as long as a draft may live: its owners hear of things late
    another = "Did other owners send it?"

    def __post_init__(self):
        self.address = address(MULTI_SUITE, self.policy)
        self.record_base = os.path.join(home(), "shared-" + self.address.hex())

    def standing(self, tx: Tx) -> tuple:
        """(what became of this payment as far as is known here, and what it
        was drafted here to answer: see Entry.swap). If no node can be
        reached, what is on record: that is just when it matters."""
        with self.record() as record:
            with contextlib.suppress(Stop, OSError):    # a co-owner may have sent it
                client = self.view()
                if client.vouched:
                    self._settle(record, client)
                    record.save()
            entry = next((e for e in record.entries if e.tx.txid == tx.txid), None)
            return (entry.state, entry.swap) if entry else (None, None)

    def draft(self, build, again: bool = False, swap: dict = None):
        """`build(client, balance, number)` makes the unsigned payment. It is
        on record before anybody else can have it."""
        with self.record() as record:
            client = self._believed_view("numbering a payment")
            balance, count = self._settle(record, client)
            record.look(client)
            record.room(self.whose)
            number = record.next_number(count)
            held = held_back(self.nodes, client, self.params, self.address, record.live(), 0)
            tx = build(client, balance - held, number, record.live())
            short = self._too_little(client, tx.outputs, tx.action, record.live())
            with contextlib.suppress(Stop, OSError):
                why = not_taken(self.nodes, client, self.params, [e for e in record.live() if e.tx.nonce < number], tx)
                short = short or why and f"nodes would not take this now: {why[0]}"
            if short:                       # (or all of them would sign what no node takes)
                raise Stop(f"error: {short}. No draft was written.")
            if not again:
                self._refuse_twin(record, tx.outputs, tx.action, number)
            if any(e.state == "drafted" and e.tx.nonce == number for e in record.entries):
                self.say(f"note: another draft with number {number} is about. Only one of them can "
                         f"ever be mined. To have both, send that one first and draft this after.")
            self._remember(record, tx, "drafted", client.height).swap = swap if tx.kind == LOCK else None
            record.save()
        return tx

    def about_to_sign(self, tx: Tx, again: bool = False, height: int = 0) -> None:
        """Say what this owner should know before agreeing, and stop if the
        same was agreed to before and may still happen."""
        with self.record() as record:
            self._may_sign(record, tx, again, height)
            alike = sorted((e for e in record.entries if e.tx.txid != tx.txid and e.tx.nonce != tx.nonce
                            and payees(tx) & payees(e.tx)),
                           key=lambda e: (record.over(e) or e.state == "settled", -e.tx.nonce))
            if len(alike) > 5:
                self.say(f"NOTE: {len(alike)} earlier ones pay one of the same people or trade with the same pool. The 5 that matter most:")
            for e in alike[:5]:
                until = f", up to block {e.tx.expires}" if e.tx.expires else ""
                self.say(f"NOTE: drafted, signed or sent here before, to one of the same people or the same pool: number "
                         f"{e.tx.nonce}, {describe(e.tx, self.address)} "
                         + ("(mined)" if e.state == "settled" else
                            "(long over: mined, or it never will be)" if record.over(e) else
                            f"(may still be mined{until})"))

    def _may_sign(self, record: Record, tx: Tx, again: bool, height: int) -> None:
        """Signing needs no node, so nothing is settled here. An earlier one
        is over only by the last chain that was vouched for, or by a height
        the user gives: never by what a draft says, which others write. And
        one that was mined is not harmless because its time has passed."""
        record.told = height
        if not again:
            self._refuse_twin(record, tx.outputs, tx.action, tx.nonce, twins=[
                e for e in record.twins(tx.outputs, tx.action, tx.nonce, tx.txid)
                if e.state in ("settled", "unclear") or not record.over(e)])
        if not any(e.tx.txid == tx.txid for e in record.entries):
            record.room(self.whose)

    def signed(self, tx: Tx, again: bool = False, height: int = 0) -> None:
        """On record before the signature leaves this machine. (Looked at
        once more: another run may have signed while the user was reading.)"""
        with self.record() as record:
            self._may_sign(record, tx, again, height)
            self._remember(record, tx, "drafted", -1)

    def send(self, tx: Tx, again: bool = False):
        """Offer a payment that has its signatures. Returns (entry, blocks
        known at sending)."""
        with self.record() as record:
            client, since = self.view(), -1
            if client.vouched:
                _, count = self._settle(record, client)
                if tx.nonce >= count:
                    since = client.height       # not mined so far. Otherwise nobody here can tell
                                                # when others sent it, so every block is searched
            record.look(client)
            before = next((e for e in record.entries if e.tx.txid == tx.txid), None)
            if before is not None and before.state in ("settled", "beaten"):
                record.save()
                raise Stop(f"NOT SENT: number {tx.nonce} was used in block {before.at[0]}, by "
                           + ("this very payment: it is done." if before.state == "settled" else
                              "another payment. Draft this one again if it is still wanted."))
            if not again:
                self._refuse_twin(record, tx.outputs, tx.action, tx.nonce, but=tx.txid)
            self._offer_waiting(record, below=tx.nonce)
            others = [e for e in record.live() if e.tx.nonce == tx.nonce and e.tx.txid != tx.txid]
            entry = self._remember(record, tx, "waiting", since)
            outcome, reason = self.nodes.offer(tx)
            if outcome == "refused":
                if before is None or before.state != "waiting":
                    entry.state = "refused"
                    for e in others:            # what it was to take the place of stands
                        e.state = "waiting"
                record.save()
                raise Stop(f"error: node refused: {reason}. It has its signatures and was shown to a "
                           f"node, so it could still turn up"
                           + (f" until block {tx.expires}." if tx.expires else "."))
            if outcome in ("unclear", "away"):
                raise Stop("UNCERTAIN: no clear answer came. It MAY have been sent, and is on record. "
                           "Sending the same draft again is safe: it can only be mined once. Do not "
                           "draft it anew.")
        return entry, set(client.hashes)

    def _remember(self, record: Record, tx: Tx, state: str, since: int) -> Entry:
        """One entry for each payment, however often it is signed or sent.
        What was sent is not turned back into a mere draft."""
        old = next((e for e in record.entries if e.tx.txid == tx.txid), None)
        if old is not None and state == "drafted":
            old.fresh = True
            if not old.chosen:                  # (sent on for others before, and signed now)
                old.chosen = True
                record.save()
            return old
        if old is not None:
            record.entries.remove(old)
            since = old.since
        entry = Entry(tx, state, since, swap=old.swap if old is not None else None, chosen=state == "drafted" or old is not None and old.chosen, fresh=state == "drafted")
        if state == "waiting":
            record.put(entry)
        else:
            record.entries.append(entry)
        try:
            record.save()
        except OSError as error:
            raise Stop(f"error: cannot keep a record of payments ({error.strerror}). Nothing was "
                       f"written or sent.") from None
        return entry


def payees(tx: Tx) -> set:
    """Who gets something by it, or may. (For a trade: the pool.)"""
    return {to for to, _ in tx.outputs} | ({tx.action[3]} if tx.kind == LOCK or tx.kind == ASK and tx.action[2] else
                                           {pool_key(tx.action[1])} if tx.kind in TRADES else set())


def made_id(tx: Tx):
    """("escrow", "vault" or "token", id) if the payment makes one."""
    if tx.kind == VAULT:
        return "vault", H(b"vault", tx.txid).hex()
    if tx.kind == LOCK:
        return "escrow", H(b"escrow", tx.txid).hex()
    if tx.kind == ISSUE:
        return "token", H(b"token", tx.txid).hex()
    return None


def amount_of(n: int, asset: bytes) -> str:
    return f"{n} " + ("coin" if asset == ZERO_HASH else f"of token {asset.hex()}")


def _with_a_vault(tx: Tx) -> str:
    """What is done with a vault, in words."""
    if tx.kind == VAULT:
        _, asset, held, rescuer, delay = tx.action
        return (f"{amount_of(held, asset)} into a vault, id {made_id(tx)[1]}: whatever is asked of it waits {delay} "
                f"blocks, and {who(rescuer)} can take ALL of it at any moment")
    name = tx.action[1].hex()
    if tx.kind == ASK:
        _, _, asked, to = tx.action
        return (f"asks {asked} of vault {name} for {who(to)}, to be paid once its waiting time is over"
                if asked else f"takes back what was asked of vault {name}")
    if tx.kind == PAY:
        return f"has vault {name} pay what was asked of it"
    assert tx.kind == RESCUE
    return f"takes ALL that is in vault {name}, for itself"


def describe(tx: Tx, own: bytes = None) -> str:
    """What a payment does, in words, with every id its owner may need."""
    if tx.kind is None and tx.outputs == ((own, 1),):
        return "a cancellation, which pays nobody"
    if tx.kind == VAULT or tx.kind in ON_VAULTS:
        return _with_a_vault(tx)
    made = made_id(tx)
    if tx.kind == LOCK:
        _, asset, amount, recipient, hashlock, deadline = tx.action
        what = "coin" if asset == ZERO_HASH else f"of token {asset.hex()}"
        return (f"lock of {amount} {what} for {who(recipient)} up to block {deadline}, hash "
                f"{hashlock.hex()}, {made[0]} id {made[1]}")
    if made:
        return f"{tx.kind}, {made[0]} id {made[1]}"
    if tx.kind in (CLAIM, REFUND):
        return f"{tx.kind} of escrow {tx.action[1].hex()}"
    if tx.kind == ORDER:
        _, token, sells_coin, amount, least = tx.action
        what = "coin", f"of token {token.hex()}"
        return (f"order: {amount} {what[not sells_coin]} for at least {least} {what[sells_coin]}")
    if tx.kind == DEPOSIT:
        return (f"deposit of up to {tx.action[2]} coin and {tx.action[3]} of token {tx.action[1].hex()} in its pool, "
                f"for at least {tx.action[4]} shares")
    if tx.kind == WITHDRAW:
        return (f"withdrawal of {tx.action[2]} shares from the pool of token {tx.action[1].hex()}, for at least "
                f"{tx.action[3]} coin and {tx.action[4]} of the token")
    unit = f"of token {tx.action[1].hex()}" if tx.kind else "coin"
    return ", ".join(f"{amount} {unit} to {who(to)}" for to, amount in tx.outputs)


def recipients(tx: Tx) -> list:
    """Whom a payment names, whoever they are."""
    return [to for to, _ in tx.outputs] + ([tx.action[3]] if tx.kind in (LOCK, ASK) else [])


def records_in(folder: str, start: str = "") -> list:
    """The records of payments there: of keys, beside them; or of shared accounts."""
    try:
        return [os.path.join(folder, n) for n in sorted(os.listdir(folder)) if n.startswith(start) and n.endswith(".sent")
                and (start or os.path.isfile(os.path.join(folder, n[:-5])))]
    except OSError:
        return []


def named_in(path: str, most: int) -> set:
    """Whom the payments in a record went to, or may still go to, and which accounts they left: as it says, true or not. What was
    cancelled or refused went to nobody."""
    found = set()
    with contextlib.suppress(OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, DecodeError):
        for item in json.loads(files.read(path, most))["sent"]:         # (whoever needs that record will say what is wrong with it)
            if item["state"] in ("settled", "waiting", "unclear", "drafted"):
                whole = item["state"] != "drafted" and not item.get("unsigned")
                tx = Tx.decode(bytes.fromhex(item["tx"])) if whole else Tx.read(Reader(bytes.fromhex(item["tx"])), signed=False)
                found.update((tx.sender, *recipients(tx)))
    return found


def who(addr: bytes) -> str:
    """An address as it is shown to somebody who may go by it: see people.py."""
    from . import people                    # (which needs this module)
    return people.who(addr)


def show_address(addr: bytes) -> str:
    """An address as people handle it: with a check on the end."""
    return (addr + H(b"addr-check", addr)[:4]).hex()


def parse_address(text: str) -> bytes:
    if not re.fullmatch(r"[0-9a-fA-F]{72}", text):
        raise ValueError("an address is 72 hex characters (the last 8 are a check)")
    raw = bytes.fromhex(text)
    addr = raw[:HASH_LEN]
    if H(b"addr-check", addr)[:4] != raw[HASH_LEN:]:
        raise ValueError("address check failed: it was mistyped or cut short")
    return addr


# ---- waiting for a block ---------------------------------------------------------

def await_mined(entry: Entry, known: set, params: Params, nodes: Nodes, view, wait: float,
                need: int, say=print, offered: float = None) -> int:
    """A node taking a payment is not a block taking it. Watch the chain
    until this payment is `need` blocks deep, or is certainly dead, or time
    runs out; say which. Returns the height it was mined at.

    Every block that was not known at sending (`known`) is fetched and used
    only if it matches a header already checked; then the payment is looked
    for by its id. The walk goes back to where the chain joins what was
    known, so a reorganisation hides nothing.
    """
    tx, deadline = entry.tx, steady() + wait
    client = None                   # looked for below, where a node that is away ends nothing
    examined, offered, told = {}, steady() if offered is None else offered, False

    def left() -> float:
        remaining = deadline - steady()
        if remaining <= 0:
            raise TimeoutError("out of time")
        return remaining

    def look_in(header) -> tuple:
        """(ids in the block, id of the payment in it with our number, how
        it settled the escrow we claim: a claim, a refund, or None)."""
        block_hash = header.hash
        if block_hash not in examined:
            block = nodes.block(params, header, min(left(), ROUND_SECONDS))
            ours = [t.txid for t in block.txs if t.sender == tx.sender and t.nonce == tx.nonce]
            settled = [t.kind for t in block.txs if tx.kind in (CLAIM, REFUND)
                       and t.kind in (CLAIM, REFUND) and t.action[1] == tx.action[1]]
            examined[block_hash] = ({t.txid for t in block.txs}, ours[0] if ours else None,
                                    settled[0] if settled else None)
        return examined[block_hash]

    seen = None
    while True:
        try:
            client = view(client, min(deadline, steady() + ROUND_SECONDS))
            need_vouched(client, "saying what became of a payment")
            seen, complete, taken, by_other = None, False, None, False
            for height in range(client.height, client.base - 1, -1):
                if height == 0 or client.hash_at(height) in known:
                    complete = True
                    break
                ids, took_number, settled = look_in(client.at(height))
                rival = next((r for r in entry.rivals if r in ids), None)
                if settled == tx.kind and settled:  # by whichever version, and whoever sent it: it pays
                    seen, by_other = height, tx.txid not in ids and rival is None
                    break
                if settled:                     # the other way
                    if client.final < height and (params.notaries or client.height - height + 1 < need):
                        complete = False        # it may yet be undone
                        if not told and client.height - height + 1 >= need:
                            told = True
                            say(f"the escrow was {'sent back' if settled == REFUND else 'claimed'} in block {height}, but your notaries "
                                f"have not signed so far. Until they do that can be undone, so this goes on")
                        break
                    raise Over(f"NOT CLAIMED IN TIME: the escrow was sent back to whoever made it, in "
                               f"block {height}." if settled == REFUND else
                               f"NOT SENT BACK: the escrow was claimed in time, in block {height}.")
                fragile = (f"This version never can be, unless that block is undone; once "
                           f"{'your notaries have signed so far' if params.notaries else f'it is {DEAD_DEPTH} blocks deep'} it cannot. (The wallet waits for that before "
                           f"it lets you send the same again.)")
                if rival is not None:
                    raise Stop(f"NOT MINED: an earlier version of this payment (id "
                               f"{rival.hex()[:16]}...) was mined instead, in block {height}. {fragile}")
                if tx.txid in ids:
                    seen = height
                    break
                if took_number is not None:     # seen in the block itself, not inferred
                    if tx.kind == CLAIM:        # the escrow may have been settled further down
                        taken = taken or height
                        continue
                    raise NumberTaken(f"NOT MINED: block {height} holds another payment from this key "
                                      f"with number {tx.nonce}. {fragile}")
            if taken is not None and seen is None and complete:
                raise NumberTaken(f"NOT MINED: block {taken} holds another payment from this key with "
                                  f"number {tx.nonce}. The escrow is still there to be claimed under the "
                                  f"next number.")
            if seen is not None and (client.height - seen + 1 >= need or client.final >= seen):
                deep = client.height - seen + 1
                say(f"{'claimed' if tx.kind == CLAIM else 'sent back'}: another {tx.kind} of this escrow was "
                    f"mined in block {seen}, {deep} blocks deep. "
                    f"Whoever sent it, it pays the same person" if by_other else
                    f"mined: this payment is in block {seen}, {deep} blocks deep "
                    f"(block and headers checked; " + (
                        "a deeper block is harder to undo)" if not client.params.notaries else
                        "enough of your notaries signed what came of it: it is final)"
                        if client.final >= seen else
                        "your notaries have not signed so far yet: until then it can be undone)"))
                return seen
            if seen is None and complete:
                # Every block since sending has been looked through, and our
                # number is in none of them. The deep ones need no second
                # look; and one of them must stay known, however long this
                # lasts, or the walk has nowhere to stop.
                if client.height - DEAD_DEPTH >= client.base:
                    known.add(client.hash_at(client.height - DEAD_DEPTH))
                    recent = {client.hash_at(h) for h in range(client.height - DEAD_DEPTH, client.height + 1)}
                    for block_hash in [h for h in examined if h not in recent]:
                        del examined[block_hash]
                if tx.expires and tx.expires < _sure(client):
                    raise Over(f"NOT MINED, and it never will be: its last block was {tx.expires}. "
                               f"Send it again if it is still wanted.")
                late = tx.kind == CLAIM and client.height >= tx.expires     # no block can take it
                if not late and steady() - offered > min(OFFER_AGAIN, params.block_seconds):
                    offered = steady()
                    nodes.rested()
                    outcome, reason = nodes.offer(tx, min(left(), ROUND_SECONDS))
                    if tx.kind == CLAIM and (nodes.own_said or outcome) == "refused":
                        raise Refused(f"the node does not take the claim as it stands: {reason}.")
        except (OSError, ValueError, KeyError, TypeError, AttributeError, Invalid):
            pass                            # a node is away, busy, or sent junk: keep watching
        except Stop as stop:
            if not str(stop).startswith(("error:", "STOPPED:")):    # those: a node away or changing
                raise
        if steady() >= deadline:
            if seen is not None and need == UNTIL_FINAL:
                raise Stop(f"NOT FINAL after {int(wait)} seconds. The payment is in block {seen}, {client.height - seen + 1} deep, and "
                           f"your notaries have not signed so far. 'notaries' shows whether they are away, 'history' what "
                           f"became of the payment. Do not send it again")
            depth = f" It was seen {client.height - seen + 1} blocks deep; {need} were asked for." \
                if seen is not None else ""
            raise Stop(f"NOT MINED after {int(wait)} seconds.{depth} The payment may still be "
                       f"mined" + (f", up to block {tx.expires}" if tx.expires else "")
                       + (f". The chain shown is past that, but your notaries have not signed so far, and theirs may hold it"
                          if params.notaries and tx.expires and client is not None and client.height > tx.expires else "")
                       + ". It is on record. "
                       + ("Do not send it again; check later, or use 'bump' to pay more for it."
                          if tx.kind != CLAIM else
                          "ITS SECRET IS OUT: run the same claim again now, and leave it running. That is "
                          "safe: an escrow can be settled only once."))
        time.sleep(min(2, max(0.2, params.block_seconds / 2), max(0.05, deadline - steady())))


def objection(out: bool, forced: bool, left: int, margin: int, height: int, deadline: int,
              rivals: int = 0, waiting: int = 0):
    """Why a claim must not be given out now, or None. The ONE place where
    that is decided (tests/test_objection.py goes through every case).

    `out`: its secret has got out already. `left`: blocks before the
    deadline by the clock; `height`: of the chain as seen. `rivals`,
    `waiting`: earlier payments that could be mined in its place, and that it
    would have to wait behind."""
    if height >= deadline:
        return "over"               # no block could take it
    if out:
        return None                 # nothing is left to protect but the coin, and no guess ends that
    if left < 1:
        return "over"
    if forced:
        return None
    if left < margin:
        return "late"
    if left < margin + rivals:
        return "rivals"
    return "waiting" if waiting else None


def blocks_unseen(client: LightClient, own: list):
    """How many blocks there are past `client`, as far as anybody shows: ones
    that this machine's clock, or that of a node of the user's own, does not
    allow yet. They count: the deadline is that much nearer. None if the
    user's own nodes cannot say."""
    top, told, quiet = client.height + client.unseen, not own, []
    for url in own:
        try:
            said = http_json("GET", url + "/status", limit=5)[1]
            height, unseen = said.get("height"), said.get("unseen")
        except (OSError, ValueError, AttributeError):
            continue
        lonely = said.get("unheard")
        if type(lonely) is int and lonely > 60 and abs(steady() - _noted[1]) > 60:
            _noted[1] = steady()
            print(f"NOTE: your own node has heard from no other for {lonely} seconds, so how far the chain has "
                  f"got is a guess, by the clock")
        if type(height) is type(unseen) is int:
            told = True
            if height + unseen > top:                       # (those that it lacks come after those it has)
                top, client.counted_at = height + unseen, steady()
            silent = said.get("silent")
            quiet.append(silent if type(silent) is int and 0 <= silent < MANY_SECONDS else 0)
    if quiet:                       # cut off from the others, it knows only for how long
        client.silent_since = steady() - min(quiet)
    return top - client.height if told or client.unseen else None


ALONE = ("NOTE: your own node is alone: no neighbour of its network answers it. If others go on without it, what it shows as "
         "mined can be undone. 'status' says more")


def note_if_alone(own: list, say=print) -> None:
    """Said wherever the user is told that something has been paid, once a
    command at most."""
    for url in own if ALONE not in _told else ():
        try:
            alone = http_json("GET", url + "/status", limit=5)[1].get("alone")
        except (OSError, ValueError, AttributeError):
            continue
        if alone is True:
            _told.add(ALONE)
            say(ALONE)
            return


_told = set()


NOT_KNOWN = ("your own node cannot say how far the chain has got: it does not answer, or has reached no other "
             "node since it was started")
def blocks_gone(client: LightClient, params: Params, unseen: int) -> int:
    """The height that the chain has got to: as far as is shown or counted,
    or as the time tells. (One or the other. Added up, a slow clock of the
    node's alone was counted twice, and claims were refused with 20 blocks
    to go.) A count grows with the time since it was made, whatever the
    clock says: a node that answers slowly must not make it look smaller."""
    now = steady()
    counted = max(getattr(client, "read_at", 0), getattr(client, "counted_at", 0)) or now
    since = max(0, int(now - counted)) // params.block_seconds if unseen else 0
    return max(client.height + unseen + since, likely_now(client, params))


MANY_SECONDS = 10 ** 9
CLOCK_WRONG = 20                # so many, and the count itself is not to be relied on. (It can be half of what
                                # is there if mining has slowed; and nobody can make up so many without as
                                # much work as the whole network does meanwhile)
CLOCK_SLOW = 3                  # so many blocks that a clock does not allow yet are no accident
SLOW_CLOCK = ("there are newer blocks that this machine's clock (or your node's) does not allow yet. They are "
              "counted, but cannot be looked at. The clock is probably slow: set it right.")


def why_unseen(client: LightClient) -> str:
    """Why there are blocks that are counted and cannot be looked at."""
    return OUTDATED.format(client.newer) + "." if client.newer else SLOW_CLOCK


_noted = [-1e9, -1e9, -1e9]        # when that was last said; that the own node has heard of no other; `newer`
MANY_BLOCKS = 10 ** 12


def note_newer(client: LightClient, say=print) -> None:
    if abs(steady() - _noted[2]) > 60:
        _noted[2] = steady()
        say(f"WARNING: {OUTDATED.format(client.newer)}.")


def note_clock(unseen: int, say=print) -> None:
    """Say so if a clock seems slow; not at every look."""
    if unseen >= CLOCK_SLOW and abs(steady() - _noted[0]) > 60:
        _noted[0] = steady()
        say(f"NOTE: {SLOW_CLOCK}")


def see_through(attempt, watch, wait: float, say=print, shown=False, out=None) -> None:
    """Claim, and go on until it is mined, too late, or `wait` has passed.
    Once the secret has been shown no refusal, silence or lost race ends
    this: whoever locked the coin gains by every block that goes by.

    `attempt()` signs and sends, returning (entry, blocks known at sending),
    and `watch(entry, known, seconds, offered)` is `await_mined`. `shown`:
    an earlier run has let the secret out already. `out()`: whether it is out
    by now; an attempt can end badly after somebody has taken the claim."""
    end, told = steady() + wait, None
    until, gone = 0.0, None         # how long to try to show it at all; when the escrow went missing

    def once(text: str) -> None:
        nonlocal told
        if text != told:
            told = text
            say(text)
    def trying() -> bool:
        return steady() < (end if shown else until)
    # A full disk, a program that will not start, a key that will not sign:
    # none of them takes the secret back.
    trouble = (Stop, OSError, sig.SignatureError, subprocess.SubprocessError, Invalid, ValueError)

    def give_up(error):
        if isinstance(error, Stop) or not shown:
            raise error
        raise Stop(f"error: {error}. THE SECRET IS OUT and the claim is not mined: run the same claim "
                   f"again now. That is safe: an escrow can be settled only once.") from None
    while True:
        offered = None
        try:
            entry, known = attempt()
        except Done as stop:
            say(str(stop))
            return
        except SecretOut as stop:
            once(str(stop))
            entry, known, offered = stop.entry, stop.known, None if stop.refused else -1e9
        except NotShown as stop:
            until = min(end, stop.until)
            if steady() >= until:
                raise
            once(f"{stop} Trying again while there is time.")
            time.sleep(2)
            continue
        except Gone as stop:
            gone = stop.height if gone is None else gone
            if not trying() or stop.height - gone >= DEAD_DEPTH:
                raise
            once(f"{stop} It may have been undone with its block, and come back: looking again.")
            time.sleep(2)
            continue
        except Over:
            raise
        except Shallow as stop:
            if steady() >= end:
                raise
            once(str(stop))
            time.sleep(2)
            continue
        except trouble as stop:
            if not shown and out is not None:
                with contextlib.suppress(*trouble):
                    shown = out()
            if not trying():
                give_up(stop)
            once(f"{stop}\nTrying again" + (", because the secret is out." if shown else "."))
            time.sleep(2)
            continue
        shown, gone = True, None
        try:
            watch(entry, known, max(0, end - steady()), offered)
            return
        except (NumberTaken, Refused) as stop:
            once(f"{stop} Signing it again.")
        except Over:
            raise
        except trouble as stop:
            if steady() >= end:
                give_up(stop)
            once(f"{stop}\nGoing on, because the secret is out.")
            time.sleep(2)


def claim_fee(amount: int, asset: bytes, usual: int, size: int, least: int) -> int:
    """What a claim should pay. Once sent, its secret is public, and whoever
    locked the coin gains by keeping the claim out until the deadline: they
    need only outbid it for every place in every block. Miners compare fees
    BY SIZE, and the places can be filled with the smallest payments there
    are, so what the claim offers must grow with its size: 1/256 of the
    amount for each smallest payment's worth of bytes. Filling a 64-payment
    block then costs a quarter of what it would win, whatever the key type,
    so four blocks cost it all.

    `least` is by this wallet's own reckoning and `usual` goes by what nodes
    say, already capped. Only `least` is multiplied, or their word would
    count for more than the cap allows.

    A token's worth in coin is not known here: see `starving_cost`."""
    if asset != ZERO_HASH:
        return max(usual, 25 * least)
    return max(usual, 4 * least, -(-amount * max(size, SMALLEST_PAYMENT) // (256 * SMALLEST_PAYMENT)))


NEAR = 3                    # a rescue with no more blocks than this before somebody else can be paid


def rescue_fee(amount: int, asset: bytes, usual: int, size: int, least: int, left: int, before: int, most: int) -> int:
    """What a rescue should pay. While there is time, as a claim: to be kept
    out it must be outbid in every block. With `left` blocks or fewer before
    the thief can be paid it is one auction, and what is at stake is all of
    it. So it offers an eighth then, and each time it is sent again (`before`:
    what it offers now) twice as much, up to half."""
    fee = claim_fee(amount, asset, usual, size, least)
    if asset == ZERO_HASH:
        fee = max(usual, min(fee, amount // 20))
    if left <= NEAR:
        half = amount // 2 if asset == ZERO_HASH else most
        fee = max(fee, min(half, max(2 * before, amount // 8 if asset == ZERO_HASH else 0)))
    # On a busy network an ordinary fee can be more than a small vault holds. Then it is not worth that.
    return max(least, min(fee, most, amount // 2 if asset == ZERO_HASH else most))


def starving_cost(fee: int, size: int, blocks: int, params: Params) -> int:
    """What it costs to keep a claim paying `fee` out of `blocks` blocks."""
    return fee * SMALLEST_PAYMENT * params.max_txs * blocks // size


def refund_or_claim_income(found: tuple, payer: bytes, kind: str) -> int:
    """Coin an escrow pays to the one who settles it, which covers their fee."""
    asset, amount, locker, recipient, _, _ = found
    payee = recipient if kind == CLAIM else locker
    return amount if asset == ZERO_HASH and payee == payer else 0
