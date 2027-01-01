"""What an account has sent and may still happen, and what became of it."""

import contextlib
import fcntl
import hashlib
import json
import os
import time
from dataclasses import dataclass, replace

from .. import files, pool
from ..chain import (
    ASK,
    CLAIM,
    DEPOSIT,
    ISSUE,
    LOCK,
    MULTI_SUITE,
    ON_VAULTS,
    ORDER,
    PAY,
    REFUND,
    RESCUE,
    TRADES,
    VAULT,
    WITHDRAW,
    ZERO_HASH,
    Params,
    Tx,
    pool_key,
    verify_tx,
)
from ..encoding import H, DecodeError, Reader
from ..light import MAX_HEADERS_PER_REPLY, LightClient, steady
from .nodes import Nodes
from .view import BY_NOTARIES, OFFLINE_HINT
from .words import DEAD_DEPTH, EXPIRES_IN, Stop, who

LOOK_BACK = 100  # blocks before signing that are also searched (reorganisations)
SEARCH_SECONDS = 60  # longest spent looking through blocks for what used a number
LOCK_WAIT = 30  # seconds one wallet run waits for another using the same key
FAR_DEPTH = 100  # blocks after which a mined payment is remembered without its signature
MAX_RECORD = 256 * 1024 * 1024  # bytes of one account's record
MAX_REMEMBERED = 64  # payments kept in one key's record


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
    since: int = 0  # height of the chain when it was signed (-1: not known)
    rivals: tuple = ()  # ids of earlier versions with the same number (bumped, cancelled)
    at: tuple = None  # (height, hash) of the block in which its number was used
    asked: int = 0  # height when it was found settled, or repeating it last refused
    read: tuple = None  # (low, high, hash of high, hash below low): blocks known not to
    # hold anything with its number
    offered: bool = False  # given to nodes, as far as this run knows (not kept in the file)
    swap: dict = None  # (locks drafted here) what it answers; {}: nothing. None: not drafted here
    # (shared accounts) drafted or signed here. What was only sent on for others says nothing of whom
    # the user knows. None: an older release wrote it, which did not say
    chosen: bool = False
    fresh: bool = False  # drafted or signed by this very command (not kept in the file)


OUT, MAYBE = "out", "maybe"  # what is known of a secret: see Record.known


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

    def __init__(
        self,
        base: str,
        chain_id: bytes,
        sender: bytes,
        say=print,
        keep: int = None,
        shared: bool = False,
    ):
        # whether it is a shared account's. (Said by the account: to see it by the path failed
        # twice)
        self.shared = shared
        self.keep = keep or EXPIRES_IN  # blocks a settled payment is remembered
        self.told = 0  # a height the user gave, good for this command only
        self.path = base + ".sent"
        self.chain_id, self.sender, self._say = chain_id, sender, say
        # (this network's; other networks'; of other keys, as they were read)
        self.entries, self._others, self._foreign = ([], [], [])
        self.secrets = {}  # hash of a secret -> OUT or MAYBE, for good. The one place where it
        # is known whether a claim may still be held back (see `out`)
        self.seen = 0  # height of the last chain somebody vouched for
        # what could only be mined up to a block below this never will be: see `settle`
        self.sure = -DEAD_DEPTH
        self.final_only = False  # whether nothing after the newest final block could be looked at

    @classmethod
    def sound(cls, base: str, sender: bytes = b"") -> bool:
        """Raises Stop if the wallet would not go by the record there, so far as that shows; more of
        it shows if the key's address is known. Returns whether what is in it is of that key."""
        record = cls(base, b"", sender)
        record._load()
        if not sender:
            return True
        for e in record._others:  # (of whatever network: `_load` looks at one)
            if e.state != "settled" and e.tx.sig and not verify_tx(e.tx):
                raise Stop(
                    f"STOPPED: the record of payments sent, {record.path}, is damaged: it holds a "
                    "payment that this key never signed"
                )
        return bool(record._others) or not json.loads(files.read(record.path, MAX_RECORD))["sent"]

    def look(self, client: LightClient) -> None:
        self.height, self.final_only = client.height, client.vouched == BY_NOTARIES

    def __enter__(self):
        try:
            self._lock = files.open_ordinary(self.path + ".lock", os.O_WRONLY | os.O_CREAT)
        except OSError as error:
            raise Stop(
                f"error: cannot keep a record of payments at {self.path} ({error.strerror}). "
                "Nothing was sent."
            ) from None
        deadline, told = steady() + LOCK_WAIT, False
        while True:
            try:
                fcntl.flock(self._lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if steady() > deadline:
                    os.close(self._lock)
                    raise Stop(
                        "error: another wallet run for this key has not finished. Nothing was "
                        "sent. Try again when it has."
                    ) from None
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
        """Whom this account paid is known from now on. This is the only place where that is learned
        from payments: here it is certain whose they are. No file can say so. What lies beside a
        key, a stranger may have put there, and written in it what they liked; so a payment counts
        by its signature. A shared account's counts if it was drafted or signed here as well, and
        not if it was only sent on: whoever drafted that may be anybody. (A draft without signatures
        counts in the command that makes it. Later, or where nothing says who made it, it only
        leaves known what is known: that file too may have come on a stick from another machine.)
        """
        from .. import people  # (which needs this module)

        shared, done, hoped = self.shared, {}, {}
        for e in self._others + self.entries:
            into = (
                done
                if e.state == "settled"
                else hoped if e.state in ("waiting", "unclear", "drafted") else None
            )
            if into is None or (e.chosen is False if shared else not e.tx.sig):
                continue
            # (None: it teaches nothing new)
            tx = e.tx if not shared or e.fresh or e.chosen and e.tx.sig else None
            for addr in (e.tx.sender, *recipients(e.tx)):
                if tx or addr not in into:
                    into.pop(addr, None)
                    into[addr] = tx
        # What `_load` looked at already, or was made just now.
        certain = {id(e.tx) for e in self.entries if e.fresh or e.state != "settled" and e.tx.sig}
        # (a draft teaches only now, and is never as urgent as a claim)
        people.paid(
            self.sender,
            done,
            hoped,
            verify_tx,
            lambda tx: id(tx) in certain,
            wait=1.0 if any(e.fresh for e in self.entries) else 0,
        )

    def _load(self) -> None:
        """A record that cannot be read whole is not an empty one: what is
        missing from it could be paid again."""
        damaged = Stop(
            f"STOPPED: the record of payments sent, {self.path}, is damaged. Nothing was sent. "
            "Something may still be waiting that this wallet no longer knows of. Look at the "
            "balance; if you are sure nothing is, move that file away."
        )
        try:
            whole = json.loads(files.read(self.path, MAX_RECORD))
            stored, self.seen = whole["sent"], int(whole.get("seen", 0))
            self.sure = int(whole.get("sure", self.seen - DEAD_DEPTH))
            if "sum" in whole and whole.pop("sum") != _checksum(whole):
                raise damaged
            secrets = whole.get("secrets", [])
            # written before stage 15, when each claim had its own
            before = not isinstance(secrets, dict)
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
                entry = Entry(
                    tx,
                    item["state"] if item["state"] in STATES else "waiting",
                    max(-1, int(item["since"])),
                    tuple(bytes.fromhex(r) for r in item["rivals"][:64]),
                    (int(at[0]), bytes.fromhex(at[1])) if at else None,
                    int(item.get("asked", 0)),
                    (
                        (int(read[0]), int(read[1]), bytes.fromhex(read[2]), bytes.fromhex(read[3]))
                        if read
                        else None
                    ),
                    offered=True,
                    swap=item.get("swap") if isinstance(item.get("swap"), dict) else None,
                    chosen=item["chosen"] is True if "chosen" in item else None,
                )
            except (ValueError, TypeError, KeyError, IndexError, AttributeError, DecodeError):
                raise damaged from None
            if before and tx.kind == CLAIM and not self.out(tx.action):
                # Where nothing was said it counts as out: held back, the
                # coin would be lost if it was.
                known = (
                    OUT
                    if item.get("out") is not False
                    else MAYBE if item.get("maybe") is True else None
                )
                self.learn(tx.action, known or self.known(tx.action))
            if tx.sender != self.sender:
                # another key's: not ours to judge, and not to forget either. (Whoever looked with a
                # wrong address wiped out what the key had paid, and it could be paid again.)
                self._foreign.append(item)
                continue
            if tx.chain_id != self.chain_id:
                self._others.append(entry)
            elif (
                entry.state == "settled" or tx.suite == MULTI_SUITE and not tx.sig or verify_tx(tx)
            ):
                # (A draft, or what was mined, can only make this wallet more
                # careful; and there may be hundreds of the latter.)
                self.entries.append(entry)
            else:
                raise damaged

    def save(self) -> None:
        # Nothing that may still be mined is ever dropped to save space:
        # `room()` stops new payments first. Only finished ones make way.
        def finished(e) -> bool:
            return (
                e.state == "settled"
                or e.state == "drafted"
                and bool(e.tx.expires)
                and e.tx.expires < self.sure
            )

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
        whole = {
            "seen": self.seen,
            "sure": self.sure,
            "secrets": {h.hex(): what for h, what in self.secrets.items()},
            "sent": [
                {
                    "tx": (e.tx.encode() if e.tx.sig else e.tx.body()).hex(),
                    "unsigned": not e.tx.sig,
                    "state": e.state,
                    "since": e.since,
                    "rivals": [r.hex() for r in e.rivals],
                    "at": [e.at[0], e.at[1].hex()] if e.at else None,
                    "asked": e.asked,
                    "read": [*e.read[:2], e.read[2].hex(), e.read[3].hex()] if e.read else None,
                    **({} if e.swap is None else {"swap": e.swap}),
                    **({} if e.chosen is None else {"chosen": e.chosen}),
                }
                for e in kept
            ]
            + self._foreign,
        }
        text = json.dumps({**whole, "sum": _checksum(whole)}).encode()
        if len(text) > MAX_RECORD:
            raise Stop(
                f"STOPPED: the record of payments sent, {self.path}, would grow past what can be "
                "read back. Nothing new was sent."
            )
        files.replace(self.path, text)

    def known(self, action: tuple) -> str:
        """Of a claim's secret: OUT if anybody has it, or may (by this claim,
        or by one of another escrow that the same secret opens); MAYBE if the
        user's own node was sent it and has not answered; None if it has not
        left this machine. Signed is not shown: until it is OUT, every check
        that comes before showing a secret is made again each time."""
        return (
            self.secrets.get(hashlib.sha256(action[2]).digest()) if action[:1] == (CLAIM,) else None
        )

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
            raise Stop(
                f"STOPPED: {waiting} payments from {whose} are waiting to be mined, the most a "
                "node takes. Nothing new was sent. Try again once some are mined."
            )
        if (
            not secret_out
            and sum(
                e.state not in ("settled", "unclear") and not self.over(e) for e in self.entries
            )
            >= MAX_REMEMBERED
        ):
            shared = whose != "this key"
            raise Stop(
                f"STOPPED: too many payments from {whose} were refused, replaced or signed and "
                "could still turn up. Nothing new was signed or sent. They run out once their "
                "last blocks have passed, and if you go by notaries once those have signed so far "
                "(if they never will again, --notary none goes by work alone). Run "
                f"'{'multisig-pending' if shared else 'pending'}', which looks at the chain and "
                "shows them" + (OFFLINE_HINT if shared else "") + "."
            )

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
                e.since = client.height  # its number is unused so far: no block below holds it

        def stands(at) -> bool:
            # One below what we hold is looked up again: it may have been
            # undone while nobody was looking. (No hash: it was already that
            # deep when it was found.)
            return at is not None and (
                not at[1]
                or (client.base <= at[0] <= client.height and client.hash_at(at[0]) == at[1])
            )

        for e in self.entries:
            if e.state in ("settled", "beaten") and not stands(e.at):
                e.state, e.at = "waiting" if e.state == "settled" else "replaced", None
        for e in self.entries:
            # another chain now, and shorter
            if e.state == "lapsed" and e.tx.expires > client.height and e.tx.nonce >= count:
                e.state = (
                    "replaced"
                    if any(o.state == "waiting" and o.tx.nonce == e.tx.nonce for o in self.entries)
                    else "waiting"
                )
        freed = {}  # numbers given back that several versions claim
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
                e.state = "settled" if e.tx.txid == txid else "beaten"  # (txid may be None)
                if e.state == "settled" and e.tx.kind == CLAIM:
                    self.learn(e.tx.action, OUT)  # there for all to read
                e.at = (height, client.hash_at(height) if height >= client.base else b"")
                e.asked = client.height  # known from now on, however long ago it was
            news.append(
                (
                    next((e for e in versions if e.state == "settled"), None),
                    height if txid else None,
                    [e for e in versions if e.state == "beaten"],
                )
            )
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
                if (
                    any(e is mined for mined, _, _ in news)
                    or max(e.at[0], e.asked) + self.keep >= horizon + DEAD_DEPTH
                ):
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
            return []  # an escrow is settled once, whatever is sent; and to ask, or have paid
            # what was asked, a second time brings nobody anything more

        def deed(outs, act):
            # In whatever order or parts the same people get the same. And a
            # lock's deadline is counted from the newest block, so typing the
            # same command a block later gives another one. So does the
            # least that a trade takes: it is reckoned from the price now.
            each = {}
            for to, amount in outs:
                each[to] = each.get(to, 0) + amount
            return each, (
                act[: {LOCK: 5, ORDER: 4, DEPOSIT: 2, WITHDRAW: 3}.get(act[0])] if act else act
            )

        def near(act):
            # A deposit offers what fits the price now, so its amounts move
            # with the price. Those of about the same size are taken for one.
            return action[:1] != (DEPOSIT,) or all(
                abs(a - b) * 10 <= max(a, b) for a, b in zip(act[2:4], action[2:4])
            )

        return [
            e
            for e in self.entries
            if deed(e.tx.outputs, e.tx.action) == deed(outputs, action)
            and near(e.tx.action)
            and e.tx.txid != but
            and not (e.state in ("refused", "lapsed", "drafted") and e.tx.nonce == number)
        ]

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
        put_aside = [
            e for e in self.entries if e.state == "waiting" and e.tx.nonce == entry.tx.nonce
        ]
        for e in put_aside:
            e.state = "replaced"
        self.entries.append(entry)
        return put_aside


class Search:
    """Finds what used a number, by reading blocks from the newest down. How
    far it got is kept with the entries (`Entry.read`), so a search too long
    for one command is finished by later ones."""

    def __init__(self, nodes: Nodes, params: Params, client: LightClient, sender: bytes):
        self.nodes, self.params, self.client, self.sender = nodes, params, client, sender
        self.end = steady() + SEARCH_SECONDS
        self._ours = {}  # height -> [(number, id)] of this sender's payments there
        self._old = {}  # height -> header, below what `client` holds

    def _header(self, height: int, expected: bytes):
        """The header at `height`. `expected`: its hash, if already known."""
        client = self.client
        if height >= client.base:
            return client.at(height)
        while height not in self._old:
            if expected is not None:
                high, top = height, expected
            else:  # down from the lowest one that links up to what we hold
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
            self._ours[header.height] = [
                (t.nonce, t.txid) for t in block.txs if t.sender == self.sender
            ]
        return self._ours[header.height]

    def what_used(self, entries: list):
        """(id, height) of the payment that used these versions' number; or
        (None, our height) if every block that any of them could be in was
        read, in this run or before, and none has it; or None: not known."""
        client, number = self.client, entries[0].tx.nonce
        final = client.height - DEAD_DEPTH  # what was read above this is read again
        high = max(min(e.tx.expires or client.height, client.height) for e in entries)
        low = (
            1
            if any(e.since < 0 for e in entries)
            else max(1, min(e.since for e in entries) - LOOK_BACK)
        )
        done = next((e.read for e in entries if e.read), None)
        if (
            done
            and client.base <= done[1]
            and (done[1] > client.height or client.hash_at(done[1]) != done[2])
        ):
            done = None  # it was undone
        height, expected, whole, top = high, None, True, None
        while height >= low:
            if done and height <= done[1]:  # joined to what was read before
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
            except Stop:  # nobody would show this one: look on, but it
                whole = False  # may be there, so nothing below it counts
                if steady() > self.end:
                    break
            if whole and height <= final:
                top = top or (height, header.hash)
                for e in entries:
                    e.read = height, *top, header.prev
            height, expected = height - 1, header.prev
        return (None, client.height) if whole else None


def record_base(keyfile: str) -> str:
    """One key, one record, whatever name the file is reached by."""
    base = os.path.realpath(keyfile)
    folder, name = os.path.split(os.path.abspath(keyfile))
    beside = os.path.join(os.path.realpath(folder), name)
    if beside != base and os.path.lexists(beside + ".sent"):
        raise Stop(
            f"STOPPED: there is a record of payments beside the link {keyfile}, and the record of "
            f"this key belongs beside {base}. Nothing was sent. If there is none there yet, move "
            "it there. If there is, what is in the other may still be waiting: remove that one "
            "only once its last blocks have passed."
        )
    return base


def payees(tx: Tx) -> set:
    """Who gets something by it, or may. (For a trade: the pool.)"""
    return {to for to, _ in tx.outputs} | (
        {tx.action[3]}
        if tx.kind == LOCK or tx.kind == ASK and tx.action[2]
        else {pool_key(tx.action[1])} if tx.kind in TRADES else set()
    )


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
        return (
            f"{amount_of(held, asset)} into a vault, id {made_id(tx)[1]}: whatever is asked of it "
            f"waits {delay} blocks, and {who(rescuer)} can take ALL of it at any moment"
        )
    name = tx.action[1].hex()
    if tx.kind == ASK:
        _, _, asked, to = tx.action
        return (
            f"asks {asked} of vault {name} for {who(to)}, to be paid once its waiting time is over"
            if asked
            else f"takes back what was asked of vault {name}"
        )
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
        return (
            f"lock of {amount} {what} for {who(recipient)} up to block {deadline}, hash "
            f"{hashlock.hex()}, {made[0]} id {made[1]}"
        )
    if made:
        return f"{tx.kind}, {made[0]} id {made[1]}"
    if tx.kind in (CLAIM, REFUND):
        return f"{tx.kind} of escrow {tx.action[1].hex()}"
    if tx.kind == ORDER:
        _, token, sells_coin, amount, least = tx.action
        what = "coin", f"of token {token.hex()}"
        return f"order: {amount} {what[not sells_coin]} for at least {least} {what[sells_coin]}"
    if tx.kind == DEPOSIT:
        return (
            f"deposit of up to {tx.action[2]} coin and {tx.action[3]} of token "
            f"{tx.action[1].hex()} in its pool, for at least {tx.action[4]} shares"
        )
    if tx.kind == WITHDRAW:
        return (
            f"withdrawal of {tx.action[2]} shares from the pool of token {tx.action[1].hex()}, for "
            f"at least {tx.action[3]} coin and {tx.action[4]} of the token"
        )
    unit = f"of token {tx.action[1].hex()}" if tx.kind else "coin"
    return ", ".join(f"{amount} {unit} to {who(to)}" for to, amount in tx.outputs)


def recipients(tx: Tx) -> list:
    """Whom a payment names, whoever they are."""
    return [to for to, _ in tx.outputs] + ([tx.action[3]] if tx.kind in (LOCK, ASK) else [])


def records_in(folder: str, start: str = "") -> list:
    """The records of payments there: of keys, beside them; or of shared accounts."""
    try:
        return [
            os.path.join(folder, n)
            for n in sorted(os.listdir(folder))
            if n.startswith(start)
            and n.endswith(".sent")
            and (start or os.path.isfile(os.path.join(folder, n[:-5])))
        ]
    except OSError:
        return []


def named_in(path: str, most: int) -> set:
    """Whom the payments in a record went to, or may still go to, and which accounts they left: as
    it says, true or not. What was cancelled or refused went to nobody."""
    found = set()
    with contextlib.suppress(
        OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, DecodeError
    ):
        # (whoever needs that record will say what is wrong with it)
        for item in json.loads(files.read(path, most))["sent"]:
            if item["state"] in ("settled", "waiting", "unclear", "drafted"):
                whole = item["state"] != "drafted" and not item.get("unsigned")
                tx = (
                    Tx.decode(bytes.fromhex(item["tx"]))
                    if whole
                    else Tx.read(Reader(bytes.fromhex(item["tx"])), signed=False)
                )
                found.update((tx.sender, *recipients(tx)))
    return found
