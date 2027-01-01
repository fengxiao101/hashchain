"""Which chain to go by, and who vouches for it (see light.py). Nothing is
signed, locked, revealed or given up on a chain that nobody vouches for in this
very run."""

import contextlib
import copy
import fcntl
import json
import os
import time
from dataclasses import replace

from .. import files, sig
from ..chain import Invalid, Params
from ..encoding import H, HASH_LEN
from ..light import OUTDATED, Disagreement, LightClient, Marks, decode_header, steady
from ..net import http_json
from ..notary import MOST_FILE, CannotCheck, Notaries, decode_all
from .nodes import OTHERS_SECONDS, Nodes
from .told import home
from .words import Stop, host_of, safe, show_address

STALE_INTERVALS = 30  # a chain whose newest block is older than this many intervals is stale
# longest spent on the chain of one of the user's own, if most of that is our own work
OWN_LOOK_SECONDS = 1200
SAY_SECONDS = 15  # and how often it is said how far that is
OUT_OF_TIME = "out of time following this node's headers"
LOOK_SECONDS = 300  # longest spent following nodes' headers in one command
AGREE_WITHIN = 12  # two nodes "agree" if they part no further below the tip than this
DATED_AHEAD = 12  # intervals by which a block's time may be ahead of the clock


def view_path(params: Params) -> str:
    """Where the chain is remembered: with an anchor in a place of its own,
    where nothing gets that was not held against it."""
    of = ""
    if params.anchor or params.notaries:
        height, block_hash = params.anchor or (0, bytes(HASH_LEN))
        who, needed = params.notaries or ((), 0)
        of = (
            H(
                b"anchor",
                height.to_bytes(8, "big")
                + block_hash
                + (bytes([needed]) + b"".join(sorted(who)) if who else b""),
            ).hex()[:16]
            + "."
        )
    return os.path.join(home(), params.chain_id.hex()[:32] + "." + of + "view")


class _Look:
    """One look at what every node shows: how far each was followed, and what went wrong."""

    def __init__(self, params: Params, path: str, marks, deadline: float, patient: bool, say):
        self.params, self.path, self.marks, self.say = params, path, marks, say
        self.deadline, self.patient = deadline, patient
        self.answered, self.problems = [], []  # nodes, and what the others did instead
        self.halves, self.kept_some = [], []  # chains that were not seen to their end, and whose
        self.own_view = None  # the best chain of the user's own nodes, and who showed it
        self.own_shown = None
        self.answered_at = steady()

    def reader(self, url, others_left=0, is_own=False):
        """Asks one node for headers. One that stalls may use up only its own
        share of the time. Of the user's own only the waiting counts, up to a
        limit: to check a long chain takes minutes, and that is no fault of its."""
        started = said = done = steady()
        share, waited = max(0.0, self.deadline - started) / (others_left + 1), 0.0

        def fetch(height):
            nonlocal said, waited, done
            asked = steady()
            spent = asked - started
            if is_own and self.patient and spent < OWN_LOOK_SECONDS:
                spent = waited
                self.deadline += asked - done  # nor is it the fault of whoever is asked after it
            if spent >= share:
                raise TimeoutError(OUT_OF_TIME)
            if asked - said > SAY_SECONDS:
                said = asked
                if self.marks:
                    self.marks.save()
                if is_own:
                    self.say(f"looking at your node's chain: {height - 1} blocks so far")
            try:
                status, reply = http_json(
                    "GET", f"{url}/headers/from/{height}", limit=share - spent
                )
                if status >= 500:  # busy, which anybody can make it: that says nothing of its chain
                    raise OSError(f"it is busy ({status})")
            except ValueError:
                raise OSError("its answer was cut short or made no sense") from None
            finally:
                done = steady()
                waited += done - asked
            headers = reply.get("headers")
            if (
                status != 200
                or not isinstance(headers, list)
                or not all(isinstance(h, str) for h in headers)
            ):
                raise Invalid("malformed header reply")
            return [bytes.fromhex(h) for h in headers]

        return fetch

    def follow(self, client, url, others_left, is_own):
        """What to go by after a look at one node's chain: that, or `client`.

        A look that is cut short changes nothing of what we go by. How far it
        got is kept apart, for each node by itself, and the next look at that
        node goes on from there. (Kept as if it were the chain we knew, nobody
        would be told that it replaced that one; not kept at all, a long chain
        on a slow line was never seen to its end. And in one place for all, a
        liar's would push out an honest one's.)"""
        ask = self.reader(url, others_left, is_own)
        name = H(b"own" if is_own else b"part", url.encode()).hex()[:16]
        part = f"{self.path}.{name}.part"
        kept = LightClient.load_part(self.params, part, client.watch, client._clock)
        if kept is not None and (kept.sampled and not is_own or kept.untold):
            kept = None  # (some of its work was never checked)
        start = other = kept or client
        try:
            starts = [client]
            if kept is not None:  # first the further one that is on its chain
                starts = sorted(
                    (c for c in (client, kept) if c.on_the_way(ask)), key=lambda c: -c.height
                ) or [kept, client]
            for start in (*starts, LightClient(self.params, client._clock)):
                other = copy.copy(start)
                # what others showed today counts, wherever this look began
                other.beyond = client.beyond
                other.marks, other.watch = self.marks, client.watch
                other.against = client.to_outweigh
                # (it left that one further back than we remember)
                with contextlib.suppress(Disagreement):
                    other.sync(ask, whatever_its_work=True, own=is_own)
                    break
        except OSError:
            if other.tip != start.tip:
                with contextlib.suppress(OSError):
                    other.save_part(part)
                    self.kept_some.append(url)
            if not other.sampled:  # (nor may a half of such a one outweigh anybody)
                self.halves.append(other)
            raise
        # (What was kept stays if the answers did not fit together: a block that is replaced between
        # two of them is enough for that, and all that is kept was checked.)
        _forget(part)
        if is_own or other.standing > client.standing:
            return other
        client = copy.copy(client)
        client.heed(other)
        if other.beyond and other.beyond[0] > client.total_work:
            client.beyond = max(client.beyond or (0, 0, 0), other.beyond)
        return client

    def at_all(self, client: LightClient, own: list, others: list) -> LightClient:
        """The chain to go by after a look at each: that of the user's own nodes, if one answers."""
        order = own + others
        for position, url in enumerate(order):
            left = len(order) - 1 - position
            try:
                if url in own:
                    self._at_own(client, url, left)
                elif self.own_view is not None:
                    self._compare(url, left)
                else:
                    if client.sampled:
                        client = self._afresh(client)
                    client = self.follow(client, url, left, False)
                    self.answered.append(url)
            except (OSError, ValueError, Invalid) as error:
                self.problems.append(f"{url}: {safe(str(error))}")
            finally:
                self.answered_at = steady() if url in own else self.answered_at
                if self.marks:
                    self.marks.save()
        if self.own_view is not None:
            return self.own_view
        if not self.answered:
            return client
        # half of a heavier chain says more than the whole of a lighter one
        return max([client, *self.halves], key=lambda c: c.standing)

    def _at_own(self, client: LightClient, url: str, left: int) -> None:
        """Its chain, whatever is remembered or shown elsewhere."""
        shown = self.follow(client, url, left, True)
        if self.own_view is None or shown.standing > self.own_view.standing:
            self.own_view, shown, self.own_shown = shown, self.own_view, url
        if shown is not None:  # an old program among them must not hide what a new one says
            self.own_view.heed(shown)
        self.answered.append(url)

    def _compare(self, url: str, left: int) -> None:
        """Others are only compared with the user's own, and briefly."""
        ours = self.own_view
        self.deadline = min(self.deadline, self.answered_at + OTHERS_SECONDS)
        other = self.follow(ours, url, left, False)
        ours.heed(other)
        if other.total_work > ours.total_work and other.height > ours.height + 6:
            self.say(
                f"note: {url} shows a chain with more work than your own node's, {other.height} "
                f"blocks against {ours.height}. Your node may be cut off from the network, or that "
                "one may be lying."
            )

    def _afresh(self, client: LightClient) -> LightClient:
        """From the first block again. The work of `client` was taken from the user's own node, and
        that is not here now. Weighed against what others show, false work in it would keep the real
        chain out for good."""
        self.say(
            f"NOTE: your own node does not answer, and of the {client.height} blocks that it "
            "showed only some were checked for their work. Without it all are, which can take a "
            "while"
        )
        blank = LightClient(self.params, client._clock)
        blank.marks, blank.watch, blank.beyond = self.marks, client.watch, client.beyond
        return blank


def open_view(
    params: Params,
    nodes: Nodes,
    own: list = (),
    allow_stale: bool = False,
    client: LightClient = None,
    deadline: float = None,
    say=print,
) -> LightClient:
    """The chain to go by, brought up to date from every node, and
    `client.vouched`: whether anybody shows it whom the user has reason to
    believe. Decided afresh each time; see light.py for why.

    If one of the user's `own` nodes answers, its chain is the one, whatever others show (with
    several of them, the one with the most work). Otherwise it is the heaviest shown or remembered,
    and it is vouched for only as far as two nodes on different hosts show the same."""
    path, begun = view_path(params), steady()
    signers = _ask_notaries(params, nodes, say) if params.notaries else None
    if signers:  # (what a chain gone by did have was checked then)
        params = replace(
            params,
            signed=max(
                (g for g in (signers.signed, signers.before) if g), key=lambda g: g[0], default=None
            ),
        )
    patient = deadline is None  # with the user's own node: see `_Look.reader`
    deadline = begun + LOOK_SECONDS if deadline is None else deadline
    if client is None:
        client = LightClient.load(params, path) or _held_against(params, say) or LightClient(params)
    # A final block that lies below all that is kept of a chain: nobody can say whether that chain
    # has it, unless it was seen when the chain went past it. Then all is looked at from the first
    # block.
    told, known = client.short_told, client.short_of or client
    client = copy.copy(known)
    client.params = params
    if client.untold:
        client = LightClient(params)
    client.beyond = client.short_of = client.whole = None
    client.short_told = client.unsure = False
    client.told_newer = 0
    client.params, client.signers = params, signers
    client.marks = marks = Marks(path + ".work") if params.memory_mb else None
    # (the user is told if that one is replaced, though the look begins anew)
    client.watch = _watch(known)
    client.watched = known.hash_at(client.watch)
    before = copy.copy(known)
    look = _Look(params, path, marks, deadline, patient, say)
    own = [u for u in own if u in nodes.urls]
    client = look.at_all(client, own, [u for u in nodes.urls if u not in own])
    if look.own_view is not None and client.height == 0 and not allow_stale:
        raise Stop(
            "error: your own node has no blocks yet. Try again when it has caught up with its "
            "network."
            if client.unseen < CLOCK_SLOW
            else f"error: {SLOW_CLOCK}"
        )
    if not look.answered:
        raise Stop(
            "error: no node gave a chain that holds: "
            + "; ".join(look.problems)
            + "."
            + (
                " What was looked at is kept: run the command again to go on from there."
                if look.kept_some
                else ""
            )
            + (f" {START_IT}" if any("refused" in p for p in look.problems) else "")
        )
    for problem in look.problems:
        say(f"note: a node was not followed. {problem}")
    client.own_quiet = own if look.own_view is None else []
    _vouch(client, look, signers, own)
    if not client.anchored:
        client.vouched = False
        say(f"NOTE: {why_not(client)}")
    elif signers:
        _keep_signed(client, signers, _said_path(params, signers), say)
    if client.newer:
        note_newer(client, say)
    else:
        note_clock(client.unseen, say)
    _tell_if_replaced(client, before, told, path, say)
    client.age = max(0, int(time.time()) - client.tip.timestamp)  # a little ahead is not "old"
    # (Where others follow later rules nothing here is new, and nobody is kept
    # from knowing it. That stops all but a claim whose secret is out: see
    # need_vouched. This would stop that too, and lose the coin.)
    if client.age > STALE_INTERVALS * params.block_seconds and not allow_stale and not client.newer:
        raise Stop(
            f"error: the newest block shown is {client.age} seconds old. The node may be "
            "withholding recent blocks, so nothing it shows can be relied on. Try another node, "
            "or pass --allow-stale if the network is known to be idle."
        )
    # Where the real chain has probably got to by now, block or no block
    # shown: deadlines are judged by this, not by what a node lets us see.
    client.read_at = look.answered_at
    client.likely_height = likely_now(client, params)
    return client


def _vouch(client: LightClient, look: _Look, signers, own: list) -> None:
    """Who vouches for this chain. If it is not the user's own node, it is cut to what is vouched
    for."""
    params = look.params
    client.vouched = "your own node" if look.own_view is not None else False
    # What enough notaries agreed on, and is not in this chain: then it is one that they left, or
    # far behind.
    agreed = signers.agreed if signers else None
    left = agreed is not None and (
        client.height < agreed[0]
        or client.base <= agreed[0]
        and client.hash_at(agreed[0]) != agreed[1]
    )
    if look.own_view is not None:
        said = {url: _says(url, params.anchor is not None) for url in own if url in look.answered}
        client.told_newer = max((newer for newer, _ in said.values()), default=0)
        if said[look.own_shown][1] or left:
            client.vouched, client.unsure = False, True
            look.say(f"NOTE: {UNSURE}")
    if signers:  # (whoever holds enough votes by later rules needs no node to say so)
        client.told_newer = max(client.told_newer, signers.moved)
    # The block named with --anchor is known to be right, and all before it. Whatever is cut off a
    # chain that has it, it stays.
    sure = params.anchor[0] if params.anchor and client.anchored else 0
    if not client.vouched and not left and len({host_of(u) for u in look.answered}) > 1:
        height = _agreed(client, look.answered, look.reader)
        final = client.params.signed[0] if client.params.signed and client.anchored else 0
        # (below that, see the next)
        if height is not None and client.height - height <= AGREE_WITHIN and height >= final:
            # Go by no more than both show: the blocks above may be one
            # node's invention, and what is read is read at the tip.
            # (What did not outweigh the whole of this chain does not come to by looking at less of
            # it.)
            if not client.newer and client.beyond:
                client.beyond = *client.beyond[:2], 0
            client.cut(max(height, sure))
            client.vouched = "two nodes on different hosts"
    if (
        not client.vouched
        and params.signed
        and client.anchored
        and params.signed[0] >= client.base
        and time.time() - client.at(max(params.signed[0], sure)).timestamp
        <= STALE_INTERVALS * params.block_seconds
    ):
        # What enough notaries signed needs nobody else to vouch for it. What lies above may be one
        # node's invention.
        client.whole = copy.copy(client)
        client.cut(max(params.signed[0], sure))
        client.vouched, client.unsure = BY_NOTARIES, False


def _tell_if_replaced(client, before, told: bool, path: str, say) -> None:
    """Whether this chain goes on from the one that the wallet knew. It is remembered, unless it is
    the same one and not as far."""
    replaced = _replaced(before, client)
    if replaced:
        say(LEFT_BEHIND)
    elif replaced is None:
        say(
            f"WARNING: this chain has {client.height} blocks, and the one this wallet knew had "
            f"{before.height}. It may be the same one, not caught up yet, or another that replaced "
            "it: that cannot be told from here. If it is another, payments you saw mined may be "
            "undone."
        )
    if (
        replaced is False
        and before.base <= client.height < before.height
        and client.tip.hash == before.hash_at(client.height)
    ):
        # The same chain, not as far. Taken for all we knew, it could go on as another, and nobody
        # would be told (nor if it lost a few blocks at a time).
        client.short_of, client.short_told = before, told
        # (said once, however often it is looked at while waiting)
        if client.height < client.watch and not told:
            client.short_told = True
            say(
                f"NOTE: this chain has {client.height} blocks so far, and the wallet has seen it "
                f"with {before.height}. What came after is not shown now"
            )
    else:
        _save_view(client, path, client.vouched)


def _says(url: str, anchored: bool = False) -> tuple:
    """What a node of the user's own says of itself: from which height others
    follow later rules (0: from none, or it does not answer), and whether it
    has yet to get to the block that was named to it with --anchor (if the
    wallet is `anchored` it sees that for itself), or that its notaries signed."""
    try:
        status = http_json("GET", url + "/status", limit=5)[1]
        height, unsure = status.get("newer"), bool(
            status.get("astray") or status.get("anchor_error") and not anchored
        )
    except (OSError, ValueError, AttributeError):
        return 0, False
    return height if type(height) is int and 0 < height < MANY_BLOCKS else 0, unsure


UNSURE = (
    "your own node has not got to the block that was named to it with --anchor, or that its "
    "notaries signed. So it is not known whether what it shows is the real chain"
)


def _held_against(params: Params, say=print):
    """The chain that was remembered before there was this anchor, if it can
    be gone on from. (Else the next look begins at the first block.)"""
    if params.anchor is None and params.notaries is None:
        return None
    known = LightClient.load(params, view_path(replace(params, anchor=None, notaries=None)))
    if known is None or params.signed and params.signed[0] < known.base:
        return None
    if params.anchor is None:
        return known  # (if it lacks what the notaries signed, it is seen to be replaced)
    height, block_hash = params.anchor
    if height < known.base:
        return None  # (not seen any more: that block is looked for afresh)
    if height > known.height or known.hash_at(height) == block_hash:
        return known
    # (Said until there is a record of the other one, which is once if all goes well.)
    say(
        f"WARNING: the chain this wallet knew has another block {height} than the one named with "
        "--anchor. If the anchor is right, that chain was a false one, and payments you saw mined "
        "on it are undone"
    )
    return None


LEFT_BEHIND = (
    "WARNING: the chain this wallet knew has been replaced by another that splits off far below "
    "its tip. Payments you saw mined may be undone."
)
NO_ANCHOR = (
    "the chain shown has {} blocks and does not get to block {}, which was named with "
    "--anchor. So it is not known to be the real one. Either the node has not caught up yet, or "
    "it shows another chain"
)
BY_NOTARIES = "enough of your notaries"
NOT_SIGNED = (
    "the chain shown has {} blocks and does not have block {}, which enough of your notaries "
    "signed. So it is not the real one, or the node has not caught up yet"
)


def why_not(client: LightClient) -> str:
    """Why a chain that lacks a block it must have is not to be gone by."""
    lacks = client.lacks
    return (NO_ANCHOR if lacks == client.params.anchor else NOT_SIGNED).format(
        client.height, lacks[0]
    )


def _said_path(params: Params, signers: Notaries) -> str:
    """Of a network and a set of notaries, whatever else the user names."""
    return os.path.join(
        home(), params.chain_id.hex()[:32] + "." + signers.circle.hex()[:16] + ".said"
    )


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
        raise Stop(
            f"STOPPED: what your notaries signed cannot be checked just now ({error}). Try again"
        ) from None


def _not_read(path: str) -> Stop:
    return Stop(
        f"STOPPED: {path} cannot be read. It says what your notaries have settled so far, and "
        "without it a false history could be taken for the real one. Put it back from a copy. If "
        "there is none, delete it: then only what a node shows now counts"
    )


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
        raise Stop(
            f"STOPPED: what your notaries signed cannot be checked just now ({wrong}). Try again"
        )
    if wrong:
        raise _not_read(path)
    for url in nodes.urls:
        with contextlib.suppress(OSError, ValueError, KeyError, TypeError, AttributeError):
            news |= bool(
                signers.take(
                    decode_all(http_json("GET", url + "/notary", limit=15)[1]["statements"])
                )[0]
            )
    if signers.foul:
        say(
            f"WARNING: {len(signers.foul)} of your notaries cast votes that contradict each other, "
            "which honest ones never do: "
            + ", ".join(show_address(who) for who in sorted(signers.foul))
            + ". Agree with the others on somebody else in their place"
        )
    if not signers.signed and not signers.before:
        say(
            f"NOTE: no node has shown a block that {signers.needed} of your {len(signers.who)} "
            "notaries signed, so work decides"
        )
    if news:  # at once: the next node that is asked may keep it from us
        _keep_said(signers, path, say)
    return signers


def _keep_said(signers: Notaries, path: str, say) -> None:
    try:
        lock = files.open_ordinary(path + ".lock", os.O_RDWR | os.O_CREAT)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX)
            with contextlib.suppress(*NOT_READ):  # another command may have heard more meanwhile
                said, had = _read_said(path, signers.rules)
                signers.take(said)
                signers.before = max((h for h in (had, signers.before) if h), default=None)
            had = signers.before and [
                signers.before[0],
                signers.before[1].hex(),
                signers.rules(signers.before[0]),
            ]
            files.replace(
                path,
                json.dumps(
                    {"statements": [s.encode().hex() for s in signers.all()], "had": had}
                ).encode(),
            )
        finally:
            os.close(lock)
    except OSError as error:
        say(
            f"WARNING: what your notaries signed cannot be kept here ({error.strerror}). The next "
            "command knows nothing of it, and a node that keeps it back could then show another "
            "history"
        )


def _keep_signed(client: LightClient, signers: Notaries, path: str, say) -> None:
    """This chain has the newest final block. It must have the one we went by
    before, too."""
    old = signers.before
    if old and old[0] >= client.base and client.hash_at(old[0]) != old[1]:
        raise Stop(
            f"STOPPED: your notaries signed block {client.params.signed[0]} of a history that "
            f"leaves the one which they settled before, at block {old[0]}. Honest ones never do "
            "that. Go by nothing until you know from them what happened"
        )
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
    return (
        max(client.whole.height, client.likely_height)
        if client.vouched == BY_NOTARIES and client.whole
        else client.height
    )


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
    best = max(
        getattr(client, "likely_height", 0),
        height + since(tip),
        height + since(getattr(client, "read_at", read), read),
        height + since(getattr(client, "silent_since", read), read),
    )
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
    if now.watch == 0:  # a chain of a few blocks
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
    ours = client.hashes[first - client.base :]
    tops = {}  # host -> how many of `ours` it shows, from the first on
    for url in urls:
        try:
            shown = [decode_header(raw).hash for raw in reader(url)(first)[: window + 1]]
        except (OSError, ValueError, Invalid, TypeError):  # DecodeError is a ValueError
            continue
        same = 0
        while same < min(len(ours), len(shown)) and ours[same] == shown[same]:
            same += 1
        tops[host_of(url)] = max(same, tops.get(host_of(url), 0))
    best = sorted(tops.values(), reverse=True)
    return first + best[1] - 1 if len(best) > 1 and best[1] else None


OFFLINE_HINT = (
    " (on a machine that is never online: sign with --chain-height and the height you read on "
    "another screen)"
)
START_IT = "Is the node running? Start it as before, with the same --data, and try again."
FIRST_LOOK = (
    "NOT VOUCHED FOR: nobody this wallet has reason to believe shows this chain, and a false one "
    "can be made in seconds. If you run a node, name it once with --trust-node http://HOST:PORT "
    "(it is remembered). Otherwise name two nodes run by different people, each with --node."
)


def need_vouched(client: LightClient, what: str, hint: str = None, out: bool = False) -> None:
    """Stop unless there is reason to go by this chain. (`out`: a secret is
    out already, and to stop now would lose what it opens.)"""
    if client.newer and not out:
        raise Stop(
            f"STOPPED: {what} rests on the chain that everybody goes by, and "
            f"{OUTDATED.format(client.newer)}. "
            f"{(hint or 'Nothing was sent.').replace(FIRST_LOOK, '').strip()}"
        )
    if not client.anchored:
        raise Stop(
            f"STOPPED: {what} rests on the chain being the real one, and {why_not(client)}. "
            f"{(hint or 'Nothing was sent.').replace(FIRST_LOOK, '').strip()}"
        )
    if getattr(client, "unsure", False):
        raise Stop(
            f"STOPPED: {what} rests on the chain being the real one, and {UNSURE}. "
            f"{(hint or 'Nothing was sent.').replace(FIRST_LOOK, '').strip()}"
        )
    if not client.vouched and getattr(client, "own_quiet", None):
        raise Stop(
            f"STOPPED: {what} rests on the chain being the real one, and your own node "
            f"({', '.join(client.own_quiet)}) does not answer. "
            f"{(hint or 'Nothing was sent.').replace(FIRST_LOOK, '').strip()} {START_IT} If it is "
            "yours no longer, --forget-node takes it off the list."
        )
    if not client.vouched:
        raise Stop(f"STOPPED: {what} rests on the chain being the real one. {hint or FIRST_LOOK}")


CLOCK_SLOW = 3  # so many blocks that a clock does not allow yet are no accident
SLOW_CLOCK = (
    "there are newer blocks that this machine's clock (or your node's) does not allow yet. They "
    "are counted, but cannot be looked at. The clock is probably slow: set it right."
)
# when that was last said; that the own node has heard of no other; `newer`
_noted = [-1e9, -1e9, -1e9]
MANY_BLOCKS = 10**12


def note_newer(client: LightClient, say=print) -> None:
    if abs(steady() - _noted[2]) > 60:
        _noted[2] = steady()
        say(f"WARNING: {OUTDATED.format(client.newer)}.")


def note_clock(unseen: int, say=print) -> None:
    """Say so if a clock seems slow; not at every look."""
    if unseen >= CLOCK_SLOW and abs(steady() - _noted[0]) > 60:
        _noted[0] = steady()
        say(f"NOTE: {SLOW_CLOCK}")
