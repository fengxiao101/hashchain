"""A node at work."""

import contextlib
import dataclasses
import ipaddress
import os
import signal
import time
from urllib.parse import urlsplit

from .. import line, net, wallet
from ..chain import Params
from ..node import KEEP_LEAST, Node
from ..notary import Notaries
from ..wallet import Stop
from .common import _neighbour, _params
from .settings import CHEAP_WORK, GUESSED, RANDOM_END


def _reachable(args) -> bool:
    """Whether the node has to do with other machines."""

    def here(host) -> bool:
        try:
            return host == "localhost" or ipaddress.ip_address(host or "").is_loopback
        except ValueError:
            return False

    return (
        args.discover
        or not here(args.host)
        or not all(here(urlsplit(url).hostname) for url in args.peer)
    )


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
                raise Stop(
                    f"error: that block {final[0]} is final cannot be kept ({error.strerror}). "
                    "Nothing was changed"
                ) from None
            print(
                f"(block {final[0]}, the last that your notaries made final as far as this node "
                "knew, stays so: it is the anchor now. If you do not trust them on that, say "
                "--anchor none)"
            )
        print(
            "WARNING: this node went by notaries when it ran last, and goes by none now: nothing "
            "new becomes final. If that is not what you want, name them again with --notary (they "
            "are kept in the wallet's own folder, see the guide: 'What to keep a copy of')"
        )
    except wallet.NOT_READ as error:
        raise Stop(
            f"STOPPED: {os.path.join(args.data, 'notary.dat')} cannot be read "
            f"({type(error).__name__}). It says which block your notaries made final last. If you "
            "do not need that, delete it"
        ) from None
    return True


class Told:
    """Whether a signal has come. Not a threading.Event: to set one takes a lock, which `wait` holds
    for a moment itself. A signal in that moment made the node wait for itself, for ever, and no
    other signal could end it."""

    yes = False

    def now(self, *_) -> None:
        self.yes = True

    def wait(self, seconds: float) -> bool:
        end = time.monotonic() + seconds
        while not self.yes and (left := end - time.monotonic()) > 0:
            time.sleep(min(0.1, left))
        return self.yes


def cmd_node(args):
    if args.keep_signatures is not None and (
        args.keep_signatures < KEEP_LEAST or args.aggregate or not args.data
    ):
        raise Stop(
            f"error: --keep-signatures takes at least {KEEP_LEAST} blocks and needs --data"
            + (", and does not go together with --aggregate" if args.aggregate else "")
        )
    params = _params(args)
    friends, peers = _neighbours(args)
    left = _left_by_notaries(args, params) if args.data and not params.notaries else False
    if left:
        params = dataclasses.replace(params, anchor=wallet.anchor_of(params))
    node = Node(
        params,
        args.data,
        peers,
        aggregate_min=args.aggregate_min,
        audit=args.audit,
        prove_first=args.prove_first,
        discover=args.discover,
        advertise=args.advertise,
        allow_private_peers=args.allow_private_peers,
        full_check=args.full_check,
        keep_signatures=args.keep_signatures,
        mining_threads=args.mining_threads,
        answer_secret=wallet.read_secret(args.answer_secret) if args.answer_secret else None,
        notaries=(
            Notaries(params.chain_id, *params.notaries, params.edition_at)
            if params.notaries
            else None
        ),
        peer_secrets=friends,
    )
    if left:
        path = os.path.join(args.data, "notary.dat")
        # (handed over once: from now on the anchor says it, or the user)
        with contextlib.suppress(OSError):
            os.replace(path, path + ".before")
    _say_repaired(args, node)
    # A program started in the background by a script is told to ignore
    # Ctrl-C, and SIGTERM ends a program where it stands. Either way this
    # one is to stop as it should, whenever it is told. (It was an exception
    # once. In the moment before the loop below nothing caught it.)
    told = Told()
    for stop in (signal.SIGINT, signal.SIGTERM):
        signal.signal(stop, told.now)
    port = node.start(args.host, args.port, args.mine)
    _say_started(args, node, port, friends, peers)
    last, said = None, {}
    while not told.wait(1):
        for kind, trouble in node.troubles().items():
            if trouble != said.get(kind):
                print(f"WARNING: {trouble}" if trouble else f"({kind}: over)", flush=True)
            said[kind] = trouble
        if node.chain.tip != last:
            last = node.chain.tip
            print(
                f"height {node.chain.height}  tip {last.hex()[:16]}  pending {len(node.pool)}",
                flush=True,
            )
    node.stop()


def _neighbours(args) -> tuple:
    """({neighbour: the secret shared with it}, all neighbours)"""
    named = [(wallet.same_url(url), wallet.read_secret(path)) for url, path in args.peer_secret]
    friends, peers = dict(named), list(
        dict.fromkeys([*map(_neighbour, args.peer), *(url for url, _ in named)])
    )
    secrets = [secret for _, secret in named] + (
        [wallet.read_secret(args.answer_secret)] if args.answer_secret else []
    )
    if len(friends) < len(named):
        raise Stop("error: --peer-secret names one neighbour twice")
    if len(set(secrets)) < len(secrets):
        raise Stop(
            "error: one file is given for two. Each neighbour, and your wallet, needs a file of "
            "its own (node-secret): or one of them could be taken for the other"
        )
    if (friends or args.answer_secret) and not line.available():
        if friends:
            raise Stop(
                "error: --peer-secret needs OpenSSL's library beside its program (libssl.so.3, or "
                "libssl.3.dylib), and it is not there. Nothing was started: that neighbour would "
                "be asked in plain otherwise"
            )
        print(
            "NOTE: OpenSSL's library is not beside its program, so this node cannot close a line. "
            "Wallets that can will not speak to it"
        )
    return friends, peers


def _say_repaired(args, node) -> None:
    """What was wrong with the stored blocks."""
    if node.unchecked:
        print(
            f"NOTE: {len(node.unchecked)} old blocks have no signatures here any more, so "
            "--full-check cannot check them. "
            + (
                "They are believed because this folder says that a node here checked them. If you "
                "are not sure of that, start once without --keep-signatures: then they are left "
                "out and fetched again"
                if args.keep_signatures is not None
                else "They are left out, now and at later starts, with every block after the "
                "first of them, and are fetched again from neighbours that have kept the "
                "signatures. (If there are none, put blocks.dat.sealkey.before-full-check back as "
                "blocks.dat.sealkey: then they are believed as before)"
            ),
            flush=True,
        )
    if node._store and node._store.repaired == "start":
        print(
            "WARNING: the first bytes of the block file were damaged, and have been put right "
            "from their second copy. The disk may be failing: make a backup",
            flush=True,
        )
    elif node._store and node._store.repaired:
        print(
            "WARNING: the block file ended in a cut-short record (a crash during a write); it has "
            "been trimmed",
            flush=True,
        )
    if node.other_rules:
        print(
            f"NOTE: {len(node.other_rules)} stored blocks do not follow the rules of their height "
            "and are left out: they were made without a change of the rules that this release "
            "knows. They stay in the file, and others are fetched from peers",
            flush=True,
        )
    if node._store and node._store.skipped > len(node.other_rules) and not node.unchecked:
        print(
            f"WARNING: {node._store.skipped - len(node.other_rules)} stored blocks did not "
            "validate and were skipped (they remain in the file). If this machine's clock is "
            "wrong, fix it and restart; otherwise they will be fetched again from peers.",
            flush=True,
        )


def _say_started(args, node, port: int, friends: dict, peers: list) -> None:
    print(
        f"node on http://{args.host}:{port}  network={args.network} "
        f"bits={node.params.difficulty_bits} spacing={args.spacing}s height={node.chain.height}"
        + ("  mining" if args.mine else ""),
        flush=True,
    )
    for url in peers if friends else ():
        print(
            f"neighbour {url}: "
            + (
                "on a closed line"
                if net.name_of(url) in friends
                else "in plain: others on the way can read"
            ),
            flush=True,
        )
    if friends and args.discover:
        print(
            "NOTE: with --discover this node also finds strangers, and tells them in plain what "
            "it tells your friends: which payments it passes on can be read there",
            flush=True,
        )
    if args.memory and args.mine and node.params.difficulty_bits > 18:
        print(
            f"NOTE: {node.params.difficulty_bits} bits are for --memory 0. With memory for each "
            "try the first blocks take hours; without --bits it starts at 12",
            flush=True,
        )
    if not args.memory and _reachable(args):
        print(CHEAP_WORK, flush=True)
    if not RANDOM_END.search(args.network) and _reachable(args):
        print(GUESSED, flush=True)
