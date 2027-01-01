"""What the commands share: how words are read, which network, nodes and key a command goes by, and
whom it is about to pay."""

import argparse
import dataclasses
import getpass
import ipaddress
import re
import shlex
import sys
import termios
import time
import urllib.parse

from .. import net, networks, people, release, sig, wallet
from ..chain import LATEST_EDITION, Params, parse_policy
from ..light import OUTDATED
from ..networks import cli_params
from ..node import Node
from ..notary import Notaries, circle_of
from ..wallet import Entry, Nodes, Sender, Stop, open_view, safe as _safe

format_address, parse_address = wallet.show_address, wallet.parse_address
_typed = []  # addresses that the user gave, and that have not been looked at yet


def _addr(text: str) -> bytes:
    """An address, or @name for one that the user has named."""
    try:
        _typed.append(people.of(text[1:]) if text.startswith("@") else parse_address(text))
        return _typed[-1]
    except (ValueError, Stop) as error:
        raise argparse.ArgumentTypeError(str(error)) from None


def runs(args, *names) -> bool:
    """Whether the command that was given is one of these functions. (By name, since what is shared
    does not know the commands. A command can have two words: one for a key and one for a shared
    account.)"""
    return getattr(args.run, "__name__", "") in names


def _at_a_screen() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()


def _look_at_notaries(args, given, kept) -> None:
    """They are gone by from now on, whatever the command does itself. Those that are `kept` already
    were looked at then."""
    for addr in given:
        _typed.remove(addr)
    people.look(getattr(args, "keyfile", None))
    people.compare([addr for addr in given if addr not in kept], args.compared)


def _look_at_typed(args) -> list:
    """Before anything is done: is one of them another than the user thinks? Returns those that may
    be. (Commands that only show something go on, and so do those that a script starts and that have
    to run.)"""
    typed, _typed[:] = list(_typed), []
    if not typed:
        return []
    people.look(getattr(args, "keyfile", None))
    if runs(args, *ONLY_SHOW):
        for addr in typed:
            if people.who(addr) != format_address(addr):
                print(f"note: {people.who(addr)}", file=sys.stderr, flush=True)
        return []
    # (whoever is paid once by the user could else keep these from starting)
    if runs(args, "cmd_node", "cmd_vault_watch"):
        doubtful = []
        try:
            for addr in typed:
                # (nor does a file that lies here make a guard cry out for the user's own address)
                other = people.known(addr, seen=False)[2]
                if other and not args.compared:
                    people.warn(people.about(addr, other) + " This goes on all the same.")
                    doubtful.append(addr)
        except people.Damaged as stop:
            people.warn(stop)
        # (the user's own: so that one like it is not paid)
        people.learn([addr for addr in typed if addr not in doubtful])
        return doubtful
    new = people.compare(typed, args.compared)
    if runs(args, *PAY_WHOM) and not args.compared:
        for addr in new:
            _say_new(addr)
            if (
                _at_a_screen()
                and not getattr(args, "yes", False)
                and not _confirm(
                    "Compare ALL of it with what they gave you. Is it the same? type yes: "
                )
            ):
                raise Stop("Nothing was sent.")
    return []


def _say_new(addr: bytes) -> None:
    text = format_address(addr)
    print(
        "This wallet has not paid this address before:\n"
        f"  {' '.join(text[i:i + 8] for i in range(0, len(text), 8))}",
        file=sys.stderr,
        flush=True,
    )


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
        if getattr(args, before + "network", None) is None and (
            before or not hasattr(args, "network")
        ):
            continue
        said = {key: getattr(args, before + key, None) for key in SETTINGS}
        said = {
            key: value for key, value in said.items() if value is not None and value is not False
        }
        try:
            name, whole, note = networks.settle(
                getattr(args, before + "network"), said, before.replace("_", "-")
            )
            if before and whole["aggregate"]:
                raise Stop("error: there are no swaps with a network of --aggregate")
        except Stop as stop:  # (for whoever needs it: a command that speaks of no network goes on)
            args.network_trouble = args.network_trouble or str(stop)
            name, whole, note = (
                getattr(args, before + "network") or networks.DEFAULT,
                networks.fill(said),
                "",
            )
        setattr(args, before + "network", name)
        for key in SETTINGS:
            setattr(args, before + key, whole[key])
        args.network_note = "\n".join(filter(None, (args.network_note, note)))


def _no_time(args) -> bool:
    """A rescue with --force. (Not a claim with it: that shows a secret.)"""
    return runs(args, "cmd_vault_rescue") and args.force


def _known(args) -> None:
    """Whatever needs to know the network passes here first."""
    if getattr(args, "network_trouble", ""):
        if not (_no_time(args) and args.network_said):
            raise Stop(args.network_trouble)
        # A rescue for which there is no time. On a wrong network there is no such vault, and it can
        # pay nobody but its own key.
        print(
            f"WARNING: {args.network_trouble}\n(--force: it goes on with what you typed)",
            file=sys.stderr,
            flush=True,
        )
        args.network_trouble = ""
    if getattr(args, "network_note", ""):
        print(args.network_note, file=sys.stderr, flush=True)
        args.network_note = ""


def _their_params(args) -> Params:
    """The other network of a swap."""
    _known(args)
    params = cli_params(
        args.their_network,
        args.their_bits,
        args.their_spacing,
        memory=args.their_memory,
        rules=args.their_rules,
    )
    return dataclasses.replace(
        params, anchor=wallet.anchor_of(params), notaries=wallet.notaries_of(params)
    )


def _named(args) -> str:
    """The network, as the user must name it in every command."""
    params = cli_params(
        args.network, args.bits, args.spacing, args.aggregate, args.memory, args.rules
    )
    return (
        f"'{_safe(params.name)}' (--bits {params.difficulty_bits} --spacing {params.block_seconds} "
        f"--memory {params.memory_mb}"
        + (f" --rules {params.rules}" if params.rules != LATEST_EDITION else "")
        + (" --aggregate" if args.aggregate else "")
        + ")"
    )


def _on_this(args) -> str:
    """What a command that is given for later must begin with: another network may be in use by
    then."""
    try:
        kept = args.network in networks.load()[1]
    except Stop:
        kept = False
    return f"--network {shlex.quote(args.network)} " + (
        "" if kept else networks.words({key: getattr(args, key) for key in SETTINGS}) + " "
    )


def _params(args) -> Params:
    """The network the user means, with the anchor that they named for it."""
    _known(args)
    params = cli_params(
        args.network, args.bits, args.spacing, args.aggregate, args.memory, args.rules
    )
    if args.anchor is not None and not getattr(args, "anchor_kept", False):
        known, args.anchor_kept = wallet.anchor_of(params), True
        if args.anchor != (known or ()):
            if known and args.anchor:
                raise Stop(
                    "error: chains of this network are held against another block already, "
                    f"{known[0]}:{known[1].hex()}. "
                    + ("One of the two is wrong. " if args.anchor[0] == known[0] else "")
                    + "If the new one is to take its place, say --anchor none first"
                )
            try:
                wallet.remember_anchor(params, args.anchor or None)
            except OSError as error:
                raise Stop(f"error: the anchor cannot be kept ({error.strerror})") from None
            print(
                f"(from now on every command here holds chains of the network {_named(args)} "
                f"against block {args.anchor[0]}; --anchor none ends that)"
                if args.anchor
                else f"(no anchor any more for the network {_named(args)})"
            )
            if not runs(args, "cmd_node"):
                print("(a node that is running does not know of this: start it again)")
    if (args.notary or args.notaries_needed is not None) and not getattr(
        args, "notaries_kept", False
    ):
        args.notaries_kept = True
        _go_by_notaries(args, params)
    return dataclasses.replace(
        params, anchor=wallet.anchor_of(params), notaries=wallet.notaries_of(params)
    )


def _go_by_notaries(args, params: Params) -> None:
    """Remember whom the user names with --notary, or that it is nobody."""
    named, needed, known = args.notary, args.notaries_needed, wallet.notaries_of(params)
    # of those named before: nobody, or whoever is named after it
    instead = bool(named) and named[0] == "none"
    if named == ["none"]:
        new = None
    else:
        try:
            given = [_addr(a) for a in (named or ())[instead:]]
            _look_at_notaries(args, given, known[0] if known else ())
            who = tuple(sorted(set(given)))
            twice = next((a for a in who if given.count(a) > 1), None)
            if twice:
                raise ValueError(
                    f"you named {format_address(twice)} twice. Is another one missing?"
                )
            if not who:
                raise ValueError(
                    "--notaries-needed goes with --notary ADDRESS, once for each of them"
                )
            new = who, Notaries(params.chain_id, who, needed).needed
        except (ValueError, argparse.ArgumentTypeError) as error:
            raise Stop(f"error: {error}") from None
    if new == known:
        return
    if new and known and not instead:
        raise Stop(
            f"error: you go by other notaries for this network already ({known[1]} of "
            f"{len(known[0])}: {', '.join(map(format_address, known[0]))}). If these are to take "
            "their place, say --notary none before the first --notary"
        )
    # (Whoever names an anchor in the same breath, or none, has said what is to hold.)
    settled, anchor = (
        wallet.last_final(params, known) if known and args.anchor is None else None
    ), wallet.anchor_of(params)
    try:
        # first: between the two, neither would hold
        if settled and (anchor is None or settled[0] > anchor[0]):
            wallet.remember_anchor(params, settled)
        try:
            wallet.remember_notaries(params, new)
        except networks.Busy:
            raise Stop(
                "error: another window is changing what you named for a network. The notaries "
                "were not changed"
                + (
                    f"; block {settled[0]}, the last that they made final, is the anchor now"
                    if settled and (anchor is None or settled[0] > anchor[0])
                    else ""
                )
                + ". Say the same again"
            ) from None
    except OSError as error:
        raise Stop(f"error: that cannot be kept ({error.strerror})") from None
    if new is None:
        print(f"(no notaries any more for the network {_named(args)}: work decides)")
    if known:
        if settled and (anchor is None or settled[0] > anchor[0]):
            print(
                f"(block {settled[0]}, the last that they made final, stays so: it is the anchor "
                "now. If you do not trust them on that either, say --anchor none)"
            )
    if new:
        count, borne = len(new[0]), 2 * new[1] - len(new[0]) - 1
        print(
            f"(from now on every command here goes by what {new[1]} of these {count} notaries "
            f"sign, on the network {_named(args)}. "
            f"{'Not one of them may be' if not borne else f'Up to {borne} may be'} false, and "
            f"{count - new[1] or 'none'} may be away. --notary none ends that)"
        )
        print(
            f"(this set has the mark {circle_of(*new).hex()[:16]}. Ask the others for theirs: it "
            "must be the same with everybody)"
        )
    if not runs(args, "cmd_node"):
        print(
            "(a node that is running, or a 'notary' in another window, does not know of this: "
            "start it again)"
        )


def _anchor(text: str):
    """(height, hash), or () for none at all."""
    try:
        return () if text == "none" else wallet.read_anchor(text)
    except ValueError as error:
        raise argparse.ArgumentTypeError(str(error)) from None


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
    if (
        not own
        and not args.node
        and not getattr(args, "fallback_said", False)
        and wallet.has_other_nodes(_params(args))
    ):
        args.fallback_said = True
        print(
            f"NOTE: you have named no node of yours for the network {_named(args)}, so "
            "http://127.0.0.1:8001 is asked. For another network you have. Did you leave out "
            "--network, --bits, --spacing or --memory?"
        )
    proven = wallet.node_secrets()
    hidden = [u for u in own if u in proven and _by_name(u)]
    others = [u for u in map(wallet.same_url, args.node or ()) if u not in own and u not in proven]
    if hidden and others and not getattr(args, "names_said", False):
        args.names_said = True
        print(
            f"NOTE: {', '.join(others)} may be asked in plain, so that others on the way can read "
            f"it. If that is your own node {' or '.join(hidden)}, leave --node out"
        )
    return Nodes(own + (args.node or ([] if own else ["http://127.0.0.1:8001"])), own)


OPEN_LINE = (
    "NOTE: {} is on another machine, and what it says will be believed. Whoever is on the line "
    "between can change that. Make a file with 'node-secret FILE', start the node with "
    "--answer-secret FILE, bring a copy here by a safe way, and say --node-secret FILE once with "
    "--trust-node"
)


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
            print(
                "(it stays your node for another network, so what it shares with you is kept: "
                f"{', '.join(still)})"
            )
        print(f"(no longer a node of yours: {', '.join(gone)})")
        args.forget_node = None
    if args.node_secret and len(named) != 1:
        raise Stop(
            "error: --node-secret goes with one --trust-node: the node that was started with that "
            "file"
        )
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
            print(
                f"WARNING: {stop}\n(--force: it goes on with the --node that you named)",
                file=sys.stderr,
                flush=True,
            )
        known = []
    return known + [u for u in named if u not in known]  # (if they could not be written down)


# how often a command looks again, a second apart, if the user's own node lacks a block that it must
# have
CATCH_UP = 10


def _view(args):
    """A function giving the chain to go by, brought up to date."""
    params, nodes, own = _params(args), _nodes(args), _own(args)

    def view(client=None, deadline=None, say=print):
        if client is not None or deadline is not None or say is not print:
            return open_view(params, nodes, own, args.allow_stale, client, deadline, say)
        # The first look of a command. Notaries may have agreed on a block a moment ago that the
        # user's own node is fetching just now. To give up at once would only have the user type the
        # same again.
        notes, told = [], set()

        def hear(text):
            if text.lower().startswith("note:"):  # (how things stand: that of the last look counts)
                notes.append(text)
            elif text not in told:
                told.add(text)
                say(text)

        for left in range(CATCH_UP, -1, -1):
            notes.clear()
            client = open_view(params, nodes, own, args.allow_stale, client, None, hear)
            if not getattr(client, "unsure", False) or not left:
                break
            hear(
                "(your own node lacks a block that it must have. It may be fetching it: waiting a "
                "few seconds)"
            )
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
    return Sender(
        args.keyfile, _passphrase(args), _params(args), _nodes(args), _view(args), Node.MIN_FEE_RATE
    )


def _await(args, entry: Entry, known: set, view=None):
    """Returns the height it was mined at, or None if nobody waited."""
    wallet.note_if_alone(_own(args))
    if (args.wait or 0) <= 0:
        print("accepted by the node, NOT yet mined; add --wait SECONDS to watch for the block")
        return
    return wallet.await_mined(
        entry,
        known,
        _params(args),
        _nodes(args),
        view or _view(args),
        args.wait,
        max(1, args.wait_confirmations),
    )


def _submit(args, outputs=(), action=(), **more) -> tuple:
    """Sign and send. Returns (entry, blocks known at sending) for `_await`."""
    entry, known = _sender(args).send(
        outputs,
        action,
        fee=more.pop("fee", args.fee),
        allow_high_fee=more.pop("allow_high_fee", args.allow_high_fee),
        expires_in=args.expires_in,
        again=args.again,
        **more,
    )
    return entry, known


def _not_the_one(client) -> str:
    """Why this chain is not to be gone by, if an anchor is the reason."""
    if not client.anchored:
        return wallet.why_not(client)
    return wallet.UNSURE if getattr(client, "unsure", False) else ""


def _how_sure(client) -> str:
    """What a checked answer rests on, in plain words."""
    if client.vouched:
        return (
            f"the chain that {client.vouched} signed, up to block {client.final}"
            + (
                f", and on block {client.height}, which you named with --anchor"
                if client.height > client.final
                else ""
            )
            if client.params.signed and client.vouched == wallet.BY_NOTARIES
            else f"the chain that {client.vouched} shows, {client.height} blocks"
        )
    why = _not_the_one(client)
    if why:
        return f"NOT VOUCHED FOR: {why}"
    return (
        f"the heaviest chain this wallet has been shown, {client.height} blocks, "
        f"{wallet.FIRST_LOOK}"
    )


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
        pairs = tuple(
            (_addr(to), _amount(amount)) for to, amount in zip(args.pay[::2], args.pay[1::2])
        )
    except argparse.ArgumentTypeError as error:
        sys.exit(f"error: {error}")
    _look_at_typed(args)
    return pairs


def _or_yes(args, words: str) -> None:
    if not args.yes:
        raise Stop(
            f"error: {words}. Make a new one at the price of today, or pass --yes. Nothing was "
            "sent."
        )
    print(f"NOTE: {words}")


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


# (these take addresses and pay nobody)
ONLY_SHOW = ("cmd_balance", "cmd_verify_balance", "cmd_token_balance", "cmd_history", "cmd_pool")
# (and these pay whoever is named)
PAY_WHOM = (
    "cmd_send",
    "cmd_pay",
    "cmd_lock",
    "cmd_vault_ask",
    "cmd_multisig_draft",
    "cmd_multisig_lock",
)
