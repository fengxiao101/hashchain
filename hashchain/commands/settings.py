"""What the user tells the wallet once: networks, names, whose releases; and whether all is in
place."""

import os
import re
import shlex
import sys
import time

from .. import checkup, files, keep, networks, people, release, wallet
from ..wallet import Stop, safe as _safe
from .common import SETTINGS, _params, _passphrase, format_address


def cmd_check(args):
    """What of all the protections is in place. Changes and sends nothing."""
    count = dict.fromkeys((checkup.GOOD, checkup.LOOK, checkup.BAD), 0)
    own = wallet.mine_path()
    keyfiles = args.keyfiles + ([own] if os.path.lexists(own) and own not in args.keyfiles else [])
    for grade, seen, do in checkup.everything(
        lambda: _params(args), lambda name: not RANDOM_END.search(name), keyfiles
    ):
        count[grade] += 1
        print(f"{grade:4}  {seen}" + (f"\n      -> {do}" if do else ""), flush=True)
    if not keyfiles:
        print("(no key was looked at: name your key files after 'check')")
    print(checkup.UNSEEN)
    print(f"{count[checkup.GOOD]} good, {count[checkup.LOOK]} to look at, {count[checkup.BAD]} bad")
    if count[checkup.BAD]:
        sys.exit(1)


def cmd_node_secret(args):
    try:
        files.create(args.file, os.urandom(32).hex().encode() + b"\n")
    except OSError as error:
        raise Stop(f"error: cannot make {args.file}: {error.strerror}") from None
    print(
        f"made {args.file}. Start your node with --answer-secret {args.file}, and bring a copy to "
        "your wallet's machine by a safe way. There, once: --trust-node http://HOST:PORT "
        "--node-secret FILE. From then on every answer of that node must prove itself. Who has "
        "the file can speak for your node: one for each node, and show it to nobody"
    )


CHEAP_WORK = (
    "NOTE: others can reach this network, and with --memory 0 its proof of work is plain SHA-256. "
    "One graphics card makes as many tries as thousands of these nodes, and whoever makes most of "
    "the tries can undo payments. A network started without that takes most of the advantage "
    "away. (It is part of what a network is: this one cannot be changed.)"
)
RANDOM_END = re.compile(r"-[0-9a-f]{16}\Z")
GUESSED = (
    "NOTE: others can reach this network, and its name can be guessed. A chain begins at its "
    "name. So anybody can have mined one for it in advance, for as long as they liked, and show "
    "it when yours is young: then payments of its first hours or days are undone. For a network "
    "with others, make a name with 'network-new' and use it everywhere"
)


def cmd_network_new(args):
    """A name that nobody can have known before."""
    name = f"{args.name}-{os.urandom(8).hex()}"
    print(
        f"{name}\nGive this name to every node and wallet: --network {name}\nOr say it once on "
        "each machine, and with it --bits, "
        f"--spacing and --memory if you choose others: --network {name} network-use\nNobody can "
        "have prepared a chain for it. "
        f"So start mining soon after you show it to others"
    )


def _keep(args, use: bool):
    if not args.network_said:
        raise Stop(
            "error: which one? --network NAME goes before "
            f"'{'network-use' if use else 'network-keep'}', and its settings if they are not the "
            "usual ones ('networks' shows what is kept)"
        )
    if args.network_trouble:
        raise Stop(args.network_trouble)
    name, whole = args.network, {key: getattr(args, key) for key in SETTINGS}
    with networks.changing() as (used, kept):
        if kept.get(name, whole) != whole:  # (another window was quicker)
            raise Stop(
                f"error: the network '{_safe(name)}' is kept with other settings already. Nothing "
                "was changed"
            )
        new, first = name not in kept, not use and not kept and name != networks.DEFAULT
        if first:  # (whoever goes by the usual one must not be stopped by this)
            used, kept = networks.DEFAULT, {networks.DEFAULT: networks.fill({})}
        networks.save(name if use else used, {**kept, name: whole})
    if use:
        print(
            f"from now on commands on this machine that name no network speak of '{_safe(name)}'"
            + (
                f" (and no more of '{_safe(used)}'; that one is kept)"
                if used not in (None, name)
                else ""
            )
        )
    else:
        print(
            f"'{_safe(name)}' is kept: its name is enough from now on"
            + (
                f". Commands that name no network speak of '{networks.DEFAULT}', as before"
                if first
                else ""
            )
        )
    print(f"settings: {networks.words(whole)}{' (kept)' if new else ' (as before)'}")
    print(
        f"number of this network: {networks.number(name, whole)}. Everybody on it must see the "
        "same name and the same number. If somebody does not, a letter or a setting differs"
    )
    print(
        f"for the others: python3 -m hashchain --network {shlex.quote(name)} "
        f"{networks.words(whole)} network-use"
    )


def cmd_network_use(args):
    """Keep this network, and go by it from now on."""
    _keep(args, True)


def cmd_release_sign(args):
    """The publisher's part."""
    line_, count, into = release.make(
        args.archive, args.keyfile, _passphrase(args), args.number, args.words
    )
    print(
        f"signed: release {args.number}, {count} files. Put the two files in {_safe(into)} into "
        "the project, and publish them with it\n"
        "your key as users need it (the same for every release; say it in other places than the "
        "one where the program is, since a thief of one place has that alone):\n"
        f"{line_}"
    )


def cmd_release_check(args):
    number, words, count, into = release.check(args.source, args.by or "", args.into or "")
    print(
        f"GENUINE: release {number} ({_safe(words)}), {count} files signed by the publisher you "
        f"go by.\nIt is in the new folder {_safe(into)}: use "
        "that, and delete what you downloaded, which may hold more than was signed\n(who "
        "published it is known now, not that it is free of faults)"
    )


def cmd_keep_copy(args):
    """What this wallet was told, for another machine."""
    held = keep.make(args.file, args.keyfile, _passphrase(args))
    print(
        f"written: {_safe(args.file)}, signed with this key. In it: {len(held['networks'])} "
        f"networks, notaries of {len(held['notaries'])}, {len(held['anchors'])} anchors, "
        f"{len(held['names'])} names, and whom you paid. Keep it on another disk, and make a new "
        "one when any of that changes.\n"
        "Not in it: your keys ('backup'), what they paid (the .sent file beside each), and which "
        "nodes are your own.\n"
        "It is not encrypted: whoever finds it can read whom you know."
    )
    if keep.same_disk(args.file):
        print(
            "NOTE: that file is on the same disk as what it is a copy of. It would be gone with "
            "this machine: write one to another disk",
            file=sys.stderr,
        )
    for path in keep.shared_records():
        print(
            "What a shared account paid is not in it either. Copy this file too, into the same "
            "folder on the new machine, or it will not notice when the same is paid twice: "
            f"{_safe(path)}"
        )
    for number in keep.nameless(held):
        print(
            "WARNING: notaries or an anchor are kept for a network whose name and settings are "
            f"not: number {number[:16]}. Without these they will be of no use. Say 'network-keep' "
            "for it, and make the copy again",
            file=sys.stderr,
        )


def cmd_take_copy(args):
    """Show it, and with --take add it to what is here."""
    found = keep.read(args.file, args.keyfile, _passphrase(args))
    print(
        "signed with this key. Made on "
        f"{time.strftime('%d %B %Y, %H:%M', time.localtime(found['made']))}. In it:"
    )
    for text in keep.lines(found):
        print(f"  {_safe(text)}")
    if not args.take:
        print(
            "Nothing was changed. If the notaries were replaced since that day, or you have a "
            "newer copy, do not take this one. To take it: the same command with --take"
        )
        return
    doubtful, used = keep.take(found, args.compared), networks.load()[0]
    print(
        "taken. Your own nodes are not in it (name each with --trust-node), nor what a key or a "
        "shared account has paid (the .sent files)"
    )
    if found["used"] and used != found["used"]:
        print(
            f"Commands here that name no network speak of '{_safe(used)}', as before, and not of "
            f"'{_safe(found['used'])}': 'network-use' changes that"
        )
    for addr, other in doubtful:
        print(
            "WARNING: this was paid or named on this machine, and looks like one that you knew "
            f"before, and is another:\n  here       {people.who(addr)}\n"
            f"  known      {format_address(other)}\nCompare all of it with what they gave you",
            file=sys.stderr,
        )


def cmd_name_add(args):
    people.look()
    paid = people.known(args.address)[1]
    people.add(args.name, args.address, args.compared)
    if not paid:
        print(
            "(No payment to it is known here. If you paid them with a key that lies in another "
            "folder, that was not looked at: compare all of the address with what they gave you)"
        )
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
    print(
        f"{len(names) or 'no'} names; {len(others)} more addresses are known because you paid or "
        "used them" + ("" if args.all or not others else " (--all shows them)")
    )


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
    print(
        f"'{_safe(args.network_said)}' is not kept any more. No coin, key, anchor, notary or node "
        "of yours was touched"
    )
    if used == args.network_said:
        print(
            "Name the network in every command now, or say 'network-use' for another one"
            if kept
            else f"Commands that name no network speak of '{networks.DEFAULT}' now"
        )


def cmd_networks(args):
    used, kept = networks.load()
    if not kept:
        print("none is kept (see 'network-use')")
    for name, whole in kept.items():
        print(
            f"{'* ' if name == used else '  '}{_safe(name)}  {networks.words(whole)}  number "
            f"{networks.number(name, whole)}"
        )
    if used:
        print("(* : the one for commands that name none)")
