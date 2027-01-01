"""Whom the user pays: names for addresses, and the address that looks right.

A thief can make an address with the same first and last characters as one
that the user pays, send a little coin from it, and wait until it is copied
out of the history. So the wallet keeps whom the user has named or paid (never
who paid the user: a thief would write there), and says when another address
resembles one of those.
"""

import contextlib
import json
import os
import re
import sys

from . import files, networks, wallet
from .wallet import Stop, parse_address, show_address

FILE = "people.json"
NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")
ENDS, PLACES = 5, 8  # what makes two addresses alike: see `alike`
MANY = 300  # of whoever knows more than these, more is asked
MANY_MORE = 5000
MOST_USED, MOST_NAMES, MOST = 20_000, 1000, 3_000_000
MOST_FOLDERS, MOST_HOPED = 20, 2000
# of the records that lie here: read are such as are not larger, and so many
MOST_SEEN, MOST_FILES = (16_000_000, 100)
_last = [None, ({}, {}), [], {}]  # when the file was changed that this came from, and what was read
_told = set()
_wrong = {}  # account -> how many payments were found here that it had not signed
# (each costs much time, and a payment may be waiting for this: a claim, or a rescue)
MOST_WRONG = 3
# file -> {address: its ends}, by the records of payments that lie here. Anybody can have put one
# there, so that makes nobody known. It only makes whoever looks like one of these doubtful, in this
# command
_seen = {}


class Damaged(Stop):
    """The list cannot be read."""


def _path() -> str:
    return os.path.join(wallet._home(), FILE)


def load() -> tuple:
    """({name: address}, {address that was paid: its ends}, the newest last)."""
    path = _path()
    try:
        info = os.lstat(path)
    except OSError:
        _last[:] = None, ({}, {}), [], {}
        return _last[1]
    mark = path, info.st_mtime_ns, info.st_size, info.st_ino
    if _last[0] != mark:
        try:
            kept = json.loads(files.read(path, MOST))
            names = {name: parse_address(text) for name, text in kept["names"].items()}
            used = {a: _ends(show_address(a)) for a in map(parse_address, kept["used"])}
            folders = kept.get("keys", [])
            hoped = {
                parse_address(text): {a: _ends(show_address(a)) for a in map(parse_address, to)}
                for text, to in kept.get("hoped", {}).items()
            }
            if (
                not all(map(NAME.fullmatch, names))
                or not isinstance(folders, list)
                or not all(isinstance(f, str) for f in folders)
            ):
                raise ValueError
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
            raise Damaged(
                f"error: {path} cannot be read, and with it the names you gave to addresses and "
                "whom you paid. If it is damaged, delete it and give the names again, with "
                "'name-add'"
            ) from None
        _last[:] = mark, (names, used), folders, hoped
    return _last[1]


def _ends(text: str) -> int:
    return int(text[:8] + text[-8:], 16)


def _hoped() -> dict:
    """Payments to these are on their way, from whichever account, and may still be cancelled: then
    they were not paid."""
    return {a: ends for to in _last[3].values() for a, ends in to.items()}


def _save(names: dict, used, folders=(), hoped=None) -> None:
    if len(used) > MOST_USED:
        warn(
            f"more than {MOST_USED} addresses were paid, so some of them are not remembered any "
            "more. Those that have a name are ('name-add')"
        )
    left, on_the_way = MOST_HOPED, {}
    for account, to in reversed(({**_last[3], **(hoped or {})}).items()):
        if to and len(to) <= left:
            left, on_the_way[show_address(account)] = left - len(to), [show_address(a) for a in to]
    folders = [*dict.fromkeys([*(f for f in _last[2] if f not in folders), *folders])][
        -MOST_FOLDERS:
    ]
    data = json.dumps(
        {
            "names": {n: show_address(a) for n, a in names.items()},
            "used": [show_address(a) for a in list(used)[-MOST_USED:]],
            "keys": folders,
            "hoped": dict(reversed(on_the_way.items())),
        }
    )
    try:
        files.replace(os.path.join(wallet.home(), FILE), data.encode())
    except OSError as error:
        raise Stop(
            f"error: cannot write {_path()} ({error.strerror}). Nothing was changed"
        ) from None


def _alone(**how):
    return networks.changing(FILE, "the names of addresses", **how)


def alike(a: int, b: int, more: int = 0) -> bool:
    """Whether somebody who looks at the first and last eight characters could take one for the
    other: the same ones without a gap at the two ends, ENDS together, or PLACES of the sixteen. By
    chance that is once in some 100,000, and with one `more` of each once in some 1,600,000."""
    x = a ^ b
    # (so many characters differ: for nearly all)
    if bin((x | x >> 1 | x >> 2 | x >> 3) & 0x1111111111111111).count("1") > 16 - ENDS - more:
        return False
    same = f"{x:016x}"  # (0 where they are the same)
    places = same.count("0")
    return places >= ENDS + more and (
        places >= PLACES + more or 32 - len(same.lstrip("0")) - len(same.rstrip("0")) >= ENDS + more
    )


def known(addr: bytes, *more, seen: bool = True) -> tuple:
    """(its name or "", whether it was paid, another one that it looks like or None). What has a
    name was compared when it got it. What was only paid can be a thief's: so two that are alike
    speak against each other, until one has a name. (What only lies here says nothing against
    somebody who was paid: else whoever puts a file there stops the payments to them.)"""
    names, used = load()
    name = next((n for n, a in names.items() if a == addr), "")
    if name:
        return name, addr in used, None
    ends, hoped = _ends(show_address(addr)), _hoped()
    sure = [(a, _ends(show_address(a))) for a in (*names.values(), *more)] + [
        *used.items(),
        *hoped.items(),
    ]
    was_paid = addr in used or addr in hoped
    # (each by its own number: many must not make the rest less strict)
    lying = [list(part.items()) for part in _seen.values()] if seen and not was_paid else []
    return (
        "",
        was_paid,
        next(
            (
                a
                for others in (sure, *lying)
                for a, theirs in others
                if alike(theirs, ends, (len(others) > MANY) + (len(others) > MANY_MORE))
                and a != addr
            ),
            None,
        ),
    )


def of(name: str) -> bytes:
    """The address of `@name`."""
    names, _ = load()
    if name.lower() not in names:
        raise ValueError(
            f"nobody is called @{wallet.safe(name)} here ('names' lists them, 'name-add' adds one)"
        )
    return names[name.lower()]


def _called(addr: bytes) -> str:
    names, used = load()
    name = next((n for n, a in names.items() if a == addr), "")
    return (
        f"@{name}"
        if name
        else (
            "one that you have paid or used"
            if addr in used or addr in _hoped()
            else next(
                (
                    f"one in the record {wallet.safe(path)}"
                    for path, part in _seen.items()
                    if addr in part
                ),
                "another one here",
            )
        )
    )


def who(addr: bytes, *more) -> str:
    """An address as it is shown: with its name behind it, or with a word if it looks like one that
    is known (or like one of `more`)."""
    text = show_address(addr)
    try:
        name, _, other = known(addr, *more)
    except Damaged as stop:
        warn(stop)
        return text
    return text + (
        f" (@{name})"
        if name
        else f" (BEWARE: it looks like {_called(other)}, and is another)" if other else ""
    )


def about(addr: bytes, other: bytes) -> str:
    return (
        f"this address looks like {_called(other)}, and is another. Thieves make such addresses, "
        "and send a little coin from them, to be copied by mistake:\n"
        f"  this one  {show_address(addr)}\n"
        f"  other is  {show_address(other)}\n"
        "One of the two may be a thief's. Ask the person themselves for all of their address, and "
        "do not take it out of a history. Then give the right one a name (--compared name-add "
        "NAME ADDRESS), and it is not asked about again."
    )


def warn(stop, before: str = "") -> None:
    """Once for each."""
    if str(stop) not in _told:
        _told.add(str(stop))
        print(f"WARNING: {before}{stop}", file=sys.stderr, flush=True)


def compare(addresses, compared: bool) -> list:
    """The user is about to pay these, or to rely on them. Stop if one may be another than they
    think. Returns those that are new."""
    new = []
    for addr in dict.fromkeys(addresses):
        name, used, other = known(addr)
        if other and not compared:
            raise Stop(f"STOPPED: {about(addr, other)} Nothing was done")
        if not name and not used:
            new.append(addr)
    return new


def look(keyfile: str = None) -> None:
    """Read whom the payments went to in the records that lie here: this key's, the shared
    accounts', those in folders where a key was used before, and those where the user is (the first
    command may be 'name-add'). They can only make an address doubtful: see `_seen`. Whom the user
    paid is learned from the wallet alone, when it has a payment in hand: see `paid`."""
    here, folders = [os.path.dirname(os.path.realpath(keyfile))] if keyfile else [], []
    with contextlib.suppress(Damaged):
        load()
        folders = _last[2]
    records = [os.path.realpath(keyfile) + ".sent"] if keyfile else []
    records += wallet.records_in(wallet._home(), "shared-") + [
        path for folder in [*here, *reversed(folders)] for path in wallet.records_in(folder)
    ]
    with contextlib.suppress(OSError):
        # (the last, so that whatever lies there crowds nothing out)
        records += wallet.records_in(os.path.realpath(os.getcwd()))
    _seen.clear()
    records = [path for path in dict.fromkeys(records) if os.path.isfile(path)]
    for path in records[:MOST_FILES]:
        with contextlib.suppress(OSError):
            if os.path.getsize(path) > MOST_SEEN:
                warn(
                    f"{wallet.safe(path)} is too large to be compared with, so an address that "
                    "looks like one in it is not noticed. Give those whom you pay names, with "
                    "'name-add'"
                )
                continue
        _seen[path] = {a: _ends(show_address(a)) for a in wallet.named_in(path, MOST_SEEN)}
    if len(records) > MOST_FILES:
        warn(
            f"there are {len(records)} records of payments here, and {len(records) - MOST_FILES} "
            "of them were not compared with"
        )
    learn([], here)


def paid(
    account: bytes, done: dict, hoped: dict, proven, certain=lambda tx: False, wait: float = 0
) -> None:
    """From the wallet, when it has the payments of an account in hand: {address: the payment} for
    what was mined, and for what may be. `proven` says of a payment whether that account signed it,
    and is asked only where that would change something; not of what is `certain`. None in place of
    a payment: nothing proves it, so it leaves known what is, and teaches nothing. (After a few
    wrong ones it is asked no more. What this wallet sends is certain while it is on its way, so it
    is known all the same.)"""
    with contextlib.suppress(Damaged):
        load()
    before, still = _last[1][1], _last[3].get(account, {})
    checked = {}

    def sure(tx) -> bool:
        if tx is None or certain(tx):
            return tx is not None
        if id(tx) not in checked:
            checked[id(tx)] = _wrong.get(account, 0) < MOST_WRONG and proven(tx)
            _wrong[account] = _wrong.get(account, 0) + (not checked[id(tx)])
        return checked[id(tx)]

    learn(
        [a for a, tx in done.items() if a in before or a in still or sure(tx)],
        hoped={account: [a for a, tx in hoped.items() if a in still or sure(tx)]},
        wait=wait,
    )


def learn(addresses, folders=(), hoped=None, **how) -> None:
    """These were paid, or used, and payments to the `hoped` {account: addresses} are on their way.
    Never stops anything: what cannot be kept is not kept. (With `wait=0` it holds nothing up
    either: if another window is writing there, the next time will do.)"""
    try:
        _, used = load()
        late = list(used)[-MOST_USED // 2 :]
        if (
            set(addresses) <= set(late)
            and set(folders) <= set(_last[2])
            and all(set(to) == set(_last[3].get(a, ())) for a, to in (hoped or {}).items())
        ):
            return
        with _alone(**how):
            names, used = load()
            new = dict.fromkeys(addresses)
            _save(names, [a for a in used if a not in new] + list(new), folders, hoped)
    except Damaged as stop:
        warn(stop)
    except networks.Busy:
        if how.get("wait") != 0:
            warn(
                "another window is writing down whom you paid, so whom you name here is not "
                "remembered this time"
            )
    except Stop as stop:
        warn(stop, "whom you paid is not remembered. ")


def add(name: str, addr: bytes, compared: bool) -> None:
    name = name.lower().removeprefix("@")
    if not NAME.fullmatch(name):
        raise Stop(
            "error: a name is made of up to 32 letters from a to z, digits, - and _. Nothing was "
            "kept"
        )
    with _alone():
        names, used = load()
        already, _, other = known(addr)
        # (before all else: a name is corrected just when somebody was fooled)
        if other and not compared:
            raise Stop(f"STOPPED: {about(addr, other)} Nothing was kept")
        if names.get(name, addr) != addr:
            raise Stop(
                f"error: @{name} is {show_address(names[name])} already. To change that: "
                f"name-forget {name}. Nothing was changed"
            )
        if already and already != name:
            raise Stop(f"error: that address is called @{already} already. Nothing was changed")
        if len(names) >= MOST_NAMES:
            raise Stop("error: there are too many names already. Nothing was kept")
        _save({**names, name: addr}, used)


def forget(name: str) -> None:
    """The name only. The address stays known, so that one that looks like it is still noticed."""
    name = name.lower().removeprefix("@")
    with _alone():
        names, used = load()
        if name not in names:
            raise Stop(f"error: nobody is called @{wallet.safe(name)} here. Nothing was changed")
        addr = names.pop(name)
        _save(names, [a for a in used if a != addr] + [addr])
