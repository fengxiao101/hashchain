"""What the user told this wallet, in one file, for the day when this machine is gone.

The sheet of a key brings back the coin. It does not bring back which network
that is on, whose word makes a block final there, the block that the user holds
every chain against, whom they gave a name, and whom they paid. Without these a
wallet still works, and protects less, and nobody would notice.

Whoever could change such a file could name notaries of their own. So it is
signed with a key of the user's, and only believed by whoever has that key.
It may be an old one, from before the notaries were replaced: so it is shown
with its date before anything is taken from it. What is here already stays: if
the two differ, nothing is taken.

Not in it, on purpose: keys, what a node and its owner share, which nodes are
the user's own (at the same address on another machine somebody else may
answer), and the records of payments: these change with each one.
"""

import json
import os
import re
import shlex
import time

from . import files, networks, people, release, sig, wallet
from .chain import address
from .encoding import H
from .wallet import Stop, parse_address, safe, show_address

FORM, MOST = 1, 8 << 20
# in the wallet's own folder: when the last copy was made, and a hash of what the user had told the
# wallet then
NOTED = "copied.json"
CHAIN = re.compile("[0-9a-f]{64}")
# so many of the newest addresses that were paid here are compared with those in a copy
LOOKED_AT = 500


def _message(text: str) -> bytes:
    # (a payment that is signed begins otherwise, and is longer)
    return H(b"kept-copy", text.encode())


def here() -> dict:
    """All of it, as it is kept now. Stop if any of it cannot be read: a copy that lacks something
    would be missed too late."""
    used, kept = networks.load()
    names, paid = people.load()
    # (a payment on its way is one: whoever copied that address may have been fooled just now)
    paid = {**paid, **people._hoped()}
    by, number, listed = release.seen()
    return {
        "used": used,
        "networks": kept,
        "notaries": wallet._all_notaries(),
        "anchors": wallet._anchors(),
        "names": {name: show_address(a) for name, a in names.items()},
        "paid": [show_address(a) for a in paid],
        "release": {"by": by, "number": number, "list": listed} if by else None,
    }


def _told(held: dict) -> bytes:
    """A hash of what the user said themselves, or b"" if that is nothing. (Whom they paid is left
    out: that changes with every payment, and a reminder that always comes is not read.)"""
    names = {
        name: a if isinstance(a, str) else show_address(a) for name, a in held["names"].items()
    }
    told = [
        held["used"],
        held["networks"],
        held["notaries"],
        held["anchors"],
        names,
        held["release"] and held["release"]["by"],
    ]
    return H(b"kept-told", json.dumps(told, sort_keys=True).encode()) if any(told) else b""


def same_disk(path: str) -> bool:
    """Whether a file lies on the disk that the wallet's own folder is on."""
    try:
        return os.stat(path).st_dev == os.stat(wallet._home()).st_dev
    except OSError:
        return False


def _note(held: dict, made: int, path: str = "") -> None:
    try:
        files.replace(
            os.path.join(wallet.home(), NOTED),
            json.dumps(
                {"made": made, "told": _told(held).hex(), "here": bool(path) and same_disk(path)}
            ).encode(),
        )
    except OSError:  # (then 'check' reminds the user once too often)
        pass


def last() -> tuple:
    """(whether the user told this wallet anything, when the last copy was made or None, whether it
    holds all that is kept now, whether it was written to this same disk, whether a network's
    notaries are in it and not its name)."""
    held = here()
    now = _told(held)
    try:
        noted = json.loads(files.read(os.path.join(wallet._home(), NOTED), 10_000))
        made, then, beside = noted["made"], bytes.fromhex(noted["told"]), noted.get("here") is True
        time.localtime(made)
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        OverflowError,
        RecursionError,
    ):
        made, then, beside = None, b"", False
    return bool(now), made, bool(now) and now == then, beside, bool(nameless(held))


def make(path: str, keyfile: str, passphrase: str = None) -> dict:
    """Write it, signed. Never over another file."""
    if os.path.lexists(path):
        raise Stop(f"error: there is something at {safe(path)} already. Nothing was written")
    suite_id, _ = sig.public_key(keyfile, passphrase)
    if suite_id == sig.LEAN_SUITE:
        raise Stop(
            "error: an experimental key may sign only so often. Use another one for this. Nothing "
            "was written"
        )
    held, made = here(), int(time.time())  # (the date is for people)
    text = json.dumps({"form": FORM, "made": made, **held}, sort_keys=True)
    data = json.dumps(
        {"kept": text, "sig": sig.sign(keyfile, _message(text), passphrase).hex()}
    ).encode()
    try:
        # (tried now, not on the day when it is needed)
        _read(data, *sig.public_key(keyfile, passphrase))
        files.create(path, data)
    except (ValueError, OSError) as error:
        raise Stop(f"error: cannot write {safe(path)} ({safe(str(error))})") from None
    _note(held, made, path)
    return held


def _read(data: bytes, suite_id: int, public: bytes) -> dict:
    """What is in it, each part read as strictly as from the wallet's own folder. ValueError if it
    is no such file, PermissionError if another key signed it."""
    try:
        if len(data) > MOST:
            raise ValueError("too large")
        outer = json.loads(data)
        text, signature = outer["kept"], bytes.fromhex(outer["sig"])
        if not isinstance(text, str):
            raise ValueError
        if not sig.verify(suite_id, public, _message(text), signature):
            raise PermissionError("another key")
        found = json.loads(text)
        if (
            found["form"] != FORM
            or type(found["made"]) is not int
            or not 0 <= found["made"] < 1 << 40
        ):
            raise ValueError("made by a later release")
        kept = {
            name: networks._sound(name, settings) for name, settings in found["networks"].items()
        }
        if found["used"] is not None and found["used"] not in kept:
            raise ValueError
        for part, read in (("notaries", wallet._read_notaries), ("anchors", wallet.read_anchor)):
            if not all(CHAIN.fullmatch(chain) for chain in found[part]):
                raise ValueError
            for value in found[part].values():
                read(value)
        names = {name: parse_address(text) for name, text in found["names"].items()}
        if not all(map(people.NAME.fullmatch, names)) or len(set(names.values())) != len(names):
            raise ValueError
        last = found["release"]
        if last is not None:
            release.parse_key(last["by"])
            if (
                type(last["number"]) is not int
                or last["number"] < 1
                or not re.fullmatch("[0-9a-f]{64}", last["list"])
            ):
                raise ValueError
        return {
            **found,
            "networks": kept,
            "names": names,
            "paid": [parse_address(text) for text in found["paid"]],
        }
    except PermissionError:
        raise
    except (
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        RecursionError,
        OverflowError,
    ) as error:
        raise ValueError(str(error) or "not such a file") from None


def read(path: str, keyfile: str, passphrase: str = None) -> dict:
    suite_id, public = sig.public_key(keyfile, passphrase)
    try:
        return _read(files.read(path, MOST + 1), suite_id, public)
    except PermissionError as error:
        if error.errno is not None:  # (the system's: the file may not be read)
            raise Stop(
                f"error: cannot read {safe(path)} ({error.strerror}). Nothing was changed"
            ) from None
        raise Stop(
            f"NOT YOURS: {safe(path)} was not signed with this key "
            f"({show_address(address(suite_id, public))}), or it was changed since. If you made it "
            "with another key of yours, name that one. Nothing was changed"
        ) from None
    except (OSError, ValueError) as error:
        raise Stop(
            f"error: {safe(path)} cannot be read as a copy made by 'keep-copy' "
            f"({safe(str(error))}). Nothing was changed"
        ) from None


def _short(name: str) -> str:
    return f"'{name}'" if len(name) <= 60 else f"'{name[:40]}...{name[-17:]}'"


def _called(kept: dict) -> dict:
    """{number of a network: its name}, for those kept, and the one that is meant where none is."""
    return {
        networks.params(name, whole).chain_id.hex(): name
        for name, whole in {networks.DEFAULT: networks.fill({}), **kept}.items()
    }


def nameless(held: dict) -> list:
    """Numbers of networks that notaries or an anchor are kept for, and whose name and settings are
    not: with the number alone nobody gets there."""
    return sorted({*held["notaries"], *held["anchors"]} - {*_called(held["networks"])})


def shared_records() -> list:
    """What the shared accounts paid lies in the wallet's own folder, and not beside a key."""
    try:
        return sorted(
            os.path.join(wallet._home(), name)
            for name in os.listdir(wallet._home())
            if wallet.SHARED.fullmatch(name)
        )
    except OSError:
        return []


def lines(found: dict) -> list:
    """What the user is to look at before it is taken."""
    called = {
        chain: _short(name)
        for chain, name in _called({**networks.load()[1], **found["networks"]}).items()
    }
    out = [
        f"network   {_short(name)} {networks.words(whole)}, number {networks.number(name, whole)}"
        + ("  (in use there)" if name == found["used"] else "")
        for name, whole in sorted(found["networks"].items())
    ]
    for chain, value in sorted(found["notaries"].items()):
        who, needed = wallet._read_notaries(value)
        out.append(
            f"notaries  of {called.get(chain, chain[:16])}: {needed} of these {len(who)} are needed"
        )
        out += [f"          {show_address(a)}" for a in who]
    out += [
        f"anchor    of {called.get(chain, chain[:16])}: {value}"
        for chain, value in sorted(found["anchors"].items())
    ]
    out += [f"name      @{name}  {show_address(a)}" for name, a in sorted(found["names"].items())]
    out.append(f"          and {len(found['paid'])} addresses that you paid or used")
    if found["release"]:
        out.append(
            f"releases  you go by those of {found['release']['by']}; the newest checked was "
            f"{found['release']['number']}"
        )
    return out


def _differences(found: dict, now: dict) -> list:
    both, names = {**now["networks"], **found["networks"]}, {
        name: parse_address(text) for name, text in now["names"].items()
    }
    called = _called(both)

    def instead(chain, option):
        name = called.get(chain)
        if name is None:
            return (
                f"the network with the number {chain[:16]}. To give up what is here, name it with "
                f"--network and its settings, and {option} check"
            )
        whole = networks.words(both.get(name) or networks.fill({}))
        return (
            f"{_short(name)}. If the copy is right, give up what is here first:\n"
            f"    python3 -m hashchain --network {shlex.quote(name)} {whole} {option} check"
        )

    out = [
        f"the settings of the network {_short(name)}"
        for name, whole in found["networks"].items()
        if now["networks"].get(name, whole) != whole
    ]
    for part, read_, option in (
        ("notaries", wallet._read_notaries, "--notary none --anchor none"),
        ("anchors", wallet.read_anchor, "--anchor none"),
    ):
        # (two anchors of different heights too: only a chain can tell whether they lie on the same
        # one, and a thief may have named one)
        out += [
            f"the {part} of {instead(chain, option)}"
            for chain, value in found[part].items()
            if chain in now[part] and read_(now[part][chain]) != read_(value)
        ]
    out += [
        f"who is called @{name}" for name, a in found["names"].items() if names.get(name, a) != a
    ]
    out += [
        f"the name of {show_address(a)}: @{name} there, @{mine} here"
        for name, a in found["names"].items()
        for mine, b in names.items()
        if a == b and mine != name
    ]
    last, mine = found["release"], now["release"]
    if (
        last
        and mine
        and (
            last["by"] != mine["by"]
            or last["number"] == mine["number"]
            and last["list"] != mine["list"]
        )
    ):
        out.append("whose releases you go by, or what the newest one is")
    return out


def _lookalikes(mine, theirs) -> list:
    """[(one of mine, the one of theirs that it looks like)], where the two are not the same."""
    ends = {a: people._ends(show_address(a)) for a in theirs}
    more = (len(ends) > people.MANY) + (len(ends) > people.MANY_MORE)
    return [
        (a, b)
        for a, e in ((a, people._ends(show_address(a))) for a in mine if a not in ends)
        for b in [next((b for b, f in ends.items() if people.alike(e, f, more)), None)]
        if b
    ]


def take(found: dict, compared: bool = False) -> list:
    """Add it to what is here. Stop, with nothing changed, if the two differ. Returns [(address,
    another)]: what was paid here, also just now, or has a name here (if the user `compared` them),
    and looks like one in the copy. On a new machine nobody could warn of it."""
    called = people.load()[0]
    theirs = {
        **{a: "one that you paid or used" for a in found["paid"]},
        **{a: f"@{name}" for name, a in found["names"].items()},
    }
    # (a name silences every later doubt. Before the locks: with many it takes seconds)
    doubtful = _lookalikes(called.values(), theirs)
    if doubtful and not compared:
        name = {a: name for name, a in called.items()}
        raise Stop(
            "STOPPED: these have a name here, look like others in the copy, and are not the same. "
            "When they got that name, there was nothing here to compare them with:\n"
            + "\n".join(
                f"  @{name[a]} here {show_address(a)}\n"
                f"    looks like {show_address(b)}, {theirs[b]} in the copy"
                for a, b in doubtful
            )
            + "\nOne of each two may be a thief's. Ask the person themselves for all of their "
            "address. If the one here is false: name-forget "
            "NAME. If all are right: --compared before 'take-copy'. Nothing was taken"
        )
    with (
        networks.changing(),
        networks.changing(wallet.TOLD, "what you named for a network"),
        networks.changing(release.SEEN, "which releases were checked"),
        people._alone(),
    ):
        now = here()
        wrong = _differences(found, now)
        if wrong:
            raise Stop(
                "STOPPED: this copy and what is kept here do not agree about:\n  "
                + "\n  ".join(wrong)  # (all of it was read by strict patterns)
                + "\nIt is not known which of the two is right, so nothing was taken"
            )
        names, used = people.load()
        if names != called:
            raise Stop(
                "error: another window changed the names just now. Nothing was taken. Say the "
                "same again"
            )
        names = {**called, **found["names"]}
        if len(names) > people.MOST_NAMES:
            raise Stop("error: there would be too many names. Nothing was taken")
        mine = [parse_address(text) for text in now["paid"]]
        last = max(
            (r for r in (found["release"], now["release"]) if r),
            key=lambda r: r["number"],
            default=None,
        )
        # What protects comes first and the networks last: if this is cut short, no network is in
        # use here whose notaries are missing. Then the same command does the rest.
        try:
            for name, part in (("notaries.json", "notaries"), ("anchors.json", "anchors")):
                if found[part]:
                    files.replace(
                        os.path.join(wallet.home(), name),
                        json.dumps({**found[part], **now[part]}).encode(),
                    )
            if last:
                files.replace(os.path.join(wallet.home(), release.SEEN), json.dumps(last).encode())
            people._save(
                names, dict.fromkeys([*(a for a in found["paid"] if a not in used), *used])
            )
            networks.save(now["used"] or found["used"], {**found["networks"], **now["networks"]})
        except (OSError, Stop) as error:
            raise Stop(
                f"error: not all of it could be kept ({safe(str(error))}). Mend that and say the "
                "same again"
            ) from None
        if _told(here()) == _told(found):
            _note(found, found["made"])
    return doubtful + _lookalikes(
        [a for a in mine if a not in called.values()][-LOOKED_AT:], theirs
    )
