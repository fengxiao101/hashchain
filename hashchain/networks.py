"""Which network a command speaks of.

A network is its name and five settings, and all of it goes into every
signature. Whoever leaves one out speaks of another network, on which they
have named no notary, no anchor and no node of their own. So a user can keep a
network here once, and from then on its name is enough, or nothing at all.

Two rules, both against slips:

- What is kept and what is typed must agree. Where they do not, nothing is done:
  to guess which of the two was meant could be a payment on the wrong chain.
- Where the user did not name the network, the command says which one it is.
"""

import contextlib
import fcntl
import json
import os
import time

from . import effort, files, wallet
from .chain import LATEST_EDITION, Params
from .wallet import Stop, safe

NAME, MOST = "networks.json", 1 << 20
DEFAULT = "hashchain-dev"
LOCK_WAIT = 10.0  # seconds


class Busy(Stop):
    """Another window is writing there."""


MEMORY = 2  # MB for one try at a block, unless the network says another
OPTIONS = ("bits", "spacing", "memory", "rules", "aggregate")
MIN_NEW_ACCOUNT = 1000  # on the command line's networks, a new account must receive this much
ENTRY_COST = 10_000  # and each new account, token, token balance or escrow burns this much
MAX_NEW = 4  # one payment may open so many
GENESIS_TIME = 1_798_243_200  # 26 December 2026, 00:00 UTC: no block may be dated before it


def cli_params(
    network: str,
    bits: int,
    spacing: int,
    aggregate: bool = False,
    memory: int = 0,
    rules: int = LATEST_EDITION,
) -> Params:
    extra = {"aggregation": True, "max_txs": 512} if aggregate else {}
    # The reward halves every four years, whatever the spacing. (The plain
    # default, a number of blocks taken from a chain with ten-minute blocks,
    # would halve it every 24 days here and end it within two years.)
    if bits is None:  # a try that needs memory takes milliseconds
        bits = 12 if memory else 20
    return Params(
        name=network,
        difficulty_bits=bits,
        block_seconds=spacing,
        memory_mb=memory,
        halving_interval=max(1, 4 * 31_557_600 // spacing),
        min_new_account=MIN_NEW_ACCOUNT,
        entry_cost=ENTRY_COST,
        max_new=MAX_NEW,
        genesis_time=GENESIS_TIME,
        rules=rules,
        **extra,
    )


def fill(said: dict) -> dict:
    """All five, with what goes for whoever says nothing."""
    full = {"spacing": 10, "memory": MEMORY, "rules": LATEST_EDITION, "aggregate": False, **said}
    # (a try that needs memory takes milliseconds)
    return {"bits": 12 if full["memory"] else 20, **full}


def params(name: str, whole: dict) -> Params:
    """Raises ValueError if there can be no such network."""
    if whole["memory"] not in effort.SIZES or not name:
        raise ValueError("no such network")
    made = cli_params(
        name, *(whole[key] for key in ("bits", "spacing", "aggregate", "memory", "rules"))
    )
    made.chain_id  # (a name that cannot be written has none)
    return made


def number(name: str, whole: dict) -> str:
    """What two people compare, beside the name."""
    return params(name, whole).chain_id.hex()[:16]


def plain(name: str) -> bool:
    """Whether a name can be shown and typed as it is. (Another one could move the cursor, and wipe
    away the number that is to be compared.)"""
    return (
        0 < len(name) <= 200
        and all(" " <= c <= "~" for c in name)
        and name[0] not in "- "
        and name[-1] != " "
    )


def _sound(name: str, settings: dict) -> dict:
    whole = {key: settings[key] for key in OPTIONS}
    if (
        not all(type(whole[key]) is int for key in OPTIONS[:4])
        or type(whole["aggregate"]) is not bool
    ):
        raise ValueError("no such network")
    params(name, whole)
    if not plain(name):
        raise ValueError("no name to be kept")
    return whole


def load() -> tuple:
    """(the name that is used, {name: settings}). Raises Stop if they cannot be read:
    to go on as if there were none would be to speak of another network."""
    path = os.path.join(wallet._home(), NAME)
    if not os.path.lexists(wallet._home()):
        return None, {}
    if not os.path.isdir(wallet._home()):
        raise Stop(
            f"error: {wallet._home()} is no folder (or a link that leads nowhere), so it is not "
            "known which network you mean. Nothing was done"
        )
    try:
        stored = json.loads(files.read(os.path.join(wallet.home(), NAME), MOST))
        kept = {name: _sound(name, settings) for name, settings in stored["networks"].items()}
        used = stored["used"]
        if used is not None and used not in kept:
            raise ValueError("that one is not here")
        return used, kept
    except FileNotFoundError:
        return None, {}
    except (
        OSError,
        ValueError,
        AttributeError,
        TypeError,
        KeyError,
        RecursionError,
        OverflowError,
    ):
        raise Stop(
            f"error: {path} cannot be read (or a later release wrote it), so it is not known which "
            "network you mean. Nothing was done. If it is damaged, delete it and say "
            "'network-use' again, with --network and the settings"
        ) from None


@contextlib.contextmanager
def changing(name: str = NAME, what: str = "the networks that are kept", wait: float = LOCK_WAIT):
    """(used, kept) for whoever changes them, one at a time; then `save`. (Or another file of the
    wallet's own, by its name.)"""
    try:
        lock = files.open_ordinary(
            os.path.join(wallet.home(), name + ".lock"), os.O_WRONLY | os.O_CREAT
        )
    except OSError as error:
        raise Stop(
            f"error: cannot write in {wallet._home()} ({error.strerror}). Nothing was changed"
        ) from None
    try:
        end = time.monotonic() + wait
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.monotonic() > end:
                    raise Busy(
                        f"error: another window is changing {what}, and has not finished. Nothing "
                        "was changed"
                    ) from None
                time.sleep(0.05)
        yield load() if name == NAME else None
    finally:
        os.close(lock)


def save(used: str, kept: dict) -> None:
    try:
        kept = {name: _sound(name, settings) for name, settings in kept.items()}
        size = len(json.dumps(kept))
    except ValueError:
        raise Stop(
            "error: there can be no network with this name and these settings. Nothing was kept"
        ) from None
    if size > MOST // 2:
        raise Stop("error: too much is kept already ('networks' shows it). Nothing was kept")
    path = os.path.join(wallet.home(), NAME)
    try:
        files.replace(path, json.dumps({"used": used, "networks": kept}).encode())
    except OSError as error:
        raise Stop(f"error: cannot write {path} ({error.strerror}). Nothing was changed") from None


def words(settings: dict) -> str:
    """The settings as they are typed."""
    return " ".join(f"--{key} {settings[key]}" for key in OPTIONS[:4]) + (
        " --aggregate" if settings["aggregate"] else ""
    )


def _names(kept: dict) -> str:
    return ", ".join(f"'{safe(known)}'" for known in list(kept)[:10]) + (
        ", ..." if len(kept) > 10 else ""
    )


def settle(name: str, said: dict, before: str = "", who: str = "you typed") -> tuple:
    """(name, settings, what the user should hear). `said`: the settings that they typed;
    `before`: what the options begin with, "their-" for the other network of a swap."""
    used, kept = load()
    note = ""
    if name == "":
        raise Stop(f"error: --{before}network was given no name. Nothing was done")
    if name is None and used is not None:
        name = used
        note = f"(network: '{safe(name)}', the one you use here)"
    if name is None and kept:
        raise Stop(
            f"error: which network? You keep {_names(kept)}, and none of them is the one in use. "
            "Name it with --network, or say once: --network NAME network-use. (Where none is "
            f"kept, commands without a name speak of '{DEFAULT}'.) Nothing was done"
        )
    if name in kept:
        whole = kept[name]
        other = [
            f"--{before}{key}" + ("" if key == "aggregate" else f" {value}")
            for key, value in said.items()
            if whole[key] != value
        ]
        if other:
            raise Stop(
                f"error: the network '{safe(name)}' is kept here with {words(whole)}, and {who} "
                f"{' '.join(other)}. That would be another network. Nothing was done. "
                + (
                    "Leave the settings out, or if what is kept is wrong, say 'network-forget' "
                    "first"
                    if who == "you typed"
                    else "Ask whoever wrote it"
                )
            )
        return name, whole, note
    if name is not None and kept:
        note = (
            f"NOTE: no network '{safe(name)}' is kept here. Is the name right? Kept: {_names(kept)}"
        )
    return name or DEFAULT, fill(said), note
