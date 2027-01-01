"""What the user told this wallet, in a folder of its own: notaries, anchors,
nodes of theirs, and what these prove themselves with. What is there is
believed, so nobody else may write in it."""

import json
import os
import re
import stat
import sys

from .. import files, net
from ..chain import Params
from ..encoding import HASH_LEN
from ..notary import Notaries
from .words import Stop, safe, same_url


def _home() -> str:
    return os.environ.get("HASHCHAIN_HOME") or os.path.join(os.path.expanduser("~"), ".hashchain")


found_open = ""  # what `home` found and mended, if so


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
            found_open = (
                f"other users of this machine could write in {path}, and what is there is "
                "believed. It is closed to them now"
            )
            print(
                f"WARNING: {found_open}. If there are others, look at what is kept: 'check', "
                "'networks', and your nodes, notaries and anchor",
                file=sys.stderr,
            )
    return path


def _named(name: str, what: str, option: str, read) -> dict:
    """What the user named once, for each network. If that cannot be read
    they must know, or they would go on as if it still held."""
    if not os.path.lexists(_home()):  # (a node needs none, and may have no place to make one)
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
        raise Stop(
            f"error: {path} cannot be read, and with it {what} that you named with {option}. "
            f"Delete it, and say {option} again"
        ) from None


# the record of a shared account, in the wallet's own folder
SHARED = re.compile("shared-[0-9a-f]{64}[.]sent")
TOLD = "told"  # who changes the notaries or the anchors has this lock


def _name(name: str, read_all, params: Params, value) -> None:
    """Raises OSError or Stop if it cannot be kept: who relies on it must know."""
    from .. import networks  # (which needs this module)

    with networks.changing(TOLD, "what you named for a network"):
        stored = {k: v for k, v in read_all().items() if k != params.chain_id.hex()}
        if value:
            stored[params.chain_id.hex()] = value
        files.replace(os.path.join(home(), name), json.dumps(stored).encode())


def _read_notaries(kept: dict) -> tuple:
    who = tuple(sorted(bytes.fromhex(a) for a in kept["who"]))
    if len(set(who)) != len(who) or not all(len(a) == HASH_LEN for a in who):
        raise ValueError("not a list of notaries")
    Notaries(bytes(HASH_LEN), who, kept["needed"])  # raises ValueError if that is no set of them
    return who, kept["needed"]


def _all_notaries() -> dict:
    return _named("notaries.json", "the people", "--notary", _read_notaries)


def notaries_of(params: Params):
    """(addresses, how many are needed) of those the user goes by, or None."""
    kept = _all_notaries().get(params.chain_id.hex())
    return None if kept is None else _read_notaries(kept)


def remember_notaries(params: Params, notaries) -> None:
    """From now on every command goes by them. None: by nobody."""
    _name(
        "notaries.json",
        _all_notaries,
        params,
        notaries and {"who": [a.hex() for a in sorted(notaries[0])], "needed": notaries[1]},
    )


def _anchors() -> dict:
    return _named("anchors.json", "the block", "--anchor", read_anchor)


def read_anchor(text: str) -> tuple:
    """(height, hash) from HEIGHT:HASH, or ValueError."""
    found = (
        re.fullmatch(r"([1-9][0-9]{0,17}):([0-9a-fA-F]{64})", text, re.ASCII)
        if isinstance(text, str)
        else None
    )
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
    """For all networks. If it is damaged the user must know: to name one of them anew would lose
    the others."""
    return _named(
        "own-nodes.json",
        "the nodes of yours",
        "--trust-node",
        lambda urls: [net.name_of(u) for u in urls],
    )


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
        return  # (said every time; a full disk must not matter then)
    stored[params.chain_id.hex()] = known + [u for u in urls if u not in known]
    try:
        files.replace(path, json.dumps(stored).encode())
    except OSError as error:
        # no reason to hold up a claim
        print(
            f"NOTE: cannot write {path} ({error.strerror}), so your own node is not remembered: "
            "name it again the next time"
        )


def read_secret(path: str) -> bytes:
    """What a node and its owner's wallet share, from its file."""
    try:
        fd = files.open_ordinary(path, os.O_RDONLY)
        with os.fdopen(fd, "rb") as f:
            open_to, raw = stat.S_IMODE(os.fstat(f.fileno()).st_mode) & 0o077, f.read(200)
    except OSError as error:
        raise Stop(f"error: cannot read {path}: {error.strerror}") from None
    if open_to:
        raise Stop(
            f"error: other users of this machine can read or change {path}. Run: chmod 600 {path}"
        )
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
        raise Stop(
            f"error: {path} cannot be read. It holds what your nodes prove themselves with. Remove "
            "it, and name each of them again with --trust-node and --node-secret"
        ) from None


def remember_secrets(urls: list, secret: bytes) -> None:
    """From now on these must prove every answer; with None, no more."""
    known = node_secrets()
    held = {**known, **dict.fromkeys(urls, secret)}
    held = {url: secret for url, secret in held.items() if secret}
    if held != known:
        path = os.path.join(home(), "node-secrets.json")
        try:
            files.replace(
                path, json.dumps({url: secret.hex() for url, secret in held.items()}).encode()
            )
        except OSError as error:
            raise Stop(
                f"error: cannot write {path} ({error.strerror}), so the next command would believe "
                "that node without a proof"
            ) from None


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


def mine_path(ending: str = ".pem") -> str:
    """The key that the wallet keeps itself (`start` makes it), and with ".json" what is known of it
    without its passphrase."""
    return os.path.join(_home(), "mine" + ending)


def kept_of_mine():
    """(address, kind of key, whether its paper was typed back), or None if there is no such key.
    The address is what this file says: whoever opens the key holds the two against each other."""
    path = mine_path(".json")
    if not os.path.lexists(path):
        return None
    try:
        kept = json.loads(files.read(os.path.join(home(), "mine.json"), 10_000))
        addr, suite, on_paper = bytes.fromhex(kept["address"]), kept["suite"], kept["on_paper"]
        if len(addr) != HASH_LEN or type(suite) is not int or type(on_paper) is not bool:
            raise ValueError
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        raise Stop(
            f"error: {path} cannot be read, so it is not known what the address of your key is. "
            "Delete it, and "
            + (
                "say 'start': it is made again from the key"
                if os.path.lexists(mine_path())
                else "say 'start --from-paper': the file of the key itself is gone too, so the "
                "paper is needed"
            )
        ) from None
    return addr, suite, on_paper


def keep_mine(addr: bytes, suite: int, on_paper: bool) -> None:
    files.replace(
        os.path.join(home(), "mine.json"),
        json.dumps({"address": addr.hex(), "suite": suite, "on_paper": on_paper}).encode(),
    )
