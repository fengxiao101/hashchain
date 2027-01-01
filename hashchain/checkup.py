"""What of all the protections is in place here, and what is not.

No payment is sent, no passphrase asked for, and nothing of the user's
changed. Each finding is (grade, what was seen, what to do about it). A check
that says "good" is believed, so each one says no more than was looked at,
goes by the same limits as the wallet, and the command ends with what no
program can see.
"""

import base64
import contextlib
import grp
import json
import os
import pwd
import stat
import subprocess
import tempfile
import time

from . import files, keep, line, net, networks, notary, sig, wallet
from .chain import address
from .light import decode_header
from .notary import MOST_FILE
from .wallet import Record, Stop, safe, told

GOOD, LOOK, BAD = "good", "LOOK", "BAD"
CLOUDS = (
    "dropbox",
    "onedrive",
    "google drive",
    "googledrive",
    "icloud",
    "cloudstorage",
    "mobile documents",
    "creative cloud",
)
MOVE = (
    "Stop whatever uses the key, then move ALL files whose names begin with that of the key "
    "(.sent, .notary, ...): without them it is not known what it paid and signed"
)
FORK_DEPTH = 6  # two honest nodes may differ about so many of the newest blocks
UNSEEN = (
    "What no program can see: whether the sheet from 'backup' exists and is readable (try it: "
    "'restore' it to another file, compare the 'address', and delete that file), whether a copy "
    "from 'keep-copy' lies on another disk, whether somebody else has a copy of a key, whether "
    "Desktop and Documents are copied to iCloud (on a Mac: System Settings), and whether this "
    "machine itself is clean."
)


def _short(path: str) -> str:
    return safe(path if len(path) <= 180 else "..." + path[-170:])


def openssl():
    """That signatures are made and checked: a false one must fail."""
    try:
        with tempfile.TemporaryDirectory() as folder:
            key = os.path.join(folder, "key.pem")
            sig.generate_key(key)
            suite, public = sig.public_key(key)
            made = sig.sign(key, b"a check")
            right = sig.verify(suite, public, b"a check", made)
            wrong = sig.verify(suite, public, b"a chock", made) or sig.verify(
                suite, public, b"a check", made[:-1] + bytes([made[-1] ^ 1])
            )
        if not right or wrong:
            yield (
                BAD,
                "OpenSSL does not tell a true signature from a false one",
                "do not use this machine for coin. Install OpenSSL again",
            )
            return
        yield (
            GOOD,
            f"{safe(sig.openssl_version(sig.openssl()))} signs, and tells a true signature from a "
            "false one",
            "",
        )
    except (sig.SignatureError, OSError, subprocess.SubprocessError) as error:
        yield (
            BAD,
            f"signatures do not work here: {safe(str(error))}",
            "see 'Requirements' in the guide",
        )
        return
    if not line.available():
        yield (
            LOOK,
            "OpenSSL's library is not beside its program, so this machine cannot close a line",
            "ask only a node on this machine",
        )


def _whole(path: str) -> bool:
    """Whether a locked key file is all there. (Not whether it opens: for that its passphrase is
    needed.)"""
    with open(path, "rb") as f:
        lines = f.read(64 * 1024).split()
    text = b" ".join(lines)
    begin, end = sig.ENCRYPTED_HEADER, sig.ENCRYPTED_HEADER.replace(b"BEGIN", b"END")
    if not text.startswith(begin) or not text.endswith(end):
        return False
    try:
        raw = base64.b64decode(text[len(begin) : -len(end)].replace(b" ", b""), validate=True)
    except ValueError:
        return False
    # One DER sequence, exactly as long as it says.
    if len(raw) < 100 or raw[0] != 0x30:
        return False
    n = raw[1] & 0x7F if raw[1] & 0x80 else 0
    size = int.from_bytes(raw[2 : 2 + n], "big") if n else raw[1]
    return 2 + n + size == len(raw)


WRITES = {
    "write",
    "append",
    "add_file",
    "add_subdirectory",
    "delete",
    "delete_child",
    "writesecurity",
    "chown",
}


def _let_in(path: str, only: set = None) -> bool:
    """Whether an access list lets somebody else in whom the mode does not (`only`: to do one of
    these)."""
    mac = os.uname().sysname == "Darwin"
    done = subprocess.run(
        ["ls", "-led" if mac else "-ld", path],
        capture_output=True,
        text=True,
        errors="replace",
        timeout=10,
    )
    if done.returncode:
        raise OSError("ls says nothing")
    first, *rest = done.stdout.rstrip("\n").split("\n")
    if not mac:
        return only is None and first.split(" ")[0].endswith("+")
    me = f"user:{pwd.getpwuid(os.getuid()).pw_name}"
    for entry in rest:
        who, allowed, may = entry.partition(": ")[2].partition(" allow ")
        if (
            allowed
            and who.replace(" inherited", "") != me
            and (only is None or only & set(may.strip().split(",")))
        ):
            return True
    return False


def _shared(gid: int) -> bool:
    """Whether anybody else is in that group. (On many Linux systems each user has one alone.)"""
    try:
        names = set(grp.getgrgid(gid).gr_mem) | {
            p.pw_name for p in pwd.getpwall() if p.pw_gid == gid
        }
        return bool(names - {"root", pwd.getpwuid(os.getuid()).pw_name})
    except (KeyError, OSError):
        return True


def _who(path: str, name: str):
    """Who else can get at a key, or put another in its place."""
    info = os.stat(path)
    if info.st_uid != os.getuid():
        yield BAD, f"{name} belongs to another user of this machine", "move the coins to a new key"
    listed, lists = False, True
    try:
        listed = _let_in(path)
    except (OSError, subprocess.SubprocessError, KeyError):
        lists = False
        yield LOOK, f"whether an access list lets others at {name} could not be looked at", ""
    if stat.S_IMODE(info.st_mode) & 0o077 or listed:
        yield (
            BAD,
            f"others on this machine can read or change {name}",
            "take that from them (chmod 600; chmod -N for an access list on a Mac), and if "
            "anybody else uses this machine: move the coins to a new key. Where that does "
            "nothing, as on many USB sticks, whoever holds the disk has the key",
        )
    if info.st_nlink > 1:
        yield (
            LOOK,
            f"{name} has {info.st_nlink - 1} other name(s) somewhere on this disk (hard links)",
            "whoever gets at one of them has the key",
        )
    for beside in (".sent", ".notary"):
        if os.path.lexists(path + beside) and stat.S_IMODE(os.stat(path + beside).st_mode) & 0o022:
            yield BAD, f"others on this machine can change {name}{beside}", "chmod 600" + (
                ". The notary then takes it for a copy put back, and signs again once the others "
                "have answered"
                if beside == ".notary"
                else ""
            )
    above, git, cloud = os.path.dirname(path), False, False
    while True:
        there = os.stat(above)
        writes = there.st_mode & 0o002 or there.st_mode & 0o020 and _shared(there.st_gid)
        with contextlib.suppress(OSError, subprocess.SubprocessError, KeyError):
            listed = lists and _let_in(above, WRITES)
        if (
            writes
            and not there.st_mode & stat.S_ISVTX
            or listed
            or there.st_uid not in (0, os.getuid())
        ):
            yield BAD, (
                f"others on this machine can put other files in the place of {name}: they may "
                f"write in {_short(above)}, or it is theirs"
            ), (
                "chmod go-w for that folder (chmod -N for an access list on a Mac), or keep the "
                "key in one of your own"
            )
        if not cloud and any(os.path.basename(above).lower().startswith(c) for c in CLOUDS):
            cloud = True
            yield (
                LOOK,
                f"{name} is in a folder that is copied to a cloud service",
                "if you do not want a copy there: it has one already, so without a passphrase "
                "make a new key elsewhere and pay the coins to it",
            )
        if not git and os.path.lexists(os.path.join(above, ".git")):
            git = True
            yield (
                LOOK,
                f"{name} is in a folder under git ({_short(above)}): one commit too many publishes "
                "it",
                f"{MOVE}. If it was committed already, make a new key and pay the coins to it",
            )
        if above == os.path.dirname(above):
            return
        above = os.path.dirname(above)


def keyfile(path: str):
    """One key file, without its passphrase."""
    name, sender = _short(path), b""
    try:
        if not stat.S_ISREG(os.stat(path).st_mode):
            yield BAD, f"{name} is no file", ""
            return
        real, locked = os.path.realpath(path), sig.is_encrypted(path)
        if locked and not _whole(path):
            yield (
                BAD,
                f"{name} begins like a locked key, and the rest is not one: it was cut or changed",
                "'restore' writes it again from paper",
            )
            return
        if not locked:
            try:
                sender = address(*sig.public_key(path))
            except sig.SignatureError as error:
                if "leanVM" not in str(error):
                    raise
                yield (
                    LOOK,
                    f"{name} was not looked at: it is of the experimental kind",
                    "run this with the project's .venv Python",
                )
    except (OSError, sig.SignatureError) as error:
        yield (
            BAD,
            f"{name} cannot be used as a key: "
            f"{safe(getattr(error, 'strerror', None) or str(error))}",
            "is the name right? If the file is lost, 'restore' writes it again from paper",
        )
        return
    if locked:
        yield (
            GOOD,
            f"{name} looks complete, and is locked with a passphrase (whether it opens was not "
            "tried: 'address' tries it)",
            "",
        )
    else:
        yield (
            LOOK,
            f"{name} has no passphrase: whoever copies the file has its coins",
            "make a new key without --no-passphrase, and pay the coins to it",
        )
    yield from _guarded(f"who can get at {name}", _who(real, name))
    try:
        base = wallet.record_base(path)
        if os.path.lexists(base + ".sent"):
            if Record.sound(base, sender):
                yield GOOD, "its record of payments is there and whole" + (
                    "" if sender else " (whether it is this key's was not looked at)"
                ), ""
            else:
                yield (
                    LOOK,
                    f"the record of payments beside {name} is of another key",
                    "find this key's own, or it is not known what it has paid",
                )
        else:
            yield (
                LOOK,
                f"{name} has no record of payments beside it",
                "right for a key that has not paid yet. If it has, on another machine or in "
                f"another folder, bring the .sent file and put it beside {_short(base)}",
            )
    except Stop as stop:
        yield BAD, safe(str(stop)) if len(str(stop)) < 200 else str(stop), ""
    # (a notary keeps it beside the name that it was started with)
    for beside in {real, os.path.abspath(path)}:
        if not os.path.lexists(beside + ".notary"):
            continue
        try:
            if not isinstance(json.loads(files.read(beside + ".notary", MOST_FILE)), dict):
                raise ValueError("not a record")
        except (OSError, ValueError, RecursionError):
            yield (
                BAD,
                f"the record of what {name} signed as a notary cannot be read",
                "do not start it as a notary: see the guide on notaries",
            )


def own_key():
    """The one that `start` made, if there is one."""
    try:
        mine = wallet.kept_of_mine()
    except Stop as stop:
        yield BAD, str(stop), ""
        return
    if os.path.lexists(wallet.mine_path()) and not (mine and mine[2]):
        yield (
            BAD,
            "the wallet's own key is not on paper: if this machine breaks, what was paid to it is "
            "lost",
            "'start' goes on where it stopped",
        )
    elif mine and not os.path.lexists(wallet.mine_path()):
        yield (
            BAD,
            f"the file of the wallet's own key, {_short(wallet.mine_path())}, is gone",
            "'start --from-paper' writes it again",
        )
    elif mine:
        yield (
            GOOD,
            "the wallet's own key was typed back from its paper",
            "look now and then whether that paper is still where you put it",
        )


def folder():
    if told.found_open:
        yield BAD, told.found_open, (
            "if anybody else uses this machine: compare 'networks', and your nodes, notaries and "
            "anchor, with what you named"
        )


def kept(params, guessed: bool):
    """The network, and whom the user goes by on it."""
    name, number = safe(params.name), params.chain_id.hex()[:16]
    if params.name in networks.load()[1]:
        yield GOOD, f"network '{name}' is kept, number {number}", ""
    else:
        yield (
            LOOK,
            f"network '{name}' is not kept here, number {number}",
            "if that name and number are what the others on it see, say once: the same --network "
            "and settings, then network-use. After that no command speaks of another one by a "
            "slip",
        )
    if not params.memory_mb:
        yield (
            LOOK,
            "blocks of this network need no memory (--memory 0): one graphics card out-mines "
            "everybody",
            "for tests only",
        )
    if guessed:
        yield (
            LOOK,
            "anybody could have guessed this network's name, and have mined for it before you "
            "began",
            "for tests only. See 'network-new'",
        )
    if params.notaries:
        yield (
            GOOD,
            f"{params.notaries[1]} of {len(params.notaries[0])} notaries make a block final for "
            "you",
            "",
        )
    if params.anchor:
        yield GOOD, f"chains are held against block {params.anchor[0]}, which you named", ""
    if not params.notaries and not params.anchor:
        yield (
            LOOK,
            "you go by work alone: whoever has more computers than this network's miners can undo "
            "payments",
            "name notaries (--notary), or at least an anchor (--anchor)",
        )


def _header(url: str, params, height: int):
    header = decode_header(
        bytes.fromhex(
            net.http_json("GET", f"{url}/headers/from/{height}", limit=8)[1]["headers"][0]
        )
    )
    if header.height != height or header.chain_id != params.chain_id:
        raise ValueError("it shows another block than it was asked for")
    return header


def own_node(url: str, params, proven: bool, heights: dict):
    """One of the user's own nodes, as it is now."""
    name = safe(url)
    if not proven and not wallet.is_here(url):
        yield (
            BAD,
            f"{name} is on another machine and proves nothing: whoever is on the line can speak in "
            "its place",
            "see 'node-secret'",
        )
    elif proven:
        yield GOOD, f"{name} is asked on a closed line only", ""
    try:
        status = net.http_json("GET", url + "/status", limit=8)[1]
        if status.get("chain_id") != params.chain_id.hex():
            yield (
                BAD,
                f"{name} is a node of another network: '{safe(str(status.get('name')))}'",
                "is the network right that this command goes by?",
            )
            return
        height = status["height"]
        if type(height) is not int or height < 0:
            raise ValueError("its height is no number")
        newest = _header(url, params, height) if height else None
    except Exception as error:  # (whatever it says, the next one gets its turn)
        yield (
            BAD,
            f"{name} does not answer as it should ({safe(str(error) or type(error).__name__)})",
            "start it. Until then the wallet has nobody to believe",
        )
        return
    late = time.time() - newest.timestamp if height else 0
    if not height:
        yield LOOK, f"{name} answers, and has no block yet", "does anybody mine?"
    elif late > wallet.STALE_INTERVALS * params.block_seconds:
        yield (
            LOOK,
            f"{name} has block {height}, and nothing newer for {int(late // 60)} minutes: the "
            "wallet does not go by that",
            "does anybody mine? If others do, it is cut off or behind",
        )
    elif late < -params.max_future_seconds:
        yield (
            BAD,
            f"{name} has a block dated {int(-late // 60)} minutes from now",
            "one of the two clocks is wrong",
        )
    else:
        yield (
            GOOD,
            f"{name} answers, and its newest block, {height}, is {max(0, int(late))} seconds old",
            "",
        )
    heights[url] = height
    if status.get("alone"):
        yield (
            BAD,
            f"{name} hears from none of its neighbours: what it shows as mined may be undone",
            "see its --peer addresses and the network",
        )
    elif not status.get("peers"):
        yield (
            LOOK,
            f"{name} has no neighbours",
            "right only for whoever is alone on a network. Name one with --peer",
        )
    for kind, trouble in sorted(status.items()):
        if (
            (kind.endswith("_error") or kind == "outdated")
            and trouble
            and not (kind == "peer_error" and status.get("alone"))
        ):
            yield LOOK, f"{name} says: {safe(str(trouble))}", "'status' shows all of it"
    here = notary.circle_of(*params.notaries).hex()[:16] if params.notaries else ""
    there = status.get("circle") or ""
    if there != here:
        yield LOOK, f"{name} goes by " + (
            "notaries, and you name none here"
            if not here
            else (
                "no notaries, and you name some here"
                if not there
                else "other notaries than you name here"
            )
        ), (
            "name them here too (--notary), as you did for the node"
            if not here
            else "agree on one set, and give both the same --notary: compare the mark that "
            "'notaries' shows"
        )


def nodes(params):
    own = wallet.own_nodes(params)
    secrets = wallet.node_secrets() if own else {}  # (to look for them would make the folder)
    net.SECRETS = secrets
    if not own:
        yield (
            BAD,
            "you have named no node of yours, so the wallet has nobody to believe",
            "run a node, and say --trust-node URL once",
        )
    heights = {}
    for url in own:
        yield from _guarded(safe(url), own_node(url, params, url in secrets, heights))
    if len(heights) > 1 and (common := min(heights.values()) - FORK_DEPTH) > 0:
        if len({_header(url, params, common).hash for url in heights}) > 1:
            yield (
                BAD,
                f"your own nodes have different histories: they differ at block {common}",
                "one of them is cut off or was fooled. Send nothing until you know which",
            )


def _guarded(what: str, part):
    """One part that breaks must not hide the others, nor be passed over."""
    try:
        yield from part
    except Stop as stop:
        yield BAD, str(stop), ""
    except Exception as error:
        yield (
            BAD,
            f"{what} could not be looked at to the end ({type(error).__name__}: "
            f"{safe(str(error))})",
            "",
        )


def copied():
    """Whether what the user told the wallet would survive this machine."""
    told, made, whole, beside, nameless = keep.last()
    day = "" if made is None else time.strftime("%d %B %Y", time.localtime(made))
    if told and nameless:
        yield (
            LOOK,
            "notaries or an anchor are kept for a network whose name and settings are not, so a "
            "copy of them would be of no use",
            "say 'network-keep' for it, and then 'keep-copy'",
        )
    elif told and whole and beside:
        yield LOOK, (
            f"the copy of your networks, notaries and names of {day} was written to this same "
            "disk, and would be gone with it"
        ), (
            "write one to another disk: 'keep-copy'. (Did you copy that file elsewhere since? "
            "Then all is well)"
        )
    elif told and whole:
        yield (
            GOOD,
            f"a copy of your networks, notaries and names was made on {day}, and none of them "
            "changed since (whether that file still exists was not looked at)",
            "",
        )
    elif told:
        yield LOOK, (
            "your networks, notaries and names are on this machine only, as far as is known here"
            if made is None
            else f"your networks, notaries or names changed since the copy of {day}"
        ), (
            "make one on another disk: 'keep-copy'. Without it a new machine has your coin again, "
            "and less protection"
        )


def everything(params_of, guessed, keyfiles):
    # (a file that cannot be read stops more than one of these, and is one thing to mend)
    said = set()
    for found in _everything(params_of, guessed, keyfiles):
        if found not in said:
            said.add(found)
            yield found


def _everything(params_of, guessed, keyfiles):
    yield from _guarded("OpenSSL", openssl())
    yield from folder()
    yield from _guarded("the wallet's own key", own_key())
    for path in keyfiles:
        yield from _guarded(_short(path), keyfile(path))

    def of_the_network():
        params = params_of()
        yield from _guarded("the network", kept(params, guessed(params.name)))
        yield from _guarded("your nodes", nodes(params))

    yield from _guarded("the network", of_the_network())
    yield from _guarded("the copy for another machine", copied())
