"""Is this the program that was published?

A release is a folder with two more files in it: RELEASE, a list of every file
with its hash, in the form that `shasum -a 256 -c` reads, and RELEASE.sig, the
publisher's SLH-DSA signature on it. Who the publisher is, it does not say:
users know the publisher's key from elsewhere, as one line of text.

A folder or an archive that somebody else made can hold anything beside what
was signed: files that Python would load, a `.git` whose settings name programs,
links. So nothing is looked for there and nothing unpacked. What was signed is
read out of it, compared, and written to a new folder, and only that is used.
"""

import base64
import contextlib
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import tarfile
import tempfile
import zipfile

from . import files, networks, sig, wallet
from .wallet import Stop, safe

LIST, SIGNATURE = "RELEASE", "RELEASE.sig"
OURS = (LIST, SIGNATURE)
# in the wallet's own folder: whose releases, and the newest that was checked
SEEN = "releases.json"
SIGNED = ".released"  # beside the publisher's key: the highest number that it signed
MOST_FILES, MOST_LIST, MOST_FILE, MOST_BYTES = 5000, 1 << 20, 32 << 20, 64 << 20
MOST_ARCHIVE = 80 << 20  # with its headers
MOST_NUMBER = 10**9
MOST_AHEAD = 1000  # a number so far above the last one is a slip, and would leave none for later
HEAD = re.compile(r"# hashchain release ([1-9][0-9]{0,9}): ([ -~]{1,200})")
LINE = re.compile(r"([0-9a-f]{64})  ([A-Za-z0-9._/-]{1,300})")


# ---- the publisher's key as one line, and the list ------------------------


def show_key(suite_id: int, pubkey: bytes) -> str:
    """The line between BEGIN PUBLIC KEY and END PUBLIC KEY, so that `openssl` can be given it as
    well."""
    return base64.b64encode(sig.SUITES[suite_id].spki_prefix + pubkey).decode()


def parse_key(text: str) -> tuple:
    """(suite id, public key)."""
    try:
        der = base64.b64decode(text, validate=True)
    except ValueError:
        der = b""
    for suite in sig.SUITES.values():
        if (
            suite.id != sig.LEAN_SUITE
            and der[: -suite.pk_len] == suite.spki_prefix
            and show_key(suite.id, der[-suite.pk_len :]) == text
        ):
            return suite.id, der[-suite.pk_len :]
    raise ValueError(
        "a publisher's key is one line of letters and digits, as 'release-sign' shows it"
    )


def _good_path(path: str) -> bool:
    return path not in OURS and all(
        part not in ("", ".", "..") and part.lower() != ".git" and part[0] != "-"
        for part in path.split("/")
    )


def render(number: int, words: str, hashes: dict) -> bytes:
    return "".join(
        [f"# hashchain release {number}: {words}\n"]
        + [f"{hashes[p]}  {p}\n" for p in sorted(hashes)]
    ).encode("ascii")


def parse(text: bytes) -> tuple:
    """(number, words, {path: hash}). ValueError unless it is written in the one way that `render`
    writes it."""
    first, *rest = text.decode("ascii").split("\n")
    head = HEAD.fullmatch(first)
    found = [LINE.fullmatch(line) for line in rest[:-1]]
    if not head or not found or not all(found) or len(found) > MOST_FILES:
        raise ValueError("not a list of files")
    hashes = {m[2]: m[1] for m in found}
    number = int(head[1])
    if (
        number > MOST_NUMBER
        or len({p.lower() for p in hashes}) != len(found)
        or not all(map(_good_path, hashes))
        or render(number, head[2], hashes) != text
    ):
        raise ValueError("not a list of files")
    return number, head[2], hashes


# ---- reading a folder or an archive, without unpacking it -------------------


def _tar(path: str) -> bytes:
    """What is in a .tar or .tar.gz. (Whole, and no more than may be: a small file can unfold to any
    size, also in its headers.)"""
    with open(path, "rb") as f:
        zipped = f.read(2) == b"\x1f\x8b"
        f.seek(0)
        with gzip.GzipFile(fileobj=f) if zipped else contextlib.nullcontext(f) as inside:
            data = inside.read(MOST_ARCHIVE + 1)
    if len(data) > MOST_ARCHIVE:
        raise ValueError("too large")
    return data


def _archive(path: str, tar_only: bool = False) -> tuple:
    """({name in it: its bytes}, [names of what is no ordinary file]) of a tar or zip file. The
    first of each name counts."""
    if os.path.getsize(path) > MOST_ARCHIVE:
        raise ValueError("too large")
    found, odd, total, count, data = {}, [], 0, 0, b""
    if not tar_only and zipfile.is_zipfile(path):
        # (of the ways to press, only the two usual ones: Python unfolds the others without a limit)
        box = zipfile.ZipFile(path)
        members = (
            (
                m.filename,
                m.is_dir(),
                m.external_attr >> 28 in (0, 8) and m.compress_type in (0, 8),
                m.file_size,
                m,
            )
            for m in box.infolist()
        )
        opened = box.open
    else:
        data = _tar(path)
        box = tarfile.open(fileobj=io.BytesIO(data), mode="r:")
        members = ((m.name, m.isdir(), m.isreg() and not m.issparse(), m.size, m) for m in box)
        opened = box.extractfile
    with box:
        for name, folder, ordinary, size, member in members:
            total, count = total + size, count + 1
            if count > MOST_FILES or total > MOST_BYTES:  # (before any of it is read)
                raise ValueError("too large")
            if folder:
                continue
            if not ordinary or name in found:
                odd.append(name)
                continue
            with opened(member) as f:
                found[name] = f.read(size + 1)
        # (another program might read on there, and show something else)
        if tar_only and data[box.offset :].strip(b"\0"):
            odd.append("something behind its end")
        # (what holds for all files: not every program goes by that)
        if tar_only and set(box.pax_headers) - {"comment"}:
            odd.append("a header that git does not write")
    return found, odd


def _reader(source: str):
    """A function (name, limit) -> bytes for what is in a release: a folder, or an archive in which
    it is a folder."""
    if os.path.isdir(source):
        return lambda name, limit: files.read(os.path.join(source, name), limit)
    found, _ = _archive(source)
    top = min(
        (name[: -len(LIST)] for name in found if name == LIST or name.endswith("/" + LIST)),
        key=len,
        default="",
    )

    def read(name, limit):
        if top + name not in found:
            raise FileNotFoundError(2, "not in the archive", name)
        return found[top + name][:limit]

    return read


# ---- the publisher's part ---------------------------------------------------

# what never belongs in a release
PRIVATE = (".pem", ".secret", ".sealkey", ".dat", ".sent", ".notary", ".pyc", SIGNED)


def make(archive: str, keyfile: str, passphrase, number: int, words: str) -> tuple:
    """Sign what is in an archive that `git archive` wrote. Returns (the publisher's key as a line,
    number of files, the new folder with the two files). The archive comes from another machine, and
    this one has the key: nothing of it is unpacked."""
    if not 0 < number <= MOST_NUMBER or not HEAD.fullmatch(
        f"# hashchain release {number}: {words}"
    ):
        raise Stop(
            f"error: a release has a number from 1 to {MOST_NUMBER} and a few plain words. Nothing "
            "was signed"
        )
    if not os.path.isfile(archive):
        raise Stop(
            f"error: {safe(archive)} is no file. It has to be the archive that 'git archive' "
            "writes (see the guide). Nothing was signed"
        )
    try:
        found, wrong = _archive(archive, True)
        tops = {name.split("/")[0] for name in found}
        inside = {name.partition("/")[2]: data for name, data in found.items()}
        for name in OURS:  # (of the last release, if they are among the files)
            inside.pop(name, None)
        if len(tops) != 1:
            wrong.append("more than one folder" if tops else "nothing")
        hashes = {}
        for path, data in inside.items():
            if (
                not _good_path(path)
                or not LINE.fullmatch("0" * 64 + "  " + path)
                or path.endswith(PRIVATE)
                or len(data) > MOST_FILE
                or b"PRIVATE KEY-----" in data[:200]
                or data.startswith(sig.LEAN_KEY_HEADER)
            ):
                wrong.append(path)
            hashes[path] = hashlib.sha256(data).hexdigest()
    except Exception as error:  # (what a damaged archive raises has no end of names)
        raise Stop(
            f"error: {safe(archive)} cannot be read as an archive ({type(error).__name__}). "
            "Nothing was signed"
        ) from None
    if wrong or not hashes:
        raise Stop(
            "error: that is not what 'git archive' gives, or it holds what should not be given "
            f"out: {', '.join(map(safe, wrong[:8]))}. Nothing was signed"
        )
    if len({p.lower() for p in hashes}) != len(hashes):
        raise Stop(
            "error: two files have names that are the same on some machines. Nothing was signed"
        )
    before = 0
    if os.path.lexists(keyfile + SIGNED):
        try:
            before = int(files.read(keyfile + SIGNED, 100))
        except (OSError, ValueError):
            raise Stop(
                f"error: {safe(keyfile + SIGNED)} cannot be read, and it says which number was "
                "signed last. Look at it first. Nothing was signed"
            ) from None
    if number <= before:
        raise Stop(
            f"error: this key has signed release {before} already. The next one needs a higher "
            f"number: whoever has checked {before} would refuse this one. Nothing was signed"
        )
    if number > before + MOST_AHEAD:
        raise Stop(
            f"error: the last one that is known here is {before or 'none'}, and {number} is far "
            "above it. Is that a slip? Nothing was signed"
        )
    suite_id, pubkey = sig.public_key(keyfile, passphrase)
    if suite_id == sig.LEAN_SUITE:
        raise Stop(
            "error: a release is signed with an ordinary key, not an experimental one. Nothing "
            "was signed"
        )
    text = render(number, words, hashes)
    if len(text) > MOST_LIST or parse(text)[0] != number:
        raise Stop("error: the list of files is too long. Nothing was signed")
    into = os.path.join(os.path.dirname(os.path.abspath(keyfile)), f"release-{number}")
    try:
        os.mkdir(into)
    except OSError as error:
        raise Stop(
            f"error: cannot make the folder {safe(into)} ({error.strerror}). Nothing was signed"
        ) from None
    # (first: a number that was perhaps used is used)
    files.replace(keyfile + SIGNED, str(number).encode())
    signature = sig.sign(keyfile, text, passphrase)
    if not sig.verify(suite_id, pubkey, text, signature):
        raise Stop("error: the signature does not hold. Nothing was written")
    files.create(os.path.join(into, SIGNATURE), signature)
    files.create(os.path.join(into, LIST), text)
    return show_key(suite_id, pubkey), len(hashes), into


# ---- the user's part --------------------------------------------------------


def seen() -> tuple:
    """(the publisher's key as a line, number, hash of its list) of the newest release checked here,
    or ("", 0, "")."""
    path = os.path.join(wallet._home(), SEEN)
    if not os.path.lexists(path):
        return "", 0, ""
    try:
        kept = json.loads(files.read(path, 10_000))
        number = kept["number"]
        if type(number) is not int or number < 1 or not re.fullmatch("[0-9a-f]{64}", kept["list"]):
            raise ValueError
        parse_key(kept["by"])
        return kept["by"], number, kept["list"]
    except (OSError, ValueError, KeyError, TypeError):
        raise Stop(
            f"error: {path} cannot be read, so it is not known whose releases you go by. If it is "
            "damaged, delete it and name the publisher again with --by"
        ) from None


def _signed(read, key: str) -> bytes:
    """The list there if the publisher signed it, or b""."""
    text, signature = (read(name, MOST_LIST + 1) for name in OURS)
    return text if len(text) <= MOST_LIST and sig.verify(*parse_key(key), text, signature) else b""


def _here() -> str:
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _own(key: str) -> tuple:
    """(number, hash of its list) of the release that is running, if it is one of theirs."""
    try:
        text = _signed(_reader(_here()), key)
        return parse(text)[0], hashlib.sha256(text).hexdigest()
    except (OSError, ValueError):
        return 0, ""


def check(source: str, by: str = "", into: str = "") -> tuple:
    """Take a release out of a folder or an archive. (number, words, number of files, the new folder
    with nothing else in it.) Stop if it is not the publisher's, or not whole."""
    if not os.path.exists(source):
        raise Stop(f"error: there is no {safe(source)}")
    if os.path.isdir(source) and os.path.samefile(source, _here()):
        raise Stop(
            "error: that is the copy that is running, and a copy cannot vouch for itself: a false "
            "one would say the same. Use the release that you had before it, or the lines in the "
            "guide ('Is it the program that was published?')"
        )
    with networks.changing(SEEN, "which releases were checked"):
        return _check(source, by, into)


def _check(source: str, by: str, into: str) -> tuple:
    known, newest, newest_list = seen()
    if known and by and by != known:
        raise Stop(
            f"error: you go by the releases of another publisher than --by names: {known}. If the "
            "publisher has a new key, and you know that by another way than from this download, "
            f"delete {os.path.join(wallet._home(), SEEN)} first"
        )
    key = known or by
    if not key:
        raise Stop(
            "NOT CHECKED: whose release should it be? Say --by with the publisher's key: one "
            "line, that you have from the publisher or from somebody you trust. Do not take it "
            "from this download, nor from the page where you found it: a thief writes there too"
        )
    try:
        read = _reader(source)
        text = _signed(read, key)
    except sig.CannotCheck as error:
        raise Stop(f"NOT CHECKED: {safe(str(error))}") from None
    except Exception as error:  # (what a damaged archive raises has no end of names)
        raise Stop(
            f"NOT CHECKED: no {LIST} with a signature can be read in {safe(source)} "
            f"({type(error).__name__}), so nobody signed it as a release. Do not run it if its "
            "publisher signs theirs"
        ) from None
    if not text:
        raise Stop(
            "FALSE: the publisher whose releases you go by did not sign this. Run nothing of it"
        )
    try:
        number, words, hashes = parse(text)
    except ValueError:
        raise Stop(
            "NOT CHECKED: the publisher signed this, but this release cannot read it. Was it made "
            "for a later one?"
        ) from None
    digest, own = hashlib.sha256(text).hexdigest(), _own(key)
    if own[0] > newest:
        newest, newest_list = own
    if number < newest:
        raise Stop(
            f"OLD: this is release {number}, and you have {newest} already. It is genuine, but its "
            "known faults may be why somebody offers it"
        )
    if number == newest and digest != newest_list:
        raise Stop(
            f"FALSE: the publisher's key signed two releases with the number {number}. One of them "
            "may be a thief's: ask the publisher, by another way"
        )
    into = os.path.abspath(into or os.path.join(os.path.expanduser("~"), f"hashchain-{number}"))
    if os.path.lexists(into):
        raise Stop(
            f"NOT WRITTEN: {safe(into)} is there already. That folder was not looked at now, so do "
            "not take it for this release. Name a new one with --into, or move that one away "
            "first"
        )
    try:
        new = tempfile.mkdtemp(prefix=".hashchain-", dir=os.path.dirname(into))
    except OSError as error:
        raise Stop(
            f"NOT CHECKED: cannot make a folder in {safe(os.path.dirname(into))} ({error.strerror})"
        ) from None
    try:
        wrong = _take(read, hashes, new)
        if wrong:
            more = f", and {len(wrong) - 12} more" if len(wrong) > 12 else ""
            raise Stop(
                f"FALSE: this is not what was signed as release {number}: "
                f"{', '.join(wrong[:12])}{more}. Run nothing of it"
            )
        for name, data in ((LIST, text), (SIGNATURE, read(SIGNATURE, MOST_LIST))):
            _write(os.path.join(new, name), data)
        os.chmod(new, 0o755)
        os.rename(new, into)
    except OSError as error:
        raise Stop(f"NOT CHECKED: cannot write {safe(into)} ({error.strerror})") from None
    finally:
        shutil.rmtree(new, ignore_errors=True)
    try:
        files.replace(
            os.path.join(wallet.home(), SEEN),
            json.dumps({"by": key, "number": number, "list": digest}).encode(),
        )
    except OSError as error:
        raise Stop(
            f"release {number} is genuine, and in {safe(into)}. But that it was checked cannot be "
            f"remembered ({error.strerror})"
        ) from None
    return number, words, len(hashes), into


def _write(path: str, data: bytes) -> None:
    with open(path, "xb") as f:
        f.write(data)


def _take(read, hashes: dict, new: str) -> list:
    """Write what was signed into the folder `new`. Returns what is missing or was changed."""
    wrong = []
    for path, wanted in hashes.items():
        try:
            data = read(path, MOST_FILE + 1)
        except Exception:
            wrong.append(f"{path} (missing, or cannot be read)")
            continue
        if hashlib.sha256(data).hexdigest() != wanted:
            wrong.append(f"{path} (changed)")
        elif not wrong:
            os.makedirs(os.path.dirname(os.path.join(new, path)), exist_ok=True)
            _write(os.path.join(new, path), data)
    return wrong
