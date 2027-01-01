"""SLH-DSA (FIPS 205) signatures, performed by OpenSSL.

This module implements no cryptography. It runs the `openssl` program
(version 3.5 or later) and checks sizes around it.

Security: verification fails closed. Any error, timeout or unexpected output
from OpenSSL counts as "signature invalid".
"""

import base64
import contextlib
import fcntl
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass

from . import files, library
from .encoding import H

_TIMEOUT_SECONDS = 60
_CACHE_MAX = 50_000


class SignatureError(Exception):
    """Key generation or signing could not be carried out."""


@dataclass(frozen=True)
class Suite:
    id: int
    name: str
    oid_last: int  # last byte of the NIST object identifier
    pk_len: int
    sig_len: int

    @property
    def spki_prefix(self) -> bytes:
        """The fixed DER header that precedes a raw public key."""
        return bytes(
            [
                0x30,
                16 + self.pk_len,
                0x30,
                0x0B,
                0x06,
                0x09,
                0x60,
                0x86,
                0x48,
                0x01,
                0x65,
                0x03,
                0x04,
                0x03,
                self.oid_last,
                0x03,
                self.pk_len + 1,
                0x00,
            ]
        )


# Stateless parameter sets built on SHA-2. The "s" sets have the smallest
# signatures. Every transaction names its suite, so sets can be added later.
SUITES = {
    1: Suite(1, "SLH-DSA-SHA2-128s", 20, 32, 7856),
    2: Suite(2, "SLH-DSA-SHA2-192s", 22, 48, 16224),
    3: Suite(3, "SLH-DSA-SHA2-256s", 24, 64, 29792),
}
DEFAULT_SUITE = 1

# Experimental: leanSPHINCS from Ethereum's leanVM. Stateless and hash-based
# like SLH-DSA, but built on Keccak-256, and its signatures can be merged
# into one proof per block. leanVM says of itself that it is not production
# ready, so this suite is accepted only on networks that opt in.
LEAN_SUITE = 4
SUITES[LEAN_SUITE] = Suite(LEAN_SUITE, "leanSPHINCS", 0, 40, 6772)
LEAN_MESSAGE_LEN = 40
LEAN_KEY_HEADER = b"hashchain-leansphincs-seed-v1\n"
MAX_PROOF_BYTES = 512 * 1024
# Proofs are only compatible between leanVM builds with the same protocol
# version. Nodes on different versions would disagree about which blocks are
# valid, so any other version is refused outright.
LEAN_PROTOCOL_VERSION = 13

_openssl_path = None
_libraries = {}  # path of the program -> its library, or None
_verified = set()


def openssl() -> str:
    """Find an OpenSSL that supports SLH-DSA."""
    global _openssl_path
    if _openssl_path:
        return _openssl_path
    named = os.environ.get("HASHCHAIN_OPENSSL")  # what the user named is used, or nothing is
    candidates = (
        [named]
        if named
        else [
            "/opt/homebrew/opt/openssl@3.6/bin/openssl",
            "/opt/homebrew/opt/openssl@3/bin/openssl",
            "/usr/local/opt/openssl@3/bin/openssl",
            shutil.which("openssl"),
        ]
    )
    for path in candidates:
        if not path or not os.path.exists(path):
            continue
        try:
            out = subprocess.run(
                [path, "list", "-signature-algorithms"],
                capture_output=True,
                timeout=_TIMEOUT_SECONDS,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        if b"SLH-DSA-SHA2-128s" in out.stdout:
            _openssl_path = path
            return path
    if named:
        raise SignatureError(
            f"HASHCHAIN_OPENSSL names {named}, which is not an OpenSSL with SLH-DSA (need 3.5 or "
            "later). Name another, or unset it to have one looked for"
        )
    raise SignatureError(
        "no OpenSSL with SLH-DSA found (need 3.5 or later); set HASHCHAIN_OPENSSL to its path"
    )


def _library():
    """OpenSSL as a library, or None: then the program does everything."""
    path = openssl()
    if path not in _libraries:
        version = openssl_version(path)
        _libraries[path] = library.beside(path, version) if version else None
    return _libraries[path]


def openssl_version(path: str) -> str:
    out = subprocess.run(
        [path, "version"], capture_output=True, timeout=_TIMEOUT_SECONDS, text=True
    )
    return out.stdout.split(" (Library:")[0].strip() if out.returncode == 0 else ""


class WillNotOpen(SignatureError):
    """It is this key file, or its passphrase: not something that this machine lacks."""


class CannotCheck(SignatureError):
    """This machine could not find out whether a signature is good. That
    says nothing about the signature, or about whoever sent it."""


def _lean():
    """The leanVM bindings, or SignatureError if they are not installed."""
    try:
        import py_lean_pq
    except ImportError:
        raise SignatureError(
            "leanVM bindings (py-lean-pq) are not installed; run with the project's .venv Python"
        ) from None
    if py_lean_pq.PROTOCOL_VERSION != LEAN_PROTOCOL_VERSION:
        raise SignatureError(
            "leanVM bindings have the wrong protocol version; install the version in "
            "requirements-experimental.txt"
        )
    return py_lean_pq


def lean_available() -> bool:
    try:
        _lean()
    except SignatureError:
        return False
    return True


def _lean_seed(keyfile: str):
    """The 32-byte seed in a leanSPHINCS key file, or None if it is another kind."""
    with open(keyfile, "rb") as f:
        data = f.read(len(LEAN_KEY_HEADER) + 66)
    if not data.startswith(LEAN_KEY_HEADER):
        return None
    try:
        seed = bytes.fromhex(data[len(LEAN_KEY_HEADER) :].decode().strip())
    except (ValueError, UnicodeDecodeError):
        raise WillNotOpen("cannot read key file") from None
    if len(seed) != 32:
        raise WillNotOpen("cannot read key file")
    return seed


AGG_CHUNK = 64  # signatures proved at once; bounds memory to about 2 GB
AGG_MAX_CHILDREN = 24  # leanVM merges at most this many proofs into one
LEAN_KEY_USES = 120_000  # a wallet stops signing here; the scheme's limit is 130,687


class ProofCache:
    """Remembers chunk proofs between attempts to build a block.

    Each claim is put in a numbered bucket of AGG_CHUNK when first seen and
    never moves, so a bucket's proof stays usable until one of its members
    is mined or dropped. Holds no secrets.
    """

    def __init__(self):
        self._bucket = {}
        self._next = 0
        self._proofs = {}

    def bucket(self, claim) -> int:
        if claim not in self._bucket:
            if len(self._bucket) > 200_000:
                self._bucket.clear()
            self._bucket[claim] = self._next // AGG_CHUNK
            self._next += 1
        return self._bucket[claim]

    def get(self, key):
        return self._proofs.get(key)

    def put(self, key, proof) -> None:
        while len(self._proofs) >= 4 * AGG_MAX_CHILDREN:
            self._proofs.pop(next(iter(self._proofs)))
        self._proofs[key] = proof


def aggregate(triples: list, cache: ProofCache = None) -> bytes:
    """One proof that every (public key, message, signature) is a valid
    leanSPHINCS signature. Slow: seconds to minutes.

    More than AGG_CHUNK signatures are proved in chunks whose proofs are
    then merged, which keeps memory bounded. leanVM verifies every raw
    signature itself before proving it.
    """
    lpq = _lean()
    if cache is None:
        groups = [triples[i : i + AGG_CHUNK] for i in range(0, len(triples), AGG_CHUNK)]
    else:
        buckets = {}
        for triple in triples:
            buckets.setdefault(cache.bucket(triple[:2]), []).append(triple)
        groups = list(buckets.values())
    if len(groups) > AGG_MAX_CHILDREN:  # too scattered: regroup evenly
        size = -(-len(triples) // AGG_MAX_CHILDREN)
        groups = [triples[i : i + size] for i in range(0, len(triples), size)]
    children = []
    for group in groups:
        key = H(b"proofcache", b"".join(sorted(pk + m for pk, m, _ in group)))
        child = cache.get(key) if cache else None
        if child is None:
            child = lpq.aggregate(sphincs=group)
            if cache:
                cache.put(key, child)
        children.append(child)
    if len(children) == 1:
        return children[0].to_bytes()
    return lpq.aggregate(children=children).to_bytes()


def verify_aggregate(proof: bytes, claims: list) -> bool:
    """True only if `proof` shows a valid leanSPHINCS signature for exactly
    these (public key, message) claims.

    Security: fails closed on any error, including a crash inside the
    library. leanVM treats a repeated claim as one, so repeats are refused
    here: the caller must be able to count on one signature per claim.
    """
    if not 0 < len(proof) <= MAX_PROOF_BYTES or not claims or len(set(claims)) != len(claims):
        return False
    if any(len(pk) != SUITES[LEAN_SUITE].pk_len or len(m) != LEAN_MESSAGE_LEN for pk, m in claims):
        return False
    try:
        _lean().Aggregate.from_bytes(proof, sphincs_claims=sorted(claims))
    except (KeyboardInterrupt, SystemExit):
        raise
    except BaseException:  # includes a panic raised from the Rust library
        return False
    return True


def _count_use(keyfile: str) -> None:
    """Record one more signature by this key, before it is made.

    A leanSPHINCS key wears out. The count is kept beside the key and
    written to disk first, so a crash can only overcount. Losing the count
    file resets it; keep it with the key.
    """
    path = keyfile + ".uses"
    # One signer at a time: two processes reading the same count would both
    # write count+1 and one signature would go uncounted.
    lock_fd = files.open_ordinary(path + ".lock", os.O_WRONLY | os.O_CREAT)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        try:
            text = files.read(path, 32).decode("ascii", "replace").strip()
        except FileNotFoundError:
            text = "0"
        except files.NotOrdinary:
            raise SignatureError("signature count file is damaged") from None
        if not text.isascii() or not text.isdigit():
            raise SignatureError("signature count file is damaged")
        uses = int(text)
        if uses >= LEAN_KEY_USES:
            raise SignatureError("this key has signed too many times; move the coins to a new key")
        files.replace(path, str(uses + 1).encode())
    finally:
        os.close(lock_fd)


def _run(args: list, stdin: bytes = None, passphrase: str = None) -> subprocess.CompletedProcess:
    """Run OpenSSL. A passphrase travels on a private pipe that only the
    child can read: never on the command line or in the environment, where
    other programs on the machine could see it."""
    if passphrase is None:
        return subprocess.run(
            [openssl()] + args, input=stdin, capture_output=True, timeout=_TIMEOUT_SECONDS
        )
    read_end, write_end = os.pipe()
    try:
        os.write(write_end, passphrase.encode() + b"\n")
        os.close(write_end)
        write_end = None
        args = [a.replace("PASSFD", f"fd:{read_end}") for a in args]
        return subprocess.run(
            [openssl()] + args,
            input=stdin,
            capture_output=True,
            timeout=_TIMEOUT_SECONDS,
            pass_fds=(read_end,),
        )
    finally:
        os.close(read_end)
        if write_end is not None:
            os.close(write_end)


ENCRYPTED_HEADER = b"-----BEGIN ENCRYPTED PRIVATE KEY-----"
KDF_ITERATIONS = 1_000_000  # PBKDF2-HMAC-SHA512 rounds between a stolen key file and a guess
MIN_PASSPHRASE = 8


def check_passphrase(passphrase: str) -> None:
    if (
        not isinstance(passphrase, str)
        or not MIN_PASSPHRASE <= len(passphrase) <= 256
        or any(c in passphrase for c in "\n\r\x00")
    ):
        raise SignatureError(f"a passphrase is {MIN_PASSPHRASE} to 256 characters on one line")


def is_encrypted(keyfile: str) -> bool:
    with open(keyfile, "rb") as f:
        return f.read(len(ENCRYPTED_HEADER)) == ENCRYPTED_HEADER


def _plain_key(keyfile: str, passphrase: str = None) -> bytes:
    """The private key as OpenSSL reads it, decrypted in memory if need be.
    It is handed to OpenSSL on a pipe and never written anywhere."""
    if not is_encrypted(keyfile):
        with open(keyfile, "rb") as f:
            return f.read(64 * 1024)
    if passphrase is None:
        raise SignatureError("this key file is protected by a passphrase")
    check_passphrase(passphrase)
    out = _run(["pkcs8", "-in", keyfile, "-passin", "PASSFD"], passphrase=passphrase)
    if out.returncode != 0 or not out.stdout.startswith(b"-----BEGIN PRIVATE KEY"):
        raise WillNotOpen("wrong passphrase, or the key file is damaged")
    return out.stdout


def generate_key(path: str, suite_id: int = DEFAULT_SUITE, passphrase: str = None) -> None:
    """Create a new private key file, readable by the owner only.

    With a passphrase the file is encrypted by OpenSSL itself (AES-256,
    with the key stretched by a million rounds of PBKDF2-HMAC-SHA512), so a
    copy of the file alone does not give away the coins.

    Refuses to overwrite an existing file: overwriting a key destroys the
    coins it controls.
    """
    suite = SUITES[suite_id]
    if suite_id == LEAN_SUITE:
        if passphrase is not None:
            raise SignatureError("experimental leanSPHINCS keys cannot be passphrase-protected yet")
        seed = os.urandom(32)
        _lean().SphincsSecretKey.from_seed(seed)  # fail before writing if unusable
        files.create(path, LEAN_KEY_HEADER + seed.hex().encode() + b"\n")
        return
    if passphrase is not None:
        check_passphrase(passphrase)
    out = _run(["genpkey", "-algorithm", suite.name])
    if out.returncode != 0 or not out.stdout.startswith(b"-----BEGIN PRIVATE KEY"):
        raise SignatureError("key generation failed")
    _write_pem(path, out.stdout, passphrase)


def _write_pem(path: str, pem: bytes, passphrase: str = None) -> None:
    if passphrase is not None:
        check_passphrase(passphrase)
    if passphrase is not None:
        out = _run(
            [
                "pkcs8",
                "-topk8",
                "-v2",
                "aes-256-cbc",
                "-v2prf",
                "hmacWithSHA512",
                "-iter",
                str(KDF_ITERATIONS),
                "-passout",
                "PASSFD",
            ],
            stdin=pem,
            passphrase=passphrase,
        )
        if out.returncode != 0 or not out.stdout.startswith(ENCRYPTED_HEADER):
            raise SignatureError("key encryption failed")
        pem = out.stdout
    files.create(path, pem)


def _wrapping(suite: Suite) -> bytes:
    """What stands before the raw key in a PKCS#8 file (RFC 9909): lengths,
    a version, and which parameter set it is."""
    size = 2 * suite.pk_len
    inner = b"\x04" + (bytes([size]) if size < 128 else bytes([0x81, size]))
    body = b"\x02\x01\x00\x30\x0b" + suite.spki_prefix[-14:-3] + inner
    whole = len(body) + size
    return b"\x30" + (bytes([whole]) if whole < 128 else bytes([0x81, whole])) + body


def raw_key(keyfile: str, passphrase: str = None) -> tuple:
    """(suite id, the private key's own bytes): for a copy on paper."""
    seed = _lean_seed(keyfile)
    if seed is not None:
        return LEAN_SUITE, seed
    suite_id, public = public_key(keyfile, passphrase)
    text = _plain_key(keyfile, passphrase).split(b"-----")
    try:
        der = base64.b64decode(b"".join(text[2].split()), validate=True)
    except (IndexError, ValueError):
        raise WillNotOpen("cannot read key file") from None
    wrapping = _wrapping(SUITES[suite_id])
    raw = der[len(wrapping) :]
    if der[: len(wrapping)] != wrapping or len(raw) != 2 * len(public) or not raw.endswith(public):
        raise SignatureError("this key file is laid out in a way this program does not know")
    return suite_id, raw


def write_key(path: str, suite_id: int, raw: bytes, passphrase: str = None) -> None:
    """The key file that `raw_key` was read from, written anew. Tried first:
    what it signs must verify under its public key."""
    suite = SUITES.get(suite_id)
    if suite is None or len(raw) != (32 if suite_id == LEAN_SUITE else 2 * suite.pk_len):
        raise SignatureError("not a key of any kind this program knows")
    if suite_id == LEAN_SUITE:
        if passphrase is not None:
            raise SignatureError("experimental leanSPHINCS keys cannot be passphrase-protected yet")
        _lean().SphincsSecretKey.from_seed(raw)
        files.create(path, LEAN_KEY_HEADER + raw.hex().encode() + b"\n")
        return
    lines = base64.encodebytes(_wrapping(suite) + raw).replace(b"\n", b"")
    pem = (
        b"-----BEGIN PRIVATE KEY-----\n"
        + b"\n".join(lines[i : i + 64] for i in range(0, len(lines), 64))
        + b"\n-----END PRIVATE KEY-----\n"
    )
    # Tried under another name, so that whatever interrupts this, there is
    # either nothing at `path` or a key that works.
    trial = f"{path}.trying-{os.urandom(4).hex()}"
    try:
        _write_pem(trial, pem, passphrase)
        if public_key(trial, passphrase) != (suite_id, raw[suite.pk_len :]):
            raise SignatureError("the key does not work: it has another address")
        try_key(trial, passphrase)
        with open(trial, "rb") as f:
            files.create(path, f.read())
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(trial)


def try_key(keyfile: str, passphrase: str = None) -> None:
    """Raise SignatureError unless what this key signs is valid. A damaged
    file still has its address. (`CannotCheck`: this machine cannot say.)"""
    suite_id, public = public_key(keyfile, passphrase)
    if suite_id == LEAN_SUITE:
        return  # the address is made from all of it, and each signature counts
    message = b"a key that is tried once"
    if not verify(suite_id, public, message, sign(keyfile, message, passphrase)):
        raise SignatureError("this key does not work: what it signs is not valid. It is damaged")


def public_key(keyfile: str, passphrase: str = None) -> tuple:
    """Return (suite id, raw public key) for a private key file."""
    seed = _lean_seed(keyfile)
    if seed is not None:
        return LEAN_SUITE, _lean().SphincsSecretKey.from_seed(seed).public_key
    out = _run(
        ["pkey", "-pubout", "-outform", "DER"],  # reads the key from standard input
        stdin=_plain_key(keyfile, passphrase),
    )
    if out.returncode != 0:
        raise WillNotOpen("cannot read key file")
    for suite in SUITES.values():
        prefix = suite.spki_prefix
        if out.stdout.startswith(prefix) and len(out.stdout) == len(prefix) + suite.pk_len:
            return suite.id, out.stdout[len(prefix) :]
    raise SignatureError("key file is not a supported SLH-DSA key")


def sign(keyfile: str, message: bytes, passphrase: str = None) -> bytes:
    """Sign `message` with the private key in `keyfile`."""
    seed = _lean_seed(keyfile)
    if seed is not None:
        if len(message) != LEAN_MESSAGE_LEN:
            raise SignatureError("leanSPHINCS signs 40-byte messages only")
        _count_use(keyfile)
        return _lean().SphincsSecretKey.from_seed(seed).sign(message)
    plain = _plain_key(keyfile, passphrase)
    suite_id, _ = public_key(keyfile, passphrase)
    with tempfile.TemporaryDirectory() as tmp:
        msg_path, sig_path = os.path.join(tmp, "msg"), os.path.join(tmp, "sig")
        with open(msg_path, "wb") as f:
            f.write(message)
        # pkeyutl must be given a name for the key. On a busy Mac, opening
        # /dev/stdin by name fails about once in 1,500 times ("Bad file
        # descriptor"), so that one failure, and no other, is tried again.
        for _ in range(8):
            out = _run(
                [
                    "pkeyutl",
                    "-sign",
                    "-inkey",
                    "/dev/stdin",
                    "-rawin",
                    "-in",
                    msg_path,
                    "-out",
                    sig_path,
                ],
                stdin=plain,
            )
            if out.returncode == 0 or b"Bad file descriptor" not in out.stderr:
                break
        if out.returncode != 0:
            raise SignatureError("signing failed")
        with open(sig_path, "rb") as f:
            signature = f.read()
    if len(signature) != SUITES[suite_id].sig_len:
        raise SignatureError("signature has unexpected length")
    return signature


def verify(suite_id: int, pubkey: bytes, message: bytes, signature: bytes) -> bool:
    """True only if `signature` is a valid SLH-DSA signature on `message`.
    False only if OpenSSL looked and said that it is not. Raises CannotCheck
    if it could not look: no temp folder, no OpenSSL, no answer in time.

    Security: lengths are checked before OpenSSL is run, so each (key,
    message) pair accepts only signatures of the one standard length.
    """
    suite = SUITES.get(suite_id)
    if suite is None or len(pubkey) != suite.pk_len or len(signature) != suite.sig_len:
        return False
    if not message:  # nothing here signs one, and OpenSSL's command line cannot
        return False
    # A check that succeeded is remembered, so the same signature is never
    # paid for twice (once when a payment arrives, again when its block does).
    cache_key = H(b"sigcache", bytes([suite_id]) + pubkey + H(b"m", message) + H(b"s", signature))
    if cache_key in _verified:
        return True
    if suite_id == LEAN_SUITE:
        if len(message) != LEAN_MESSAGE_LEN:
            return False
        try:
            _lean().sphincs_verify(pubkey, message, signature)
        except (KeyboardInterrupt, SystemExit):
            raise
        except BaseException:
            return False
        _remember_verified(cache_key)
        return True
    try:
        fast = _library()
    except (OSError, subprocess.SubprocessError, SignatureError):
        fast = None  # (the program will say what is wrong)
    if (
        fast
        and fast.good(
            suite.name,
            pubkey,
            message,
            signature,
            lambda: _program_says_good(suite, pubkey, message, signature),
        )
        or _program_says_good(suite, pubkey, message, signature)
    ):
        _remember_verified(cache_key)
        return True
    return False


def _program_says_good(suite: Suite, pubkey: bytes, message: bytes, signature: bytes) -> bool:
    """The verdict of OpenSSL's own program. Raises CannotCheck without one."""
    try:
        with tempfile.TemporaryDirectory() as tmp:
            paths = [os.path.join(tmp, n) for n in ("pub", "msg", "sig")]
            for path, data in zip(paths, (suite.spki_prefix + pubkey, message, signature)):
                with open(path, "wb") as f:
                    f.write(data)
            out = _run(
                [
                    "pkeyutl",
                    "-verify",
                    "-pubin",
                    "-inkey",
                    paths[0],
                    "-keyform",
                    "DER",
                    "-rawin",
                    "-in",
                    paths[1],
                    "-sigfile",
                    paths[2],
                ]
            )
    except (OSError, subprocess.SubprocessError, SignatureError) as error:
        raise CannotCheck(f"cannot check signatures: {type(error).__name__}") from None
    if out.returncode != 0 or b"Signature Verified Successfully" not in out.stdout:
        if out.returncode == 1 and b"Signature Verification Failure" in out.stdout:
            return False
        raise CannotCheck("cannot check signatures: OpenSSL gave no verdict")
    return True


def _remember_verified(cache_key: bytes) -> None:
    if len(_verified) >= _CACHE_MAX:
        _verified.clear()
    _verified.add(cache_key)
