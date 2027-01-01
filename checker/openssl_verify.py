"""SLH-DSA signatures through the `openssl` program, 3.5 or later."""

import os
import re
import subprocess
import tempfile

PLACES = (
    "openssl",
    "/opt/homebrew/opt/openssl@3/bin/openssl",
    "/opt/homebrew/bin/openssl",
    "/usr/local/opt/openssl@3/bin/openssl",
)

# suite -> (last byte of the OID 2.16.840.1.101.3.4.3.x, public key bytes, signature bytes)
SUITES = {1: (20, 32, 7_856), 2: (22, 48, 16_224), 3: (24, 64, 29_792)}


def find_openssl():
    """The first that is 3.5 or later; the one named in HASHCHAIN_OPENSSL is tried first."""
    for program in (os.environ.get("HASHCHAIN_OPENSSL"),) + PLACES:
        if not program:
            continue
        try:
            said = subprocess.run(
                [program, "version"], stdin=subprocess.DEVNULL, capture_output=True, timeout=30
            ).stdout.decode("latin-1")
        except (OSError, subprocess.SubprocessError):
            continue
        version = re.match(r"OpenSSL (\d+)\.(\d+)", said)  # not LibreSSL
        if version and (int(version[1]), int(version[2])) >= (3, 5):
            return program
    raise RuntimeError("no openssl 3.5 or later was found; name one in HASHCHAIN_OPENSSL")


def _der(tag, content):
    assert len(content) < 128
    return bytes([tag, len(content)]) + content


def public_key_der(suite, public_key):
    """SubjectPublicKeyInfo: the algorithm's OID without parameters, then the key's bits."""
    oid = _der(0x06, bytes.fromhex("6086480165030403") + bytes([SUITES[suite][0]]))
    return _der(0x30, _der(0x30, oid) + _der(0x03, b"\x00" + public_key))


class OpenSSL:
    def __init__(self, program=None):
        self.program = program or find_openssl()

    def __call__(self, suite, public_key, message, signature):
        """True for a clear yes, False for anything else."""
        if suite not in SUITES:
            return False
        _, key_bytes, signature_bytes = SUITES[suite]
        if len(public_key) != key_bytes or len(signature) != signature_bytes:
            return False
        try:
            with tempfile.TemporaryDirectory() as folder:
                paths = []
                for name, data in (
                    ("key", public_key_der(suite, public_key)),
                    ("message", message),
                    ("signature", signature),
                ):
                    paths.append(os.path.join(folder, name))
                    with open(paths[-1], "wb") as file:
                        file.write(data)
                done = subprocess.run(
                    [
                        self.program,
                        "pkeyutl",
                        "-verify",
                        "-pubin",
                        "-keyform",
                        "DER",
                        "-inkey",
                        paths[0],
                        "-rawin",
                        "-in",
                        paths[1],
                        "-sigfile",
                        paths[2],
                    ],
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    timeout=120,
                )
        except (OSError, subprocess.SubprocessError):
            return False
        return done.returncode == 0 and b"Signature Verified Successfully" in done.stdout
