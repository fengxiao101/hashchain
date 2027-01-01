"""NIST's own test vectors for SLH-DSA signature verification (ACVP,
FIPS 205), for the three parameter sets this chain uses.

The files come from github.com/usnistgov/ACVP-Server, folder
gen-val/json-files/SLH-DSA-sigVer-FIPS205, and are kept in vendor/nist-acvp.
They are data from outside: they are parsed as JSON and nothing in them is
run. Their SHA-256 hashes are pinned below, so a changed file fails loudly
rather than quietly testing something else.

Each case is a public key, a message, a signature and NIST's verdict. Most
are deliberately broken (a changed signature, message or key, or a wrong
length). Both OpenSSL, which the chain uses, and the separate verifier in
tests/slhdsa_reference.py must give NIST's verdict on every one.
"""

import hashlib
import json
import os
import subprocess
import tempfile
import unittest

from hashchain import sig
from tests import slhdsa_reference

FOLDER = os.path.join(
    os.path.dirname(__file__), "..", "vendor", "nist-acvp", "SLH-DSA-sigVer-FIPS205"
)
PINNED = {
    "prompt.json": "42c00dcb860901b310ab6b3b3e25c6cb18d473306cb6a173a8675e93c88245ad",
    "expectedResults.json": "f7a5744806df55bd603fbefc637f438756246f963cd5160c5596ec3c7919d3fe",
}
SUITE_BY_NAME = {suite.name: suite for suite in sig.SUITES.values() if suite.id in (1, 2, 3)}


def load():
    raw = {}
    for name, digest in PINNED.items():
        with open(os.path.join(FOLDER, name), "rb") as f:
            raw[name] = f.read()
        if hashlib.sha256(raw[name]).hexdigest() != digest:
            raise AssertionError(f"{name} is not the file that was downloaded and pinned")
    prompt, expected = json.loads(raw["prompt.json"]), json.loads(raw["expectedResults.json"])
    verdicts = {t["tcId"]: t["testPassed"] for g in expected["testGroups"] for t in g["tests"]}
    cases = []
    for group in prompt["testGroups"]:
        suite = SUITE_BY_NAME.get(group["parameterSet"])
        internal = group["signatureInterface"] == "internal"
        if suite is None or (not internal and group.get("preHash") != "pure"):
            continue  # a parameter set or mode this chain does not use
        for t in group["tests"]:
            cases.append(
                (
                    t["tcId"],
                    suite,
                    internal,
                    bytes.fromhex(t["pk"]),
                    bytes.fromhex(t["message"]),
                    bytes.fromhex(t.get("context", "")),
                    bytes.fromhex(t["signature"]),
                    verdicts[t["tcId"]],
                )
            )
    return cases


def openssl_verify(suite, internal, pubkey, message, context, signature) -> bool:
    """OpenSSL's verdict, asked the way sig.verify asks, plus the options
    NIST's cases need (a context string, or the internal interface)."""
    if len(pubkey) != suite.pk_len:
        return False
    options = (
        ["-pkeyopt", "message-encoding:0"]
        if internal
        else (["-pkeyopt", "hexcontext-string:" + context.hex()] if context else [])
    )
    with tempfile.TemporaryDirectory() as tmp:
        paths = [os.path.join(tmp, n) for n in ("pub", "msg", "sig")]
        for path, data in zip(paths, (suite.spki_prefix + pubkey, message, signature)):
            with open(path, "wb") as f:
                f.write(data)
        out = subprocess.run(
            [
                sig.openssl(),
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
            + options,
            capture_output=True,
            timeout=60,
        )
    return out.returncode == 0 and b"Signature Verified Successfully" in out.stdout


@unittest.skipUnless(
    os.path.exists(os.path.join(FOLDER, "prompt.json")),
    "NIST vector files are not in vendor/nist-acvp",
)
class NistVectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = load()

    def test_the_cases_are_the_ones_expected(self):
        self.assertEqual(len(self.cases), 84)  # 14 each: 3 sets x (pure, internal)
        self.assertEqual({suite.id for _, suite, *_ in self.cases}, {1, 2, 3})
        passing = sum(1 for case in self.cases if case[-1])
        self.assertEqual(passing, 12)  # the rest are NIST's deliberate failures

    def test_openssl_gives_nists_verdict_on_every_case(self):
        wrong = [
            tc
            for tc, suite, internal, pk, m, ctx, s, verdict in self.cases
            if openssl_verify(suite, internal, pk, m, ctx, s) != verdict
        ]
        self.assertEqual(wrong, [], "OpenSSL disagrees with NIST on these case numbers")

    def test_the_second_verifier_gives_nists_verdict_on_every_case(self):
        wrong = []
        for tc, suite, internal, pk, m, ctx, s, verdict in self.cases:
            got = (
                slhdsa_reference.verify_internal(suite.id, pk, m, s)
                if internal
                else slhdsa_reference.verify(suite.id, pk, m, s, ctx)
            )
            if got != verdict:
                wrong.append(tc)
        self.assertEqual(wrong, [], "the reference verifier disagrees with NIST on these")

    def test_the_chains_own_verify_on_the_cases_it_can_take(self):
        """sig.verify always uses pure mode with an empty context, so only
        NIST's empty-context cases fit it exactly. On those it must agree;
        on every other case, asked as if the context were empty, it must
        never say yes."""
        exact = 0
        for tc, suite, internal, pk, m, ctx, s, verdict in self.cases:
            got = sig.verify(suite.id, pk, m, s)
            if not internal and not ctx:
                self.assertEqual(got, verdict, tc)
                exact += 1
            else:
                self.assertFalse(got, tc)
        self.assertGreaterEqual(exact, 3)


if __name__ == "__main__":
    unittest.main()
