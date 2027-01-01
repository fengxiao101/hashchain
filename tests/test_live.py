"""Whole nodes with the real clock, over real connections, from the first
block. Every other test gives its nodes a clock and hands each block to all
of them at once, and so none could see what happens when nobody does."""

import hashlib
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from hashchain import sig
from hashchain.networks import cli_params
from hashchain.wallet import show_address as format_address
from hashchain.chain import address
from hashchain.node import Node

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TwoMiners(unittest.TestCase):
    def test_started_together_they_end_on_one_chain(self):
        """C216 and C217: they stayed apart, some for good."""
        params = cli_params("live-test", 12, 3)  # so easy that their dates run ahead of the clock
        with mock.patch.object(Node, "_self_test"):
            nodes = [Node(params) for _ in range(2)]
        ports = [free_port() for _ in nodes]
        for i, n in enumerate(nodes):
            n.peers = [f"http://127.0.0.1:{ports[1 - i]}"]
            self.addCleanup(n.stop)
        for i, n in enumerate(nodes):
            n.start(port=ports[i], miner=bytes([i + 1]) * 32)
        end, joined = time.monotonic() + 45, 0
        while time.monotonic() < end and joined < 3:  # three looks in a row
            time.sleep(1)
            a, b = (list(n.chain.main) for n in nodes)
            height = min(len(a), len(b)) - 1
            joined = joined + 1 if height > 40 and a[height - 5] == b[height - 5] else 0
        self.assertEqual(joined, 3, f"still apart at height {height}")


class LiveSwap(unittest.TestCase):
    """One swap over two networks of two mining nodes each, by the real
    commands with real signatures. One of the networks has work that needs
    memory. The first time this was played by hand it
    failed, after fourteen reviews."""

    def run_it(self, who, network, *argv):
        env = dict(os.environ, HASHCHAIN_HOME=os.path.join(self.folder, "home-" + who))
        memory = (
            ["--bits", "5", "--memory", "1"]
            if network == "live-b"
            else ["--bits", "12", "--memory", "0"]
        )
        done = subprocess.run(
            [
                sys.executable,
                "-W",
                "ignore",
                "-m",
                "hashchain",
                "--network",
                network,
                *memory,
                "--spacing",
                "3",
                *map(str, argv),
            ],
            env=env,
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=150,
            cwd=ROOT,
        )
        self.assertEqual(
            done.returncode, 0, f"{who} {argv[0]}: {done.stdout[-1500:]}{done.stderr[-1500:]}"
        )
        return done.stdout

    def key(self, name):
        path = os.path.join(self.folder, name + ".pem")
        self.run_it(name, "live-a", "wallet-new", path, "--no-passphrase")
        return path, address(*sig.public_key(path))

    def test_from_the_first_block_to_the_last_claim(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name
        (alice, alice_addr), (bob, bob_addr) = self.key("alice"), self.key("bob")
        urls = {}
        for name in ("live-a", "live-b"):
            nodes, ports = [
                Node(
                    cli_params(name, 5, 3, memory=1)
                    if name == "live-b"
                    else cli_params(name, 12, 3)
                )
                for _ in range(2)
            ], [free_port() for _ in range(2)]
            for i, (n, who) in enumerate(zip(nodes, (alice_addr, bob_addr))):  # both earn on both
                n.peers = [f"http://127.0.0.1:{ports[1 - i]}"]
                self.addCleanup(n.stop)
                n.start(port=ports[i], miner=who)
            urls[name] = [f"http://127.0.0.1:{p}" for p in ports]
            end = time.monotonic() + 60
            while time.monotonic() < end and any(
                n.chain.height < 70
                or not all(n.chain.account(a)[0] for a in (alice_addr, bob_addr))
                for n in nodes
            ):
                time.sleep(0.5)
        secret = os.urandom(32)
        out = self.run_it(
            "alice",
            "live-a",
            "lock",
            alice,
            format_address(bob_addr),
            500_000,
            "--hash",
            hashlib.sha256(secret).hexdigest(),
            "--blocks",
            260,
            "--trust-node",
            urls["live-a"][0],
            "--wait",
            120,
            "--wait-confirmations",
            8,
        )
        first = re.search(r"escrow id: ([0-9a-f]{64})", out).group(1)
        out = self.run_it(
            "bob",
            "live-b",
            "swap-respond",
            bob,
            70_000,
            "--their-escrow",
            first,
            "--trust-their-node",
            urls["live-a"][1],
            "--their-network",
            "live-a",
            "--their-bits",
            12,
            "--their-memory",
            "0",
            "--their-spacing",
            3,
            "--recipient",
            format_address(alice_addr),
            "--yes",
            "--trust-node",
            urls["live-b"][1],
            "--wait",
            120,
        )
        second = re.search(r"escrow id: ([0-9a-f]{64})", out).group(1)
        self.run_it(
            "alice",
            "live-b",
            "claim",
            alice,
            second,
            secret.hex(),
            "--trust-node",
            urls["live-b"][0],
        )
        out = self.run_it(
            "bob", "live-b", "find-secret", second, "--trust-node", urls["live-b"][1], "--wait", 60
        )
        found = re.search(r"secret: ([0-9a-f]{64})", out).group(1)
        self.assertEqual(found, secret.hex())
        out = self.run_it(
            "bob", "live-a", "claim", bob, first, found, "--trust-node", urls["live-a"][1]
        )
        self.assertIn("mined", out)


if __name__ == "__main__":
    unittest.main()
