"""The wallet commands, run for real against a real node, with the node or
the user's own typing as the adversary. From the review of 2026-12-26."""

import contextlib
import hashlib
from dataclasses import replace
import io
import json
import re
import sys
import threading
import time
import types
import unittest
from unittest import mock

from hashchain.chain import ZERO_HASH, Block, Chain, Header, Tx, escrow_key, mine, tx_root, wit_root
from hashchain import files, light, net, pool, wallet
from hashchain.encoding import H
from hashchain.node import Node
from hashchain.state import State, account_key, decode_value
from .helpers import cli, patched
from tests.helpers import fresh_wallet, key

MINER = bytes([7]) * 32
PARAMS = cli.cli_params("wallet-test", 4, 10)
BASE = ["--network", "wallet-test", "--bits", "4", "--memory", "0"]


def run(*argv, base=BASE, trust=True):
    """Run one wallet command. Returns (what it printed, exit message or None).
    `trust`: the first node named is said to be the user's own; tests about
    whom to believe turn it off."""
    argv = [str(a) for a in argv]
    if trust and "--node" in argv:
        argv += ["--trust-node", argv[argv.index("--node") + 1]]
    if argv[0] == "claim" and "--wait" not in argv:
        argv += ["--wait", "0"]  # else it stays until the claim is mined
    out = io.StringIO()
    with (
        mock.patch.object(sys, "argv", ["hashchain"] + base + argv),
        contextlib.redirect_stdout(out),
        contextlib.redirect_stderr(out),
    ):
        try:
            cli.main()
        except SystemExit as stop:
            return out.getvalue(), ("" if stop.code in (0, None) else str(stop.code))
    return out.getvalue(), None


def mine_on(n, miner=MINER, txs=None, count=1):
    for _ in range(count):
        block = mine(
            n.chain.build_block(miner, n.pool.payments() if txs is None else txs), 0, 10**7
        )
        assert n.submit_block(block, relay=False)
    return block


class WalletTests(unittest.TestCase):
    def setUp(self):
        fresh_wallet()
        self.alice, self.bob = key("alice"), key("bob")
        self.node = Node(PARAMS)
        self.addCleanup(self.node.stop)
        self.url = f"http://127.0.0.1:{self.node.start()}"
        self.posts = []
        real_post = self.node.handle_post

        def recording(path, payload, source=None):
            self.posts.append((path, payload))
            return real_post(path, payload, source)

        self.node.handle_post = recording
        self.mine(self.alice.addr)

    def mine(self, miner=MINER):
        mine_on(self.node, miner)

    def cmd(self, *argv):
        return run(*argv, "--node", self.url)

    # ---- typing mistakes -------------------------------------------------

    def test_every_single_character_typo_in_an_address_is_caught(self):
        good = cli.format_address(self.bob.addr)
        self.assertEqual(cli.parse_address(good), self.bob.addr)
        self.assertEqual(len(good), 72)
        for position in range(len(good)):
            for other in "0123456789abcdef":
                if other != good[position]:
                    with self.assertRaises(ValueError):
                        cli.parse_address(good[:position] + other + good[position + 1 :])
        for wrong in (good[:-1], good + "0", good[:64], "", "zz" * 36, " " + good, good + "\n"):
            with self.assertRaises(ValueError):
                cli.parse_address(wrong)
        # Two neighbouring characters swapped: the commonest slip after a typo.
        swapped = sum(1 for i in range(71) if good[i] != good[i + 1])
        caught = 0
        for i in range(71):
            if good[i] != good[i + 1]:
                try:
                    cli.parse_address(good[:i] + good[i + 1] + good[i] + good[i + 2 :])
                except ValueError:
                    caught += 1
        self.assertEqual(caught, swapped)

    def test_send_refuses_a_mistyped_or_unchecked_address_and_sends_nothing(self):
        good = cli.format_address(self.bob.addr)
        typo = good[:10] + ("0" if good[10] != "0" else "1") + good[11:]
        for address in (typo, self.bob.addr.hex()):
            out, stop = self.cmd("send", self.alice.file, address, "7000")
            self.assertRegex(stop, "address")
        self.assertEqual(self.posts, [])
        out, stop = self.cmd("send", self.alice.file, good, "7000")
        self.assertIsNone(stop, out)
        self.mine()
        self.assertEqual(self.node.chain.account(self.bob.addr), (7000, 0))

    def test_amounts_must_be_plain_digits(self):
        good = cli.format_address(self.bob.addr)
        for amount in (
            "1_500",
            "２０００",
            "-5",
            "+5",
            "1e3",
            "0",
            "1.5",
            " 5",
            "0x10",
            str(2**64),
            "",
        ):
            out, stop = self.cmd("send", self.alice.file, good, amount)
            self.assertIsNotNone(stop, amount)
        self.assertEqual(self.posts, [])

    def test_absurd_fee_needs_saying_twice(self):
        good = cli.format_address(self.bob.addr)
        out, stop = self.cmd("send", self.alice.file, good, "1000", "--fee", "40000000")
        self.assertIn("--allow-high-fee", stop)
        self.assertEqual(self.posts, [])
        for fee in ("-1", "1_0", "1e3"):
            out, stop = self.cmd("send", self.alice.file, good, "1000", "--fee", fee)
            self.assertIsNotNone(stop)
        out, stop = self.cmd(
            "send", self.alice.file, good, "1000", "--fee", "500", "--allow-high-fee"
        )
        self.assertIsNone(stop, out)

    # ---- a claim publishes the secret ------------------------------------

    SECRET = bytes(range(32))

    def lock(self, blocks, amount=50_000):
        out, stop = self.cmd(
            "lock",
            self.alice.file,
            cli.format_address(self.bob.addr),
            amount,
            "--hash",
            hashlib.sha256(self.SECRET).hexdigest(),
            "--blocks",
            blocks,
        )
        self.assertIsNone(stop, out)
        escrow = re.search(r"escrow id: ([0-9a-f]{64})", out).group(1)
        self.mine()
        self.posts.clear()
        return escrow

    def claim(self, escrow, *extra, secret=None):
        return self.cmd("claim", self.bob.file, escrow, (secret or self.SECRET).hex(), *extra)

    def assertSecretKept(self, stop):
        self.assertRegex(stop, "NOT sent|Nothing was sent")
        self.assertFalse(any(self.SECRET.hex() in json.dumps(p) for p in self.posts))

    def test_claim_is_not_sent_once_it_can_no_longer_succeed(self):
        escrow = self.lock(12)
        self.mine_n(6)  # inside the margin
        self.assertSecretKept(self.claim(escrow)[1])
        self.mine_n(8)  # the deadline has passed
        self.assertSecretKept(self.claim(escrow)[1])

    def mine_n(self, count):
        mine_on(self.node, count=count)

    def test_claim_inside_the_margin_only_if_forced(self):
        escrow = self.lock(6)
        self.assertSecretKept(self.claim(escrow)[1])
        out, stop = self.claim(escrow, "--force")
        self.assertIsNone(stop, out)
        self.assertEqual(len(self.posts), 1)

    def test_claim_checks_the_secret_and_the_escrow_before_sending(self):
        escrow = self.lock(40)
        self.assertSecretKept(self.claim(escrow, secret=bytes(32))[1])
        self.assertSecretKept(self.cmd("claim", self.bob.file, "ab" * 32, self.SECRET.hex())[1])
        # not on the command line
        with mock.patch("getpass.getpass", return_value=self.SECRET.hex()):
            out, stop = self.cmd("claim", self.bob.file, escrow)
        self.assertIsNone(stop, out)
        self.assertIn("checked by proof", out)

    def test_claimant_with_no_coin_here_is_paid(self):
        """N5: someone new to this network could not pay for the claim."""
        escrow = self.lock(40, amount=1_000_000)
        self.assertEqual(self.node.chain.account(self.bob.addr), (0, 0))
        out, stop = self.claim(escrow)
        self.assertIsNone(stop, out)
        self.mine()
        paid, count = self.node.chain.account(self.bob.addr)
        self.assertEqual(count, 1)
        self.assertAlmostEqual(1_000_000 - paid, 1_000_000 / 256 + PARAMS.entry_cost, delta=100)

    def test_the_least_that_is_locked_for_somebody_new_can_be_claimed(self):
        """An account costs what any entry does, and the claim's own fee must
        come out of the escrow too. The chain alone would take 11,000, which
        only a claim without a fee could ever get."""
        to = cli.format_address(self.bob.addr)
        out, stop = self.cmd(
            "lock", self.alice.file, to, 30_999, "--hash", "ab" * 32, "--blocks", 40
        )
        self.assertIn("must hold at least 31000 coin", stop)
        self.assertEqual(self.posts, [])
        escrow = self.lock(40, amount=31_000)
        out, stop = self.claim(escrow)
        self.assertIsNone(stop, out)
        self.mine()
        self.assertGreaterEqual(self.node.chain.account(self.bob.addr)[0], 1000)
        self.lock(40, amount=100)  # there is an account now: any amount will do

    def test_a_payment_to_somebody_new_says_what_that_costs(self):
        before = self.node.chain.account(self.alice.addr)[0]
        out, stop = self.cmd(
            "send",
            self.alice.file,
            cli.format_address(self.bob.addr),
            5000,
            "--fee",
            1000,
            "--allow-high-fee",
        )
        self.assertIsNone(stop, out)
        self.assertIn("costs 10000 coin more, once", out)
        self.mine()
        self.assertEqual(before - self.node.chain.account(self.alice.addr)[0], 5000 + 1000 + 10_000)
        out, stop = self.cmd(
            "send",
            self.alice.file,
            cli.format_address(self.bob.addr),
            5000,
            "--fee",
            1000,
            "--allow-high-fee",
        )
        self.assertNotIn("costs", out)

    def test_a_claim_offers_as_much_by_size_whatever_the_key(self):
        """Tenth review, F4. Miners rank by fee per byte, the wallet paid by
        amount alone: a claim by a larger key was starved for half of what
        that won."""
        amount = 10_000_000
        for size in (8_014, 16_382, 29_950, 238_966):
            fee = wallet.claim_fee(amount, ZERO_HASH, 0, size, 0)
            self.assertGreaterEqual(
                wallet.starving_cost(fee, size, cli.CLAIM_MARGIN, PARAMS), 2 * amount - 1000
            )
        small = Tx(PARAMS.chain_id, 1, bytes(32), 0, 0, ((MINER, 1),), b"")
        self.assertAlmostEqual(wallet.tx_size(small, 7856), wallet.SMALLEST_PAYMENT, delta=2)

    def test_the_claim_stays_until_it_is_mined(self):
        """F1. The wallet gave a claim to the node once and left. Pushed out
        of the pool, or its node restarted, it was never offered again."""
        escrow, result = self.lock(60, amount=1_000_000), []
        with patched(wallet, "OFFER_AGAIN", 0.2):
            t = threading.Thread(
                target=lambda: result.append(
                    self.claim(escrow, "--wait", 40, "--wait-confirmations", 1)
                )
            )
            t.start()
            for _ in range(3):  # it is pushed out, three times over
                for _ in range(100):
                    time.sleep(0.1)
                    if len(self.node.pool):
                        break
                self.assertEqual(self.node.pool.keys(), [(self.bob.addr, 0)])
                self.node.pool.clear()
            for _ in range(100):
                time.sleep(0.1)
                if len(self.node.pool):
                    break
            self.mine()
            t.join(40)
        self.assertIsNone(result[0][1], result)
        self.assertIn("mined: this payment is in block", result[0][0])

    def test_a_token_claim_that_cannot_be_paid_for_never_shows_the_secret(self):
        """F5. Claiming a token for the first time also burns the storage
        cost. The wallet did not count it, and the node said so only after
        it had been shown the secret."""
        out, stop = self.cmd("issue", self.alice.file, "gold", 1000)
        token = H(b"token", self.node.pool.payments()[0].txid).hex()
        self.mine()
        self.cmd("send", self.alice.file, cli.format_address(self.bob.addr), 9_000)
        self.mine()
        out, stop = self.cmd(
            "lock",
            self.alice.file,
            cli.format_address(self.bob.addr),
            100,
            "--token",
            token,
            "--hash",
            hashlib.sha256(self.SECRET).hexdigest(),
            "--blocks",
            60,
        )
        self.assertIsNone(stop, out)
        escrow = re.search(r"escrow id: ([0-9a-f]{64})", out).group(1)
        self.mine()
        self.posts.clear()
        out, stop = self.claim(escrow)
        self.assertSecretKept(stop)
        self.assertIn("storage takes 10000", stop)
        self.cmd("send", self.alice.file, cli.format_address(self.bob.addr), 3_000)
        self.mine()
        out, stop = self.claim(escrow)  # 12,000: enough for the burn and a small fee
        self.assertIsNone(stop, out)
        self.assertIn("cannot know what a token is worth", out)
        self.mine()
        self.assertEqual(self.node.chain.token_balance(bytes.fromhex(token), self.bob.addr), 100)

    def test_a_stranger_settling_one_escrow_does_not_freeze_the_wallet(self):
        """F2. Alice claims Bob's small escrow for him. His own claim of it
        could then never be mined, but his wallet kept waiting for it and
        refused everything else, his claim of the big escrow included, until
        Alice could take that one back."""
        small, big = self.lock(100, amount=100_000), self.lock(60, amount=2_000_000)
        self.assertIsNone(self.claim(small)[1])
        front = self.alice.act(
            (cli.CLAIM, bytes.fromhex(small), self.SECRET), 2, fee=9_000, params=PARAMS
        )
        self.node.pool.clear()
        mine_on(self.node, txs=[front])
        out, stop = self.claim(big)
        self.assertIsNone(stop, out)
        self.assertIn("cannot be mined now: that escrow is gone", out)
        self.mine()
        self.assertGreater(self.node.chain.account(self.bob.addr)[0], 2_050_000)
        out, stop = self.cmd("send", self.bob.file, cli.format_address(self.alice.addr), 5000)
        self.assertIsNone(stop, out)

    def test_nothing_is_signed_that_would_wait_behind_a_claim(self):
        escrow = self.lock(60, amount=1_000_000)
        mine_on(self.node, self.bob.addr)
        self.assertIsNone(self.claim(escrow)[1])
        self.posts.clear()
        out, stop = self.cmd("send", self.bob.file, cli.format_address(self.alice.addr), 5000)
        self.assertIn("a claim or refund from this key is waiting", stop)
        self.assertEqual({Tx.decode(bytes.fromhex(p["tx"])).nonce for _, p in self.posts}, {0})
        self.mine()
        self.assertIsNone(
            self.cmd("send", self.bob.file, cli.format_address(self.alice.addr), 5000)[1]
        )

    def test_starving_a_claim_costs_more_than_it_wins(self):
        """N2: the wallet paid the least fee there is, and a counterparty
        kept the claim out of twelve blocks for 7,680 units, took back
        10,000,000 and had the secret."""
        amount = 10_000_000
        escrow = self.lock(12, amount=amount)
        out, stop = self.claim(escrow)
        self.assertIsNone(stop, out)
        claim = self.node.pool.payments()[0]
        self.assertGreaterEqual(claim.fee, amount // 256)
        self.assertEqual(claim.expires, self.node.chain.height + 11)  # the deadline, no longer
        # To be left out of a block, 64 payments must each beat its fee per byte.
        blocks = claim.expires - self.node.chain.height
        self.assertGreater(blocks * PARAMS.max_txs * claim.fee, 2 * amount)

    def test_a_node_keeping_blocks_back_does_not_get_the_secret(self):
        """Tenth review, 3. Withholding is free: at real height 46 the
        wallet was shown 32, saw nine blocks left before 41, and sent it."""
        escrow = self.lock(14)
        later = types.SimpleNamespace(time=lambda: time.time() + 14 * 10, sleep=time.sleep)
        with patched(wallet, "time", later), patched(wallet, "steady", later.time):
            out, stop = self.claim(escrow, "--force")
        self.assertSecretKept(stop)
        self.assertIn("would only give the secret away", stop)

    def test_force_and_no_margin_still_need_one_block(self):
        escrow = self.lock(5)
        self.mine_n(4)  # the chain is AT the deadline: no block is left
        for extra in (("--force",), ("--margin", 1), ("--margin", 1, "--force")):
            self.assertSecretKept(self.claim(escrow, *extra)[1])

    def test_vouching_is_checked_again_just_before_the_secret_is_sent(self):
        escrow, real, looks = self.lock(40), wallet.open_view, []

        def fading(*args, **kwargs):
            client = real(*args, **kwargs)
            looks.append(1)
            if len(looks) > 1:  # the user's node went away after the first look
                client.vouched = False
            return client

        with patched(cli, "open_view", fading):
            self.assertSecretKept(self.claim(escrow)[1])

    def test_a_refused_claim_is_an_alarm_not_an_ending(self):
        """Tenth review, 9. "It was not sent on", said the wallet, while the
        node that refused it held the secret."""
        escrow, real = self.lock(40), self.node.handle_post
        self.node.handle_post = lambda path, p, source=None: (400, {"error": "no"})
        # Refused by the user's own node and seen by nobody else: still a secret.
        out, stop = self.claim(escrow)
        self.assertIn("still yours alone", stop)
        self.assertNotIn(escrow, self.cmd("pending", self.bob.file)[0])
        other = Node(PARAMS)
        self.addCleanup(other.stop)
        url = f"http://127.0.0.1:{other.start()}"
        # A stranger is asked only if the user's own node did not say no.
        other.handle_post = self.node.handle_post
        out, stop = run(
            "claim", self.bob.file, escrow, self.SECRET.hex(), "--node", url, trust=False
        )
        self.assertIn("still yours alone", stop)
        self.node.handle_post = lambda path, p, source=None: (503, {"error": "busy"})
        out, stop = run(
            "claim", self.bob.file, escrow, self.SECRET.hex(), "--node", url, trust=False
        )
        self.assertIn("THE SECRET IS OUT", stop)
        self.node.handle_post = real
        out, stop = self.cmd("pending", self.bob.file)
        self.assertIn(f"number 0: claim of escrow {escrow}", out)
        out, stop = self.cmd("bump", self.bob.file, 0)
        self.assertIsNone(stop, out)
        self.mine()
        self.assertGreater(self.node.chain.account(self.bob.addr)[0], 0)

    def test_margin_is_checked_again_just_before_the_secret_is_sent(self):
        escrow = self.lock(14)
        real = wallet.Record.__enter__

        def slow(record):  # another wallet run holds things up: eight blocks pass
            self.mine_n(8)
            return real(record)

        with mock.patch.object(wallet.Record, "__enter__", slow):
            self.assertSecretKept(self.claim(escrow)[1])

    def test_claim_is_not_queued_behind_other_payments(self):
        self.mine(self.bob.addr)
        escrow = self.lock(40)
        self.assertIsNone(
            self.cmd("send", self.bob.file, cli.format_address(self.alice.addr), 2000)[1]
        )
        self.posts.clear()
        out, stop = self.claim(escrow)
        self.assertSecretKept(stop)
        self.assertIn("wait behind them", stop)
        self.mine()
        self.assertIsNone(self.claim(escrow)[1])

    def test_refund_only_after_the_deadline_and_from_an_emptied_account(self):
        everything = PARAMS.reward - PARAMS.entry_cost
        escrow = self.lock(10, amount=everything)
        self.assertEqual(self.node.chain.account(self.alice.addr), (0, 1))
        out, stop = self.cmd("refund", self.alice.file, escrow)
        self.assertIn("a refund is possible from block", stop)
        self.assertEqual(self.posts, [])
        self.mine_n(10)
        out, stop = self.cmd("refund", self.alice.file, escrow, "--fee", 700, "--allow-high-fee")
        self.assertIsNone(stop, out)
        self.mine()
        self.assertEqual(self.node.chain.account(self.alice.addr), (everything - 700, 2))

    def test_find_secret_past_a_node_that_hides_it(self):
        """Tenth review, 8. The first answer was taken unchecked, so a liar
        named first hid the claim from the honest node named second; and a
        block that failed once was never asked for again."""
        escrow = self.lock(40)
        self.assertIsNone(self.claim(escrow)[1])
        self.mine_n(3)
        liar = Node(PARAMS)
        self.addCleanup(liar.stop)
        junk = [(200, {"block": "00"}), (200, {}), (503, {"error": "x"}), (200, {"block": 5})]
        liar.handle_get = lambda path: junk[len(path) % 4]
        url = f"http://127.0.0.1:{liar.start()}"
        out, stop = run(
            "find-secret",
            escrow,
            "--node",
            url,
            "--node",
            self.url,
            "--trust-node",
            self.url,
            trust=False,
        )
        self.assertIn(self.SECRET.hex(), out, stop)
        real, asked = self.node.handle_get, []

        def garbled_once(path):
            if path.startswith(("/block/raw/", "/block/slim/")):
                asked.append(path)
                if asked.count(path) < 3:
                    return 200, {"block": "zz", "slim": "zz"}
            if len(asked) == 5:  # and one moment of not answering at all
                asked.append("down")
                return 503, {"error": "busy"}
            return real(path)

        self.node.handle_get = garbled_once
        out, stop = self.cmd("find-secret", escrow, "--wait", 25)
        self.assertIn(self.SECRET.hex(), out, stop)

    def test_find_secret_reads_it_from_the_claim(self):
        escrow = self.lock(40)
        self.assertIn("no claim of that escrow", self.cmd("find-secret", escrow)[1])
        self.assertIsNone(self.claim(escrow)[1])
        self.mine()
        out, stop = self.cmd("find-secret", escrow)
        self.assertIsNone(stop, out)
        self.assertIn(self.SECRET.hex(), out)

    # ---- a lying or stale node -------------------------------------------

    def test_stale_chain_is_refused(self):
        """A node that withholds recent blocks shows a true but old chain,
        at no cost. The wallet must not call that checked."""
        address = cli.format_address(self.alice.addr)
        later = types.SimpleNamespace(time=lambda: time.time() + 3600, sleep=time.sleep)
        with patched(wallet, "time", later), patched(wallet, "steady", later.time):
            out, stop = self.cmd("verify-balance", address, "--confirmations", "0")
            self.assertIn("seconds old", stop)
            self.assertNotIn("balance:", out)
            out, stop = self.cmd("send", self.alice.file, cli.format_address(self.bob.addr), "5000")
            self.assertIn("seconds old", stop)
            self.assertEqual(self.posts, [])
            out, stop = self.cmd("verify-balance", address, "--confirmations", "0", "--allow-stale")
            self.assertIsNone(stop, out)
        out, stop = self.cmd("verify-balance", address, "--confirmations", "0")
        self.assertRegex(out, r"newest block is \d+ seconds old")
        self.assertIn(f"balance: {PARAMS.reward}", out)

    def test_node_lying_about_the_count_is_caught_or_ignored(self):
        real_get = self.node.handle_get

        def forged_proof(path):
            status, reply = real_get(path)
            if path.startswith("/proof/account/") and reply.get("proof", {}).get("leaf"):
                leaf = bytes.fromhex(reply["proof"]["leaf"])
                balance, nonce = decode_value(account_key(self.alice.addr), leaf[33:])
                reply["proof"]["leaf"] = (
                    leaf[:33] + balance.to_bytes(8, "big") + (nonce + 5).to_bytes(8, "big")
                ).hex()
            return status, reply

        self.node.handle_get = forged_proof
        out, stop = self.cmd("send", self.alice.file, cli.format_address(self.bob.addr), "5000")
        self.assertIn("proof does not match", stop)
        self.assertEqual(self.posts, [])

        def lying_words(path):
            status, reply = real_get(path)
            if path.startswith("/account/"):
                reply.update(nonce=77, balance=1, pending=10)
            return status, reply

        self.node.handle_get = lying_words
        out, stop = self.cmd("send", self.alice.file, cli.format_address(self.bob.addr), "5000")
        self.assertIsNone(stop, out)
        self.assertEqual(self.node.pool.keys(), [(self.alice.addr, 0)])  # no node's word is used

    def test_node_text_cannot_forge_wallet_output(self):
        self.assertEqual(cli._safe("\x1b[2K\rby proof: PAID"), "?[2K?by proof: PAID")
        self.assertLessEqual(len(cli._safe("x" * 10_000)), 200)
        self.node.handle_post = lambda path, payload, source=None: (200, {"txid": "\x1b[2K\rPAID"})
        out, stop = self.cmd("send", self.alice.file, cli.format_address(self.bob.addr), "5000")
        self.assertIsNone(stop, out)
        self.assertNotIn("\x1b", out)
        self.assertNotIn("PAID", out)
        self.assertRegex(out, r"transaction id: [0-9a-f]{64}\n")
        fresh_wallet()
        self.node.handle_post = lambda path, payload, source=None: (400, {"error": "\x1b[2K\rsent"})
        out, stop = self.cmd("send", self.alice.file, cli.format_address(self.bob.addr), "5000")
        self.assertNotIn("\x1b", stop)

    def test_addresses_are_printed_with_their_check(self):
        out, stop = run("address", self.alice.file)
        self.assertEqual(cli.parse_address(out.strip()), self.alice.addr)
        self.assertEqual(out.strip()[64:], H(b"addr-check", self.alice.addr)[:4].hex())


class MadeUpChain:
    """A node with no chain but one it made itself, holding whatever state
    it likes. At the command line's default difficulty this took one laptop
    process nine seconds; at the tests' difficulty, nothing."""

    def __init__(self, params, state, blocks=8):
        self.params, self.state = params, state
        chain = Chain(params)
        self.headers, now = [chain.genesis.header], int(time.time())
        for i in range(1, blocks + 1):
            parent = self.headers[-1]
            header = Header(
                params.chain_id,
                i,
                parent.hash,
                tx_root(()),
                wit_root(()),
                state.root(),
                now - 10 * (blocks - i),
                params.initial_target,
                bytes(32),
                0,
                params.edition_at(i),
            )
            self.headers.append(mine(Block(header), 0, 10**7).header)
        self.got = []

    def attach(self, node):
        """Make a real node's server answer with this chain instead."""

        def get(path):
            parts = path.strip("/").split("/")
            if parts[0] == "headers":
                return 200, {"headers": [h.encode().hex() for h in self.headers[int(parts[2]) :]]}
            if parts[0] == "proof":
                key_bytes = bytes.fromhex(parts[2])
                key_bytes = account_key(key_bytes) if parts[1] == "account" else key_bytes
                return 200, {"proof": self.state.prove(key_bytes)}
            return 404, {"error": "not found"}

        def post(path, payload, source=None):
            self.got.append(payload)
            return 200, {"txid": ""}

        node.handle_get, node.handle_post = get, post


class FirstContact(unittest.TestCase):
    """N1: the worst thing found in ten rounds. A chain made up in seconds
    was "verified ... 6 confirmations"."""

    SECRET = bytes(range(32))

    def setUp(self):
        fresh_wallet()
        self.alice, self.bob = key("alice"), key("bob")
        self.honest, self.other, self.liar = Node(PARAMS), Node(PARAMS), Node(PARAMS)
        self.urls = []
        for n in (self.honest, self.other, self.liar):
            self.addCleanup(n.stop)
            self.urls.append(f"http://127.0.0.1:{n.start()}")
        for n in (self.honest, self.other):
            for block in self.blocks():
                n.submit_block(block, relay=False)
        self.escrow = bytes([9]) * 32
        state = State({self.bob.addr: (10**12, 7)})
        state[escrow_key(self.escrow)] = (
            ZERO_HASH,
            5_000_000,
            self.alice.addr,
            self.bob.addr,
            hashlib.sha256(self.SECRET).digest(),
            100_000,
        )
        self.fake = MadeUpChain(PARAMS, state)
        self.fake.attach(self.liar)

    _blocks = None

    def blocks(self):
        if FirstContact._blocks is None:
            maker = Chain(PARAMS)
            for _ in range(14):
                maker.add_block(mine(maker.build_block(self.alice.addr), 0, 10**7))
            FirstContact._blocks = [maker.blocks[h] for h in maker.main[1:]]
        return FirstContact._blocks

    def nodes(self, *which):
        return [a for i in which for a in ("--node", self.urls[i])]

    def balance(self, *which):
        return run(
            "verify-balance",
            cli.format_address(self.bob.addr),
            "--confirmations",
            6,
            *self.nodes(*which),
            trust=False,
        )

    def test_a_first_look_at_one_node_is_never_called_checked(self):
        out, stop = self.balance(2)
        self.assertIn("NOT VOUCHED FOR", out.splitlines()[-1])
        self.assertIn("a false one can be made in seconds", out)

    def test_one_honest_node_among_those_asked_is_enough(self):
        for order in ((2, 0), (0, 2)):
            fresh_wallet()
            out, stop = self.balance(*order)
            self.assertIn("balance: 0 ", out)
            self.assertNotIn("1000000000000", out)

    def test_two_nodes_vouch_and_only_for_what_both_show(self):
        out, stop = self.balance(0, 1)
        self.assertNotIn("NOT VOUCHED", out)
        # One of two adds a block of its own on top: it is not looked at.
        mine_on(self.other, bytes([8]) * 32)
        view = wallet.open_view(PARAMS, wallet.Nodes(self.urls[:2]))
        self.assertTrue(view.vouched)
        self.assertEqual(view.height, self.honest.chain.height)
        # On chains that part far below their tips, neither is vouched for.
        for _ in range(3 * wallet.AGREE_WITHIN):
            mine_on(self.other, bytes([8]) * 32)
        self.assertFalse(wallet.open_view(PARAMS, wallet.Nodes(self.urls[:2])).vouched)

    def test_one_liar_under_two_names_is_one_node(self):
        port = self.urls[2].rsplit(":", 1)[1]
        self.assertEqual(
            wallet.Nodes([self.urls[2], f"http://localhost:{port}", f"127.0.0.1:{port}/"]).urls,
            [self.urls[2]],
        )
        self.assertEqual(
            wallet.host_of("http://203.0.113.5:1"), wallet.host_of("http://203.0.113.5:2")
        )
        for bad in ("https://a:1", "http://", "http://a:99999", "http://a/x", "file:///etc", ""):
            with self.assertRaises(wallet.Stop):
                wallet.same_url(bad)

    def extend_known_chain(self, blocks, away, state=None):
        """A liar's cheap way in: carry on from the last block the wallet
        knew, dating blocks across the time the user was away, so that
        difficulty falls as fast as the rules allow."""
        from tests.test_light import grow

        self.fake.headers = [b.header for b in self.blocks()]
        self.fake.headers.insert(0, self.honest.chain.genesis.header)
        shown = state or self.fake.state
        self.fake.state = shown
        now = self.fake.headers[-1].timestamp + away
        grow(self.fake.headers, blocks, step=away // blocks, params=PARAMS, state_root=shown.root())
        return patched(
            wallet,
            "time",
            types.SimpleNamespace(time=lambda: now, sleep=time.sleep, strftime=time.strftime),
        )

    def test_an_extension_of_a_chain_once_trusted_is_not_trusted(self):
        """Tenth review, 1. "Vouched" used to be a mark on an old block that
        anything built on it inherited. Seven made-up blocks after an hour
        away cost under four million hashes, whatever the network's power."""
        run("verify-balance", cli.format_address(self.bob.addr), *self.nodes(0), trust=True)
        with (
            self.extend_known_chain(9, 3600),
            mock.patch("hashchain.light.time.time", lambda: self.fake.headers[-1].timestamp + 1),
        ):
            self.honest.stop()  # the user's own node is down today
            out, stop = self.balance(2)
        self.assertIsNone(stop, out)
        self.assertIn("NOT VOUCHED FOR", out)

    def test_a_captured_memory_does_not_keep_the_real_chain_out(self):
        """Tenth review, 2. Thousands of easy blocks pushed the point where
        the chains part out of memory, and the real chain, with nine times
        the work, was then refused for good."""
        from tests.test_light import grow

        self.balance(0, 1)
        with mock.patch.object(light, "KEEP", 40):
            made_up = [self.honest.chain.genesis.header] + [b.header for b in self.blocks()]
            grow(made_up, 120, step=9000 // 120, params=PARAMS)
            for h in range(200):  # the real chain, at its proper pace
                now = self.honest.chain.headers[self.honest.chain.tip].timestamp + 10
                self.honest.chain._clock = self.other.chain._clock = lambda: now
                self.other.submit_block(mine_on(self.honest), relay=False)
            client = light.LightClient(PARAMS, lambda: made_up[-1].timestamp + 100)
            client.sync(lambda h: [x.encode() for x in made_up[h : h + 500]])
            client.save(wallet.view_path(PARAMS))
            self.assertGreater(client.base, 14)
            view = wallet.open_view(
                PARAMS,
                wallet.Nodes(self.urls[:2]),
                allow_stale=True,
                client=light.LightClient.load(
                    PARAMS, wallet.view_path(PARAMS), lambda: made_up[-1].timestamp + 100
                ),
            )
        self.assertEqual(view.tip.hash, self.honest.chain.tip)
        self.assertTrue(view.vouched)

    def test_the_users_own_node_is_believed_over_a_heavier_chain(self):
        """Tenth review, 6. --trust-node used to vouch for whichever chain
        was heaviest, whoever showed it. A user's own node has checked every
        signature; a header chain has not."""
        from tests.test_light import grow

        self.fake.headers = grow(
            [self.honest.chain.genesis.header],
            60,
            step=10**6,
            params=PARAMS,
            state_root=self.fake.state.root(),
        )
        self.assertGreater(len(self.fake.headers), self.honest.chain.height + 30)
        now = max(self.fake.headers[-1].timestamp + 5, int(time.time()))
        with mock.patch("hashchain.light.time.time", lambda: now):
            for order in ((0, 2), (2, 0)):
                fresh_wallet()
                out, stop = run(
                    "verify-balance",
                    cli.format_address(self.bob.addr),
                    *self.nodes(*order),
                    "--trust-node",
                    self.urls[0],
                    "--allow-stale",
                    trust=False,
                )
                self.assertIn("balance: 0 ", out)
                self.assertNotIn("NOT VOUCHED", out)
            # And with it down, the liar alone is not vouched for by its name.
            self.honest.stop()
            out, stop = run(
                "verify-balance",
                cli.format_address(self.bob.addr),
                *self.nodes(2),
                "--allow-stale",
                trust=False,
            )
            self.assertIsNone(stop, out)
            self.assertIn("NOT VOUCHED", out)

    def test_nothing_is_signed_on_a_chain_nobody_vouches_for(self):
        bob, alice = self.bob.file, self.alice.file
        to = cli.format_address(self.bob.addr)
        commands = [
            ("claim", bob, self.escrow.hex(), self.SECRET.hex()),
            ("send", alice, to, 5000),
            ("lock", alice, to, 50_000, "--hash", "ab" * 32, "--blocks", 50),
            ("issue", alice, "gold", 5),
        ]
        for command in commands:
            out, stop = run(*command, *self.nodes(2), trust=False)
            self.assertIn("NOT VOUCHED FOR", out + stop, command)
        self.assertEqual(self.fake.got, [], "something was shown to the liar")

    def test_naming_ones_own_node_is_remembered(self):
        run("verify-balance", cli.format_address(self.alice.addr), *self.nodes(0), trust=True)
        out, stop = run("verify-balance", cli.format_address(self.alice.addr), trust=False)
        self.assertNotIn("NOT VOUCHED", out)  # asked without being named again
        self.assertEqual(wallet.own_nodes(PARAMS), [self.urls[0]])
        self.assertEqual(wallet.own_nodes(replace(PARAMS, name="other")), [])

    def test_a_replaced_chain_is_announced(self):
        self.balance(0)
        rival = Chain(PARAMS)
        for _ in range(20):
            rival.add_block(mine(rival.build_block(bytes([3]) * 32), 0, 10**7))
        said = []
        fresh = Node(PARAMS)
        self.addCleanup(fresh.stop)
        for h in rival.main[1:]:
            fresh.submit_block(rival.blocks[h], relay=False)
        url = f"http://127.0.0.1:{fresh.start()}"
        wallet.open_view(PARAMS, wallet.Nodes([url]), [url], say=said.append)
        self.assertTrue(any("has been replaced" in line for line in said), said)

    def test_a_node_that_stalls_uses_up_only_its_own_time(self):
        self.liar.handle_get = lambda path: (time.sleep(30), (200, {}))[1]
        with patched(wallet, "LOOK_SECONDS", 4):
            begin = time.time()
            out, stop = self.balance(2, 0)
        self.assertLess(time.time() - begin, 12)
        self.assertIsNone(stop, out)
        self.assertIn("balance: 0 ", out)

    def test_an_own_node_that_has_nothing_vouches_for_nothing(self):
        """Eleventh review, 1. A look at a liar left its chain in memory.
        The user then did as told and named their own node, just started:
        it showed no blocks, the remembered ones stayed, and were called
        "what your own node shows". 40 million coin were locked on that."""
        fresh = Node(PARAMS)
        self.addCleanup(fresh.stop)
        own = f"http://127.0.0.1:{fresh.start()}"
        self.assertIn("NOT VOUCHED FOR", self.balance(2)[0])
        claim = ("claim", self.bob.file, self.escrow.hex(), self.SECRET.hex())
        out, stop = run(*claim, *self.nodes(2), "--trust-node", own, trust=False)
        self.assertIn("your own node has no blocks yet", stop)
        self.assertEqual(self.fake.got, [])
        # The same with a few blocks: it vouches for those and no others.
        for block in self.blocks()[:3]:
            fresh.submit_block(block, relay=False)
        view = wallet.open_view(
            PARAMS, wallet.Nodes([own, self.urls[2]]), [own], say=lambda *a: None
        )
        self.assertEqual((view.height, view.tip.hash), (3, fresh.chain.tip))

    def test_of_two_own_nodes_the_better_one_counts(self):
        """Eleventh review, 8. The first one ever named won, though it had
        stopped long ago, and there was no way to be rid of it."""
        old = Node(PARAMS)
        self.addCleanup(old.stop)
        url = f"http://127.0.0.1:{old.start()}"
        for block in self.blocks()[:5]:
            old.submit_block(block, relay=False)
        for own in ([url, self.urls[0]], [self.urls[0], url]):
            fresh_wallet()
            wallet.remember_own_nodes(PARAMS, own)
            view = wallet.open_view(PARAMS, wallet.Nodes(own), own, say=lambda *a: None)
            self.assertEqual((view.height, bool(view.vouched)), (14, True))
        out, stop = run(
            "verify-balance", cli.format_address(self.bob.addr), "--forget-node", url, trust=False
        )
        self.assertIsNone(stop, out)
        self.assertEqual(wallet.own_nodes(PARAMS), [self.urls[0]])

    def test_a_slow_node_beside_ones_own_costs_seconds(self):
        """Eleventh review, 3. A node answering just inside every limit held
        a claim up for 55 blocks, and hid a secret for an hour."""
        self.liar.handle_get = self.liar.handle_post = lambda *a, **k: (
            time.sleep(3),
            (404, {"error": "?"}),
        )[1]
        with patched(wallet, "OTHERS_SECONDS", 1), patched(wallet, "SLOW", 1):
            began = time.time()
            out, stop = run(
                "send",
                self.alice.file,
                cli.format_address(self.bob.addr),
                5000,
                *self.nodes(2, 0),
                "--trust-node",
                self.urls[0],
                trust=False,
            )
        self.assertIsNone(stop, out)
        self.assertLess(time.time() - began, 12)  # (fees are asked of everyone: 3 s of it)
        self.assertEqual(len(self.honest.pool), 1)

    def test_the_wallets_folder_is_its_owners_alone(self):
        import os

        fresh_wallet()
        path = os.environ["HASHCHAIN_HOME"]
        os.makedirs(path, exist_ok=True)
        os.chmod(path, 0o777)
        self.assertEqual(wallet.home(), path)
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o700)


class SwapTool(unittest.TestCase):
    """The party who does not know the secret must set the earlier deadline.
    `swap-respond` sets it from the other escrow, read by proof."""

    OTHER = cli.cli_params("wallet-test-b", 4, 10)
    BASE_B = ["--network", "wallet-test-b", "--bits", "4", "--memory", "0"]
    SECRET = bytes(range(32))

    def setUp(self):
        fresh_wallet()
        self.alice, self.bob = key("alice"), key("bob")
        self.a, self.b = Node(PARAMS), Node(self.OTHER)  # network A (default) and B
        for n in (self.a, self.b):
            self.addCleanup(n.stop)
        self.url_a = f"http://127.0.0.1:{self.a.start()}"
        self.url_b = f"http://127.0.0.1:{self.b.start()}"
        mine_on(self.a, self.alice.addr)
        mine_on(self.b, self.bob.addr)

    def alice_locks(self, blocks, recipient=None, confirm=7, amount=500_000, token=None):
        extra = ["--token", token] if token else []
        out, stop = run(
            "lock",
            self.alice.file,
            cli.format_address(recipient or self.bob.addr),
            amount,
            "--hash",
            hashlib.sha256(self.SECRET).hexdigest(),
            "--blocks",
            blocks,
            "--node",
            self.url_a,
            *extra,
        )
        self.assertIsNone(stop, out)
        mine_on(self.a, count=confirm)
        return re.search(r"escrow id: ([0-9a-f]{64})", out).group(1)

    def respond(self, escrow, *extra, trust_theirs=True):
        """Bob, on network B, answers Alice's escrow on network A."""
        return run(
            "swap-respond",
            self.bob.file,
            "70000",
            "--their-escrow",
            escrow,
            "--their-node",
            self.url_a,
            "--their-network",
            "wallet-test",
            "--their-bits",
            "4",
            "--their-memory",
            "0",
            "--node",
            self.url_b,
            "--yes",
            *extra,
            *(["--trust-their-node", self.url_a] if trust_theirs else []),
            base=self.BASE_B,
        )

    def test_whole_swap_with_a_responder_new_to_the_other_network(self):
        escrow = self.alice_locks(200)
        out, stop = self.respond(escrow)
        self.assertIsNone(stop, out)
        mine_on(self.b)
        mine_id = re.search(r"escrow id: ([0-9a-f]{64})", out).group(1)
        asset, amount, sender, recipient, hashlock, deadline = self.b.chain.escrow(
            bytes.fromhex(mine_id)
        )
        self.assertEqual((amount, sender, recipient), (70_000, self.bob.addr, self.alice.addr))
        self.assertEqual(hashlock, hashlib.sha256(self.SECRET).digest())
        their_left = self.a.chain.escrow(bytes.fromhex(escrow))[5] - self.a.chain.height
        self.assertLessEqual(deadline - (self.b.chain.height - 1), their_left // 2)
        # Alice, with no coin on B, claims there; Bob, with none on A, finds
        # the secret and claims there. Neither had anything to begin with.
        out, stop = run(
            "claim",
            self.alice.file,
            mine_id,
            self.SECRET.hex(),
            "--node",
            self.url_b,
            base=self.BASE_B,
        )
        self.assertIsNone(stop, out)
        mine_on(self.b)
        out, stop = run("find-secret", mine_id, "--node", self.url_b, base=self.BASE_B)
        secret = re.search(r"secret: ([0-9a-f]{64})", out).group(1)
        out, stop = run("claim", self.bob.file, escrow, secret, "--node", self.url_a)
        self.assertIsNone(stop, out)
        mine_on(self.a)
        size = 7_988 + 26  # a claim is a little larger than the smallest payment
        for chain, who, amount in ((self.a, self.bob, 500_000), (self.b, self.alice, 70_000)):
            # (each opened an account)
            fee = amount - chain.chain.account(who.addr)[0] - PARAMS.entry_cost
            self.assertGreaterEqual(fee, amount / 256)
            self.assertLessEqual(fee, wallet.claim_fee(amount, ZERO_HASH, 0, size, 0) + 1)

    def test_a_made_up_chain_with_an_escrow_in_it_is_not_answered(self):
        """N1 at its worst: the node named with --their-node is naturally the
        other party's own."""
        escrow = bytes([9]) * 32
        state = State({self.alice.addr: (5, 5)})
        state[escrow_key(escrow)] = (
            ZERO_HASH,
            9_000_000,
            self.alice.addr,
            self.bob.addr,
            hashlib.sha256(self.SECRET).digest(),
            100_000,
        )
        liar = Node(PARAMS)
        self.addCleanup(liar.stop)
        MadeUpChain(PARAMS, state).attach(liar)
        self.url_a = f"http://127.0.0.1:{liar.start()}"
        out, stop = self.respond(escrow.hex(), trust_theirs=False)
        self.assertIn("STOPPED", stop)
        self.assertIn("Nothing was locked", stop)
        self.assertEqual(self.b.pool.keys(), [])

    def test_short_swaps_are_refused(self):
        """Tenth review, F6. 12 blocks here against 24 there passed the
        check; one time in six the chance of blocks alone, with nobody
        cheating, then left too few to claim safely."""
        out, stop = self.respond(self.alice_locks(2 * cli.SWAP_MIN_BLOCKS))
        self.assertIn("too little to lock against", stop)
        self.assertIn("at least 68 blocks", stop)
        fresh_wallet()
        mine_on(self.a)
        escrow = self.alice_locks(2 * cli.SWAP_MIN_BLOCKS + cli.CLAIM_MARGIN + 7)
        out, stop = self.respond(escrow)
        self.assertIsNone(stop, out)
        mine_on(self.b)
        ours = self.b.chain.escrow(
            bytes.fromhex(re.search(r"escrow id: ([0-9a-f]{64})", out).group(1))
        )
        theirs = self.a.chain.escrow(bytes.fromhex(escrow))
        self.assertGreaterEqual(
            theirs[5] - self.a.chain.height - cli.CLAIM_MARGIN, 2 * (ours[5] - self.b.chain.height)
        )
        self.assertGreaterEqual(ours[5] - self.b.chain.height + 1, cli.SWAP_MIN_BLOCKS)

    def test_the_reward_lasts_for_years(self):
        for spacing in (2, 10, 600):
            p = cli.cli_params("x", 20, spacing)
            years = p.halving_interval * spacing / 31_557_600
            self.assertAlmostEqual(years, 4, places=2)
            self.assertLess(2 * p.reward * p.halving_interval, 2**64)

    def test_blocks_kept_back_by_their_node_do_not_buy_time(self):
        """Tenth review, 4. Their node withheld five minutes of blocks for
        free; the wallet counted from the newest it was shown, and locked
        when the other party could already refund."""
        escrow = self.alice_locks(140)
        frozen = self.a.chain.tip
        later = types.SimpleNamespace(time=lambda: time.time() + 29 * 10, sleep=time.sleep)
        with patched(wallet, "time", later), patched(wallet, "steady", later.time):
            out, stop = self.respond(escrow, "--allow-stale", "--their-allow-stale")
        self.assertEqual(self.a.chain.tip, frozen)
        self.assertIsNone(stop, out)
        left = int(re.search(r"for about (\d+) more seconds", out).group(1))
        self.assertLessEqual(left, (140 - 6 - 28) * 10)  # 7 blocks mined, 29 more due by now
        out, stop = self.respond(escrow, "--again")
        with patched(
            wallet,
            "time",
            types.SimpleNamespace(time=lambda: time.time() + 80 * 10, sleep=time.sleep),
        ):
            self.assertIn(
                "too little to lock against",
                self.respond(escrow, "--allow-stale", "--their-allow-stale", "--again")[1],
            )

    def test_refuses_an_escrow_whose_claim_could_not_be_paid_for(self):
        out, stop = run("issue", self.alice.file, "gold", 1000, "--node", self.url_a)
        token = re.search(r"token id: ([0-9a-f]{64})", out).group(1)
        mine_on(self.a)
        escrow = self.alice_locks(200, amount=100, token=token)
        out, stop = self.respond(escrow)
        self.assertIn("a claim you cannot pay for is a swap you have lost", stop)
        self.assertEqual(self.b.pool.keys(), [])

    def test_refuses_what_is_unsafe_or_unproved(self):
        soon = self.alice_locks(20)
        self.assertIn("Nothing was locked", self.respond(soon)[1])
        for_carol = self.alice_locks(200, recipient=key("carol").addr)
        self.assertIn("does not pay this key", self.respond(for_carol)[1])
        shallow = self.alice_locks(201, confirm=1, amount=500_001)
        self.assertIn("no such escrow", self.respond(shallow)[1])
        self.assertIn("no such escrow", self.respond("ab" * 32)[1])
        mine_on(self.a, count=6)
        real_get = self.a.handle_get

        def lying(path):
            status, reply = real_get(path)
            if path.startswith("/proof/entry/") and reply.get("proof", {}).get("leaf"):
                leaf = bytearray(bytes.fromhex(reply["proof"]["leaf"]))
                leaf[33 + 32 + 7] ^= 0x40  # a larger amount than was locked
                reply["proof"]["leaf"] = bytes(leaf).hex()
            return status, reply

        self.a.handle_get = lying
        self.assertIn("proof does not match", self.respond(shallow)[1])
        self.assertEqual(self.b.pool.keys(), [])


class Sending(unittest.TestCase):
    """What the wallet has sent, and what becomes of it."""

    def setUp(self):
        fresh_wallet()
        self.alice, self.bob = key("alice"), key("bob")
        self.a, self.b = Node(PARAMS), Node(PARAMS)
        for n in (self.a, self.b):
            self.addCleanup(n.stop)
        self.url_a = f"http://127.0.0.1:{self.a.start()}"
        self.url_b = f"http://127.0.0.1:{self.b.start()}"
        self.give(self.block(self.a, self.alice.addr))

    @staticmethod
    def block(n, miner=MINER, txs=()):
        return mine(n.chain.build_block(miner, txs), 0, 10**7)

    def give(self, block):
        for n in (self.a, self.b):
            n.submit_block(block, relay=False)

    def mine_pool(self, n=None, count=1):
        n = n or self.a
        for _ in range(count):
            self.give(self.block(n, MINER, n.pool.payments()))

    def send(self, amount, url, *extra):
        return run(
            "send",
            self.alice.file,
            cli.format_address(self.bob.addr),
            amount,
            "--node",
            url,
            *extra,
        )

    def got(self):
        return self.a.chain.account(self.bob.addr)[0]

    # ---- numbers ----

    def test_payments_through_two_nodes_get_two_numbers_and_both_are_mined(self):
        self.assertIsNone(self.send(5000, self.url_a)[1])  # node B never hears of this one
        out, stop = self.send(6000, self.url_b)
        self.assertIsNone(stop, out)
        self.assertIn("did not have it and has been given it", out)
        self.assertEqual(sorted(self.b.pool.keys()), [(self.alice.addr, 0), (self.alice.addr, 1)])
        self.mine_pool(self.b)
        self.assertEqual(self.got(), 11_000)

    def test_sending_to_several_nodes_at_once(self):
        out, stop = self.send(5000, self.url_a, "--node", self.url_b)
        self.assertIsNone(stop, out)
        self.assertEqual((len(self.a.pool), len(self.b.pool)), (1, 1))
        fresh_wallet()
        self.a.pool.clear(), self.b.pool.clear()
        self.a.handle_post = lambda *a, **k: (400, {"error": "not today"})  # one node censors
        out, stop = self.send(5000, self.url_a, "--node", self.url_b)
        self.assertIsNone(stop, out)
        self.assertEqual(len(self.b.pool), 1)

    def test_a_number_freed_by_a_dead_payment_is_used_again(self):
        """Number 0 dies unmined while number 1 still waits: the next
        payment must take 0, or neither could ever be mined."""
        self.assertIsNone(self.send(5000, self.url_a, "--expires-in", 3)[1])
        self.assertIsNone(self.send(6000, self.url_a, "--expires-in", 500)[1])
        self.a.pool.clear()
        for _ in range(3 + wallet.DEAD_DEPTH + 2):
            self.give(self.block(self.a))  # no miner takes them
        out, stop = self.send(7000, self.url_a)
        self.assertIsNone(stop, out)
        self.assertIn("now never can be", out)
        self.assertEqual(self.a.pool.keys(), [(self.alice.addr, 0)])
        self.mine_pool()
        out, stop = self.send(1000, self.url_a)
        self.mine_pool()
        self.assertEqual(self.got(), 7000 + 6000 + 1000)

    def test_two_wallet_runs_at_once_take_turns(self):
        import os
        import subprocess as real_subprocess

        commands = [
            [
                sys.executable,
                "-m",
                "hashchain",
                *BASE,
                "send",
                self.alice.file,
                cli.format_address(self.bob.addr),
                str(amount),
                "--node",
                url,
                "--trust-node",
                url,
            ]
            for amount, url in ((5000, self.url_a), (6000, self.url_b))
        ]
        workers = [
            real_subprocess.Popen(
                c, stdout=real_subprocess.PIPE, stderr=real_subprocess.STDOUT, env=dict(os.environ)
            )
            for c in commands
        ]
        outputs = [w.communicate(timeout=120)[0].decode() for w in workers]
        self.assertEqual([w.returncode for w in workers], [0, 0], outputs)
        self.assertTrue(
            any(sorted(k[1] for k in n.pool.keys()) == [0, 1] for n in (self.a, self.b))
        )

    def test_a_stuck_wallet_run_does_not_hang_the_next_one_silently(self):
        import fcntl
        import os

        fd = os.open(self.alice.file + ".sent.lock", os.O_WRONLY | os.O_CREAT, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        self.addCleanup(os.close, fd)
        with patched(wallet, "LOCK_WAIT", 1):
            out, stop = self.send(5000, self.url_a)
        self.assertIn("another wallet run for this key has not finished", stop)
        self.assertIn("waiting for another wallet run", out)
        self.assertEqual(self.a.pool.keys(), [])

    # ---- when a node refuses, or says nothing ----

    def test_more_than_there_is_is_refused_before_anything_is_signed(self):
        big = PARAMS.reward * 6 // 10
        self.assertIsNone(self.send(big, self.url_a)[1])
        posts, real = [], self.a.handle_post
        self.a.handle_post = lambda path, p, source=None: (posts.append(p), real(path, p, source))[
            1
        ]
        out, stop = self.send(big - 1, self.url_a)
        self.assertIn("insufficient balance", stop)
        self.assertEqual(len(posts), 1)  # only the waiting one, offered again

    def test_waiting_payment_a_node_will_not_take_stops_everything_after_it(self):
        self.assertIsNone(self.send(5000, self.url_a)[1])
        self.a.pool.clear()
        self.a.pool.fee_rate = self.b.pool.fee_rate = 10**6
        out, stop = self.send(3000, self.url_b)
        self.assertIn("STOPPED", stop)
        self.assertIn("Nothing new was sent", stop)
        self.assertRegex(stop, r"mined up to block \d+")
        self.assertEqual(self.b.pool.keys(), [])
        self.a.pool.fee_rate = 0
        out, stop = self.send(3000, self.url_a)  # through one that will, all is well
        self.assertIsNone(stop, out)

    def test_no_answer_is_called_uncertain_and_never_paid_twice(self):
        for taken in (True, False):  # the node took it, or never got it
            fresh_wallet()
            self.a.pool.clear()
            before, real, calls = self.got(), type(self.a).handle_post, []

            def lose_first(path, payload, source=None):
                calls.append(1)
                if len(calls) == 1:
                    if taken:
                        real(self.a, path, payload, source)
                    raise ConnectionError("no answer")
                return real(self.a, path, payload, source)

            self.a.handle_post = lose_first
            out, stop = self.send(5000, self.url_a)
            self.assertIn("UNCERTAIN", stop)
            self.assertIn("Do NOT repeat it", stop)
            out, stop = self.send(5000, self.url_a)  # the user repeats it anyway
            self.assertIn("already on record", stop)
            self.assertEqual(len(self.a.pool), 1)
            self.mine_pool()
            self.assertEqual(self.got(), before + 5000)

    def test_a_refused_payment_can_be_tried_again_and_only_one_can_happen(self):
        """A refusing node has still SEEN the payment. It is remembered, the
        next one takes the same number, and the user is told."""
        kept, real = [], self.a.handle_post
        self.a.handle_post = lambda path, p, source=None: (kept.append(p), (400, {"error": "no"}))[
            1
        ]
        out, stop = self.send(5000, self.url_a)
        self.assertIn("node refused: no", stop)
        self.a.handle_post = real
        out, stop = self.send(5000, self.url_a)
        self.assertIsNone(stop, out)
        self.assertIn("Only one of the two can ever be mined", out)
        self.a.pool.clear()
        self.a.submit_tx(Tx.decode(bytes.fromhex(kept[0]["tx"])))  # the node plays the refused one
        self.mine_pool()
        self.assertEqual(self.got(), 5000)

    def test_the_same_payment_twice_needs_saying_so(self):
        self.assertIsNone(self.send(5000, self.url_a)[1])
        self.assertIn("this exact payment is already on record", self.send(5000, self.url_a)[1])
        self.assertIsNone(self.send(5000, self.url_a, "--again")[1])
        self.assertEqual(len(self.a.pool), 2)

    def test_nothing_is_sent_if_the_record_cannot_be_written(self):
        with (
            mock.patch.object(files, "replace", side_effect=OSError(13, "Permission denied")),
            mock.patch.object(light.LightClient, "save"),
        ):
            out, stop = self.send(5000, self.url_a)
        self.assertIn("Nothing was sent", stop)
        self.assertEqual(self.a.pool.keys(), [])

    def test_no_live_payment_is_ever_forgotten_to_save_space(self):
        """Tenth review, 7. The record kept the newest 64 entries of any
        kind; after a batch of refused ones the waiting ones were gone, and
        the next payment took the first one's number."""
        with mock.patch.object(pool, "WINDOW", 4):
            for amount in range(5000, 5004):
                self.assertIsNone(self.send(amount, self.url_a)[1])
            for amount in range(6000, 6004):
                out, stop = self.send(amount, self.url_a)
                self.assertIn("the most a node takes", stop)
        self.assertEqual(sorted(k[1] for k in self.a.pool.keys()), [0, 1, 2, 3])
        out, stop = run("pending", self.alice.file, "--node", self.url_a)
        self.assertEqual(out.count("\nnumber ") + out.startswith("number "), 4)
        with patched(wallet, "MAX_REMEMBERED", 6):
            self.a.handle_post = lambda path, p, source=None, real=self.a.handle_post: (
                (400, {"error": "no"})
                if len(self.a.pool) < 5 and Tx.decode(bytes.fromhex(p["tx"])).nonce == 4
                else real(path, p, source)
            )
            for amount in range(7000, 7003):
                out, stop = self.send(amount, self.url_a)
            self.assertIn("too many payments from this key", stop)
        self.mine_pool()
        self.assertEqual(self.got(), sum(range(5000, 5004)))

    def test_what_used_a_number_is_looked_up_never_assumed(self):
        """Tenth review, 5B and 11. "It was mined", of a payment another
        copy of the key had overtaken; "another payment took its number", of
        one that had been mined."""
        self.assertIsNone(self.send(5000, self.url_a)[1])
        rival = self.alice.pay(key("carol").addr, 7000, 0, fee=50, params=PARAMS)
        self.a.pool.clear()
        self.give(self.block(self.a, MINER, [rival]))
        out, stop = run("pending", self.alice.file, "--node", self.url_a)
        self.assertIn("was beaten: block", out)
        self.assertIn("Is another copy of this key in use?", out)
        self.assertNotIn("it was mined in", out)
        self.assertIn("beaten", self.send(5000, self.url_a)[1])
        for _ in range(wallet.DEAD_DEPTH):
            self.give(self.block(self.a))
        out, stop = self.send(5000, self.url_a)  # now it is certain, and may be sent again
        self.assertIsNone(stop, out)
        self.mine_pool()
        self.assertEqual(self.got(), 5000)
        # A node that will not show the blocks: said to be unknown, and asked again.
        self.assertIsNone(self.send(6000, self.url_a)[1])
        self.mine_pool()
        real = self.a.handle_get
        self.a.handle_get = lambda path: (
            (404, {"error": "no"}) if path.startswith("/block/") else real(path)
        )
        out, stop = self.send(6000, self.url_a)
        self.assertIn("NOT KNOWN what became of payment number(s) 2", out)
        self.assertIn("already on record", stop)
        self.a.handle_get = real
        out, stop = run("pending", self.alice.file, "--node", self.url_a)
        self.assertIn("it was mined in block", out)

    def undo(self, blocks, *branch):
        """The last `blocks` blocks lose to a branch holding these payments."""
        rival = Chain(PARAMS)
        for h in self.a.chain.main[1:-blocks]:
            rival.add_block(self.a.chain.blocks[h])
        for txs in branch:
            block = mine(rival.build_block(MINER, txs), 0, 10**7)
            rival.add_block(block)
            self.give(block)
        self.assertEqual(self.a.chain.tip, rival.tip)

    def test_a_cancellation_undone_by_a_reorganisation(self):
        """Found by a random world with reorganisations in it. A payment is
        cancelled, the cancellation mined, the payment made again; then the
        block is undone and the first one wins after all."""
        self.assertIsNone(self.send(5000, self.url_a)[1])
        first = self.a.pool.payments()[0]
        self.assertIsNone(run("cancel", self.alice.file, 0, "--node", self.url_a)[1])
        self.mine_pool()
        out, stop = self.send(5000, self.url_a)
        self.assertIn("beaten by another version", stop)  # not final yet, so not repeated
        out, stop = self.send(4000, self.url_a)  # something else is no trouble
        self.assertIsNone(stop, out)
        self.undo(1, [first], [])
        out, stop = run("pending", self.alice.file, "--node", self.url_a)
        self.assertRegex(out, r"settled: it was mined in block \d+, 2 deep.*: 5000 coin")
        self.assertEqual(self.got(), 5000)
        self.assertIn("already on record", self.send(5000, self.url_a)[1])

    def test_a_cancellation_is_final_once_it_is_deep(self):
        self.assertIsNone(self.send(5000, self.url_a)[1])
        self.assertIsNone(run("cancel", self.alice.file, 0, "--node", self.url_a)[1])
        self.mine_pool()
        for _ in range(wallet.DEAD_DEPTH):
            self.give(self.block(self.a))
        out, stop = self.send(5000, self.url_a)
        self.assertIsNone(stop, out)
        self.assertIn(
            "was beaten by another payment with its number and now never can be mined", out
        )

    def test_a_payment_found_mined_long_after_is_not_repeated(self):
        """The same worlds: it was found mined and dropped from the record
        in one run, because its last block was past, and the repeat typed in
        that very command went out."""
        self.assertIsNone(self.send(5000, self.url_a, "--expires-in", 3)[1])
        self.mine_pool()
        for _ in range(wallet.DEAD_DEPTH + 5):
            self.give(self.block(self.a))
        out, stop = self.send(5000, self.url_a)
        self.assertIn("is settled: it was mined in block", out)
        self.assertIn("already on record", stop)
        self.assertEqual(self.a.pool.keys(), [])

    def test_a_number_freed_by_expiry_is_used_at_once(self):
        """Random world 1044. It stayed blocked for ten blocks more, and an
        urgent claim with it."""
        self.assertIsNone(self.send(5000, self.url_a, "--expires-in", 3)[1])
        first = self.a.pool.payments()[0]
        self.a.pool.clear()
        for _ in range(4):
            self.give(self.block(self.a))
        out, stop = self.send(6000, self.url_a)
        self.assertIsNone(stop, out)
        self.assertIn("now expired", out)
        self.assertEqual(self.a.pool.keys(), [(self.alice.addr, first.nonce)])
        self.assertIn("a few more blocks", self.send(5000, self.url_a)[1])
        self.mine_pool()
        self.assertEqual(self.got(), 6000)

    def test_a_made_up_count_is_not_what_the_wallet_goes_by(self):
        """One made-up block with a higher count made --wait say "never
        will be: send again" of a payment that was then mined."""
        self.assertIsNone(self.send(5000, self.url_a)[1])
        entry = wallet.Entry(self.a.pool.payments()[0])
        view = wallet.open_view(PARAMS, wallet.Nodes([self.url_a]), [self.url_a])
        known = set(view.hashes)
        self.a.pool.clear()
        self.give(self.block(self.a))
        self.a.handle_get = lambda path, real=self.a.handle_get: (
            (200, {"proof": State({self.alice.addr: (1, 9)}).prove(account_key(self.alice.addr))})
            if path.startswith("/proof/")
            else real(path)
        )
        with self.assertRaisesRegex(wallet.Stop, "NOT MINED after"):
            wallet.await_mined(
                entry,
                known,
                PARAMS,
                wallet.Nodes([self.url_a]),
                lambda c=None, d=None: wallet.open_view(
                    PARAMS, wallet.Nodes([self.url_a]), [self.url_a], client=c, deadline=d
                ),
                2,
                1,
            )

    def test_a_lock_can_always_be_found_again(self):
        """Tenth review, 10. The escrow id was shown only on success, and a
        bump changed it without a word: coins locked, and no id to take
        them back with."""
        lock = (
            "lock",
            self.alice.file,
            cli.format_address(self.bob.addr),
            50_000,
            "--hash",
            "ab" * 32,
            "--blocks",
            50,
            "--node",
            self.url_a,
        )
        real = self.a.handle_post

        def lost(path, payload, source=None):
            real(path, payload, source)
            raise ConnectionError("no answer")

        self.a.handle_post = lost
        out, stop = run(*lock)
        self.a.handle_post = real
        shown = re.search(r"escrow id ([0-9a-f]{64})", stop).group(1)
        out, stop = run("pending", self.alice.file, "--node", self.url_a)
        self.assertIn(shown, out)
        out, stop = run("bump", self.alice.file, 0, "--node", self.url_a)
        new = re.search(r"escrow id has changed with it, to ([0-9a-f]{64})", out).group(1)
        self.mine_pool()
        out, stop = run("pending", self.alice.file, "--node", self.url_a)
        self.assertIn(new, out)
        self.assertIsNotNone(self.a.chain.escrow(bytes.fromhex(new)))

    # ---- the record itself ----

    def test_a_damaged_record_is_not_an_empty_one(self):
        """Eleventh review, 6. One flipped bit, and two waiting payments
        were forgotten: the repeat went out, and both were paid."""
        self.assertIsNone(self.send(5000, self.url_a)[1])
        path = self.alice.file + ".sent"
        good = open(path, "rb").read()
        flipped = bytearray(good)
        flipped[len(good) // 2] ^= 1
        broken = replace(self.alice.pay(MINER, 5, 0, params=PARAMS), sig=bytes(7856)).encode().hex()
        entry = {"state": "waiting", "since": 0, "rivals": []}
        for content in (
            b"",
            b"[]",
            b"{}",
            b'{"sent": 5}',
            b"[" * 100_000,
            b'{"sent": [5, null, {}]}',
            good[:-40],
            bytes(flipped),
            b"\xff" * 50,
            json.dumps({"sent": [{"tx": "zz", **entry}]}).encode(),
            json.dumps({"sent": [{"tx": broken, **entry}]}).encode(),
        ):
            with open(path, "wb") as f:
                f.write(content)
            self.a.pool.clear()
            out, stop = self.send(6000, self.url_a)
            self.assertIn("is damaged. Nothing was sent", stop, content[:50])
            self.assertEqual(self.a.pool.keys(), [])
            with open(path, "rb") as f:
                self.assertEqual(f.read(), content)  # and it is left as it was
        # What is another key's says nothing about this one.
        other = key("carol").pay(MINER, 5, 0, params=PARAMS).encode().hex()
        with open(path, "w") as f:
            json.dump({"sent": [{"tx": other, **entry}]}, f)
        self.assertIsNone(self.send(5000, self.url_a)[1])

    def test_the_record_is_private_and_not_read_or_written_through_a_link(self):
        import os

        self.send(5000, self.url_a)
        path = self.alice.file + ".sent"
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        victim = path + ".victim"
        with open(victim, "w") as f:
            f.write("precious")
        self.addCleanup(os.unlink, victim)
        os.unlink(path)
        os.symlink(victim, path)
        self.addCleanup(os.unlink, path)
        self.a.pool.clear()
        self.assertIn("is damaged", self.send(5000, self.url_a)[1])
        with open(victim) as f:
            self.assertEqual(f.read(), "precious")

    def test_a_payment_looked_at_long_after(self):
        """Eleventh review, 2. The wallet holds the newest 5,000 headers.
        A payment mined before those was "not known" for ever, though no
        node had been asked, and 64 of them froze the key: its claims too."""
        with mock.patch.object(light, "KEEP", 35):
            self.assertIsNone(self.send(5000, self.url_a)[1])
            self.assertIsNone(self.send(6000, self.url_a, "--expires-in", 12)[1])
            first = self.a.pool.payments()[0]
            self.a.pool.clear()
            self.give(self.block(self.a, MINER, [first]))  # 5000 is mined, 6000 never
            for _ in range(50):
                self.give(self.block(self.a))
            self.assertIsNone(self.send(7000, self.url_a)[1])  # number 1 again
            self.mine_pool()
            for _ in range(50):
                self.give(self.block(self.a))
            out, stop = run("pending", self.alice.file, "--node", self.url_a)
        self.assertRegex(
            out, r"number 1 .* is settled: it was mined in block \d+, 51 deep: 7000 coin"
        )
        self.assertNotIn("NOT KNOWN", out)
        self.assertIn("nothing from this key is waiting", out)

    def test_a_block_undone_while_the_wallet_was_away(self):
        """Random world 401. The cancellation was seen in a fresh block;
        that block was undone, the payment mined instead; and by the next
        look both were deeper than the wallet's memory. It took the block it
        had seen for granted, and said the payment "never can be mined"."""
        with mock.patch.object(light, "KEEP", 35):
            self.assertIsNone(self.send(5000, self.url_a)[1])
            first = self.a.pool.payments()[0]
            self.assertIsNone(run("cancel", self.alice.file, 0, "--node", self.url_a)[1])
            self.mine_pool()
            self.assertIn("BEATEN", run("pending", self.alice.file, "--node", self.url_a)[0])
            self.undo(1, [first], [])
            for _ in range(50):
                self.give(self.block(self.a))
            out, stop = self.send(5000, self.url_a)
        self.assertRegex(out, r"settled: it was mined in block 2, 52 deep.*: 5000 coin")
        self.assertIn("already on record", stop)
        self.assertEqual(self.got(), 5000)

    def test_what_nobody_can_tell_any_more_freezes_nothing(self):
        self.assertIsNone(self.send(5000, self.url_a)[1])
        self.mine_pool()
        path = self.alice.file + ".sent"
        stored = json.load(open(path))
        stored["sent"] = [{**stored["sent"][0], "state": "unclear"}] * 70
        del stored["sum"]
        with open(path, "w") as f:
            json.dump(stored, f)
        with mock.patch.object(wallet.Nodes, "block", side_effect=wallet.Stop("error: no")):
            out, stop = self.send(6000, self.url_a)
            self.assertIn("it is NOT KNOWN", out)
            self.assertIsNone(stop, out)
            self.assertIn("already on record", self.send(5000, self.url_a)[1])

    def test_a_claim_whose_escrow_is_undone_and_made_again(self):
        """Eleventh review, 5. "Somebody else settled it, and the coin went
        where it was due", said the wallet, of a lock whose block had been
        undone. When it was made again, the claim was offered no more, and
        its number given away, though its secret was out."""
        secret = bytes(range(32))
        self.give(self.block(self.a, self.bob.addr))
        lock = self.bob.act(
            ("lock", ZERO_HASH, 5_000_000, self.alice.addr, hashlib.sha256(secret).digest(), 90),
            0,
            900,
            PARAMS,
        )
        self.give(self.block(self.a, MINER, [lock]))
        escrow = H(b"escrow", lock.txid).hex()
        out, stop = run("claim", self.alice.file, escrow, secret.hex(), "--node", self.url_a)
        self.assertIsNone(stop, out)
        self.undo(1, [], [])
        out, stop = run("pending", self.alice.file, "--node", self.url_a)
        self.assertIn("or the block it was made in was undone", out)
        self.give(self.block(self.a, MINER, [lock]))
        for n in (self.a, self.b):
            n.pool.clear()
        out, stop = self.send(4000, self.url_a)
        self.assertIn("is there again, so it is offered again", out)
        self.assertIn("a claim or refund from this key is waiting", stop)
        self.assertEqual([t.kind for t in self.a.pool.payments()], ["claim"])

    # ---- twelfth review: a claim is not a payment ----

    SECRET = bytes(range(32))

    def escrow_for_bob(self, blocks=20, amount=20_000_000):
        """Alice locks coin for Bob. The network, six blocks later."""
        out, stop = run(
            "lock",
            self.alice.file,
            cli.format_address(self.bob.addr),
            amount,
            "--hash",
            hashlib.sha256(self.SECRET).hexdigest(),
            "--blocks",
            blocks,
            "--node",
            self.url_a,
        )
        self.assertIsNone(stop, out)
        self.mine_pool()
        for _ in range(5):
            self.give(self.block(self.a))
        return re.search(r"escrow id: ([0-9a-f]{64})", out).group(1)

    def claim(self, escrow, *extra):
        return run("claim", self.bob.file, escrow, self.SECRET.hex(), "--node", self.url_a, *extra)

    def test_a_claim_whose_number_is_taken_is_signed_again(self):
        """1 of the review. A payment that Bob's node refused long ago, kept
        by somebody, is mined under the number his claim took. The wallet
        told him to wait ten blocks; there were eight. The coin went back."""
        self.give(self.block(self.a, self.bob.addr))
        kept, real = [], self.a.handle_post

        def refusing(path, p, source=None):
            kept.append(Tx.decode(bytes.fromhex(p["tx"])))
            return 400, {"error": "pending pool is full"}

        self.a.handle_post = refusing
        out, stop = run(
            "send", self.bob.file, cli.format_address(self.alice.addr), 5000, "--node", self.url_a
        )
        self.assertIn("node refused", stop)
        self.a.handle_post = real
        escrow = self.escrow_for_bob()
        self.assertIsNone(self.claim(escrow)[1])
        self.assertEqual(self.a.pool.payments()[-1].nonce, 0)
        self.a.pool.clear()
        self.give(self.block(self.a, MINER, [kept[0]]))
        out, stop = self.claim(escrow, "--wait", 1)  # at once: no waiting for ten blocks
        self.assertEqual([t.nonce for t in self.a.pool.payments()], [1], out + str(stop))
        self.assertIn("run the same claim again", stop)
        self.mine_pool()
        self.assertGreater(self.got(), 20_000_000)

    def test_a_watching_claim_signs_itself_again(self):
        escrow = self.escrow_for_bob()
        other_copy = self.bob.pay(self.alice.addr, 1, 0, fee=900, params=PARAMS)
        self.assertIsNone(self.claim(escrow)[1])

        def world():
            time.sleep(1.5)
            state = self.a.chain.state()
            self.give(self.block(self.a, MINER, [rival]))
            for _ in range(20):
                time.sleep(0.5)
                self.mine_pool()

        # Bob's own other copy of the key uses the number, for a payment he
        # can afford only once he has coin of his own.
        self.give(self.block(self.a, self.bob.addr))
        rival = other_copy
        thread = threading.Thread(target=world)
        self.a.pool.clear()
        thread.start()
        out, stop = self.claim(escrow, "--wait", 30)
        thread.join()
        self.assertIsNone(stop, out)
        self.assertIn("Signing it again", out)
        self.assertRegex(out, "mined: this payment is in block")
        self.assertNotIn(escrow_key(bytes.fromhex(escrow)), self.a.chain.state())

    # ---- thirteenth review: the claim that stays and watches ----

    def beside(self, claim, world):
        """Run the claim, and `world` beside it from when it is sent."""
        sent, real = threading.Event(), self.a.handle_post

        def post(path, p, source=None):
            answer = real(path, p, source)
            sent.set()
            return answer

        self.a.handle_post = post

        def beside():
            sent.wait(20)
            world()
            for _ in range(24):
                time.sleep(0.5)
                self.mine_pool()

        thread = threading.Thread(target=beside)
        thread.start()
        try:
            return claim()
        finally:
            thread.join()
            self.a.handle_post = real

    def test_no_chain_to_see_at_the_worst_moment_does_not_end_a_claim(self):
        """1 of the review: the first look after sending was not guarded."""
        escrow, real = self.escrow_for_bob(blocks=60), self.a.handle_get

        def world():
            self.a.handle_get = lambda path: (503, {"error": "busy"})
            time.sleep(3)
            self.a.handle_get = real

        out, stop = self.beside(lambda: self.claim(escrow, "--wait", 40), world)
        self.assertIsNone(stop, out)
        self.assertNotIn(escrow_key(bytes.fromhex(escrow)), self.a.chain.state())

    def test_the_secret_is_asked_for_once(self):
        """2 of the review: signing again waited at a prompt with nobody there."""
        self.give(self.block(self.a, self.bob.addr))
        escrow = self.escrow_for_bob(blocks=60)
        rival, asked = self.bob.pay(self.alice.addr, 1, 0, fee=900, params=PARAMS), []

        def typed(prompt):
            asked.append(prompt)
            return self.SECRET.hex()

        with mock.patch("getpass.getpass", typed):
            out, stop = self.beside(
                lambda: run("claim", self.bob.file, escrow, "--node", self.url_a, "--wait", 40),
                lambda: self.give(self.block(self.a, MINER, [rival])),
            )
        self.assertIsNone(stop, out)
        self.assertIn("Signing it again", out)
        self.assertEqual(len(asked), 1)

    def test_a_watching_claim_leaves_a_number_that_stands_empty(self):
        """3 of the review: only a repeated command did. And a stranger's
        "taken" hid that the user's own node could not take it."""
        self.give(self.block(self.a, self.bob.addr))
        small, big = self.escrow_for_bob(60, 20_000), self.escrow_for_bob(60)
        self.assertIsNone(self.claim(small)[1])
        count = self.a.chain.account(self.alice.addr)[1]
        theirs = self.alice.act(("claim", bytes.fromhex(small), self.SECRET), count, 900, PARAMS)
        self.b.handle_post = lambda path, p, source=None: (200, {})
        with patched(wallet, "OFFER_AGAIN", 1):
            out, stop = self.beside(
                lambda: self.claim(big, "--force", "--wait", 40, "--node", self.url_b),
                lambda: self.give(self.block(self.a, MINER, [theirs])),
            )
        self.assertIsNone(stop, out)
        self.assertNotIn(escrow_key(bytes.fromhex(big)), self.a.chain.state())

    def test_nobody_reached_means_nobody_was_told(self):
        """6 of the review: with the own node just restarting, the wallet
        took the secret for shown, and later showed it past the deadline."""
        escrow, real = self.escrow_for_bob(), net.http_json
        for refusal in (ConnectionRefusedError(61, "refused"), net.NotConnected("away")):

            def away(method, url, payload=None, limit=None, connected=None):
                if method == "POST":
                    raise refusal
                return real(method, url, payload, limit=limit)

            with patched(wallet, "http_json", away):
                out, stop = self.claim(escrow)
                self.assertIn("still yours alone", stop)
        for _ in range(8):
            self.give(self.block(self.a))
        posts, real_post = [], self.a.handle_post
        self.a.handle_post = lambda path, p, source=None: posts.append(p) or real_post(
            path, p, source
        )
        out, stop = self.claim(escrow)  # the margin counts again
        self.assertIn("The secret was NOT sent", stop)
        self.assertEqual(posts, [])

    def test_time_that_goes_by_while_asking_counts(self):
        """7 of the review: nodes that answered slowly used up the margin."""
        escrow, real = self.escrow_for_bob(blocks=20), wallet.Nodes.entry
        clock, late = time.time, [0]

        def slow(nodes, client, *args):
            late[0] += 40
            return real(nodes, client, *args)

        with (
            mock.patch.object(wallet.Nodes, "entry", slow),
            mock.patch.object(time, "time", lambda: clock() + late[0]),
            patched(wallet, "steady", lambda: clock() + late[0]),
        ):
            out, stop = self.claim(escrow)
        self.assertIn("The secret was NOT sent", stop)
        nodes = wallet.Nodes([self.url_b, self.url_a], [self.url_a])
        nodes._slow.add(self.url_a)
        self.assertEqual(nodes._in_turn(), [self.url_a, self.url_b])

    def test_a_claim_settled_by_somebody_else_is_told_as_paid(self):
        """9 of the review: "NOT MINED, and it never will be", he was told."""
        escrow = self.escrow_for_bob(blocks=60)
        count = self.a.chain.account(self.alice.addr)[1]
        theirs = self.alice.act(("claim", bytes.fromhex(escrow), self.SECRET), count, 900, PARAMS)
        out, stop = self.beside(
            lambda: self.claim(escrow, "--wait", 40),
            lambda: self.give(self.block(self.a, MINER, [theirs])),
        )
        self.assertIsNone(stop, out)
        self.assertIn("it pays the same person", out)

    def test_an_escrow_undone_for_a_moment_does_not_end_a_shown_claim(self):
        """10 of the review."""
        for shown, attempts in ((True, 4), (False, 1)):
            tried, watched = [], []

            def attempt():
                tried.append(1)
                if len(tried) < 4:
                    raise wallet.Gone("gone", 100 + len(tried))
                return "entry", set()

            with mock.patch.object(time, "sleep", lambda s: None):
                try:
                    wallet.see_through(
                        attempt, lambda *a: watched.append(a), 100, lambda t: None, shown
                    )
                except wallet.Gone:
                    pass
            self.assertEqual((len(tried), len(watched)), (attempts, int(shown)))
        with mock.patch.object(time, "sleep", lambda s: None), self.assertRaises(wallet.Gone):
            height = iter(range(100, 200))

            def for_good():
                raise wallet.Gone("gone", next(height))

            wallet.see_through(for_good, None, 100, lambda t: None, True)
        self.assertEqual(next(height), 101 + wallet.DEAD_DEPTH)

    def test_no_number_of_other_payments_makes_it_forget_one(self):
        """5 of the review: after 64 others, a script that kept trying paid
        a second time."""
        sender = self.alice.addr
        base = self.alice.file + ".many"
        chain_id = PARAMS.chain_id
        with wallet.Record(base, chain_id, sender) as record:
            record.seen = 500
            for i in range(100):
                tx = Tx(
                    chain_id,
                    self.alice.suite,
                    self.alice.pub,
                    i,
                    900,
                    ((self.bob.addr, 1000 + i),),
                    b"\1" * 7856,
                )
                record.entries.append(wallet.Entry(tx, "settled", 0, (), (400, bytes(32)), 400))
            record.save()
        with wallet.Record(base, chain_id, sender) as record:
            self.assertEqual(len(record.entries), 100)
            # Its block may yet be undone, and then it is needed as it was.
            self.assertEqual({len(e.tx.sig) for e in record.entries}, {7856})
            self.assertTrue(record.twins(((self.bob.addr, 1000),), (), 200))

    def test_silence_does_not_end_a_claim(self):
        """2 of the review. The user's node was busy for a moment, the one
        beside it took the secret and said nothing. "Do NOT repeat it"."""
        escrow, real, answers = self.escrow_for_bob(), self.a.handle_post, []
        seen_by_b = []

        def busy(path, p, source=None):
            answers.append(1)
            return (
                (503, {"error": "busy"})
                if len(answers) <= wallet.OWN_TRIES
                else real(path, p, source)
            )

        def silent(path, p, source=None):
            seen_by_b.append(len(answers))
            return 500, {}

        self.a.handle_post, self.b.handle_post = busy, silent
        out, stop = self.claim(escrow, "--node", self.url_b)
        self.assertIn("THE SECRET IS OUT", stop)
        self.assertIn("AGAIN AT ONCE", stop)
        self.assertNotIn("Do NOT repeat", stop)
        self.assertEqual(seen_by_b, [wallet.OWN_TRIES], "a stranger saw the secret too soon")
        answers.clear()
        stopper = threading.Timer(12, self.mine_pool, kwargs={"count": 2})
        stopper.start()
        out, stop = self.claim(escrow, "--node", self.url_b, "--wait", 40)
        stopper.join()
        self.assertIsNone(stop, out)

    def test_a_claim_repeated_is_given_out_again_not_made_twice(self):
        escrow = self.escrow_for_bob()
        self.assertIsNone(self.claim(escrow)[1])
        self.a.pool.clear()
        out, stop = self.claim(escrow)
        self.assertIsNone(stop, out)
        self.assertIn("already on its way", out)
        self.assertEqual(len(self.a.pool), 1)
        # And inside the margin too: the secret is out, so nothing is left to protect.
        self.a.pool.clear()
        for _ in range(11):
            self.give(self.block(self.a))
        self.assertIsNone(self.claim(escrow)[1])
        self.assertEqual(len(self.a.pool), 1)

    def test_old_refused_payments_count_against_the_margin(self):
        """Whoever kept them can use them up, and a block with each number."""
        self.give(self.block(self.a, self.bob.addr))
        real = self.a.handle_post
        for amount in (5000, 6000):
            self.a.handle_post = lambda path, p, source=None: (400, {"error": "no"})
            run(
                "send",
                self.bob.file,
                cli.format_address(self.alice.addr),
                amount,
                "--node",
                self.url_a,
            )
        self.a.handle_post = real
        escrow = self.escrow_for_bob(blocks=14)  # 8 remain, just the margin; and
        # both had the same number: one more
        out, stop = self.claim(escrow)
        self.assertIn("signed and turned down", stop)
        self.assertIn("was NOT sent", stop)

    def test_a_claim_gets_past_what_stands_in_its_way(self):
        """Found by the random worlds: the secret was out, and the claim sat
        behind a number whose payment had died, or behind a payment no node
        would take, until the deadline."""
        for trouble in ("dead", "refused"):
            with self.subTest(trouble):
                fresh_wallet()
                self.give(self.block(self.a, self.bob.addr))
                count = self.a.chain.account(self.bob.addr)[1]
                escrow = self.escrow_for_bob(blocks=60)
                pay = (
                    "send",
                    self.bob.file,
                    cli.format_address(self.alice.addr),
                    5000,
                    "--node",
                    self.url_a,
                )
                self.assertIsNone(run(*pay, "--expires-in", 3 if trouble == "dead" else 100)[1])
                self.assertIsNone(self.claim(escrow, "--force")[1])
                self.assertEqual(
                    [t.nonce for t in self.a.pool.payments() if t.sender == self.bob.addr],
                    [count, count + 1],
                )
                self.a.pool.clear()
                for _ in range(16):  # nobody mined them, and the first ran out
                    self.give(self.block(self.a))
                real = self.a.handle_post

                def choosy(path, p, source=None):
                    if Tx.decode(bytes.fromhex(p["tx"])).kind is None:
                        return 400, {"error": "pending pool is full"}
                    return real(path, p, source)

                self.a.handle_post = choosy
                out, stop = self.claim(escrow)
                self.a.handle_post = real
                self.assertIsNone(stop, out)
                self.mine_pool()
                self.assertNotIn(escrow_key(bytes.fromhex(escrow)), self.a.chain.state())
                if trouble == "refused":
                    self.assertIn("is in the way of a claim", out)
                    self.assertIn(
                        "1 other version(s) of it lost",
                        run("pending", self.bob.file, "--node", self.url_a)[0],
                    )

    def test_a_number_that_stands_empty_is_pointed_out(self):
        self.assertIsNone(self.send(5000, self.url_a, "--expires-in", 3)[1])
        self.assertIsNone(self.send(6000, self.url_a, "--expires-in", 500)[1])
        self.a.pool.clear()
        for _ in range(3 + wallet.DEAD_DEPTH + 2):
            self.give(self.block(self.a))
        out, _ = run("pending", self.alice.file, "--node", self.url_a)
        self.assertIn("number 0 stands empty", out)

    # ---- twelfth review: the record ----

    def test_a_script_that_keeps_trying_pays_once(self):
        """5 of the review: `until hashchain send ...` paid again 120 blocks
        after the first was mined."""
        with patched(wallet, "EXPIRES_IN", 6):
            self.assertIsNone(self.send(5000, self.url_a)[1])
            self.mine_pool()
            for _ in range(8):
                for _ in range(5):
                    self.give(self.block(self.a))
                self.assertIn("already on record", self.send(5000, self.url_a)[1])
            for _ in range(8):  # and the trying has stopped for a while
                self.give(self.block(self.a))
            self.assertIsNone(self.send(5000, self.url_a)[1])

    def test_a_search_too_long_for_one_command_is_finished_by_the_next(self):
        """6 of the review: it began at the top each time and never got there."""
        with mock.patch.object(light, "KEEP", 35):
            self.assertIsNone(self.send(5000, self.url_a, "--expires-in", 75)[1])
            self.mine_pool()
            for _ in range(75):
                self.give(self.block(self.a))
            real, read = wallet.Nodes.block, []

            def slow(nodes, params, header, limit=None):
                if limit is not None and limit <= 0 or len(read) - before >= 40:
                    raise wallet.Stop("error: out of time")
                read.append(header.height)
                return real(nodes, params, header, None)

            with mock.patch.object(wallet.Nodes, "block", slow):
                for turn in range(4):
                    before = len(read)
                    out, _ = run("pending", self.alice.file, "--node", self.url_a)
                    if "settled: it was mined in block 2" in out:
                        break
                    self.assertRegex(out, r"so far blocks \d+ to \d+")
            self.assertIn("settled: it was mined in block 2", out)
            self.assertEqual(turn, 2)
            self.assertLess(len(read), 110, "blocks were read again and again")

    def test_one_key_under_two_names_has_one_record(self):
        import os

        link = self.alice.file + ".link"
        os.symlink(self.alice.file, link)
        self.addCleanup(os.unlink, link)
        self.assertIsNone(self.send(5000, self.url_a)[1])
        out, stop = run("send", link, cli.format_address(self.bob.addr), 5000, "--node", self.url_a)
        self.assertIn("already on record", stop)
        with open(link + ".sent", "w") as f:  # as older versions of the wallet left it
            f.write("{}")
        self.addCleanup(os.unlink, link + ".sent")
        self.assertIn("beside the link", run("pending", link, "--node", self.url_a)[1])

    def test_slow_strangers_share_one_time_limit(self):
        """8 of the review: five seconds for each of them and each payment."""
        nodes = wallet.Nodes(
            ["http://127.0.0.1:1", "http://10.0.0.1:1", "http://10.0.0.2:1"], ["http://127.0.0.1:1"]
        )
        clock, asked = [0.0], []

        def http(method, url, path, payload=None, limit=None, connected=None):
            asked.append(url)
            if "127.0.0.1" in url:
                return 200, {}
            clock[0] += min(limit, 20)
            raise OSError("too slow")

        tx = self.alice.pay(self.bob.addr, 1, 0, params=PARAMS)
        with (
            mock.patch.object(nodes, "_http", http),
            patched(wallet, "steady", lambda: clock[0]),
            patched(wallet, "time", mock.Mock(time=lambda: clock[0])),
        ):
            for _ in range(9):
                self.assertEqual(nodes.offer(tx)[0], "taken")
        self.assertLessEqual(clock[0], wallet.OTHERS_SECONDS)
        self.assertEqual(asked.count("http://127.0.0.1:1"), 9)

    def test_a_lock_does_not_outlive_its_deadline(self):
        """Found by a random world, seed 35: after its deadline no block can
        take a lock, but the wallet waited behind it until its last block,
        120 on. Nothing else could be sent."""
        out, stop = run(
            "lock",
            self.alice.file,
            cli.format_address(self.bob.addr),
            50_000,
            "--hash",
            "ab" * 32,
            "--blocks",
            14,
            "--node",
            self.url_a,
        )
        self.assertIsNone(stop, out)
        self.assertEqual(self.a.pool.payments()[0].expires, self.a.chain.height + 13)
        out, stop = run("bump", self.alice.file, 0, "--node", self.url_a)
        self.assertIsNone(stop, out)
        self.assertEqual(self.a.pool.payments()[0].expires, self.a.chain.height + 13)
        for _ in range(14):
            self.give(self.block(self.a))
        self.assertIsNone(self.send(5000, self.url_a)[1])

    def test_nodes_words_count_once_in_a_claims_fee(self):
        """Eleventh review, 7. Their advice was capped at 20 times the
        least, and that was then multiplied by 4 or 25."""
        size, least = 8013, 802
        capped = 20 * least
        self.assertEqual(wallet.claim_fee(30_000, ZERO_HASH, capped, size, least), capped)
        self.assertEqual(wallet.claim_fee(30_000, ZERO_HASH, least, size, least), 4 * least)
        self.assertEqual(wallet.claim_fee(5, b"t" * 32, capped, size, least), 25 * least)

    def test_the_same_lock_typed_again_later_is_the_same_lock(self):
        """Eleventh review, 4. Its deadline is counted from the newest
        block, so a block later it was "another payment": three escrows
        behind one hash, all opened by one secret."""
        lock = (
            "lock",
            self.alice.file,
            cli.format_address(self.bob.addr),
            50_000,
            "--hash",
            "ab" * 32,
            "--blocks",
            50,
            "--node",
            self.url_a,
        )
        self.assertIsNone(run(*lock)[1])
        self.give(self.block(self.a))
        self.assertIn("already on record", run(*lock)[1])
        self.mine_pool()
        self.assertIn("already on record", run(*lock)[1])
        self.assertIsNone(run(*lock, "--again")[1])

    def test_sending_on_one_network_keeps_the_record_for_another(self):
        self.assertIsNone(self.send(5000, self.url_a)[1])
        c = Node(cli.cli_params("wallet-test-b", 4, 10))
        self.addCleanup(c.stop)
        url_c = f"http://127.0.0.1:{c.start()}"
        mine_on(c, self.alice.addr)
        out, stop = run(
            "send",
            self.alice.file,
            cli.format_address(self.bob.addr),
            7000,
            "--node",
            url_c,
            base=SwapTool.BASE_B,
        )
        self.assertIsNone(stop, out)
        self.assertIsNone(self.send(6000, self.url_b)[1])
        self.assertEqual(sorted(k[1] for k in self.b.pool.keys()), [0, 1])

    # ---- changing one's mind ----

    def test_pending_bump_and_cancel(self):
        self.assertIsNone(self.send(5000, self.url_a, "--fee", 20, "--allow-high-fee")[1])
        out, stop = run("pending", self.alice.file, "--node", self.url_a)
        self.assertRegex(out, r"number 0: 5000 coin to [0-9a-f]{72}; fee 20; possible up to block")
        out, stop = run("bump", self.alice.file, 0, "--node", self.url_a)
        self.assertIsNone(stop, out)
        self.assertEqual([t.fee for t in self.a.pool.payments()], [30])
        self.assertEqual(self.a.pool.payments()[0].outputs, ((self.bob.addr, 5000),))
        out, stop = run("cancel", self.alice.file, 0, "--node", self.url_a)
        self.assertIsNone(stop, out)
        self.mine_pool()
        self.assertEqual(self.got(), 0)
        self.assertEqual(self.a.chain.account(self.alice.addr)[1], 1)
        out, stop = run("bump", self.alice.file, 0, "--node", self.url_a)
        self.assertIn("no payment number 0 waiting", stop)

    def test_a_refused_bump_leaves_the_first_standing(self):
        self.assertIsNone(self.send(5000, self.url_a, "--fee", 20, "--allow-high-fee")[1])
        real = self.a.handle_post
        self.a.handle_post = lambda path, p, source=None: (400, {"error": "no"})
        out, stop = run("bump", self.alice.file, 0, "--node", self.url_a)
        self.assertIn("The earlier version still stands", stop)
        self.a.handle_post = real
        out, stop = run("pending", self.alice.file, "--node", self.url_a)
        self.assertIn("fee 20", out)

    def test_a_claim_cannot_be_cancelled(self):
        with (
            mock.patch.object(wallet.Sender, "_drop_settled_escrows"),
            self.assertRaisesRegex(wallet.Stop, "already shown its secret"),
        ):
            sender = cli.Sender(
                self.alice.file,
                None,
                PARAMS,
                wallet.Nodes([self.url_a]),
                lambda *a: wallet.open_view(PARAMS, wallet.Nodes([self.url_a]), [self.url_a]),
                0,
            )
            with sender.record() as record:
                tx = self.alice.act((cli.CLAIM, bytes(32), bytes(32)), 0, params=PARAMS)
                record.put(wallet.Entry(tx))
                record.learn(tx.action, wallet.OUT)
                record.save()
            sender.replace(0, cancel=True)

    # ---- fees ----

    def test_fee_follows_the_network_but_not_a_lying_node(self):
        least, rate = 9, 1000
        self.assertEqual(wallet.choose_fee(9000, None, (rate, rate), rate, False, print), 9000)
        self.assertEqual(wallet.choose_fee(9000, None, (rate, 3 * rate), rate, False, print), 27000)
        said = []
        for lie in (10**9, 2**49):
            self.assertEqual(
                wallet.choose_fee(9000, None, (rate, lie), rate, False, said.append),
                9000 * wallet.CONGESTED_FACTOR,
            )
        self.assertEqual(len(said), 2)
        # Nor by calling a high fee the least there is (it used to count twice).
        for given in ((10**9, 10**9), (10**9, 2**49), (rate * 19, 10**9)):
            self.assertLessEqual(
                wallet.choose_fee(9000, None, given, rate, False, said.append),
                9000 * wallet.CONGESTED_FACTOR,
            )
        with self.assertRaisesRegex(wallet.Stop, "allow-high-fee"):
            wallet.choose_fee(9000, 9000 * 101, (10**9, 10**9), rate, False, print)
        with self.assertRaisesRegex(wallet.Stop, "allow-high-fee"):
            wallet.choose_fee(9000, 10**7, (rate, rate), rate, False, print)
        self.a.handle_get = lambda path, real=self.a.handle_get: (
            (200, {"least": "x", "now": None}) if path == "/fees" else real(path)
        )
        self.assertEqual(wallet.Nodes([self.url_a]).fee_rates(), (0, 0))


class Waiting(unittest.TestCase):
    """--wait: the wallet says "mined" only for this payment, in a block it
    has checked, deep enough; and "never" only when that is certain."""

    setUp, block, give = Sending.setUp, staticmethod(Sending.block), Sending.give
    send, got, mine_pool = Sending.send, Sending.got, Sending.mine_pool

    def later(self, work, delay=1.0):
        """Do something once the wallet has sent, however slow this machine is."""
        sent, inner = threading.Event(), self.a.handle_post

        def post(*args, **kwargs):
            try:
                return inner(*args, **kwargs)
            finally:
                sent.set()

        self.a.handle_post = post
        threading.Thread(
            target=lambda: (sent.wait(30), time.sleep(delay), work()), daemon=True
        ).start()

    def test_without_wait_accepted_is_not_called_mined(self):
        self.assertIn("NOT yet mined", self.send(5000, self.url_a)[0])

    def test_reports_the_block_once_it_is_deep_enough(self):
        self.later(lambda: self.mine_pool(count=2))
        out, stop = self.send(5000, self.url_a, "--wait", 20)
        self.assertIsNone(stop, out)
        self.assertRegex(out, r"mined: this payment is in block 2, 2 blocks deep")

    def test_one_block_is_not_enough_by_default(self):
        self.later(self.mine_pool)
        out, stop = self.send(5000, self.url_a, "--wait", 4)
        self.assertIn("NOT MINED", stop)
        self.assertIn("1 blocks deep; 2 were asked for", stop)

    def test_no_block_takes_it(self):
        out, stop = self.send(5000, self.url_a, "--wait", 2)
        self.assertIn("NOT MINED after 2 seconds", stop)
        self.assertIn("Do not send it again", stop)

    def test_it_dies_and_that_is_said_with_certainty(self):
        def ignore_it():
            for _ in range(3 + wallet.DEAD_DEPTH + 1):
                self.give(self.block(self.a))

        self.later(ignore_it)
        out, stop = self.send(5000, self.url_a, "--wait", 25, "--expires-in", 3)
        self.assertRegex(stop, r"never will be: its last block was \d+")

    def test_another_payment_took_its_number(self):
        rival = self.alice.pay(key("carol").addr, 7000, 0, fee=50, params=PARAMS)
        self.later(
            lambda: (
                self.a.pool.clear(),
                self.give(self.block(self.a, MINER, [rival])),
                self.give(self.block(self.a)),
            )
        )
        out, stop = self.send(5000, self.url_a, "--wait", 20)
        self.assertRegex(stop, r"block 2 holds another payment from this key with number 0")
        self.assertEqual(self.got(), 0)

    def test_the_first_version_was_mined_not_the_bumped_one(self):
        self.assertIsNone(self.send(5000, self.url_a)[1])
        first = self.a.pool.payments()[0]
        self.later(lambda: self.give(self.block(self.a, MINER, [first])))
        out, stop = run("bump", self.alice.file, 0, "--node", self.url_a, "--wait", 20)
        self.assertIn("an earlier version of this payment", stop)
        self.assertEqual(self.got(), 5000)

    def test_a_lost_payment_is_given_to_the_node_again(self):
        """The node is killed after accepting it and forgets."""
        self.later(self.a.pool.clear, delay=0.5)
        self.later(lambda: self.mine_pool(count=2), delay=4)
        with patched(wallet, "OFFER_AGAIN", 1):
            out, stop = self.send(5000, self.url_a, "--wait", 25)
        self.assertIsNone(stop, out)

    def test_found_after_a_reorganisation_at_the_same_height(self):
        chain = self.a.chain
        fork_point = chain.tip
        self.give(self.block(self.a))  # height 2: the wallet's tip

        def reorganise():
            pending, rival = self.a.pool.payments(), Chain(PARAMS)
            rival.add_block(chain.blocks[fork_point])
            for txs in (pending, [], []):
                block = mine(rival.build_block(bytes([9]) * 32, txs), 0, 10**7)
                rival.add_block(block)
                self.give(block)

        self.later(reorganise)
        out, stop = self.send(5000, self.url_a, "--wait", 20)
        self.assertRegex(out, r"mined: this payment is in block 2, 3 blocks deep")

    def test_a_node_cannot_claim_it_was_mined(self):
        real_get, ours, lied = self.a.handle_get, [], []

        def lying(path):
            status, reply = real_get(path)
            if path.startswith("/block/raw/") and ours:
                block = Block.decode(bytes.fromhex(reply["block"]), 64)
                reply["block"] = replace(block, txs=(ours[0],)).encode().hex()
            if path.startswith("/block/slim/") and ours:
                lied.append(path)
                block = Block.read_slim(bytes.fromhex(reply["slim"]), 64)
                reply["slim"] = replace(block, txs=(ours[0],), forgotten=()).slim().hex()
            if path.startswith("/account/"):
                reply.update(nonce=99)
            return status, reply

        def drop(path, payload, source=None):
            ours.append(Tx.decode(bytes.fromhex(payload["tx"])))
            return 200, {"txid": "00"}

        self.a.handle_get, self.a.handle_post = lying, drop
        self.later(lambda: [self.give(self.block(self.a)) for _ in range(3)])
        out, stop = self.send(5000, self.url_a, "--wait", 5)
        self.assertIn("NOT MINED", stop)
        self.assertNotIn("mined: this", out)
        self.assertTrue(lied)

    def test_never_held_past_the_deadline(self):
        real_get, sent, real_post = self.a.handle_get, [], self.a.handle_post

        def slow(path):
            if sent:
                time.sleep(1.5)
            return real_get(path)

        def post(path, payload, source=None):
            reply = real_post(path, payload, source)
            for _ in range(8):
                self.give(self.block(self.a))
            sent.append(1)
            return reply

        self.a.handle_get, self.a.handle_post = slow, post
        begin = time.time()
        out, stop = self.send(5000, self.url_a, "--wait", 3, "--allow-stale")
        self.assertIn("NOT MINED", stop)
        self.assertLess(time.time() - begin, 9)

    def test_odd_arguments_end_in_plain_words(self):
        to = cli.format_address(self.bob.addr)
        for argv in (
            ("send", self.alice.file, to, 5, "--wait", "9" * 30),
            ("send", self.alice.file, to, 5, "--wait", -1),
            ("send", self.alice.file, to, 5, "--expires-in", 0),
            ("find-secret", "ab" * 32, "--back", -50),
            ("lock", self.alice.file, to, 5, "--hash", "ab" * 32, "--blocks", 2**62),
            ("verify-balance", to, "--confirmations", -1),
            ("claim", self.alice.file, "ab" * 32, "cd" * 32, "--margin", -5),
        ):
            out, stop = run(*argv, "--node", self.url_a)
            self.assertIsNotNone(stop)
            self.assertNotIn("Traceback", out + stop)
        self.assertEqual(self.a.pool.keys(), [])
        with patched(wallet, "http_json", side_effect=KeyboardInterrupt):
            self.assertIn("interrupted", self.send(5, self.url_a)[1])

    def test_junk_headers_end_in_plain_words(self):
        real_get = self.a.handle_get
        for junk in ([5], 5, [[]], None, {"a": 1}, ["zz"]):
            self.a.handle_get = lambda path, junk=junk: (
                (200, {"headers": junk}) if path.startswith("/headers/") else real_get(path)
            )
            out, stop = run(
                "verify-balance", cli.format_address(self.alice.addr), "--node", self.url_a
            )
            self.assertIn("error", stop)
            self.assertNotIn("Traceback", out + stop)


if __name__ == "__main__":
    unittest.main()
