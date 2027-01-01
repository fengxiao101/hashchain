"""Accounts that need several signatures. The attacker holds some of the
keys, or none, and tries to spend anyway."""

import hashlib
import json
import os
import random
import re
import tempfile
import unittest
from dataclasses import replace
from unittest import mock

from hashchain import wallet
from hashchain import sig
from hashchain.chain import (
    MAX_SIGNERS,
    MULTI_SUITE,
    Invalid,
    Tx,
    address,
    apply_tx,
    encode_multi_sig,
    encode_policy,
    mine,
    parse_policy,
    tx_signature_checks,
    verify_tx,
)
from hashchain.encoding import DecodeError, H
from hashchain.node import Node
from .helpers import cli, patched
from tests.helpers import PARAMS, Clock, extend, fresh_wallet, key, new_chain
from tests.test_wallet import BASE, run

MINER = bytes([7]) * 32


def members(*keys):
    return [(k.suite, k.pub) for k in keys]


def spend(policy, signers, nonce=0, outputs=((MINER, 500),), fee=1, params=PARAMS, action=()):
    """A payment from the shared account, signed by `signers` (keys that
    need not be owners: position is looked up, and outsiders get position 0)."""
    tx = Tx(params.chain_id, MULTI_SUITE, policy, nonce, fee, tuple(outputs), b"", tuple(action))
    owners = parse_policy(policy)[1]
    signatures = {}
    for k in signers:
        index = owners.index((k.suite, k.pub)) if (k.suite, k.pub) in owners else 0
        signatures[index] = sig.sign(k.file, tx.signing_message())
    return replace(tx, sig=encode_multi_sig(signatures))


class MultiSigRules(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.a, cls.b, cls.c, cls.outsider = (key(n) for n in ("alice", "bob", "carol", "dave"))
        cls.policy = encode_policy(2, members(cls.a, cls.b, cls.c))
        cls.shared = address(MULTI_SUITE, cls.policy)

    def setUp(self):
        fresh_wallet()
        self.chain = new_chain()
        extend(self.chain, self.shared)  # the shared account earns a block reward
        self.state = self.chain.state().copy()

    def accepted(self, tx):
        apply_tx(self.state.copy(), tx, PARAMS, height=2)
        self.assertEqual(Tx.decode(tx.encode()), tx)  # and it survives the wire

    def refused(self, tx, why="bad signature"):
        root = self.state.root()
        with self.assertRaisesRegex(Invalid, why):
            apply_tx(self.state, tx, PARAMS, height=2)
        self.assertEqual(self.state.root(), root)

    def test_any_two_owners_can_spend(self):
        for pair in ((self.a, self.b), (self.a, self.c), (self.b, self.c)):
            self.accepted(spend(self.policy, pair))
        block = extend(self.chain, MINER, [spend(self.policy, (self.a, self.c))])
        self.assertEqual(len(block.txs), 1)
        self.assertEqual(self.chain.account(self.shared), (PARAMS.reward - 501, 1))

    def test_one_owner_alone_cannot(self):
        one = spend(self.policy, (self.a,))
        self.refused(one)
        with self.assertRaises(DecodeError):
            Tx.decode(one.encode())
        # Nor by presenting the same signature twice.
        tx = spend(self.policy, (self.a, self.b))
        checks = tx_signature_checks(tx)
        index = parse_policy(self.policy)[1].index((self.a.suite, self.a.pub))
        mine_sig = next(s for (su, pk, s) in checks if pk == self.a.pub)
        twice = bytes([index]) + mine_sig + bytes([index]) + mine_sig
        self.refused(replace(tx, sig=twice))
        # Nor by claiming another owner's position for it.
        other = (index + 1) % 3
        positions = sorted((index, other))
        forged = b"".join(bytes([p]) + mine_sig for p in positions)
        self.refused(replace(tx, sig=forged))

    def test_outsiders_cannot(self):
        self.refused(spend(self.policy, (self.outsider, self.a)))
        tx = spend(self.policy, (self.a, self.b))
        # An outsider's own valid signature on the same message, in an owner's place.
        outsider_sig = sig.sign(self.outsider.file, tx.signing_message())
        checks = tx_signature_checks(tx)
        forged = bytes([0]) + outsider_sig + bytes([1]) + checks[1][2]
        self.refused(replace(tx, sig=forged))

    def test_signatures_cannot_be_moved_to_another_payment(self):
        tx = spend(self.policy, (self.a, self.b))
        for other in (
            replace(tx, outputs=((self.outsider.addr, 500),)),
            replace(tx, outputs=((MINER, 501),)),
            replace(tx, fee=2),
            replace(tx, outputs=tx.outputs + ((self.outsider.addr, 1),)),
        ):
            self.refused(other)
        self.refused(replace(tx, nonce=1), "wrong nonce")
        # Or to another network.
        from hashchain.chain import Params

        elsewhere = Params(name="elsewhere", difficulty_bits=4)
        self.refused(replace(tx, chain_id=elsewhere.chain_id), "another chain")

    def test_an_owners_ordinary_signature_is_no_use_here_and_the_reverse(self):
        # Alice signs an ordinary payment from her own account with the same
        # recipients. It must not count towards the shared account...
        own = self.a.pay(MINER, 500, 0)
        tx = spend(self.policy, (self.a, self.b))
        checks = tx_signature_checks(tx)
        index = parse_policy(self.policy)[1].index((self.a.suite, self.a.pub))
        swapped = b""
        for position, (_, pk, s) in zip(
            sorted(
                i
                for i in range(3)
                if parse_policy(self.policy)[1][i][1] in (self.a.pub, self.b.pub)
            ),
            checks,
        ):
            swapped += bytes([position]) + (own.sig if position == index else s)
        self.refused(replace(tx, sig=swapped))
        # ...and her signature for the shared account must not spend her own.
        alice_part = next(s for (_, pk, s) in checks if pk == self.a.pub)
        state = self.chain.state().copy()
        state[self.a.addr] = (10_000, 0)
        with self.assertRaisesRegex(Invalid, "bad signature"):
            apply_tx(state, replace(own, sig=alice_part), PARAMS, height=2)

    def test_the_rule_cannot_be_loosened_after_the_address_is_made(self):
        # The same owners with "1 of 3" are a different account, with no coins.
        loose = encode_policy(1, members(self.a, self.b, self.c))
        self.assertNotEqual(address(MULTI_SUITE, loose), self.shared)
        self.refused(spend(loose, (self.a,)), "insufficient balance")
        # Dropping or adding an owner likewise.
        for other in (
            encode_policy(2, members(self.a, self.b)),
            encode_policy(2, members(self.a, self.b, self.c, self.outsider)),
        ):
            self.assertNotEqual(address(MULTI_SUITE, other), self.shared)
        # A shared account's address never equals a single key's.
        self.assertNotEqual(self.shared, self.a.addr)

    def test_one_policy_per_set_of_owners(self):
        orders = [
            members(self.a, self.b, self.c),
            members(self.c, self.a, self.b),
            members(self.b, self.c, self.a),
        ]
        self.assertEqual(len({encode_policy(2, order) for order in orders}), 1)
        # Bytes in any other order are not a policy at all.
        m, owners = parse_policy(self.policy)
        shuffled = bytes([2, 3]) + b"".join(bytes([s]) + pk for s, pk in reversed(owners))
        self.assertIsNone(parse_policy(shuffled))
        self.refused(replace(spend(self.policy, (self.a, self.b)), pubkey=shuffled), "malformed")

    def test_malformed_policies(self):
        a, b = (self.a.suite, self.a.pub), (self.b.suite, self.b.pub)
        with self.assertRaises(ValueError):
            encode_policy(0, [a, b])
        with self.assertRaises(ValueError):
            encode_policy(3, [a, b])
        with self.assertRaises(ValueError):
            encode_policy(2, [a, a, b])  # the same key twice
        with self.assertRaises(ValueError):
            encode_policy(1, [(4, bytes(40))])  # an experimental key
        with self.assertRaises(ValueError):
            encode_policy(1, [(5, self.policy)])  # a policy inside a policy
        with self.assertRaises(ValueError):
            encode_policy(1, [(1, bytes(31))])
        with self.assertRaises(ValueError):
            encode_policy(1, [(1, bytes([i]) * 32) for i in range(MAX_SIGNERS + 1)])
        encode_policy(MAX_SIGNERS, [(1, bytes([i]) * 32) for i in range(MAX_SIGNERS)])
        for junk in (
            b"",
            b"\x01",
            b"\x00\x01" + bytes(33),
            b"\x02\x01" + bytes(33),
            self.policy + b"\x00",
            self.policy[:-1],
            b"\x01\x09" + bytes(33 * 9),
            b"\x01\x01\x04" + bytes(40),
            b"\x01\x02\x01" + bytes(32) + b"\x01" + bytes(32),
        ):
            self.assertIsNone(parse_policy(junk))

    def test_signature_sets_out_of_order_or_out_of_range(self):
        tx = spend(self.policy, (self.a, self.b))
        checks = tx_signature_checks(tx)
        owners = parse_policy(self.policy)[1]
        pairs = sorted((owners.index((s, pk)), signature) for s, pk, signature in checks)
        reverse = b"".join(bytes([i]) + s for i, s in reversed(pairs))
        self.refused(replace(tx, sig=reverse))
        beyond = bytes([pairs[0][0]]) + pairs[0][1] + bytes([7]) + pairs[1][1]
        self.refused(replace(tx, sig=beyond))
        three = encode_multi_sig(dict(pairs)) + bytes([2]) + pairs[0][1]
        self.refused(replace(tx, sig=three))
        self.refused(replace(tx, sig=b""))
        self.assertIsNone(tx_signature_checks(replace(tx, sig=tx.sig[:-1])))

    def test_seeded_damage_to_the_bytes_never_spends(self):
        rng = random.Random(7)
        raw = spend(self.policy, (self.a, self.b)).encode()
        for _ in range(300):
            data = bytearray(raw)
            for _ in range(rng.randrange(1, 4)):
                data[rng.randrange(len(data))] ^= 1 << rng.randrange(8)
            if bytes(data) == raw:
                continue
            try:
                tx = Tx.decode(bytes(data))
            except DecodeError:
                continue
            with self.assertRaises(Invalid):
                apply_tx(self.state.copy(), tx, PARAMS, height=2)

    def test_node_takes_a_shared_payment_and_refuses_a_short_one(self):
        n = Node(PARAMS, clock=Clock())
        self.addCleanup(n.stop)
        extend(n.chain, self.shared)
        with self.assertRaises(Invalid):
            n.submit_tx(spend(self.policy, (self.a,)))
        good = spend(self.policy, (self.b, self.c))
        n.submit_tx(good)
        block = mine(n.chain.build_block(MINER, list(n.pool.payments())), 0, 10**7)
        self.assertTrue(n.submit_block(block, relay=False))
        self.assertEqual(n.chain.account(self.shared)[1], 1)
        self.assertEqual(n.pool.items, {})
        self.assertTrue(verify_tx(good))

    def test_tokens_and_escrow_work_from_a_shared_account(self):
        from hashchain.chain import ISSUE, TRANSFER
        from hashchain.encoding import H

        issue = spend(self.policy, (self.a, self.b), outputs=(), action=(ISSUE, b"gold", 100))
        extend(self.chain, MINER, [issue])
        token = H(b"token", issue.txid)
        pay = spend(
            self.policy, (self.b, self.c), nonce=1, outputs=((MINER, 40),), action=(TRANSFER, token)
        )
        extend(self.chain, MINER, [pay])
        self.assertEqual(self.chain.token_balance(token, MINER), 40)
        self.assertEqual(self.chain.token_balance(token, self.shared), 60)


class MultiSigWallet(unittest.TestCase):
    """The whole flow through the command line, with a co-signer who is
    handed a draft that is not what they were told."""

    def setUp(self):
        fresh_wallet()
        self.params = cli.cli_params("wallet-test", 4, 10)
        self.keys = [key(n) for n in ("alice", "bob", "carol")]
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.draft = os.path.join(self.tmp.name, "payment.json")
        self.node = Node(self.params)
        self.addCleanup(self.node.stop)
        self.url = f"http://127.0.0.1:{self.node.start()}"
        pubs = [run("pubkey", k.file)[0].splitlines()[0] for k in self.keys]
        out, stop = run("multisig-new", 2, *pubs)
        self.assertIsNone(stop, out)
        self.policy = out.split("policy:")[1].split()[0]
        self.address = out.split("address:")[1].split()[0]
        self.shared = cli.parse_address(self.address)
        self.mine(self.shared)
        self.dave = cli.format_address(key("dave").addr)

    def mine(self, miner=MINER):
        block = mine(self.node.chain.build_block(miner, list(self.node.pool.payments())), 0, 10**7)
        self.assertTrue(self.node.submit_block(block, relay=False))

    def test_two_owners_pay_and_one_cannot(self):
        out, stop = run(
            "multisig-draft", self.policy, self.draft, self.dave, 7000, "--node", self.url
        )
        self.assertIsNone(stop, out)
        self.assertIn("0 of the 2 needed", out)
        out, stop = run("multisig-send", self.draft, "--node", self.url)
        self.assertIn("2 more valid signatures", stop)
        out, stop = run("multisig-sign", self.keys[0].file, self.draft, "--yes")
        self.assertIsNone(stop, out)
        self.assertIn(f"pays 7000 coin to {self.dave}", out)
        out, stop = run("multisig-send", self.draft, "--node", self.url)
        self.assertIn("1 more valid signatures", stop)
        self.assertEqual(self.node.pool.items, {})
        out, stop = run("multisig-sign", self.keys[2].file, self.draft, "--yes")
        self.assertIn("2 of the 2", out)
        out, stop = run("multisig-send", self.draft, "--node", self.url)
        self.assertIsNone(stop, out)
        self.mine()
        self.assertEqual(self.node.chain.account(key("dave").addr), (7000, 0))
        self.assertEqual(self.node.chain.account(self.shared)[1], 1)

    def test_a_shared_account_trades(self):
        """Opens a pool, trades, and takes its share out again: each drafted,
        signed by two, and sent. What signers see says what it is worth."""
        from hashchain.chain import ISSUE
        from hashchain.state import pool_key, share_key, token_balance_key

        issue = spend(
            cli._policy(self.policy),
            (self.keys[0], self.keys[1]),
            outputs=(),
            fee=900,
            action=(ISSUE, b"gold", 10**9),
            params=self.params,
        )
        self.node.submit_tx(issue)
        self.mine(self.shared)
        token, state = H(b"token", issue.txid), lambda: self.node.chain.state()
        held = lambda: state().get(token_balance_key(token, self.shared)) or 0

        def through(name, *argv):
            out, stop = run(name, self.policy, self.draft, token.hex(), *argv, "--node", self.url)
            self.assertIsNone(stop, out)
            for k in self.keys[:2]:
                said, stop = run("multisig-sign", k.file, self.draft, "--yes")
                self.assertIsNone(stop, said)
            out, stop = run("multisig-send", self.draft, "--node", self.url)
            self.assertIsNone(stop, out)
            self.mine()
            self.assertEqual(len(self.node.pool), 0)
            return said

        said = through("multisig-pool-deposit", 10**7, 2 * 10**7, "--open")
        self.assertIn("0.5 coin for one of the token", said)
        self.assertEqual(state()[pool_key(token)][:2], (10**7, 2 * 10**7))
        before, coin = held(), state()[self.shared][0]
        said = through("multisig-trade", "--sell-token", 10**5)
        self.assertIn(f"order: 100000 of token {token.hex()} for at least", said)
        self.assertIn("at the worst it gets 0.48", said)
        self.assertEqual(held(), before - 10**5)
        self.assertGreater(state()[self.shared][0], coin + 40_000)
        through("multisig-pool-withdraw")
        self.assertNotIn(share_key(token, self.shared), state())
        # A second one for the same pool is pointed out, as for people.
        out, stop = run(
            "multisig-trade",
            self.policy,
            self.draft,
            token.hex(),
            "--sell-token",
            10**5 + 1,
            "--yes",
            "--least",
            1,
            "--node",
            self.url,
        )
        self.assertIsNone(stop, out)
        self.assertIn(
            "or the same pool", run("multisig-sign", self.keys[0].file, self.draft, "--yes")[0]
        )
        # A draft with a trade and a payment hidden in it is none.
        out, stop = run(
            "multisig-trade",
            self.policy,
            self.draft,
            token.hex(),
            "--sell-token",
            9**5,
            "--yes",
            "--least",
            1,
            "--node",
            self.url,
        )
        self.assertIsNone(stop, out)
        tx, policy, _ = cli._read_draft(self.draft)
        cli._write_draft(self.draft, replace(tx, outputs=((MINER, 5000),)), {})
        self.assertIn("not a", run("multisig-sign", self.keys[0].file, self.draft, "--yes")[1])

    def pool_and_draft(self, *argv):
        """A pool at 1:1 that is 70 blocks old, and a draft for it."""
        from hashchain.chain import DEPOSIT, ISSUE

        owners = cli._policy(self.policy), (self.keys[0], self.keys[1])
        issue = spend(
            *owners, outputs=(), fee=900, action=(ISSUE, b"gold", 10**9), params=self.params
        )
        token = H(b"token", issue.txid)
        self.node.submit_tx(issue)
        self.node.submit_tx(
            spend(
                *owners,
                nonce=1,
                outputs=(),
                fee=900,
                params=self.params,
                action=(DEPOSIT, token, 10**7, 10**7, 1),
            )
        )
        for _ in range(70):
            self.mine(self.shared)
        out, stop = run(
            argv[0], self.policy, self.draft, token.hex(), *argv[1:], "--node", self.url
        )
        self.assertIsNone(stop, out)
        return token

    def signed_by_two(self, *more):
        for k in self.keys[:2]:
            out, stop = run("multisig-sign", k.file, self.draft, "--yes", *more)
            if stop:
                return out, stop
        return out, None

    def test_signers_see_that_a_deposit_takes_anything(self):
        """The amounts fit the price of the day, so two signed. That it took
        a single share for them was on the screen, and not what it means."""
        self.pool_and_draft("multisig-pool-deposit", 10**6, 10**6, "--least", 1)
        out, stop = self.signed_by_two()
        self.assertIsNone(stop)
        self.assertIn("it accepts 1, 0.0001% of that", out)
        self.assertIn("WARNING: that is little", out)
        self.assertIn(
            "takes as little as 1,", run("multisig-send", self.draft, "--node", self.url)[1]
        )

    def test_a_draft_is_held_against_the_price_of_the_day_it_is_sent(self):
        """Signing takes hours. Meanwhile the token has become dearer, and
        the least that the draft takes is a present to whoever sees it."""
        from hashchain.chain import ORDER, sign_tx

        token = self.pool_and_draft("multisig-trade", "--sell-token", 10**5)
        self.assertIsNone(self.signed_by_two()[1])
        self.mine(key("dave").addr)
        self.node.submit_tx(
            sign_tx(
                Tx(
                    self.params.chain_id,
                    1,
                    key("dave").pub,
                    0,
                    900,
                    (),
                    b"",
                    (ORDER, token, True, 5 * 10**5, 1),
                ),
                key("dave").file,
            )
        )
        self.mine()
        out, stop = run("multisig-send", self.draft, "--node", self.url)
        self.assertIn("Make a new one at the price of today", stop or out)
        self.assertEqual(len(self.node.pool), 0)
        out, stop = run("multisig-send", self.draft, "--yes", "--node", self.url)
        self.assertIsNone(stop, out)
        self.assertEqual(len(self.node.pool), 1)

    def test_a_trade_is_not_signed_for_years(self):
        self.pool_and_draft("multisig-trade", "--sell-token", 10**5)
        tx, _, _ = cli._read_draft(self.draft)
        cli._write_draft(self.draft, replace(tx, expires=10**12), {})
        self.assertIn("days, at a price of today", self.signed_by_two()[1])
        self.assertIsNone(self.signed_by_two("--never-expires")[1])
        # What the owner says the height is counts for more than the clock.
        cli._write_draft(self.draft, replace(tx, expires=75_000), {})
        self.assertIsNone(self.signed_by_two()[1])
        cli._write_draft(self.draft, replace(tx, expires=75_000), {})
        self.assertIn("days, at a price of today", self.signed_by_two("--chain-height", 72)[1])

    def test_a_trade_of_nothing_is_no_draft(self):
        from hashchain.chain import DEPOSIT, ORDER, WITHDRAW

        token = self.pool_and_draft("multisig-trade", "--sell-token", 10**5)
        tx, _, _ = cli._read_draft(self.draft)
        for action in (
            (ORDER, token, True, 5, 0),
            (ORDER, token, False, 0, 5),
            (DEPOSIT, token, 5, 0, 1),
            (DEPOSIT, token, 0, 5, 1),
            (WITHDRAW, token, 0, 1, 1),
        ):
            cli._write_draft(self.draft, replace(tx, action=action), {})
            self.assertIn(
                "trades nothing", run("multisig-sign", self.keys[0].file, self.draft, "--yes")[1]
            )

    # ---- the record of a shared account (O-list, stage 10) ----

    def paid(self):
        return self.node.chain.account(key("dave").addr)[0]

    def full(self, amount=7000, *more):
        """Draft, sign twice. Returns the first refusal, or None."""
        for command in (
            ("multisig-draft", self.policy, self.draft, self.dave, amount, "--node", self.url),
            ("multisig-sign", self.keys[0].file, self.draft, "--yes"),
            ("multisig-sign", self.keys[2].file, self.draft, "--yes"),
        ):
            out, stop = run(*command, *more)
            if stop:
                return stop
        return None

    def test_a_lock_that_nobody_new_could_claim_is_no_draft(self):
        """All its owners signed, and only then did a node refuse it."""
        out, stop = run(
            "multisig-lock",
            self.policy,
            self.draft,
            self.dave,
            30_999,
            "--hash",
            "ab" * 32,
            "--blocks",
            40,
            "--node",
            self.url,
        )
        self.assertIn("must hold at least 31000 coin", stop)
        self.assertFalse(os.path.exists(self.draft))

    def test_a_payment_with_no_clear_answer_is_not_drafted_anew(self):
        """The attack: a node takes the payment and answers nothing. The
        owners draft it again; it gets the next number, and both are paid."""
        from unittest import mock

        self.assertIsNone(self.full())
        real = wallet.Nodes.offer
        with mock.patch.object(
            wallet.Nodes, "offer", lambda n, tx: (real(n, tx), ("unclear", ""))[1]
        ):
            out, stop = run("multisig-send", self.draft, "--node", self.url)
        self.assertIn("UNCERTAIN", stop)
        self.assertIn("already on record: number 0, not mined yet", self.full())
        self.mine()  # it was taken after all
        self.assertEqual(self.paid(), 7000)
        self.assertIn("already on record: number 0, and it was mined", self.full())
        self.assertIsNone(self.full(7000, "--again"))  # meant, so allowed
        out, stop = run("multisig-send", self.draft, "--node", self.url, "--again")
        self.assertIsNone(stop, out)
        self.mine()
        self.assertEqual(self.paid(), 14000)

    def test_two_drafts_with_one_number_pay_once(self):
        self.assertIsNone(self.full())
        first = open(self.draft).read()
        self.mine()  # so that the second expires later
        self.assertIsNone(self.full())
        self.assertNotEqual(first, open(self.draft).read())
        out, stop = run("multisig-send", self.draft, "--node", self.url)
        self.assertIsNone(stop, out)
        self.mine()
        with open(self.draft, "w") as f:
            f.write(first)
        out, stop = run("multisig-send", self.draft, "--node", self.url)
        self.assertIn("NOT SENT: number 0 was used", stop)
        self.assertEqual(self.paid(), 7000)

    def test_a_second_payment_waits_behind_the_first(self):
        self.assertIsNone(self.full(7000))
        self.assertIsNone(run("multisig-send", self.draft, "--node", self.url)[1])
        self.assertIsNone(self.full(8000))
        self.assertIsNone(run("multisig-send", self.draft, "--node", self.url)[1])
        self.assertEqual(sorted(n for _, n in self.node.pool.keys()), [0, 1])
        self.mine()
        self.assertEqual(self.paid(), 15000)

    def test_a_co_signer_who_knows_it_was_mined_is_stopped(self):
        """Thirteenth review, 4: "its time has passed" is no harm only for a
        payment that was not mined. And 8: one mistyped height, kept for
        good, switched the warning off."""
        self.assertIsNone(self.full())
        self.assertIsNone(run("multisig-send", self.draft, "--node", self.url)[1])
        self.mine()
        carol = self.keys[2]
        self.assertIsNone(
            run(
                "multisig-draft",
                self.policy,
                self.draft,
                self.dave,
                7000,
                "--again",
                "--node",
                self.url,
            )[1]
        )
        self.assertIsNone(run("multisig-pending", self.policy, "--node", self.url)[1])
        out, stop = run("multisig-sign", carol.file, self.draft, "--yes", "--chain-height", 5000)
        self.assertIn("already on record: number 0", stop)
        out, stop = run("multisig-sign", carol.file, self.draft, "--yes", "--chain-height", 10**9)
        self.assertIn("cannot be right", stop)

    def test_what_was_mined_is_remembered_as_long_as_a_draft_may_live(self):
        shared = wallet.Shared(bytes.fromhex(self.policy), PARAMS)
        with shared.record() as record:
            tx = Tx(
                PARAMS.chain_id, MULTI_SUITE, bytes.fromhex(self.policy), 0, 900, ((MINER, 1000),)
            )
            record.entries = [wallet.Entry(tx, "settled", 0, (), (5, b""), 5)]
            for height, kept in ((1000, 1), (5 + wallet.DRAFT_EXPIRES_IN, 1), (3000, 0)):
                record.settle(
                    mock.Mock(height=height, base=0, params=mock.Mock(notaries=None)), 1, None
                )
                self.assertEqual(len(record.entries), kept, height)

    def test_a_co_signer_who_signed_the_same_before_is_stopped(self):
        """One owner drafts twice under two numbers and asks for a second
        signature "because the first was lost"."""
        self.assertIsNone(self.full())
        self.assertIsNone(run("multisig-send", self.draft, "--node", self.url)[1])
        carol = self.keys[2]
        self.assertIsNone(
            run(
                "multisig-draft",
                self.policy,
                self.draft,
                self.dave,
                7000,
                "--again",
                "--node",
                self.url,
            )[1]
        )
        out, stop = run("multisig-sign", carol.file, self.draft, "--yes")
        self.assertIn("already on record: number 0", stop)
        self.assertEqual(json.load(open(self.draft))["signatures"], {})
        self.assertIsNone(run("multisig-sign", carol.file, self.draft, "--yes", "--again")[1])

    def test_what_is_on_record_is_shown(self):
        self.assertIsNone(self.full())
        out, stop = run("multisig-pending", self.policy, "--node", self.url)
        self.assertIsNone(stop, out)
        self.assertRegex(out, "DRAFTED or signed here.*number 0: 7000 coin")
        self.assertIsNone(run("multisig-send", self.draft, "--node", self.url)[1])
        out, stop = run("multisig-pending", self.policy, "--node", self.url)
        self.assertNotIn("DRAFTED", out)
        self.assertIn("number 0: 7000 coin", out)
        self.mine()
        out, stop = run("multisig-pending", self.policy, "--node", self.url)
        self.assertIn("settled: it was mined in block 2", out)
        self.assertIn("nothing from this shared account is waiting", out)

    # ---- twelfth review: several owners, each with a wallet of their own ----

    def owner(self, i, *argv):
        """A command run by owner `i` on their own machine."""
        from unittest import mock

        with mock.patch.dict(
            os.environ, {"HASHCHAIN_HOME": os.path.join(self.tmp.name, f"home{i}")}
        ):
            return run(*argv)

    def make(self, by, to_and_amounts, expires_in, *more):
        out, stop = self.owner(
            by,
            "multisig-draft",
            self.policy,
            self.draft,
            *to_and_amounts,
            "--expires-in",
            expires_in,
            "--node",
            self.url,
            *more,
        )
        self.assertIsNone(stop, out)

    def test_an_owner_who_sends_late_is_not_told_that_it_failed(self):
        """3 of the review. Carol sends the same file long after Alice did.
        Her wallet began its search near the day she sent it, found nothing,
        and said "never can be mined, send it again". It was paid twice."""
        self.make(0, (self.dave, 7000), 200)
        for i in (0, 1):
            self.assertIsNone(
                self.owner(i, "multisig-sign", self.keys[i].file, self.draft, "--yes")[1]
            )
        self.assertIsNone(self.owner(0, "multisig-send", self.draft, "--node", self.url)[1])
        self.mine()
        from unittest import mock

        with patched(wallet, "LOOK_BACK", 5):
            for _ in range(20):
                self.mine()
            self.owner(2, "multisig-send", self.draft, "--node", self.url)
            said = ""
            for _ in range(3):
                out, stop = self.owner(2, "multisig-pending", self.policy, "--node", self.url)
                said += out + (stop or "")
                for _ in range(8):
                    self.mine()
        self.assertIn("settled: it was mined in block 2", said)
        self.assertNotIn("never can be mined", said)
        self.assertNotIn("beaten", said)

    def test_a_co_signer_agrees_to_a_payment_once(self):
        """4 of the review: three ways to have Bob sign the same twice."""
        eve = cli.format_address(key("eve").addr)
        ways = {
            "the second ends much later": ((self.dave, 7000), 20, (self.dave, 7000), 180),
            "the same people in another order": (
                (self.dave, 7000, eve, 8000),
                60,
                (eve, 8000, self.dave, 7000),
                60,
            ),
            "the amount in two parts": (
                (self.dave, 7000),
                60,
                (self.dave, 3000, self.dave, 4000),
                60,
            ),
        }
        for n, (way, (first, ends, second, later)) in enumerate(ways.items()):
            with self.subTest(way):
                self.make(3 + n, first, ends)
                bob = ("multisig-sign", self.keys[1].file, self.draft, "--yes")
                self.assertIsNone(self.owner(10 + n, *bob)[1])
                self.owner(3 + n, "multisig-sign", self.keys[0].file, self.draft, "--yes")
                self.assertIsNone(
                    self.owner(3 + n, "multisig-send", self.draft, "--node", self.url)[1]
                )
                self.make(3 + n, second, later, "--again")
                out, stop = self.owner(10 + n, *bob)
                self.assertIn("already on record", stop or out)
                self.mine()

    def test_an_old_finished_payment_does_not_hide_a_live_one(self):
        """Last month's rent is over, this month's is signed; a third draft
        of the same rent must be stopped by the second."""
        bob = ("multisig-sign", self.keys[1].file, self.draft, "--yes")
        self.make(0, (self.dave, 7000), 5)
        self.assertIsNone(self.owner(1, *bob)[1])
        for _ in range(20):
            self.mine()
        self.assertIsNone(self.owner(1, "multisig-pending", self.policy, "--node", self.url)[1])
        self.make(0, (self.dave, 7000), 50, "--again")
        out, stop = self.owner(1, *bob)
        self.assertIsNone(stop, "last month's stopped this month's: " + str(stop))
        self.make(0, (self.dave, 6000), 50)  # takes the number, so the next has another
        self.owner(0, "multisig-sign", self.keys[0].file, self.draft, "--yes")
        self.make(2, (self.dave, 7000), 50, "--again")
        tx = cli._read_draft(self.draft)[0]
        self.assertEqual(tx.nonce, 0)
        moved = replace(tx, nonce=1)  # a hostile owner numbers it as they like
        cli._write_draft(self.draft, moved, {})
        out, stop = self.owner(1, *bob)
        self.assertIn("already on record", stop or out)

    def test_an_owner_who_only_signs_can_go_on_signing(self):
        """7 of the review: the 65th signature was refused for ever."""
        from unittest import mock

        with patched(wallet, "MAX_REMEMBERED", 4):
            drafter = os.path.join(self.tmp.name, "home0", "shared-" + self.shared.hex() + ".sent")

            def sign(amount, *more):
                if os.path.exists(drafter):  # only the one who signs is looked at here
                    os.unlink(drafter)
                self.make(0, (self.dave, amount), 5, "--again")
                return self.owner(
                    1, "multisig-sign", self.keys[1].file, self.draft, "--yes", *more
                )[1]

            for amount in range(7000, 7004):
                self.assertIsNone(sign(amount))
            self.assertIn("multisig-pending", sign(7004))
            for _ in range(20):
                self.mine()
            self.assertIn("--chain-height", sign(7005))  # it cannot know that time has passed
            self.assertIsNone(sign(7006, "--chain-height", self.node.chain.height))
            self.assertIsNone(self.owner(1, "multisig-pending", self.policy, "--node", self.url)[1])
            self.assertIsNone(sign(7007))

    def test_what_is_called_safe_is_allowed(self):
        """9 of the review: "sending the same draft again is safe", and then
        it was refused as a second payment."""
        from unittest import mock

        self.assertIsNone(self.full())
        with mock.patch.object(wallet.Nodes, "offer", lambda n, tx: ("unclear", "")):
            self.assertIn(
                "same draft again is safe", run("multisig-send", self.draft, "--node", self.url)[1]
            )
        out, stop = run("multisig-send", self.draft, "--node", self.url)
        self.assertIsNone(stop, out)
        self.assertEqual(len(self.node.pool), 1)

    def test_a_refused_rival_leaves_the_first_one_waiting(self):
        self.assertIsNone(self.full(7000))
        second = self.draft + "2"
        self.assertIsNone(
            run("multisig-draft", self.policy, second, self.dave, 8000, "--node", self.url)[1]
        )
        for k in (self.keys[0], self.keys[2]):
            self.assertIsNone(run("multisig-sign", k.file, second, "--yes")[1])
        self.assertIsNone(run("multisig-send", self.draft, "--node", self.url)[1])
        self.assertIn("node refused", run("multisig-send", second, "--node", self.url)[1])
        out, _ = run("multisig-pending", self.policy, "--node", self.url)
        self.assertRegex(out, r"(?m)^number 0: 7000 coin")
        self.assertRegex(out, r"(?m)^REFUSED .*number 0: 8000 coin")

    def test_a_draft_that_never_expires_is_not_signed_unawares(self):
        self.make(0, (self.dave, 7000), 50)
        tx = cli._read_draft(self.draft)[0]
        cli._write_draft(self.draft, replace(tx, expires=0), {})
        sign = ("multisig-sign", self.keys[1].file, self.draft, "--yes")
        self.assertIn("never expires", self.owner(1, *sign)[1])
        self.assertIsNone(self.owner(1, *sign, "--never-expires")[1])

    def test_a_key_on_a_machine_that_is_never_online(self):
        """The answer to a computer that may be watched (O22): the online one
        holds no key. It drafts and sends; the other only ever sees a file.
        Every use of the network there would fail this test."""
        import socket
        from unittest import mock

        out, stop = run("multisig-new", 1, run("pubkey", self.keys[0].file)[0].splitlines()[0])
        self.assertIsNone(stop, out)
        policy, account = out.split("policy:")[1].split()[0], out.split("address:")[1].split()[0]
        self.mine(cli.parse_address(account))
        out, stop = run("multisig-draft", policy, self.draft, self.dave, 7000, "--node", self.url)
        self.assertIsNone(stop, out)
        offline = os.path.join(self.tmp.name, "offline-home")
        with (
            mock.patch.dict(os.environ, {"HASHCHAIN_HOME": offline}),
            mock.patch.object(socket, "socket", side_effect=AssertionError("went online")),
            mock.patch.object(
                socket, "create_connection", side_effect=AssertionError("went online")
            ),
        ):
            out, stop = run("multisig-sign", self.keys[0].file, self.draft, "--yes")
            self.assertIsNone(stop, out)
            self.assertIn(f"pays 7000 coin to {self.dave}", out)
            self.assertIn("1 of the 1", out)
        out, stop = run("multisig-send", self.draft, "--node", self.url)
        self.assertIsNone(stop, out)
        self.mine()
        self.assertEqual(self.paid(), 7000)
        # The online machine, taken over, changes a payment before it is
        # carried across: what is shown is what would be signed.
        self.assertIsNone(
            run("multisig-draft", policy, self.draft, self.address, 9000, "--node", self.url)[1]
        )
        with mock.patch.dict(os.environ, {"HASHCHAIN_HOME": offline}):
            out, _ = run("multisig-sign", self.keys[0].file, self.draft, "--yes")
        self.assertIn(f"pays 9000 coin to {self.address}", out)
        # Asked for the first payment once more, the offline one remembers it.
        self.assertIsNone(
            run(
                "multisig-draft", policy, self.draft, self.dave, 7000, "--again", "--node", self.url
            )[1]
        )
        with mock.patch.dict(os.environ, {"HASHCHAIN_HOME": offline}):
            out, stop = run("multisig-sign", self.keys[0].file, self.draft, "--yes")
        self.assertIn("already on record", stop)

    # ---- escrows of an account whose keys are never online ----

    SECRET = bytes(range(32))
    HASH = hashlib.sha256(SECRET).hexdigest()

    def lock_offline(self, *more, blocks=60, recipient=None):
        """Drafted online, signed twice where no network can be used, sent."""
        import socket
        from unittest import mock

        out, stop = run(
            "multisig-lock",
            self.policy,
            self.draft,
            recipient or self.dave,
            5_000_000,
            "--hash",
            self.HASH,
            "--blocks",
            blocks,
            "--node",
            self.url,
            *more,
        )
        self.assertIsNone(stop, out)
        for i in (0, 2):
            with mock.patch.object(socket, "socket", side_effect=AssertionError("went online")):
                out, stop = self.owner(i, "multisig-sign", self.keys[i].file, self.draft, "--yes")
            self.assertIsNone(stop, out)
            self.assertIn("LOCKS 5000000 coin", out)
            self.assertIn(f"for {self.dave}", out)
            self.assertIn(self.HASH, out)
        out, stop = run("multisig-send", self.draft, "--node", self.url)
        self.assertIsNone(stop, out)
        self.mine()
        return re.search(r"escrow id ([0-9a-f]{64})", out).group(1)

    def test_an_offline_account_locks_and_any_key_brings_the_coin_home(self):
        before = self.node.chain.account(self.shared)[0]
        escrow = self.lock_offline(blocks=20)
        self.assertLess(self.node.chain.account(self.shared)[0], before - 5_000_000)
        self.assertIsNotNone(self.node.chain.escrow(bytes.fromhex(escrow)))
        eve = key("eve")  # an everyday key with a little coin
        self.mine(eve.addr)
        for _ in range(20):
            self.mine()
        held = self.node.chain.account(self.shared)[0]
        out, stop = run("refund", eve.file, escrow, "--node", self.url)
        self.assertIsNone(stop, out)
        self.mine()
        self.assertEqual(self.node.chain.account(self.shared)[0], held + 5_000_000)

    def test_an_offline_account_is_paid_by_a_claim_sent_with_any_key(self):
        dave, eve = key("dave"), key("eve")
        self.mine(dave.addr), self.mine(eve.addr)
        out, stop = run(
            "lock",
            dave.file,
            self.address,
            5_000_000,
            "--hash",
            self.HASH,
            "--blocks",
            40,
            "--node",
            self.url,
        )
        self.assertIsNone(stop, out)
        self.mine()
        escrow = re.search(r"escrow id: ([0-9a-f]{64})", out).group(1)
        held = self.node.chain.account(self.shared)[0]
        out, stop = run(
            "claim", eve.file, escrow, self.SECRET.hex(), "--wait", 0, "--node", self.url
        )
        self.assertIsNone(stop, out)
        self.assertIn("NOT this key", out)
        self.mine()
        self.assertEqual(self.node.chain.account(self.shared)[0], held + 5_000_000)

    def test_a_lock_is_not_signed_twice_or_sent_on_other_terms(self):
        self.lock_offline()
        out, stop = run(
            "multisig-lock",
            self.policy,
            self.draft,
            self.dave,
            5_000_000,
            "--hash",
            self.HASH,
            "--blocks",
            90,
            "--node",
            self.url,
        )
        self.assertIn("already on record", stop)
        out, stop = run(
            "multisig-lock",
            self.policy,
            self.draft,
            self.dave,
            5_000_000,
            "--hash",
            self.HASH,
            "--blocks",
            90,
            "--node",
            self.url,
            "--again",
        )
        self.assertIsNone(stop, out)
        out, stop = self.owner(0, "multisig-sign", self.keys[0].file, self.draft, "--yes")
        self.assertIn("already on record", stop)
        # The online machine, taken over, puts in another hash: whoever knows
        # its secret could take this and give away nothing.
        other = hashlib.sha256(b"x" * 32).hexdigest()
        out, stop = run(
            "multisig-lock",
            self.policy,
            self.draft,
            self.dave,
            5_000_000,
            "--hash",
            other,
            "--blocks",
            90,
            "--node",
            self.url,
        )
        self.assertIsNone(stop, out)
        out, stop = self.owner(0, "multisig-sign", self.keys[0].file, self.draft, "--yes")
        self.assertIn(other, out)
        self.assertIn("compare that hash", out)
        self.assertIn("to one of the same people", out)
        # A lock that also pays somebody is no lock this wallet will show.
        tx = cli._read_draft(self.draft)[0]
        cli._write_draft(self.draft, replace(tx, outputs=((key("eve").addr, 9000),)), {})
        self.assertIn(
            "not a", self.owner(0, "multisig-sign", self.keys[0].file, self.draft, "--yes")[1]
        )

    def test_a_lock_that_took_too_long_to_sign_is_not_mined(self):
        out, stop = run(
            "multisig-lock",
            self.policy,
            self.draft,
            self.dave,
            5_000_000,
            "--hash",
            self.HASH,
            "--blocks",
            12,
            "--node",
            self.url,
        )
        self.assertIsNone(stop, out)
        tx = cli._read_draft(self.draft)[0]
        self.assertEqual(tx.expires, tx.action[5] - 1)
        for i in (0, 1):
            self.owner(i, "multisig-sign", self.keys[i].file, self.draft, "--yes")
        for _ in range(13):
            self.mine()
        self.assertIsNotNone(run("multisig-send", self.draft, "--node", self.url)[1])
        self.assertEqual(len(self.node.pool), 0)

    def test_a_non_owner_cannot_sign(self):
        run("multisig-draft", self.policy, self.draft, self.dave, 7000, "--node", self.url)
        out, stop = run("multisig-sign", key("dave").file, self.draft, "--yes")
        self.assertIn("not one of the shared account's owners", stop)

    def test_draft_altered_after_the_first_signature_loses_that_signature(self):
        run("multisig-draft", self.policy, self.draft, self.dave, 7000, "--node", self.url)
        run("multisig-sign", self.keys[0].file, self.draft, "--yes")
        # The second owner is handed a draft that now pays the attacker more.
        with open(self.draft) as f:
            draft = json.load(f)
        body = bytes.fromhex(draft["body"])
        position = body.rindex((7000).to_bytes(8, "big"))
        draft["body"] = (body[:position] + (9000).to_bytes(8, "big") + body[position + 8 :]).hex()
        with open(self.draft, "w") as f:
            json.dump(draft, f)
        out, stop = run("multisig-sign", self.keys[1].file, self.draft, "--yes")
        self.assertIn("pays 9000 coin", out)  # shown what it really does
        self.assertIn("0 of the 2 needed", out)  # and the first signature no longer counts
        out, stop = run("multisig-send", self.draft, "--node", self.url)
        self.assertIn("1 more valid signatures", stop)
        self.assertEqual(self.node.pool.items, {})

    def test_signing_asks_first_and_declining_signs_nothing(self):
        from unittest import mock

        run("multisig-draft", self.policy, self.draft, self.dave, 7000, "--node", self.url)
        before = open(self.draft).read()
        with mock.patch("builtins.input", return_value="no"):
            out, stop = run("multisig-sign", self.keys[0].file, self.draft)
        self.assertEqual(stop, "not signed")
        self.assertEqual(open(self.draft).read(), before)

    def test_planted_link_beside_the_draft_is_not_followed(self):
        """Found by review: drafts are passed around. A link planted at the
        old temp name pointed the write at the signer's own key file."""
        run("multisig-draft", self.policy, self.draft, self.dave, 7000, "--node", self.url)
        victim = os.path.join(self.tmp.name, "precious.pem")
        with open(victim, "w") as f:
            f.write("my key")
        os.symlink(victim, self.draft + ".tmp")
        out, stop = run("multisig-sign", self.keys[0].file, self.draft, "--yes")
        self.assertIsNone(stop, out)
        self.assertEqual(open(victim).read(), "my key")
        self.assertFalse(os.path.islink(self.draft))
        left = [n for n in os.listdir(self.tmp.name) if n.startswith(".draft-")]
        self.assertEqual(left, [])

    def test_co_signer_is_stopped_by_an_absurd_fee(self):
        out, stop = run(
            "multisig-draft",
            self.policy,
            self.draft,
            self.dave,
            7000,
            "--fee",
            40_000_000,
            "--allow-high-fee",
            "--node",
            self.url,
        )
        self.assertIsNone(stop, out)
        out, stop = run("multisig-sign", self.keys[0].file, self.draft, "--yes")
        self.assertIn("Not signed", stop)
        with open(self.draft) as f:
            self.assertEqual(json.load(f)["signatures"], {})
        out, stop = run("multisig-sign", self.keys[0].file, self.draft, "--yes", "--allow-high-fee")
        self.assertIsNone(stop, out)

    def test_junk_and_foreign_drafts(self):
        for content in (
            "",
            "[]",
            "{}",
            '{"body": "zz", "signatures": {}}',
            "[" * 100_000,
            '{"body": "00", "signatures": {"x": "00"}}',
        ):
            with open(self.draft, "w") as f:
                f.write(content)
            for command in (
                ("multisig-sign", self.keys[0].file, self.draft, "--yes"),
                ("multisig-send", self.draft, "--node", self.url),
            ):
                out, stop = run(*command)
                self.assertIn("not a transaction draft", stop)
        # A draft for another network is refused by name.
        run("multisig-draft", self.policy, self.draft, self.dave, 7000, "--node", self.url)
        from unittest import mock
        import sys

        other = [
            "hashchain",
            "--network",
            "other",
            "--bits",
            "4",
            "--memory",
            "0",
            "multisig-sign",
            self.keys[0].file,
            self.draft,
            "--yes",
        ]
        with mock.patch.object(sys, "argv", other):
            with self.assertRaisesRegex(SystemExit, "different network"):
                cli.main()
        self.assertEqual(BASE[1], "wallet-test")


if __name__ == "__main__":
    unittest.main()
