"""Vaults: whoever steals the everyday key gets nothing from them, as long as
the owner looks within the waiting time. The thief here has the key, knows all
that this program knows, and does what they can."""

import contextlib
import io
import os
import re
import tempfile
import unittest
from dataclasses import replace
from unittest import mock

from hashchain import explore, history, vaults, wallet
from hashchain.chain import (
    ASK,
    CLAIM,
    ISSUE,
    LOCK,
    MAX_DELAY,
    PAY,
    RESCUE,
    TRANSFER,
    VAULT,
    ZERO_HASH,
    Chain,
    Invalid,
    Params,
    Tx,
    address,
    apply_tx,
    mine,
)
from hashchain.encoding import H, DecodeError
from hashchain.node import Node
from hashchain.pool import BEHIND, Pool
from hashchain.state import (
    State,
    account_key,
    decode_value,
    encode_value,
    token_balance_key,
    vault_key,
)
from .helpers import cli
from tests.helpers import Clock, fresh_wallet, key
from tests.test_always import fast_signatures, signed
from tests.test_wallet import MINER, PARAMS, mine_on, run

NEW, COST = 1000, 10_000
OWNER, SAFE, THIEF, OTHER = 1, 2, 3, 4


def addr(who: int) -> bytes:
    return address(1, who.to_bytes(32, "big"))


class Rules(unittest.TestCase):
    P = Params(name="vaults", difficulty_bits=4, min_new_account=NEW, entry_cost=COST, rules=4)

    def setUp(self):
        fast_signatures(self)
        self.state = State({addr(OWNER): (1_000_000, 0), addr(OTHER): (1_000_000, 0)})
        self.height = 100

    def do(self, who, action, fee=10, outputs=(), params=None):
        params = params or self.P
        count = self.state.get(addr(who), (0, 0))[1]
        tx = signed(params, who, count, fee, outputs, action)
        self.assertEqual(Tx.decode(tx.encode()), tx)
        apply_tx(self.state, tx, params, height=self.height)
        return tx

    def refused(self, why, *args, **more):
        before = self.state.root()
        with self.assertRaisesRegex(Invalid, why):
            self.do(*args, **more)
        self.assertEqual(self.state.root(), before, "a refused one changed something")

    def coin(self, who) -> int:
        return self.state.get(addr(who), (0, 0))[0]

    def vault(self, amount=500_000, delay=50, asset=ZERO_HASH, by=OWNER, safe=SAFE) -> bytes:
        return H(b"vault", self.do(by, (VAULT, asset, amount, addr(safe), delay)).txid)

    def held(self, name):
        found = self.state.get(vault_key(name))
        return found and vaults.Vault(*found)

    def token(self, by=OWNER, supply=1000) -> bytes:
        return H(b"token", self.do(by, (ISSUE, b"gold", supply)).txid)

    # ---- the life of one ----------------------------------------------------

    def test_ask_wait_and_be_paid(self):
        name = self.vault()
        self.assertEqual(self.coin(OWNER), 1_000_000 - 500_000 - 10 - COST)
        self.do(OWNER, (ASK, name, 200_000, addr(OTHER)))
        self.assertEqual(self.held(name)[5:], (200_000, addr(OTHER), 150))
        self.height = 149
        self.refused("waiting time", OWNER, (PAY, name))
        self.height = 150
        self.do(OWNER, (PAY, name))
        self.assertEqual(self.coin(OTHER), 1_200_000)
        self.assertEqual(
            self.held(name), (ZERO_HASH, 300_000, addr(OWNER), addr(SAFE), 50, 0, ZERO_HASH, 0)
        )
        self.refused("nothing was asked", OWNER, (PAY, name))  # not a second time

    def test_all_of_it_and_it_is_gone(self):
        name = self.vault()
        self.do(OWNER, (ASK, name, 500_000, addr(OWNER)))
        self.height += 50
        before = self.coin(OWNER)
        self.do(OWNER, (PAY, name))
        self.assertEqual(self.coin(OWNER), before + 500_000 - 10)
        self.assertIsNone(self.held(name))
        self.refused("unknown vault", OWNER, (ASK, name, 1, addr(OWNER)))

    def test_a_thief_with_the_key_gets_nothing(self):
        name = self.vault()
        self.refused("not for this key", OWNER, (RESCUE, name))
        self.do(OWNER, (ASK, name, 500_000, addr(THIEF)))
        self.refused("waiting time", OWNER, (PAY, name))
        self.refused("insufficient", OWNER, (), fee=0, outputs=((addr(THIEF), 600_000),))
        # nor burnt as a fee
        self.refused("insufficient", OWNER, (ASK, name, 0, ZERO_HASH), fee=490_000)
        self.do(SAFE, (RESCUE, name))  # a key that had nothing, and no account
        self.assertEqual(self.coin(SAFE), 500_000 - 10 - COST)
        self.assertIsNone(self.held(name))
        self.height += 1000
        self.refused("unknown vault", OWNER, (PAY, name))
        self.assertEqual(self.coin(THIEF), 0)

    def test_the_rescue_wins_until_the_very_block_of_the_payment(self):
        name = self.vault()
        self.do(OWNER, (ASK, name, 400_000, addr(THIEF)))
        self.height += 50
        self.do(OWNER, (PAY, name))
        self.do(SAFE, (RESCUE, name))  # even then, what is left
        self.assertEqual(self.coin(SAFE), 100_000 - 10 - COST)

    def test_asking_again_starts_the_clock_again(self):
        name = self.vault()
        self.do(OWNER, (ASK, name, 10_000, addr(OWNER)))
        self.height += 49
        self.do(OWNER, (ASK, name, 500_000, addr(THIEF)))  # swapped at the last moment
        self.height += 1
        self.refused("waiting time", OWNER, (PAY, name))
        self.do(OWNER, (ASK, name, 0, ZERO_HASH))
        self.assertEqual(self.held(name)[5:], (0, ZERO_HASH, 0))
        self.height += 1000
        self.refused("nothing was asked", OWNER, (PAY, name))

    def test_nobody_else_may_touch_it(self):
        name = self.vault()
        for who in (OTHER, SAFE):
            for action in ((ASK, name, 1000, addr(who)), (PAY, name)):
                if who == SAFE:
                    self.state[addr(SAFE)] = (50_000, 0)
                self.refused("not for this key", who, action)
        self.refused("not for this key", OTHER, (RESCUE, name))

    # ---- what cannot be made --------------------------------------------------

    def test_vaults_that_would_be_none(self):
        self.refused("two different keys", OWNER, (VAULT, ZERO_HASH, 50_000, addr(OWNER), 5))
        self.refused("too little", OWNER, (VAULT, ZERO_HASH, NEW + COST - 1, addr(SAFE), 5))
        self.refused("malformed", OWNER, (VAULT, ZERO_HASH, 50_000, addr(SAFE), 0))
        self.refused("malformed", OWNER, (VAULT, ZERO_HASH, 50_000, addr(SAFE), MAX_DELAY + 1))
        self.refused("malformed", OWNER, (VAULT, ZERO_HASH, 0, addr(SAFE), 5))
        self.refused("insufficient", OWNER, (VAULT, ZERO_HASH, 1_000_000, addr(SAFE), 5))
        self.refused("unknown token", OWNER, (VAULT, bytes([9]) * 32, 5, addr(OTHER), 5))
        self.do(OWNER, (VAULT, ZERO_HASH, NEW + COST, addr(SAFE), MAX_DELAY))

    def test_requests_that_could_never_be_paid(self):
        name = self.vault()
        for action in (
            (ASK, name, 500_001, addr(OWNER)),
            (ASK, name, 0, addr(OWNER)),
            (ASK, name, 5000, ZERO_HASH),
        ):
            self.refused("not what this vault", OWNER, action)
        self.refused("too small", OWNER, (ASK, name, NEW - 1, addr(THIEF)))
        self.do(OWNER, (ASK, name, NEW, addr(THIEF)))
        self.do(OWNER, (ASK, name, 1, addr(OTHER)))  # one with an account may get little
        # A thief who cannot have it all must not make the rest unreachable.
        self.refused(
            "too little in the vault", OWNER, (ASK, name, 500_000 - NEW - COST + 1, addr(OTHER))
        )
        self.do(OWNER, (ASK, name, 500_000 - NEW - COST, addr(OTHER)))
        self.do(OWNER, (ASK, name, 500_000, addr(OTHER)))

    def test_opening_an_account_for_the_one_paid_costs_the_sender(self):
        name = self.vault()
        self.do(OWNER, (ASK, name, 50_000, addr(THIEF)))
        self.height += 50
        before = self.coin(OWNER)
        self.do(OWNER, (PAY, name))
        self.assertEqual((self.coin(OWNER), self.coin(THIEF)), (before - 10 - COST, 50_000))

    def test_a_rescue_that_leaves_too_little_for_an_account(self):
        name = self.vault(amount=NEW + COST + 100)
        self.refused("too small to open", SAFE, (RESCUE, name), fee=101)
        self.do(SAFE, (RESCUE, name), fee=100)
        self.assertEqual(self.coin(SAFE), NEW)

    def test_tokens(self):
        token = self.token()
        self.refused("needs an account", OWNER, (VAULT, token, 600, addr(SAFE), 50))
        self.state[addr(SAFE)] = (1, 0)
        name = self.vault(600, asset=token)
        self.assertEqual(self.state.get(token_balance_key(token, addr(OWNER))), 400)
        self.do(OWNER, (ASK, name, 100, addr(OTHER)))
        self.height += 50
        before = self.coin(OWNER)
        self.do(OWNER, (PAY, name))
        self.assertEqual(self.state.get(token_balance_key(token, addr(OTHER))), 100)
        self.assertEqual(self.coin(OWNER), before - 10 - COST)
        self.refused("insufficient", SAFE, (RESCUE, name))  # its fee is coin, and it has none
        self.state[addr(SAFE)] = (COST + 10, 0)
        self.do(SAFE, (RESCUE, name))
        self.assertEqual(self.state.get(token_balance_key(token, addr(SAFE))), 500)
        self.assertIsNone(self.held(name))

    def test_older_rules_know_none(self):
        old = replace(self.P, rules=3)
        self.refused("no vaults", OWNER, (VAULT, ZERO_HASH, 50_000, addr(SAFE), 5), params=old)
        for kind in (PAY, RESCUE):
            self.refused("no vaults", OWNER, (kind, bytes(32)), params=old)
        self.refused("no vaults", OWNER, (ASK, bytes(32), 1, addr(SAFE)), params=old)

    def test_from_a_height_on(self):
        later = replace(self.P, rules=3, changes=((200, 4),))
        self.assertEqual(later.chain_id, replace(self.P, rules=3).chain_id)
        action = (VAULT, ZERO_HASH, 50_000, addr(SAFE), 5)
        self.height = 199
        self.refused("no vaults", OWNER, action, params=later)
        self.height = 200
        self.do(OWNER, action, params=later)

    def test_the_entry_and_its_proof(self):
        name = self.vault()
        entry = self.state[vault_key(name)]
        raw = encode_value(vault_key(name), entry)
        self.assertEqual((len(raw), decode_value(vault_key(name), raw)), (160, entry))
        for bad in (raw[:-1], raw + b"\0"):
            with self.assertRaises(DecodeError):
                decode_value(vault_key(name), bad)

    def test_coin_is_neither_made_nor_lost(self):
        def total():
            return sum(v[0] for k, v in self.state.items() if len(k) == 32) + sum(
                v[1]
                for k, v in self.state.items()
                if len(k) == 33 and k[0] == 6 and v[0] == ZERO_HASH
            )

        start = total()
        name = self.vault()
        self.assertEqual(total(), start - 10 - COST)
        self.do(OWNER, (ASK, name, 60_000, addr(THIEF)))
        self.height += 50
        self.do(OWNER, (PAY, name))
        self.assertEqual(total(), start - 30 - 2 * COST)
        self.do(SAFE, (RESCUE, name))
        self.assertEqual(total(), start - 40 - 3 * COST)


class Waiting(unittest.TestCase):
    """Among the payments that wait."""

    P = replace(Rules.P, min_new_account=10, entry_cost=100)

    def setUp(self):
        fast_signatures(self)
        self.state = State({addr(w): (10**9, 0) for w in (OWNER, OTHER)})
        self.pool = Pool(self.P, 1)
        tx = signed(self.P, OWNER, 0, 10, (), (VAULT, ZERO_HASH, 10**6, addr(SAFE), 5))
        apply_tx(self.state, tx, self.P, height=10)
        self.name = H(b"vault", tx.txid)

    def add(self, who, number, action=(), outputs=(), fee=10_000):
        tx = signed(self.P, who, number, fee, outputs, action, 200)
        self.pool.add(tx, self.state, 11)
        self.pool.check(self.state, 11)
        return tx

    def test_nothing_ordinary_stands_behind_it(self):
        """Fifteen payments behind a request that a rescue kills would hold
        their places for the price of none."""
        self.add(OWNER, 1, (ASK, self.name, 5000, addr(THIEF)))
        with self.assertRaisesRegex(Invalid, re.escape(BEHIND)):
            self.add(OWNER, 2, (), ((addr(OTHER), 5000),))
        with self.assertRaisesRegex(Invalid, re.escape(BEHIND)):
            self.add(OWNER, 2, (ASK, self.name, 5001, addr(THIEF)))
        with self.assertRaisesRegex(Invalid, re.escape(BEHIND)):
            self.add(OWNER, 2, (VAULT, ZERO_HASH, 10**6, addr(SAFE), 5))

    def test_one_that_takes_the_place_of_another_drops_what_was_behind(self):
        self.add(OWNER, 1, (), ((addr(OTHER), 5000),))
        self.add(OWNER, 2, (), ((addr(OTHER), 5000),))
        self.add(OWNER, 1, (ASK, self.name, 5000, addr(THIEF)), fee=50_000)
        self.assertEqual(len(self.pool), 1)

    def test_whoever_is_paid_a_token_may_empty_their_account_of_it(self):
        """Then the payment costs an entry more. So that must be to spare, or
        they could make a waiting payment impossible, for nothing."""
        token = bytes([9]) * 32
        self.state[b"\1" + token] = (addr(OWNER), 100, b"gold")
        self.state[token_balance_key(token, addr(OTHER))] = 1
        self.state[vault_key(self.name)] = (
            token,
            50,
            addr(OWNER),
            addr(SAFE),
            5,
            20,
            addr(OTHER),
            11,
        )
        self.state[addr(OWNER)] = (10_000 + 99, 1)
        with self.assertRaisesRegex(Invalid, "to spare"):
            self.add(OWNER, 1, (PAY, self.name))
        self.state[addr(OWNER)] = (10_000 + 100, 1)
        self.add(OWNER, 1, (PAY, self.name))

    def test_many_rescues_wait_together(self):
        """One a block saved nine vaults of sixteen from a thief who had
        asked for all in one block (found by a review)."""
        names = [self.name, *(bytes([n]) * 32 for n in range(50, 60))]
        for name in names:
            self.state[vault_key(name)] = (
                ZERO_HASH,
                10**6,
                addr(OWNER),
                addr(SAFE),
                5,
                0,
                ZERO_HASH,
                0,
            )
        for n, name in enumerate(names):
            self.add(SAFE, n, (RESCUE, name))
        with self.assertRaisesRegex(Invalid, re.escape(BEHIND)):
            self.add(SAFE, len(names), (), outputs=((addr(OTHER), 5000),))
        for tx in self.pool.queue(addr(SAFE), 0):
            apply_tx(self.state, tx, self.P, height=11)
        self.assertFalse(any(vault_key(name) in self.state for name in names))

    def test_a_thief_cannot_keep_the_rescue_out(self):
        self.add(OWNER, 1, (ASK, self.name, 10**6, addr(THIEF)), fee=10**8)
        rescue = self.add(SAFE, 0, (RESCUE, self.name))  # with nothing but what it rescues
        self.assertEqual(len(self.pool), 2)
        apply_tx(self.state, rescue, self.P, height=11)
        self.pool.forget_used(self.state)
        self.pool.recheck(self.state, 12)
        self.assertEqual(len(self.pool), 0, "a request to a vault that is gone goes too")
        self.pool.check(self.state, 12)


def cmd_on(node_url):
    return lambda *argv: run(*argv, "--node", node_url)


class ByCommand(unittest.TestCase):
    """What its owner does, against a real node."""

    def setUp(self):
        fresh_wallet()
        wallet._told.clear()
        self.alice, self.safe, self.bob = key("alice"), key("safe"), key("bob")
        self.node = Node(PARAMS)
        self.addCleanup(self.node.stop)
        self.url = f"http://127.0.0.1:{self.node.start()}"
        self.cmd = cmd_on(self.url)
        mine_on(self.node, self.alice.addr)

    def ok(self, *argv) -> str:
        out, stop = self.cmd(*argv)
        self.assertIsNone(stop, out)
        return out

    def show(self, who) -> str:
        return cli.format_address(who.addr)

    def new(self, amount=1_000_000, delay=5, *more) -> str:
        out = self.ok(
            "vault-new",
            self.alice.file,
            amount,
            "--rescue",
            self.show(self.safe),
            "--delay",
            delay,
            *more,
        )
        mine_on(self.node)
        return re.search(r"vault id: ([0-9a-f]{64})", out)[1]

    def balance(self, who) -> int:
        return self.node.chain.account(who.addr)[0]

    def test_the_whole_way(self):
        name = self.new()
        out = self.ok("vault", name)
        self.assertIn("holds 1000000 coin", out)
        self.assertIn("nothing is asked", out)
        self.assertIn("too early", self.asked(name, 30_000))
        out, stop = self.cmd("vault-ask", self.alice.file, name, 1000, self.show(self.alice))
        self.assertIn("begin again", stop)
        mine_on(self.node, count=3)
        self.assertIn("too early", self.cmd("vault-pay", self.alice.file, name)[1])
        mine_on(self.node)
        self.ok("vault-pay", self.alice.file, name)
        mine_on(self.node)
        self.assertEqual(self.balance(self.bob), 30_000)
        self.assertIn("nothing is asked", self.cmd("vault-pay", self.alice.file, name)[1])

    def asked(self, name, amount) -> str:
        self.ok("vault-ask", self.alice.file, name, amount, self.show(self.bob))
        mine_on(self.node)
        return self.cmd("vault-pay", self.alice.file, name)[1]

    def test_the_rescue(self):
        name = self.new()
        self.asked(name, 900_000)
        self.assertIn(
            "not that vault's rescue key", self.cmd("vault-rescue", self.alice.file, name)[1]
        )
        out = self.ok("vault-rescue", self.safe.file, "--wait", 0, name)
        self.assertIn("has to outbid it", out)
        fee = self.node.pool.payments()[0].fee
        self.assertGreaterEqual(fee, 1_000_000 // 256)
        self.assertLessEqual(fee, 1_000_000 // 20)
        mine_on(self.node)
        self.assertEqual(self.balance(self.safe), 1_000_000 - fee - COST)
        self.assertIn("no such vault", self.cmd("vault-pay", self.alice.file, name)[1])

    def test_the_rescue_of_several(self):
        big, small, other = self.new(5_000_000), self.new(200_000), self.new()
        for name in (big, small, other):
            self.ok("vault-rescue", self.safe.file, "--wait", 0, name)
        self.assertEqual(len(self.node.pool), 3)
        # The first is emptied by somebody else's payment: the rest is sent again, under numbers
        # that count.
        self.node.pool.clear()
        self.asked(big, 5_000_000)
        mine_on(self.node, count=5)
        self.ok("vault-pay", self.alice.file, big)
        mine_on(self.node)
        for _ in range(2):
            for name in (small, other):
                self.cmd("vault-rescue", self.safe.file, "--wait", 0, name)
            mine_on(self.node)
        self.assertGreater(self.balance(self.safe), 1_100_000)
        for name in (small, other):
            self.assertIn("no such vault", self.cmd("vault", name)[1])

    def fees(self):
        return [tx.fee for tx in self.node.pool.payments() if tx.kind == RESCUE]

    def test_a_rescue_sent_again_pays_what_it_says(self):
        """It said that it offered more, and the old fee stood: a thief who
        paid more took a hundred million (found by a review)."""
        name = self.new(10_000_000)
        self.ok(
            "vault-rescue", self.safe.file, name, "--wait", 0, "--fee", 5000, "--allow-high-fee"
        )
        self.assertEqual(self.fees(), [5000])
        out = self.ok("vault-rescue", self.safe.file, name, "--wait", 0)
        self.assertIn(f"now offers {self.fees()[0]}", out)
        self.assertGreaterEqual(self.fees()[0], 10_000_000 // 256)
        self.ok(
            "vault-rescue", self.safe.file, name, "--wait", 0, "--fee", 900_000, "--allow-high-fee"
        )
        self.assertEqual(self.fees(), [900_000])
        out = self.ok("vault-rescue", self.safe.file, name, "--wait", 0)
        self.assertIn("on its way already, with a fee of 900000", out)
        self.assertEqual(self.fees(), [900_000])

    def test_a_late_rescue_bids_for_all_that_is_at_stake(self):
        name = self.new(10_000_000)
        self.asked(name, 10_000_000)
        mine_on(self.node, count=5)
        for share in (8, 4, 2, 2):
            out = self.ok("vault-rescue", self.safe.file, name, "--wait", 0)
            self.assertIn("HURRY", out)
            self.assertEqual(self.fees(), [10_000_000 // share])
        self.ok("vault-pay", self.alice.file, name, "--fee", 1_000_000, "--allow-high-fee")
        mine_on(self.node, txs=self.node.pool.payments())  # in the order that a miner takes them
        self.assertEqual(self.balance(self.safe), 5_000_000 - COST)

    def test_what_a_rescue_offers(self):
        def fee(amount, usual=800, left=99, before=0, most=10**12, asset=ZERO_HASH):
            return wallet.rescue_fee(amount, asset, usual, 8000, 800, left, before, most)

        self.assertEqual(fee(10**8), -(-(10**8) * 8000 // (256 * wallet.SMALLEST_PAYMENT)))
        self.assertEqual(fee(10**8, left=3), 10**8 // 8)
        self.assertEqual(fee(10**8, left=0, before=2 * 10**7), 4 * 10**7)
        self.assertEqual(fee(10**8, left=-5, before=4 * 10**7), 5 * 10**7)  # never more than half
        self.assertEqual(fee(31_000, usual=59_900), 15_500)  # (it once paid more than there was)
        self.assertEqual(fee(31_000, most=9_000, usual=59_900), 9_000)
        self.assertEqual(fee(1_000), 800)
        self.assertEqual(fee(5, asset=bytes([9]) * 32), 20_000)  # a token's worth is not known
        self.assertEqual(fee(5, asset=bytes([9]) * 32, left=1, before=20_000, most=30_000), 30_000)

    def test_it_waits_and_says_that_nothing_is_rescued_yet(self):
        name = self.new()
        out, stop = self.cmd("vault-rescue", self.safe.file, name, "--wait", 3)
        self.assertIn("NOT RESCUED YET", stop)

    def test_a_computer_that_knows_nobody(self):
        name = self.new()
        fresh = lambda *more: run(
            "vault-rescue",
            self.safe.file,
            name,
            "--wait",
            0,
            *more,
            "--node",
            self.url,
            trust=False,
        )
        fresh_wallet()
        self.assertIn("say --force", fresh()[1])
        self.assertEqual(self.fees(), [])
        out, stop = fresh("--force")
        self.assertIsNone(stop, out)
        self.assertLess(self.fees()[0], 1000)  # (no share of an amount that may be made up)

    def test_history_makes_nothing_up_after_a_gap(self):
        """With one block missing it told of a payment that never was."""
        name = self.new()
        self.ok("vault-ask", self.alice.file, name, 50_000, self.show(self.bob))
        mine_on(self.node)
        self.ok("vault-ask", self.alice.file, name, 700_000, self.show(self.safe), "--replace")
        hidden = mine_on(self.node).header.height
        mine_on(self.node, count=5)
        self.ok("vault-pay", self.alice.file, name)
        mine_on(self.node)
        real = wallet.Nodes.block

        def block(nodes, params, header, *more):
            if header.height == hidden:
                raise wallet.Stop("error: nobody has it")
            return real(nodes, params, header, *more)

        with mock.patch.object(wallet.Nodes, "block", block):
            out, stop = self.cmd("history", self.show(self.bob))
        self.assertIn("NOT WHOLE", stop)
        self.assertNotIn("RECEIVED", out)
        self.assertIn("things done with vaults", out)

    def test_pages_about_an_old_vault(self):
        name = self.new()
        old = self.node.chain.height
        self.ok("vault-ask", self.alice.file, name, 50_000, self.show(self.bob))
        mine_on(self.node)
        events, _ = history.read(
            lambda h: h,
            lambda h: self.node.chain.blocks[self.node.chain.main[h]],
            PARAMS,
            self.bob.addr,
            old + 1,
            old + 1,
        )
        self.assertEqual([(e.what, e.asset) for e in events], [("asked", None)])
        self.assertIn("do not say", explore.Explorer.what(None, None))

    def test_the_guard_was_never_awake(self):
        name = self.new()
        self.node.stop()
        out, stop = self.cmd("vault-watch", name, "--time", 1)
        self.assertEqual(stop, "4", out)
        self.assertIn("nobody stands guard", out)

    def test_what_is_left_can_be_rescued(self):
        name = self.new(1_000_000)
        self.assertIn(
            "too little to be rescued",
            self.cmd("vault-ask", self.alice.file, name, 970_000, self.show(self.bob))[1],
        )
        self.ok("vault-ask", self.alice.file, name, 969_000, self.show(self.bob))
        mine_on(self.node, count=6)
        self.ok("vault-pay", self.alice.file, name)
        mine_on(self.node)
        self.ok("vault-rescue", self.safe.file, "--wait", 0, name)
        mine_on(self.node)
        self.assertGreater(self.balance(self.safe), 0)

    def test_nobody_is_told_to_overlook_a_thief(self):
        name = self.new()
        self.assertIn(
            "would hide a thief",
            self.cmd("vault-watch", name, "--time", 2, "--expect", self.show(self.alice))[1],
        )

    def test_a_request_that_died_with_its_vault_blocks_nothing(self):
        name = self.new()
        self.ok("vault-ask", self.alice.file, name, 900_000, self.show(self.bob))
        self.ok("vault-rescue", self.safe.file, "--wait", 0, name)
        rescue = [tx for tx in self.node.pool.payments() if tx.kind == RESCUE]
        mine_on(self.node, txs=rescue)
        out = self.ok("send", self.alice.file, self.show(self.bob), 5000)
        self.assertIn("that vault is not there", out)
        mine_on(self.node)
        self.assertEqual(self.balance(self.bob), 5000)

    def test_mistakes_it_stops(self):
        me = self.show(self.alice)
        self.assertIn(
            "must be another", self.cmd("vault-new", self.alice.file, 10**6, "--rescue", me)[1]
        )
        self.assertIn(
            "at least",
            self.cmd("vault-new", self.alice.file, 20_000, "--rescue", self.show(self.safe))[1],
        )
        self.assertIn("no such vault", self.cmd("vault", "00" * 32)[1])
        out, stop = self.cmd(
            "vault-new", self.alice.file, 50_000_000, "--rescue", self.show(self.safe)
        )
        # with the entry and the fee
        self.assertRegex(stop, r"insufficient balance: this needs 5001\d{4} ")
        name = self.new()
        self.assertIn("holds", self.cmd("vault-ask", self.alice.file, name, 1_000_001, me)[1])
        self.assertIn("nothing is asked", self.cmd("vault-unask", self.alice.file, name)[1])
        self.assertEqual(len(self.node.pool), 0)

    def test_the_same_request_twice_is_one(self):
        name = self.new()
        self.ok("vault-ask", self.alice.file, name, 50_000, self.show(self.bob))
        out = self.ok("vault-ask", self.alice.file, name, 50_000, self.show(self.bob))
        self.assertIn("already on its way", out)
        self.assertEqual(len(self.node.pool), 1)

    def test_the_same_request_again_another_day(self):
        name = self.new()
        for day in (1, 2):
            self.asked(name, 30_000)
            mine_on(self.node, count=5)
            self.ok("vault-pay", self.alice.file, name)
            mine_on(self.node)
            self.assertEqual(self.balance(self.bob), day * 30_000)

    def test_history_finds_it_for_both(self):
        name = self.new()
        self.asked(name, 30_000)
        self.ok("vault-rescue", self.safe.file, "--wait", 0, name)
        mine_on(self.node)
        for who, words in (
            (
                self.alice,
                (
                    "vault     1000000 coin",
                    "asked     30000 coin",
                    "rescued   1000000 coin from its vault",
                ),
            ),
            (
                self.safe,
                ("vault     1000000 coin", "asked     30000 coin", "RESCUED   1000000 coin"),
            ),
            (self.bob, ("asked     30000 coin",)),
        ):
            out = self.ok("history", self.show(who))
            for word in (*words, f"vault {name}"):
                self.assertIn(word, out)
        # Read from the middle on, it says that it does not know how much.
        self.assertNotIn(
            "1000000 coin from its vault", self.ok("history", self.show(self.alice), "--since", 4)
        )

    def test_history_of_what_a_vault_paid(self):
        name = self.new()
        self.asked(name, 30_000)
        mine_on(self.node, count=5)
        self.ok("vault-pay", self.alice.file, name)
        mine_on(self.node)
        self.ok("vault-rescue", self.safe.file, "--wait", 0, name)
        mine_on(self.node)
        self.assertIn("RESCUED   970000 coin", self.ok("history", self.show(self.safe)))
        self.assertIn(
            "RECEIVED  30000 coin from a vault of", self.ok("history", self.show(self.bob))
        )
        self.assertIn(
            "paid      30000 coin from its vault to", self.ok("history", self.show(self.alice))
        )

    def test_a_shared_account_may_hold_both_ends(self):
        from hashchain import sig

        pubs = [f"1:{sig.public_key(k.file)[1].hex()}" for k in (self.bob, self.safe)]
        out, _ = run("multisig-new", 1, *pubs)
        policy = max(re.findall(r"[0-9a-f]{100,}", out), key=len)
        shared = re.search(r"[0-9a-f]{72}", out.replace(policy, ""))[0]
        out = self.ok("vault-new", self.alice.file, 1_000_000, "--rescue", shared, "--delay", 5)
        mine_on(self.node)
        name = re.search(r"vault id: ([0-9a-f]{64})", out)[1]
        with tempfile.TemporaryDirectory() as folder:
            draft = os.path.join(folder, "rescue.json")
            self.ok("multisig-vault-rescue", policy, draft, name)  # an account that has nothing yet
            out, stop = run("multisig-sign", self.bob.file, draft, "--yes", "--allow-high-fee")
            self.assertIsNone(stop, out)
            # a share of what it saves, as with one key
            self.assertRegex(out, r"fee [34]\d{3} coin")
            self.assertIn(f"takes ALL that is in vault {name}", out)
            self.ok("multisig-send", draft)
            mine_on(self.node)
        self.assertGreater(self.node.chain.account(cli.parse_address(shared))[0], 900_000)

    # ---- standing guard -----------------------------------------------------

    def test_the_guard_wakes_its_owner(self):
        name = self.new()
        out, stop = self.cmd("vault-watch", name, "--time", 2)
        self.assertIsNone(None if stop == "" else stop, out)
        self.assertNotIn("ALARM", out)
        self.asked(name, 30_000)
        out, stop = self.cmd("vault-watch", name, "--time", 60)
        self.assertEqual(stop, "3", out)
        self.assertIn(f"30000 coin asked for {self.show(self.bob)}", out)
        out, stop = self.cmd("vault-watch", name, "--time", 2, "--expect", self.show(self.bob))
        self.assertNotIn("ALARM", out)
        self.ok("vault-rescue", self.safe.file, "--wait", 0, name)
        mine_on(self.node)
        out, stop = self.cmd("vault-watch", name, "--time", 2)
        self.assertEqual(stop, "3", out)
        self.assertIn("NOT THERE", out)


class Client:
    def __init__(self, height=100, age=5):
        self.height, self.age, self.vouched = height, age, True


class TheGuard(unittest.TestCase):
    """It must never look awake when it is not."""

    def setUp(self):
        self.now, self.said, self.client = 1000.0, [], Client()
        self.vault = [ZERO_HASH, 500, addr(OWNER), addr(SAFE), 50, 0, ZERO_HASH, 0]
        self.alone, self.trouble = None, None

    def entry(self, client, name, confirmations=0):
        return self.vault and tuple(self.vault)

    def view(self, client):
        if self.trouble:
            raise wallet.Stop(self.trouble)
        return self.client

    def watch(self, seconds=3600, at=None, expected=()):
        def sleep(s):
            self.now += s
            for when, what in list((at or {}).items()):
                if self.now >= 1000 + when:
                    what()
                    del at[when]

        guard = vaults.Guard([bytes(32)], expected, 10)
        return vaults.watch(
            guard,
            self.view,
            self,
            lambda: self.alone,
            self.now + seconds,
            self.said.append,
            lambda: self.now,
            sleep,
        )

    def ask(self, amount=5, to=addr(THIEF), ready=150):
        self.vault[5:] = amount, to, ready

    def test_quiet_when_all_is_well(self):
        self.assertEqual((self.watch(), self.said), (0, []))

    def test_a_request_is_told_at_once(self):
        self.assertEqual(self.watch(at={300: self.ask}), 3)
        self.assertLess(self.now, 1320)
        self.assertIn("ALARM", self.said[0])

    def test_a_chain_that_nobody_vouches_for_is_no_sight(self):
        """The own node died, and a stranger's showed that all was well."""

        def gone():
            self.client.vouched = False

        self.assertEqual(self.watch(at={300: gone}), 4)
        self.assertIn("CANNOT SEE", self.said[0])

    def test_blind_at_the_end_is_not_all_well(self):
        def gone():
            self.trouble = "no node answers"

        self.assertEqual(self.watch(seconds=60, at={30: gone}), 4)

    def test_one_made_just_now_is_waited_for(self):
        self.vault, kept = None, self.vault

        def there():
            self.client.height, self.vault = 102, kept

        self.assertEqual((self.watch(at={20: there}), self.said), (0, []))

    def test_one_that_never_comes(self):
        self.vault = None

        def later():
            self.client.height = 107

        self.assertEqual(self.watch(at={60: later}), 3)
        self.assertIn("never made", self.said[0])

    def test_one_that_is_not_there_is_not_all_well(self):
        self.vault = None
        self.assertEqual(self.watch(seconds=30), 3)

    def test_what_was_expected_and_is_paid(self):
        self.ask(to=addr(OTHER))

        def paid():
            self.vault = [ZERO_HASH, 495, *self.vault[2:5], 0, ZERO_HASH, 0]

        self.assertEqual((self.watch(expected=[addr(OTHER)], at={300: paid}), self.said), (0, []))

    def test_what_was_not_expected_and_is_paid(self):
        for to in (THIEF, OWNER):
            self.setUp()
            guard = vaults.Guard([bytes(32)], [addr(OTHER), addr(OWNER)], 10)
            self.ask(to=addr(to))
            self.assertEqual(len(guard.alarms(self, self.client)), 1)
            self.vault = [ZERO_HASH, 495, *self.vault[2:5], 0, ZERO_HASH, 0]
            self.assertIn("5 coin HAS LEFT IT", guard.alarms(self, self.client)[0][1])

    def test_what_goes_to_the_stolen_key_is_never_expected(self):
        self.assertEqual(
            self.watch(expected=[addr(OWNER)], at={300: lambda: self.ask(to=addr(OWNER))}), 3
        )

    def test_one_that_was_expected_turns_into_another(self):
        self.ask(to=addr(OTHER))
        self.assertEqual(
            self.watch(expected=[addr(OTHER)], at={300: lambda: self.ask(to=addr(THIEF))}), 3
        )
        self.assertGreater(self.now, 1290)

    def test_something_left_it(self):
        def less():
            self.vault[1] = 400

        self.assertEqual(self.watch(at={300: less}), 3)
        self.assertIn("100 coin HAS LEFT IT", self.said[0])

    def test_it_says_when_it_cannot_see(self):
        for what in (
            lambda: setattr(self, "trouble", "no node answers"),
            lambda: setattr(self, "alone", "cut off"),
            lambda: setattr(self.client, "age", 5000),
        ):
            with self.subTest(what):
                self.setUp()
                self.assertEqual(self.watch(at={300: what}), 4)
                self.assertIn("CANNOT SEE", self.said[0])
                self.assertLess(self.now, 1000 + 300 + 200)

    def test_a_moment_without_a_node_is_no_alarm(self):
        def back():
            self.trouble = None

        self.assertEqual(
            self.watch(at={300: lambda: setattr(self, "trouble", "busy"), 360: back}), 0
        )

    def test_it_never_saw_anything(self):
        self.trouble = "no node answers"
        self.assertEqual(self.watch(), 4)


def read(folder: str) -> bytes:
    with open(os.path.join(folder, "blocks.dat"), "rb") as f:
        return f.read()


class OldNetworks(unittest.TestCase):
    """Those who began with the rules of before go on with them."""

    def test_the_id_of_a_network_from_before_is_the_same(self):
        """(Reckoned with the published version, b3a0ea4.)"""
        old = cli.cli_params("hashchain-dev", None, 10, memory=cli.MEMORY, rules=3)
        self.assertEqual(old.chain_id.hex(), OLD_ID)
        self.assertNotEqual(
            cli.cli_params("hashchain-dev", None, 10, memory=cli.MEMORY).chain_id, old.chain_id
        )

    def test_its_folder_is_known_and_left_alone(self):
        old, new = (cli.cli_params("folder", 4, 10, rules=r) for r in (3, 4))
        with tempfile.TemporaryDirectory() as folder:
            n = Node(old, folder)
            mine_on(n, count=3)
            n.stop()
            before = read(folder)
            with self.assertRaisesRegex(RuntimeError, "say --rules 3"):
                Node(new, folder)
            self.assertEqual(read(folder), before)
            n = Node(old, folder)
            self.assertEqual(n.chain.height, 3)
            n.stop()

    def test_whoever_forgot_the_rules_is_told_which(self):
        fresh_wallet()
        old, new = (cli.cli_params("wallet-test", 4, 10, rules=r) for r in (3, 4))
        a = Node(old)
        self.addCleanup(a.stop)
        url = f"http://127.0.0.1:{a.start()}"
        mine_on(a, count=8)
        out, stop = run("verify-balance", cli.format_address(MINER), "--node", url)
        self.assertIn("Say --rules 3", stop)
        out, stop = run("--rules", 3, "verify-balance", cli.format_address(MINER), "--node", url)
        self.assertIsNone(stop, out)
        b = Node(new, peers=[url])
        self.addCleanup(b.stop)
        b.sync_once()
        self.assertEqual(b._began, {url: 3})
        self.assertIn("start with --rules 3", b._peer_text())

    def test_no_vault_where_the_rules_know_none(self):
        fresh_wallet()
        alice, a = key("alice"), Node(cli.cli_params("wallet-test", 4, 10, rules=3))
        self.addCleanup(a.stop)
        url = f"http://127.0.0.1:{a.start()}"
        mine_on(a, alice.addr)
        out, stop = run(
            "--rules",
            3,
            "vault-new",
            alice.file,
            10**6,
            "--rescue",
            cli.format_address(key("safe").addr),
            "--node",
            url,
        )
        self.assertIn("the rules of this network know no vaults", stop)
        self.assertEqual(len(a.pool), 0)

    def test_the_first_block_says_which_rules(self):
        for r in (3, 4):
            chain = Chain(replace(Rules.P, rules=r), Clock())
            self.assertEqual(chain.genesis.header.edition, r)
            chain.add_block(mine(chain.build_block(MINER), 0, 10**7))
            self.assertEqual((chain.height, chain.headers[chain.tip].edition), (1, r))


OLD_ID = "1bf78947693017c3ebd5200adf16f313a52a4e1f4ceb8f0fb6bc57e863895d73"

if __name__ == "__main__":
    unittest.main()
