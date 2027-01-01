"""What somebody following the README for the first time ran into (C318 to
C321). Each was true, and each told them the wrong thing."""

import os
import unittest
from unittest import mock

from hashchain import sig
from hashchain.chain import DEPOSIT, ISSUE, TRANSFER
from hashchain.encoding import H
from .helpers import cli
from tests.test_fourteenth_review import Lab


class FirstTime(Lab):
    def setUp(self):
        super().setUp()
        for who in ("me", "other"):
            self.block([], self.addr(who), 2)
        self.block([], count=8)
        self.other = cli.format_address(self.addr("other"))

    def token(self, supply=1000):
        issue = self.signed("me", (ISSUE, b"gold", supply))
        self.block([issue])
        return H(b"token", issue.txid)

    def refused_unsent(self, *argv):
        out, stop = self.run_it(*argv)
        self.assertIn("Nothing was sent", stop or "", out)
        self.assertEqual(self.nodes[0].pool.payments(), [])
        self.assertNotIn("already on its way", self.run_it("pending", self.key("me"))[0])
        return stop

    def test_money_that_came_is_not_said_to_be_missing(self):
        before = self.chain.account(self.addr("other"))[0]
        self.block([self.signed("me", (), [(self.addr("other"), 5000)])])
        out, stop = self.run_it("verify-balance", self.other)
        self.assertIsNone(stop)
        self.assertIn(f"balance: {before}  ", out)
        self.assertIn(f"in the newest block it is {before + 5000}", out)
        self.block([], count=8)
        out, _ = self.run_it("verify-balance", self.other)
        self.assertIn(f"balance: {before + 5000}  ", out)
        self.assertNotIn("in the newest block", out)

    def test_a_token_that_came_neither(self):
        token = self.token()
        self.block([self.signed("me", (TRANSFER, token), [(self.addr("other"), 77)])])
        out, _ = self.run_it("verify-balance", self.other, "--token", token.hex())
        self.assertIn("token balance: 0\nin the newest block it is 77", out)

    def test_too_few_tokens_is_said_before_signing(self):
        token = self.token().hex()
        for argv in (
            ("send", self.key("me"), self.other, 1001, "--token", token),
            ("pool-deposit", self.key("me"), token, 10**6, 1001, "--open"),
        ):
            stop = self.refused_unsent(*argv)
            self.assertIn("this needs 1001 of that token, and the account holds 1000", stop)

    def test_what_waits_is_counted(self):
        token = self.token().hex()
        self.assertIsNone(self.run_it("send", self.key("me"), self.other, 600, "--token", token)[1])
        _, stop = self.run_it("send", self.key("me"), self.other, 401, "--token", token)
        self.assertIn("holds 1000, of which 600 are in payments still waiting", stop)
        self.assertIsNone(self.run_it("send", self.key("me"), self.other, 400, "--token", token)[1])
        self.block(self.nodes[0].pool.payments())
        self.assertEqual(
            self.chain.state()[cli.token_balance_key(bytes.fromhex(token), self.addr("other"))],
            1000,
        )

    def test_what_goes_to_oneself_is_not_gone(self):
        token = self.token().hex()
        for to, amount in ((self.addr("me"), 600), (self.addr("other"), 600)):
            self.assertIsNone(
                self.run_it(
                    "send", self.key("me"), cli.format_address(to), amount, "--token", token
                )[1]
            )
        self.assertEqual(len(self.nodes[0].pool.payments()), 2)

    def test_the_mark_stands_beside_the_balance_asked_for(self):
        self.block([self.signed("me", (), [(self.addr("other"), 5000)])])
        out, _ = self.run_it("verify-balance", self.other, "--node", "http://n1", trust=False)
        line = next(l for l in out.splitlines() if l.startswith("balance:"))
        self.assertIn("NOT VOUCHED FOR", line)

    def test_own_node_away_is_named(self):
        # it is remembered now
        self.assertIsNone(self.run_it("send", self.key("me"), self.other, 5000)[1])
        self.block(self.nodes[0].pool.payments())

        def away(method, path, payload):
            raise OSError("[Errno 61] Connection refused")

        self.mood = [away, None]
        _, stop = self.run_it("send", self.key("me"), self.other, 5001, stranger=True)
        self.assertIn("your own node", stop)
        self.assertIn("does not answer", stop)
        self.assertIn("Nothing was sent", stop)
        self.assertNotIn("name it once with --trust-node", stop)
        _, stop = self.run_it("send", self.key("me"), self.other, 5001)
        self.assertIn("Nothing was sent", stop)
        self.assertIn("Is the node running?", stop)

    def test_first_payment_too_small_is_said_before_signing(self):
        least = self.P.min_new_account
        if least < 2:
            self.skipTest("this lab's network has no least first payment")
        fresh = cli.format_address(self.addr("nobody yet"))
        stop = self.refused_unsent("send", self.key("me"), fresh, least - 1)
        self.assertIn(f"must be at least {least} coin", stop)
        self.assertIsNone(self.run_it("send", self.key("me"), fresh, least)[1])
        # opened by the one before
        self.assertIsNone(self.run_it("send", self.key("me"), fresh, 1)[1])


class NamedOpenSSL(unittest.TestCase):
    def test_one_that_was_named_and_will_not_do_is_an_error(self):
        for named in ("/no/such/openssl", "/bin/echo"):
            with (
                mock.patch.dict(os.environ, HASHCHAIN_OPENSSL=named),
                mock.patch.object(sig, "_openssl_path", None),
                self.assertRaisesRegex(sig.SignatureError, named),
            ):
                sig.openssl()


if __name__ == "__main__":
    unittest.main()
