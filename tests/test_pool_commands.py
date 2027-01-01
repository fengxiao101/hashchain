"""The exchange from the command line: real commands, real nodes, a clock of
our own. What a trade came to is worked out by the wallet; a node that says
otherwise is not believed."""

import json
import re
import unittest
from unittest import mock

from hashchain import wallet
from hashchain.chain import DEPOSIT, ORDER, TRANSFER
from hashchain.state import pool_key, share_key, token_balance_key
from .helpers import cli
from tests.test_fourteenth_review import Lab


class PoolCommands(Lab):
    def setUp(self):
        super().setUp()
        for who in ("maker", "me"):
            self.block([], self.addr(who), 3)
        self.on_nap = self.blocks_come
        out = self.good("issue", self.key("maker"), "gold", 10**9)
        self.token = bytes.fromhex(re.search(r"token id: (\w+)", out).group(1))

    def good(self, *argv, **how):
        out, stop = self.run_it(*argv, "--wait", 300, **how)
        self.assertIsNone(stop, out)
        self.last = None
        return out

    def pool(self):
        return self.chain.state().get(pool_key(self.token))

    def test_from_opening_to_the_end(self):
        t, state = self.token.hex(), lambda: self.chain.state()
        self.assertIn("no pool", self.run_it("pool", t)[0])
        self.assertIn("no pool", self.run_it("trade", self.key("me"), t, "--sell-coin", 1000)[1])
        self.assertIn(
            "SET THE PRICE", self.run_it("pool-deposit", self.key("maker"), t, 10**7, 10**7)[1]
        )
        self.assertIsNone(self.pool())
        self.assertIn(
            f"done; it brought {10**7 - 1000} shares",
            self.good("pool-deposit", self.key("maker"), t, 10**7, 10**7, "--open"),
        )
        # The first of a token costs storage, once: too much for a small trade.
        out, stop = self.run_it("trade", self.key("me"), t, "--sell-coin", 10**5)
        self.assertIn("costs 10000 coin more", out)
        self.assertIn("much for a trade of 100000", stop)
        out = self.good("trade", self.key("me"), t, "--sell-coin", 10**5, "--yes")
        got = state()[token_balance_key(self.token, self.addr("me"))]
        self.assertIn(f"done; it brought {got} of the token", out)
        self.assertIn("1.3% less", out)
        # A poor price is not taken without being asked for.
        before = state()[self.addr("me")]
        out, stop = self.run_it("trade", self.key("me"), t, "--sell-coin", 5 * 10**6)
        self.assertIn("poor price", stop)
        self.assertEqual(state()[self.addr("me")], before)
        # A limit that cannot be had.
        out = self.good("trade", self.key("me"), t, "--sell-token", got, "--least", 10**6)
        self.assertIn("NOTE: that is more", out)
        self.assertIn(
            f"NO TRADE: the least you named was not to be had. Back came {got} of the token", out
        )
        self.assertEqual(state()[token_balance_key(self.token, self.addr("me"))], got)
        # Into the pool and out again.
        out = self.good("pool-deposit", self.key("me"), t, 50_000, 50_000)
        shares = state()[share_key(self.token, self.addr("me"))]
        self.assertIn(f"{shares} shares", out)
        self.assertIn(
            f"held by that address: {shares}",
            self.run_it("pool", t, "--address", cli.format_address(self.addr("me")))[0],
        )
        self.assertIn(
            "holds", self.run_it("pool-withdraw", self.key("me"), t, "--shares", shares + 1)[1]
        )
        out = self.good("pool-withdraw", self.key("me"), t)
        self.assertRegex(out, r"done; it brought \d+ coin, \d+ of the token")
        self.assertIsNone(state().get(share_key(self.token, self.addr("me"))))

    def test_with_others_in_the_same_block(self):
        """What it brought is what the block's price gave, not the quote."""
        t = self.token.hex()
        self.good("pool-deposit", self.key("maker"), t, 10**7, 10**7, "--open")
        self.on_nap = lambda: self.blocks_come(self.nodes[0].pool.payments() + rivals)
        rivals = [self.signed("maker", (ORDER, self.token, True, 60_000, 1))]
        out = self.good("trade", self.key("me"), t, "--sell-coin", 10**5, "--slip", 5, "--yes")
        got = self.chain.state()[token_balance_key(self.token, self.addr("me"))]
        self.assertIn(f"done; it brought {got} of the token", out)
        self.assertLess(got, int(re.search(r"would bring (\d+)", out).group(1)))

    def test_a_node_that_lies_about_the_pool(self):
        t = self.token.hex()
        self.good("pool-deposit", self.key("maker"), t, 10**7, 10**7, "--open")
        real = self.nodes[0].handle_get

        def lies(method, path, payload):
            status, reply = real(path)
            if path.startswith("/proof/entry/04"):
                told = json.dumps(reply)
                held = (10**7).to_bytes(8, "big").hex()
                self.lied = held in told
                reply = json.loads(told.replace(held, (10**9).to_bytes(8, "big").hex(), 1))
            return status, reply

        self.mood[0], self.lied = lies, False
        out, stop = self.run_it("trade", self.key("me"), t, "--sell-coin", 10**5)
        self.assertTrue(self.lied and stop, out)
        self.assertNotIn("would bring", out)
        self.assertEqual(len(self.nodes[0].pool), 0)

    def test_the_same_trade_twice(self):
        """Not sure whether the first went through, the user types it again.
        The price has moved, so the least that is reckoned from it is another;
        it is the same trade all the same."""
        t = self.token.hex()
        self.good("pool-deposit", self.key("maker"), t, 10**7, 10**7, "--open")
        for argv in (
            ("trade", self.key("me"), t, "--sell-coin", 10**5, "--yes"),
            ("pool-deposit", self.key("me"), t, 20_000, 20_000, "--yes"),
        ):
            self.assertIsNone(self.run_it(*argv)[1])
            self.block()
            self.block([self.signed("maker", (ORDER, self.token, True, 10_000, 1))])
            count = self.chain.state()[self.addr("me")][1]
            out, stop = self.run_it(*argv)
            self.assertIn("already on record", stop or out)
            self.block()
            self.assertEqual(self.chain.state()[self.addr("me")][1], count)
        self.assertIsNone(self.run_it(*argv, "--again")[1])

    def test_a_pool_opened_first_by_somebody_else(self):
        """Somebody opens the pool at a mad price, just before whoever meant
        to. The deposit used to go in at that price, --open or not, and
        whoever then set the price right took nearly all of it."""
        t = self.token.hex()
        self.block([self.signed("maker", (TRANSFER, self.token), [(self.addr("me"), 2 * 10**6)])])
        self.block([self.signed("maker", (DEPOSIT, self.token, 1_100_000, 1, 1))])
        for more, word in ((("--open",), "already"), ((), "takes the difference")):
            out, stop = self.run_it("pool-deposit", self.key("me"), t, 5 * 10**6, 10**6, *more)
            self.assertIn(word, stop or out)
            self.assertEqual(len(self.nodes[0].pool), 0)

    def test_a_price_that_was_just_pushed(self):
        """Pushed a block before the user looks, and taken back after: what
        is "expected" is reckoned from the pushed price, so no limit helps."""
        t = self.token.hex()
        self.block([self.signed("maker", (TRANSFER, self.token), [(self.addr("me"), 10**6)])])
        self.good("pool-deposit", self.key("maker"), t, 10**7, 10**7, "--open")
        self.block([], count=8)
        self.good("pool-deposit", self.key("me"), t, 10**5, 10**5)
        self.block([self.signed("maker", (ORDER, self.token, True, 2 * 10**6, 1))])
        pool = self.pool()
        for argv in (
            ("trade", self.key("me"), t, "--sell-coin", 10**5),
            ("pool-deposit", self.key("me"), t, 10**5, 10**5 * pool[1] // pool[0]),
        ):
            out, stop = self.run_it(*argv)
            self.assertRegex(stop or out, "block ago the price was 1[.]?[0-9]* coin")
            self.assertEqual(len(self.nodes[0].pool), 0)
        # The other way about it is the user's gain; and nobody is stopped who means it.
        self.good("trade", self.key("me"), t, "--sell-token", 10**5)
        self.assertIn(
            "ago the price was 1 coin",
            self.good("trade", self.key("me"), t, "--sell-coin", 10**5, "--yes"),
        )
        # It has stayed there: then it is the price.
        self.block([], count=70)
        self.good("trade", self.key("me"), t, "--sell-coin", 10**5, "--again")

    def test_a_smaller_push_is_named(self):
        """Just under what stops a trade. Nothing was said, and the wallet
        promised that only --slip could be lost."""
        t = self.token.hex()
        self.good("pool-deposit", self.key("maker"), t, 10**8, 10**8, "--open")
        self.block([], count=70)
        self.block([self.signed("maker", (ORDER, self.token, True, 1_200_000, 1))])
        out = self.good("trade", self.key("me"), t, "--sell-coin", 2 * 10**6)
        self.assertRegex(out, "NOTE: 1 block ago the price was 1 coin.* 2[.]4% apart.*on top")

    def test_nodes_that_do_not_know_the_past(self):
        """The price was pushed by two thirds; the only node says that it has
        no older balances. That made a note of what is else a stop."""
        t = self.token.hex()
        self.good("pool-deposit", self.key("maker"), t, 10**8, 10**8, "--open")
        self.block([], count=70)
        self.block([self.signed("maker", (ORDER, self.token, True, 3 * 10**7, 1))])
        asked = []

        def mute(method, path, payload):
            if path.startswith("/proof/entry/") and not path.endswith(self.chain.tip.hex()):
                asked.append(path)
                return 404, {"error": "no such state"}

        self.mood[0] = mute
        out, stop = self.run_it("trade", self.key("me"), t, "--sell-coin", 10**6)
        self.assertIn("1 and 6 and 15 and 30 and 60 blocks ago", stop or out)
        self.assertEqual(len(self.nodes[0].pool), 0)
        self.assertGreaterEqual(len(asked), 3)

    def test_bump_says_what_a_trade_came_to(self):
        t = self.token.hex()
        self.good("pool-deposit", self.key("maker"), t, 10**8, 10**8, "--open")
        self.assertIsNone(
            self.run_it("trade", self.key("me"), t, "--sell-coin", 10**6, "--least", 999_999)[1]
        )
        self.assertIn(
            "NO TRADE", self.good("bump", self.key("me"), 0, "--fee", 5000, "--allow-high-fee")
        )

    def test_a_deposit_offers_no_more_than_it_says(self):
        """More of the token than fits, and --yes. An order in the same block
        pushed the price toward the token, and nearly all of it went in."""
        t = self.token.hex()
        self.block([self.signed("maker", (TRANSFER, self.token), [(self.addr("me"), 3 * 10**7)])])
        self.good("pool-deposit", self.key("maker"), t, 10**7, 10**7, "--open")
        self.block([], count=70)
        before = self.chain.state()[token_balance_key(self.token, self.addr("me"))]
        self.on_nap = lambda: self.blocks_come(self.nodes[0].pool.payments() + push)
        push = [self.signed("maker", (ORDER, self.token, False, 3 * 10**7, 1))]
        self.good("pool-deposit", self.key("me"), t, 10**6, 2 * 10**7, "--yes")
        after = self.chain.state()[token_balance_key(self.token, self.addr("me"))]
        self.assertLessEqual(before - after, 10**6)

    def test_a_push_in_a_young_pool(self):
        t = self.token.hex()
        self.good("pool-deposit", self.key("maker"), t, 10**7, 10**7, "--open")
        self.block([], count=33)
        self.block([self.signed("maker", (ORDER, self.token, True, 14 * 10**5, 1))])
        self.block([], count=6)
        out, stop = self.run_it("trade", self.key("me"), t, "--sell-coin", 10**5)
        self.assertIn("15 blocks ago the price was 1 coin", stop or out)
        self.assertIn("--least", stop)

    def test_bump_looks_at_the_price_again(self):
        """It renewed an order for hours at a limit from another day."""
        t = self.token.hex()
        self.block([self.signed("maker", (TRANSFER, self.token), [(self.addr("me"), 10**7)])])
        self.good("pool-deposit", self.key("maker"), t, 10**8, 10**8, "--open")
        self.block([], count=70)
        self.assertIsNone(self.run_it("trade", self.key("me"), t, "--sell-token", 10**6)[1])
        self.block([self.signed("maker", (ORDER, self.token, True, 5 * 10**6, 1))])
        self.block([], count=20)
        number = self.chain.account(self.addr("me"))[1]
        bump = "bump", self.key("me"), number, "--fee", 5000, "--allow-high-fee"
        out, stop = self.run_it(*bump)
        self.assertRegex(stop or out, "takes as little as [0-9]+, (9|1[0-9])[.][0-9]% less")
        # Nor does it help to push the price back for a moment.
        self.block([self.signed("maker", (ORDER, self.token, False, 5 * 10**6, 1))])
        out, stop = self.run_it(*bump)
        self.assertRegex(
            stop or out, "blocks? ago it would have brought .* (9|1[0-9])[.][0-9]% less"
        )
        self.assertIsNone(self.run_it(*bump, "--yes")[1])
        self.assertIsNone(
            self.run_it("cancel", self.key("me"), number, "--fee", 9000, "--allow-high-fee")[1]
        )

    def test_a_trade_in_part(self):
        """Room for some of it, at the very price that was named."""
        t = self.token.hex()
        self.good("pool-deposit", self.key("maker"), t, 10**8, 10**8, "--open")
        out = self.good(
            "trade", self.key("me"), t, "--sell-coin", 2 * 10**6, "--least", 1_970_000, "--yes"
        )
        got = self.chain.state()[token_balance_key(self.token, self.addr("me"))]
        sold, brought, back = map(
            int,
            re.search(
                r"done IN PART.*: (\d+) coin brought (\d+) of the token.*: (\d+) coin came back",
                out,
            ).groups(),
        )
        self.assertEqual((brought, sold + back), (got, 2 * 10**6))
        self.assertGreaterEqual(brought * 2 * 10**6, sold * 1_970_000)
        self.assertGreater(sold, 10**5)
        # What it said to do next sold all of it once more.
        self.assertIn(f"name {back}, not the whole", out)
        self.assertNotIn("--again", out)

    def test_words(self):
        for action, words in (
            ((ORDER, self.token, True, 5, 3), "5 coin for at least 3 of token"),
            ((ORDER, self.token, False, 5, 3), "for at least 3 coin"),
            (("deposit", self.token, 5, 6, 3), "up to 5 coin and 6"),
            (("withdraw", self.token, 5, 6, 3), "of 5 shares"),
        ):
            self.assertIn(words, wallet.describe(self.signed("me", action)))


for _name in [n for n in dir(Lab) if n.startswith("test_")]:
    if _name not in vars(PoolCommands):
        setattr(PoolCommands, _name, None)


if __name__ == "__main__":
    unittest.main()
