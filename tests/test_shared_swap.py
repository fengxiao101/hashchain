"""The second half of a swap, from a shared account whose owners sign
offline. What was true when the draft was written may not be when it is sent."""

import json
import os
import re
import shutil
import socket
import tempfile
from unittest import main, mock

from hashchain import net, sig, wallet
from hashchain.chain import MULTI_SUITE, address
from .helpers import cli, patched
from tests import test_wallet
from tests.helpers import key
from tests.test_wallet import mine_on, run


class SharedSwap(test_wallet.SwapTool):
    """Alice locks on network A; the shared account answers on network B."""

    def setUp(self):
        super().setUp()
        self.owners = [key(n) for n in ("carol", "dave")]
        pubs = [run("pubkey", k.file)[0].splitlines()[0] for k in self.owners]
        out, _ = run("multisig-new", 2, *pubs)
        self.policy = out.split("policy:")[1].split()[0]
        self.shared = address(MULTI_SUITE, bytes.fromhex(self.policy))
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.draft = os.path.join(folder.name, "swap.json")
        mine_on(self.b, self.shared)
        mine_on(self.a, self.bob.addr)  # Bob's everyday key has a little coin there
        # (he asked somebody on it for its name and number)
        self.assertIsNone(run("network-keep", base=test_wallet.BASE)[1])

    def drafted(self, escrow, *extra):
        return run(
            "multisig-swap",
            self.policy,
            self.draft,
            70_000,
            "--claim-key",
            self.bob.file,
            "--their-escrow",
            escrow,
            "--trust-their-node",
            self.url_a,
            "--their-network",
            "wallet-test",
            "--their-bits",
            "4",
            "--their-memory",
            "0",
            "--node",
            self.url_b,
            *extra,
            base=self.BASE_B,
        )

    def signed(self):
        for k in self.owners:
            with mock.patch.object(socket, "socket", side_effect=AssertionError("went online")):
                out, stop = run("multisig-sign", k.file, self.draft, "--yes", base=self.BASE_B)
            self.assertIsNone(stop, out)

    def sent(self, *extra):
        return run("multisig-send", self.draft, "--node", self.url_b, *extra, base=self.BASE_B)

    def test_whole_swap_from_an_offline_account(self):
        escrow = self.alice_locks(200, recipient=self.shared)
        out, stop = self.drafted(escrow)
        self.assertIsNone(stop, out)
        self.assertIn("WHAT THIS CANNOT CHECK", out)
        self.signed()
        out, stop = self.sent()
        self.assertIsNone(stop, out)
        mine_on(self.b)
        ours = re.search(r"escrow id ([0-9a-f]{64})", out).group(1)
        found = self.b.chain.escrow(bytes.fromhex(ours))
        self.assertEqual((found[1], found[2], found[3]), (70_000, self.shared, self.alice.addr))
        self.assertIsNone(
            run(
                "claim",
                self.alice.file,
                ours,
                self.SECRET.hex(),
                "--node",
                self.url_b,
                base=self.BASE_B,
            )[1]
        )
        mine_on(self.b)
        out, stop = run("find-secret", ours, "--node", self.url_b, base=self.BASE_B)
        secret = re.search(r"secret: ([0-9a-f]{64})", out).group(1)
        out, stop = run("claim", self.bob.file, escrow, secret, "--node", self.url_a)
        self.assertIsNone(stop, out)
        mine_on(self.a)
        self.assertEqual(self.a.chain.account(self.shared)[0], 500_000)

    def test_their_escrow_gone_or_too_old_by_the_time_it_is_signed(self):
        escrow = self.alice_locks(76, recipient=self.shared)
        self.assertIsNone(self.drafted(escrow)[1])
        self.signed()
        mine_on(self.a, count=25)  # their blocks came quicker than ours
        out, stop = self.sent()
        self.assertIn("too little would be left", stop)
        mine_on(self.a, count=46)  # and now it can be refunded
        self.assertIsNone(run("refund", self.alice.file, escrow, "--node", self.url_a)[1])
        mine_on(self.a, count=7)
        out, stop = self.sent()
        self.assertIn("no such escrow", stop)
        self.assertIn("Nothing was sent", stop)
        self.assertEqual(self.b.pool.keys(), [])

    def test_a_few_blocks_more_or_less_do_not_stop_it(self):
        self.assertIsNone(self.drafted(self.alice_locks(200, recipient=self.shared))[1])
        self.signed()
        mine_on(self.a, count=12)
        out, stop = self.sent()
        self.assertIsNone(stop, out)

    def test_nobody_to_pay_for_the_claim(self):
        """Theirs pays the shared account, so it does not pay for its own
        claim: the everyday key must."""
        escrow = self.alice_locks(200, recipient=self.shared)
        self.bob = key("eve")  # who has nothing there
        out, stop = self.drafted(escrow)
        self.assertIn("a swap you have lost", stop)
        self.assertFalse(os.path.exists(self.draft))

    def test_escrow_for_somebody_else(self):
        out, stop = self.drafted(self.alice_locks(200, recipient=key("eve").addr))
        self.assertIn("does not pay the shared account or the claim key", stop)
        self.assertIsNone(self.drafted(self.alice_locks(201, recipient=self.bob.addr))[1])

    def test_a_note_that_was_tampered_with(self):
        """1 of the fifteenth review: from another machine than the one that
        drafted it, the note only says where to look."""
        escrow = self.alice_locks(200, recipient=self.shared)
        self.assertIsNone(self.drafted(escrow)[1])
        self.signed()
        self.forget()
        with open(self.draft) as f:
            good = json.load(f)
        real, self.SECRET = self.SECRET, b"y" * 32
        other = self.alice_locks(200, recipient=self.shared, amount=500_001)
        self.SECRET = real
        for change, answer in (
            ({"escrow": other}, "opens with another secret"),
            ({"escrow": "zz"}, "cannot be read"),
            ({"bits": -1}, "cannot be read"),
            ({"bits": 10**6}, "cannot be read"),
            ({"spacing": 10**6}, "cannot be read"),
            ({"memory": 3}, "cannot be read"),
            ({"memory": "x"}, "cannot be read"),
            ({"claimer": []}, "cannot be read"),
            ({"claimer": [77, "00"]}, "cannot be read"),
            ({"escrow": "ab" * 32}, "no such escrow"),
        ):
            with open(self.draft, "w") as f:
                json.dump(dict(good, swap=dict(good["swap"], **change)), f)
            out, stop = self.sent("--claim-key", self.bob.file, "--their-amount", 500_000)
            self.assertIn(answer, stop, change)
            self.assertIn("Nothing was sent", stop)
        for junk in ([], "x", 5):
            with open(self.draft, "w") as f:
                json.dump(dict(good, swap=junk), f)
            self.assertIn("cannot be read", self.sent()[1])
        self.assertEqual(self.b.pool.keys(), [])

    def forget(self):
        """As on a machine that did not draft it."""
        for name in os.listdir(wallet.home()):
            if name.startswith("shared-"):
                os.unlink(os.path.join(wallet.home(), name))

    def altered(self, **change):
        with open(self.draft) as f:
            draft = json.load(f)
        draft["swap"] = dict(draft["swap"], **change)
        with open(self.draft, "w") as f:
            json.dump(draft, f)

    def thiefs_note(self, ours):
        """1 of the fifteenth review. Their real escrow is gone. Another with
        the same hash pays Eve; the note says that Eve's key is the one to
        claim with. "Checked by proof: pays the claim key"."""
        escrow = self.alice_locks(76, recipient=self.shared)
        self.assertIsNone(self.drafted(escrow)[1])
        self.signed()
        mine_on(self.a, count=71)
        self.assertIsNone(run("refund", self.alice.file, escrow, "--node", self.url_a)[1])
        mine_on(self.a, count=7)
        eve = key("eve")
        suite, public = sig.public_key(eve.file)
        self.altered(
            escrow=self.alice_locks(200, recipient=eve.addr, amount=500_010),
            claimer=[suite, public.hex()],
            confirmations=1,
        )
        if ours:
            out, stop = self.sent()
            self.assertIn("Somebody changed it", out)
            self.assertIn("no such escrow", stop)
        else:
            self.forget()
            self.assertIn("only somebody's word", self.sent()[1])
            out, stop = self.sent("--claim-key", self.bob.file, "--their-amount", 500_000)
            self.assertIn("does not pay the shared account or the claim key", stop)
        self.assertIn("Nothing was sent", stop)
        self.assertEqual(self.b.pool.keys(), [])

    def test_a_note_that_names_a_network_with_easier_work(self):
        """The right name, and settings by which whoever changed the note made a chain alone."""
        self.assertIsNone(self.drafted(self.alice_locks(200, recipient=self.shared))[1])
        self.signed()
        self.forget()
        good = open(self.draft).read()
        for change in ({"bits": 5}, {"memory": 2}, {"spacing": 11}, {"rules": 3}):
            open(self.draft, "w").write(good)
            self.altered(**change)
            _, stop = self.sent("--claim-key", self.bob.file, "--their-amount", 500_000, "--yes")
            ((key_, value),) = change.items()
            self.assertIn(f"the draft says --their-{key_} {value}", stop)
        for name in ("theirs\r\x1b[2J", "caf\u00e9"):  # (it could wipe the true number away)
            open(self.draft, "w").write(good)
            self.altered(network=name)
            _, stop = self.sent("--claim-key", self.bob.file, "--their-amount", 500_000, "--yes")
            self.assertIn("cannot be read", stop)
            self.assertTrue(stop.isprintable() and stop.isascii(), stop)
        open(self.draft, "w").write(good)
        note = json.loads(good)["swap"]
        tx = mock.Mock(txid=b"x", action=(0,) * 6)
        args = mock.Mock(network="here", bits=4, spacing=10, memory=0, rules=4, aggregate=False)
        # its name is enough
        self.assertNotIn(
            "--bits 4 --spacing 10 --memory 0 --rules 4)", cli._next_in_swap(args, tx, note)
        )
        self.assertIsNone(run("network-forget", base=test_wallet.BASE[:2])[1])
        self.assertIn(
            "--bits 4 --spacing 10 --memory 0 --rules 4)", cli._next_in_swap(args, tx, note)
        )
        for change in ({}, {"bits": 5}):
            self.altered(**change)
            _, stop = self.sent("--claim-key", self.bob.file, "--their-amount", 500_000, "--yes")
            self.assertIn("only somebody's word", stop)
            self.assertIn("network-keep", stop)
        self.assertEqual(self.b.pool.keys(), [])

    def test_a_note_that_names_the_thiefs_key(self):
        self.thiefs_note(True)

    def test_a_note_that_names_the_thiefs_key_on_another_machine(self):
        self.thiefs_note(False)

    def test_a_note_that_names_a_smaller_escrow(self):
        """4 of the sixteenth review: same hash, same person paid, and 1,000
        in place of 500,000. "Checked by proof", it said, and locked 7,000."""
        escrow = self.alice_locks(200, recipient=self.shared, amount=40_000)
        real = self.alice_locks(200, recipient=self.shared)
        self.assertIsNone(self.drafted(real)[1])
        self.signed()
        self.altered(escrow=escrow)
        self.forget()
        self.assertIn("what they are to pay", self.sent("--claim-key", self.bob.file, "--yes")[1])
        out, stop = self.sent("--claim-key", self.bob.file, "--their-amount", 500_000, "--yes")
        self.assertIn("does not hold the 500000 of coin", stop)
        self.assertEqual(self.b.pool.keys(), [])
        self.altered(escrow=real)
        out, stop = self.sent("--claim-key", self.bob.file, "--their-amount", 500_000, "--yes")
        self.assertIsNone(stop, out)

    def test_no_clear_answer_and_a_note_of_junk(self):
        """8 and 9: the node took the lock and went away, and nobody was told
        to watch. Sent again with a damaged note: "error: 'escrow'"."""
        self.assertIsNone(self.drafted(self.alice_locks(200, recipient=self.shared))[1])
        self.signed()
        real, gone = net.http_json, []

        def http(method, url, *args, **kwargs):
            if url.startswith(self.url_b) and gone:
                raise OSError("no answer")
            reply = real(method, url, *args, **kwargs)
            if method == "POST" and url.startswith(self.url_b):
                gone.append(True)
                raise OSError("no answer")
            return reply

        with patched(wallet, "http_json", http):
            out, stop = self.sent()
        self.assertIn("UNCERTAIN", stop)
        self.assertIn("find-secret", out)
        for junk in ({"x": 1}, {"escrow": "\x1b[2J\x1b[H" + "0" * 57}):
            with open(self.draft) as f:
                draft = json.load(f)
            with open(self.draft, "w") as f:
                json.dump(dict(draft, swap=junk), f)
            record = next(
                n
                for n in os.listdir(wallet.home())
                if n.startswith("shared-") and not n.endswith(".lock")
            )
            path = os.path.join(wallet.home(), record)
            with open(path) as f:
                whole = json.load(f)
            whole.pop("sum", None)  # as on a co-owner's machine, which sent it too
            for item in whole["sent"]:
                item.pop("swap", None)
            with open(path, "w") as f:
                json.dump(whole, f)
            out, stop = self.sent()
            self.assertIn("WAS SENT EARLIER", stop)
            self.assertNotIn("\x1b", out + stop)

    def test_a_note_that_was_taken_out(self):
        escrow = self.alice_locks(76, recipient=self.shared)
        self.assertIsNone(self.drafted(escrow)[1])
        self.signed()
        with open(self.draft) as f:
            draft = json.load(f)
        del draft["swap"]
        with open(self.draft, "w") as f:
            json.dump(draft, f)
        saved = {
            name: open(os.path.join(wallet.home(), name)).read()
            for name in os.listdir(wallet.home())
            if name.startswith("shared-") and not name.endswith(".lock")
        }
        self.forget()
        with mock.patch("builtins.input", side_effect=EOFError):  # nobody there to say yes
            out, stop = self.sent()
        self.assertIn("NOT CHECKED", out)
        self.assertIn("Nothing was sent", stop)
        self.assertEqual(self.b.pool.keys(), [])
        for name, text in saved.items():  # and where it was drafted, its record knows better
            with open(os.path.join(wallet.home(), name), "w") as f:
                f.write(text)
        mine_on(self.a, count=40)
        self.assertIn("too little would be left", self.sent()[1])

    def test_sent_already(self):
        """5 of the fifteenth review: "Nothing was sent. Draft it again", of a
        lock that was in the node's pool. Whoever believes that does not
        watch for the secret."""
        self.assertIsNone(self.drafted(self.alice_locks(76, recipient=self.shared))[1])
        self.signed()
        out, stop = self.sent()
        self.assertIsNone(stop, out)
        self.assertIn("find-secret", out)  # 10: nobody was told what to do next
        mine_on(self.a, count=40)
        for _ in range(2):
            out, stop = self.sent()
            self.assertIn("WAS SENT EARLIER", stop)
            self.assertIn("find-secret", stop)
            mine_on(self.b)

    def test_sent_by_a_co_owner(self):
        """5 of the seventeenth review: the same, when it was sent from
        another machine. This wallet's own record knows nothing of that; the
        chain does."""
        self.assertIsNone(self.drafted(self.alice_locks(76, recipient=self.shared))[1])
        self.signed()
        home = wallet.home()
        self.assertTrue(
            os.path.realpath(home).startswith(os.path.realpath(tempfile.gettempdir())), home
        )
        shutil.copytree(home, home + "-mine")
        for name in os.listdir(home):
            if name.startswith("shared-"):
                os.unlink(os.path.join(home, name))  # now this is the other machine
        out, stop = self.sent("--claim-key", self.bob.file, "--their-amount", 500_000, "--yes")
        self.assertIsNone(stop, out)
        mine_on(self.b, count=2)
        shutil.rmtree(home)
        shutil.copytree(home + "-mine", home)
        mine_on(self.a, count=40)
        out, stop = self.sent()
        self.assertIn("WAS SENT EARLIER", stop)
        self.assertIn("find-secret", stop)


for _name in [n for n in dir(test_wallet.SwapTool) if n.startswith("test_")]:
    if _name not in vars(SharedSwap):
        setattr(SharedSwap, _name, None)  # (those run where they were written)


if __name__ == "__main__":
    main()
