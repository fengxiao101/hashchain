"""The peer table. The attacker supplies addresses and tries to surround
the node, fill its table, or point it at something that is not a peer."""

import random
import unittest

from hashchain.peers import (
    GOOD_PEER_GRACE,
    MAX_FAILURES,
    MAX_HEARSAY_PER_RANGE,
    MAX_KNOWN,
    MAX_OUTBOUND,
    MAX_OUTBOUND_PER_RANGE,
    MAX_PER_RANGE,
    MAX_PER_SOURCE,
    MAX_SHARED,
    AddressBook,
    network_range,
    parse_peer,
)


def url(a, b, c=1, d=1, port=8001):
    return f"http://{a}.{b}.{c}.{d}:{port}"


def book(anchors=(), allow_private=False, seed=1):
    return AddressBook(anchors, allow_private, random.Random(seed), clock=lambda: 0)


class AddressRules(unittest.TestCase):
    def test_only_a_bare_public_ip_and_port(self):
        self.assertIsNotNone(parse_peer("http://8.8.8.8:8001"))
        for bad in (
            "https://8.8.8.8:8001",
            "http://8.8.8.8",
            "http://8.8.8.8:80",
            "http://8.8.8.8:8001/",
            "http://8.8.8.8:8001/admin",
            "http://8.8.8.8:8001?x=1",
            "http://user:pw@8.8.8.8:8001",
            "http://example.com:8001",
            "http://[::1]:8001",
            "http://8.8.8.8:99999",
            "http://8.8.8.8:0",
            "http://008.8.8.8:8001",
            "http://8.8.8:8001",
            "http://999.8.8.8:8001",
            " http://8.8.8.8:8001",
            "http://8.8.8.8:8001\n",
            "http://8.8.8.8:8001#x",
            "file:///etc/passwd",
            "http://0.0.0.0:8001",
            "http://224.0.0.1:8001",
            "http://255.255.255.255:8001",
            "",
            None,
            5,
            ["http://8.8.8.8:8001"],
            "http://8.8.8.8:8001" + " " * 50,
            "http://٨.8.8.8:8001",
        ):
            self.assertIsNone(parse_peer(bad), bad)

    def test_private_and_loopback_only_when_the_operator_allows(self):
        for private in (
            "http://127.0.0.1:8001",
            "http://10.0.0.5:8001",
            "http://192.168.1.9:8001",
            "http://172.16.0.1:8001",
            "http://169.254.169.254:8001",
        ):
            self.assertIsNone(parse_peer(private), private)
            self.assertFalse(book().add(private, "s"))
        self.assertIsNotNone(parse_peer("http://127.0.0.1:8001", allow_private=True))
        self.assertTrue(book(allow_private=True).add("http://127.0.0.1:8001", "s"))


class Surrounding(unittest.TestCase):
    def test_one_informant_can_supply_only_a_few(self):
        b = book()
        kept = sum(b.add(url(20 + i % 200, i % 250), "attacker") for i in range(5000))
        self.assertEqual(kept, MAX_PER_SOURCE)

    def test_one_network_range_can_hold_only_a_few(self):
        b = book()
        kept = sum(b.add(url(45, 67, i // 250, i % 250 + 1), f"source{i}") for i in range(2000))
        self.assertEqual(kept, MAX_HEARSAY_PER_RANGE)  # addresses others merely listed
        # Nodes announcing themselves fill the rest of the range, then
        # replace hearsay, and that is all the range can ever hold.
        kept = sum(b.add(url(45, 67, 9, i + 1), f"hello:45.67.9.{i + 1}") for i in range(200))
        self.assertEqual(kept, MAX_PER_RANGE)
        self.assertEqual(sum(1 for u in b._entries if u.startswith("http://45.67.")), MAX_PER_RANGE)

    def test_made_up_addresses_cannot_keep_a_real_node_out_of_its_range(self):
        """Found by the fifth review: an attacker elsewhere listed addresses
        nobody runs inside honest peers' ranges, filling them."""
        b = book()
        for i in range(200):
            b.add(url(77, 5, 1, i + 1), f"liar{i}")
        self.assertTrue(b.add(url(77, 5, 9, 9), "hello:77.5.9.9"))
        for i in range(40):  # and many more real nodes
            b.add(url(77, 5, 8, i + 1), f"hello:77.5.8.{i + 1}")
        real = sum(1 for e in b._entries.values() if e.source.startswith("hello:"))
        self.assertEqual(real, MAX_PER_RANGE)

    def test_one_machine_holds_one_place_whatever_ports_it_announces(self):
        """Found by the fifth review: one IP announced 16 ports and listed
        16 more, for 32 places per range."""
        b = book()
        kept = sum(b.add(f"http://45.67.1.1:{9000 + i}", "hello:45.67.1.1") for i in range(16))
        kept += sum(b.add(f"http://45.67.1.1:{9100 + i}", f"other{i}") for i in range(16))
        self.assertEqual(kept, 1)
        # On a test network (private addresses allowed) many nodes share a machine.
        local = book(allow_private=True)
        kept = sum(local.add(f"http://127.0.0.1:{9000 + i}", "hello:127.0.0.1") for i in range(10))
        self.assertEqual(kept, 10)

    def test_false_listing_cannot_hold_an_honest_machines_place(self):
        """Found by the sixth review: one place per machine let an attacker
        list a dead port for an honest machine and keep its real address out."""
        b = book()
        squats = [f"http://30.{i}.1.7:9999" for i in range(16)]
        self.assertEqual(sum(b.add(u, "http://45.1.1.1:8001") for u in squats), 16)
        real = [f"http://30.{i}.1.7:8000" for i in range(16)]
        kept = sum(b.add(u, "hello:" + u.split("//")[1].split(":")[0]) for u in real)
        self.assertEqual(kept, 16)
        self.assertTrue(all(u in b for u in real))
        self.assertFalse(any(u in b for u in squats))
        # Hearsay still cannot displace a machine that announced itself, and
        # a machine that has answered cannot be displaced by another port.
        self.assertFalse(b.add("http://30.1.1.7:9998", "http://45.1.1.1:8001"))
        b.mark_good(real[2])
        self.assertFalse(b.add("http://30.2.1.7:7777", "hello:30.2.1.7"))

    def test_turns_cannot_be_steered_by_making_the_node_look_at_its_peers(self):
        """Found by the sixth review: the turn was a counter that any status
        request advanced, so an attacker could keep the one or two spare
        places on the same kind for ever."""
        for anchors, extra in ((7, 3), (6, 1), (7, 1), (6, 3)):
            b = AddressBook(
                [f"http://203.0.{i}.5:8001" for i in range(anchors)],
                False,
                random.Random(anchors * 10 + extra),
                clock=lambda: 0,
            )
            working, failing, untried = url(40, 1), url(100, 1), url(150, 1)
            for u in (working, failing):
                b.add(u, "s" + u)
                b.mark_good(u)
            b.mark_bad(failing)
            b.add(untried, "u")
            visits = {working: 0, failing: 0, untried: 0}
            for _ in range(2000):
                for u in b.outbound()[anchors:]:  # the round the node acts on
                    visits[u] += 1
                for _ in range(extra):  # the attacker's extra looks
                    b.outbound()
            for u, count in visits.items():
                self.assertGreater(count, 200, (anchors, extra, u))

    def test_every_kind_gets_a_turn_however_few_places_are_left(self):
        """Found by the fifth review: with five to seven operator peers the
        one to three remaining places all went to working peers, and the
        attack of the fourth review worked again."""
        for anchors in range(0, 8):
            rng = random.Random(anchors)
            now = [0]
            b = AddressBook(
                [f"http://203.0.{i}.5:8001" for i in range(anchors)],
                False,
                rng,
                clock=lambda: now[0],
            )
            honest = [url(100 + i, 1) for i in range(20)]
            evil = [url(40 + i, 1) for i in range(8)]
            for i, u in enumerate(honest + evil):
                b.add(u, f"s{i}")
                b.mark_good(u)
            last_honest_visit = 0
            for step in range(4000):
                now[0] += 2
                for u in b.outbound()[anchors:]:
                    if u in evil:
                        b.mark_good(u)
                    else:
                        last_honest_visit = step
                        (b.mark_bad if rng.random() < 0.02 else b.mark_good)(u)
            self.assertGreater(last_honest_visit, 3900, f"{anchors} operator peers")
            self.assertTrue(any(u in honest for u in b.share()), f"{anchors} operator peers")

    def test_many_informants_cannot_push_out_peers_that_answered(self):
        b = book()
        honest = [url(30 + i, 1) for i in range(40)]
        for i, u in enumerate(honest):
            self.assertTrue(b.add(u, f"friend{i}"))
            b.mark_good(u)
        # The attacker has thousands of informants and addresses.
        for i in range(20_000):
            b.add(url(60 + i % 150, i % 250, i % 200 + 1, i % 200 + 1), f"sybil{i}")
        self.assertLessEqual(len(b), MAX_KNOWN)
        for u in honest:
            self.assertIn(u, b)

    def test_anchors_are_always_used_and_never_dropped(self):
        anchors = ["http://203.0.113.5:8001", "http://node.example:8001"]
        b = book(anchors)
        for i in range(5000):
            b.add(url(60 + i % 150, i % 250), f"sybil{i}")
        for u in list(b._entries):
            b.mark_good(u)
        for _ in range(20):
            self.assertEqual(b.outbound()[:2], anchors)
        for _ in range(MAX_FAILURES * 3):
            for anchor in anchors:
                b.mark_bad(anchor)
        self.assertEqual(b.outbound()[:2], anchors)
        self.assertFalse(b.add(anchors[0], "x"))

    def test_chosen_peers_are_spread_over_ranges(self):
        b = book(seed=3)
        # The attacker owns two whole ranges and has made every address answer.
        for i in range(MAX_PER_RANGE):
            for prefix in ((45, 67), (45, 68)):
                u = url(*prefix, 1, i + 1)
                b.add(u, f"s{i}{prefix}")
                b.mark_good(u)
        honest = [url(90 + i, 1) for i in range(6)]
        for i, u in enumerate(honest):
            b.add(u, f"h{i}")
            b.mark_good(u)
        for _ in range(50):
            chosen = b.outbound()
            self.assertLessEqual(len(chosen), MAX_OUTBOUND)
            ranges = [network_range(u) for u in chosen]
            self.assertTrue(all(ranges.count(r) <= MAX_OUTBOUND_PER_RANGE for r in ranges))
            # 64 attacker addresses against 6 honest, yet at most 4 of 8 places are theirs.
            self.assertLessEqual(sum(u.startswith("http://45.") for u in chosen), 4)
            self.assertGreaterEqual(sum(u in honest for u in chosen), 4)

    def test_claims_get_a_turn_but_only_a_small_share(self):
        b = book(seed=5)
        good = [url(90 + i, 1) for i in range(MAX_OUTBOUND)]
        for i, u in enumerate(good):
            b.add(u, f"h{i}")
            b.mark_good(u)
        for i in range(500):
            b.add(url(20 + i % 60, i % 250), f"sybil{i}")
        for _ in range(50):
            chosen = b.outbound()
            self.assertEqual(len(chosen), MAX_OUTBOUND)
            self.assertEqual(sum(u in good for u in chosen), MAX_OUTBOUND - MAX_OUTBOUND // 4)
            self.assertEqual(sum(u not in good for u in chosen), MAX_OUTBOUND // 4)

    def test_hosts_that_never_fail_cannot_take_every_place(self):
        """Found by the fourth review. The attacker runs 8 hosts in 4 ranges
        that always answer. Honest peers have an occasional bad visit. With
        working peers always first, one bad visit demoted an honest peer for
        good, and within minutes every place was the attacker's."""
        rng = random.Random(11)
        now = [0]
        b = AddressBook(["http://203.0.113.5:8001"], False, rng, clock=lambda: now[0])
        honest = [url(100 + i, 1) for i in range(20)]
        evil = [url(45, 60 + i // 2, 1, i + 1) for i in range(8)]
        untried = [url(150 + i, 1) for i in range(10)]
        for i, u in enumerate(honest + evil):
            self.assertTrue(b.add(u, f"s{i}"))
            b.mark_good(u)
        for i, u in enumerate(untried):
            self.assertTrue(b.add(u, f"u{i}"))
        visited_untried, honest_places, rounds = set(), 0, 3000
        for _ in range(rounds):
            now[0] += 2
            for u in b.outbound()[1:]:
                if u in evil:
                    b.mark_good(u)
                elif u in honest:
                    honest_places += 1
                    (b.mark_bad if rng.random() < 0.02 else b.mark_good)(u)
                else:
                    visited_untried.add(u)
                    b.mark_good(u)  # the untried ones are honest too
        self.assertEqual(visited_untried, set(untried))
        # 7 places a round beside the anchor: honest peers must hold most of
        # them over time, as they are most of the table.
        self.assertGreater(honest_places / (7 * rounds), 0.5)
        final = b.outbound()[1:]
        self.assertGreaterEqual(sum(u not in evil for u in final), 3)
        self.assertTrue(any(u in honest for u in b.share()))
        self.assertTrue(all(u in b for u in honest))

    def test_expiry_runs_even_for_peers_that_are_never_visited(self):
        now = [0]
        b = AddressBook((), False, random.Random(1), clock=lambda: now[0])
        dead = url(60, 1)
        b.add(dead, "s")
        b.mark_good(dead)
        b.mark_bad(dead)
        now[0] += GOOD_PEER_GRACE + 5
        b.outbound()
        self.assertNotIn(dead, b)


class Housekeeping(unittest.TestCase):
    def test_peer_that_never_answered_is_forgotten_quickly(self):
        b = book()
        u = url(50, 1)
        b.add(u, "s")
        for _ in range(MAX_FAILURES - 1):
            b.mark_bad(u)
        self.assertIn(u, b)
        b.mark_bad(u)
        self.assertNotIn(u, b)

    def test_peer_that_has_answered_is_not_dropped_for_a_bad_spell(self):
        """Found by the third review: an attacker who is not even a peer
        made an honest node unreachable for ten seconds, and the victim
        forgot it for good."""
        now = [0]
        b = AddressBook((), False, random.Random(1), clock=lambda: now[0])
        honest, other = url(50, 1), url(51, 1)
        for u in (honest, other):
            b.add(u, "s" + u)
            b.mark_good(u)
        for _ in range(500):  # unreachable for a long while
            now[0] += 2
            b.mark_bad(honest)
        self.assertIn(honest, b)
        # While failing it still gets a turn (so it can prove itself again)
        # but is not passed on to others.
        self.assertEqual(sorted(b.outbound()), sorted([other, honest]))
        self.assertEqual(b.share(), [other])
        b.mark_good(honest)  # it comes back
        self.assertEqual(sorted(b.share()), sorted([honest, other]))
        # Only a full day of continuous failure removes it.
        b.mark_bad(honest)
        now[0] += GOOD_PEER_GRACE - 10
        b.mark_bad(honest)
        self.assertIn(honest, b)
        now[0] += 20
        b.mark_bad(honest)
        self.assertNotIn(honest, b)

    def test_one_endpoint_has_one_spelling(self):
        for alias in ("http://8.8.8.8:08333", "http://8.8.8.8:008001", "http://8.8.8.8:0"):
            self.assertIsNone(parse_peer(alias), alias)

    def test_only_checked_addresses_are_passed_on(self):
        b = book()
        for i in range(100):
            b.add(url(20 + i, 1), f"s{i}")
        self.assertEqual(b.share(), [])
        for i in range(60):
            b.mark_good(url(20 + i, 1))
        shared = b.share()
        self.assertEqual(len(shared), MAX_SHARED)
        self.assertTrue(all(b._entries[u].good for u in shared))

    def test_duplicates_and_full_table(self):
        b = book()
        self.assertTrue(b.add(url(50, 1), "a"))
        self.assertFalse(b.add(url(50, 1), "b"))
        added = 0
        for i in range(40_000):
            added += b.add(url(11 + i % 180, i % 250, i % 7, i % 5 + 1), f"s{i}")
        self.assertEqual(len(b), MAX_KNOWN)
        for u in list(b._entries):
            b.mark_good(u)
        self.assertFalse(b.add(url(200, 200, 200, 200), "new"))  # full of peers that answered


if __name__ == "__main__":
    unittest.main()
