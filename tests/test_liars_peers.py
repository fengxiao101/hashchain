"""Strangers who say where other nodes are, in random worlds: whatever they
list or announce, the address book keeps its limits and its sums, and honest
nodes keep a place."""

import random
import unittest
from collections import Counter

from hashchain import peers
from hashchain.peers import AddressBook, network_range, parse_peer


class Liars(unittest.TestCase):
    def check(self, book, where):
        entries = list(book._entries.values())
        self.assertLessEqual(len(entries), peers.MAX_KNOWN, where)
        for e in entries:
            self.assertIsNotNone(parse_peer(e.url), where)
        by_source = Counter(e.source for e in entries)
        by_range = Counter(network_range(e.url) for e in entries)
        self.assertEqual(book._by_source, by_source, where)
        self.assertEqual(book._by_range, by_range, where)
        self.assertEqual(set(book._untried), {e.url for e in entries if not e.good}, where)
        ips = [book._ip(e.url) for e in entries]
        self.assertEqual(len(ips), len(set(ips)), where)
        self.assertEqual(book._ips, set(ips), where)
        self.assertLessEqual(max(by_source.values(), default=0), peers.MAX_PER_SOURCE, where)
        self.assertLessEqual(max(by_range.values(), default=0), peers.MAX_PER_RANGE, where)
        hearsay = Counter(network_range(e.url) for e in entries if book._hearsay(e))
        self.assertLessEqual(max(hearsay.values(), default=0), peers.MAX_HEARSAY_PER_RANGE, where)
        chosen = book.outbound()
        self.assertEqual(chosen[: len(book.anchors)], book.anchors, where)
        self.assertLessEqual(len(chosen), max(peers.MAX_OUTBOUND, len(book.anchors)), where)
        self.assertEqual(len(chosen), len(set(chosen)), where)
        learned = Counter(network_range(url) for url in chosen if url not in book.anchors)
        self.assertLessEqual(max(learned.values(), default=0), peers.MAX_OUTBOUND_PER_RANGE, where)
        shared = book.share()
        self.assertLessEqual(len(shared), peers.MAX_SHARED, where)
        self.assertTrue(all(book._entries[url].good for url in shared), where)

    def world(self, seed):
        rng = random.Random(seed)
        now = [10**9]
        anchors = [f"http://203.0.{i}.1:9000" for i in range(rng.randrange(3))]
        book = AddressBook(anchors, rng=random.Random(seed), clock=lambda: now[0])
        # The honest ones answer, and are found again and again, each in a range of its own.
        honest = [f"http://45.{i}.7.7:9000" for i in range(12)]
        ranges = [f"{a}.{b}" for a in (45, 80, 91) for b in range(rng.choice((2, 30)))]
        junk = (
            None,
            7,
            [],
            "",
            "http://1.2.3.4",
            "http://1.2.3.4:99999",
            "http://127.0.0.1:9000",
            "http://10.0.0.1:9000",
            "http://045.1.1.1:9000",
            "http://45.1.1.1:9000/x",
            "http://a@45.1.1.1:9000",
            "http://224.1.1.1:9000",
            "http://\u0664\u0665.1.1.1:9000",
            "http://45.1.1.1:9000\n",
        )

        def made_up():
            host = f"{rng.choice(ranges)}.{rng.randrange(9)}.{rng.randrange(1, 250)}"
            return f"http://{host}:{rng.randrange(1024, 65536)}"

        for step in range(900):
            now[0] += rng.choice((0, 1, 60, 3600))
            what = rng.randrange(10)
            if what < 4:  # a peer lists what it likes, also false ports of honest nodes
                source = rng.choice([made_up(), "http://80.1.1.1:9000", *book.outbound()[:3]])
                for _ in range(peers.MAX_SHARED):
                    book.add(
                        rng.choice(
                            (
                                made_up(),
                                made_up(),
                                rng.choice(junk),
                                rng.choice(honest)[:-4] + "6666",
                            )
                        ),
                        source,
                    )
            elif what < 6:  # a machine of the attacker announces itself, on some port
                url = made_up()
                book.add(url, "hello:" + book._ip(url))
            elif what < 8:  # those that are visited answer, or do not: the attacker's always do
                for url in book.outbound():
                    if (
                        url in honest
                        and rng.random() < 0.3
                        or url not in honest
                        and rng.random() < 0.5
                    ):
                        book.mark_bad(url)
                    else:
                        book.mark_good(url)
            else:  # an honest node announces itself, as each does now and then
                url = rng.choice(honest)
                book.add(url, "hello:" + book._ip(url))
            if step % 50 == 0:
                self.check(book, f"seed {seed} step {step}")
        self.check(book, f"seed {seed} at the end")
        return sum(url in book for url in honest), len(book)

    def test_random_worlds(self):
        kept, sizes = [], []
        for seed in range(8):
            there, size = self.world(seed)
            kept.append(there)
            sizes.append(size)
        self.assertGreater(max(sizes), 150, sizes)  # (the attackers did fill it)
        self.assertGreaterEqual(min(kept), 6, kept)  # most of the honest ones have a place
        self.assertGreater(sum(kept), 9 * len(kept), kept)


if __name__ == "__main__":
    unittest.main()
