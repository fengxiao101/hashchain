"""How much of a node's attention can an attacker buy with addresses?

Simulates the peer table (hashchain/peers.py) alone: H honest peers, each
in its own network range and each failing 2% of visits, against an attacker
with one machine in each of R ranges that always answers, and that also
lists as many made-up addresses as the rules let it. No operator peers are
configured (the worst case: with even one honest operator peer the node
cannot be cut off).

Prints, for each R: the attacker's share of the table, the average number
of the 8 places honest peers hold per round, and how often a round has no
honest peer at all.

Run: .venv/bin/python bench/peers_attack.py
"""

import random
import sys

sys.path.insert(0, ".")
from hashchain.peers import MAX_OUTBOUND, AddressBook  # noqa: E402

ROUNDS = 3000


def run(honest_count: int, ranges: int, seed: int = 1):
    rng = random.Random(seed)
    now = [0]
    book = AddressBook((), False, rng, clock=lambda: now[0])
    honest = [f"http://{100 + i // 250}.{i % 250}.1.1:8001" for i in range(honest_count)]
    for u in honest:  # honest nodes announce themselves
        book.add(u, "hello:" + u.split("//")[1].split(":")[0])
        book.mark_good(u)
    evil, made_up = [], 0
    for r in range(ranges):
        ip = f"45.{r}.1.1"
        # The attacker's machine announces itself (many ports: only one counts)...
        for port in range(9000, 9016):
            if book.add(f"http://{ip}:{port}", "hello:" + ip):
                evil.append(f"http://{ip}:{port}")
        # ...and, once visited, lists made-up neighbours in its own range and
        # in the honest peers' ranges.
        for j in range(40):
            made_up += book.add(f"http://45.{r}.2.{j + 1}:8001", f"http://{ip}:9000")
            target = honest[(r * 40 + j) % honest_count].split("//")[1].split(".")
            made_up += book.add(
                f"http://{target[0]}.{target[1]}.9.{j % 250 + 1}:8001", f"http://{ip}:9000"
            )
    for u in evil:
        book.mark_good(u)
    honest_places = empty_rounds = 0
    for _ in range(ROUNDS):
        now[0] += 2
        chosen = book.outbound()
        seen_honest = 0
        for u in chosen:
            if u in honest:
                seen_honest += 1
                (book.mark_bad if rng.random() < 0.02 else book.mark_good)(u)
            elif u in evil:
                book.mark_good(u)
            else:
                book.mark_bad(u)  # made-up addresses never answer
        honest_places += seen_honest
        empty_rounds += seen_honest == 0
    attacker_entries = sum(1 for u in book._entries if u not in honest)
    shared = book.share()
    return (
        len(evil),
        made_up,
        attacker_entries / max(1, len(book)),
        honest_places / ROUNDS,
        empty_rounds / ROUNDS,
        sum(u not in honest for u in shared) / max(1, len(shared)),
    )


if __name__ == "__main__":
    print(
        f"{MAX_OUTBOUND} places a round, {ROUNDS} rounds. 'Ranges' are /16 blocks the attacker has "
        "a machine in."
    )
    for honest_count in (8, 20, 50):
        print(f"\n{honest_count} honest peers")
        print(
            "ranges  attacker hosts  made-up kept  table share  honest places/round  rounds with "
            "no honest peer  share of what we pass on"
        )
        for ranges in (1, 2, 4, 8, 16, 31, 60):
            hosts, made_up, table, places, empty, passed = run(honest_count, ranges)
            print(
                f"{ranges:>6}  {hosts:>14}  {made_up:>12}  {table:>10.0%}  {places:>19.2f}  "
                f"{empty:>26.1%}  {passed:>24.0%}"
            )
