"""How long can a false notary who also mines keep blocks from becoming final?

    python3 bench/stall.py [networks for each line, 200]

The real rules (`Notaries`, `Book`) with a simulated network: ten-second blocks
by lot, notaries that look every five seconds, each at a moment of its own.
Whoever attacks has a part of all mining, and one or more notaries. They mine a
branch in secret from the last agreed block on. When some honest notaries have
voted for a block and others have not looked yet, and the secret branch is
longer, they show it: the rest vote for another block. Their own votes they
keep back, and cast for the older branch in the moment before the new one would
be agreed on, so that all have to go back. Then the same again.

Printed: the time from one final block to the next, half of all and the longest
of a hundred, against the same network without the attack."""

import heapq
import json
import random
import sys

sys.path.insert(0, ".")
from hashchain.chain import address  # noqa: E402
from hashchain.notary import EVERY, Book, Notaries, Statement, circle_of  # noqa: E402

DEPTH, SPACING, LOOK, HOURS = 6, 10.0, 5.0, 6
Statement.holds = lambda s, chain_id: True


def life(rng, count, needed, false, power, attack=True):
    """Gaps in seconds between final blocks, over some hours. With a last one cut off by the end."""
    keys = [bytes([i + 1]) * 32 for i in range(count)]
    who, circle = [address(1, k) for k in keys], None
    circle, honest = circle_of(who, needed), range(count - false)
    heard, parent, height = Notaries(b"", who, needed), {0: None}, {0: 0}
    books = [Book(None, lambda kept: None) for _ in honest]
    name = lambda b: (height[b], b.to_bytes(32, "big"))

    def at(tip, h):
        while height[tip] > h:
            tip = parent[tip]
        return tip

    def has(tip, goal):
        return goal is None or height[tip] >= goal[0] and name(at(tip, goal[0])) == goal

    def grow(on):
        b = len(parent)
        parent[b], height[b] = on, height[on] + 1
        return b

    public, secret, kept, finals, seen = [0], None, {}, [0.0], None
    best = 0  # what all honest ones follow
    events, end = [(rng.expovariate(1 / SPACING), -1)], HOURS * 3600.0
    for i in honest:
        heapq.heappush(events, (rng.random() * LOOK, i))

    def settle(now):
        nonlocal best, seen, secret
        goal = heard.agreed
        if not has(best, goal):
            best = max(
                (b for b in public if has(b, goal)),
                key=lambda b: height[b],
                default=int.from_bytes(goal[1], "big"),
            )
        if heard.signed != seen:
            seen = heard.signed
            finals.append(now)
        if secret is not None and not has(secret, goal):
            secret = None

    def tally(link):
        return sum(link in heard.votes[w] for w in who)

    while events:
        now, what = heapq.heappop(events)
        if now > end:
            break
        if what == -1:
            heapq.heappush(events, (now + rng.expovariate(1 / SPACING), -1))
            if attack and rng.random() < power:
                base = heard.agreed[0] if heard.agreed else 0
                if secret is None or height[secret] < height[best] - DEPTH - 4:
                    secret = at(best, max(base, height[best] - 1))  # begin again near the tip
                secret = grow(secret)
            else:
                best = grow(best)
                public[:] = [b for b in public if b != parent[best]] + [best]
            continue
        heapq.heappush(events, (now + LOOK, what))
        source = heard.agreed or name(0)
        h = (height[best] - DEPTH) // EVERY * EVERY
        if h <= source[0]:
            continue
        target = at(best, h)
        if books[what].may_vote(source, name(target)):
            link = source, name(target)
            if attack and false and tally(link) == needed - 1:
                # This vote makes it agreed. Before it gets round: is there an older link on another
                # branch that lacks only votes that were kept back?
                for old in sorted(
                    (x for x, n in kept.items() if n[1] + false >= needed), key=lambda x: -x[1][0]
                ):
                    if old[0] == source and not has(best, old[1]) and old[1][0] > source[0]:
                        for k in range(count - false, count):
                            heard.add(Statement(1, keys[k], circle, *old), hurried=False)
                        kept.clear()
                        settle(now)
                        break
            heard.add(Statement(1, keys[what], circle, *link), hurried=False)
            settle(now)
            if attack:
                n = tally(link)
                if heard.agreed != name(target):
                    kept[link] = now, n
                # Some have voted for this one, others not yet, and the secret branch is longer and
                # has another block there.
                if (
                    secret is not None
                    and height[secret] > height[best]
                    and n < needed
                    and at(secret, h) != target
                ):
                    public.append(secret)
                    best, secret = secret, None
                    settle(now)
    finals.append(end)
    return [b - a for a, b in zip(finals, finals[1:])]


def main() -> int:
    runs = int(sys.argv[1]) if len(sys.argv) > 1 else 200
    print(
        f"{runs} networks of {HOURS} hours for each line; ten-second blocks; seconds from one "
        "final block to the next"
    )
    for count, needed, false in ((4, 3, 0), (4, 3, 1), (7, 5, 2), (16, 11, 5)):
        for power in (0.0, 0.1, 0.3, 0.45):
            rng, gaps = random.Random(json.dumps([count, power])), []
            for _ in range(runs):
                gaps += life(rng, count, needed, false, power, attack=power > 0)
            gaps.sort()
            pick = lambda part: gaps[min(len(gaps) - 1, int(part * len(gaps)))]
            print(
                f"{needed} of {count}, {false} false, {power:4.0%} of the mining: half "
                f"{pick(0.5):5.0f}   99 of 100 {pick(0.99):6.0f}   longest {gaps[-1]:6.0f}",
                flush=True,
            )
    return 0


if __name__ == "__main__":
    sys.exit(main())
