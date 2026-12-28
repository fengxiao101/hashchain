"""A model of mining over time, for testing the difficulty rule.

No hashing happens. The time to find a block is drawn from the exponential
distribution that real mining follows, and the chain's own difficulty
function decides each block's target. Seeded, so runs repeat exactly.
"""

import random
from collections import namedtuple

from hashchain.chain import compute_next_target, work_of

SimHeader = namedtuple("SimHeader", "height target timestamp prev")
Result = namedtuple("Result", "blocks times targets attacker_blocks")


def simulate(params, seconds, hashrate, max_future, attacker_share=0.0, attacker_lead=None,
             seed=0, start=1_000_000):
    """Mine for `seconds` of real time.

    `hashrate(elapsed)` gives hashes per second. Honest miners stamp a block
    with the real time (or one second after its parent, if that is later).
    The attacker, who finds `attacker_share` of blocks, stamps
    `attacker_lead` seconds ahead of real time, capped at `max_future`,
    which is the furthest ahead honest nodes accept.
    """
    rng = random.Random(seed)
    headers = {0: SimHeader(0, params.initial_target, 0, None)}
    tip, now = headers[0], float(start)
    times, targets, attacker_blocks = [], [], 0
    while now - start < seconds:
        target = compute_next_target(params, tip, headers.get)
        now += rng.expovariate(hashrate(now - start) / work_of(target))
        if rng.random() < attacker_share:
            lead = max_future if attacker_lead is None else min(attacker_lead, max_future)
            stamp = max(int(now) + lead, tip.timestamp + 1)
            stamp = min(stamp, int(now) + max_future)
            attacker_blocks += 1
        else:
            stamp = max(int(now), tip.timestamp + 1)
        if stamp <= tip.timestamp or stamp > int(now) + max_future:
            continue                                  # no valid stamp exists yet; block is lost
        tip = SimHeader(tip.height + 1, target, stamp, tip.height)
        headers[tip.height] = tip
        times.append(now - start)
        targets.append(target)
    return Result(tip.height, times, targets, attacker_blocks)


def blocks_between(result, begin, end):
    return sum(1 for t in result.times if begin <= t < end)
