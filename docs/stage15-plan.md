# Stage 15: fewer places to be wrong

## Strengths

- One live swap is part of the suite now: two networks, four mining nodes,
  real signatures, 40 seconds. It found a fault (C245) on its first run.
- Whether a secret may go out is decided in one function, `wallet.objection`,
  and `test_objection.py` goes through all 7,296 cases.

## Weaknesses

- C245 had been merged an hour before. The replays and the worlds all used
  ten-second blocks. **A rule with a number in it must be tried at every
  setting that number depends on.**
- The wallet kept what it knew about a claim in three places. Each of three
  reviews found them out of step once. (Now one: see below.)

## Built

| | What |
|---|---|
| 1 | `wallet.objection`, with every case tested, in place of five checks in two functions |
| 2 | A swap from the first block to the last claim, in `test_live.py` |
| 3 | The guess about slow clocks thrown out. The blocks a clock forbids are counted instead, by wallet and node |
| 4 | `test_clocks.py`: random worlds in which the clocks are wrong and miners date blocks oddly |
| 5 | Two miners join with peer discovery too |
| 6 | One table for what is known about a secret, and every sequence of events played against it (`test_secrets.py`) |
| 7 | The count kept for each peer, tied to a height and to work, and "not known" said as such |

The seventeenth review found the guess wrong in both directions: right clocks
called slow (31 of 40 claims refused with a 30% miner), slow ones missed at
one-second blocks. Tuning it further would have moved the error about. **When
a rule of thumb has been wrong twice, find what can be counted instead.**

The eighteenth found the count right only while it was whole and fresh. **A
number that can be missing needs a way to say so; zero is not that way.**

The nineteenth found that my test bench replaced the clock in two modules out
of three, so that a claim that gave up looked as if it went on. **What a test
bench replaces, it must replace everywhere.**

The twentieth found a fix of mine that took away too much, and a gap closed
for one way of being interrupted and not for the next. And the worlds had
the same fault once more: the node's stop watch was still the real one, and
nodes in them answered in no time at all. With both put right they found
C273. **A simulated world must cost time wherever the real one does.**

The clock worlds break the code that went to the sixteenth, seventeenth and
eighteenth review in 29, 24 and 3 of 600. That of the
twentieth: 5 of 7,500. Now none is shown too late in 7,500. (The first version
of those worlds did not catch what the eighteenth found. It was made to
before it was believed.)

## Next

1. The on-chain exchange pool, only after a review that finds nothing high.
