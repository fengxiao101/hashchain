# Stage 14: run the real thing

Fourteen reviews and 10,000 random worlds had passed over this code. Then one
swap was played over four real nodes, and it failed on the first try.

## Strengths

- Nothing was lost in any of the failed runs: the wallet kept the secret each
  time, which is what it is for.
- The review before merging again caught the worst flaw of the round (C218)
  before anybody could run it.
- The reviewers could not break: the record's checksum (2,390 changed
  characters), two commands at once on one claim, the newest balances (28,000
  random steps), mending while blocks arrive.

## Weaknesses

- **Real nodes at real speed were never run against each other from the first
  block.** Every test has its own clock, and gives blocks to all nodes at once.
- **A new command is where the next high flaw is.** `multisig-swap` was one
  day old.
- Four of the seventeen reopened gaps that this project had marked closed. A
  fix that covers the case shown is not yet a fix of the cause.

## Built

| | What | Gaps |
|---|---|---|
| 1 | Miners who start together end on one chain within seconds | C216, C217 |
| 2 | What a draft file says is believed only by the wallet that wrote it | C218, C222, C226, C234 |
| 3 | Three facts about a secret that are never forgotten: it is out, it may be out, and its hash | C219, C224, C225 |
| 4 | Nothing local (a full disk, a bad fee, a busy node) ends a claim whose secret is out | C220, C221, C223 |
| 5 | Deep forks and full pools | C227, C228, C231 |
| 6 | Peers that waste time, and disks that fail | C229, C230, C232, C233 |
| 7 | Random worlds with the troubles the reviewer missed: 4,500, none broken. The code before: 18 of 300 | |

Two swaps now run from start to end over two live networks: one between an
everyday key and a shared account that signs offline, one between two such
accounts.

Then a sixteenth review went over the above and found ten more (C235 to
C244), three of them serious and all three in the fixes in this table. They
are fixed too.

## What it taught

- **Play each new feature once on real nodes before calling it built.**
- **What a file says about itself is a claim by whoever last held it.** Ask who
  could have changed it, and what they gain.
- **A fix that says "go on anyway" needs a limit.** "Take what came before",
  "pay the nearest fee" and "never forget it" were each right for the case
  they were written for, and each lost the coin in another.
- A level race stays level if both sides keep the same clock. Something has to
  break the tie at once.

## Next

1. A live swap that is part of the suite, not a script beside it. (Two live
   miners are in it: `test_live.py`.)
2. Fewer states in `claim`. Sixteen reviews have found it one short each time.
   What decides whether a secret may go out should be one function, with every
   combination of its inputs tested.
3. A seventeenth review, of the sixteenth's fixes.
4. The on-chain exchange pool, only after a review that finds nothing high.
