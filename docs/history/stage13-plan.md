# Stage 13: a fix is new code

The fourteenth review looked only at the fixes of the thirteenth. It found 19
things, one of them high, and the high one was in a fix for a low gap.

## Strengths

- Reviewing before merging works. The worst flaw of this round never reached
  the version anybody runs.
- What the reviewer attacked and could not break: the memory of bad blocks,
  the fair queue under 110,000 timeouts, 40,000 damaged copies of a block, 24
  starts stopped at random moments, 20,000 mixes of answers to a claim.

## Weaknesses

- **`claim` is still where the wallet is weakest**: 11 of the 15. Each round
  has found it to be in one state too few. It now has three for the secret
  (nobody has it, my own node may, it is out), and they are on record.
- **My tests were blind where the reviewer said they were.** 3,500 random
  runs had shown nothing, because no node in them was ever too busy, no block
  slow, and nobody pressed Ctrl-C.
- Limits on memory are dangerous. This one threw away the one thing that the
  node cannot work without.

## Built

| | What | Gaps |
|---|---|---|
| 1 | What is known about a secret is on record, and every check is made again until it is out | C195, C196, C199, C203, C214, C215 |
| 2 | Nothing but a block at the deadline, or a settled escrow, ends a claim whose secret is out | C197, C198, C200, C202, C204 |
| 3 | A clock that one false date cannot fool | C201 |
| 4 | A record that notices damage and does not outgrow itself | C205, C206 |
| 5 | The newest balances never depend on a limit | C210 |
| 6 | Whole records mended, own faults told from the peers' | C211, C212, C213 |
| 7 | Random worlds with busy nodes, slow blocks, Ctrl-C, and trouble up to the last block: 10,000, none lost, none shown late. On the code before, of 1,000, 61 lost and 15 late | C195 to C197 |

## What it taught

- **Before a limit throws something away, ask what stops working without it**,
  and write the test for the one thing that must never go.
- **"0 broken" means nothing until the same test breaks the old code.** It took
  four tries before the new worlds could see the flaw they were written for.
- A test that fails after the laptop slept is not a flaw. Look at the power
  log before looking at the code.

## Next

1. A review of these fixes, before anything else is built on them.
2. Swaps with both sides from shared accounts, played over two live networks.
3. The on-chain exchange pool, only after a review that finds nothing high.
