# Stage 12: what most people run

The thirteenth review found 17 things, and nothing in the rules of the chain
itself. This is what they had in common and what was done.

## Strengths

- The chain's own rules, the pool's memories and the block store held against
  4,000 random histories, 192 random block trees and 1,500 mixes of damage,
  all written by a reviewer who had not written the code.
- Every number in the gap log can be produced again by a script or a test.

## Weaknesses

- The wallet is where money can still be lost. Three of the last four reviews
  found their worst in it, and most of that in one command: `claim`.
- Tests had been written for the careful user (who runs a command again), not
  for the usual one (who runs it once and leaves).
- "Closed" was said too early three times (C161, C164, C174).

## Built

| | What | Gaps |
|---|---|---|
| 1 | Escrows from shared accounts and keys that are never online (`multisig-lock`) | stage 11, item 2 |
| 2 | One state for a claim: not shown, shown, settled by anybody, gone for now, gone for good. Each ends the command or does not, for a reason that is written down | C177, C179, C182, C185 |
| 3 | The user's own node is asked first and believed first | C179, C183 |
| 4 | Records let go of what was mined by age, never by number | C180, C181 |
| 5 | A broken block is worked out at most once a minute, however often it is sent | C186 |
| 6 | A lane for slow senders that goes round by address | C187, C188 |
| 7 | A node that mends its own block file from a peer's copy, without a restart | C189 |
| 8 | Syncing that survives a poor line, and rests from a peer that only talks | C190, C191 |
| 9 | Old copies of the balances counted in the limit on memory | C194 |
| 10 | Random worlds with one claim left running: 3,500, none lost. On the wallet before, 8 of 300 | the cause of C177 to C179 |
| 11 | Taking up a swap from a shared account or an offline key (`multisig-swap`). Checked when drafted, and again when sent, because signing takes hours | `test_shared_swap` |

## What it taught

- **Test what most people run.** The default command had the least testing.
- **A fix is new code.** Two of mine were wrong at first. Dropping old
  signatures to save space made the wallet call its own record damaged, if a
  block was undone later: 8 random worlds said so within a minute. And the
  first fair queue was not fair.
- The new worlds check *when* a secret first leaves the machine, not only
  whether the coin was won. That is what a swap depends on.

## Next

1. ~~A review of these fixes from a frozen copy, by someone new to the code.~~
   Done: see [stage13-plan.md](stage13-plan.md).
2. The on-chain exchange pool, only after a review that finds nothing high.
