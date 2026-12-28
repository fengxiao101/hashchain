# Stage 11: the node over time, and keys that stay offline

Stage 10 asked what happens to a wallet over time. This asks it of a node,
and gives the open list's oldest entries another look.

## Built so far

| Part | What | Closes |
|---|---|---|
| 1 | "Cannot check" is told apart from "bad", and the operator is told | C159 (was O26) |
| 2 | Random worlds of real nodes: killed in the middle of a write, split, lied to, unable to check signatures | 3,000 seeds, 63,000 blocks, 13,000 restarts: nothing lost, no disagreement |
| 3 | A key on a computer that is never online, played with every network call forbidden | most of O22 |
| 4 | The soak says why a payment was not sent | a question left open in stage 10 |
| 5 | A claim is no longer handled like a payment: it is watched to the end, signed again when its number is lost, and finds a way past what stands before it | C160, C161, C170 |
| 6 | The payment record: searches that start from proof, finish over several commands, and remember what is asked for again | C162, C164, C165, C168, C169 |
| 7 | Co-signers: payments compared by who gets what; a signing machine that is never online can go on | C163, C166 |
| 8 | Sync follows a branch of any length; memory counted by what changed; no read of the disk between storing a block and moving the tip | C171, C172, C173 |
| 9 | Free questions made cheap, and disk reads taken out from under the lock | C167, C174 |
| 10 | Second copies of the few bytes everything depends on | C175, C176 |
| 11 | Random worlds of a shared account with three owners, and a hard claim at the end of every wallet world | found C170 |

## What it taught

- The open list had an entry (O26) marked "low, needs access to the machine"
  that no test had played. Played, it lost saved payments and shortened a
  chain. **An open gap is played before it is given a severity.**
- One deliberate break of the node went unnoticed by the new test. The cause
  was good news (signatures are checked twice), but only looking showed that.

- **The same rule can be right for one thing and wrong for the next.** "Never
  repeat what may have been sent" is right for a payment and loses the coin
  for a claim. Each rule now has to say what it is protecting.
- **A guess is not a proof.** A search that begins "about when this was sent"
  may be used to find something, never to say that it is not there.
- A new promise added to an old random test found a flaw that 900 earlier
  worlds had walked past (C170). New promises are worth more than new seeds.
- My own test caught my own fix: the new pool file skipped its first payment
  when its tag was damaged. The reviewer's script, written for the old
  format, could not have seen it. **A replayed attack does not test the fix.**

## Next

1. A review of these fixes, from a frozen copy. (Done: see stage 12.)
2. Locks for keys kept offline (being built). Claims and refunds turned out
   to need nothing: the chain pays the right person whoever sends one, so an
   everyday key can. Asking who should do the job at all saved a file format,
   and a secret lying about in a draft.
3. The on-chain exchange pool, only after a review that finds nothing high.
