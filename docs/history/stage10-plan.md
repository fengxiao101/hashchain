# Stage 10: what lasts

Stage 9 made the wallet and the pool hold against somebody who acts now.
Most of what this round found is about *time*: a node that has only just
started, a wallet left alone for a day, a block undone, a command typed
again a minute later, a chain a year long.

## Where the project stands

Strong: signatures and hashing are standard and checked against NIST's
vectors; every rule is checked by every node; a wallet signs nothing on a
chain that nobody it has reason to believe shows.

Weak: the wallet's own memory (three rounds in a row found flaws there);
whatever depends on other people's nodes answering; long running, which had
never been measured. Nobody outside this project has looked at any of it.

## Built

| Part | What | Closes |
|---|---|---|
| 1 | Shared accounts keep a record, with the same rules as a key | C153 |
| 2 | A queue in the pool is judged at its dearest, whatever others do | C144 |
| 3 | An own node vouches for what it shows and nothing else; the best of several; one can be forgotten | C145, C152 |
| 4 | Blocks older than the wallet's memory are fetched and tied to it by their links | C146 |
| 5 | Time limits on everybody but the user's own node | C147 |
| 6 | Locks are recognised, expire with their deadline, and an undone one may come back | C148, C149, C156 |
| 7 | A damaged record stops the wallet | C150 |
| 8 | Headers on disk, and snapshots that thin out | C154, C155, most of O20 |
| 9 | Random worlds with tokens, locks, waiting, a second copy of the key, long absence, lost memory, an own node restarted | found C156, C158 |

## Mistakes this round corrects

- **An exception in a test is a claim, and needs its own proof.** The random
  pool test let settlements be killed, "because each cost somebody an
  escrow". That is where the attack was. It has no such exception now.
- **The first fix proposed was not enough, again.** Counting the storage
  cost once for each recipient stops the attack as reported. One more mined
  payment for each queue brings it back. The question to ask of a fix is
  what the attacker does next.
- **"Not known" must not be the last word.** The wallet said that no node
  would show a block it had never asked for.

## Next

1. A review of this round's fixes.
2. The on-chain exchange pool, only after a review that finds nothing high.
3. A signer that is not this machine (O22). Until then a key is as safe as
   the computer it is on.
