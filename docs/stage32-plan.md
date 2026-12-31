# Stage 32: notaries

## The gap

O1: whoever has more computers than everybody else can undo recent payments, and on a small
network that is one good machine. An anchor (stage 30) helps whoever joins, and only for what is long
past. What was missing is an anchor that moves along with the chain.

## The idea

**A few people, named by the user, sign blocks. Once enough of them have, the user's node and wallet
never go back behind that block, whatever work others show.**

- Who they are is each user's choice (`--notary ADDRESS`, several times, and `--notaries-needed M`),
  not a rule of the network. A node without any follows the work, as ever.
- They sign with the same hash-based signatures as payments (SLH-DSA). No new cryptography.
- **What they cannot do:** take coin, make coin, change a block, or keep a payment out. A block
  that breaks a rule stays refused, whoever signed it. All they can say is which of two valid
  histories counts.
- **If they are silent,** nothing stops: above the last block they agreed on, work decides, as before.

## The rule

It is Casper FFG (Buterin and Griffith, "Casper the Friendly Finality Gadget", 2017), with named
people in place of deposits. Every fifth block can be voted on. A vote goes *from* one such block
*to* a later one of the same branch.

| Word | Meaning |
|---|---|
| agreed | M of them voted to it from one and the same block. No work undoes it. They may still agree on a higher one elsewhere |
| final | M of them voted from it to the very next. It is never undone |

An honest notary never votes twice to one height, and never from a lower block than before. It
writes down how far it has voted, and makes sure of it on the disk, *before* it signs. The argument
why two histories can never both be final, and why honest notaries never get stuck, stands at the
head of `hashchain/notary.py`. It holds as long as fewer than 2M - N of the N are false.

| Notaries | Enough | May be false | May be away |
|---|---|---|---|
| 3 | 3 | 2 | 0 |
| 3 | 2 | 0 | 1 |
| 4 | 3 | 1 | 1 |
| 7 | 5 | 2 | 2 |
| 10 | 7 | 3 | 3 |

## What was built

| Part | What it does |
|---|---|
| `notary.py` | The vote (network, people and number, from, to), counting, and the notary's own record |
| `chain.py` | A block that no work undoes, and moving to the best branch that has it |
| `node.py` | Takes votes, passes them on, keeps them; asks for a block that was agreed on and is not here |
| `notary` command | Votes on what the notary's own node shows |
| Wallet | Goes by no chain without the newest final block; says of a payment that it is final |

## How it went

- **Played with real programs.** A rival with 2.4 times the work of the honest network showed a
  history without a payment that had been made. A new node that had named nobody went over to it, and the payment
  was gone. The nodes that had named three notaries stayed, a new one among them.
- **My first rule could get stuck for good, and I found that only after building it.** A notary signed one block
  at a time, each after its last. That was safe. But if the chain changed its branch between two
  signatures, those who had signed the old one could never sign again; with four notaries who had
  each signed one branch or the other by chance, that ended all of it in more than a third of cases. An attacker with much power can choose that
  moment. I had written "that is rare". The published rule has no such state, and this is why it votes from
  block to block.
- **Three ways to test a rule that turned out to test nothing.** The first simulated attackers
  were too weak: rules that I had broken on purpose passed as well. Now each part of the rule,
  taken away, is seen to fail, and the rule itself did not fail in hundreds of thousands of plays.
- **My own improvement was a fault.** I had the votes of a proven cheat count no more. Then those who know
  of it and those who do not disagree on what was agreed, and honest notaries wait for each other. The
  published proof counts them; so does this, and the cheat is named.
- **A reviewer found 13 faults around it, and two final histories with no cheat at all:** two
  groups with some members in common, one counting the votes that were cast for the other. A vote now names the people and the number it was cast
  for (C455). The worst of the rest: a restart at the wrong moment forgot what had been final (C446).
- **One of my fixes for these was wrong, and 1,300 tests did not see it.** The first endurance run with notaries
  did: a node stayed by itself for good (C457). In a chain with 30 blocks nobody has to look far
  back.
- **Planted mistakes:** 67. Those that no test noticed got one, or were lines that did nothing (four).
