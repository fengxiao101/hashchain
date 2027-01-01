# Stage 9 plan: fix the causes, not the symptoms

Written 2026-12-26, after nine review rounds.

## Strengths (what has earned trust)

- The transaction and block rules: no confirmed flaw since round one.
- The state tree: none ever. Block storage: none since round five.
- Signatures: OpenSSL and a second verifier agree with NIST on all 84 cases.
- Every closed gap has a test that plays the attack.

## Weaknesses

- **The wallet believes too much.** "Checked by proof" means "matches a
  header chain", and nobody had asked what such a chain costs to make.
- **Fees were never attacked.** Nine rounds looked at crashes, floods and
  files. None asked what an attacker can buy.
- **Mechanisms piled on mechanisms.** The wallet's record, the pool's gap
  rules, three kinds of sending thread: each a patch on the one before.
- **Costs that grow with the chain** remain in the node.

## New gaps, each proved by a script before this was written

| ID | Gap | Proof | Severity |
| --- | --- | --- | --- |
| N1 | A node can show the wallet a whole chain it made itself. | At the default difficulty, 7 blocks took one Python process 9.4 s. The wallet printed "verified ... 6 confirmations" for a balance, and an escrow "verified by proof", that exist nowhere. `swap-respond` would have locked real coins against it. | **High** |
| N2 | A swap claim can be starved. | The wallet pays a fixed minimum fee and never raises it. A counterparty filled 12 blocks at one unit more for 7,680 units in all, took back 10,000,000, and had the revealed secret. | **High** |
| N3 | A false count makes the wallet sign for a later number, and the wallet then forgets it. | Hostile node shows count 1; the user, seeing nothing mined, sends again elsewhere; the first is played later. Paid 10,000 for an intended 5,000. | Medium-High |
| N4 | Miners order senders by the largest fee anywhere in their queue. | One payment at fee 50 carried fifteen at fee 9 past fifteen others paying 40. | Medium |
| N5 | A person with no coin on a network cannot claim an escrow there, and a person who locks everything cannot refund. | "insufficient balance". In a swap the newcomer locks, the other side claims, and the newcomer cannot. | Medium |
| N6 | A signed payment never dies. | It can be mined any time until its number is used. This is the root of N3 and of most wallet findings in rounds seven to nine. | Medium |
| N7 | Requests and blocks cost time in proportion to the chain's length. | At a year's height, one `/status` holds the lock 219 ms, and each new block 507 ms. | Medium |
| N8 | Each payment starts a thread per peer. | 12 payments and one stalled peer parked 34 threads. No limit. | Low-Medium |
| N9 | `fsync` on a Mac does not reach the disk itself. | 11 places rely on it; none uses `F_FULLFSYNC`. `kill -9` tests cannot see this; a power cut can. | Low-Medium |
| N10 | The network id does not cover the version of the rules. | Same id under changed rules: old and new software would split one network. | Low-Medium |
| N11 | A web page can post to a node on the same machine. | A request with a foreign `Origin` was processed. | Low |
| N12 | A payment can be replaced any number of times for one unit more each. | Each replacement costs every node a signature check and a relay. Read from the code. | Low |

## Past mistakes, and what changes

1. **O3 was filed as "inherent" and never measured.** The entry said the
   attacker must out-mine the network. He must not; he needs nine seconds.
   *Change:* an open gap must state its price in numbers.
2. **Fixes were patches on patches.** Rounds five to nine mostly found
   flaws in the previous round's patch. *Change:* where a patch keeps
   failing, remove the need for it (N6 for the wallet's record, one queue
   per peer for the sending threads).
3. **Tests were examples of known attacks.** *Change:* random tests that
   state what must always hold and try thousands of sequences, for the
   pool, the wallet and the files.
4. **A measurement was believed unchecked** (the soak script).

## What gets built, in priority order

1. **The wallet's own view of the chain (N1, N3).** It remembers the
   heaviest chain it has ever seen for each network, so a made-up chain
   must outweigh the real one. It can ask several nodes and takes the
   heaviest answer. On first contact, when there is nothing to compare
   with, it says so, and commands that lock coins or reveal a secret stop
   unless a second node agrees or the user vouches for the node.
2. **Payments that expire (N6, N3).** A new field: the last block a
   payment may be mined in. After it the wallet *knows* a payment is dead,
   by proof. `--forget-unmined` goes; `pending`, `bump` and `cancel` come.
3. **Fees (N2, N4, N12).** Miners choose by fee per byte over a whole
   queue. Nodes say what the next block costs. The wallet pays it, within
   a cap; a claim pays enough that starving it costs more than it wins.
   A replacement must pay for its own relay.
4. **Claims and refunds pay from what they release (N5).**
5. **One way to write files (N9)**, to the disk itself, never through a
   link or a pipe (closes O34).
6. **The node:** one ordered queue per peer (N8), no cost that grows with
   the chain (N7), web pages refused (N11), rules version in the network
   id (N10). The pending pool becomes a module of its own.
7. **Random tests of what must always hold**, for pool, wallet and files.
8. **A review of all of it**, with economics as a lens of its own.

Block and transaction formats change. Chains made before cannot be loaded.

## Done when

- Each script that proved a gap is a test, and the attack fails.
- The random tests run thousands of steps without breaking a rule, and
  fail when a rule is broken on purpose.
- Everything else still passes; a live run and a soak are clean.

## Status (2026-12-27)

Built, and reviewed by three attackers (the wallet, the node, and for the
first time money). They confirmed 32 flaws, 8 of them high. All are fixed,
each with a test that plays it: C114 to C141 in [gaps.md](../gaps.md).

What the round taught:

1. **The first fix for N1 was wrong in kind.** It remembered a chain and
   trusted what was built on it. Whatever is remembered can be extended by
   anybody for almost nothing. Trust now belongs to a node that is asked
   *now*, never to a chain seen before.
2. **N2 was marked closed and was not.** Filling the blocks had been made
   expensive; pushing the claim out of the pending pool still cost under
   1%. The cause was not the price but places that nobody pays for:
   payments that die together when one of them is mined. The rule that
   came out of it (mining one sender's payment may not kill another's) is
   now checked after every step of a random history.
3. **Random worlds found what thirteen reviews had not.** Adding one thing
   at a time to what can go wrong in them (a node that invents blocks,
   strangers who settle escrows, the last blocks undone) turned up three
   more flaws in the wallet's record in one evening (C134, C142, C143).
   Each new kind of trouble is worth more than a thousand more seeds.
4. **A price is part of a gap.** O3 said "out-mine the network" for eight
   reviews. O29 said "most of the mining" and was also wrong.

## Next

1. A review of these fixes, with the wallet's record and the pool's new
   rules as the targets.
2. Shared accounts have no record of what was sent: a repeated draft has
   only its number to protect it. Give them the same record.
3. The header index on disk (O20), which also makes a year-long chain
   practical to start.
4. The on-chain exchange pool, only after a review that finds nothing high.

