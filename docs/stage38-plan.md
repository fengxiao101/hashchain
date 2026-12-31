# Stage 38: the parts together, and the guide alone

## Why

Every part since stage 28 was reviewed by itself, some four times: vaults, balances on disk, anchors, notaries. Each
review found less than the one before. That says the parts are good. It says nothing about what lies between them, and
nothing about whether a person can use them. So this stage asked two other questions, of two AI reviewers who knew
nothing of each other:

1. How do the parts work **together**?
2. What happens to somebody who has **only the guide**?

Both found more than the last two reviews of single parts. The first found one serious fault, the second a gap that no
code review would have seen: whoever is *paid* was never told whether the payment is final.

## What was wrong, and what is done

| | What | Now |
|---|---|---|
| 1 | Notaries who have not got the newer release go on signing the old branch after a change of the rules. Whoever upgraded was then frozen for good: held to a block that their rules do not allow | Each vote names the edition of the rules at its target. Only votes under the same rules count. The notary stops when it hears of the change, and goes on after its upgrade |
| 2 | "It never can be mined, send it again" was judged by depth, though nothing had been final since. The payment was then made twice | Whoever goes by notaries: only what they made final can rule a payment out |
| 3 | For the same reason a claim was given up whose secret was out | The same; it is given out again when the chain changes |
| 4 | With the owner's node down, a vault's guard and rescue took the last final block for "now" | They look past it. Where that cannot be enough, the guard says that it is blind |
| 5 | One unreadable block, and a change of branch was left half done | It is worked through first. Then all changes, or nothing |
| 6 | The person who is paid could not see what is final | `history`, `verify-balance` and `explore` say it of each payment |
| 7 | Notaries or anchors named without `--network` were kept for another network, and it looked right | The network is named, and a node of another one is called that |
| 8 | A slip in the list of notaries made another set without a word | Twice the same is an error, and each set has a mark to compare |
| 9 | How to put another in a notary's place could not be followed | A recipe, one command, and old windows end by themselves |

## Why the vote names the rules

The first idea was simply: a notary who hears of later rules stops. That is done, and it is not enough. It may not have
heard yet, and what it signed until then stays signed.

The second was to put the list of rule changes into what a set of notaries is. Then all who upgrade form a new set, and in
the weeks before the change, with some upgraded and some not, nobody would have enough. So it is a part of the single
vote: before the change both releases name the same edition, and their votes count together. After it they do not.

That needs care in the notary's own record. It kept how far it had voted, one number. After an upgrade some of those votes
count and some do not, so it now keeps the votes themselves. What it may sign next must contradict neither those that count
under the new rules nor, for those who have not upgraded, those under the old ones. (`test_a_notary_that_gets_the_newer_release`
tries 300 upgrades at random and looks at them with both eyes.)

## The mends had faults of their own

A third reviewer was given only the changes. It found two serious ones, both in mends of serious ones.

- **The guard.** It had looked too little at what comes after the last final block; now it looked at nothing else. The
  comment beside it said "no node can make that up". One can, with the work of one block. The rule since: what is final
  is always looked at first, and what comes after it can add an alarm but never take one away.
- **The late upgrade.** My test had notaries whose first vote lay past the change. Real ones vote every fifth block from the start.
  Then each has gone on from a block that nobody can show to be agreed any more. The record that stage 38 brought in holds
  the answer: each says those votes again.

Both slipped through because the tests were made from the mend, not from what people do. So the new ones begin with an ordinary week.

## What it costs

- If the notaries fall silent for days, nothing is ever called dead in that time, and the wallet will not send the
  same payment again unless told `--again`. That is the price of not paying twice. `--notary none` goes back to depth.
- Whoever has much more mining power than all others can pretend that later rules are in force, and so silence the notaries for as long
  as they keep that up. They could hold up a payment already.

## What is not done

- Names for notaries instead of addresses. A mark for the set does the part that matters.
- Remembering `--network` and the rest, so that they need not be typed each time. An alias in the shell does it. A file that
  changes what a command means, without a word on the line, is a risk of its own, and wants thought.
