# Stage 43: the address that looks right

The commonest theft on real chains today breaks no cryptography. A thief makes an address whose first and last characters are those of
somebody you pay, and sends you a little coin from it, so that it stands in your history. Next time you copy the wrong one. Nobody compares
72 characters.

**What it costs here.** An address of one key needs a new key for each try, which is slow. But the address of a *shared account* is a hash of a
list of keys, and one of them can be anything: "one signature of these two", with one key of the thief's and a number that is counted up.
So each try is one hash or two. Four characters at each end are 2^32 tries: about a second on a graphics card. The test makes one with two at
each end in under a second, in Python (`test_people`).

**What stands against it**

1. *Names.* `name-add bob ADDRESS` once, then `@bob` wherever an address goes. What is not copied cannot be copied wrongly.
2. *A stop.* The wallet knows whom it has named or paid. An address that shares five characters or more with one of those at its two ends together, or
   eight of the sixteen that stand there, and is another, is not paid until the user says `--compared`. By chance that happens about once in 100,000 for
   each address that is known.
3. *Marks where addresses are shown.* In the history, in drafts to be signed and in vaults, a known address has its name behind it, and one that
   looks like it says so.
4. *A question at the first time.* Whom this wallet never paid is shown in groups of eight, and the user is asked before anything is sent.

**Decisions.** The list is kept in the wallet's own folder and nowhere else: whom you pay is nobody's business. It holds whom you *named or paid*,
never who paid you: else the thief would write in it. A damaged list stops payments to typed addresses, but no rescue, no node and no guard. The words
are the wallet's; the rules of the chain do not change.

**What it does not do.** A first payment to a wrong address looks like any first payment. And a program that changes what you copy is stopped only
by names, or by comparing.

A wallet that begins anew, with a key from paper, knows nobody yet. And a thief who pays for more tries can make an address that is less alike by
this rule and still fools a glance.

## What the review found

The stop worked, and there were ways past it. The gravest: every wallet from before began with an empty list, so the first address that it learned
could be the thief's, and then the true one was called false.

- "Known" was who had been *typed*. A payment that failed, or one hasty `--compared`, made the false address the known one for good. Now it is who
  was *paid*, by the key's own record, which older wallets have too.
- Two paid addresses that are alike now speak against each other until one has a name. The wallet cannot know which is the true one, and says that.
- Correcting a name led into the trap: `name-forget` forgot the address as well, and the false one got the name without a word.
- `--notary` with a false address was kept if the command only showed something.
- The advice to compare came after the payment was sent. Now it is a question before.
- A damaged list kept a mining node and a vault's guard from starting.

## What the second look found

The mending had made something worse than most of what it mended. A guard refused to start if the address it was told to expect looked like one that
was paid, and a thief can bring that about: one refund to an address made for it. **What stops for safety can be stopped by an enemy.** So a
payment waits for the user, and whatever stands guard goes on and says what it saw.

It also showed that "paid" was still not quite that: a cancelled payment counted, one from a shared account did not. And that a rule which is right for
fifty people is wrong for two thousand, where some are alike by chance: more is asked there.

## What the third look found

The list still learned from whatever lay around, and each check of what lay there had a way past it: a key and its record can both be genuine, and the
thief's. So the question was turned round, as with the releases of stage 42: not "does this file look wrong?", but "which record do we have a reason
to go by?" That is the one of the key in use, and no other. The rest can make the wallet doubt an address, and never trust one.

A test for this found one more hole of the same kind. Whoever pays more than 300 people is asked less often, since some are alike by chance. 300
made-up payments in a planted file would have brought that about for everybody.

## What the fourth look found

"The record of the key in use" was still a file with the right *name*. Now the wallet says whose it is, with the key in hand, and only what that key
sent is learned. The other finding was the lesson of the second look again: a planted file could stop payments to somebody who had been paid for
years. What only lies there can now warn of somebody new, and of nobody else.

## What the fifth look found, and what was wrong with the four before

Each look had found a way to have a file believed, and each mending had asked one more question of the file: does it lie beside the key, has it the
right name, is it of this account. The fifth found two more ways, and that the last mending had taken the protection from shared accounts.

So the question itself was wrong. A list of whom the user has paid need not be **read** from anywhere, because the wallet is there when it happens. Now
it notes them itself, at the moment it has the payment in hand, and only what the key signed. Files can still raise a doubt, and nothing else. The
attacks of the last two looks, played again, fail on it.

**The lesson**: when the third mending of one thing is needed, stop mending. Ask who should do the job at all.
