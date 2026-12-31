# Stage 47: a new machine that protects like the old one

**Why.** `backup` and `restore` bring back a key, and with it the coin. Everything else that the user told the wallet lay in one folder on the machine
that is gone: the networks and their settings, the notaries, the anchor, whose releases are genuine, the names of addresses and whom they paid.
Stages 28 to 43 built one protection after another on that folder. A wallet without it works, and protects as it did before all of them. The guide said
"keep a copy of it", which is no more than a hope, and whoever copied that folder back also believed whatever somebody else had written into it.

**What is built** (`hashchain/keep.py`): `keep-copy FILE KEY` and `take-copy FILE KEY [--take]`.

- *Signed by the user's own key.* The sheet brings that key back, so nothing more has to be kept or remembered. There is no new cryptography: it is the
  same SLH-DSA signature, over a hash with a label of its own, so that it can never be a payment.
- *Shown first.* Without `--take` it changes nothing. An old copy is genuine too, and only a person can know that the notaries were replaced since.
- *Never against what is there.* Where the two differ, nothing is taken, and it says where.
- *The networks last.* If the disk is full in the middle, no network is in use whose notaries are missing. The same command then does the rest.
- *Look back.* What was paid on the new machine before the copy came was compared with nothing. That is done now, and a look-alike is named.

**What is not in it, on purpose.** Keys. Secrets. Which nodes are the user's own: that is an address on a network, and on another machine somebody else
may answer there. What a key has paid (`.sent`): that changes with each payment, and an old one would be worse than none.

## What the review found (one AI reviewer, not a human expert)

The signed file held: nothing false got into a wallet through it. Eleven other points did not hold, all mended:

- *The worst was not in this stage.* In stage 43 a payment that somebody else had drafted, and that the user only sent on, was to teach nothing. That was
  remembered for the length of one command. Sent a second time, or looked at with `multisig-pending`, the thief's address counted as paid. Now each payment
  in the record says whether it was drafted or signed here. (The test had used another draft each time, and so passed.)
- *The look back missed the likeliest case*: a look-alike paid a minute ago, still on its way. It also missed one that had been given a name, and a name
  silences every later doubt. The first is named now, and the second stops it.
- *What was said was not true in two places.* What shared accounts paid is in no key's `.sent` file, and nobody was told to copy it. And the way out
  that was offered when the two differ did nothing. Now the whole command is printed, and a test runs what is printed.
- *Three forged payments* in a planted file were enough for a key's payments never to be learned.
- *Notaries changed in another window* at the same moment could be undone: there was no lock for them.

**A second look** at the mending found nothing as bad, and eight more points. One was made by the mending: an anchor for a later block, named on the new
machine, was kept in place of the one in the copy, as if a greater height were a better one. A thief may have named it. Now two that differ stop, as at
first. Two more mattered: of several look-alikes with a name only the first was shown; and the record of a shared account, which the user is told to carry
on a stick, was believed as it came. Now a payment in it teaches only if it bears the account's signatures.

**What stays open**: O85, an old copy in the place of the new one.

## Stage 48: a copy that nobody makes protects nobody

`check` says now when no copy was ever made of what the user told the wallet, or when that changed since the last one. For this `keep-copy` leaves a note in
the wallet's folder: the date, and a hash of what was told. Payments do not count as a change, since then the reminder would always be there, and nobody
would read it. It says `good` for "a copy was made, and nothing changed since", and says as well that it did not look whether the file still exists: it
lies on another disk, or should.

**The last look** found one more fault, and it was made by the mending before it. Whether a record is a shared account's was seen by its path, and with a
slash at the end of `HASHCHAIN_HOME` the two spellings were not the same: all of C564 was back. The account says now itself what it is. The plan of stage 39
had the same lesson: decide such a question in one place, and never by comparing two spellings.
