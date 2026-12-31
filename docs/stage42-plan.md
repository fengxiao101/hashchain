# Stage 42: is this the program that was published?

Every protection here is worth as much as the copy of the program that a user runs. Whoever takes over the account from which it is
downloaded, or stands between, can give out a wallet that shows the right words and sends the key away. Nothing here would notice.

**What it takes.** The publisher signs each release with a key of the kind that this project is about (SLH-DSA, only hashes), kept away
from the machine and the account that publish. Users know the publisher's key from the first time on; a later copy that this key did
not sign is refused.

**Decisions**

1. *Who judges.* A copy cannot vouch for itself: a false one says "genuine" too. So the release that a user already has judges the new one
   (`release-check ARCHIVE`), and it runs nothing of what is in there. Whoever has none yet can use `openssl`, `tar` and `shasum` alone. The
   files are therefore of the kinds that those read: `RELEASE` (a list as `shasum -c` takes it) and `RELEASE.sig`.
2. *What is good is taken, and what is bad is not looked for.* Python loads what lies beside a program, git runs what the settings in a folder name,
   and an archive writes where it likes. So nothing is unpacked. What was signed is read out of the archive or folder, compared, and written to a new
   folder; only that one is used. (The first version looked for files that were too many. See below.)
3. *Old releases are genuine too.* Each has a number, and the wallet remembers the highest it has checked. A lower one is refused (somebody
   may want the old fault back), and so is another release with the same number.
4. *The folder does not say whose it is.* Users know the publisher's key as one line, from elsewhere. Without it nothing is checked.
5. *A key for this alone.* The text that is signed cannot be a payment or a vote (it begins otherwise), so nothing breaks if a key is used
   for both. But a key that holds coin is used often, and this one a few times a year.

**What it does not do.** It says who published, not that the program is right. It says nothing about Python, OpenSSL or the machine. If the
publisher's key is stolen, false releases pass until users hear of it by another way. And until the owner of this project makes a key and
signs, there is nothing to check: that is theirs to do.

## What the review found

The first version was signed off by its own tests at the first try. An independent reviewer (an AI, not a human expert) then found that
`release-check` held, and that nearly everything around it did not:

- **The commands for a first copy could be fooled in two ways.** The key was in the folder as `RELEASE.pub`, to be compared by eye: `openssl`
  skips what stands around a key, so the file could show the genuine line and hold a thief's. And the third command listed the files that were
  too many: a file name can move the cursor and wipe the list away. Now the key is what the user pastes and no key is in the folder; and nothing is
  listed: the files that were signed are copied to a new folder, and what is besides stays behind. *Take what is known to be good, and do not
  look for what is bad.*
- **`.git` was passed over with a remark.** Its settings can name programs that git runs at the first `git status`. Now that is not called genuine
  unless the user says that they made it.
- **The refusal showed the thief's address and how to accept it.** A hurried person pastes what is on the screen. It is not shown any more.
- **An older release passed as the first one checked**, though a newer one was running. The running copy's own number counts now.
- **The publisher could sign files that git ignores**, which is where keys are; and one number twice. Now names that belong to keys are
  refused, and the key remembers its last number.

**The second look** found that the new design had faults of its own, as grave as the old:

- The lines for a first copy used a folder with a known name beside the download. An archive can unpack a false one there, and a link in place
  of the download made them end in it with every word right. Now the new folder has a name by chance, in the user's own home, and the lines stop at
  the first thing that fails, and say where the genuine copy is.
- To learn which files are committed, `release-sign` ran `git` in a folder that came from the machine that is online, with that folder's settings: a
  way to run a program where the key is. Now it runs nothing but OpenSSL, and refuses a `.git`. What it signs is what `git archive` wrote out.
- git looks for its settings upwards too, so a `.git` above the folder counts like one in it.

**The third look**, by another reviewer, went around the program instead of through it:

- The guide said to unpack the archive on the machine with the key. It could hold a `json.py` or a whole false `hashchain/` beside the folder that was
  meant, and the next command ran it, with the key at hand.
- An archive unpacked beside the old copy could write over it, and a false judge says GENUINE.
- git takes a folder above for its own by more signs than a `.git`, so looking for that was no answer.
- The number in a `RELEASE` that came with the archive was believed, and could use up all numbers.

All of them have one cause: things from elsewhere were laid out on the disk first, and judged then. Now neither command unpacks anything. With that, the
rules about `.git`, links, files too many and what Finder leaves are gone, and the code is shorter.

**The fourth look** got nothing unsigned past either command. It found that a tiny archive could take all the memory, since Python unfolds some
kinds without a limit; and that one file can be a tar and a zip at once, so that the publisher looks at one and signs the other. Both are closed.

What stays: the key signs what is carried to it. If the machine on which the program is written is a thief's, the signature is on the thief's work.
