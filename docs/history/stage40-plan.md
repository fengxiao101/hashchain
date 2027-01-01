# Stage 40: a network is said once

A network is its name and five settings, and all of them go into every signature. Until now each command had to be told all of it (O74). A name or a
number left out is no error: it is another network, quietly without the anchor, the notaries and the own nodes that were named for the right one.
C518 began with such a slip.

## What is built

- `--network NAME [settings] network-use` keeps it in `.hashchain/networks.json`. After that the name alone is enough, or nothing.
- **What is typed and what is kept must agree.** If they do not, the command does nothing. To let the typed one win would be the old slip again, and to
  let the kept one win would do what nobody asked for.
- A command that goes by what is kept says which network that is (on the error stream, so scripts read the same as before).
- With networks kept, a name that is not among them is pointed out. It is no error: the first command on a new network has such a name.
- It shows the number of the network, a quarter of what goes into every signature (somebody who makes up both names could find two with the same number, so compare the name too), for friends to compare.
- The other network of a swap (`--their-network`) is filled in from the same place.
- `rules` is kept too. When a later release changes what goes for whoever says nothing, a kept network stays what it was.

## What was thought through

- **The file is damaged, or a later release wrote it.** Every command that needs a network stops, also one that names it. With "there are none" the
  same command would speak of another network. Commands without a network (`wallet-new`, `backup`) go on.
- **Several networks on one machine.** One is used, and the others go by their names.
- **Forgetting** one touches no coin, key, anchor, notary or own node. They are kept under the network's number and are there again when it is named.
- **Someone else writes that file.** Whoever can do that can write the anchor and the own nodes as well. The folder is the user's alone: each command closes it to others, and says so if they could write there before.

## What a reviewer found (stages 40 and 41)

Sixteen things, none by which a stranger alone takes coin. Those that taught most:

- **The rule was made where the user types, and one network came in by another door.** The note in a swap draft names the other network with its settings, and those were
  never compared with what is kept. With the right name and easier work it would be a chain that whoever changed the note made alone (C526; the hole is older than this
  stage). Now such a note must agree with what is kept, and if this wallet did not write the draft, that network must be kept first.
- **After `network-forget` there was the default again**, without a word, although others were kept. Now it is "which network?".
- **`check` said "good" more than it knew.** It read the record of payments as JSON where the wallet has a checksum; it took a first line for a key; it had another
  limit for old blocks than the wallet. It now runs the wallet's own code where there is any. A second rule for the same question is a second answer.
- **Advice is part of the program.** "Move it out" would have left behind the record of what the key has paid. Each piece of advice was read once more as if by somebody
  who does exactly that and nothing else.

**The second look** found that two of the mendings had made new faults (C531, C532), and that `check` had become too strict: it called folders bad that are ordinary on Linux.
A check that always complains is read no more than one that never does. Where a file that says whom to believe is damaged, everything stops, with one exception:
`vault-rescue --force`, which can pay nobody but its own key. Safety that locks its owner out while the thief works is none.
