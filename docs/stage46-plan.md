# Stage 46: a swap across two networks, in the storm

**Why.** In a swap two people who do not trust each other each lock coin on a network of their own, behind the same secret. Whoever claims shows the
secret, and the other takes theirs with it. It is the longest thing that the wallet does, with two deadlines on two chains, and one party can lose
all of it by being too late once. The tests play each step and each cheat in calm weather. In the storm of stages 44 and 45 it was missing.

**What is built**, in `bench/storm.py`:

- *A second network*, with nodes, notaries, miners and weather of its own. The first one's people stay where they are.
- *Askers and answerers.* The asker knows the secret and locks first. The answerer uses `swap-respond`, `find-secret --wait`, `claim` and `refund`, as
  the guide says, and is not told anything by the test that the program does not tell them. Both have one key and one record of payments for the two
  networks.
- *Askers who cheat.* One in four never claims. One in four waits until the last blocks in which a claim is still taken, so that as little time as
  possible is left to the answerer. All of them ask for their own coin back in the end, also after they took the other's.

**What must hold.** Both have what they wanted, or both have their own again. Nothing is locked twice for one order. Everything else is somebody's
loss, and is shown with its story, to be looked at by hand: a machine that is off for the whole of the time cannot claim.

## What it found

**In the program, nothing.** The last storm of this stage lasted 14 minutes. 16 swaps were begun: in 6 both had what they wanted (in 3 of them the
asker had waited for the last moment), in 6 both had their own again, 4 were not answered, and nobody lost. 182 payments of which the wallet had said
that they were sent were there once each, 22 vaults were asked for by a thief and rescued, and nothing final was undone.

**In the test itself, two faults**, and both had made its earlier results worth less:

- *A node that seemed to be stuck.* It stood 200 blocks behind the others, minutes after the storm. A restart cured it, so it looked like a serious
  weakness. It was not: the storm puts a clock wrong, and right again, by a signal, and if two came within a moment the older one could have the last
  word. The node went by a clock that was a day wrong, and said so. The first mending did not mend it either. It was tried in a program with one
  thread, and a node has many. Now a node that does not follow is asked what it has in mind, and that is printed.
- *A storm in which nothing worked.* Some eighteen things were wrong at any time, and lasted for minutes. Hardly a block became final before the end,
  and most swaps were never answered. That tests how a network stands still. Now each misfortune ends after 5 to 45 seconds, and some six are at work at
  a time, so everything has to begin again, over and over. That is the harder test.

**What it does not show.** One machine, minutes, blocks of 2 seconds, and people who repeat their command until it has worked. Somebody whose machine is
off until the deadline has passed can lose their side of a swap. The program says so, and cannot help it.
