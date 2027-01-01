# Stage 44: the storm

**Why.** One test in some 1,600 failed once, and behind it was a node that could not be stopped (C537). Such faults come from things that happen
at the same moment, and nobody thinks of them beforehand. The endurance test kills nodes, but a killed program loses nothing that it wrote: the
system still puts that on the disk. A power cut is another matter, and so are a disk that is full, a clock that jumps, a laptop that sleeps, and a
network that falls in two.

**What is built.** `bench/storm.py`: real nodes, notaries and wallets, on one machine, in bad weather.

- *Power cuts.* All that matters is written through `files.py`. A shadow is kept of what that has truly brought to the disk: the contents of a file
  since it was last written out, and the names in a folder since the folder was. At a cut the program is killed, and its folder put back to that. What
  was not written out yet is lost, kept, or half of each, by chance.
- *A full disk.* A limit of the system on the size of files, so that writes break off in the middle, as they really do.
- *Clocks* that jump, from seconds to a day, forward and back, while the program runs.
- *Sleep.* A program is frozen for a while, in the middle of whatever it does, and goes on.
- *The network.* Each way from one node to another goes through a relay that can refuse, hang, break off or be slow, one way only if it likes.

**What must hold.** No node ends by itself, and each ends when told. What is final on one node is so on all and stays so, also after a power cut at a
notary. Each order to pay is paid once at most, however often the wallet is cut off and asked again with the same words. When the weather clears, all
nodes agree within a minute or two without help, and the second implementation, which shares no code with the first, finds the same chain valid.

**What it does not show.** Disks that lie about having written, two machines with different systems, and more than a few nodes.

## What it found

- **A program ended because its log could not be written** (C546). On a full disk a node that had room for its blocks went down over a line of text.
- **A wait of seconds could last a day** (C547). Every wait was reckoned by the clock on the wall. A guard has to call
  out when it sees nothing, and with its clock put back in the middle of a wait it kept still for that day. No review had noticed. Now there are two clocks with two uses: *how long* goes by one that nobody can set, and only *the dates of
  blocks* are held against the one on the wall. A test reads the program and fails if they are mixed.
- **A line a second** in a notary's log (C548), which is how a disk gets full.

**What looked like a fault and was none.** In a storm hardly anything becomes final. With three of four notaries needed, two of them asleep or
cut off are enough for that, and here nearly always two are. In a calm network each mishap alone (all notaries killed, all nodes killed, everything
without power at once, one clock wrong by a day) is over within 5 to 17 seconds.

**What the storm got wrong itself.** Several of its first complaints were its own: it gave files another identity after a power cut than a real one
does, and started a notary for the first time twice. Twice it said that a notary did not end when told. The first time that led to the clocks
(C547), a real fault, but not the reason: whatever a shell starts in the background with `&` does not hear Ctrl-C, by an old custom of Unix, and nor
does what that starts. The other two signals ended it. Whatever makes bad weather has to be looked at as closely as what stands in it.

**What a second look found in the mending.** A log that cannot be written ended nothing any more, but one that was *closed* at the start did, and
at once (C551). It had not done so before. The clocks held: a reviewer let the new one begin at zero, where any mix-up would show, and found none.
