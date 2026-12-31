# Stage 45: money with a deadline, in the storm

**Why.** The storm of stage 44 found what no review had, but only plain payments were made in it. Where a moment matters most it had not been: a
secret that is shown too late, a thief who asks for what is in a vault while the guard's machine is off.

**What is built.** More people in `bench/storm.py`, whose machines lose power, whose disks are full and whose clocks jump like everybody's:

- *Buyers and sellers.* A buyer locks coin behind the hash of a secret. The seller claims it, or in one case of four never tries, and then the buyer
  takes it back. Each repeats the same command until the wallet says how it ended, as somebody does whose machine went off in the middle.
- *Owners, thieves and guards.* The owner puts coin in a vault. The thief has a copy of the everyday key and asks for it. A guard watches, is started
  again whenever it ends, and sends the rescue key when it calls out.

**What must hold.** No order to lock, or to fill a vault, is carried out twice. Nobody loses coin whose secret was shown while there was time. Every
theft from a vault is shown with its story, to be looked at by hand: a guard that is off for the whole waiting time cannot help.

## What it found

**A claim could end because of a word** (C553). In the counts, more than a hundred commands had ended without saying anything. Their own output lay on
the full disk. For most that is only a nuisance. But a claim says that it goes on, "because the secret is out", and if that could not be written it
ended there, and whoever had locked the coin only had to wait. It was so since the first claims. Now no command ends for what it cannot say, and one
that did its work and could not say all of it ends with 120.

**What the first storms of this kind did not show.** They reported no problem, and not one claim had been made in them: the sellers had too little time
for such weather. A quiet result means something only if what could go wrong was really tried. The counts at the end now show how often each thing
happened.

**What it does not show.** The storm lasts minutes, with two of each. Swaps across two networks are not in it.
