# Stage 22: say it when history changes, and be safe without being asked

## Where this stands after stage 21

Strong: signatures (hashes only, checked against NIST's vectors and by a second
verifier), what a wallet believes, what survives a power cut, junk from
strangers. Weak: the work behind the chain is small, so whoever brings more can
rewrite it. Stage 21 made that dearer. It did not make it visible.

## New gaps

1. **A double payment succeeds in silence.** If a rival chain undoes blocks,
   the payments in them wait again, or are gone if another payment with the
   same number was mined instead. The node knows both, and tells nobody. A
   shop finds out when it counts. *Say it: how deep, and which payments were
   replaced; in the terminal and in `/status`, for a day.*
2. **The safe setting has to be asked for.** `--memory 2` is right for every
   network that others can reach and is off by default. *A node that listens
   beyond this machine, or mines with neighbours there, on a network without
   it says so at the start.* Whether it becomes the default is decided after
   the review of stage 21: it changes what every command without `--memory`
   means, and Apple's own Python cannot do it.

3. **The program is its own only judge.** What makes a block valid was written
   nowhere but in the code, so a slip in the rules could only be found by reading
   them. *Write them down (`spec.md`). Have a checker made from that text alone,
   by somebody who has not seen the program (`checker/`). Let both judge the same
   random blocks, and plant mistakes to see that a difference is noticed.*

## Not done, and why

- Making `--memory` the default. Its review found eight faults, two of them
  high, all on the day it was made. It is to be used for a while first.

- Refusing to undo more than so many blocks ("finality" by counting). Two parts
  of a network that were cut off from each other for an hour would then stay
  apart for ever, each sure of itself, and whoever starts anew could be led to
  either. A warning leaves the choice to a person.

## Done means

An attack that undoes seven blocks and pays the same coin elsewhere is played
between two nodes, and the shop's node names the payment. An ordinary race of
one block says nothing. The same payments mined again in the new blocks are not
called replaced. The warning cannot be used to hide a worse one.

## What came of it

- Whoever wrote the checker found, from the text alone, what twenty-four reviews
  of the code had not: with `--spacing 1` the difficulty could never rise (C369).
  To have to say why a rule is right is another way of testing it.
- The same reader asked why accounts burn nothing when all other entries do. It
  is a real hole, and an open one (O59).
- At first the random blocks were made of payments that the *program* took. So a
  program that wrongly refuses would have hidden its own fault: of thirty
  mistakes planted, five went by. Now both judge every payment, and all that can
  change anything are found, most in the first world.
- The two judges agreed on every block that was not dated by a flipped bit (the
  only difference of all, and one of the test's own making).
