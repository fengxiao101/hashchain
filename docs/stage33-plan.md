# Stage 33: living with notaries

Stage 32 made blocks final. Three things were missing for people who use it for longer than a day.

| Gap | What is built |
|---|---|
| O69: to put a new notary in the place of an old one, the user says `--notary none` and names the new ones. What the old ones had settled is forgotten, and until the new ones have made a block final, work decides on all of it. That moment can be waited for. | The last final block becomes the anchor (stage 30) of whoever ends with a set of notaries |
| Nobody sees that a notary is away until too many are, and nothing becomes final any more. | `notaries`: who voted last, and when; how many more may fail |
| `--wait` ends at a number of blocks. Whoever hands over goods wants to know when a payment is *final*. | `--final` beside `--wait` |

The second review of stage 32 came in while this was built, so its findings are here as well.

Attacks to play: a rival shown in just the moment between two sets of notaries; the same against a
node; a liar that keeps back votes, so that a notary looks away who is not; `--final` when nobody signs.

## How it went

- **A second reviewer, on the corrected rule: no way to two final histories, and seven faults around
  it.** Three were high. The worst (C461) had honest notaries stuck for good with nobody false, the very thing for
  which I had changed the rule. My play had one ear for all of them; with one for each it is seen at once. Three of
  the seven had this one cause, and one small change ended all three: votes that prove something
  together are taken together.
- **Real programs, once more,** with the published rule: a rival with 2.4 times the work, a payment
  made `--final`. A new node with the notaries kept it, one without lost it.
- **A planted mistake that no test noticed led to a real one.** With an anchor above the last final block the wallet
  refused the right chain (C460).
- **What went wrong on my side:** a test that "hung" for a quarter of an hour. The computer had gone to sleep.
- **Planted mistakes:** 38. Two are second guards behind others, all the rest are noticed.
