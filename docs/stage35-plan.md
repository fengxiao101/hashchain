# Stage 35: notaries ask each other

A third reviewer (an AI model, not a human expert) read only the fixes of the second round. It found no way to
two final histories, and nine faults, two of them high (C471 to C479 in `gaps.md`).

Three had one root. A notary that starts must find out what its own key signed, in case all it has is an old
copy. It asked *its node*, which looked whether *a neighbour* knew the same. A neighbour may know it from this
very node, or be a stranger who copies what it shows. And a node that nobody named had no neighbours to count.

**Who can answer for what a key signed? Only those who counted it: the other notaries.** So:

| Part | What it does |
|---|---|
| A question | Signed, with a number drawn by lot for this start |
| An answer | Signed by another notary, to this number, with the highest vote it knows of the one who asks |
| When it signs | As many have answered as are needed for anything to become final. With fewer present, nothing is lost by waiting. If its record was put back or copied: all of them (found by the fourth review) |
| On the way | Nodes pass questions and answers on as they do votes, and bring each other to the same, whoever named whom |
| One key in two places | The later start wins, and the earlier one falls silent and says why |

A notary starts to sign after 5 to 10 seconds (before: 20 and more). `--alone` is needed no more; it is left for
whoever wants to sign without asking.

## What this taught

- **A liveness fault costs as much as a safety fault.** Both high ones were honest people who harmed nobody and
  got stuck, or talked without end.
- "Has the same as I" is no evidence of anything if it may come from me.
- Whatever counts as news must be kept. If it is thrown out, it is news again.
- The fix that asked the right people replaced three rules, a time limit and an option.

## The fourth review

It read the questions and answers only, and found six faults (C482 to C487), none high. The first is the one to
remember. I had asked "how many others must answer?" and taken the number that makes blocks final. But a vote that
made *nothing* final may be known to one other only. So a restored notary needs all of them, and an ordinary restart
must not, or one absence would stop everybody. That is only possible if the program can tell the two apart. It can:
the system stamps a file that is put back with a new time of change.

My own first draft of that fix had a hole as well: waiting wrote to the same file, and the next start took it for
untouched. The doubt is now written down until it is settled.
