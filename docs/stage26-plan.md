# Stage 26: your own node proves that it is the one

## Where things stood

| Strong | Weak |
|---|---|
| Rules judged alike by two programs that share no line | Who has most of the mining decides (O1): inherent |
| Payments, blocks and balances prove themselves | "Your own node" was whoever answered at its address (O6) |
| The safe work is the one you get (stage 25) | What nodes must hold still grows, in memory (O59) |

## The gap

The wallet decides by one thing whom it believes: `--trust-node`. If that node is on
another machine, the belief went to whoever is on the line. Five findings of earlier
reviews ended in "unless somebody is on the line". It is one hole, so it gets one patch.

## The patch

The two share 32 random bytes in a file. With each question the wallet sends a number
drawn for it. The node answers with HMAC-SHA256 over that number, the method, the path,
what was sent, the status and the answer. The wallet checks it in the one function that
every question goes through, so no command can forget to.

- **What decides whether a proof is needed is the wallet's own note, never the answer.**
  Otherwise leaving the proof out would be the way in.
- An answer that does not prove itself counts as no answer, errors included.
- A note of the secrets that cannot be read ends the command. "None" would mean "believe".
- A file that others can read is refused, by the node and by the wallet.
- Nothing is hand-made: HMAC and SHA-256 are Python's own. No curve and no key exchange,
  in keeping with the rest: that is why the file has to be carried once.

## What it does not do

It hides nothing: who listens learns which addresses are asked about. It does not keep
the line open. It is for a node and its owner, not between strangers.

## Checked

Somebody on the line in 1,500 tries: older answers, answers to other questions, one bit
turned, status changed, proof left out, cut short; and questions changed on their way.
The wallet got what its node had said, or nothing. Thirteen mistakes planted in the code
are all noticed; two were not at first, because no test had changed the question.
