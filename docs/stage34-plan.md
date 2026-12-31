# Stage 34: a second program for the votes

What makes a block valid is written down to the byte (`spec.md`), and `checker/` was made from that
text by somebody (an AI model) who had not seen the program. The two judge the same random blocks. The
votes of notaries decide which history counts, and there was neither a text nor a second opinion.

| Part | What it is |
|---|---|
| `spec.md`, section 11 | What a vote is, when it counts, and what votes mean together |
| `checker/notaries.py` | Made from that text alone. It looks at all votes at once, keeps nothing and forgets nothing |
| The comparison | Random votes, true, false and forged, in any order and in parts, come to nodes that keep few of them. In the end they must say the same as the second program |

    python3 -m checker.notaries mychain/notary.dat --name NETWORK --notary ADDRESS1 ADDRESS2 ... --needed 3

## How it went

- **It found a fault in the fix that I had made hours before** (C468), in one of 10,000 worlds. Two reviews, 60
  tests and 38 planted mistakes had passed it.
- **At first the comparison was weaker than I said.** I had written that it would have found the worst fault of
  stage 32 (C461). Put back in, that fault was *not* noticed: no notary in my worlds had said enough to fill a
  node. Now they have, it is, and C468 came out of the same change.
- The author found nothing wrong in the text, and eleven places where it left something open. They are
  settled there now.
- 20,000 worlds since then: no difference.
