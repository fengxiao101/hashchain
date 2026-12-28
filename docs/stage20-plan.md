# Stage 20: joining in hours, not weeks

## Where it stands after stage 19

**Strong:** nodes bear slow and breaking lines, and old signatures need no
room. **Weak:** a new node asked for one block at a time, started a program
for each signature, and waited for the disk after each block. Measured with
`bench/join.py`, over a line with 0.1 s of delay:

| | Before | Now |
|---|---|---|
| Blocks without payments | 2.9 a second: 12 days for a year of blocks | 215 a second: 4 hours |
| Blocks with 5 payments | 2.3 a second | 28 a second |
| Checking one signature | 12 ms | 0.25 ms |

A chain that takes weeks to join has few nodes that check it, and those that
do not check must trust.

## What was built

1. **Many blocks in one answer** (`/blocks`, `relay.Ahead`): up to 1.5 MB,
   as much as the line carries, and one by one with an older release.
2. **OpenSSL as a library** to check signatures (`library.py`). It is the same
   OpenSSL, and no cryptography is written here. Only its "good" counts, once
   it has shown that it can tell good from bad; for all else the program is
   asked as before. Signing, which needs the secret key, stays in a program.
3. **Blocks far behind the tip reach the disk together**, 1 MB at a time.
   What a power cut takes of those is fetched again.

## How it could go wrong, each a test

| Danger | Must be |
|---|---|
| The library lies, breaks, is another version or is missing | No verdict changes; it costs time. |
| It says yes where NIST says no | Never: all of NIST's cases, and random changes against the program. |
| A neighbour bends the answer with many blocks | A true chain, and the next neighbour gives the rest (`test_liars.py`, 14 kinds). |
| A stranger asks for much | At most 256 names and 1.5 MB, as with one large block. |
| The line breaks each time | Smaller answers, then one by one. |
| A power cut in the middle of a batch | The node starts, and has all that was made sure of. |

## What is not proved

The library was only tried on this Mac. On another system it is looked for
beside the program and used only if it is the same version; if not, all is as
before. A fault in OpenSSL that crashes on some signature would now end the
node, where it used to end one check. (Lengths are checked first, and there is
nothing in such a signature to be parsed.)

## The review before release

Nothing was found in how signatures are checked (202,000 checks, no wrong
verdict, no memory lost). Four faults were found in the batches of blocks
(C351 to C354), the worst of them quiet: a node on a full disk said that all
was well. **"It did not fail" is not "it worked": nothing had been done.**
