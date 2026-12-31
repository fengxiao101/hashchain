# Stage 39: links that nobody on the way can read

## Why

Links between machines are plain HTTP (O6). Nobody on the way can forge a block or a payment, and since stage 26 not even an
answer of the user's own node. But everybody on the way can **read**: which addresses a wallet asks about, which payments
are sent from where, and a claim's secret before it is mined. And they can pick what to hold back, because they see what it is.

Two kinds of links are between people who know each other, and can agree on a secret beforehand: from a wallet to
its own node, and between the nodes of friends. Those can be closed. Links between strangers stay as they are.

## What was tried first

| Way | Verdict |
|---|---|
| Our own encryption from SHA-256 | No. Never write cryptography by hand; that rule has served well |
| `ssl` of Python | Not here. It comes with OpenSSL 3.0: no key exchange that withstands quantum computers, and no shared secrets before Python 3.13 |
| A tunnel (SSH, WireGuard) | Works today and stays the advice for whoever has one. WireGuard's own key exchange is an elliptic curve (it can take a shared secret besides); newer OpenSSH joins ML-KEM to one |
| **TLS 1.3 of the OpenSSL 3.6 that is used already** | **Yes.** Tried on 2026-12-29: both sides are proven by a shared secret, there are no certificates and no signatures, and the key exchange is X25519MLKEM768 |

So what does it rest on? **Who is there** rests on the shared secret and hashes alone, like everything else here. **That nobody reads
along** rests on that same secret, and also on ML-KEM, NIST's lattice standard, together with an elliptic curve: whoever records the line
today and steals the secret next year must still break both. This is the first place where something other than hashes is
used. It guards what is read, never what is owned: were it to fall, we would be where we are now.

## How

1. `hashchain/line.py`: OpenSSL's TLS through its library, as signatures are checked already (`library.py`). TLS 1.3 only,
   one cipher suite, one key exchange, nothing to negotiate, no resumption, no early data. It works on memory, so that sockets, time
   limits and places stay where they are, in `net.py`.
2. The key for the line is derived from the secret file under a name of its own, so that it is never the same key that proves answers.
3. A node takes both kinds on **one** port: the first byte of a TLS connection is 0x16, and no HTTP request begins so.
4. A wallet that knows a secret for a node **always** speaks so to it, and never falls back to plain. A fallback is what somebody on the way
   would bring about.
5. Friends' nodes: `--peer URL --peer-secret FILE`.

## What must be shown by a test that plays it

- Somebody on the way, who records all, finds neither addresses nor secrets in it.
- They change one byte, cut the line, answer in place of the node, say plain HTTP: the wallet stops each time, and never asks in plain.
- A wrong secret, a secret for another node, an old recording said again.
- Slow and half handshakes hold no place longer than slow requests do now, and a flood of handshakes costs a node no more than a flood of requests.
- 10,000 connections leave no memory behind: here pointers are handled, and a slip is a crash, not an error.
- Garbage at every point of the handshake: 100,000 random changes, and never a crash.
- A node without that library says so, and does not start with a line that it cannot close.

## What it will not do

- Hide that two machines talk, when, and how much.
- Keep somebody from cutting the line.
- Links between strangers.

## What came of it

- 3.5 ms for a connection, both ends together, handshake and all; 0.04 ms of the node's time for a greeting without the secret. After 6,000 connections no more
  memory was in use than after 1,500.
- **The crash that was feared came, in the first run of the tests.** A connection could outlive the object that holds the function
  which OpenSSL calls for the key. The node keeps those objects, so it could not have happened there yet. Each connection now holds what it needs.
- A client that asks for TLS alone would take a server with any certificate which passes over the secret. So certificates are refused, **and** it is
  asked afterwards whether the secret was used. Played with OpenSSL's own server.
- If no line comes about, a wallet knows that nothing was said. For a claim that matters: its secret is not out.

## What a reviewer found

Not a way through the lines, but eight faults around them (C517 to C524), three of which ended in plain questions to somebody who does share a secret,
without a word. All three had one root: whether a node has a secret was decided by comparing two spellings, and "no" looked like any other answer. It is now decided in one
place, by the name in one spelling, or because that node has shown its secret at the address that was reached. And where a line cannot be had, nothing is asked.

The fallback that this plan forbade in its fourth point had been built all the same, for machines that cannot close a line, and was called an exception. An exception
that says nothing is a hole. Now the user has to ask for it.

## What a second look at the mending found

Two of the eight were mended badly. To know a friend by its address, names were looked up, and whoever answers for a name could then make anybody
pass for the friend. That was the reviewer's own suggestion, and I took it without asking who answers. **A lookup proves nothing; only the secret does.** And a node knew itself
by a number in one of its answers, while each question goes by a line of its own. Now each line is checked, by the 32 random bytes of its greeting.
