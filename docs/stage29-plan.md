# Stage 29: balances on disk

## The gap

O59: every balance is held in memory, for ever. Stages 23 and 24 made that dear and small, and
it still only grows. O20, in part: a start works out every balance again from the first block.

## The idea

**The blocks stay the only truth. What is on the disk about balances is a copy that may be
lost at any moment, and is never believed.**

The state is a tree in which each part is named by its hash, and nothing in it is ever changed
in place. So a part can be written to a file and forgotten, as long as its hash is kept: read
again, it is hashed again, and is what it was or is refused. The hash at the top is in the
header of a block. This needs no database, and no trust in the file.

## What to build

1. **The shelf** (`shelf.py`). Parts of the tree go to the end of a file; what is in memory is
   the top of the tree (eight levels), what the last blocks changed, and a cache of fixed size.
2. **Checkpoints.** Now and then, and when the node stops: everything written is made sure of,
   and then one small file says which tops belong to which blocks. It appears in one step.
3. **A quick start.** Blocks before the checkpoint that carry this node's own seal are not worked
   through again. Every other check stays. Not with `--full-check`, and not the first time after
   the rules in the program changed: then all is worked out anew.
4. **Tidying.** Most of an append-only file is soon out of date. What is still in use is carried
   over to a new file a little at a time, a 256th of the tree at each step, so that no block
   waits long; then the old file goes, but not before a checkpoint without it is on the disk.

## What must not happen, and what is to be shown

| Trouble | What should happen |
|---|---|
| Power cut, at any byte of any write | The next start has the right balances |
| A flipped bit in any of the files | Never a wrong balance: noticed, and worked out again from the blocks |
| Files missing, old, swapped, or of another network | The same |
| Disk full | The node goes on in memory, and says so |
| A reorganisation deeper than the checkpoint | The same balances as a node that never stopped |
| The block file was cut short, so that the checkpoint is ahead of it | Worked out again |
| Somebody reads while the files are being tidied | Right, or an error; never something wrong |

## Not in this stage

The index of blocks stays in memory (0.1 KB each, 0.3 GB a year).

## How it went

- **Built as planned.** With a million accounts a node held 74 MB instead of 158 MB. The price: a
  block that changes 500 balances takes 121 ms instead of 27 ms, and there are 131 MB of files.
  With 300,000 accounts there is no gain yet, since the cache holds nearly all of them. A start with
  6,000 empty blocks takes 570 ms instead of 1,380 ms.
- **No wrong balance was ever read back**, in the power cuts at every write, the damage, the forged
  checkpoints and the 95 random lives of a node that I ran, nor in 23,446 flipped bits by a reviewer.
- **But "never wrong" is not "always there".** The reviewer found two ways for a node to stand still
  for good (C427, C428). Both had one cause: the message "that is too old, it was let go" was
  believed. It was true of old snapshots, and in any other place it was damage. My own tests had
  asked whether a damaged file is ever *believed*, and not whether the node still *goes on* after it.
- **One finding came from an update, not from an attack** (C429): the first start under a new rule was
  right and the second was not. What a node decides at one start must hold at the next one.
- **Planted mistakes:** 33. Those that no test noticed got a test, or turned out to be lines that did
  nothing, and were removed (two).
- **Not tried:** a real power cut, on a real disk. The tests cut the writes in the program.
- **New in the open list:** after damage all balances are worked out again, and until then the node
  answers nobody (O67).
