# Stage 31: a longer endurance run

`bench/soak.py` runs real node programs, pays, trades, kills them at any moment, and compares. It had
not been changed since the balances went to the disk (stage 29). Now, while a node is down, what
it keeps about balances is cut short, lost, changed by a bit or put back as it was earlier. New nodes get an anchor
(stage 30). Any two nodes that hold the same block must name the same balances for it, at any
moment and not only at the end. Since stage 32 four notaries sign, and are killed as well; what is
final on one node must be so on all.

## How it went

- 45 minutes, 6 nodes, 1,341 blocks, 164 kills, 33 starts from nothing, 72 times harmed balances:
  no two nodes ever differed.
- It found what no test had: one own node that lagged behind stopped every payment (C458), and
  the first run with notaries left a node by itself for good (C457).
- 103 payments were refused in that run, more than half of them for the reason of C458.
