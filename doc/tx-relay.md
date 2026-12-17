# Transaction relay limits

Whippet has 6 second blocks. A full 1 MB block of ordinary spends holds about 5,200 transactions, so a node has to move about 870 transactions a second to keep blocks full. Dogecoin's relay limits were set for one minute blocks. They let a node announce 35 transactions to a peer every 5 seconds. That is 7 a second to a peer that connected to us and about 17 a second to a peer we connected to. On a three node test with the old limits, 26,100 transactions fed in at 870 a second produced blocks of about 70 transactions.

## What changed

| Setting | Old | New | Option |
|---|---|---|---|
| Average seconds between announcements to a peer that connected to us (peers we connected to get half) | 5 | 1 | `-invinterval` |
| Most transactions announced to a peer at once | 35 | 1000 | `-invmax` |
| Most announced transactions remembered per peer before more are ignored | 5000 | 20000 | `-txannounce` |

With the new values a node can announce up to 1,000 transactions a second to any peer. The last option matters because a node ignores announcements past the cap. The old cap of 5,000 would be reached in about 5 seconds at the new rate.

This is a policy change. It needs no fork. Nodes can upgrade one at a time. Each node chooses how fast it announces, so a transaction only travels at the new speed across links where both ends have upgraded.

## What it costs

- Bandwidth. A node relaying at 870 transactions a second receives and sends roughly 250 to 400 KB a second on a busy link. Operators with a small link can lower `-invmax`.
- Privacy. The delay between announcements hides which node a transaction came from. A shorter delay hides less. Whippet is a non-commercial experiment, so we accept this for now.
- Flooding. A peer can now ask a node to hold more announcements. The limit stays per peer, so the worst case grows with the number of connections. Check memory before raising `-txannounce` further.

## How it was measured

Three regtest nodes in a line on one machine, with the mempool self-check off, as it is on a real network. We fed 26,100 signed spends into one end at 870 a second for 30 seconds and mined a block every 6 seconds at the other end.

| Direction of the link | Old defaults | `-invmax=200 -invinterval=1` | New defaults |
|---|---|---|---|
| Faster (we connected to the peer) | 70 per block | 5,200 per block | 5,200 per block |
| Slower (the peer connected to us) | not measured | about 800 per block | 4,300 to 5,200 per block |

Blocks reached the far end in a median of half a second. Nothing here measures real network delay or many peers per node.
