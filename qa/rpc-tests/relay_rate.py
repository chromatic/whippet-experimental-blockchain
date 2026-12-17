#!/usr/bin/env python3
# Copyright (c) 2026 The Whippet Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

#
# Whippet has 6 second blocks, so a block can hold more than a node would announce
# to a peer in a minute under the old relay limits (35 transactions every 5 seconds,
# 17 per second at best). This test sends transactions through two ordinary links,
# one in each direction, and checks that all of them arrive in time to be mined.
#

import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import *

TX_COUNT = 1500
# The old limits needed about 90 seconds per link for this many. The new ones need a few.
RELAY_TIMEOUT = 30


class RelayRateTest(BitcoinTestFramework):

    def __init__(self):
        super().__init__()
        self.num_nodes = 3
        self.setup_clean_chain = False

    def setup_network(self):
        args = ["-checkmempool=0"]
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir, [args] * self.num_nodes)
        # node 0 opens its link to node 1, so node 0 sends the faster way. node 2 opens its link
        # to node 1, so node 1 sends to it the slower way, the one that was limited to 7 a second.
        connect_nodes(self.nodes[0], 1)
        connect_nodes(self.nodes[2], 1)
        self.is_network_split = False

    def spendable_outputs(self, node):
        for _ in range(TX_COUNT // 100):
            node.sendmany("", {node.getnewaddress(): 0.5 for _ in range(100)})
        node.generate(1)
        self.sync_all()
        return [u for u in node.listunspent(1) if u["amount"] == Decimal("0.5")]

    def run_test(self):
        node = self.nodes[0]
        coins = self.spendable_outputs(node)
        assert_greater_than_or_equal(len(coins), TX_COUNT)
        dest = node.getnewaddress()
        raw = []
        for coin in coins[:TX_COUNT]:
            tx = node.createrawtransaction([{"txid": coin["txid"], "vout": coin["vout"]}], {dest: Decimal("0.4")})
            signed = node.signrawtransaction(tx)
            assert signed["complete"]
            raw.append(signed["hex"])

        started = time.time()
        for tx in raw:
            node.sendrawtransaction(tx)
        sync_mempools(self.nodes, timeout=RELAY_TIMEOUT)
        took = time.time() - started
        print("%d transactions reached both peers in %.1f seconds" % (TX_COUNT, took))
        for n in self.nodes:
            assert_equal(len(n.getrawmempool()), TX_COUNT)

        # The far peer can mine all of them, as a miner on the end of a line would.
        block = self.nodes[2].generate(1)[0]
        assert_equal(len(self.nodes[2].getblock(block)["tx"]), TX_COUNT + 1)
        sync_blocks(self.nodes)


if __name__ == '__main__':
    RelayRateTest().main()
