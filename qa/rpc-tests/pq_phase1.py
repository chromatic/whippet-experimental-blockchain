#!/usr/bin/env python3
# Copyright (c) 2026 The Whippet Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""PQ Phase 1 end-to-end QA test: Ed Tubbs's commitments and carriers.

Two regtest nodes that enforce standardness (-acceptnonstdtxn=0, which regtest
does not do by default), so a transaction that relays here is one that policy
accepts. Node 0 builds, sends, and mines. Node 1 only receives by relay.

Carrier version 2: the redeem script of each carrier holds the sender's key
(the key that signs input 0 of TX_C), so only the sender can reveal it.

  - Dilithium2 (FIPS 204 ML-DSA-44): sign the base transaction, build TX_C
    with three carriers, mine it, reveal through TX_R (createpqreveal, then
    signpqreveal), mine it, decode the key and signature back, and verify them
    against the commitment on chain. A node that does not hold the sender's key
    cannot sign the reveal, and the unsigned reveal does not pass script checks.
  - Falcon-512: the node has no Falcon library, so the key and signature are
    synthetic bytes. One part (400-byte signature) and two parts (657 bytes)
    must round trip, and the Falcon crypto RPCs must refuse.
  - The reveal fee: the default (miner rate) reveal is mined. One that pays
    only the relay rate relays but is left in the mempool by the miner.
"""

from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    assert_raises_jsonrpc,
    connect_nodes_bi,
    start_nodes,
    sync_blocks,
    sync_mempools,
)

BASE_FEE = Decimal("0.1")  # for TX_C; far above the minimum for a few hundred bytes
CARRIER = Decimal("1")
TAGS = {"falcon512": "464c4331", "dilithium2": "44494c32"}  # "FLC1", "DIL2"


def pattern(n, seed):
    """n bytes that change across 256 and 520 byte boundaries, as hex."""
    return bytes((seed + i * 7 + i // 256) & 0xFF for i in range(n)).hex()


class PQPhase1Test(BitcoinTestFramework):
    def __init__(self):
        super().__init__()
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.used = set()

    def setup_network(self):
        # -blockprioritysize=0 keeps the miner from taking one transaction a block for free. It adds the
        # highest priority transaction before it checks the fee, so a reveal that pays too little can get in
        # when it happens to rank first. Version 2 reveals carry an ECDSA signature, whose length varies,
        # and that is enough to change the order.
        self.nodes = start_nodes(self.num_nodes, self.options.tmpdir,
                                 [["-acceptnonstdtxn=0", "-debug", "-blockprioritysize=0"]] * self.num_nodes)
        connect_nodes_bi(self.nodes, 0, 1)
        self.is_network_split = False
        self.sync_all()

    # -- helpers -----------------------------------------------------------

    def mine(self, n=1):
        self.nodes[0].generate(n)
        sync_blocks(self.nodes)

    def make_p2pkh_funding(self, count):
        """Pay the wallet to fresh P2PKH addresses. Ed's rule: input 0 of TX_C must be a P2PKH spend with a
        compressed key. regtest coinbases pay to a bare public key, so they cannot be input 0."""
        node = self.nodes[0]
        for _ in range(count):
            node.sendtoaddress(node.getnewaddress(), 12)
        self.mine()

    def funding(self):
        """A matured, unused P2PKH UTXO with room for three 1 WHT carriers."""
        for utxo in self.nodes[0].listunspent():
            key = (utxo["txid"], utxo["vout"])
            if key not in self.used and utxo["amount"] >= 10 and utxo["scriptPubKey"].startswith("76a914"):
                self.used.add(key)
                return utxo
        raise AssertionError("no funding UTXO left")

    def make_base(self, utxo):
        """The base transaction TX_BASE: one input, one output back to the wallet."""
        node = self.nodes[0]
        return node.createrawtransaction(
            [{"txid": utxo["txid"], "vout": utxo["vout"]}],
            {node.getnewaddress(): utxo["amount"] - BASE_FEE})

    def send_carrier(self, scheme, pub, sig, utxo=None, base=None):
        """Build, sign, and send TX_C. Returns a dict describing it.

        Pass the base the PQ signature was made over, or leave it out when the signature is synthetic.
        make_base picks a fresh address each time, so a different base is a different message.
        """
        node = self.nodes[0]
        utxo = utxo or self.funding()
        base = base or self.make_base(utxo)
        msg = node.getpqsighash(base, 0, utxo["scriptPubKey"])
        # The key that signs input 0 goes into every carrier's redeem script.
        sender = node.validateaddress(utxo["address"])["pubkey"]
        built = node.createpqcarrier(base, scheme, pub, sig, CARRIER, sender)
        signed = node.signrawtransaction(built["hex"])
        assert signed["complete"]
        txid = node.sendrawtransaction(signed["hex"])
        return {"txid": txid, "hex": signed["hex"], "built": built, "base": base, "msg": msg, "utxo": utxo, "sender": sender}

    def commitment_on_chain(self, node, carrier):
        """The 32 bytes after the tag in TX_C's OP_RETURN, read back from the node."""
        decoded = node.getrawtransaction(carrier["txid"], 1)
        n = carrier["built"]["carrier_vouts"][0] - 1  # the commitment sits just before the carriers
        script = decoded["vout"][n]["scriptPubKey"]["hex"]
        assert script.startswith("6a24"), script
        return script[4:12], script[12:]

    def unsigned_reveal(self, carrier, scheme, pub, sig, **kwargs):
        node = self.nodes[0]
        args = [carrier["txid"], carrier["built"]["carrier_vouts"], scheme, pub, sig, node.getnewaddress(), carrier["sender"]]
        args += [kwargs["feeperkb"]] if "feeperkb" in kwargs else []
        return node.createpqreveal(*args)

    def reveal(self, carrier, scheme, pub, sig, **kwargs):
        """TX_R, signed by node 0's wallet, which holds the sender's key."""
        return self.nodes[0].signpqreveal(self.unsigned_reveal(carrier, scheme, pub, sig, **kwargs)["hex"])

    # -- the test ----------------------------------------------------------

    def run_test(self):
        self.mine(101)
        self.make_p2pkh_funding(8)

        self.test_dilithium()
        self.test_falcon(400, 1)
        self.test_falcon(657, 2)
        self.test_reveal_fee()
        self.test_refusals()

    def test_dilithium(self):
        node0, node1 = self.nodes
        print("Dilithium2: sign, carry, mine, reveal, mine, decode, verify")
        key = node0.generatepqkeypair("dilithium2")
        utxo = self.funding()
        base = self.make_base(utxo)
        msg = node0.getpqsighash(base, 0, utxo["scriptPubKey"])
        sig = node0.signpq("dilithium2", key["privkey"], msg)
        assert node0.verifypq("dilithium2", key["pubkey"], msg, sig)

        # A signature over some other base can never verify, so TX_C is refused before any coins are locked.
        sender = node0.validateaddress(utxo["address"])["pubkey"]
        assert_raises_jsonrpc(-8, "signature does not verify", node0.createpqcarrier,
                              self.make_base(utxo), "dilithium2", key["pubkey"], sig, CARRIER, sender)

        carrier = self.send_carrier("dilithium2", key["pubkey"], sig, utxo, base)
        assert_equal(carrier["msg"], msg)
        assert_equal(len(carrier["built"]["carrier_vouts"]), 3)
        sync_mempools(self.nodes)
        assert carrier["txid"] in node1.getrawmempool()  # relayed under -acceptnonstdtxn=0

        # The base transaction is recoverable from TX_C: drop the commitment and the carriers, and
        # add their value back to the first output. That is how a verifier gets the signed message.
        decoded = node0.decoderawtransaction(carrier["hex"])
        out0 = decoded["vout"][0]
        rebuilt = node0.createrawtransaction(
            [{"txid": utxo["txid"], "vout": utxo["vout"]}],
            {out0["scriptPubKey"]["addresses"][0]: out0["value"] + 3 * CARRIER})
        assert_equal(rebuilt, carrier["base"])

        self.mine()
        assert_greater_than(node1.getrawtransaction(carrier["txid"], 1)["confirmations"], 0)

        # Nobody but the sender can reveal. Node 1 relayed and mined TX_C and sees every carrier output, but its
        # wallet does not hold the sender's key, so it cannot sign. The unsigned reveal, with no signature
        # in it, fails script verification.
        unsigned = self.unsigned_reveal(carrier, "dilithium2", key["pubkey"], sig)
        assert_raises_jsonrpc(None, "Private key not available", node1.signpqreveal, unsigned["hex"])
        assert_raises_jsonrpc(None, "script-verify-flag", node1.sendrawtransaction, unsigned["hex"])

        revealed = self.reveal(carrier, "dilithium2", key["pubkey"], sig)
        txr = node0.sendrawtransaction(revealed)
        sync_mempools(self.nodes)
        self.mine()
        assert_greater_than(node1.getrawtransaction(txr, 1)["confirmations"], 0)

        # Read everything back from the chain, through the other node.
        got = node1.decodepqcarrier(node1.getrawtransaction(txr))
        assert_equal(got["version"], 2)
        assert_equal(got["scheme"], "dilithium2")
        assert_equal(got["pubkey"], key["pubkey"])
        assert_equal(got["sig"], sig)
        assert_equal(got["parts"], 3)
        assert_equal(got["sender_pubkey"], carrier["sender"])
        assert_equal(got["restore_index"], 0)
        tag, commitment = self.commitment_on_chain(node1, carrier)
        assert_equal(tag, TAGS["dilithium2"])
        assert_equal(commitment, got["commitment"])
        assert_equal(commitment, carrier["built"]["commitment"])
        assert node1.verifypq("dilithium2", got["pubkey"], msg, got["sig"], commitment)
        assert not node1.verifypq("dilithium2", got["pubkey"], msg, got["sig"], "00" * 32)
        assert not node1.verifypq("dilithium2", got["pubkey"], "00" * 32, got["sig"], commitment)

    def test_falcon(self, sig_len, parts):
        node0, node1 = self.nodes
        print("Falcon-512 (synthetic bytes), %d byte signature, %d part(s)" % (sig_len, parts))
        pub, sig = pattern(897, 0x11), pattern(sig_len, 0x77)
        carrier = self.send_carrier("falcon512", pub, sig)
        assert_equal(len(carrier["built"]["carrier_vouts"]), parts)
        self.mine()

        txr = node0.sendrawtransaction(self.reveal(carrier, "falcon512", pub, sig))
        sync_mempools(self.nodes)
        self.mine()
        assert_greater_than(node1.getrawtransaction(txr, 1)["confirmations"], 0)

        got = node1.decodepqcarrier(node1.getrawtransaction(txr))
        assert_equal(got["version"], 2)
        assert_equal(got["scheme"], "falcon512")
        assert_equal(got["pubkey"], pub)
        assert_equal(got["sig"], sig)
        assert_equal(got["parts"], parts)
        tag, commitment = self.commitment_on_chain(node1, carrier)
        assert_equal(tag, TAGS["falcon512"])
        assert_equal(commitment, got["commitment"])

    def test_reveal_fee(self):
        node0 = self.nodes[0]
        print("Reveal fee: the miner rate is mined, the relay rate is not")
        pub, sig = pattern(897, 0x21), pattern(657, 0x31)
        low = self.send_carrier("falcon512", pub, sig)
        good = self.send_carrier("falcon512", pub, pattern(657, 0x32))
        self.mine()

        # 0.0011 WHT/kB is above the relay floor (0.001) and below the miner floor (0.01).
        low_tx = node0.sendrawtransaction(self.reveal(low, "falcon512", pub, sig, feeperkb=Decimal("0.0011")))
        good_tx = node0.sendrawtransaction(self.reveal(good, "falcon512", pub, pattern(657, 0x32)))
        sync_mempools(self.nodes)
        self.mine()
        assert_greater_than(node0.getrawtransaction(good_tx, 1)["confirmations"], 0)
        assert "confirmations" not in node0.getrawtransaction(low_tx, 1)
        assert low_tx in node0.getrawmempool()
        assert low_tx in self.nodes[1].getrawmempool()

    def test_refusals(self):
        node0 = self.nodes[0]
        print("Refusals")
        pub, sig = pattern(897, 0x41), pattern(657, 0x51)
        carrier = self.send_carrier("falcon512", pub, sig)
        self.mine()
        node0.sendrawtransaction(self.reveal(carrier, "falcon512", pub, sig))

        # The same carrier twice: already spent by a transaction in the mempool, then by one in a block.
        assert_raises_jsonrpc(None, "mempool", self.reveal, carrier, "falcon512", pub, sig)
        self.mine()
        assert_raises_jsonrpc(None, "already spent", self.reveal, carrier, "falcon512", pub, sig)

        # Not a carrier: TX_C's first output is a payment.
        fresh = self.send_carrier("falcon512", pub, pattern(657, 0x52))
        self.mine()
        assert_raises_jsonrpc(None, "not the PQ carrier output", node0.createpqreveal,
                              fresh["txid"], [0, 1], "falcon512", pub, pattern(657, 0x52), node0.getnewaddress(), fresh["sender"])

        # No Falcon library: generate, sign, and verify all refuse.
        assert_raises_jsonrpc(None, "Falcon", node0.generatepqkeypair, "falcon512")
        assert_raises_jsonrpc(None, "Falcon", node0.signpq, "falcon512", "00", "00" * 32)
        assert_raises_jsonrpc(None, "Falcon", node0.verifypq, "falcon512", pub, "00" * 32, sig)


if __name__ == '__main__':
    PQPhase1Test().main()
