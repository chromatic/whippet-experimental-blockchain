# Post-quantum signatures, Phase 1: commitments and carriers

Can you put a post-quantum signature on the Whippet chain today? Yes, as data. You can't yet make anyone's money safer with it.

Phase 1 builds, relays, and mines the format Ed Tubbs proposed in two draft BIPs (post-quantum signature commitments, and ZK carrier commitments). It changes no consensus rules. Nodes ignore what the transactions say. A commitment and a reveal are ordinary transactions that policy happens to accept.

This page is the guide. The design is in `docs/superpowers/specs/2026-12-06-pq-opcode-design.md` and issue #9 on `chromatic/whippet-experimental-blockchain`. The plan this work followed is `docs/superpowers/plans/2026-12-06-pq-phase1.md`.

## What does it do?

- **A commitment.** TX_C carries a 38-byte OP_RETURN: `6a 24 <tag4> <commitment32>`. The tag is `FLC1` for Falcon-512 or `DIL2` for Dilithium2. The commitment is `SHA256(public_key || signature)`.
- **A carrier.** TX_C also pays one or more P2SH outputs whose redeem script is five `OP_DROP` and an `OP_TRUE`. Anyone can spend them.
- **A reveal.** TX_R spends the carrier outputs. Its scriptSigs push the public key and signature as data. Anyone who reads the chain can recover them and check them against the commitment.
- **What gets signed.** The signature is over the legacy signature hash of the base transaction (TX_BASE), which is TX_C without the commitment and carrier outputs.

It doesn't protect anything. The ECDSA input still controls the funds. A PQ signature here is an attestation that the key holder made on chain, not a spend condition. Making an output spendable only by a PQ key is Phase 2 (an opcode, height-gated). Phase 3 is the rescue rule for old outputs.

Two schemes are covered:

| Scheme | Tag | Public key | Signature | Node can sign and verify? |
|---|---|---|---|---|
| Falcon-512 | `FLC1` | 897 bytes | about 650 to 666 bytes | Verifies only (see Known limits). It can't generate keys or sign. It parses and relays. |
| Dilithium2 | `DIL2` | 1,312 bytes | 2,420 bytes | Yes, as FIPS 204 ML-DSA-44 (vendored `mldsa-native` v2.1.0). |

Whether Ed's `DIL2` is ML-DSA-44 or the older round-3 Dilithium2 is not settled. See the findings below. The codec doesn't care. Only `verifypq` does.

## The flow

You need a funded wallet and a PQ key pair. The node generates Dilithium2 keys (`generatepqkeypair`). For Falcon, make the key and signature with another tool and pass them in as hex.

The example below is Falcon, which is what is live on mainnet. Replace the angle-bracket values. Lines that start with `#` are comments. Use a private `-datadir` for any test node. Don't point these commands at a wallet you care about until you've run them on regtest.

```
# 1. The base transaction: one input, with all the money going back to you.
whippet-cli createrawtransaction '[{"txid":"<utxo txid>","vout":<n>}]' '{"<your address>":<utxo amount minus fee>}'

# 2. The 32-byte message to sign. The script is the scriptPubKey of the output you're spending.
whippet-cli getpqsighash <base hex> 0 <utxo scriptPubKey hex>

# 3. Sign it. For Dilithium2 the node can do it:
whippet-cli signpq dilithium2 <privkey hex> <message hex>
#    For Falcon-512, use your own tool and keep the message bytes exactly as printed above.

# 4. TX_C: the base plus the commitment and the carriers. It takes the carrier cost out of the first output.
whippet-cli createpqcarrier <base hex> falcon512 <pubkey hex> <sig hex> 1
#    This returns hex, carrier_vouts, and the commitment. Keep all three.

# 5. Sign the inputs (ordinary ECDSA), send, and wait for a confirmation.
whippet-cli signrawtransaction <TX_C hex>
whippet-cli sendrawtransaction <signed hex>

# 6. TX_R: reveal the key and signature through the carrier outputs.
whippet-cli createpqreveal <TX_C txid> '<carrier_vouts>' falcon512 <pubkey hex> <sig hex> <address>
whippet-cli sendrawtransaction <TX_R hex>

# 7. Read it back from the chain and compare with the commitment from step 4.
whippet-cli decodepqcarrier $(whippet-cli getrawtransaction <TX_R txid>)
```

A few things trip people up.

- **Use the same base in steps 2 and 4.** If you rebuild it, even with a fresh change address, the message changes and the signature won't verify.
- **Byte order.** Every 32-byte message and commitment is in raw digest order, the order the signer and the OP_RETURN use. A txid is displayed reversed. The RPCs refuse to guess.
- **Wait for TX_C to confirm before step 6.** A reveal can't confirm before TX_C does. `createpqreveal` will read an unconfirmed TX_C from the mempool, but waiting for one confirmation is simpler.
- **Check the commitment.** `createpqreveal` can't confirm that TX_C's commitment matches the payload, because the UTXO set doesn't hold OP_RETURN outputs. Compare the commitment from step 4 with the one step 7 prints.

`qa/rpc-tests/pq_phase1.py` runs this flow end to end on regtest, for Dilithium2 and for Falcon with synthetic bytes (one part with a 657-byte signature, two parts with 700 bytes).

## The RPCs

Seven RPCs in category `pq`, in `src/rpc/pq.cpp`. `whippet-cli help <name>` has the arguments.

| RPC | What it does |
|---|---|
| `generatepqkeypair` | A Dilithium2 key pair. Refuses `falcon512`. The node stores nothing. |
| `getpqsighash` | The message to sign: the legacy signature hash of the base transaction. |
| `signpq` | Signs a 32-byte message (FIPS 204, empty context). Refuses `falcon512`. |
| `verifypq` | Verifies a signature, and optionally a commitment. Takes both schemes. |
| `createpqcarrier` | TX_C from a base, a key, and a signature. Returns the carrier output indexes. |
| `createpqreveal` | TX_R from a confirmed or mempool TX_C. Reads the carrier outputs and refuses bad ones. |
| `decodepqcarrier` | The scheme, key, signature, and commitment from a TX_R. Parts are checked strictly. |

Decisions that differ from the plan or from what you might assume:

- **`verifypq` takes both schemes.** For Falcon it checks the signature itself, not only the commitment. It checks the signature against the 32-byte message, so a reveal verifies only under the TX_BASE sighash that `getpqsighash` returns. Falcon has no context string, so `verifypq` has no way to pass one.
- **`createpqcarrier` takes the carrier cost out of the first output.** Ed's verifiers add it back to recover TX_BASE. Appending outputs without deducting would give a signature that nobody else can verify. The first output must stay above the hard dust limit afterward.
- **The carrier value is at least 1 WHT.** That's the BIP's stated rule and what both mainnet carriers use. It also funds the reveal many times over.
- **`getpqsighash` takes the script code** of the output that input 0 spends. Ed's code builds a P2PKH script from the ECDSA key in input 0's scriptSig, so for a P2PKH input pass its 25-byte scriptPubKey.
- **`createpqreveal` refuses** an output that isn't a carrier, one that's spent in the UTXO set, and one that a mempool transaction already spends. Part i is revealed through `vouts[i]`.
- **`decodepqcarrier` skips inputs** that don't start with a reveal tag, so a reveal that also spends an ordinary input still decodes.

## What does it cost?

Relay policy needed no change. `src/test/pq_policy_tests.cpp` proves the transactions are standard as the tree stands. It fails if someone tightens the scriptSig limit or the dust check.

- **The commitment output** is 38 bytes. The OP_RETURN relay limit is 83. Only one OP_RETURN per transaction is standard, so one commitment per TX_C.
- **A reveal scriptSig** is at most 1,594 bytes (a full 1,560-byte part plus pushes). The standard limit is 1,650 and it's exact: 1,650 passes, 1,651 fails with `scriptsig-size`. The two mainnet reveals (1,583 and 1,588 bytes) pass.
- **Relay inspects the redeem script** (`AreInputsStandard`). Five drops and `OP_TRUE` have no sigops, so a reveal passes.
- **Dust has two thresholds.**
  - The hard limit is 100,000 koinu (0.001 WHT). An output below it makes the transaction non-standard (`dust`).
  - The soft limit is 1,000,000 koinu (0.01 WHT). An output below it is standard but adds the limit to the minimum fee, once per output.
  - The BIP's carrier minimum is 1 DOGE, which is 100 times the soft limit. We use 1 WHT.

### What a reveal pays

There are two fee floors. They differ by a factor of 10.

| Reveal | Size | Relay minimum (0.001 WHT/kB) | Default miner minimum (0.01 WHT/kB) |
|---|---|---|---|
| Falcon, 1 part (657-byte signature) | 1,675 bytes | 167,500 koinu | 1,675,000 koinu (0.01675 WHT) |
| Falcon, 2 parts (700-byte signature) | 1,787 bytes | 178,700 koinu | 1,787,000 koinu |
| Dilithium2, 3 parts | 4,004 bytes | 400,400 koinu | 4,004,000 koinu (0.04004 WHT) |

A reveal that pays only the relay minimum relays but isn't mined by default miners (`-blockmintxfee`). The functional test checks this against a real miner. So `createpqreveal` defaults to the miner rate. That is the built-in default of `-blockmintxfee`, not the value your node was started with. If your miners set a different floor, pass `feeperkb`.

The 1,675-byte figure matches the mainnet reveal in block 720466. Its wallet entry receives 0.98325 WHT from a 1.0 WHT carrier, which is a fee of 0.01675 WHT. TX_C is smaller: a mainnet one with a payment, change, the commitment, and one carrier is 305 bytes, so a Falcon commit-and-reveal pair costs about 0.02 WHT in fees and takes about 1,980 bytes.

The sizes come from the unit test's own one-input, one-output reveal. A real reveal with more outputs is a little larger.

## What does it do to the chain?

This is arithmetic from the sizes above. It isn't a measurement of a busy chain.

`MAX_BLOCK_BASE_SIZE` is 1,000,000 bytes and the default miner cap is 750,000. Blocks come every 6 seconds. A chain that is full all the time grows about 125 KB a second, or 10.8 GB a day. That's true with or without PQ data. PQ transactions use the space faster.

| Item | Size | Per 750 KB block | Per 1 MB block |
|---|---|---|---|
| Falcon reveal | 1,675 bytes | 447 | 597 |
| Falcon commit-and-reveal pair | about 1,980 bytes | 378 | 505 |
| Dilithium2 reveal | 4,004 bytes | 187 | 249 |

A typical one-input payment is about 226 bytes (a standard figure, not measured here), so a Falcon reveal is about seven payments' worth of space and a Dilithium2 reveal about eighteen.

Phase 1 puts the data in the scriptSig, so it can't be separated from the transaction the way segwit witness data can. Segwit is off on mainnet and testnet (`nTimeout = 0`). Turning it on is a consensus change as big as the Phase 2 opcode, so Phase 1 doesn't depend on it. Phase 1 adds no way to prune signature data from old blocks either.

What holds the growth down today is price. Every carrier needs 1 WHT locked until it's revealed. The fee is 0.01 WHT per kB at the default miner rate. A block of 750 KB of anything costs 7.5 WHT in fees. Whether that's enough is a judgement about what a WHT is worth, and it's yours to make. Block size and pruning are separate proposals with their own heights. Phase 1 doesn't force either, and we'd gate Phase 2 on that decision.

## Known limits

- **Falcon verifies but can't sign.** The node can't generate a Falcon key or sign with one, because FIPS 206 isn't final. Make the key and signature with another tool.
- **The Falcon verifier is xanimo's, and it hasn't been audited.** `src/crypto/falcon512_verify.cpp` is the verification half of his in-tree Falcon-512 (`pq/checksigpq-inhouse` at `fce1416`), and `src/crypto/shake.cpp` is his SHAKE256. We took them without the signing, key generation, and floating-point code. It accepts both mainnet Falcon reveals under the TX_BASE sighash, and rejects them under a one-bit change to the message, signature, or key (`pqcrypto_tests/falcon_mainnet_vectors`). That is evidence about two real signatures. It isn't a review of the arithmetic, and we haven't run the NIST known answers against it ourselves. Don't treat a `true` from `verifypq` as an audit of the library.
- **`DIL2` may not be ML-DSA-44.** Ed's code asks liboqs for `ML-DSA-44` first and falls back to the round-3 `Dilithium2`. A reveal made with the older scheme will decode fine and fail `verifypq`. We haven't found a real Dilithium2 reveal on a public chain to test against.
- **The zero-based index and the empty chunk rest on Ed's source.** No mainnet carrier has more than one part or an empty chunk. The tests pin both rules. A real multi-part carrier would settle them.
- **Phase 1 and Phase 2 don't interoperate.** Ed's commitment is `SHA256(pubkey || signature)` and checks after the fact. The Phase 2 opcode commits to `SHA256(pubkey)` and checks at spend time. They can coexist on one chain.
- **No wallet GUI.** The RPCs are the interface.

## Testnet runs

### A local two-node testnet (run 2026-12-08)

Two `whippetd` nodes in `-testnet` mode, on one machine, talking only to each other. This checks that relay, mining, and decoding work across two nodes with the real testnet parameters. It doesn't check the public network.

The setup:

- A private `-datadir` per node, on disk that isn't a real wallet's.
- `-bind=127.0.0.1`, `-connect=<the other node>`, `-dnsseed=0`, `-discover=0`, `-upnp=0`, so nothing reaches or hears from an outside peer. Each node lists only the other as a peer.
- `-acceptnonstdtxn=0`, so that relay proves policy accepts the transactions.
- Node A mined 48 blocks with `generate` on the CPU (testnet's proof-of-work limit is low enough). Coinbases mature after 30 blocks below height 240.

Results, from a script that drove the flow above against the two nodes:

| | Dilithium2 | Falcon, 1 part | Falcon, 2 parts |
|---|---|---|---|
| TX_C size | 300 bytes | 236 bytes | 269 bytes |
| TX_C seen on node B after | 1.7 s | 2.4 s | 2.4 s |
| TX_C confirmed at height | 49 | 51 | 53 |
| TX_R size | 4,004 bytes | 1,675 bytes | 1,787 bytes |
| TX_R seen on node B after | 2.9 s | 2.3 s | 2.3 s |
| TX_R confirmed at height | 50 | 52 | 54 |
| Blocks between the two confirmations | 1 | 1 | 1 |
| Relay rejections | none | none | none |
| `decodepqcarrier` on node B matches | yes | yes | yes |
| `verifypq` on node B, with the commitment | true | not available (Falcon verify did not exist yet) | not available (same) |

The reveal sizes match the unit tests to the byte (4,004, 1,675, and 1,787), so the fee table above holds on a running node.

What these numbers don't tell you:

- **The relay times** are inventory trickle on a loopback link, from one run each. Everything arrived in 1.7 to 2.9 seconds, with no sign that the larger reveals relay much more slowly. Treat differences of a second as noise.
- **The mining times** are CPU luck at a testnet difficulty of about 1e-6. They say nothing about 6-second spacing.
- **The Falcon runs** used synthetic bytes. Nothing checked a Falcon signature.

### The public testnet (not run)

Nothing has been broadcast on the public testnet. It needs testnet coins and real peers, so it waits for a person to do it.

1. Use a private `-datadir` for each node. Never reuse `~/.whippet` or `~/.dogecoin`, because those hold real wallets.
2. Start both nodes with `-testnet` and `-acceptnonstdtxn=0`.
3. Fund node A with testnet coins (the faucet tooling is in `contrib/faucet/`, if you run one). Wait for the coins to mature.
4. Connect the nodes with `addnode`. Confirm `getpeerinfo` on B lists A.
5. Follow the flow above with Dilithium2 and with Falcon, and record the same rows as the table.

The rows that only a public run can fill in are the confirmation times at real 6-second spacing and any relay rejection by peers that aren't ours.

## Findings from the reference code

Source: libdogecoin `0.1.5-dev`, files `src/pqc_dilithium.c`, `src/pqc_carrier.c`, `src/tx.c`, `include/dogecoin/pqc_carrier.h`, and `doc/spec/bip-post-quantum-signature-commitments.mediawiki`. Read on 2026-12-08 from a shallow clone in a scratch directory.

### 1. Is `DIL2` ML-DSA-44 or the earlier Dilithium2?

Either, depending on the liboqs build. `get_dilithium2_alg_name()` (`pqc_dilithium.c:82-90`) asks liboqs for `"ML-DSA-44"` first and falls back to `"Dilithium2"`. A liboqs release that has FIPS 204 gives ML-DSA-44. An older one gives the round-3 Dilithium2, which isn't byte-compatible.

Status: open. We haven't checked a real `DIL2` signature against ML-DSA-44. The BIP's Dilithium2 example is TX_C `822044a8...c933`. We'd need its TX_R from a public explorer.

### 2. What is signed?

`message32 = dogecoin_tx_sighash32(TX_BASE, spk, 0, SIGHASH_ALL)` (`pqc_carrier.c:779`). That function copies the 32 bytes of `dogecoin_tx_sighash` (`tx.c:880`), the legacy `SIGVERSION_BASE` hash. So it equals our legacy `SignatureHash` over TX_BASE.

- Input index is 0 and the hash type is `SIGHASH_ALL`.
- `spk` is a P2PKH script built from the 33-byte ECDSA key in input 0's scriptSig of the transaction. It isn't the previous output's script as given.
- No context string is applied. The code passes the 32 bytes straight to the liboqs sign and verify calls. That is right for a version 1 carrier, and this code builds only version 1. Ed's BIP text says a version 2 carrier must sign ML-DSA-44 under the context `dogecoin-pqc-commitment-v1`, and the Phase 2 opcode uses a third context, `dogecoin-checksigpq-v1`. The three are not interchangeable. Version 2 is not ported yet (see `docs/superpowers/specs/2026-12-08-pq-carrier-v2-design.md` on the `pq-carrier-v2` branch).
- TX_BASE is TX_C with the OP_RETURN and all canonical carrier outputs removed, and the total carrier value added back to the first output (`pqc_carrier.c:612-614`, BIP line 148). The carrier cost comes out of the first output when TX_C is built.

### 3. Is `part_index` zero-based or one-based?

Zero-based. The builder documents it (`pqc_carrier.c:244`) and the header example on mainnet (`01 00 01 00 ...`) agrees. A multi-part carrier on mainnet would be the proof. We haven't seen one.

### 4. How does a short last part fill the chunk slots?

`DOGECOIN_PQC_CARRIER_MAX_CHUNKS` is 3 (`pqc_carrier.h:39`). The builder always pushes exactly three chunks (`pqc_carrier.c:287-298`). When the data runs out, it pushes an empty item (`script_push_data(ss, NULL, 0)`), which is one `OP_0` byte. So the scriptSig is always tag, header, three chunks, and the redeem script: six pushes. The five `OP_DROP`s match tag, header, and three chunks.

The header is eight bytes: version `0x01`, `part_index`, `part_total`, a reserved `0x00`, then `pk_len` and `full_len` as big-endian 16-bit numbers. `full_len` is the key plus the signature.

For Dilithium2 (3,732 bytes in parts of 1,560, 1,560, and 612), the last part is 520 bytes in chunk 0, 92 in chunk 1, and an empty push in chunk 2.

Pushes are minimal: an empty chunk is `OP_0`, up to 75 bytes is a direct push, up to 255 is `PUSHDATA1`, and anything longer is `PUSHDATA2` (`script_push_data`, `pqc_carrier.c:82-110`). Both mainnet reveals confirm the pushes of 8 and 520 bytes. No mainnet carrier has an empty chunk, so the `OP_0` rule comes from Ed's source only.

### Also noted

- The BIP's rule says at least 1 DOGE per carrier output (line 297), but its Raccoon-G example uses 0.1 DOGE (line 462). Both mainnet Falcon carriers are 1.0 WHT. The BIP is inconsistent, so we follow the stated rule.
- Both mainnet Falcon signatures verify under the TX_BASE sighash that this guide describes (and fail under the byte-reversed one). That checks the "what is signed" finding above against real signatures. The message for each is in `src/test/data/pq_mainnet_reveals.json`.
- The two mainnet Falcon reveals (blocks 720413 and 720466) were re-read from `blk00002.dat` of a synced node on 2026-12-08. Their scriptSigs are 1,583 and 1,588 bytes. The OP_RETURN holds the commitment in digest byte order (the wallet shows it reversed), `SHA256(chunks)` equals it in both. They're the test vectors in `src/test/data/pq_mainnet_reveals.json`.
