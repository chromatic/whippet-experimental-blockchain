# PQ Phase 1: commitments and carriers

This page starts as the findings from Task 1 of `docs/superpowers/plans/2026-12-06-pq-phase1.md`. Task 8 grows it into the user guide.

## Findings

Source: libdogecoin `0.1.5-dev`, files `src/pqc_dilithium.c`, `src/pqc_carrier.c`, `src/tx.c`, `include/dogecoin/pqc_carrier.h`, and `doc/spec/bip-post-quantum-signature-commitments.mediawiki`. Read on 2026-12-08 from a shallow clone in a scratch directory.

### 1. Is `DIL2` ML-DSA-44 or the earlier Dilithium2?

Either, depending on the liboqs build. `get_dilithium2_alg_name()` (`pqc_dilithium.c:82-90`) asks liboqs for `"ML-DSA-44"` first and falls back to `"Dilithium2"`. A liboqs release that has FIPS 204 gives ML-DSA-44. An older one gives the round-3 Dilithium2, which isn't byte-compatible.

Status: open. The codec doesn't care. Only `verifypq` for `DIL2` does. Task 2 must verify the BIP's Dilithium2 mainnet example against the vendored ML-DSA-44. If it fails, say so in the user guide.

### 2. What is signed?

`message32 = dogecoin_tx_sighash32(TX_BASE, spk, 0, SIGHASH_ALL)` (`pqc_carrier.c:779`). That function copies the 32 bytes of `dogecoin_tx_sighash` (`tx.c:880`), the legacy `SIGVERSION_BASE` hash. So it equals our legacy `SignatureHash` over TX_BASE.

- Input index is 0 and the hash type is `SIGHASH_ALL`.
- `spk` is a P2PKH script built from the 33-byte ECDSA key in input 0's scriptSig of the transaction. It isn't the previous output's script as given, so `getpqsighash` should take the scriptCode as an argument.
- No context string is applied. The code passes the 32 bytes straight to the liboqs sign and verify calls.
- TX_BASE is TX_C with the OP_RETURN and all canonical carrier outputs removed, and the total carrier value added back to the first output (`pqc_carrier.c:612-614`, BIP line 148). **The carrier cost comes out of the first output when TX_C is built.** The plan's `createpqcarrier` said "appended". It must deduct the carrier value from output 0, or the signature won't verify against Ed's tool.

### 3. Is `part_index` zero-based or one-based?

Zero-based. The builder documents it (`pqc_carrier.c:244`) and the header example on mainnet (`01 00 01 00 ...`) agrees. A multi-part carrier on mainnet would be the proof, and we haven't seen one.

### 4. How does a short last part fill the chunk slots?

`DOGECOIN_PQC_CARRIER_MAX_CHUNKS` is 3 (`pqc_carrier.h:39`). The builder always pushes exactly three chunks (`pqc_carrier.c:287-298`). When the data runs out, it pushes an empty item (`script_push_data(ss, NULL, 0)`), which is one `OP_0` byte. So the scriptSig is always tag, header, three chunks, and the redeem script: six pushes. The five `OP_DROP`s match tag, header, and three chunks.

For Dilithium2 (3,732 bytes in parts of 1,560, 1,560, and 612), the last part is 520 bytes in chunk 0, 92 in chunk 1, and an empty push in chunk 2.

Pushes are minimal: an empty chunk is `OP_0`, up to 75 bytes is a direct push, up to 255 is `PUSHDATA1`, and anything longer is `PUSHDATA2` (`script_push_data`, `pqc_carrier.c:82-110`). Both mainnet reveals confirm the pushes of 8 and 520 bytes. No mainnet carrier has an empty chunk, so the `OP_0` rule comes from Ed's source only.

### Also noted

- Carrier output value: the BIP's rule says at least 1 DOGE per output (line 297), but its Raccoon-G example uses 0.1 DOGE (line 462). Both mainnet Falcon carriers are 1.0 WHT. The BIP is inconsistent, so we follow the stated rule and document the example.
- TX_R scriptSigs in the two mainnet Falcon pairs are 1,583 and 1,588 bytes, under the 1,650 standard limit. I re-read both from `blk00002.dat` of a synced node on 2026-12-08. The OP_RETURN holds the commitment in digest byte order (the wallet shows it reversed), and `SHA256(chunks)` equals it in both pairs.

## Policy

Phase 1 changes no policy code. `src/test/pq_policy_tests.cpp` proves that the transactions are standard as the tree stands. It also fails if someone tightens the scriptSig limit or the dust check.

- **The commitment output** is 38 bytes. The OP_RETURN relay limit is 83, so it fits with 45 to spare. Only one OP_RETURN output per transaction is standard, so one commitment per TX_C.
- **A reveal scriptSig** is at most 1,594 bytes (a full 1,560-byte part plus pushes), under the 1,650 limit. The limit is exact: a 1,650-byte scriptSig is standard and a 1,651-byte one fails with `scriptsig-size`. The two mainnet reveals (1,583 and 1,588 bytes) pass.
- **Relay also inspects the redeem script** (`AreInputsStandard`). Five drops and `OP_TRUE` have no sigops, so a reveal passes.
- **Dust has two thresholds here**, and the plan named neither correctly.
  - The hard limit is `DEFAULT_HARD_DUST_LIMIT`, 100,000 koinu (0.001 WHT). An output below it makes the transaction non-standard (`dust`).
  - The soft limit is `DEFAULT_DUST_LIMIT`, 1,000,000 koinu (0.01 WHT). An output below it is standard but adds the limit to the minimum fee, once per output.
  - The BIP's stated carrier minimum is 1 DOGE, which is 100 times the soft limit. We use 1 WHT per carrier.

### What a reveal pays

There are two fee floors, and they differ by a factor of 10.

| Reveal | Size | Relay minimum (0.001 WHT/kB) | Default miner minimum (0.01 WHT/kB) |
|---|---|---|---|
| Falcon, 1 part (657-byte signature) | 1,675 bytes | 167,500 koinu | 1,675,000 koinu (0.01675 WHT) |
| Falcon, 2 parts (700-byte signature) | 1,787 bytes | 178,700 koinu | 1,787,000 koinu |
| Dilithium2, 3 parts | 4,004 bytes | 400,400 koinu | 4,004,000 koinu (0.04004 WHT) |

A reveal that pays only the relay minimum relays but isn't mined by default miners (`-blockmintxfee`). The 1,675-byte figure matches the mainnet reveal in block 720466: its wallet entry receives 0.98325 WHT from a 1.0 WHT carrier, which is a fee of 0.01675 WHT. So `createpqreveal` (Task 6) should default to the miner rate, not the relay rate.

The sizes are from the test's own one-input, one-output reveal. Sizes and fees are for the minimum shape. A real reveal with more outputs is a little larger.

## RPCs

Seven RPCs in category `pq` (`src/rpc/pq.cpp`). Task 8 turns this into a worked guide. The decisions below differ from, or add to, the plan.

- **Byte order.** Every 32-byte message and commitment is raw digest order, the order Ed's code signs and the OP_RETURN holds. A txid is displayed reversed. The RPCs use `ParseHexV` with a 32-byte check, because `ParseHashV` would reverse the bytes silently.
- **`verifypq` refuses Falcon** instead of checking only the commitment. A boolean from something called "verify" reads as signature validity, and the node can't check a Falcon signature. Use `decodepqcarrier`, which returns the commitment, and compare it yourself.
- **`createpqcarrier` takes the carrier cost out of the first output.** Ed's verifiers add it back to recover TX_BASE (Findings, question 2), so appending outputs without deducting would give a signature that nobody else can verify. The base output must stay above the hard dust limit afterward.
- **The carrier value is at least 1 WHT**, the BIP's stated rule and what both mainnet carriers use. It also funds the reveal: three 1 WHT carriers cover a 4 KB Dilithium reveal many times over.
- **`getpqsighash` takes the script code** of the output that input 0 spends (for P2PKH, the 25-byte script). Ed's code builds it from the ECDSA key in input 0's scriptSig.
- **`createpqreveal` defaults to the miner fee rate** (`-blockmintxfee`, 0.01 WHT/kB), and takes an optional `feeperkb`. See Policy. It refuses an output that is not a carrier, one that is spent in the UTXO set, and one that a mempool transaction already spends. It doesn't check that TX_C's commitment matches the payload, because the UTXO set doesn't hold TX_C's OP_RETURN. Compare `decodepqcarrier`'s commitment with the one `createpqcarrier` returned.
- **`decodepqcarrier` ignores inputs** that don't start with a reveal tag, so a reveal that also spends a normal input still decodes.

## Still to settle

- Locate a Dilithium2 TX_R through a public explorer and check it against ML-DSA-44.
