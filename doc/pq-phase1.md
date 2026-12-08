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

## Still to settle

- Locate a Dilithium2 TX_R through a public explorer and check it against ML-DSA-44 once Task 2 lands.
- Dust threshold (Task 5).
