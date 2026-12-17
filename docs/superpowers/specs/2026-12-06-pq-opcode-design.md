# Post-quantum signatures on Whippet, in three phases

Status: draft for review. Phase 1 is built and in review (#10, #13). Phase 2 is not built in our tree.
Date: 2026-12-06. Revised 2026-12-07 (mainnet target, library choice, ML-DSA-44 only). Revised 2026-12-16 (algorithm list from dogecoin/dips #12, an address format, no SegWit, the measurement that comes first).
Base: the `v1.4.0` tag (worktree `~/dev/whippet-v1.4.0`), which carries the consensus rules mainnet runs. `fix/lwma-weights` is not a valid base for anything that must run on mainnet. It includes `64fd9ac39`, which changes the LWMA weights at the easing fork (height 600000). That's my call, not yet confirmed with the chain operators.

## In short

Whippet can test real consensus-level post-quantum (PQ) signature checking long before Dogecoin can. We'll do it in three phases. Phase 1 puts Ed Tubbs's commitments and carriers into the node. It changes no consensus rules. Phase 2 adds `OP_CHECKSIGPQVERIFY`, ported from xanimo's reference branch, with the algorithm list of dogecoin/dips #12 and an address for the output. Phase 3 adds the rescue rule for old hashed outputs. Phase 2 is a soft fork on a live mainnet, so we rehearse it on testnet first and then activate on mainnet. We haven't picked activation heights for phases 2 and 3.

## Why do this on Whippet?

Whippet has no money at stake and a 6-second block time. It already has a height-gated custom opcode (`OP_MINT`) to copy the mechanism from. Dogecoin can't move that fast.

Ed's two draft BIPs (post-quantum signature commitments, and ZK carrier commitments) stop at their own Phase 1. That phase is a tagged OP_RETURN commitment plus a P2SH carrier. It needs no consensus change. Their Phase 2 is one line: a reserved opcode path, "for example via OP_SUCCESSx". It has no opcode byte, no evaluation rules, and no activation. If we build it, we're writing that spec as much as implementing it.

xanimo's Dogecoin discussion #4123 gives a candidate shape: `OP_CHECKSIGPQVERIFY`, with reference branches on `xanimo/dogecoin`. The author asks for review and says it isn't for merge. We port the `pqc-opcode-bip341` branch and keep room for what comes after it.

What we learn here (verify cost under 6-second blocks, the sigop weights, the push-splitting trick, how activation behaves) is evidence Dogecoin's reviewers don't have yet.

## What ships when?

Each phase is useful alone. Each needs its own activation decision.

1. **Phase 1: what Ed has now.** The tagged OP_RETURN commitment and the P2SH carrier (TX_C and TX_R) from the two draft BIPs, built in C++ inside the node. No consensus change.
2. **Phase 2: the opcode.** `OP_CHECKSIGPQVERIFY`, height-gated.
3. **Phase 3: rescue.** The pq-rescue claim rule from `pqc-checksigpq`, height-gated, with a height independent of phase 2's.

Timing and heights for phases 2 and 3 are open. We'd choose them after phase 1 shows how the chain behaves with PQ-sized transactions.

## Goals

1. (Phase 1) Build, relay, mine, and parse Ed's commitments and carriers on Whippet regtest and testnet, with no consensus change. The codec covers Falcon-512 and Dilithium2. Only ML-DSA-44 has signing and verifying in the node, because Falcon has no library we trust yet (see "Where the crypto comes from").
2. (Phase 2) A working `OP_CHECKSIGPQVERIFY` on regtest and testnet, enforced from a configured height, then activated on mainnet after the testnet rehearsal.
3. (Phase 2) The same algorithm bytes and context string as dogecoin/dips #12, so that one wallet format works on both chains. ML-DSA-44, ML-DSA-87, and SLH-DSA-SHA2-128s are live at activation.
4. (Phase 2) PQ outputs bound by 256 bits, not the 160-bit hash of P2SH.
5. (Phase 2) Falcon-512 and every unassigned byte treated as unknown at activation. Their spends pass at consensus and policy refuses to create them. Defining one later is a soft fork, with no change to the opcode or to existing outputs.
6. (Phase 2) Measured worst-case block validation time at 6-second spacing, so we choose the sigop weights from data.
7. A written list of every place our port differs from the reference branch, so the findings can go back to the #4123 thread.
8. (Phase 2) An address format for a PQ output. An output nobody can send to protects nothing.

## Non-goals

- Mainnet activation of phase 2 or phase 3 before a testnet rehearsal. Mainnet is the target, and heights come after testnet.
- Falcon-512 at consensus in the first activation, because FIPS 206 isn't final.
- A dependency on SegWit or MWEB. See "What we give up without SegWit".
- Vendoring PQClean. It's retired.
- A witness-program (segwit-style) path. Segwit is disabled on every Whippet network, regtest included. `IsWitnessEnabled` returns false, the miner is told not to include witness transactions, and it sets no version bits for BIP9 to count. Turning it on is a separate consensus change that needs its own activation method.
- Making Ed's carrier commitments feed the phase 2 opcode. They commit to different things (see Constraints). They can coexist on chain.
- Wallet GUI work. The RPCs needed to build and sign PQ transactions are in scope.
- Raccoon-G. PR #8's port has open correctness and side-channel reviews. Its 37 KB size would also need 24 pushes.

## Approaches we considered

**A. Port `pqc-opcode-bip341` for phase 2 (picked).** About 600 lines of consensus plumbing, plus ML-DSA-44 code from a maintained library (not the reference's vendored PQClean), known-answer vectors, and tests. The digest is a BIP341-style tagged hash that commits to every spent amount and script. It fixes the `SIGHASH_SINGLE` divergence found on the BIP143 branch. The reference already keeps Falcon behind its own flag and lets unknown algorithms pass, so the door stays open for Falcon and SLH-DSA.

**Why not a new SegWit witness version?** dogecoin/dogecoin discussion #4139 proposes one. It gets a real address format and SegWit's discount on signatures. It needs SegWit first. Its witness is exactly a signature, a key, and an algorithm byte, which rules out multisig, timelocks, and swaps. We keep the opcode inside ordinary script and take only the idea of an address.

**B. Port `pqc-checksigpq`, which adds rescue to the opcode.** It brings a claim index, `pqrescue.cpp`, a claim-depth parameter, and about 285 lines of `validation.cpp` changes. It tests the migration story. It also adds a second feature with open parameters (depth, fee cap, lookup cost) and roughly doubles the review surface. We hold it for phase 3.

**C. Write a bridging opcode against Ed's Phase 1 formats.** It would join the two drafts, but it has no reference to test against. Ed's commitment is `SHA256(pubkey || signature)` over a carrier, so a verifier can't check it without the signature already revealed. It isn't a spend-time check. We rejected it. It's worth raising with Ed.

Phase 1 is Ed's design as written, so it needs no choice between approaches.

## Where the crypto comes from

The reference vendors PQClean. PQClean is retired. Its maintainers announced on the NIST PQC forum that they lack the time to maintain it, and the README points users to the PQ Code Package. They planned to archive the repository in July 2026. We haven't confirmed that it happened. Consensus code only verifies, so side channels don't matter. What matters is that every node accepts and rejects the same inputs forever, which needs a pinned, tested, ideally maintained library.

The options:

1. **Vendor PQClean as the reference does.** Same code, so the known-answer vectors carry over. It's frozen, with no security fixes.
2. **Vendor `mldsa-native` for ML-DSA (picked).** Falcon stays out. SLH-DSA needs its own verifier, which is still to be chosen.
3. **Link liboqs.** Maintained, but a broad library and far more code than a consensus path should include.

What a Haiku-subagent web check found on 2026-12-07 (not re-verified by us):

- **`mldsa-native`** (`pq-code-package`): v2.1.0 is marked latest and v2.0.0 is called the first stable release. The release year is unconfirmed. The last commit was on 2026-12-06. It supports ML-DSA-44, -65, and -87 for FIPS 204, with pure and pre-hash modes and context strings. ACVP and Wycheproof vectors pass, and CBMC proves the C code free of undefined behaviour. There are no published advisories. It builds as portable C with no dependencies. Verdict: OK with caveats. Pin a v2.x commit, hash the vendored tree, and test canonical-encoding rejection ourselves, because the docs don't cover it. The signature length is fixed by type, so our interpreter must enforce exact push sizes, which this spec already requires. It has no documented single-file build.
- **`slhdsa-c`** (`pq-code-package`): not ready. The README says "WE DO NOT CURRENTLY RECOMMEND RELYING ON THIS LIBRARY IN A PRODUCTION ENVIRONMENT". It has no tags or releases. The licence wording is inconsistent. `slh_verify` returns 1 on success and 0 on failure, the reverse of the usual C convention, which is a bug risk in consensus code. The CBMC proofs are partial. Its ACVP tests pass.
- **Falcon:** FIPS 206 is still a draft, with the final standard expected in late 2026 or early 2027. Pornin's `c-fn-dsa` is a candidate. We haven't evaluated it.

Falcon and SLH-DSA need a verifier that clears the same checks. Because an unknown algorithm byte passes at consensus, a later soft fork can turn either on without changing the opcode.

## Phase 1: Ed's commitments and carriers, in the node

Source: the two BIPs in libdogecoin `0.1.5-dev` (`doc/spec/`). Both are drafts. Their mainnet examples contradict their own text in places. For example, a Raccoon-G carrier uses 0.1 DOGE outputs where the text says each must be at least 1 DOGE.

### What Phase 1 is

- A 38-byte OP_RETURN, `0x6a 0x24 <tag4> <commitment32>`. The tags are `FLC1` (Falcon-512), `DIL2` (Dilithium2), and `RCG4` (Raccoon-G). The commitment is `SHA256(public_key || signature)`. The signed message is the transaction's base sighash.
- A carrier. TX_C pays P2SH outputs whose redeem script is five `OP_DROP` and an `OP_TRUE`. TX_R spends them. Its scriptSigs push an 8-byte tag, an 8-byte header, up to three 520-byte chunks, and the redeem script. Each carrier input holds about 1,560 bytes. Falcon needs one part, Dilithium2 three, and Raccoon-G 24.
- Observers (SPV clients and indexers) do the verifying. Nodes ignore the content.

### What we build

1. **Crypto, in-tree.** Vendor `mldsa-native` (ML-DSA-44) at a pinned commit, with known-answer vectors and its own unit tests. Falcon has no crypto in the node. The codec for its commitments and carriers needs none, so Falcon transactions can still be built from a supplied key and signature, and parsed. Phase 2 reuses the ML-DSA code, so phase 1 lands the review-heavy part of the diff early.
2. **Node code and RPCs.** New C++ for the tags, the commitment, the chunking, and the carrier transactions. RPCs, with names open: one to create a commitment, one to create TX_C and TX_R, one to decode a carrier, and one to verify a commitment against a key and signature. The wallet signs ordinary inputs as it does today.
3. **Policy checks.** The 38-byte commitment fits the 83-byte OP_RETURN relay limit. A TX_R scriptSig of about 1,560 bytes of payload needs a check against Whippet's standard scriptSig size. Carrier output values need a check against Whippet's dust limit, which is `RECOMMENDED_MIN_TX_FEE`.
4. **Tests.** Round trips for encode and decode, known-answer vectors, a regtest functional test that mines TX_C and TX_R, and a testnet relay run.

### Why in the node, and what it costs

C++ in core gives us RPCs that work with the existing wallet, one copy of the crypto for phases 1 and 2, and tests in the node's own functional framework. It costs a PQ library in the node binary a phase before consensus needs it. It also means two PQ code paths (Ed's liboqs and our `mldsa-native`) have to agree on bytes.

### Open questions for Phase 1

1. **Is `DIL2` ML-DSA-44?** FIPS 204 finalised ML-DSA-44 from the earlier Dilithium2. The two may not be byte-compatible. We haven't checked which one Ed's code produces. `mldsa-native` implements only FIPS 204. If `DIL2` is the earlier Dilithium2, the node can parse and relay `DIL2` carriers but can't verify their signatures. Phase 2 needs ML-DSA-44 either way. We found no `DIL2` transactions on mainnet in the last 33 hours, but we searched only for `FLC1`.
2. **Does the carrier's output-value rule mean 1 DOGE or 0.1 DOGE?** The spec says both. Ask Ed.
3. **Should `uap-indexer` index these commitments?** It's optional for the first cut.
4. **What does 6-second spacing do to the carrier fees?** Ed's examples are priced for one-minute blocks.

## Phase 2: the opcode

### Opcode and flags

- `OP_CHECKSIGPQVERIFY = 0xb8`, which is `OP_NOP9`. Whippet's `script.h` has 0xb8 free. `OP_MINT` is 0xb5 and `OP_MINT_TRANSFER` is 0xba.
- It leaves the stack as it found it, like any redefined NOP. A script follows it with drops for the items it leaves.
- Three script flags. `CHECKSIGPQ` enables the opcode. `CHECKSIGPQ_FALCON` accepts a Falcon commitment. `DISCOURAGE_UPGRADABLE_PQ` is policy only. It rejects an unknown commitment. The reference uses bits 16, 17, and 18. Whippet's bit 16 is already `SCRIPT_VERIFY_UAP_MINT`, so ours move to the next free bits. We haven't confirmed which ones are free.

### What the script supplies

The top of the stack is a 33-byte commitment: one algorithm byte, then the SHA256 of the public key. Below it sit the public key and the signature, each cut into full 520-byte pushes plus one remainder.

| Algorithm | Byte | Public key | Signature (plus hash type) | Pushes (key + sig) | At first activation |
|---|---|---|---|---|---|
| Falcon-512 | 0x01 | 897 | 666 + 1 | 2 + 2 | unknown (passes) |
| SLH-DSA-SHA2-128s | 0x02 | 32 | 7856 + 1 | 1 + 16 | enforced |
| ML-DSA-44 | 0x03 | 1312 | 2420 + 1 | 3 + 5 | enforced |
| ML-DSA-87 | 0x05 | 2592 | 4627 + 1 | 5 + 9 | enforced |

Byte 0x04 is not assigned in dips #12. xanimo's Whippet branch uses it for SHRINCS on regtest.

We don't raise the 520-byte `MAX_SCRIPT_ELEMENT_SIZE`. The interpreter checks each push for its exact expected size, so the bytes can't be redistributed. The hash type is the last byte of the signature.

An unknown algorithm byte passes at consensus, so a later soft fork can give it a meaning. The reference gates Falcon behind `CHECKSIGPQ_FALCON`. Policy must refuse to create outputs that use an unknown byte, because anyone can spend such an output. A commitment of the wrong length also passes. An empty commitment fails.

### Digest

A BIP341-style tagged hash with tag `DogecoinPQSighash` and epoch byte 0. It commits to the hash type, version, locktime, every spent amount and script (unless ANYONECANPAY), the outputs (per hash type), the input index, and the script code from the last `OP_CODESEPARATOR`.

Only the six defined hash types are accepted. `SIGHASH_SINGLE` without a matching output fails. The checker needs every spent output, so `PrecomputedTransactionData::InitPQ` must run wherever the flag is enforced. A checker built without spent outputs fails the check.

Signatures are made under the context string `dogecoin-checksigpq-v1` (the FIPS 204 and 205 context). Falcon has no context, so it signs `0x00 || length || context || digest`.

### Sigop weights

The reference weights are 20 for SLH-DSA, 3 for ML-DSA, and 1 for Falcon. The weight comes from the commitment push just before the opcode. It feeds `GetSigOpCount(fAccurate, fCountPQ)` and the legacy-times-four block cost. dips #12 gives ML-DSA-87 a weight of 8. All the enforced weights are ours to confirm by measurement.

Whippet's `MAX_BLOCK_SIGOPS_COST` is 80,000, which allows 20,000 weighted sigops. The standard-transaction limit is a fifth of that. At weight 3, a block full of ML-DSA checks holds about 6,600 verifies. We have no ML-DSA verify time for Whippet hardware. The weights are a Whippet parameter. We measure a block of maximum ML-DSA-44 checks before we choose. The reference authors put SLH-DSA at about 0.5 to 0.7 ms each, weight 20.

### Activation

A height, `nCheckSigPQHeight`, in the style of `UAPMintHeight`. `CheckInputs` adds the flags from that height on. The reference uses miner signalling (bit 0x40, 750 of 1,000 on regtest, latched). Whippet is one chain with one operator group, so a flag-day height is simpler and easier to test across a reorg. Mempool policy applies the PQ sigop count before activation, as the reference does. Mining signals nothing.

Mainnet already runs `v1.4.0`, so phase 2 is a soft fork. Old nodes see the opcode as `OP_NOP9` and keep following the chain, while upgraded nodes reject spends that fail the check. The rehearsal on testnet covers activation at a height, a reorg across the height, and an old-node build that stays on the chain. The mainnet height needs the chain operators to agree and enough lead time for them to upgrade. We haven't picked it.

### How do we fix the 80-bit weakness?

The reference wraps the commitment in P2SH. The redeem script is `<commitment> OP_CHECKSIGPQVERIFY <drops> OP_1`. The output holds its hash160. That's 160 bits. Grover search finds a second preimage in about 2^80 steps, well below the roughly 128-bit strength of the signatures.

**The fix is a bare PQ output.** The scriptPubKey is that same script, placed directly in the output with no hash around it. The commitment inside is already `alg_byte || SHA256(public_key)`, so the binding is 256 bits. Grover needs about 2^128 steps for a second preimage. The #4123 thread names bare outputs as one alternative and doesn't settle it.

The alternatives:

- **P2WSH, with its 32-byte script hash.** Not available. Segwit is disabled on every network. Enabling it is a larger change than the whole opcode.
- **A new 32-byte script-hash type ("P2SH-256").** It would work, but it needs a new template in `Solver`, a new branch in `VerifyScript`, and a new address format. The bare form needs only a template in `Solver`.
- **Leaving P2SH.** It keeps a weak link under a strong signature.

What the bare form needs:

1. **A standard template, `TX_PQ`.** `Solver` recognises `<33-byte commitment> OP_CHECKSIGPQVERIFY <n drops> OP_1` for a known algorithm byte, where `n` is the item count for that algorithm. `GetScriptForPQ` builds this script already. `IsStandard` accepts it only from the activation height. It adds 31 to 33 bytes to an output, against 23 for P2SH.
2. **Sigops charged at spend, not at creation.** The reference counts bare scripts in both places, which the thread flags. Creating an output verifies nothing, so charging for it would let a block of outputs use up the sigop budget. We pass `fCountPQ = false` for output scripts in `GetLegacySigOpCount`. We add a spend-time count over each input's previous output in `GetTransactionSigOpCost`, which today counts only P2SH redeem scripts and witness programs.
3. **No creation before activation.** Until the flag is on, `OP_CHECKSIGPQVERIFY` is a NOP, so the script is `<commitment> NOP drops OP_1`. Anyone can spend it. The P2SH form had the same flaw. Policy and wallets must refuse to create these outputs early, because consensus can't stop it.
4. **An address format.** See the next section.

The P2SH-wrapped form stays valid under consensus, because the opcode works inside any script. It becomes nonstandard. Phase 3's rescue rule must not treat it as a PQ output, because its binding is still 160 bits. "Is this a PQ output the opcode accepts?" therefore means the bare `TX_PQ` form only.

The reference policy exemption (`IsPQSpend`) allows an 8,100-byte scriptSig for a single check. A two-signature script (9,596 bytes) is rejected by default policy. An ML-DSA-44 spend (1,312 + 2,421 bytes plus push overhead) is over the stock 1,650-byte limit at `policy.cpp:94` and under 8,100. We adopt the exemption for `TX_PQ` spends (my call, to confirm). Mainnet policy for Falcon-sized carrier reveals stays at 1,650, and the mainnet Falcon reveals of 1,583 and 1,588 bytes already pass it.

### The address

An address encodes the 33-byte commitment (algorithm byte, then the SHA256 of the public key). The sending wallet builds the bare script from it. No SegWit is involved, so it must not look like a witness address.

- The encoding is open. It can be a new Base58Check version byte or a Bech32m string with its own prefix.
- A wallet must refuse to send to one before activation, because anyone can spend the output until then.
- A wallet must refuse an algorithm byte it doesn't know, for the same reason.

### What we give up without SegWit

SegWit counts signatures at a quarter of their size. Without it a PQ signature pays full size and sits in the scriptSig, inside the txid. A soft fork can't add a discount any other way. We accept that for the first version, on one condition: the measurement below has to show that full-size spends are workable at 6-second blocks. If they aren't, SegWit moves ahead of the opcode. A later witness form can reuse the same algorithm bytes and context string.

### What we measured

We measured xanimo's Whippet branch (`pq/checksigpq-inhouse-1.5.0`) on regtest, with the two ML-DSA-87 commits cherry-picked onto it. For each algorithm we filled one block with single-input spends, then timed `invalidateblock` followed by `reconsiderblock` on a node with an empty signature cache. Whippet has SegWit off on every network. The "SegWit" columns come from throwaway patches that turned it on in regtest, so they show what the cost would be and nothing more. The machine was a busy laptop, so treat the times as rough.

| Algorithm | Spends per block, no SegWit | Spends per block, SegWit | Verify ms, no SegWit (1 thread / default) | Verify ms, SegWit (1 thread / default) |
|---|---|---|---|---|
| ECDSA | 5,211 | 7,372 | 621 / 221 | 1,190 / 345 |
| Falcon-512 | 600 | 1,979 | 124 / 32 | 256 / 114 |
| ML-DSA-44 | 259 | 963 | 125 / 61 | 197 / 63 |
| ML-DSA-87 | 135 | 521 | 51 / 17 | 207 / 89 |
| SLH-DSA-SHA2-128s | 124 | 479 | 89 / 45 | 579 / 131 |
| SHRINCS (stateless path only) | 167 | 638 | 120 / 42 | 335 / 115 |

What the table says:

- **Verify time doesn't force SegWit.** With default threads, a full block of any algorithm connects in under 350 ms without SegWit, and in under 100 ms for every PQ algorithm. That is well inside a 6-second block. This meets the condition set in "What we give up without SegWit", so the opcode can ship first.
- **SegWit buys capacity.** For the PQ algorithms it fits about 3 to 4 times as many spends in a block. For ECDSA it fits about 1.4 times as many. The price is storage and bandwidth: if every block were full, about 14 GB a day without SegWit against about 56 GB with it.
- **Capacity is the real limit.** A block of ML-DSA-87 spends holds 135 of them without SegWit, which is about 22 spends a second. That is the number to weigh against expected traffic. Whippet doesn't get much traffic today.
- **Where the time goes.** Most of the transaction loop was hashing and setup, not signature checks. Lazy hashing (the patch posted to xanimo) cut the warm loop from 51 ms to 28 ms. These measurements were taken before it.

We didn't measure real propagation of full-size PQ blocks between nodes.

### The envelope is separate

An envelope is a P2SH script that records a commitment to backup PQ keys and spends with ECDSA until a later rule asks for a proof. It gives ordinary coins a way out without moving them today. It sits beside the opcode and doesn't gate it. It needs a version tag from the start, so that a later rule matches only the scripts that opted in. It gets its own design note.

### RPC and init

Port the raw-transaction RPC additions (about 160 lines) and the init options, so tests can build and sign PQ spends. Port the new script errors (`PQ_COMMITMENT`, `PQ_ENCODING`, `PQ_PUBKEY`, `PQ_SIG`, `DISCOURAGE_UPGRADABLE_PQ`) as they are.

## Phase 3: pq-rescue

`doc/pq-rescue.md` on `pqc-checksigpq` describes an 80-byte OP_RETURN claim that fixes where an unspent hashed output must go before its key is revealed. The document says it's regtest only. Its measurement says the scheme protects 27.9% of Dogecoin's spendable supply at height 6,467,423. That's a Dogecoin figure. Whippet has no equivalent.

Phase 2 must leave three things ready:

- One function that answers "is this output a PQ output that the opcode enforces and accepts?" The rescue rule exempts such outputs and treats the rest as hashed outputs that need a claim. With Falcon or SLH-DSA unflagged, an output that uses it must count as not-PQ. Otherwise anyone who has seen its script could spend it.
- An opcode height that stays independent of the rescue height.
- A claim depth chosen against reorg depth on a 6-second chain. The reference placeholder, 1,440 blocks, is a day at one-minute spacing. At 6 seconds it's about 2.4 hours.

## Constraints

- **Phase 1 and phase 2 don't interoperate.** Ed's carrier commits `SHA256(pubkey || signature)` and uses liboqs. #4123 commits `sha256(pubkey)` and uses PQClean. The algorithm sets differ too. Both can live on one chain, because phase 1 uses ordinary OP_RETURN and P2SH data.
- **Falcon isn't final.** FIPS 206 isn't final, which is why the reference keeps Falcon regtest-only. ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) are final.
- **Library maturity.** PQClean is retired. `slhdsa-c` says not to rely on it in production. Only `mldsa-native` is acceptable, with the caveats above. Never track upstream for consensus code. Pin one commit and hash the vendored tree.
- **Vendored code size.** The reference diff is 108 files and about 22,000 lines, most of it PQClean code and test vectors. Ours is smaller, because we drop Falcon and SPHINCS+. We haven't measured it. We check the licences of the vendored files before the port lands. `mldsa-native` shows Apache-2.0, ISC, and MIT badges, and we haven't read the LICENSE text.
- **Mainnet runs `v1.4.0`.** Our branch must keep those consensus rules. Phase 1 changes none.
- **`OP_MINT` touches the same code.** `GetSigOpCount`, the flag enum, and the flag selection in `validation.cpp` (near line 609) are places both features write to.

## What we checked, and what we didn't

We read the interpreter, script header, `script.cpp`, error enum, and flag diffs on `pqc-opcode-bip341`. We read the rescue header and params diff on `pqc-checksigpq`, and `doc/pq-rescue.md`. We read Whippet's opcode map, flag enum, sigop limits, and `UAPMintHeight` plumbing.

We didn't read the reference `validation.cpp`, `policy.cpp`, `miner.cpp`, `init.cpp`, or RPC diffs in detail. We didn't read Ed's libdogecoin code, only the two BIPs and PR #8's review thread. Nothing was built or run for that reading. The measurements above came later. A summariser read the #4123 thread for us, so its counts and review claims are less reliable than the code.

## Open items for the builder

1. Confirm the three flag bits above 16 are free in Whippet's `SCRIPT_VERIFY_*` enum.
2. Find where `validation.cpp` can build spent-output data for `InitPQ` in `CheckInputs`, the mempool path, and block connection.
3. Choose the address encoding for a bare `TX_PQ` output.
4. Decide whether the spend-time sigop count for bare PQ inputs lands before or with the opcode.
5. Choose the ML-DSA sigop weight. The regtest numbers above are in. Repeat them on Whippet's mining hardware first.
6. Check the licences of the vendored files, including the `mldsa-native` LICENSE text.
7. Write the tests. Port `checksigpq_tests.cpp`, the three functional scripts, and the known-answer vectors, replacing PQClean vectors with ACVP and Wycheproof ML-DSA-44 vectors. Add Whippet cases for activation at a height, a reorg across activation, Falcon and SLH-DSA passing as unknown but refused by policy, and rejection of non-canonical ML-DSA encodings (signature hints, wrong lengths).
8. Choose the SLH-DSA verifier.
9. Run the testnet rehearsal, including an old-node build that stays on the chain, before picking a mainnet height.

## Decisions so far

Decided:

- Three phases, in this order: Ed's Phase 1, the opcode, rescue.
- Phase 1 is C++ in the node.
- The #4123 opcode shape is the base for phase 2.
- Falcon waits, but the door stays open.
- Phase 2 needs neither SegWit nor MWEB, unless the measurement says otherwise (2026-12-16).
- Algorithm bytes and context string follow dips #12. Phase 2 gets an address format (2026-12-16).
- Phase 2 fixes the 80-bit weakness.
- Mainnet is the target for phase 2, with a testnet rehearsal first (2026-12-07).
- ML-DSA comes from `mldsa-native`, which also has ML-DSA-87. No PQClean (2026-12-07). Falcon is out of the first activation. Which SLH-DSA verifier to use is open: `slhdsa-c` says not to rely on it, and dips #12 proposes an unaudited one written for the tree.

Proposed (open to change):

- A bare `TX_PQ` output, chosen over P2SH-256 and over enabling segwit, with sigops charged at spend.
- A height-gated activation, not miner signalling.
- Raccoon-G stays out of phase 1.
- A new branch from the `v1.4.0` tag in a new worktree, not from `fix/lwma-weights` or `1.5.0-dev`. The `v1.4.0..1.5.0-dev` range is 15 commits we haven't audited.
- Flag bits chosen by inspection, not copied from the reference.
- The reference's 8,100-byte scriptSig exemption for `TX_PQ` spends.
