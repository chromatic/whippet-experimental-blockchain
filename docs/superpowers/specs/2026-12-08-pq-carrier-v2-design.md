# Carrier v2: porting Ed's sender-signed carrier into Phase 1

Status: draft for review. Nothing here is built.
Date: 2026-12-08.
Base: `pq-falcon-verify` (PR #10), because #12 may still be dropped.
Source: Ed Tubbs's core branch at `edtubbs/dogecoin@74dc6b8659`, and the wallet, RPC, and Qt port on top of it at `xanimo/dogecoin@88c4edb7b8`. File and line references below are to `src/pqc/pqc_commitment.{h,cpp}` at `74dc6b8659`, unless a path says otherwise.

## In short

Our Phase 1 carrier is Ed's v1 layout. Its redeem script is five `OP_DROP` and an `OP_TRUE`, so anyone who sees TX_C can spend the carrier outputs before the owner reveals. Ed's branch has dropped v1 for a v2 layout that makes the sender sign. We should port v2, because shipping a carrier we know can be swept would teach us the wrong things.

The port changes more than the script. The reveal now needs a signature from the key that signed input 0 of TX_C. Our reveal RPC is stateless and holds no keys. The plan below splits the reveal into a stateless build step that returns the hashes to sign and a signing step that takes either the wallet key or signatures from outside. The Qt wallet gets a transaction-type choice on the Send dialog. The first version of it reads PQ keys from a file, because storing them in `wallet.dat` is a separate decision.

## Why change v1 at all?

A v1 carrier output pays to the hash of `OP_DROP x5 OP_TRUE`. Every v1 carrier output has the same script. That script needs no signature. After TX_C is broadcast, any node or miner can build a spend of those outputs and take the carrier value. The reveal never happens, so the commitment is never opened.

The cost of one carrier is small (1 WHT per part at our minimum), so this is not a theft story. It is a reliability story. A reveal that anyone can pre-empt is a reveal you can't count on. The point of the commit-then-reveal flow is that the owner chooses when to open it.

Ed's v2 fixes this by putting the sender's key in the redeem script. It is the same key that signed input 0 of TX_C, so the reveal is bound to the person who made the commitment.

## What is v2?

The redeem script for one carrier part is 211 bytes:

```
<sender key, 33 bytes> OP_CHECKSIGVERIFY
OP_SHA256 <hash of chunk 2> OP_EQUALVERIFY
OP_SHA256 <hash of chunk 1> OP_EQUALVERIFY
OP_SHA256 <hash of chunk 0> OP_EQUALVERIFY
OP_SHA256 <hash of HDR8>    OP_EQUALVERIFY
OP_SHA256 <hash of TAG8>    OP_EQUALVERIFY
OP_TRUE
```

The reveal scriptSig has seven pushes, in this order:

```
<TAG8> <HDR8> <CHUNK0> <CHUNK1> <CHUNK2> <sender signature> <redeemScript>
```

The signature sits on top of the stack when the redeem script starts, so `OP_CHECKSIGVERIFY` consumes it first. Then each hash check consumes one data push, from the last chunk down to the tag. Because each carrier output pays to the hash of its own redeem script, and that script commits to the part's data, a third party can't change a chunk, can't reorder parts, and can't redirect the spend. The sender's signature uses `SIGHASH_ALL`, so it also fixes the outputs of TX_R.

HDR8 changes in one byte and one meaning:

| Byte | v1 | v2 |
|---|---|---|
| 0 | version `0x01` | version `0x02` |
| 1 | part_index, zero-based | same |
| 2 | part_total | same |
| 3 | reserved `0x00` | `restore_index`: the TX_BASE output that absorbed the carrier cost |
| 4-5 | pk_len, big-endian | same |
| 6-7 | full_len, big-endian | same |

Chunks shrink from 520 bytes to 445, so a part carries 1,335 bytes instead of 1,560. The 445 is not arbitrary. The largest v2 scriptSig is 9 (tag) + 9 (header) + 3 x 448 (chunks) + 74 (signature) + 213 (redeem script) = 1,649 bytes, which fits under the 1,650-byte limit that our policy tests pin. A 446-byte chunk would not fit.

The part count does not change for either scheme at these sizes. A Dilithium2 payload is 1,312 + 2,420 = 3,732 bytes, which is three parts in v1 (1,560 each) and three in v2 (1,335 each). Falcon-512 is 897 bytes of key plus a signature of up to about 700 bytes, which is two parts in both. I have worked this out by hand and haven't run it, so the test plan includes a check.

The parser is stricter in v2. It requires canonical pushes (a single-byte chunk value of 1 to 16 is pushed as `OP_1` to `OP_16`, and `0x81` as `OP_1NEGATE`), it recomputes the redeem script from the pushes and compares it byte for byte, and it requires the signature to end in `SIGHASH_ALL`. Ed's branch keeps the v1 builders as stubs that always fail, so no one can build a sweepable carrier by accident. We should do the same.

## What breaks in our design?

Three things.

**1. TX_C's carrier outputs now depend on the sender key.** Each carrier output pays to the hash of a redeem script that contains the key, so `createpqcarrier` needs the key before it can build the outputs. The key is the compressed public key in input 0's P2PKH scriptSig, which doesn't exist yet when TX_C is unsigned. So `createpqcarrier` takes a new required argument, `senderpubkeyhex`. If input 0's previous output is available, it checks that the key hashes to the P2PKH script. If it isn't available, the check happens when the reveal is built. Input 0 must be a compressed-key P2PKH spend signed with `SIGHASH_ALL`. That is Ed's rule (`PQCCheckInput0`). The node can't know it until TX_C is signed.

**2. The reveal needs a signature.** Today `createpqreveal` returns a finished TX_R. The doc string says "No signature is needed, because the carrier script is the whole spend." That sentence stops being true. The key that signs is the wallet key for the address behind input 0 of TX_C. The node RPCs we have hold no keys on purpose.

**3. Old reveals must still decode.** PR #12's tests parse the two real mainnet Falcon reveals (blocks 720413 and 720466) through `PQParseCarrier`. Those are v1. The v1 parser stays, for reading only.

## How should the reveal get signed?

Three options.

**A. A wallet-only RPC, as xanimo's branch does (`sendpqcreveal`).** It looks up the sender key in the wallet and signs. It is the least code. It matches the other branch, so interop testing is easy. The cost is that offline signing and hardware keys can't build a reveal at all. Our RPCs also stop being usable on a node without a wallet.

**B. A stateless build step plus an external signing step.** `createpqreveal` returns an unsigned TX_R and, for each input, the 32-byte hash to sign and the redeem script. A second RPC takes the signatures and finishes the scriptSigs. This works offline and with any signer. It is more code. A user with only the wallet has to run two commands.

**C. Both (picked).** B is the core. A is a thin wallet RPC on top of it, which calls B's two steps with a wallet signature. The wallet RPC is where the Qt wallet connects.

The RPC surface for C:

| RPC | Change |
|---|---|
| `createpqcarrier` | Adds `senderpubkeyhex`. Writes version 2 headers. Writes `restore_index` as 0, because our codec takes the carrier cost from the first output. |
| `createpqreveal` | Adds `senderpubkeyhex`. Returns `{hex, sighashes, redeemscripts}` where `hex` has the data pushes but no signature or redeem script yet. |
| `finishpqreveal` (new) | Takes `txhex` and one DER signature per input. Appends the `SIGHASH_ALL` byte if it's missing, checks each signature against its sighash, and returns the finished TX_R. |
| `signpqreveal` (new, wallet) | Takes the unsigned `hex` from `createpqreveal`, signs each input with the wallet key for the sender key, and calls the same finishing code. |
| `decodepqcarrier` | Reads v1 and v2. Reports `version`, and for v2 also `sender_pubkey` and `restore_index`. |
| `signpq`, `verifypq` | Add an optional `carrierversion`, which selects the ML-DSA-44 context (next section). |
| `getpqsighash`, `generatepqkeypair` | No change. |

The fee estimate for TX_R uses a 73-byte dummy signature, the largest a DER signature plus the hash-type byte can be. The real signature is usually a little shorter, so the reveal pays slightly over its target rate.

## Which ML-DSA-44 context goes with which carrier?

The context follows the carrier version. Ed's BIP text (`doc/spec/bip-post-quantum-signature-commitments.mediawiki`, line 107 on `xanimo-dogecoin/pqc-phase1-interop-rpc`) says:

| Carrier header version | Pure ML-DSA-44 context |
|---|---|
| `0x01` | empty |
| `0x02` | the ASCII string `dogecoin-pqc-commitment-v1`, with no terminating NUL |

A third context, `dogecoin-checksigpq-v1`, belongs to the Phase 2 opcode. The three are not interchangeable. Ed's unit test checks that a signature under the opcode context fails the Phase 1 check. The BIP also says earlier experimental v2 signatures made under the opcode context must be regenerated. Falcon-512 has no context at all.

This means the two sources I called a disagreement on PR #10 do not disagree. The C reference describes v1 and the core branch describes v2. Our `signpq` and `verifypq` need to take the context from the carrier version, and today they can't, because there is only one carrier version in the tree.

Commit `9e31dbb26` on #10 got this wrong. It makes the 32-byte overloads sign under the v2 context, but #10 builds only v1 carriers. A DIL2 reveal built from #10 would carry a version `0x01` header and a signature that a conforming v1 verifier rejects. The fix on #10 is to revert to the empty context. The v2 port then adds the context by version:

- `PQContextForCarrierVersion(version)`: empty for 1, `dogecoin-pqc-commitment-v1` for 2, and an error for anything else.
- `signpq` and `verifypq` take an optional `carrierversion` argument. Once the v1 builders are gone, it defaults to 2 for `signpq`. For `verifypq` it must be given when the reveal is v1, and `decodepqcarrier` already reports the version to pass.
- Tests: a signature under each context verifies only under its own version, and the opcode context verifies under neither.

## Does it still pass policy?

The scriptSig is at most 1,649 bytes, so it passes our pinned limit of 1,650 with no change to `IsStandardTx`.

One question is open, and it is xanimo's to answer. I told them (in the PR #10 description) that their P2SH rule can't reject a Phase 1 reveal, because it refuses a spend whose last push is exactly the script `GetScriptForPQ` makes. A five-`OP_DROP` script does not match. The v2 redeem script is different. It starts with a 33-byte push, as `GetScriptForPQ` output does. It would only be refused if the two scripts were byte-identical, which looks impossible (ours has the SHA-256 checks), but I read this from their description of the rule and haven't read `policy.cpp`. The plan is to read it, and then add a test that a v2 reveal passes their policy when the opcode is active.

A second thing to settle is the sender's key. After TX_C is broadcast, the sender's public key is on chain, because input 0 reveals it. A quantum attacker could derive that private key and sweep the carrier outputs before TX_R confirms. So v2 closes the sweep by ordinary observers but does not protect against the attacker this whole project is about. That's inherent, because the reveal has to be signed by something that exists today. The window is the time between TX_C and TX_R, so "reveal now" is the safer default in the UI. Worth saying in the guide.

## What about the Qt wallet?

The Phase 1 design doc listed wallet GUI work as a non-goal. The RPCs were enough. This note reverses that for one screen, because choosing a transaction type is something a person does. A command line makes it easy to get wrong.

I'm reading the request as: let the user choose, on the Send dialog, between an ordinary payment and a PQ-committed one, and leave room for a PQ output type later. If you meant something narrower, such as P2SH versus the Phase 2 bare PQ output only, the dialog below still works, with the middle choice removed.

### The choice

A "Transaction type" combo box on Send Coins, above the recipient list, with three entries:

1. **Standard.** The default. Behaves exactly as today. No PQ widgets are shown.
2. **PQ commitment (P2SH carrier).** Phase 1. TX_C carries the OP_RETURN commitment and the carrier outputs. A reveal follows.
3. **PQ output (`OP_CHECKSIGPQVERIFY`).** Phase 2. Disabled, with a tooltip saying the opcode is not active at the next block height. It becomes available when it is. It does nothing in this PR.

Choosing entry 2 shows a panel:

- **Key.** A Dilithium2 key chosen from a file. Falcon-512 is not listed, because the node can verify it but can't generate or sign.
- **Reveal.** Two options. "Reveal now" sends TX_C, then builds and sends TX_R from the mempool, in one action. "Reveal later" sends TX_C and writes a reveal file (the payload and the sender key's address) to a path the user picks.
- **Cost line.** The number of parts, the value locked in carriers, and the fee for TX_R, shown before the confirmation dialog. For example, "3 carrier outputs of 1 WHT each, returned to the address below less a fee of about X." The figure is computed by the same code the RPCs use, never by a second copy of the arithmetic in the GUI.
- **Return address.** Where the carrier value goes at reveal time. It defaults to a fresh change address.

### Where do the PQ keys live?

This is the biggest open question in the UI. The node stores no PQ keys today. xanimo's Qt stores them in the wallet under their own record prefixes, with an encrypted envelope. That's a wallet-format change. I haven't checked how a wallet from an older version treats the records.

My recommendation is that the first Qt version does not touch `wallet.dat`. It reads and writes a key file, and asks for the path each time. The cost is real. A user can lose the file, and the key is outside the wallet's passphrase. The benefit is that the Qt PR changes no on-disk format, so it can merge without a format decision. If you want keys in the wallet, that is its own design note.

### What can I not promise?

Every build and test run in this branch's history is `--without-gui`. I haven't built the Qt wallet in this tree. I don't know whether the Qt dependencies are installed in the build image. The first step of the Qt work is a `--with-gui` build of #10. Nothing in this section is checked until then. The transaction list also needs icons for the two transaction kinds. xanimo's branch has `tx_pqc_c.png` and `tx_pqc_r.png`. I haven't looked at their licence.

## How do we test it?

1. **Golden vectors from their code.** Build one v2 scriptSig for each scheme from fixed inputs in Ed's builder, and check that ours produces the same bytes. Ed's test data (`src/test/data/pqc_interop_vectors.h`) is the place to start.
2. **Round trip.** Build with `createpqcarrier` and `createpqreveal`, sign with `finishpqreveal`, parse with `decodepqcarrier`, and check that the sender key, part order, and payload come back.
3. **Part counts.** For each scheme and for payload sizes at each boundary (1,334 to 1,336 bytes, and the same at two and three parts), check the part count and that the largest scriptSig is at most 1,650.
4. **Refusals.** A wrong sender key, a changed chunk, a swapped chunk order, a non-canonical push, a signature without `SIGHASH_ALL`, a redeem script that doesn't match its pushes, and a v1 builder call. Each one fails.
5. **Theft test.** With `createpqcarrier` output on a regtest node, try to spend a carrier output with no signature and with another key's signature. Both must fail script verification. This test is the reason for the whole port, so it goes first.
6. **v1 still decodes.** The two mainnet reveals parse and verify as they do today.
7. **Functional.** `pq_phase1.py` moves to v2 and adds a reveal signed from outside the wallet (`finishpqreveal`).
8. **Mutations.** As on #10: make the parser skip the signature check, and make the redeem comparison a no-op. Each must be caught.

## What is not decided?

- **Nothing about the DIL2 context.** It is settled by Ed's spec (see the next section), and it ties the context to the carrier version.
- **Where PQ keys live** (file or wallet). Recommended above: file.
- **`restore_index`.** We write 0. Whether Ed's parser requires that value to match something in TX_C, I haven't read.
- **Whether `sendpqccommitment`-style one-call RPCs belong here.** Ed's branch has wallet RPCs that build and send TX_C in one call. We have the stateless pieces. A wallet RPC that wraps them is a convenience and not required by the Qt flow, so I'd leave it out.

## What happens next?

1. Read xanimo's `policy.cpp` rule and settle the P2SH question.
2. A `--with-gui` build of #10, to find out whether the Qt work is possible in this environment.
3. The theft test and the golden vectors first, then the codec, then the RPCs, then the Qt panel as its own PR.
