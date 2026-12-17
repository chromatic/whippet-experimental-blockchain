// Copyright (c) 2026 The Whippet Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQCARRIER_H
#define BITCOIN_PQCARRIER_H

#include "amount.h"
#include "pqcrypto.h"
#include "primitives/transaction.h"
#include "script/script.h"
#include "uint256.h"

#include <string>
#include <vector>

/**
 * Ed Tubbs's P2SH carrier, version 1. This layout is read only now: its redeem
 * script is five OP_DROP and an OP_TRUE, so anyone who sees TX_C can spend the
 * carrier outputs before the owner reveals. The node parses v1 reveals, such as
 * the two on mainnet, and builds only version 2 (below). A v1 reveal scriptSig
 * is six pushes:
 *
 *   <TAG8> <HDR8> <CHUNK0> <CHUNK1> <CHUNK2> <redeemScript>
 *
 * TAG8 is the scheme tag plus "FULL" (for example "FLC1FULL"). HDR8 is:
 *
 *   byte 0     version (0x01)
 *   byte 1     part_index, zero-based
 *   byte 2     part_total
 *   byte 3     reserved (0x00)
 *   bytes 4-5  pk_len, big-endian
 *   bytes 6-7  full_len (pk_len plus signature length), big-endian
 *
 * The payload is public_key || signature. It is cut into parts of at most
 * 1,560 bytes, one part per carrier input. Each part is cut into three chunks
 * of at most 520 bytes. Unused chunk slots are empty pushes (OP_0).
 */
struct PQPayload {
    PQScheme scheme;
    std::vector<unsigned char> pubkey;
    std::vector<unsigned char> sig;

    PQPayload() : scheme(PQScheme::FALCON512) {}
};

/** The largest public key plus signature a carrier can describe: full_len is a 16-bit field. */
static const size_t PQ_CARRIER_FULL_LEN_MAX = 0xffff;

/**
 * Version 1 builders, retired. Anyone who sees TX_C can spend a version 1 carrier output, so these fail closed,
 * as Ed's do: an empty script, zero parts, and no scriptSigs. They stay so that code that calls them gets a
 * refusal and not a missing symbol. Use the version 2 functions below. PQParseCarrier still reads version 1
 * reveals, such as the two on mainnet.
 */
CScript PQCarrierRedeemScript();
CScript PQCarrierOutputScript();
size_t PQCarrierPartCount(const PQPayload& payload);
std::vector<CScript> PQCarrierScriptSigs(const PQPayload& payload);

/**
 * True if the scriptSig starts with a direct push of a known reveal tag
 * ("FLC1FULL" or "DIL2FULL"). It's a cheap filter for finding carrier inputs
 * in a transaction. PQParseCarrier is what judges whether the part is valid.
 */
bool PQLooksLikeCarrierScriptSig(const CScript& scriptSig);

/**
 * Reassemble a payload from reveal scriptSigs, given in any order. Strict:
 * a malformed or non-canonical carrier fails with a message in error and
 * leaves out untouched.
 */
bool PQParseCarrier(const std::vector<CScript>& scriptSigs, PQPayload& out, std::string& error);

/**
 * Carrier version 2 (Ed Tubbs's sender-signed layout). The redeem script of each part holds the sender's key and
 * the hashes of the part's data, so only the sender can spend a carrier output, and a spender can't change the
 * data. The redeem script is 211 bytes:
 *
 *   <sender key, 33 bytes> OP_CHECKSIGVERIFY
 *   OP_SHA256 <hash of chunk 2> OP_EQUALVERIFY
 *   OP_SHA256 <hash of chunk 1> OP_EQUALVERIFY
 *   OP_SHA256 <hash of chunk 0> OP_EQUALVERIFY
 *   OP_SHA256 <hash of HDR8>    OP_EQUALVERIFY
 *   OP_SHA256 <hash of TAG8>    OP_EQUALVERIFY
 *   OP_TRUE
 *
 * A reveal scriptSig is seven pushes:
 *
 *   <TAG8> <HDR8> <CHUNK0> <CHUNK1> <CHUNK2> <sender signature> <redeemScript>
 *
 * HDR8 is the version 1 header with two changes. Byte 0 is 0x02, and byte 3 is restore_index, the index of the
 * TX_BASE output that got the carrier value back (0 when it came from output 0). Every part carries the same
 * restore_index. Chunks are at most 445 bytes, so a part holds 1,335. One-byte chunks of 1 to 16 and 0x81 are
 * pushed with OP_1 to OP_16 and OP_1NEGATE, because the standard flags require minimal pushes.
 *
 * The part functions below take the whole public key and signature, and a part index, as Ed's do. They don't
 * check the public key against the scheme's size, because the payload parser does that. The v1 functions above
 * stay until the RPCs move to v2.
 */
static const size_t PQ_CARRIER_V2_CHUNK_MAX = 445;
static const size_t PQ_CARRIER_V2_PART_MAX = 3 * PQ_CARRIER_V2_CHUNK_MAX; // 1,335
static const size_t PQ_CARRIER_V2_SCRIPTSIG_MAX = 1650;

struct PQCarrierHeader {
    unsigned version;       // 2
    unsigned part_index;    // zero-based
    unsigned part_total;
    unsigned restore_index; // TX_BASE output that got the carrier value back
    unsigned pk_len;
    unsigned full_len;      // pk_len plus the signature length
};

/** Parts needed for a payload of this many bytes. Zero for none, or for more than 65,535. */
size_t PQCarrierPartCountV2(size_t fullLen);

/** The 211-byte redeem script of one part. False if the arguments can't make a part (see PQCarrierPartScriptSigV2). */
bool PQCarrierPartRedeemScriptV2(PQScheme scheme, const std::vector<unsigned char>& pubkey, const std::vector<unsigned char>& sig,
                                 size_t partIndex, unsigned restoreIndex, const std::vector<unsigned char>& senderPubKey, CScript& redeemOut);

/**
 * The reveal scriptSig of one part. senderSig is the DER signature plus the SIGHASH_ALL byte, made over TX_R with
 * this part's redeem script as the script code. False if the part index is not below the part count, the
 * signature is empty or longer than 65,535 bytes in total, restore_index is over 255, the sender key is not a
 * valid compressed key, senderSig does not end in SIGHASH_ALL, or the result is over 1,650 bytes.
 */
bool PQCarrierPartScriptSigV2(PQScheme scheme, const std::vector<unsigned char>& pubkey, const std::vector<unsigned char>& sig,
                              size_t partIndex, unsigned restoreIndex, const std::vector<unsigned char>& senderPubKey,
                              const std::vector<unsigned char>& senderSig, CScript& scriptSigOut);

struct PQCarrierPartV2 {
    PQScheme scheme;
    PQCarrierHeader header;
    std::vector<unsigned char> data; // this part's slice of public_key || signature
    std::vector<unsigned char> senderPubKey;
    std::vector<unsigned char> senderSig;
    CScript redeem;

    PQCarrierPartV2() : scheme(PQScheme::FALCON512) { header.version = header.part_index = header.part_total = header.restore_index = header.pk_len = header.full_len = 0; }
};

/**
 * Strictly parse one v2 part. It checks the layout, the header against the data, that the signature ends in
 * SIGHASH_ALL, that the redeem script is the one the pushes require, and that the scriptSig is canonical. It does
 * not run the signature: script verification does that. A redeem script for any valid key passes, because the
 * P2SH hash in TX_C's output is what ties a part to its sender. On failure error says why and out is unspecified.
 */
bool PQParseCarrierPartV2(const CScript& scriptSig, PQCarrierPartV2& out, std::string& error);

/** True for a 33-byte compressed secp256k1 public key that is on the curve. */
bool PQValidSenderKey(const std::vector<unsigned char>& key);

/**
 * A 73-byte stand-in for the sender's signature (0x30 0x44, then 0x01s, ending in SIGHASH_ALL). 73 is the
 * longest a DER signature plus the hash type byte can be, so it is the size to use when estimating a fee. It
 * does not verify.
 */
std::vector<unsigned char> PQDummySenderSigV2();

/**
 * The reveal scriptSig of one part before the sender has signed: six pushes, the signature push left out.
 * <TAG8> <HDR8> <CHUNK0> <CHUNK1> <CHUNK2> <redeemScript>. The arguments and the failures are those of
 * PQCarrierPartScriptSigV2, without senderSig.
 */
bool PQCarrierPartUnsignedScriptSigV2(PQScheme scheme, const std::vector<unsigned char>& pubkey, const std::vector<unsigned char>& sig,
                                      size_t partIndex, unsigned restoreIndex, const std::vector<unsigned char>& senderPubKey,
                                      CScript& scriptSigOut);

/**
 * Put the sender's signature into an unsigned part, and parse the result strictly (PQParseCarrierPartV2), so a
 * part that does not hold together is refused here and not at relay. senderSig must end in SIGHASH_ALL.
 */
bool PQCarrierPartAddSignatureV2(const CScript& unsignedScriptSig, const std::vector<unsigned char>& senderSig, CScript& scriptSigOut, std::string& error);

/** The carrier version of a reveal scriptSig, from its header byte: 1 or 2. Zero if it is not carrier-shaped. */
unsigned PQCarrierScriptSigVersion(const CScript& scriptSig);

/** What a signer needs for one input of an unsigned reveal. */
struct PQRevealInputV2 {
    CScript redeem;                          // the script code the sender signs under
    std::vector<unsigned char> senderKey;    // the key that has to sign
    uint256 sighash;                         // legacy SIGHASH_ALL of the reveal for this input, in raw digest order
};

/**
 * For each input of an unsigned reveal (every input an unsigned v2 part), the redeem script, the sender key, and
 * the hash to sign. Each part is checked as PQCarrierPartAddSignatureV2 checks it. On failure error says which
 * input and why.
 */
bool PQRevealInputsV2(const CTransaction& txr, std::vector<PQRevealInputV2>& inputs, std::string& error);

/**
 * Sign-less finishing of an unsigned reveal: one DER signature per input, in input order, each from the sender
 * key of that input. A signature with no hash type byte gets SIGHASH_ALL appended. Each one must verify against
 * the input's hash and be low-S, or the reveal would not relay. txr is changed only on success.
 */
bool PQFinishRevealV2(CMutableTransaction& txr, const std::vector<std::vector<unsigned char> >& senderSigs, std::string& error);

/**
 * The pure ML-DSA-44 context that goes with a carrier header version: empty for 1, the ASCII string
 * "dogecoin-pqc-commitment-v1" (no NUL) for 2. False for any other version, with ctx untouched. Falcon-512 has
 * no context. The Phase 2 opcode has its own, "dogecoin-checksigpq-v1", and it is not interchangeable with
 * either.
 */
bool PQContextForCarrierVersion(unsigned version, std::vector<unsigned char>& ctx);

/**
 * Reassemble a payload from the v2 reveal scriptSigs, given in any order. Every part must parse
 * (PQParseCarrierPartV2) and agree on the tag, part_total, restore_index, pk_len, and full_len. The part indexes
 * must be 0 to part_total - 1, and pk_len must be the scheme's public key size. header is part 0's. On failure
 * error says why and the outputs are untouched.
 */
bool PQParseCarrierV2(const std::vector<CScript>& scriptSigs, PQPayload& payload, PQCarrierHeader& header, std::string& error);

/**
 * Ed's input 0 rule: TX_C's input 0 is a P2PKH spend of previousScript with a compressed key and a SIGHASH_ALL
 * signature. It looks at the scriptSig and the script only. The caller still has to run the signature.
 */
bool PQCheckInput0(const CTransaction& txc, const CScript& previousScript);

/**
 * Check TX_R against TX_C and rebuild TX_BASE. TX_C has one commitment output, at an index above 0 and worth 0,
 * and every output after it is a carrier (at most 255). TX_R spends all of them, once each, with v2 parts whose
 * redeem scripts hash to the outputs they spend, and the payload they carry must hash to the commitment, under
 * the commitment's scheme. TX_R inputs that spend nothing of TX_C's carriers are ignored. TX_BASE is TX_C with
 * empty scriptSigs, without the commitment and carrier outputs, and with the carrier value added to the output
 * at header.restore_index. carrierCost is that value. This does not run the sender signatures: script
 * verification does. On failure error says why and the outputs are untouched.
 */
bool PQVerifyAndReconstructTxBaseV2(const CTransaction& txc, const CTransaction& txr, PQPayload& payload, PQCarrierHeader& header,
                                    CMutableTransaction& txBase, CAmount& carrierCost, std::string& error);

#endif // BITCOIN_PQCARRIER_H
