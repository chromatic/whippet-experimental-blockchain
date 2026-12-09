// Copyright (c) 2026 The Whippet Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQCARRIER_H
#define BITCOIN_PQCARRIER_H

#include "pqcrypto.h"
#include "script/script.h"

#include <string>
#include <vector>

/**
 * Ed Tubbs's P2SH carrier: TX_C pays outputs whose redeem script is five
 * OP_DROP and an OP_TRUE, and TX_R spends them. A reveal scriptSig is six
 * pushes:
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

/** The carrier redeem script: five OP_DROP, then OP_TRUE. */
CScript PQCarrierRedeemScript();

/** The 23-byte P2SH output script for a carrier output. */
CScript PQCarrierOutputScript();

/**
 * Number of carrier parts (one reveal input each) the payload needs, from its
 * length. Zero for a payload that cannot be encoded: a public key that is not
 * the scheme's size, an empty signature, or a total over PQ_CARRIER_FULL_LEN_MAX (65,535) bytes.
 */
size_t PQCarrierPartCount(const PQPayload& payload);

/** One reveal scriptSig per part, in index order. Empty if PQCarrierPartCount is zero. */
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

#endif // BITCOIN_PQCARRIER_H
