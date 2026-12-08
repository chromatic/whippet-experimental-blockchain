// Copyright (c) 2026 The Whippet Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQCOMMIT_H
#define BITCOIN_PQCOMMIT_H

#include "pqcrypto.h"
#include "script/script.h"
#include "uint256.h"

#include <vector>

/**
 * Ed Tubbs's tagged OP_RETURN commitment: 0x6a 0x24 <tag4> <commitment32>.
 * The 0x24 is a direct push of 36 bytes (the tag plus the commitment).
 */
static const size_t PQ_COMMIT_SCRIPT_SIZE = 38;

/** The four-byte tag as ASCII: "FLC1" for Falcon-512, "DIL2" for Dilithium2. */
const char* PQTag(PQScheme scheme);

/** SHA256(public_key || signature). The two parts are hashed as one byte string. */
uint256 PQCommitment(const std::vector<unsigned char>& pub, const std::vector<unsigned char>& sig);

/** The 38-byte commitment output script. */
CScript PQCommitmentScript(PQScheme scheme, const uint256& commitment);

/**
 * Parse a commitment script. Only the canonical 38 bytes parses: exact size,
 * OP_RETURN and a direct push of 36, then a known upper-case tag. On failure
 * the outputs are left untouched.
 */
bool PQParseCommitmentScript(const CScript& script, PQScheme& scheme, uint256& commitment);

#endif // BITCOIN_PQCOMMIT_H
