// Copyright (c) 2026 The Whippet Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQCRYPTO_H
#define BITCOIN_PQCRYPTO_H

#include "uint256.h"

#include <stddef.h>
#include <string>
#include <vector>

/**
 * Post-quantum signature schemes that Phase 1 knows about.
 *
 * DILITHIUM2 is implemented as FIPS 204 ML-DSA-44 (vendored mldsa-native).
 * Whether Ed Tubbs's "DIL2" carriers use the same scheme is an open question
 * (doc/pq-phase1.md). FALCON512 is verify-only: the node checks Falcon-512
 * signatures but has no way to generate a key or sign.
 */
enum class PQScheme {
    FALCON512,
    DILITHIUM2,
};

/**
 * Every scheme the node knows, in a fixed order. Code that must treat all
 * schemes alike (parsing a tag, naming a scheme in an RPC) loops over this
 * instead of listing them, so a new scheme is one new row in pqcrypto.cpp.
 */
const std::vector<PQScheme>& PQAllSchemes();

/** The RPC spelling: "falcon512" or "dilithium2". Empty for a value that is not a scheme. */
const char* PQSchemeName(PQScheme scheme);

/** The inverse of PQSchemeName. False, with scheme untouched, for an unknown name. */
bool PQSchemeFromName(const std::string& name, PQScheme& scheme);

/** The four-byte tag as ASCII: "FLC1" for Falcon-512, "DIL2" for Dilithium2. Empty for a value that is not a scheme. */
const char* PQTag(PQScheme scheme);

/** Public key size in bytes. */
size_t PQPubKeySize(PQScheme scheme);

/** True if the node can generate keys and sign for this scheme. */
bool PQSchemeCanSign(PQScheme scheme);

/** True if the node can verify signatures for this scheme. */
bool PQSchemeCanVerify(PQScheme scheme);

/** Longest context string FIPS 204 allows. */
static const size_t PQ_MAX_CONTEXT_SIZE = 255;

/** Generate a key pair from the node's strong random source. False if the scheme cannot sign. */
bool PQGenerateKeyPair(PQScheme scheme, std::vector<unsigned char>& pub, std::vector<unsigned char>& priv);

/** Deterministic key generation from a 32-byte seed. False for a wrong seed length or a scheme that cannot sign. */
bool PQKeyPairFromSeed(PQScheme scheme, const std::vector<unsigned char>& seed, std::vector<unsigned char>& pub, std::vector<unsigned char>& priv);

/**
 * Sign msg under a context string (FIPS 204 pure signing). False for a scheme
 * that cannot sign, a wrong key length, or a context over PQ_MAX_CONTEXT_SIZE.
 */
bool PQSign(PQScheme scheme, const std::vector<unsigned char>& priv, const std::vector<unsigned char>& msg, const std::vector<unsigned char>& ctx, std::vector<unsigned char>& sig);

/** Sign a 32-byte message with the empty context. */
bool PQSign(PQScheme scheme, const std::vector<unsigned char>& priv, const uint256& msg32, std::vector<unsigned char>& sig);

/**
 * Verify a signature. Returns false for a scheme that cannot verify and for any
 * wrong key, signature, or context length, without calling the library.
 */
bool PQVerify(PQScheme scheme, const std::vector<unsigned char>& pub, const std::vector<unsigned char>& msg, const std::vector<unsigned char>& ctx, const std::vector<unsigned char>& sig);

/** Verify a signature over a 32-byte message with the empty context. */
bool PQVerify(PQScheme scheme, const std::vector<unsigned char>& pub, const uint256& msg32, const std::vector<unsigned char>& sig);

#endif // BITCOIN_PQCRYPTO_H
