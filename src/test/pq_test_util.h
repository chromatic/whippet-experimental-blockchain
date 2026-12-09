// Copyright (c) 2026 The Whippet Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_TEST_PQ_TEST_UTIL_H
#define BITCOIN_TEST_PQ_TEST_UTIL_H

#include "pqcarrier.h"
#include "pqcrypto.h"
#include "script/script.h"
#include "utilstrencodings.h"

#include <vector>

/** Fixtures shared by the post-quantum tests. */
namespace pqtest {

typedef std::vector<unsigned char> Bytes;

/** The 20-byte hash behind every P2PKH script and address these tests use. */
static const char* const KEYHASH_HEX = "00112233445566778899aabbccddeeff00112233";

/**
 * A byte pattern that changes across 256-byte and 520-byte boundaries, so a
 * chunking mistake moves a byte somewhere a comparison notices.
 */
inline Bytes Pattern(size_t n, unsigned char seed)
{
    Bytes b(n);
    for (size_t i = 0; i < n; i++)
        b[i] = (unsigned char)(seed + i * 7 + i / 256);
    return b;
}

/** A payload with a scheme-sized public key and a signature of sigLen bytes. */
inline PQPayload MakePayload(PQScheme scheme, size_t sigLen)
{
    PQPayload p;
    p.scheme = scheme;
    p.pubkey = Pattern(PQPubKeySize(scheme), 0x11);
    p.sig = Pattern(sigLen, 0x77);
    return p;
}

inline CScript P2PKH()
{
    CScript s;
    s << OP_DUP << OP_HASH160 << ParseHex(KEYHASH_HEX) << OP_EQUALVERIFY << OP_CHECKSIG;
    return s;
}

} // namespace pqtest

#endif // BITCOIN_TEST_PQ_TEST_UTIL_H
