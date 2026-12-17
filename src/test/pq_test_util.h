// Copyright (c) 2026 The Whippet Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_TEST_PQ_TEST_UTIL_H
#define BITCOIN_TEST_PQ_TEST_UTIL_H

#include "pqcarrier.h"
#include "pqcrypto.h"
#include "pubkey.h"
#include "script/script.h"
#include "script/standard.h"
#include "utilstrencodings.h"

#include <algorithm>
#include <string>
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

// ---- Carrier version 1, for tests only ----
//
// Ed's first layout. Its redeem script is five OP_DROP and an OP_TRUE, so anyone who sees TX_C can spend the
// output: the node no longer builds it. These write the same bytes the node's v1 builder did, to give the v1
// parser and the policy tests something to read.

inline CScript V1Redeem()
{
    return CScript() << OP_DROP << OP_DROP << OP_DROP << OP_DROP << OP_DROP << OP_TRUE;
}

inline CScript V1OutputScript()
{
    return GetScriptForDestination(CScriptID(V1Redeem()));
}

/** Parts a version 1 carrier needs: 1,560 bytes each. Zero for a payload v1 could not encode. */
inline size_t V1PartCount(const PQPayload& p)
{
    if (p.pubkey.size() != PQPubKeySize(p.scheme) || p.sig.empty() || p.pubkey.size() + p.sig.size() > 0xffff)
        return 0;
    return (p.pubkey.size() + p.sig.size() + 1559) / 1560;
}

/** One version 1 reveal scriptSig per part: <TAG8> <HDR8> <CHUNK0..2> <redeemScript>. */
inline std::vector<CScript> V1ScriptSigs(const PQPayload& p)
{
    std::vector<CScript> parts;
    const size_t count = V1PartCount(p);
    Bytes all(p.pubkey);
    all.insert(all.end(), p.sig.begin(), p.sig.end());
    const std::string tag = std::string(PQTag(p.scheme)) + "FULL";
    for (size_t i = 0; i < count; i++) {
        const size_t off = i * 1560;
        const size_t end = std::min(off + 1560, all.size());
        const Bytes data(all.begin() + off, all.begin() + end);
        unsigned char h[8] = {1, (unsigned char)i, (unsigned char)count, 0, (unsigned char)(p.pubkey.size() >> 8), (unsigned char)p.pubkey.size(),
                              (unsigned char)(all.size() >> 8), (unsigned char)all.size()};
        CScript s;
        s << Bytes(tag.begin(), tag.end()) << Bytes(h, h + 8);
        for (size_t c = 0; c < 3; c++) {
            const size_t a = std::min(c * 520, data.size());
            const size_t b = std::min(a + 520, data.size());
            s << Bytes(data.begin() + a, data.begin() + b);
        }
        const CScript redeem = V1Redeem();
        s << Bytes(redeem.begin(), redeem.end());
        parts.push_back(s);
    }
    return parts;
}

} // namespace pqtest

#endif // BITCOIN_TEST_PQ_TEST_UTIL_H
