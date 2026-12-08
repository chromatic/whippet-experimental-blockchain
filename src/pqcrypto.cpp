// Copyright (c) 2026 The Whippet Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "pqcrypto.h"

#include "random.h"
#include "support/cleanse.h"

#include "crypto/mldsa/mldsa_native.h"

#include <algorithm>
#include <stdint.h>

// The header #undefs its prefix macro, so name the ML-DSA-44 entry points here.
#define MLDSA44_FN(sym) PQCP_MLDSA_NATIVE_MLDSA44_##sym

namespace {

const size_t MLDSA44_SEED_SIZE = MLDSA_SEEDBYTES;
const size_t MLDSA44_PUB_SIZE = MLDSA44_PUBLICKEYBYTES;
const size_t MLDSA44_PRIV_SIZE = MLDSA44_SECRETKEYBYTES;
const size_t MLDSA44_SIG_SIZE = MLDSA44_BYTES;

const size_t FALCON512_PUB_SIZE = 897;

typedef std::vector<unsigned char> Bytes;

// mldsa-native takes NULL for an empty buffer, and &v[0] on an empty vector is undefined.
const uint8_t* DataOrNull(const Bytes& v)
{
    return v.empty() ? NULL : &v[0];
}

} // namespace

// mldsa-native asks the embedding code for this (see crypto/mldsa/VENDORED.md).
extern "C" int randombytes(uint8_t* out, size_t outlen)
{
    while (outlen > 0) {
        const size_t n = std::min<size_t>(outlen, 32);
        GetStrongRandBytes(out, (int)n);
        out += n;
        outlen -= n;
    }
    return 0;
}

size_t PQPubKeySize(PQScheme scheme)
{
    switch (scheme) {
    case PQScheme::FALCON512:
        return FALCON512_PUB_SIZE;
    case PQScheme::DILITHIUM2:
        return MLDSA44_PUB_SIZE;
    }
    return 0;
}

bool PQSchemeHasCrypto(PQScheme scheme)
{
    return scheme == PQScheme::DILITHIUM2;
}

bool PQKeyPairFromSeed(PQScheme scheme, const Bytes& seed, Bytes& pub, Bytes& priv)
{
    pub.clear();
    priv.clear();
    if (!PQSchemeHasCrypto(scheme) || seed.size() != MLDSA44_SEED_SIZE)
        return false;
    Bytes p(MLDSA44_PUB_SIZE), s(MLDSA44_PRIV_SIZE);
    if (MLDSA44_FN(keypair_internal)(&p[0], &s[0], &seed[0]) != 0) {
        memory_cleanse(&s[0], s.size());
        return false;
    }
    pub.swap(p);
    priv.swap(s);
    return true;
}

bool PQGenerateKeyPair(PQScheme scheme, Bytes& pub, Bytes& priv)
{
    pub.clear();
    priv.clear();
    if (!PQSchemeHasCrypto(scheme))
        return false;
    Bytes seed(MLDSA44_SEED_SIZE);
    if (randombytes(&seed[0], seed.size()) != 0)
        return false;
    bool ok = PQKeyPairFromSeed(scheme, seed, pub, priv);
    memory_cleanse(&seed[0], seed.size());
    return ok;
}

bool PQSign(PQScheme scheme, const Bytes& priv, const Bytes& msg, const Bytes& ctx, Bytes& sig)
{
    sig.clear();
    if (!PQSchemeHasCrypto(scheme) || priv.size() != MLDSA44_PRIV_SIZE || ctx.size() > PQ_MAX_CONTEXT_SIZE)
        return false;
    Bytes out(MLDSA44_SIG_SIZE);
    if (MLDSA44_FN(signature)(&out[0], DataOrNull(msg), msg.size(), DataOrNull(ctx), ctx.size(), &priv[0]) != 0)
        return false;
    sig.swap(out);
    return true;
}

bool PQSign(PQScheme scheme, const Bytes& priv, const uint256& msg32, Bytes& sig)
{
    return PQSign(scheme, priv, Bytes(msg32.begin(), msg32.end()), Bytes(), sig);
}

bool PQVerify(PQScheme scheme, const Bytes& pub, const Bytes& msg, const Bytes& ctx, const Bytes& sig)
{
    if (!PQSchemeHasCrypto(scheme) || pub.size() != MLDSA44_PUB_SIZE || sig.size() != MLDSA44_SIG_SIZE || ctx.size() > PQ_MAX_CONTEXT_SIZE)
        return false;
    return MLDSA44_FN(verify)(&sig[0], DataOrNull(msg), msg.size(), DataOrNull(ctx), ctx.size(), &pub[0]) == 0;
}

bool PQVerify(PQScheme scheme, const Bytes& pub, const uint256& msg32, const Bytes& sig)
{
    return PQVerify(scheme, pub, Bytes(msg32.begin(), msg32.end()), Bytes(), sig);
}
