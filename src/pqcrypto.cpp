// Copyright (c) 2026 The Whippet Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "pqcrypto.h"

#include "random.h"
#include "support/cleanse.h"

#include "crypto/falcon512_verify.h"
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

const size_t FALCON512_PUB_SIZE = FALCON512_VERIFY_PUBLICKEY_BYTES;
// The shortest and longest signature the verifier can accept: 0x39, a 40-byte nonce, and at
// least one byte of s2, up to the padded size. Falcon512Verify checks the rest.
const size_t FALCON512_MIN_SIG_SIZE = 42;
const size_t FALCON512_MAX_SIG_SIZE = FALCON512_VERIFY_PADDED_SIG_BYTES;

typedef std::vector<unsigned char> Bytes;

// The one list of schemes. A new scheme is a new row here and an enum value.
struct SchemeInfo {
    PQScheme scheme;
    const char* name; // the RPC spelling
    const char* tag;  // four ASCII bytes in the commitment and reveal tags
    size_t pubKeySize;
    bool canSign;   // key generation and signing
    bool canVerify;
};

const SchemeInfo SCHEMES[] = {
    {PQScheme::FALCON512, "falcon512", "FLC1", FALCON512_PUB_SIZE, false, true},
    {PQScheme::DILITHIUM2, "dilithium2", "DIL2", MLDSA44_PUB_SIZE, true, true},
};

const SchemeInfo* Find(PQScheme scheme)
{
    for (size_t i = 0; i < sizeof(SCHEMES) / sizeof(SCHEMES[0]); i++) {
        if (SCHEMES[i].scheme == scheme)
            return &SCHEMES[i];
    }
    return NULL;
}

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

const std::vector<PQScheme>& PQAllSchemes()
{
    static const std::vector<PQScheme> all = [] {
        std::vector<PQScheme> v;
        for (size_t i = 0; i < sizeof(SCHEMES) / sizeof(SCHEMES[0]); i++)
            v.push_back(SCHEMES[i].scheme);
        return v;
    }();
    return all;
}

const char* PQSchemeName(PQScheme scheme)
{
    const SchemeInfo* info = Find(scheme);
    return info ? info->name : "";
}

bool PQSchemeFromName(const std::string& name, PQScheme& scheme)
{
    for (size_t i = 0; i < sizeof(SCHEMES) / sizeof(SCHEMES[0]); i++) {
        if (name == SCHEMES[i].name) {
            scheme = SCHEMES[i].scheme;
            return true;
        }
    }
    return false;
}

const char* PQTag(PQScheme scheme)
{
    const SchemeInfo* info = Find(scheme);
    return info ? info->tag : "";
}

size_t PQPubKeySize(PQScheme scheme)
{
    const SchemeInfo* info = Find(scheme);
    return info ? info->pubKeySize : 0;
}

bool PQSchemeCanSign(PQScheme scheme)
{
    const SchemeInfo* info = Find(scheme);
    return info && info->canSign;
}

bool PQSchemeCanVerify(PQScheme scheme)
{
    const SchemeInfo* info = Find(scheme);
    return info && info->canVerify;
}

bool PQKeyPairFromSeed(PQScheme scheme, const Bytes& seed, Bytes& pub, Bytes& priv)
{
    pub.clear();
    priv.clear();
    if (!PQSchemeCanSign(scheme) || seed.size() != MLDSA44_SEED_SIZE)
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
    if (!PQSchemeCanSign(scheme))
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
    if (!PQSchemeCanSign(scheme) || priv.size() != MLDSA44_PRIV_SIZE || ctx.size() > PQ_MAX_CONTEXT_SIZE)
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
    if (!PQSchemeCanVerify(scheme))
        return false;
    switch (scheme) {
    case PQScheme::FALCON512:
        // Falcon takes no context string.
        if (pub.size() != FALCON512_PUB_SIZE || !ctx.empty() || sig.size() < FALCON512_MIN_SIG_SIZE || sig.size() > FALCON512_MAX_SIG_SIZE)
            return false;
        return Falcon512Verify(&pub[0], pub.size(), DataOrNull(msg), msg.size(), &sig[0], sig.size());
    case PQScheme::DILITHIUM2:
        if (pub.size() != MLDSA44_PUB_SIZE || sig.size() != MLDSA44_SIG_SIZE || ctx.size() > PQ_MAX_CONTEXT_SIZE)
            return false;
        return MLDSA44_FN(verify)(&sig[0], DataOrNull(msg), msg.size(), DataOrNull(ctx), ctx.size(), &pub[0]) == 0;
    }
    return false;
}

bool PQVerify(PQScheme scheme, const Bytes& pub, const uint256& msg32, const Bytes& sig)
{
    return PQVerify(scheme, pub, Bytes(msg32.begin(), msg32.end()), Bytes(), sig);
}
