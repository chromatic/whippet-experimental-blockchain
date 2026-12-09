// Copyright (c) 2026 The Whippet Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "pqcrypto.h"

#include "data/mldsa44_acvp.json.h"
#include "data/mldsa44_wycheproof.json.h"
#include "data/pq_mainnet_reveals.json.h"

#include "pqcarrier.h"
#include "pqcommit.h"

#include "test/test_bitcoin.h"
#include "uint256.h"
#include "utilstrencodings.h"

#include <boost/test/unit_test.hpp>

#include <set>

#include <univalue.h>

extern UniValue read_json(const std::string& jsondata);

namespace {

typedef std::vector<unsigned char> Bytes;

const uint256 MSG_A = uint256S("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff");
const uint256 MSG_B = uint256S("ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100");

// read_json accepts a top-level array only, so each data file wraps its object in one.
UniValue LoadAcvp()
{
    return read_json(std::string(json_tests::mldsa44_acvp, json_tests::mldsa44_acvp + sizeof(json_tests::mldsa44_acvp)))[0];
}

UniValue LoadWycheproof()
{
    return read_json(std::string(json_tests::mldsa44_wycheproof, json_tests::mldsa44_wycheproof + sizeof(json_tests::mldsa44_wycheproof)))[0];
}

// One signed message under a fresh key.
struct Signed {
    Bytes pub, priv, sig;
};

Signed MakeSigned(const uint256& msg)
{
    Signed s;
    BOOST_REQUIRE(PQGenerateKeyPair(PQScheme::DILITHIUM2, s.pub, s.priv));
    BOOST_REQUIRE(PQSign(PQScheme::DILITHIUM2, s.priv, msg, s.sig));
    return s;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pqcrypto_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(scheme_registry)
{
    const std::vector<PQScheme>& all = PQAllSchemes();
    BOOST_REQUIRE_EQUAL(all.size(), 2u);
    std::set<std::string> names, tags;
    for (size_t i = 0; i < all.size(); i++) {
        const std::string name = PQSchemeName(all[i]);
        PQScheme back = all[(i + 1) % all.size()];
        BOOST_CHECK_MESSAGE(PQSchemeFromName(name, back) && back == all[i], "scheme " << i);
        BOOST_CHECK_EQUAL(std::string(PQTag(all[i])).size(), 4u);
        names.insert(name);
        tags.insert(PQTag(all[i]));
    }
    BOOST_CHECK_EQUAL(names.size(), all.size());
    BOOST_CHECK_EQUAL(tags.size(), all.size());

    // The spellings are part of the RPC and the wire format.
    BOOST_CHECK_EQUAL(std::string(PQSchemeName(PQScheme::FALCON512)), "falcon512");
    BOOST_CHECK_EQUAL(std::string(PQSchemeName(PQScheme::DILITHIUM2)), "dilithium2");
    BOOST_CHECK_EQUAL(std::string(PQTag(PQScheme::FALCON512)), "FLC1");
    BOOST_CHECK_EQUAL(std::string(PQTag(PQScheme::DILITHIUM2)), "DIL2");

    // An unknown name fails and leaves the output alone. Names are exact.
    const char* bad[] = {"", "Falcon512", "falcon", "dilithium2 ", "raccoong"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        PQScheme s = PQScheme::DILITHIUM2;
        BOOST_CHECK_MESSAGE(!PQSchemeFromName(bad[i], s), "'" << bad[i] << "' was accepted");
        BOOST_CHECK(s == PQScheme::DILITHIUM2);
    }
}

BOOST_AUTO_TEST_CASE(sizes_and_capabilities)
{
    BOOST_CHECK_EQUAL(PQPubKeySize(PQScheme::FALCON512), 897u);
    BOOST_CHECK_EQUAL(PQPubKeySize(PQScheme::DILITHIUM2), 1312u);
    // The node verifies Falcon but cannot generate keys or sign with it.
    BOOST_CHECK(!PQSchemeCanSign(PQScheme::FALCON512));
    BOOST_CHECK(PQSchemeCanVerify(PQScheme::FALCON512));
    BOOST_CHECK(PQSchemeCanSign(PQScheme::DILITHIUM2));
    BOOST_CHECK(PQSchemeCanVerify(PQScheme::DILITHIUM2));
}

// Official FIPS 204 vectors (NIST ACVP), ML-DSA-44 only.
BOOST_AUTO_TEST_CASE(mldsa_acvp)
{
    UniValue v = LoadAcvp();

    const UniValue& keygen = v["keygen"].get_array();
    BOOST_REQUIRE_EQUAL(keygen.size(), 25u);
    for (size_t i = 0; i < keygen.size(); i++) {
        Bytes pub, priv;
        BOOST_REQUIRE_MESSAGE(PQKeyPairFromSeed(PQScheme::DILITHIUM2, ParseHex(keygen[i]["seed"].get_str()), pub, priv), "keygen " << i);
        BOOST_CHECK_MESSAGE(HexStr(pub) == keygen[i]["pk"].get_str(), "keygen pk " << i);
        BOOST_CHECK_MESSAGE(HexStr(priv) == keygen[i]["sk"].get_str(), "keygen sk " << i);
    }

    const UniValue& sigver = v["sigver"].get_array();
    BOOST_REQUIRE_EQUAL(sigver.size(), 15u);
    size_t accepted = 0;
    for (size_t i = 0; i < sigver.size(); i++) {
        bool ok = PQVerify(PQScheme::DILITHIUM2, ParseHex(sigver[i]["pk"].get_str()), ParseHex(sigver[i]["msg"].get_str()),
                           ParseHex(sigver[i]["ctx"].get_str()), ParseHex(sigver[i]["sig"].get_str()));
        BOOST_CHECK_MESSAGE(ok == sigver[i]["valid"].isTrue(), "sigver " << i);
        accepted += ok;
    }
    BOOST_CHECK_EQUAL(accepted, 3u); // guards against a verifier that rejects everything
}

BOOST_AUTO_TEST_CASE(mldsa_wycheproof_invalid_rejected)
{
    UniValue v = LoadWycheproof();
    const UniValue& cases = v["cases"].get_array();
    BOOST_REQUIRE_EQUAL(cases.size(), 180u);
    size_t accepted = 0;
    for (size_t i = 0; i < cases.size(); i++) {
        bool ok = PQVerify(PQScheme::DILITHIUM2, ParseHex(cases[i]["pk"].get_str()), ParseHex(cases[i]["msg"].get_str()),
                           ParseHex(cases[i]["ctx"].get_str()), ParseHex(cases[i]["sig"].get_str()));
        BOOST_CHECK_MESSAGE(ok == cases[i]["valid"].isTrue(),
                            "wycheproof tcId " << cases[i]["id"].getValStr() << ": " << cases[i]["comment"].get_str());
        accepted += ok;
    }
    BOOST_CHECK_EQUAL(accepted, 77u);
}

BOOST_AUTO_TEST_CASE(mldsa_roundtrip)
{
    Signed s = MakeSigned(MSG_A);
    BOOST_CHECK_EQUAL(s.pub.size(), 1312u);
    BOOST_CHECK_EQUAL(s.priv.size(), 2560u);
    BOOST_CHECK_EQUAL(s.sig.size(), 2420u);
    BOOST_CHECK(PQVerify(PQScheme::DILITHIUM2, s.pub, MSG_A, s.sig));
}

BOOST_AUTO_TEST_CASE(context_is_bound)
{
    Signed s;
    BOOST_REQUIRE(PQGenerateKeyPair(PQScheme::DILITHIUM2, s.pub, s.priv));
    Bytes msg(MSG_A.begin(), MSG_A.end());
    Bytes ctx_a(1, 'a'), ctx_b(1, 'b');
    BOOST_REQUIRE(PQSign(PQScheme::DILITHIUM2, s.priv, msg, ctx_a, s.sig));
    BOOST_CHECK(PQVerify(PQScheme::DILITHIUM2, s.pub, msg, ctx_a, s.sig));
    BOOST_CHECK(!PQVerify(PQScheme::DILITHIUM2, s.pub, msg, ctx_b, s.sig));
    BOOST_CHECK(!PQVerify(PQScheme::DILITHIUM2, s.pub, msg, Bytes(), s.sig));
    // The uint256 overloads use the empty context.
    BOOST_CHECK(!PQVerify(PQScheme::DILITHIUM2, s.pub, MSG_A, s.sig));

    // 255 bytes is the longest context. One more is refused, never truncated.
    Bytes sig255, sig256;
    BOOST_CHECK(PQSign(PQScheme::DILITHIUM2, s.priv, msg, Bytes(PQ_MAX_CONTEXT_SIZE, 'x'), sig255));
    BOOST_CHECK(PQVerify(PQScheme::DILITHIUM2, s.pub, msg, Bytes(PQ_MAX_CONTEXT_SIZE, 'x'), sig255));
    BOOST_CHECK(!PQSign(PQScheme::DILITHIUM2, s.priv, msg, Bytes(PQ_MAX_CONTEXT_SIZE + 1, 'x'), sig256));
    BOOST_CHECK(sig256.empty());
    BOOST_CHECK(!PQVerify(PQScheme::DILITHIUM2, s.pub, msg, Bytes(PQ_MAX_CONTEXT_SIZE + 1, 'x'), sig255));
}

// Everything that must fail to verify, one change at a time from a good signature.
BOOST_AUTO_TEST_CASE(verify_rejects_what_does_not_match)
{
    Signed s = MakeSigned(MSG_A);
    Signed other = MakeSigned(MSG_A);
    BOOST_REQUIRE(PQVerify(PQScheme::DILITHIUM2, s.pub, MSG_A, s.sig));
    BOOST_CHECK(!PQVerify(PQScheme::DILITHIUM2, s.pub, MSG_B, s.sig));     // another message
    BOOST_CHECK(!PQVerify(PQScheme::DILITHIUM2, other.pub, MSG_A, s.sig)); // another key

    for (size_t pos : {size_t(0), size_t(31), size_t(1000), s.sig.size() - 1}) {
        Bytes bad = s.sig;
        bad[pos] ^= 0x01;
        BOOST_CHECK_MESSAGE(!PQVerify(PQScheme::DILITHIUM2, s.pub, MSG_A, bad), "flip at " << pos);
    }

    // The last omega + k bytes of a signature are the hint encoding. A cumulative
    // count above omega (80) must be rejected, not read out of range.
    Bytes bad = s.sig;
    bad[bad.size() - 1] = 0xff;
    BOOST_CHECK(!PQVerify(PQScheme::DILITHIUM2, s.pub, MSG_A, bad));
    bad = s.sig;
    bad[bad.size() - 4] = 81; // first of the four cumulative counts
    BOOST_CHECK(!PQVerify(PQScheme::DILITHIUM2, s.pub, MSG_A, bad));

    // A length that is off by one, or empty, is refused before the library sees it.
    Bytes sig_short(s.sig.begin(), s.sig.end() - 1), sig_long = s.sig;
    sig_long.push_back(0);
    Bytes pub_short(s.pub.begin(), s.pub.end() - 1), pub_long = s.pub;
    pub_long.push_back(0);
    BOOST_CHECK(!PQVerify(PQScheme::DILITHIUM2, s.pub, MSG_A, sig_short));
    BOOST_CHECK(!PQVerify(PQScheme::DILITHIUM2, s.pub, MSG_A, sig_long));
    BOOST_CHECK(!PQVerify(PQScheme::DILITHIUM2, pub_short, MSG_A, s.sig));
    BOOST_CHECK(!PQVerify(PQScheme::DILITHIUM2, pub_long, MSG_A, s.sig));
    BOOST_CHECK(!PQVerify(PQScheme::DILITHIUM2, Bytes(), MSG_A, s.sig));
    BOOST_CHECK(!PQVerify(PQScheme::DILITHIUM2, s.pub, MSG_A, Bytes()));
}

// A wrong-size key or seed is refused, and an output that was passed in is cleared, not left half written.
BOOST_AUTO_TEST_CASE(sign_and_keygen_refuse_wrong_sizes)
{
    Signed s = MakeSigned(MSG_A);
    for (int delta = -1; delta <= 1; delta++) {
        Bytes priv(s.priv.size() + delta, 1);
        Bytes sig(3, 9);
        BOOST_CHECK_MESSAGE(PQSign(PQScheme::DILITHIUM2, priv, MSG_A, sig) == (delta == 0), "private key of " << priv.size() << " bytes");
        if (delta != 0)
            BOOST_CHECK(sig.empty());
    }

    for (size_t len : {size_t(0), size_t(31), size_t(33), size_t(64)}) {
        Bytes pub(3, 9), priv(3, 9);
        BOOST_CHECK_MESSAGE(!PQKeyPairFromSeed(PQScheme::DILITHIUM2, Bytes(len, 1), pub, priv), "seed of " << len << " bytes");
        BOOST_CHECK(pub.empty() && priv.empty());
    }
}

BOOST_AUTO_TEST_CASE(falcon_cannot_sign)
{
    Bytes pub(3, 9), priv(3, 9), sig(3, 9);
    BOOST_CHECK(!PQGenerateKeyPair(PQScheme::FALCON512, pub, priv));
    BOOST_CHECK(!PQKeyPairFromSeed(PQScheme::FALCON512, Bytes(32, 1), pub, priv));
    BOOST_CHECK(!PQSign(PQScheme::FALCON512, Bytes(1281, 1), MSG_A, sig));
    // Garbage never verifies, whatever its size.
    BOOST_CHECK(!PQVerify(PQScheme::FALCON512, Bytes(897, 1), MSG_A, Bytes(657, 1)));
    BOOST_CHECK(!PQVerify(PQScheme::FALCON512, Bytes(897, 0), MSG_A, Bytes(657, 0)));
    BOOST_CHECK(pub.empty() && priv.empty() && sig.empty());
}

// The two real mainnet Falcon-512 reveals. The key and signature come out of the
// scriptSigs, and the message is the TX_BASE sighash that an independent script computed.
BOOST_AUTO_TEST_CASE(falcon_mainnet_vectors)
{
    UniValue v = read_json(std::string(json_tests::pq_mainnet_reveals, json_tests::pq_mainnet_reveals + sizeof(json_tests::pq_mainnet_reveals)))[0];
    const UniValue& vectors = v["vectors"].get_array();
    BOOST_REQUIRE_EQUAL(vectors.size(), 2u);
    for (size_t i = 0; i < vectors.size(); i++) {
        std::string label = "block " + vectors[i]["height"].getValStr();
        Bytes raw = ParseHex(vectors[i]["scriptsig"].get_str());
        PQPayload p;
        std::string error;
        BOOST_REQUIRE_MESSAGE(PQParseCarrier(std::vector<CScript>(1, CScript(raw.begin(), raw.end())), p, error), label << ": " << error);
        Bytes msgBytes = ParseHex(vectors[i]["message"].get_str());
        BOOST_REQUIRE_EQUAL(msgBytes.size(), 32u);
        uint256 msg;
        memcpy(msg.begin(), &msgBytes[0], 32);

        BOOST_CHECK_MESSAGE(PQVerify(PQScheme::FALCON512, p.pubkey, msg, p.sig), label << ": valid signature rejected");

        // Each change below must break it: one bit of the message, the signature, or the key.
        uint256 otherMsg = msg;
        *otherMsg.begin() ^= 1;
        BOOST_CHECK_MESSAGE(!PQVerify(PQScheme::FALCON512, p.pubkey, otherMsg, p.sig), label << ": message bit");
        const size_t sigPositions[] = {0, 1, 41, p.sig.size() / 2, p.sig.size() - 1};
        for (size_t k = 0; k < sizeof(sigPositions) / sizeof(sigPositions[0]); k++) {
            Bytes bad = p.sig;
            bad[sigPositions[k]] ^= 1;
            BOOST_CHECK_MESSAGE(!PQVerify(PQScheme::FALCON512, p.pubkey, msg, bad), label << ": signature byte " << sigPositions[k]);
        }
        const size_t keyPositions[] = {0, 1, 400, p.pubkey.size() - 1};
        for (size_t k = 0; k < sizeof(keyPositions) / sizeof(keyPositions[0]); k++) {
            Bytes bad = p.pubkey;
            bad[keyPositions[k]] ^= 1;
            BOOST_CHECK_MESSAGE(!PQVerify(PQScheme::FALCON512, bad, msg, p.sig), label << ": key byte " << keyPositions[k]);
        }
        // Lengths: short and long signatures, short keys, and a context (Falcon has none).
        BOOST_CHECK(!PQVerify(PQScheme::FALCON512, p.pubkey, msg, Bytes(p.sig.begin(), p.sig.end() - 1)));
        Bytes longSig = p.sig;
        longSig.push_back(0);
        BOOST_CHECK_MESSAGE(!PQVerify(PQScheme::FALCON512, p.pubkey, msg, longSig), label << ": trailing zero outside the padded size");
        BOOST_CHECK(!PQVerify(PQScheme::FALCON512, p.pubkey, msg, Bytes()));
        BOOST_CHECK(!PQVerify(PQScheme::FALCON512, Bytes(p.pubkey.begin(), p.pubkey.end() - 1), msg, p.sig));
        BOOST_CHECK(!PQVerify(PQScheme::FALCON512, p.pubkey, Bytes(msg.begin(), msg.end()), Bytes(1, 1), p.sig));
        // The two vectors are for different messages and keys.
        Bytes otherMsgBytes = ParseHex(vectors[1 - i]["message"].get_str());
        uint256 swapped;
        memcpy(swapped.begin(), &otherMsgBytes[0], 32);
        BOOST_CHECK_MESSAGE(!PQVerify(PQScheme::FALCON512, p.pubkey, swapped, p.sig), label << ": other vector's message");
    }
}

BOOST_AUTO_TEST_SUITE_END()
