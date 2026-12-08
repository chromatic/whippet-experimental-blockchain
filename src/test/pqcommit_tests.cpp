// Copyright (c) 2026 The Whippet Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "pqcommit.h"

#include "pqcrypto.h"
#include "script/script.h"
#include "test/test_bitcoin.h"
#include "uint256.h"
#include "utilstrencodings.h"

#include <boost/test/unit_test.hpp>

namespace {

typedef std::vector<unsigned char> Bytes;

Bytes B(const char* hex)
{
    return ParseHex(hex);
}

CScript FromHex(const std::string& hex)
{
    Bytes b = ParseHex(hex);
    return CScript(b.begin(), b.end());
}

const std::string COMMIT_HEX = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

uint256 Commit()
{
    Bytes b = ParseHex(COMMIT_HEX);
    uint256 u;
    memcpy(u.begin(), &b[0], 32);
    return u;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pqcommit_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(commitment_is_sha256_of_pk_then_sig)
{
    // SHA256(0x01 0x02 || 0x03), computed outside the node.
    uint256 c = PQCommitment(B("0102"), B("03"));
    Bytes got(c.begin(), c.end());
    BOOST_CHECK_EQUAL(HexStr(got), "039058c6f2c0cb492c533b0a4d14ef77cc0f78abccced5287d84a1a2011cfb81");

    // The hash covers pk then sig as one byte string, so moving the boundary
    // gives the same commitment. The parser never relies on that: it keeps
    // pk_len in the carrier header. This pins the documented behaviour.
    BOOST_CHECK(PQCommitment(B("0102"), B("03")) == PQCommitment(B("01"), B("0203")));
    BOOST_CHECK(PQCommitment(B("0102"), B("03")) != PQCommitment(B("0103"), B("02")));
}

// The script is 6a 24 <tag> <32 bytes> for every scheme, and parses back to what built it.
BOOST_AUTO_TEST_CASE(script_bytes_and_roundtrip)
{
    const struct {
        PQScheme scheme;
        const char* prefixHex; // OP_RETURN, push of 36, then the tag as ASCII
    } cases[] = {
        {PQScheme::FALCON512, "6a24464c4331"},
        {PQScheme::DILITHIUM2, "6a2444494c32"},
    };
    BOOST_REQUIRE_EQUAL(sizeof(cases) / sizeof(cases[0]), PQAllSchemes().size());
    BOOST_CHECK_EQUAL(PQ_COMMIT_SCRIPT_SIZE, 38u);
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        CScript s = PQCommitmentScript(cases[i].scheme, Commit());
        BOOST_CHECK_EQUAL(s.size(), PQ_COMMIT_SCRIPT_SIZE);
        BOOST_CHECK_EQUAL(HexStr(s.begin(), s.end()), std::string(cases[i].prefixHex) + COMMIT_HEX);

        PQScheme scheme = cases[i].scheme == PQScheme::FALCON512 ? PQScheme::DILITHIUM2 : PQScheme::FALCON512;
        uint256 c;
        BOOST_REQUIRE(PQParseCommitmentScript(s, scheme, c));
        BOOST_CHECK(scheme == cases[i].scheme);
        BOOST_CHECK(c == Commit());
    }
}

// A script that parses only if it is exactly the canonical 38 bytes. Each is a canonical one with one thing changed.
BOOST_AUTO_TEST_CASE(parse_rejects_everything_but_the_canonical_form)
{
    const std::string good = "6a24" "464c4331" + COMMIT_HEX; // Falcon
    const struct {
        const char* why;
        std::string hex;
    } bad[] = {
        {"empty", ""},
        {"37 bytes", good.substr(0, good.size() - 2)},
        {"39 bytes", good + "00"},
        {"non-minimal PUSHDATA1, 39 bytes", "6a4c24464c4331" + COMMIT_HEX},
        {"not OP_RETURN", "6b" + good.substr(2)},
        {"wrong push length at the right total size", "6a25" + good.substr(4)},
        {"Raccoon-G tag RCG4", "6a24" "52434734" + COMMIT_HEX},
        {"zero tag", "6a24" "00000000" + COMMIT_HEX},
        {"FLC2", "6a24" "464c4332" + COMMIT_HEX},
        {"DIL3", "6a24" "44494c33" + COMMIT_HEX},
        {"lowercase flc1", "6a24" "666c6331" + COMMIT_HEX},
        {"lowercase dil2", "6a24" "64696c32" + COMMIT_HEX},
        {"36 bytes split across two pushes", "6a" "04464c4331" "1f" + COMMIT_HEX.substr(0, 62)},
        {"a second push after the commitment", good + "0100"},
    };
    PQScheme s;
    uint256 c;
    BOOST_CHECK(PQParseCommitmentScript(FromHex(good), s, c));
    BOOST_CHECK(s == PQScheme::FALCON512);
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
        BOOST_CHECK_MESSAGE(!PQParseCommitmentScript(FromHex(bad[i].hex), s, c), bad[i].why);

    // A failed parse leaves the outputs alone.
    s = PQScheme::DILITHIUM2;
    c = Commit();
    BOOST_CHECK(!PQParseCommitmentScript(CScript(), s, c));
    BOOST_CHECK(s == PQScheme::DILITHIUM2);
    BOOST_CHECK(c == Commit());
}

BOOST_AUTO_TEST_SUITE_END()
