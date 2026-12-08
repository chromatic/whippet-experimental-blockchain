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

// A canonical Falcon commitment script as hex, for the malformed cases to mutate.
std::string GoodFalcon()
{
    return "6a24" "464c4331" + COMMIT_HEX; // 6a 24 "FLC1" <32 bytes>
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pqcommit_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(commitment_is_sha256_of_pk_then_sig)
{
    // SHA256(0x01 0x02 || 0x03), computed outside the node.
    uint256 c = PQCommitment(B("0102"), B("03"));
    Bytes got(c.begin(), c.end());
    BOOST_CHECK_EQUAL(HexStr(got), "039058c6f2c0cb492c533b0a4d14ef77cc0f78abccced5287d84a1a2011cfb81");
}

BOOST_AUTO_TEST_CASE(commitment_depends_on_split_point_only_through_content)
{
    // The hash covers pk then sig as one byte string, so moving the boundary
    // gives the same commitment. The parser never relies on that: it keeps
    // pk_len in the carrier header. This pins the documented behaviour.
    BOOST_CHECK(PQCommitment(B("0102"), B("03")) == PQCommitment(B("01"), B("0203")));
    BOOST_CHECK(PQCommitment(B("0102"), B("03")) != PQCommitment(B("0103"), B("02")));
}

BOOST_AUTO_TEST_CASE(tags)
{
    BOOST_CHECK_EQUAL(std::string(PQTag(PQScheme::FALCON512)), "FLC1");
    BOOST_CHECK_EQUAL(std::string(PQTag(PQScheme::DILITHIUM2)), "DIL2");
}

BOOST_AUTO_TEST_CASE(script_bytes_falcon)
{
    CScript s = PQCommitmentScript(PQScheme::FALCON512, Commit());
    BOOST_CHECK_EQUAL(s.size(), PQ_COMMIT_SCRIPT_SIZE);
    BOOST_CHECK_EQUAL(PQ_COMMIT_SCRIPT_SIZE, 38u);
    BOOST_CHECK_EQUAL(HexStr(s.begin(), s.end()), GoodFalcon());
    BOOST_CHECK_EQUAL(HexStr(s.begin(), s.begin() + 6), "6a24464c4331");
}

BOOST_AUTO_TEST_CASE(script_bytes_dilithium)
{
    CScript s = PQCommitmentScript(PQScheme::DILITHIUM2, Commit());
    BOOST_CHECK_EQUAL(s.size(), 38u);
    BOOST_CHECK_EQUAL(HexStr(s.begin(), s.begin() + 6), "6a2444494c32");
    BOOST_CHECK_EQUAL(HexStr(s.begin() + 6, s.end()), COMMIT_HEX);
}

BOOST_AUTO_TEST_CASE(roundtrip)
{
    PQScheme schemes[] = {PQScheme::FALCON512, PQScheme::DILITHIUM2};
    for (size_t i = 0; i < 2; i++) {
        PQScheme out = schemes[1 - i];
        uint256 c;
        BOOST_REQUIRE(PQParseCommitmentScript(PQCommitmentScript(schemes[i], Commit()), out, c));
        BOOST_CHECK(out == schemes[i]);
        BOOST_CHECK(c == Commit());
    }
}

BOOST_AUTO_TEST_CASE(parse_accepts_the_canonical_form)
{
    PQScheme s;
    uint256 c;
    BOOST_CHECK(PQParseCommitmentScript(FromHex(GoodFalcon()), s, c));
    BOOST_CHECK(s == PQScheme::FALCON512);
}

BOOST_AUTO_TEST_CASE(rejects_wrong_length)
{
    PQScheme s;
    uint256 c;
    BOOST_CHECK(!PQParseCommitmentScript(CScript(), s, c));
    BOOST_CHECK(!PQParseCommitmentScript(FromHex(GoodFalcon().substr(0, GoodFalcon().size() - 2)), s, c)); // 37 bytes
    BOOST_CHECK(!PQParseCommitmentScript(FromHex(GoodFalcon() + "00"), s, c)); // 39 bytes
    // Same payload with a non-minimal PUSHDATA1 (6a 4c 24 ...) is 39 bytes.
    BOOST_CHECK(!PQParseCommitmentScript(FromHex("6a4c24464c4331" + COMMIT_HEX), s, c));
}

BOOST_AUTO_TEST_CASE(rejects_wrong_opcode_bytes)
{
    PQScheme s;
    uint256 c;
    std::string g = GoodFalcon();
    BOOST_CHECK(!PQParseCommitmentScript(FromHex("6b" + g.substr(2)), s, c)); // not OP_RETURN
    BOOST_CHECK(!PQParseCommitmentScript(FromHex("6a25" + g.substr(4)), s, c)); // wrong push length, right total size
}

BOOST_AUTO_TEST_CASE(rejects_unknown_tag)
{
    PQScheme s;
    uint256 c;
    BOOST_CHECK(!PQParseCommitmentScript(FromHex("6a24" "52434734" + COMMIT_HEX), s, c)); // RCG4: Raccoon-G is out of scope
    BOOST_CHECK(!PQParseCommitmentScript(FromHex("6a24" "00000000" + COMMIT_HEX), s, c));
    BOOST_CHECK(!PQParseCommitmentScript(FromHex("6a24" "464c4332" + COMMIT_HEX), s, c)); // FLC2
}

BOOST_AUTO_TEST_CASE(rejects_lowercase_tag)
{
    PQScheme s;
    uint256 c;
    BOOST_CHECK(!PQParseCommitmentScript(FromHex("6a24" "666c6331" + COMMIT_HEX), s, c)); // flc1
    BOOST_CHECK(!PQParseCommitmentScript(FromHex("6a24" "64696c32" + COMMIT_HEX), s, c)); // dil2
}

BOOST_AUTO_TEST_CASE(rejects_extra_push)
{
    PQScheme s;
    uint256 c;
    // 36 bytes of payload split across two pushes is still 38 bytes with a different shape.
    BOOST_CHECK(!PQParseCommitmentScript(FromHex("6a" "04464c4331" "1f" + COMMIT_HEX.substr(0, 62)), s, c));
    // A second push after the commitment.
    BOOST_CHECK(!PQParseCommitmentScript(FromHex(GoodFalcon() + "0100"), s, c));
}

BOOST_AUTO_TEST_CASE(failed_parse_leaves_outputs_untouched)
{
    PQScheme s = PQScheme::DILITHIUM2;
    uint256 c = Commit();
    BOOST_CHECK(!PQParseCommitmentScript(CScript(), s, c));
    BOOST_CHECK(s == PQScheme::DILITHIUM2);
    BOOST_CHECK(c == Commit());
}

BOOST_AUTO_TEST_SUITE_END()
