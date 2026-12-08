// Copyright (c) 2026 The Whippet Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "pqcarrier.h"

#include "data/pq_mainnet_reveals.json.h"

#include "pqcommit.h"
#include "pqcrypto.h"
#include "pubkey.h"
#include "script/script.h"
#include "script/standard.h"
#include "test/test_bitcoin.h"
#include "utilstrencodings.h"

#include <boost/test/unit_test.hpp>

#include <univalue.h>

extern UniValue read_json(const std::string& jsondata);

namespace {

typedef std::vector<unsigned char> Bytes;

// A byte pattern that changes across 256-byte and 520-byte boundaries, so a
// chunking mistake moves a byte somewhere the comparison notices.
Bytes Pattern(size_t n, unsigned char seed)
{
    Bytes b(n);
    for (size_t i = 0; i < n; i++)
        b[i] = (unsigned char)(seed + i * 7 + i / 256);
    return b;
}

PQPayload MakePayload(PQScheme scheme, size_t sigLen)
{
    PQPayload p;
    p.scheme = scheme;
    p.pubkey = Pattern(PQPubKeySize(scheme), 0x11);
    p.sig = Pattern(sigLen, 0x77);
    return p;
}

bool SamePayload(const PQPayload& a, const PQPayload& b)
{
    return a.scheme == b.scheme && a.pubkey == b.pubkey && a.sig == b.sig;
}

Bytes StrBytes(const std::string& s)
{
    return Bytes(s.begin(), s.end());
}

Bytes Hdr(unsigned ver, unsigned idx, unsigned total, unsigned rsv, unsigned pk, unsigned full)
{
    unsigned char h[8] = {(unsigned char)ver, (unsigned char)idx, (unsigned char)total, (unsigned char)rsv,
                          (unsigned char)(pk >> 8), (unsigned char)pk, (unsigned char)(full >> 8), (unsigned char)full};
    return Bytes(h, h + 8);
}

// Split a scriptSig into its pushes. An empty push comes back as an empty vector.
std::vector<Bytes> Pushes(const CScript& s)
{
    std::vector<Bytes> out;
    CScript::const_iterator pc = s.begin();
    opcodetype op;
    Bytes v;
    while (pc < s.end()) {
        BOOST_REQUIRE(s.GetOp(pc, op, v));
        out.push_back(v);
    }
    return out;
}

// Build a part scriptSig from pieces (minimal pushes, like the real builder).
CScript Part(const Bytes& tag, const Bytes& hdr, const std::vector<Bytes>& chunks, const Bytes& redeem)
{
    CScript s;
    s << tag << hdr;
    for (size_t i = 0; i < chunks.size(); i++)
        s << chunks[i];
    s << redeem;
    return s;
}

CScript FromPushes(const std::vector<Bytes>& p)
{
    BOOST_REQUIRE_EQUAL(p.size(), 6u);
    return Part(p[0], p[1], std::vector<Bytes>(p.begin() + 2, p.begin() + 5), p[5]);
}

const Bytes REDEEM = ParseHex("757575757551");

std::vector<CScript> GoodDilithium(PQPayload* out = NULL)
{
    PQPayload p = MakePayload(PQScheme::DILITHIUM2, 2420);
    if (out)
        *out = p;
    std::vector<CScript> parts = PQCarrierScriptSigs(p);
    BOOST_REQUIRE_EQUAL(parts.size(), 3u);
    return parts;
}

void CheckRejected(const std::vector<CScript>& parts, const char* why)
{
    PQPayload out;
    std::string error;
    BOOST_CHECK_MESSAGE(!PQParseCarrier(parts, out, error), why << " was accepted");
    BOOST_CHECK_MESSAGE(!error.empty(), why << " gave an empty error");
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pqcarrier_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(redeem_script_bytes)
{
    CScript r = PQCarrierRedeemScript();
    BOOST_CHECK_EQUAL(HexStr(r.begin(), r.end()), "757575757551");
}

BOOST_AUTO_TEST_CASE(output_script_is_23_byte_p2sh)
{
    CScript o = PQCarrierOutputScript();
    BOOST_CHECK_EQUAL(o.size(), 23u);
    BOOST_CHECK(o.IsPayToScriptHash());
    CScript r = PQCarrierRedeemScript();
    BOOST_CHECK(o == GetScriptForDestination(CScriptID(r)));
}

// Review Focus 1: the part count comes from the length.
BOOST_AUTO_TEST_CASE(falcon_one_part)
{
    BOOST_CHECK_EQUAL(PQCarrierPartCount(MakePayload(PQScheme::FALCON512, 654)), 1u);
    BOOST_CHECK_EQUAL(PQCarrierScriptSigs(MakePayload(PQScheme::FALCON512, 654)).size(), 1u);
}

BOOST_AUTO_TEST_CASE(falcon_part_count_boundary)
{
    // 897 + 663 = 1,560 fits one part. One more byte needs a second.
    BOOST_CHECK_EQUAL(PQCarrierPartCount(MakePayload(PQScheme::FALCON512, 663)), 1u);
    BOOST_CHECK_EQUAL(PQCarrierPartCount(MakePayload(PQScheme::FALCON512, 664)), 2u);
}

BOOST_AUTO_TEST_CASE(falcon_two_parts)
{
    PQPayload p = MakePayload(PQScheme::FALCON512, 700);
    BOOST_CHECK_EQUAL(PQCarrierPartCount(p), 2u);
    BOOST_CHECK_EQUAL(PQCarrierScriptSigs(p).size(), 2u);
}

BOOST_AUTO_TEST_CASE(dilithium_three_parts)
{
    PQPayload p = MakePayload(PQScheme::DILITHIUM2, 2420); // 1,312 + 2,420 = 3,732
    BOOST_CHECK_EQUAL(PQCarrierPartCount(p), 3u);
    BOOST_CHECK_EQUAL(PQCarrierScriptSigs(p).size(), 3u);
}

BOOST_AUTO_TEST_CASE(invalid_payload_has_no_parts)
{
    PQPayload p = MakePayload(PQScheme::FALCON512, 654);
    p.pubkey.pop_back(); // not a Falcon-512 key size
    BOOST_CHECK_EQUAL(PQCarrierPartCount(p), 0u);
    BOOST_CHECK(PQCarrierScriptSigs(p).empty());

    p = MakePayload(PQScheme::FALCON512, 0); // no signature
    BOOST_CHECK_EQUAL(PQCarrierPartCount(p), 0u);

    p = MakePayload(PQScheme::FALCON512, 65535); // full_len would overflow its 16-bit header field
    BOOST_CHECK_EQUAL(PQCarrierPartCount(p), 0u);
    BOOST_CHECK(PQCarrierScriptSigs(p).empty());
}

BOOST_AUTO_TEST_CASE(header_bytes)
{
    std::vector<CScript> parts = PQCarrierScriptSigs(MakePayload(PQScheme::FALCON512, 654));
    std::vector<Bytes> p = Pushes(parts[0]);
    BOOST_REQUIRE_EQUAL(p.size(), 6u);
    BOOST_CHECK_EQUAL(std::string(p[0].begin(), p[0].end()), "FLC1FULL");
    // version 1, index 0, total 1, reserved 0, pk_len 0x0381 (897), full_len 0x060f (1,551)
    BOOST_CHECK_EQUAL(HexStr(p[1]), "010001000381060f");
    BOOST_CHECK_EQUAL(p[2].size(), 520u);
    BOOST_CHECK_EQUAL(p[3].size(), 520u);
    BOOST_CHECK_EQUAL(p[4].size(), 511u);
    BOOST_CHECK(p[5] == REDEEM);
}

BOOST_AUTO_TEST_CASE(dilithium_header_and_short_last_part)
{
    std::vector<CScript> parts = GoodDilithium();
    std::vector<Bytes> first = Pushes(parts[0]);
    std::vector<Bytes> last = Pushes(parts[2]);
    BOOST_CHECK_EQUAL(std::string(first[0].begin(), first[0].end()), "DIL2FULL");
    BOOST_CHECK_EQUAL(HexStr(first[1]), "010003000520" "0e94"); // pk_len 1,312, full_len 3,732
    BOOST_CHECK_EQUAL(HexStr(last[1]), "010203000520" "0e94");  // zero-based index 2
    // The last part holds 612 bytes: 520, 92, then an empty push.
    BOOST_CHECK_EQUAL(last[2].size(), 520u);
    BOOST_CHECK_EQUAL(last[3].size(), 92u);
    BOOST_CHECK_EQUAL(last[4].size(), 0u);
    BOOST_CHECK_EQUAL(last.size(), 6u);
    // The empty chunk is one OP_0 byte, not a zero-length push of something else.
    BOOST_CHECK(parts[2][parts[2].size() - 1 - 7 /* the 7-byte redeem push: length byte plus 6 */] == OP_0);
}

BOOST_AUTO_TEST_CASE(roundtrip)
{
    const PQPayload cases[] = {
        MakePayload(PQScheme::FALCON512, 652),
        MakePayload(PQScheme::FALCON512, 666),
        MakePayload(PQScheme::FALCON512, 700),
        MakePayload(PQScheme::DILITHIUM2, 2420),
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        PQPayload out;
        std::string error;
        BOOST_CHECK_MESSAGE(PQParseCarrier(PQCarrierScriptSigs(cases[i]), out, error), "case " << i << ": " << error);
        BOOST_CHECK_MESSAGE(SamePayload(cases[i], out), "case " << i);
    }
}

BOOST_AUTO_TEST_CASE(roundtrip_shuffled_parts)
{
    PQPayload p;
    std::vector<CScript> parts = GoodDilithium(&p);
    std::vector<CScript> shuffled(parts.rbegin(), parts.rend());
    PQPayload out;
    std::string error;
    BOOST_CHECK_MESSAGE(PQParseCarrier(shuffled, out, error), error);
    BOOST_CHECK(SamePayload(p, out));
    std::swap(parts[0], parts[1]);
    BOOST_CHECK_MESSAGE(PQParseCarrier(parts, out, error), error);
    BOOST_CHECK(SamePayload(p, out));
}

BOOST_AUTO_TEST_CASE(scriptsig_under_standard_limit)
{
    const PQPayload cases[] = {
        MakePayload(PQScheme::FALCON512, 663), // a full 1,560-byte part
        MakePayload(PQScheme::FALCON512, 700),
        MakePayload(PQScheme::DILITHIUM2, 2420),
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        std::vector<CScript> parts = PQCarrierScriptSigs(cases[i]);
        for (size_t j = 0; j < parts.size(); j++)
            BOOST_CHECK_MESSAGE(parts[j].size() <= 1650, "case " << i << " part " << j << " is " << parts[j].size());
    }
}

// Review Focus 3: a malformed carrier fails with an error string.

BOOST_AUTO_TEST_CASE(rejects_empty_input)
{
    CheckRejected(std::vector<CScript>(), "no scriptSigs");
}

BOOST_AUTO_TEST_CASE(rejects_duplicate_index)
{
    std::vector<CScript> parts = GoodDilithium();
    std::vector<Bytes> p = Pushes(parts[1]);
    p[1][1] = 0; // part 1 now claims index 0
    parts[1] = FromPushes(p);
    CheckRejected(parts, "duplicate part_index");
}

BOOST_AUTO_TEST_CASE(rejects_missing_part)
{
    std::vector<CScript> parts = GoodDilithium();
    parts.erase(parts.begin() + 1);
    CheckRejected(parts, "a missing middle part");
    parts = GoodDilithium();
    parts.pop_back();
    CheckRejected(parts, "a missing last part");
}

BOOST_AUTO_TEST_CASE(rejects_header_mismatch)
{
    std::vector<CScript> parts = GoodDilithium();
    std::vector<Bytes> p = Pushes(parts[1]);
    p[1][7] ^= 0x01; // full_len differs from the other parts
    parts[1] = FromPushes(p);
    CheckRejected(parts, "full_len mismatch");

    parts = GoodDilithium();
    p = Pushes(parts[1]);
    p[1][5] ^= 0x01; // pk_len differs
    parts[1] = FromPushes(p);
    CheckRejected(parts, "pk_len mismatch");

    parts = GoodDilithium();
    p = Pushes(parts[1]);
    p[1][2] = 4; // part_total differs
    parts[1] = FromPushes(p);
    CheckRejected(parts, "part_total mismatch");
}

BOOST_AUTO_TEST_CASE(rejects_pklen_over_fulllen)
{
    std::vector<CScript> parts = PQCarrierScriptSigs(MakePayload(PQScheme::FALCON512, 654));
    std::vector<Bytes> p = Pushes(parts[0]);
    p[1] = Hdr(1, 0, 1, 0, 2000, 1551);
    parts[0] = FromPushes(p);
    CheckRejected(parts, "pk_len greater than full_len");
}

BOOST_AUTO_TEST_CASE(rejects_wrong_pklen_for_scheme)
{
    std::vector<CScript> parts = PQCarrierScriptSigs(MakePayload(PQScheme::FALCON512, 654));
    std::vector<Bytes> p = Pushes(parts[0]);
    p[1] = Hdr(1, 0, 1, 0, 896, 1551);
    parts[0] = FromPushes(p);
    CheckRejected(parts, "pk_len that is not the scheme's key size");
}

BOOST_AUTO_TEST_CASE(rejects_trailing_bytes)
{
    std::vector<CScript> parts = PQCarrierScriptSigs(MakePayload(PQScheme::FALCON512, 654));
    CScript extra_push = parts[0];
    extra_push << OP_1;
    CheckRejected(std::vector<CScript>(1, extra_push), "a seventh push");

    Bytes raw(parts[0].begin(), parts[0].end());
    raw.push_back(0x4c); // PUSHDATA1 with no length byte: unparsable
    CheckRejected(std::vector<CScript>(1, CScript(raw.begin(), raw.end())), "a truncated push at the end");
}

BOOST_AUTO_TEST_CASE(rejects_wrong_push_count)
{
    std::vector<CScript> parts = PQCarrierScriptSigs(MakePayload(PQScheme::FALCON512, 654));
    std::vector<Bytes> p = Pushes(parts[0]);
    CScript five;
    five << p[0] << p[1] << p[2] << p[3] << p[5]; // one chunk slot short
    CheckRejected(std::vector<CScript>(1, five), "five pushes");
}

BOOST_AUTO_TEST_CASE(rejects_oversized_chunk)
{
    PQPayload p = MakePayload(PQScheme::FALCON512, 654);
    Bytes data = p.pubkey;
    data.insert(data.end(), p.sig.begin(), p.sig.end()); // 1,551 bytes
    std::vector<Bytes> chunks;
    chunks.push_back(Bytes(data.begin(), data.begin() + 521)); // one byte over the 520 limit
    chunks.push_back(Bytes(data.begin() + 521, data.begin() + 1041));
    chunks.push_back(Bytes(data.begin() + 1041, data.end()));
    CScript s = Part(StrBytes("FLC1FULL"), Hdr(1, 0, 1, 0, 897, 1551), chunks, REDEEM);
    CheckRejected(std::vector<CScript>(1, s), "a 521-byte chunk");
}

BOOST_AUTO_TEST_CASE(rejects_wrong_redeem_script)
{
    std::vector<CScript> parts = PQCarrierScriptSigs(MakePayload(PQScheme::FALCON512, 654));
    std::vector<Bytes> p = Pushes(parts[0]);
    p[5] = ParseHex("75757575757551"); // six drops
    CheckRejected(std::vector<CScript>(1, FromPushes(p)), "six OP_DROPs");
    p[5] = ParseHex("757575757552"); // OP_2 instead of OP_TRUE
    CheckRejected(std::vector<CScript>(1, FromPushes(p)), "a redeem script that ends in OP_2");
    p[5] = Bytes();
    CheckRejected(std::vector<CScript>(1, FromPushes(p)), "an empty redeem script");
}

BOOST_AUTO_TEST_CASE(rejects_bad_tags)
{
    const char* bad[] = {"XXXXFULL", "flc1FULL", "FLC1full", "FLC1DIL2", "FLC1FUL!", "RCG4FULL", "FLC1"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        std::vector<CScript> parts = PQCarrierScriptSigs(MakePayload(PQScheme::FALCON512, 654));
        std::vector<Bytes> p = Pushes(parts[0]);
        p[0] = StrBytes(bad[i]);
        CheckRejected(std::vector<CScript>(1, FromPushes(p)), bad[i]);
    }
}

BOOST_AUTO_TEST_CASE(rejects_mixed_schemes)
{
    std::vector<CScript> parts = GoodDilithium();
    std::vector<Bytes> p = Pushes(parts[2]);
    p[0] = StrBytes("FLC1FULL");
    parts[2] = FromPushes(p);
    CheckRejected(parts, "one part tagged for another scheme");
}

BOOST_AUTO_TEST_CASE(rejects_bad_header_fields)
{
    struct Case {
        Bytes hdr;
        const char* why;
    } cases[] = {
        {Hdr(2, 0, 1, 0, 897, 1551), "version 2"},
        {Hdr(0, 0, 1, 0, 897, 1551), "version 0"},
        {Hdr(1, 0, 1, 1, 897, 1551), "reserved byte set"},
        {Hdr(1, 0, 0, 0, 897, 1551), "part_total 0"},
        {Hdr(1, 1, 1, 0, 897, 1551), "index equal to total (one-based)"},
        {Hdr(1, 0, 1, 0, 897, 897), "no signature (pk_len equals full_len)"},
        {Hdr(1, 0, 1, 0, 897, 1550), "full_len shorter than the data"},
        {Hdr(1, 0, 1, 0, 897, 1552), "full_len longer than the data"},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        std::vector<CScript> parts = PQCarrierScriptSigs(MakePayload(PQScheme::FALCON512, 654));
        std::vector<Bytes> p = Pushes(parts[0]);
        p[1] = cases[i].hdr;
        CheckRejected(std::vector<CScript>(1, FromPushes(p)), cases[i].why);
    }
}

BOOST_AUTO_TEST_CASE(rejects_short_non_last_part)
{
    // Part 0 gives up a byte, so the data no longer adds up to full_len.
    std::vector<CScript> parts = GoodDilithium();
    std::vector<Bytes> p = Pushes(parts[0]);
    p[4].pop_back();
    parts[0] = FromPushes(p);
    CheckRejected(parts, "a non-last part with 1,559 bytes");
}

BOOST_AUTO_TEST_CASE(rejects_nonminimal_push)
{
    std::vector<CScript> parts = PQCarrierScriptSigs(MakePayload(PQScheme::FALCON512, 654));
    // The 8-byte tag pushed with PUSHDATA1 instead of a direct push.
    Bytes raw(parts[0].begin(), parts[0].end());
    BOOST_REQUIRE_EQUAL(raw[0], 0x08);
    raw.insert(raw.begin(), 0x4c);
    CheckRejected(std::vector<CScript>(1, CScript(raw.begin(), raw.end())), "a PUSHDATA1 tag");
}

BOOST_AUTO_TEST_CASE(rejects_empty_chunk_before_data)
{
    // Every length checks out (pk_len 897, full_len 1,040, chunks of 520 + 0 + 520),
    // so only the canonical-encoding rule can reject this. The builder would
    // write 520, 520, then the empty push.
    PQPayload p = MakePayload(PQScheme::FALCON512, 654);
    Bytes data = p.pubkey;
    data.insert(data.end(), p.sig.begin(), p.sig.end());
    std::vector<Bytes> chunks;
    chunks.push_back(Bytes(data.begin(), data.begin() + 520));
    chunks.push_back(Bytes());
    chunks.push_back(Bytes(data.begin() + 520, data.begin() + 1040));
    CScript s = Part(StrBytes("FLC1FULL"), Hdr(1, 0, 1, 0, 897, 1040), chunks, REDEEM);
    CheckRejected(std::vector<CScript>(1, s), "an empty chunk before data");
}

BOOST_AUTO_TEST_CASE(carrier_scriptsig_detection)
{
    // decodepqcarrier uses this to pick the carrier inputs out of a reveal.
    std::vector<CScript> parts = PQCarrierScriptSigs(MakePayload(PQScheme::FALCON512, 654));
    BOOST_CHECK(PQLooksLikeCarrierScriptSig(parts[0]));
    BOOST_CHECK(PQLooksLikeCarrierScriptSig(GoodDilithium()[2]));
    BOOST_CHECK(!PQLooksLikeCarrierScriptSig(CScript()));
    BOOST_CHECK(!PQLooksLikeCarrierScriptSig(CScript() << Bytes(71, 1) << Bytes(33, 2))); // an ordinary P2PKH spend
    BOOST_CHECK(!PQLooksLikeCarrierScriptSig(CScript() << StrBytes("XXXXFULL")));
    BOOST_CHECK(!PQLooksLikeCarrierScriptSig(CScript() << StrBytes("flc1FULL")));
    // The tag alone is enough to be looked at. Parsing is what rejects a broken part.
    BOOST_CHECK(PQLooksLikeCarrierScriptSig(CScript() << StrBytes("FLC1FULL")));
}

// The two mainnet Falcon reveals, parsed and re-encoded byte for byte.
BOOST_AUTO_TEST_CASE(mainnet_vectors)
{
    UniValue v = read_json(std::string(json_tests::pq_mainnet_reveals, json_tests::pq_mainnet_reveals + sizeof(json_tests::pq_mainnet_reveals)))[0];
    const UniValue& vectors = v["vectors"].get_array();
    BOOST_REQUIRE_EQUAL(vectors.size(), 2u);
    const size_t sigLens[] = {652, 657};
    for (size_t i = 0; i < vectors.size(); i++) {
        std::string label = "block " + vectors[i]["height"].getValStr();
        Bytes raw = ParseHex(vectors[i]["scriptsig"].get_str());
        CScript scriptSig(raw.begin(), raw.end());

        PQPayload out;
        std::string error;
        BOOST_REQUIRE_MESSAGE(PQParseCarrier(std::vector<CScript>(1, scriptSig), out, error), label << ": " << error);
        BOOST_CHECK_MESSAGE(out.scheme == PQScheme::FALCON512, label);
        BOOST_CHECK_EQUAL(out.pubkey.size(), 897u);
        BOOST_CHECK_EQUAL(out.sig.size(), sigLens[i]);

        // The commitment in the OP_RETURN is SHA256(pubkey || signature), in digest order.
        uint256 c = PQCommitment(out.pubkey, out.sig);
        BOOST_CHECK_EQUAL(HexStr(c.begin(), c.end()), vectors[i]["commitment"].get_str());

        std::vector<CScript> again = PQCarrierScriptSigs(out);
        BOOST_REQUIRE_EQUAL(again.size(), 1u);
        BOOST_CHECK_MESSAGE(again[0] == scriptSig, label << ": re-encoding differs");
    }
}

BOOST_AUTO_TEST_SUITE_END()
