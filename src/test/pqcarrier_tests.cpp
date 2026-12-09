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
#include "test/pq_test_util.h"
#include "test/test_bitcoin.h"
#include "utilstrencodings.h"

#include <boost/test/unit_test.hpp>

#include <univalue.h>

extern UniValue read_json(const std::string& jsondata);

namespace {

typedef std::vector<unsigned char> Bytes;

using pqtest::MakePayload;
using pqtest::Pattern;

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

typedef std::vector<CScript> Parts;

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

// A part scriptSig from pieces, with minimal pushes like the real builder.
CScript Part(const Bytes& tag, const Bytes& hdr, const std::vector<Bytes>& chunks, const Bytes& redeem)
{
    CScript s;
    s << tag << hdr;
    for (size_t i = 0; i < chunks.size(); i++)
        s << chunks[i];
    s << redeem;
    return s;
}

// Replace push number `push` (0 tag, 1 header, 2 to 4 chunks, 5 redeem script) of part `part`.
void SetPush(Parts& parts, size_t part, size_t push, const Bytes& value)
{
    std::vector<Bytes> p = Pushes(parts[part]);
    BOOST_REQUIRE_EQUAL(p.size(), 6u);
    p[push] = value;
    parts[part] = Part(p[0], p[1], std::vector<Bytes>(p.begin() + 2, p.begin() + 5), p[5]);
}

void SetHdrByte(Parts& parts, size_t part, size_t byte, unsigned char value)
{
    Bytes h = Pushes(parts[part])[1];
    h[byte] = value;
    SetPush(parts, part, 1, h);
}

CScript Raw(const Bytes& b)
{
    return CScript(b.begin(), b.end());
}

const Bytes REDEEM = ParseHex("757575757551");

// A one-part Falcon carrier, and the public key and signature it carries as one byte string.
Parts Falcon1()
{
    return PQCarrierScriptSigs(MakePayload(PQScheme::FALCON512, 654));
}

Bytes Falcon1Data()
{
    PQPayload p = MakePayload(PQScheme::FALCON512, 654);
    Bytes data = p.pubkey;
    data.insert(data.end(), p.sig.begin(), p.sig.end());
    return data; // 1,551 bytes
}

// A three-part Dilithium carrier.
Parts Dilithium3()
{
    Parts parts = PQCarrierScriptSigs(MakePayload(PQScheme::DILITHIUM2, 2420));
    BOOST_REQUIRE_EQUAL(parts.size(), 3u);
    return parts;
}

// Parse and expect failure. The error must contain `why`, so a rejection by the wrong check fails the test.
void CheckRejected(const Parts& parts, const std::string& why, const std::string& label)
{
    PQPayload out;
    std::string error;
    BOOST_CHECK_MESSAGE(!PQParseCarrier(parts, out, error), label << " was accepted");
    BOOST_CHECK_MESSAGE(error.find(why) != std::string::npos, label << ": error was '" << error << "', expected it to contain '" << why << "'");
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pqcarrier_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(redeem_and_output_scripts)
{
    CScript r = PQCarrierRedeemScript();
    BOOST_CHECK_EQUAL(HexStr(r.begin(), r.end()), "757575757551");
    CScript o = PQCarrierOutputScript();
    BOOST_CHECK_EQUAL(o.size(), 23u);
    BOOST_CHECK(o.IsPayToScriptHash());
    BOOST_CHECK(o == GetScriptForDestination(CScriptID(r)));
}

// The part count comes from the length. Every encodable row also round trips, in order and reversed,
// and each of its scriptSigs fits the 1,650-byte standard limit.
BOOST_AUTO_TEST_CASE(part_count_and_roundtrip)
{
    const struct {
        PQScheme scheme;
        size_t sigLen;
        size_t parts;
    } cases[] = {
        {PQScheme::FALCON512, 1, 1},
        {PQScheme::FALCON512, 654, 1},
        {PQScheme::FALCON512, 663, 1}, // 897 + 663 = 1,560: a full part
        {PQScheme::FALCON512, 664, 2}, // one byte more needs a second
        {PQScheme::FALCON512, 700, 2},
        {PQScheme::FALCON512, 64638, 43}, // 897 + 64,638 = 65,535: the largest full_len
        {PQScheme::FALCON512, 64639, 0},  // one byte over what the 16-bit header field holds
        {PQScheme::FALCON512, 65535, 0},
        {PQScheme::FALCON512, 0, 0},      // no signature
        {PQScheme::DILITHIUM2, 2420, 3},  // 1,312 + 2,420 = 3,732
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        const PQPayload p = MakePayload(cases[i].scheme, cases[i].sigLen);
        Parts parts = PQCarrierScriptSigs(p);
        BOOST_CHECK_MESSAGE(PQCarrierPartCount(p) == cases[i].parts, "case " << i);
        BOOST_REQUIRE_MESSAGE(parts.size() == cases[i].parts, "case " << i);
        for (size_t j = 0; j < parts.size(); j++)
            BOOST_CHECK_MESSAGE(parts[j].size() <= 1650, "case " << i << " part " << j << " is " << parts[j].size());

        if (parts.empty())
            continue;
        PQPayload out;
        std::string error;
        BOOST_CHECK_MESSAGE(PQParseCarrier(parts, out, error) && SamePayload(p, out), "case " << i << ": " << error);
        out = PQPayload();
        BOOST_CHECK_MESSAGE(PQParseCarrier(Parts(parts.rbegin(), parts.rend()), out, error) && SamePayload(p, out), "case " << i << " reversed: " << error);
    }

    // A public key of the wrong size cannot be encoded, longer or shorter.
    for (int delta = -1; delta <= 1; delta += 2) {
        PQPayload p = MakePayload(PQScheme::FALCON512, 654);
        p.pubkey.resize(p.pubkey.size() + delta);
        BOOST_CHECK_EQUAL(PQCarrierPartCount(p), 0u);
        BOOST_CHECK(PQCarrierScriptSigs(p).empty());
    }
}

BOOST_AUTO_TEST_CASE(header_bytes)
{
    std::vector<Bytes> p = Pushes(Falcon1()[0]);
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
    Parts parts = Dilithium3();
    std::vector<Bytes> first = Pushes(parts[0]);
    std::vector<Bytes> last = Pushes(parts[2]);
    BOOST_CHECK_EQUAL(std::string(first[0].begin(), first[0].end()), "DIL2FULL");
    BOOST_CHECK_EQUAL(HexStr(first[1]), "010003000520" "0e94"); // pk_len 1,312, full_len 3,732
    BOOST_CHECK_EQUAL(HexStr(last[1]), "010203000520" "0e94");  // zero-based index 2
    // The last part holds 612 bytes: 520, 92, then an empty push.
    BOOST_CHECK_EQUAL(last.size(), 6u);
    BOOST_CHECK_EQUAL(last[2].size(), 520u);
    BOOST_CHECK_EQUAL(last[3].size(), 92u);
    BOOST_CHECK_EQUAL(last[4].size(), 0u);
    // The empty chunk is one OP_0 byte, just before the 7-byte push of the redeem script.
    BOOST_CHECK(parts[2][parts[2].size() - 1 - 7] == OP_0);
}

BOOST_AUTO_TEST_CASE(parse_clears_error_and_leaves_out_alone_on_failure)
{
    PQPayload want = MakePayload(PQScheme::FALCON512, 654), out;
    std::string error = "left over";
    BOOST_REQUIRE(PQParseCarrier(Falcon1(), out, error));
    BOOST_CHECK(error.empty());
    BOOST_CHECK(SamePayload(want, out));

    Parts bad = Falcon1();
    SetHdrByte(bad, 0, 0, 2);
    BOOST_CHECK(!PQParseCarrier(bad, out, error));
    BOOST_CHECK(SamePayload(want, out));
}

// Each row breaks one thing in an otherwise valid carrier. The error must name the check that fired.
BOOST_AUTO_TEST_CASE(rejects_malformed_carriers)
{
    const struct {
        const char* label;
        bool dilithium; // else one Falcon part
        const char* why;
        void (*mutate)(Parts&);
    } cases[] = {
        {"duplicate part_index", true, "duplicate part_index", [](Parts& p) { SetHdrByte(p, 1, 1, 0); }},
        {"header full_len differs", true, "disagrees with part 0", [](Parts& p) { SetHdrByte(p, 1, 7, 0x95); }},
        {"header pk_len differs", true, "disagrees with part 0", [](Parts& p) { SetHdrByte(p, 1, 5, 0x21); }},
        {"header part_total differs", true, "disagrees with part 0", [](Parts& p) { SetHdrByte(p, 1, 2, 4); }},
        {"part tagged for another scheme", true, "disagrees with part 0", [](Parts& p) { SetPush(p, 2, 0, StrBytes("FLC1FULL")); }},
        {"missing middle part", true, "scriptSigs were given", [](Parts& p) { p.erase(p.begin() + 1); }},
        {"missing last part", true, "scriptSigs were given", [](Parts& p) { p.pop_back(); }},
        {"extra part", true, "scriptSigs were given", [](Parts& p) { p.push_back(p[0]); }},
        {"all parts agree on a full_len that needs 2 parts", true, "does not match full_len", [](Parts& p) {
             for (size_t i = 0; i < 3; i++) {
                 SetHdrByte(p, i, 6, 0x0b);
                 SetHdrByte(p, i, 7, 0xb8); // 3,000
             }
         }},
        {"short non-last part", true, "carries 1559 bytes, expected 1560", [](Parts& p) {
             Bytes chunk = Pushes(p[0])[4];
             chunk.pop_back();
             SetPush(p, 0, 4, chunk);
         }},
        {"short last part", true, "expected 612", [](Parts& p) { SetPush(p, 2, 3, Bytes(91, 1)); }},
        {"version 2", false, "unsupported header version", [](Parts& p) { SetHdrByte(p, 0, 0, 2); }},
        {"version 0", false, "unsupported header version", [](Parts& p) { SetHdrByte(p, 0, 0, 0); }},
        {"reserved byte set", false, "reserved header byte", [](Parts& p) { SetHdrByte(p, 0, 3, 1); }},
        {"part_total 0", false, "part_index is not below", [](Parts& p) { SetHdrByte(p, 0, 2, 0); }},
        {"index equal to total (one-based)", false, "part_index is not below", [](Parts& p) { SetHdrByte(p, 0, 1, 1); }},
        {"header of 7 bytes", false, "header is not 8 bytes", [](Parts& p) { SetPush(p, 0, 1, Bytes(7, 1)); }},
        {"header of 9 bytes", false, "header is not 8 bytes", [](Parts& p) { SetPush(p, 0, 1, Bytes(9, 1)); }},
        {"pk_len over full_len", false, "pk_len is not the public key size", [](Parts& p) { SetPush(p, 0, 1, Hdr(1, 0, 1, 0, 2000, 1551)); }},
        {"pk_len is not the scheme's key size", false, "pk_len is not the public key size", [](Parts& p) { SetPush(p, 0, 1, Hdr(1, 0, 1, 0, 896, 1551)); }},
        {"pk_len equal to full_len", false, "pk_len must be smaller", [](Parts& p) { SetPush(p, 0, 1, Hdr(1, 0, 1, 0, 897, 897)); }},
        {"full_len shorter than the data", false, "expected 1550", [](Parts& p) { SetPush(p, 0, 1, Hdr(1, 0, 1, 0, 897, 1550)); }},
        {"full_len longer than the data", false, "expected 1552", [](Parts& p) { SetPush(p, 0, 1, Hdr(1, 0, 1, 0, 897, 1552)); }},
        {"six OP_DROPs", false, "redeem script", [](Parts& p) { SetPush(p, 0, 5, ParseHex("75757575757551")); }},
        {"redeem script ending in OP_2", false, "redeem script", [](Parts& p) { SetPush(p, 0, 5, ParseHex("757575757552")); }},
        {"empty redeem script", false, "redeem script", [](Parts& p) { SetPush(p, 0, 5, Bytes()); }},
        {"a seventh push", false, "six pushes", [](Parts& p) { p[0] << Bytes(1, 1); }},
        {"a non-push opcode", false, "non-push opcode", [](Parts& p) { p[0] << OP_DUP; }},
        {"a truncated push at the end", false, "truncated push", [](Parts& p) { p[0] << OP_PUSHDATA1; }},
        {"five pushes", false, "six pushes", [](Parts& p) {
             std::vector<Bytes> v = Pushes(p[0]);
             p[0] = CScript() << v[0] << v[1] << v[2] << v[3] << v[5];
         }},
        {"a PUSHDATA1 tag", false, "canonical form", [](Parts& p) {
             Bytes raw(p[0].begin(), p[0].end());
             BOOST_REQUIRE_EQUAL(raw[0], 0x08);
             raw.insert(raw.begin(), 0x4c);
             p[0] = CScript(raw.begin(), raw.end());
         }},
        {"a 521-byte chunk", false, "larger than 520", [](Parts& p) {
             const Bytes d = Falcon1Data();
             std::vector<Bytes> c(1, Bytes(d.begin(), d.begin() + 521));
             c.push_back(Bytes(d.begin() + 521, d.begin() + 1041));
             c.push_back(Bytes(d.begin() + 1041, d.end()));
             p[0] = Part(StrBytes("FLC1FULL"), Hdr(1, 0, 1, 0, 897, 1551), c, REDEEM);
         }},
        // Every length checks out here, so only the canonical-encoding rule can reject it.
        // The builder writes 520, 520, then the empty push.
        {"an empty chunk before data", false, "canonical form", [](Parts& p) {
             const Bytes d = Falcon1Data();
             std::vector<Bytes> c(1, Bytes(d.begin(), d.begin() + 520));
             c.push_back(Bytes());
             c.push_back(Bytes(d.begin() + 520, d.begin() + 1040));
             p[0] = Part(StrBytes("FLC1FULL"), Hdr(1, 0, 1, 0, 897, 1040), c, REDEEM);
         }},
        // A key with no signature: only the pk_len check can reject it, because the data is as long as full_len.
        {"a key and no signature", false, "pk_len must be smaller", [](Parts& p) {
             const Bytes d = Falcon1Data();
             std::vector<Bytes> c(1, Bytes(d.begin(), d.begin() + 520));
             c.push_back(Bytes(d.begin() + 520, d.begin() + 897));
             c.push_back(Bytes());
             p[0] = Part(StrBytes("FLC1FULL"), Hdr(1, 0, 1, 0, 897, 897), c, REDEEM);
         }},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        Parts parts = cases[i].dilithium ? Dilithium3() : Falcon1();
        cases[i].mutate(parts);
        CheckRejected(parts, cases[i].why, cases[i].label);
    }

    CheckRejected(Parts(), "no carrier scriptSigs", "no scriptSigs");

    // The tag must be exactly one of the known eight bytes. The longer one guards a read past the end of the expected tag.
    const char* badTags[] = {"XXXXFULL", "flc1FULL", "FLC1full", "FLC1DIL2", "FLC1FUL!", "RCG4FULL", "FLC1", "FLC1FULLX", ""};
    for (size_t i = 0; i < sizeof(badTags) / sizeof(badTags[0]); i++) {
        Parts parts = Falcon1();
        SetPush(parts, 0, 0, StrBytes(badTags[i]));
        CheckRejected(parts, "unknown reveal tag", std::string("tag '") + badTags[i] + "'");
    }
}

BOOST_AUTO_TEST_CASE(carrier_scriptsig_detection)
{
    // decodepqcarrier uses this to pick the carrier inputs out of a reveal. It looks at the tag only.
    BOOST_CHECK(PQLooksLikeCarrierScriptSig(Falcon1()[0]));
    BOOST_CHECK(PQLooksLikeCarrierScriptSig(Dilithium3()[2]));
    BOOST_CHECK(PQLooksLikeCarrierScriptSig(CScript() << StrBytes("FLC1FULL"))); // parsing is what rejects a broken part

    const CScript no[] = {
        CScript(),
        CScript() << Bytes(71, 1) << Bytes(33, 2), // an ordinary P2PKH spend
        CScript() << StrBytes("XXXXFULL"),
        CScript() << StrBytes("flc1FULL"),
        CScript() << StrBytes("FLC1FUL"),   // seven bytes
        CScript() << StrBytes("FLC1FULLX"), // nine bytes
        Raw(StrBytes("\x07" "FLC1FULL")), // the tag is there but the first byte is not a push of 8
        Raw(Bytes(8, 0x08)),              // a push of 8 with no room for it
    };
    for (size_t i = 0; i < sizeof(no) / sizeof(no[0]); i++)
        BOOST_CHECK_MESSAGE(!PQLooksLikeCarrierScriptSig(no[i]), "case " << i);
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
        BOOST_REQUIRE_MESSAGE(PQParseCarrier(Parts(1, scriptSig), out, error), label << ": " << error);
        BOOST_CHECK_MESSAGE(out.scheme == PQScheme::FALCON512, label);
        BOOST_CHECK_EQUAL(out.pubkey.size(), 897u);
        BOOST_CHECK_EQUAL(out.sig.size(), sigLens[i]);

        // The commitment in the OP_RETURN is SHA256(pubkey || signature), in digest order.
        uint256 c = PQCommitment(out.pubkey, out.sig);
        BOOST_CHECK_EQUAL(HexStr(c.begin(), c.end()), vectors[i]["commitment"].get_str());

        Parts again = PQCarrierScriptSigs(out);
        BOOST_REQUIRE_EQUAL(again.size(), 1u);
        BOOST_CHECK_MESSAGE(again[0] == scriptSig, label << ": re-encoding differs");
    }
}

BOOST_AUTO_TEST_SUITE_END()
