// Copyright (c) 2026 The Whippet Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "pqcarrier.h"

#include "data/pq_mainnet_reveals.json.h"
#include "data/pq_interop_vectors.h"
#include "data/pq_mainnet_v2.h"

#include "hash.h"
#include "key.h"
#include "policy/policy.h"
#include "pqcommit.h"
#include "pqcrypto.h"
#include "pubkey.h"
#include "amount.h"
#include "arith_uint256.h"
#include "primitives/transaction.h"
#include "script/interpreter.h"
#include "script/script.h"
#include "script/standard.h"
#include "streams.h"
#include "test/pq_test_util.h"
#include "test/test_bitcoin.h"
#include "utilstrencodings.h"
#include "version.h"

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
    return pqtest::V1ScriptSigs(MakePayload(PQScheme::FALCON512, 654));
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
    Parts parts = pqtest::V1ScriptSigs(MakePayload(PQScheme::DILITHIUM2, 2420));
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

// The v2 carrier redeem script from design note 2026-12-08, built here from its definition so the theft test
// does not depend on the codec: <sender key> CHECKSIGVERIFY, then SHA256 <hash> EQUALVERIFY for chunk 2, chunk 1,
// chunk 0, the header, and the tag, then TRUE.
CScript V2Redeem(const CPubKey& sender, const Bytes& tag, const Bytes& hdr, const std::vector<Bytes>& chunks)
{
    BOOST_REQUIRE_EQUAL(chunks.size(), 3u);
    const Bytes* data[5] = {&chunks[2], &chunks[1], &chunks[0], &hdr, &tag};
    CScript s;
    s << Bytes(sender.begin(), sender.end()) << OP_CHECKSIGVERIFY;
    for (int i = 0; i < 5; i++) {
        Bytes h(CSHA256::OUTPUT_SIZE);
        CSHA256().Write(data[i]->data(), data[i]->size()).Finalize(h.data());
        s << OP_SHA256 << h << OP_EQUALVERIFY;
    }
    s << OP_TRUE;
    return s;
}

// A carrier output (a P2SH output paying to `redeem`) and a spend of it that pays one output.
struct CarrierSpend {
    CScript redeem;
    CMutableTransaction credit;
    CMutableTransaction spend;

    explicit CarrierSpend(const CScript& redeemIn) : redeem(redeemIn)
    {
        credit.nVersion = 1;
        credit.vin.resize(1);
        credit.vin[0].prevout.SetNull();
        credit.vin[0].scriptSig = CScript() << OP_0 << OP_0;
        credit.vout.resize(1);
        credit.vout[0].scriptPubKey = GetScriptForDestination(CScriptID(redeem));
        credit.vout[0].nValue = 100000000; // 1 WHT, the carrier value

        spend.nVersion = 1;
        spend.vin.resize(1);
        spend.vin[0].prevout.hash = credit.GetHash();
        spend.vin[0].prevout.n = 0;
        spend.vout.resize(1);
        spend.vout[0].scriptPubKey = CScript() << OP_RETURN;
        spend.vout[0].nValue = credit.vout[0].nValue - 100000;
    }

    // A SIGHASH_ALL signature by `key` over the spend as it stands now.
    Bytes Sign(const CKey& key) const
    {
        uint256 h = SignatureHash(redeem, spend, 0, SIGHASH_ALL, credit.vout[0].nValue, SIGVERSION_BASE);
        Bytes sig;
        BOOST_REQUIRE(key.Sign(h, sig));
        sig.push_back(SIGHASH_ALL);
        return sig;
    }

    // Run the script on the current spend with the given scriptSig. Returns the error, SCRIPT_ERR_OK on success.
    ScriptError Verify(const CScript& scriptSig, unsigned int flags) const
    {
        ScriptError err = SCRIPT_ERR_UNKNOWN_ERROR;
        VerifyScript(scriptSig, credit.vout[0].scriptPubKey, NULL, flags,
                     MutableTransactionSignatureChecker(&spend, 0, credit.vout[0].nValue), &err);
        return err;
    }
};

// The reveal scriptSig: tag, header, three chunks, the sender signature, the redeem script.
CScript V2ScriptSig(const Bytes& tag, const Bytes& hdr, const std::vector<Bytes>& chunks, const Bytes& sig, const CScript& redeem)
{
    CScript s;
    s << tag << hdr << chunks[0] << chunks[1] << chunks[2] << sig << Bytes(redeem.begin(), redeem.end());
    return s;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pqcarrier_tests, BasicTestingSetup)

// A version 1 carrier output can be spent by anyone who sees TX_C, so the node's v1 builders make nothing.
BOOST_AUTO_TEST_CASE(v1_builders_fail_closed)
{
    BOOST_CHECK(PQCarrierRedeemScript().empty());
    BOOST_CHECK(PQCarrierOutputScript().empty());
    const PQPayload falcon = MakePayload(PQScheme::FALCON512, 654);
    const PQPayload dilithium = MakePayload(PQScheme::DILITHIUM2, 2420);
    BOOST_CHECK_EQUAL(PQCarrierPartCount(falcon), 0u);
    BOOST_CHECK_EQUAL(PQCarrierPartCount(dilithium), 0u);
    BOOST_CHECK(PQCarrierScriptSigs(falcon).empty());
    BOOST_CHECK(PQCarrierScriptSigs(dilithium).empty());
    // The test-only v1 builder still writes parts, so the reader has something to read.
    BOOST_CHECK(!pqtest::V1ScriptSigs(falcon).empty());
}

// The fixtures that write version 1 parts for the tests below.
BOOST_AUTO_TEST_CASE(redeem_and_output_scripts)
{
    CScript r = pqtest::V1Redeem();
    BOOST_CHECK_EQUAL(HexStr(r.begin(), r.end()), "757575757551");
    CScript o = pqtest::V1OutputScript();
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
        Parts parts = pqtest::V1ScriptSigs(p);
        BOOST_CHECK_MESSAGE(pqtest::V1PartCount(p) == cases[i].parts, "case " << i);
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
        BOOST_CHECK_EQUAL(pqtest::V1PartCount(p), 0u);
        BOOST_CHECK(pqtest::V1ScriptSigs(p).empty());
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

        Parts again = pqtest::V1ScriptSigs(out);
        BOOST_REQUIRE_EQUAL(again.size(), 1u);
        BOOST_CHECK_MESSAGE(again[0] == scriptSig, label << ": re-encoding differs");
    }
}

// The reason for porting v2. A carrier output pays to the hash of its redeem script, and that script has to stop
// anyone but the sender from spending it, or from redirecting the sender's own reveal. These cases run the
// interpreter with both the mandatory (consensus) flags and the standard (relay) flags.
BOOST_AUTO_TEST_CASE(v2_carrier_cannot_be_swept)
{
    CKey sender, thief;
    sender.MakeNewKey(true);
    thief.MakeNewKey(true);
    const Bytes tag = StrBytes("FLC1FULL");
    const Bytes hdr = Hdr(2, 0, 1, 0, 897, 1549);
    std::vector<Bytes> chunks;
    chunks.push_back(pqtest::Pattern(445, 0x21));
    chunks.push_back(pqtest::Pattern(445, 0x42));
    chunks.push_back(pqtest::Pattern(445, 0x63));

    CarrierSpend c(V2Redeem(sender.GetPubKey(), tag, hdr, chunks));
    BOOST_CHECK_EQUAL(c.redeem.size(), 211u);

    const unsigned int flagSets[2] = {MANDATORY_SCRIPT_VERIFY_FLAGS, STANDARD_SCRIPT_VERIFY_FLAGS};
    // A wrong but well-formed signature fails CHECKSIG, and the standard NULLFAIL rule reports it by its own name.
    const ScriptError wrongSig[2] = {SCRIPT_ERR_CHECKSIGVERIFY, SCRIPT_ERR_SIG_NULLFAIL};
    for (int f = 0; f < 2; f++) {
        const unsigned int flags = flagSets[f];
        const std::string label = f == 0 ? "mandatory flags: " : "standard flags: ";

        // The sender can reveal.
        BOOST_CHECK_MESSAGE(c.Verify(V2ScriptSig(tag, hdr, chunks, c.Sign(sender), c.redeem), flags) == SCRIPT_ERR_OK, label << "sender's reveal");

        // Someone who saw TX_C has the tag, header, and chunks only if the sender already revealed. Even with all
        // of them, no signature fails.
        BOOST_CHECK_MESSAGE(c.Verify(V2ScriptSig(tag, hdr, chunks, Bytes(), c.redeem), flags) == SCRIPT_ERR_CHECKSIGVERIFY, label << "no signature");

        // Another key's valid signature fails.
        BOOST_CHECK_MESSAGE(c.Verify(V2ScriptSig(tag, hdr, chunks, c.Sign(thief), c.redeem), flags) == wrongSig[f], label << "another key's signature");

        // The sender's signature cannot be reused to redirect the funds. It commits to the outputs.
        const Bytes ownerSig = c.Sign(sender);
        CarrierSpend moved = c;
        moved.spend.vout[0].scriptPubKey = GetScriptForDestination(thief.GetPubKey().GetID());
        BOOST_CHECK_MESSAGE(moved.Verify(V2ScriptSig(tag, hdr, chunks, ownerSig, moved.redeem), flags) == wrongSig[f], label << "sender's signature on changed outputs");

        // Swapping a data push fails on its hash, even with a fresh signature from the sender. The redeem script is
        // fixed by the output, so the data cannot change after TX_C.
        std::vector<Bytes> swapped = chunks;
        std::swap(swapped[0], swapped[1]);
        BOOST_CHECK_MESSAGE(c.Verify(V2ScriptSig(tag, hdr, swapped, c.Sign(sender), c.redeem), flags) == SCRIPT_ERR_EQUALVERIFY, label << "swapped chunks");

        // A redeem script for another key is a different output, so it cannot spend this one.
        CScript other = V2Redeem(thief.GetPubKey(), tag, hdr, chunks);
        BOOST_CHECK_MESSAGE(c.Verify(V2ScriptSig(tag, hdr, chunks, c.Sign(thief), other), flags) == SCRIPT_ERR_EVAL_FALSE, label << "redeem script for another key");
    }
}

// What v1 allows, so the test above is known to be able to fail. Delete this case when the v1 builders become stubs.
BOOST_AUTO_TEST_CASE(v1_carrier_can_be_swept)
{
    CarrierSpend c(pqtest::V1Redeem());
    std::vector<Bytes> junk(3, Bytes(10, 0xee));
    CScript scriptSig;
    scriptSig << StrBytes("FLC1FULL") << Bytes(8, 0xff) << junk[0] << junk[1] << junk[2] << Bytes(c.redeem.begin(), c.redeem.end());
    BOOST_CHECK(c.Verify(scriptSig, MANDATORY_SCRIPT_VERIFY_FLAGS) == SCRIPT_ERR_OK);
    BOOST_CHECK(c.Verify(scriptSig, STANDARD_SCRIPT_VERIFY_FLAGS) == SCRIPT_ERR_OK);
}

// ---- Carrier v2, parts ----

namespace {

// Ed's fixtures for the golden vector: the secp256k1 generator as sender key, and a dummy 73-byte signature
// that ends in SIGHASH_ALL.
const Bytes GOLDEN_SENDER_KEY = ParseHex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");

Bytes GoldenSenderSig()
{
    Bytes sig(73, 0x01);
    sig[0] = 0x30;
    sig[1] = 0x44;
    return sig;
}

CScript GoldenScriptSig()
{
    Bytes raw = ParseHex(PQ_INTEROP_SCRIPTSIG_HEX);
    return CScript(raw.begin(), raw.end());
}

// The golden scriptSig as its seven pushes, so a test can change one and put it back together.
struct GoldenPushes {
    Bytes tag, hdr, sig, redeem;
    std::vector<Bytes> chunks;
    GoldenPushes()
    {
        std::vector<Bytes> p = Pushes(GoldenScriptSig());
        BOOST_REQUIRE_EQUAL(p.size(), 7u);
        tag = p[0];
        hdr = p[1];
        chunks.assign(p.begin() + 2, p.begin() + 5);
        sig = p[5];
        redeem = p[6];
    }
    CScript Build() const
    {
        CScript s;
        s << tag << hdr << chunks[0] << chunks[1] << chunks[2] << sig << redeem;
        return s;
    }
};

void CheckPartRejected(const CScript& scriptSig, const std::string& why, const std::string& label)
{
    PQCarrierPartV2 part;
    std::string error;
    BOOST_CHECK_MESSAGE(!PQParseCarrierPartV2(scriptSig, part, error), label << " was accepted");
    BOOST_CHECK_MESSAGE(error.find(why) != std::string::npos, label << ": error was '" << error << "', expected it to contain '" << why << "'");
}

} // namespace

BOOST_AUTO_TEST_CASE(v2_part_sizes_and_counts)
{
    BOOST_CHECK_EQUAL(PQ_CARRIER_V2_PART_MAX, 1335u);
    BOOST_CHECK_EQUAL(PQ_CARRIER_V2_CHUNK_MAX * 3, PQ_CARRIER_V2_PART_MAX);

    // The two mainnet Falcon payloads (1,549 and 1,554 bytes) and a worst case Falcon payload (1,563) need two parts
    // now. Dilithium2 (1,312 + 2,420) still needs three. Ed's 28-part case is 16,144 + 20,768.
    const size_t sizes[] = {0, 1, 1335, 1336, 1549, 1554, 1563, 2670, 2671, 3732, 36912, 65535};
    const size_t parts[] = {0, 1, 1, 2, 2, 2, 2, 2, 3, 3, 28, 50};
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++)
        BOOST_CHECK_MESSAGE(PQCarrierPartCountV2(sizes[i]) == parts[i], sizes[i] << " bytes");
    BOOST_CHECK_EQUAL(PQCarrierPartCountV2(65536), 0u); // full_len is a 16-bit field
}

BOOST_AUTO_TEST_CASE(v2_redeem_script_layout)
{
    CScript redeem;
    BOOST_REQUIRE(PQCarrierPartRedeemScriptV2(PQScheme::FALCON512, Bytes(100, 0x11), Bytes(1235, 0x11), 0, 0, GOLDEN_SENDER_KEY, redeem));
    BOOST_CHECK_EQUAL(redeem.size(), 211u);
    BOOST_CHECK_EQUAL(HexStr(redeem.begin(), redeem.begin() + 35), "210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ad");
    BOOST_CHECK_EQUAL(redeem[redeem.size() - 1], OP_TRUE);
    // Five checks of OP_SHA256, a 32-byte push, and OP_EQUALVERIFY.
    for (size_t i = 0; i < 5; i++) {
        const size_t at = 35 + 35 * i;
        BOOST_CHECK_EQUAL(redeem[at], OP_SHA256);
        BOOST_CHECK_EQUAL(redeem[at + 1], 32u);
        BOOST_CHECK_EQUAL(redeem[at + 34], OP_EQUALVERIFY);
    }

    // The sender key goes into the script, so a different key is a different script (and a different output).
    Bytes other = GOLDEN_SENDER_KEY;
    other[0] = 0x03;
    CScript redeem2;
    BOOST_REQUIRE(PQCarrierPartRedeemScriptV2(PQScheme::FALCON512, Bytes(100, 0x11), Bytes(1235, 0x11), 0, 0, other, redeem2));
    BOOST_CHECK(redeem != redeem2);

    // So is the restore index, because it is in the header the script commits to.
    CScript redeem3;
    BOOST_REQUIRE(PQCarrierPartRedeemScriptV2(PQScheme::FALCON512, Bytes(100, 0x11), Bytes(1235, 0x11), 0, 1, GOLDEN_SENDER_KEY, redeem3));
    BOOST_CHECK(redeem != redeem3);
}

// Ed's one-part vector, rebuilt byte for byte and then parsed.
BOOST_AUTO_TEST_CASE(v2_golden_vector)
{
    const CScript golden = GoldenScriptSig();
    BOOST_CHECK_EQUAL(golden.size(), 1649u);

    CScript built;
    BOOST_REQUIRE(PQCarrierPartScriptSigV2(PQScheme::FALCON512, Bytes(100, 0x11), Bytes(1235, 0x11), 0, 0, GOLDEN_SENDER_KEY, GoldenSenderSig(), built));
    BOOST_CHECK_MESSAGE(built == golden, "our scriptSig differs from Ed's");

    PQCarrierPartV2 part;
    std::string error;
    BOOST_REQUIRE_MESSAGE(PQParseCarrierPartV2(golden, part, error), error);
    BOOST_CHECK(part.scheme == PQScheme::FALCON512);
    BOOST_CHECK_EQUAL(part.header.version, 2u);
    BOOST_CHECK_EQUAL(part.header.part_index, 0u);
    BOOST_CHECK_EQUAL(part.header.part_total, 1u);
    BOOST_CHECK_EQUAL(part.header.restore_index, 0u);
    BOOST_CHECK_EQUAL(part.header.pk_len, 100u);
    BOOST_CHECK_EQUAL(part.header.full_len, 1335u);
    BOOST_CHECK(part.data == Bytes(1335, 0x11));
    BOOST_CHECK(part.senderPubKey == GOLDEN_SENDER_KEY);
    BOOST_CHECK(part.senderSig == GoldenSenderSig());
    CScript redeem;
    BOOST_REQUIRE(PQCarrierPartRedeemScriptV2(PQScheme::FALCON512, Bytes(100, 0x11), Bytes(1235, 0x11), 0, 0, GOLDEN_SENDER_KEY, redeem));
    BOOST_CHECK(part.redeem == redeem);
}

// Ed's standalone ML-DSA-44 vector: a key and a signature over 32 zero bytes, made under the version 2 context.
BOOST_AUTO_TEST_CASE(v2_ed_mldsa_vector)
{
    const Bytes pk = ParseHex(PQ_INTEROP_PK_HEX);
    const Bytes sig = ParseHex(PQ_INTEROP_SIG_HEX);
    const Bytes msg(32, 0);
    BOOST_REQUIRE_EQUAL(pk.size(), 1312u);
    BOOST_REQUIRE_EQUAL(sig.size(), 2420u);
    Bytes ctx2, ctx1;
    BOOST_REQUIRE(PQContextForCarrierVersion(2, ctx2));
    BOOST_REQUIRE(PQContextForCarrierVersion(1, ctx1));
    BOOST_CHECK(PQVerify(PQScheme::DILITHIUM2, pk, msg, ctx2, sig));
    // The version 1 (empty) context and the Phase 2 opcode context must not verify it.
    BOOST_CHECK(!PQVerify(PQScheme::DILITHIUM2, pk, msg, ctx1, sig));
    const std::string opcodeCtx = "dogecoin-checksigpq-v1";
    BOOST_CHECK(!PQVerify(PQScheme::DILITHIUM2, pk, msg, Bytes(opcodeCtx.begin(), opcodeCtx.end()), sig));
    Bytes other = msg;
    other[0] = 1;
    BOOST_CHECK(!PQVerify(PQScheme::DILITHIUM2, pk, other, ctx2, sig));
    Bytes bad = sig;
    bad[100] ^= 1;
    BOOST_CHECK(!PQVerify(PQScheme::DILITHIUM2, pk, msg, ctx2, bad));
}

// Ed's core test pqc_carrier_v2_accepts_minimal_small_pushes_and_padding: a part that carries one byte more than
// full_len (pk_len 1, full_len 2, three one-byte chunks). Ed confirmed on libdogecoin PR 466 that padding and other
// splits are invalid, and 2dd736e makes his verifier reject them as ours does.
BOOST_AUTO_TEST_CASE(v2_ed_padded_part)
{
    const std::string t = "FLC1FULL";
    const Bytes tagBytes(t.begin(), t.end());
    const Bytes header = ParseHex("0200010000010002"); // pk_len 1, full_len 2
    // A scriptSig for these three chunks, which may be split any way the sender likes.
    struct Build {
        static CScript Make(const Bytes& tag, const Bytes& header, const Bytes chunks[3])
        {
            CScript redeem;
            redeem << GOLDEN_SENDER_KEY << OP_CHECKSIGVERIFY;
            const Bytes* order[] = {&chunks[2], &chunks[1], &chunks[0], &header, &tag};
            for (const Bytes* d : order) {
                unsigned char h[32];
                CSHA256().Write(d->data(), d->size()).Finalize(h);
                redeem << OP_SHA256 << Bytes(h, h + 32) << OP_EQUALVERIFY;
            }
            redeem << OP_TRUE;
            CScript ss;
            ss << tag << header;
            for (int i = 0; i < 3; i++) {
                if (chunks[i].size() == 1 && chunks[i][0] >= 1 && chunks[i][0] <= 16)
                    ss << CScript::EncodeOP_N(chunks[i][0]);
                else if (chunks[i].size() == 1 && chunks[i][0] == 0x81)
                    ss << OP_1NEGATE;
                else
                    ss << chunks[i];
            }
            return ss << GoldenSenderSig() << Bytes(redeem.begin(), redeem.end());
        }
    };
    PQCarrierPartV2 part;
    std::string error;

    // KNOWN DIFFERENCE: Ed's verifier accepts padding and truncates to full_len, and we refuse it.
    // Allowing it was tried on 2026-12-10. The canonical padded part then parsed, but Ed's literal part still failed
    // ("redeem script does not match the pushed data"), because we rebuild the chunk boundaries from the data and
    // his three one-byte chunks are not the canonical split. Accepting it fully means keeping the chunks as sent.
    // Ed's literal case: three one-byte chunks, one byte more than full_len.
    const Bytes edChunks[3] = {Bytes(1, 1), Bytes(1, 2), Bytes(1, 0x81)};
    BOOST_CHECK(!PQParseCarrierPartV2(Build::Make(tagBytes, header, edChunks), part, error));
    BOOST_CHECK_EQUAL(error, "part carries 3 bytes, expected 2");

    // The same padding in the canonical split: all three bytes in chunk 0.
    const Bytes canonChunks[3] = {ParseHex("010281"), Bytes(), Bytes()};
    BOOST_CHECK(!PQParseCarrierPartV2(Build::Make(tagBytes, header, canonChunks), part, error));
    BOOST_CHECK_EQUAL(error, "part carries 3 bytes, expected 2");
}

// Parts after the first, short last parts, and the one-byte pushes that need OP_1 to OP_16.
BOOST_AUTO_TEST_CASE(v2_part_roundtrip_and_minimal_pushes)
{
    Bytes pk(100, 0x44), sig(1400, 0x55); // 1,500 bytes: parts of 1,335 and 165
    for (size_t index = 0; index < 2; index++) {
        CScript s;
        BOOST_REQUIRE(PQCarrierPartScriptSigV2(PQScheme::FALCON512, pk, sig, index, 0, GOLDEN_SENDER_KEY, GoldenSenderSig(), s));
        PQCarrierPartV2 part;
        std::string error;
        BOOST_REQUIRE_MESSAGE(PQParseCarrierPartV2(s, part, error), "part " << index << ": " << error);
        BOOST_CHECK_EQUAL(part.header.part_index, index);
        BOOST_CHECK_EQUAL(part.header.part_total, 2u);
        BOOST_CHECK_EQUAL(part.data.size(), index == 0 ? 1335u : 165u);
        BOOST_CHECK_MESSAGE(s.size() <= PQ_CARRIER_V2_SCRIPTSIG_MAX, "part " << index << " is " << s.size() << " bytes");
    }

    // A last part of exactly one byte, for each value that has a one-opcode push.
    const unsigned char tails[] = {0x01, 0x05, 0x10, 0x81, 0x11, 0x00, 0x80, 0xff};
    for (size_t i = 0; i < sizeof(tails); i++) {
        Bytes sig1(1236, 0x55); // 100 + 1,236 = 1,336 bytes, so part 1 is one byte
        sig1.back() = tails[i];
        CScript s;
        BOOST_REQUIRE(PQCarrierPartScriptSigV2(PQScheme::FALCON512, pk, sig1, 1, 0, GOLDEN_SENDER_KEY, GoldenSenderSig(), s));
        const bool oneOpcode = (tails[i] >= 1 && tails[i] <= 16) || tails[i] == 0x81;
        // Chunk 0 starts after the tag (9 bytes) and the header (9 bytes).
        BOOST_CHECK_MESSAGE((s[18] != 0x01) == oneOpcode, "tail byte " << HexStr(&tails[i], &tails[i] + 1));
        PQCarrierPartV2 part;
        std::string error;
        BOOST_CHECK_MESSAGE(PQParseCarrierPartV2(s, part, error), "tail byte " << HexStr(&tails[i], &tails[i] + 1) << ": " << error);
        BOOST_CHECK(part.data == Bytes(1, tails[i]));
    }
}

BOOST_AUTO_TEST_CASE(v2_builder_refuses_bad_input)
{
    CScript s;
    const Bytes pk(100, 0x44), sig(1400, 0x55);
    BOOST_CHECK(PQCarrierPartScriptSigV2(PQScheme::FALCON512, pk, sig, 0, 0, GOLDEN_SENDER_KEY, GoldenSenderSig(), s));
    BOOST_CHECK(!PQCarrierPartScriptSigV2(PQScheme::FALCON512, pk, sig, 2, 0, GOLDEN_SENDER_KEY, GoldenSenderSig(), s)); // two parts only
    BOOST_CHECK(!PQCarrierPartScriptSigV2(PQScheme::FALCON512, pk, Bytes(), 0, 0, GOLDEN_SENDER_KEY, GoldenSenderSig(), s)); // no signature
    BOOST_CHECK(!PQCarrierPartScriptSigV2(PQScheme::FALCON512, pk, Bytes(65536, 1), 0, 0, GOLDEN_SENDER_KEY, GoldenSenderSig(), s)); // over 16 bits
    BOOST_CHECK(!PQCarrierPartScriptSigV2(PQScheme::FALCON512, pk, sig, 0, 256, GOLDEN_SENDER_KEY, GoldenSenderSig(), s)); // restore_index is a byte
    Bytes uncompressed(65, 0x04);
    BOOST_CHECK(!PQCarrierPartScriptSigV2(PQScheme::FALCON512, pk, sig, 0, 0, uncompressed, GoldenSenderSig(), s));
    Bytes offCurve(33, 0xff); // x is above the field prime
    offCurve[0] = 0x02;
    BOOST_CHECK(!PQCarrierPartScriptSigV2(PQScheme::FALCON512, pk, sig, 0, 0, offCurve, GoldenSenderSig(), s));
    BOOST_CHECK(!PQCarrierPartScriptSigV2(PQScheme::FALCON512, pk, sig, 0, 0, Bytes(33, 0xff), GoldenSenderSig(), s)); // no 0xff prefix
    Bytes noHashType = GoldenSenderSig();
    noHashType.back() = 0x02; // SIGHASH_NONE
    BOOST_CHECK(!PQCarrierPartScriptSigV2(PQScheme::FALCON512, pk, sig, 0, 0, GOLDEN_SENDER_KEY, noHashType, s));
    BOOST_CHECK(!PQCarrierPartScriptSigV2(PQScheme::FALCON512, pk, sig, 0, 0, GOLDEN_SENDER_KEY, Bytes(), s));
}

BOOST_AUTO_TEST_CASE(v2_part_parser_refusals)
{
    {
        GoldenPushes g;
        g.chunks[1][7] ^= 0x01; // a changed chunk no longer matches the hash in the redeem script
        CheckPartRejected(g.Build(), "redeem script", "changed chunk");
    }
    {
        GoldenPushes g;
        g.chunks[0][0] = 0x22;
        std::swap(g.chunks[0], g.chunks[1]);
        CheckPartRejected(g.Build(), "redeem script", "chunks in a different order");
    }
    {
        GoldenPushes g;
        g.sig.back() = 0x02; // SIGHASH_NONE
        CheckPartRejected(g.Build(), "SIGHASH_ALL", "signature without SIGHASH_ALL");
    }
    {
        GoldenPushes g;
        g.sig.clear();
        CheckPartRejected(g.Build(), "SIGHASH_ALL", "empty signature");
    }
    {
        GoldenPushes g;
        g.hdr[0] = 0x01;
        CheckPartRejected(g.Build(), "version", "a version 1 header");
    }
    {
        GoldenPushes g;
        g.hdr[1] = 1; // part_index 1 of 1
        CheckPartRejected(g.Build(), "part_index", "part_index not below part_total");
    }
    {
        GoldenPushes g;
        g.hdr[7] ^= 0x01; // full_len 1,334 or 1,336: no longer matches the chunks
        CheckPartRejected(g.Build(), "expected", "full_len that disagrees with the chunks");
    }
    {
        GoldenPushes g;
        g.tag = StrBytes("XXXXFULL");
        CheckPartRejected(g.Build(), "tag", "unknown tag");
    }
    {
        GoldenPushes g;
        g.chunks[0].push_back(0x11); // 446 bytes
        CheckPartRejected(g.Build(), "445", "chunk of 446 bytes");
    }
    {
        GoldenPushes g;
        g.redeem[1] = 0x05; // not a compressed key prefix
        CheckPartRejected(g.Build(), "sender key", "redeem script with a malformed key");
    }
    {
        // A redeem script for a different valid key matches its own pushes, so a part parser can't tell it from
        // the sender's. TX_C's P2SH hash is what ties a part to its sender (see v2_carrier_cannot_be_swept).
        GoldenPushes g;
        CScript other;
        Bytes otherKey = GOLDEN_SENDER_KEY;
        otherKey[0] = 0x03;
        BOOST_REQUIRE(PQCarrierPartRedeemScriptV2(PQScheme::FALCON512, Bytes(100, 0x11), Bytes(1235, 0x11), 0, 0, otherKey, other));
        g.redeem.assign(other.begin(), other.end());
        PQCarrierPartV2 part;
        std::string error;
        BOOST_CHECK_MESSAGE(PQParseCarrierPartV2(g.Build(), part, error), "redeem script for another valid key: " << error);
        BOOST_CHECK(part.senderPubKey == otherKey);
    }
    {
        GoldenPushes g;
        g.redeem.pop_back();
        CheckPartRejected(g.Build(), "redeem script", "short redeem script");
    }
    {
        GoldenPushes g;
        CScript s;
        s << g.tag << g.hdr << g.chunks[0] << g.chunks[1] << g.chunks[2] << g.sig; // no redeem script
        CheckPartRejected(s, "seven pushes", "six pushes");
        CScript eight;
        eight << g.tag << g.hdr << OP_0 << OP_0 << OP_0 << OP_0 << OP_0 << OP_0;
        CheckPartRejected(eight, "seven pushes", "eight pushes");
    }
    {
        // The tag pushed with OP_PUSHDATA1 instead of a direct push.
        GoldenPushes g;
        CScript s;
        s.push_back(OP_PUSHDATA1);
        s.push_back(8);
        s.insert(s.end(), g.tag.begin(), g.tag.end());
        s << g.hdr << g.chunks[0] << g.chunks[1] << g.chunks[2] << g.sig << g.redeem;
        CheckPartRejected(s, "canonical", "non-minimal tag push");
    }
    {
        GoldenPushes g;
        CScript s = g.Build();
        s << OP_NOP;
        CheckPartRejected(s, "non-push opcode", "trailing opcode");
    }
    CheckPartRejected(Falcon1()[0], "seven pushes", "a version 1 part");
    CheckPartRejected(CScript(), "seven pushes", "an empty scriptSig");
}

// ---- Carrier v2, payloads and TX_BASE ----

namespace {

const CAmount CARRIER_VALUE = COIN;

// A synthetic TX_C and TX_R built with our own v2 builders: two base outputs (10 and 5 WHT), the commitment, and
// one carrier output per part, with the carrier cost taken out of output restore[0].
struct Pair {
    CMutableTransaction txc, txr;
    std::vector<CTxOut> base;
    PQPayload payload;
    uint256 txcHash;
    size_t firstCarrier;
    size_t parts;

    // restore[i] is the restore_index that part i carries. They differ only in tests of that mismatch.
    Pair(const PQPayload& pl, const std::vector<unsigned>& restore) : payload(pl)
    {
        parts = PQCarrierPartCountV2(pl.pubkey.size() + pl.sig.size());
        BOOST_REQUIRE_EQUAL(restore.size(), parts);
        base.push_back(CTxOut(10 * COIN, CScript() << OP_TRUE));
        base.push_back(CTxOut(5 * COIN, CScript() << OP_1));
        txc.nVersion = 1;
        txc.nLockTime = 7;
        txc.vin.push_back(CTxIn(COutPoint(uint256S("01"), 0), CScript() << OP_0, 0xfffffffe));
        txc.vout = base;
        txc.vout[std::min<size_t>(restore[0], txc.vout.size() - 1)].nValue -= parts * CARRIER_VALUE; // an out-of-range restore_index is a test of the checker
        txc.vout.push_back(CTxOut(0, PQCommitmentScript(pl.scheme, PQCommitment(pl.pubkey, pl.sig))));
        firstCarrier = txc.vout.size();
        for (size_t i = 0; i < parts; i++) {
            CScript redeem;
            BOOST_REQUIRE(PQCarrierPartRedeemScriptV2(pl.scheme, pl.pubkey, pl.sig, i, restore[i], GOLDEN_SENDER_KEY, redeem));
            txc.vout.push_back(CTxOut(CARRIER_VALUE, GetScriptForDestination(CScriptID(redeem))));
        }
        txcHash = CTransaction(txc).GetHash();
        txr.nVersion = 1;
        for (size_t i = 0; i < parts; i++) {
            CScript scriptSig;
            BOOST_REQUIRE(PQCarrierPartScriptSigV2(pl.scheme, pl.pubkey, pl.sig, i, restore[i], GOLDEN_SENDER_KEY, GoldenSenderSig(), scriptSig));
            txr.vin.push_back(CTxIn(COutPoint(txcHash, firstCarrier + i), scriptSig));
        }
        txr.vout.push_back(CTxOut(COIN, CScript() << OP_TRUE));
    }

    // Point TX_R at TX_C again after a change to TX_C.
    void Relink()
    {
        const uint256 now = CTransaction(txc).GetHash();
        for (size_t i = 0; i < txr.vin.size(); i++)
            if (txr.vin[i].prevout.hash == txcHash)
                txr.vin[i].prevout.hash = now;
        txcHash = now;
    }

    bool Reconstruct(std::string& error, PQPayload* payloadOut = NULL, PQCarrierHeader* headerOut = NULL, CMutableTransaction* baseOut = NULL, CAmount* costOut = NULL) const
    {
        PQPayload pl;
        PQCarrierHeader hdr;
        CMutableTransaction b;
        CAmount cost = -1;
        const bool ok = PQVerifyAndReconstructTxBaseV2(CTransaction(txc), CTransaction(txr), pl, hdr, b, cost, error);
        if (payloadOut) *payloadOut = pl;
        if (headerOut) *headerOut = hdr;
        if (baseOut) *baseOut = b;
        if (costOut) *costOut = cost;
        return ok;
    }

    void CheckRejected(const std::string& why, const std::string& label) const
    {
        std::string error;
        BOOST_CHECK_MESSAGE(!Reconstruct(error), label << " was accepted");
        BOOST_CHECK_MESSAGE(error.find(why) != std::string::npos, label << ": error was '" << error << "', expected it to contain '" << why << "'");
    }
};

std::vector<unsigned> Same(size_t n, unsigned restore)
{
    return std::vector<unsigned>(n, restore);
}

Pair FalconPair(unsigned restore = 0)
{
    return Pair(MakePayload(PQScheme::FALCON512, 654), Same(2, restore)); // 897 + 654 = 1,551 bytes, two parts
}

void CheckBase(const Pair& p, const CMutableTransaction& base, CAmount cost, unsigned restore)
{
    BOOST_CHECK_EQUAL(cost, (CAmount)p.parts * CARRIER_VALUE);
    BOOST_CHECK_EQUAL(base.nVersion, 1);
    BOOST_CHECK_EQUAL(base.nLockTime, 7u);
    BOOST_REQUIRE_EQUAL(base.vin.size(), 1u);
    BOOST_CHECK(base.vin[0].prevout == p.txc.vin[0].prevout);
    BOOST_CHECK(base.vin[0].scriptSig.empty());
    BOOST_CHECK_EQUAL(base.vin[0].nSequence, 0xfffffffeu);
    BOOST_REQUIRE_EQUAL(base.vout.size(), 2u);
    BOOST_CHECK(base.vout[0] == p.base[0]);
    BOOST_CHECK(base.vout[1] == p.base[1]);
    BOOST_CHECK_EQUAL(base.vout[restore].nValue, p.base[restore].nValue);
}

CMutableTransaction DecodeTxHex(const char* hex)
{
    Bytes raw = ParseHex(hex);
    CDataStream stream(raw, SER_NETWORK, PROTOCOL_VERSION);
    CMutableTransaction tx;
    stream >> tx;
    BOOST_REQUIRE(stream.empty());
    return tx;
}

} // namespace

BOOST_AUTO_TEST_CASE(v2_payload_from_parts)
{
    // Falcon: two parts, in either order. Dilithium2: three parts, in any order.
    PQPayload falcon = MakePayload(PQScheme::FALCON512, 654);
    Parts f;
    for (size_t i = 0; i < 2; i++) {
        f.push_back(CScript());
        BOOST_REQUIRE(PQCarrierPartScriptSigV2(falcon.scheme, falcon.pubkey, falcon.sig, i, 1, GOLDEN_SENDER_KEY, GoldenSenderSig(), f.back()));
    }
    PQPayload dil = MakePayload(PQScheme::DILITHIUM2, 2420);
    Parts d;
    for (size_t i = 0; i < 3; i++) {
        d.push_back(CScript());
        BOOST_REQUIRE(PQCarrierPartScriptSigV2(dil.scheme, dil.pubkey, dil.sig, i, 0, GOLDEN_SENDER_KEY, GoldenSenderSig(), d.back()));
    }

    PQPayload out;
    PQCarrierHeader hdr;
    std::string error;
    BOOST_REQUIRE_MESSAGE(PQParseCarrierV2(f, out, hdr, error), error);
    BOOST_CHECK(SamePayload(out, falcon));
    BOOST_CHECK_EQUAL(hdr.version, 2u);
    BOOST_CHECK_EQUAL(hdr.part_index, 0u);
    BOOST_CHECK_EQUAL(hdr.part_total, 2u);
    BOOST_CHECK_EQUAL(hdr.restore_index, 1u);
    BOOST_CHECK_EQUAL(hdr.pk_len, 897u);
    BOOST_CHECK_EQUAL(hdr.full_len, 1551u);
    std::swap(f[0], f[1]);
    BOOST_CHECK_MESSAGE(PQParseCarrierV2(f, out, hdr, error) && SamePayload(out, falcon), "reversed Falcon parts: " << error);

    const size_t orders[6][3] = {{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}};
    for (size_t o = 0; o < 6; o++) {
        Parts shuffled;
        for (size_t i = 0; i < 3; i++)
            shuffled.push_back(d[orders[o][i]]);
        BOOST_CHECK_MESSAGE(PQParseCarrierV2(shuffled, out, hdr, error) && SamePayload(out, dil), "Dilithium order " << o << ": " << error);
    }
}

BOOST_AUTO_TEST_CASE(v2_payload_refusals)
{
    PQPayload falcon = MakePayload(PQScheme::FALCON512, 654);
    PQPayload out = MakePayload(PQScheme::DILITHIUM2, 5); // must come back untouched
    PQCarrierHeader hdr;
    std::string error;
    Parts good;
    for (size_t i = 0; i < 2; i++) {
        good.push_back(CScript());
        BOOST_REQUIRE(PQCarrierPartScriptSigV2(falcon.scheme, falcon.pubkey, falcon.sig, i, 0, GOLDEN_SENDER_KEY, GoldenSenderSig(), good.back()));
    }
    BOOST_REQUIRE(PQParseCarrierV2(good, out, hdr, error));
    const PQPayload parsed = out;

    struct Case {
        Parts parts;
        const char* why;
        const char* label;
    } cases[5];
    cases[0].parts = Parts(1, good[0]);
    cases[0].why = "2 parts but 1";
    cases[0].label = "a missing part";
    cases[1].parts = Parts(2, good[0]);
    cases[1].why = "duplicate part_index";
    cases[1].label = "the same part twice";
    cases[2].parts = Parts();
    cases[2].why = "no carrier";
    cases[2].label = "no parts";
    {
        // Part 1 built with another restore_index.
        Parts p = good;
        BOOST_REQUIRE(PQCarrierPartScriptSigV2(falcon.scheme, falcon.pubkey, falcon.sig, 1, 1, GOLDEN_SENDER_KEY, GoldenSenderSig(), p[1]));
        cases[3].parts = p;
        cases[3].why = "disagrees";
        cases[3].label = "parts with different restore_index";
    }
    {
        // Ed's golden part has a 100-byte key, which is not Falcon-512's size.
        cases[4].parts = Parts(1, GoldenScriptSig());
        cases[4].why = "pk_len";
        cases[4].label = "a public key of the wrong size";
    }
    for (size_t i = 0; i < 5; i++) {
        PQPayload before = parsed;
        std::string e;
        BOOST_CHECK_MESSAGE(!PQParseCarrierV2(cases[i].parts, before, hdr, e), cases[i].label << " was accepted");
        BOOST_CHECK_MESSAGE(e.find(cases[i].why) != std::string::npos, cases[i].label << ": error was '" << e << "', expected '" << cases[i].why << "'");
        BOOST_CHECK_MESSAGE(SamePayload(before, parsed), cases[i].label << " changed the output");
    }

    // A part that does not parse fails with that part's error, and the error names the part.
    Parts broken = good;
    broken[1] = CScript() << Bytes(3, 1);
    BOOST_CHECK(!PQParseCarrierV2(broken, out, hdr, error));
    BOOST_CHECK_MESSAGE(error.find("part 1: ") == 0, error);
}

BOOST_AUTO_TEST_CASE(v2_reconstructs_tx_base)
{
    for (unsigned restore = 0; restore < 2; restore++) {
        Pair p = FalconPair(restore);
        BOOST_CHECK_EQUAL(p.txc.vout[restore].nValue, p.base[restore].nValue - 2 * CARRIER_VALUE);

        std::string error;
        PQPayload payload;
        PQCarrierHeader hdr;
        CMutableTransaction base;
        CAmount cost;
        BOOST_REQUIRE_MESSAGE(p.Reconstruct(error, &payload, &hdr, &base, &cost), "restore " << restore << ": " << error);
        BOOST_CHECK(SamePayload(payload, p.payload));
        BOOST_CHECK_EQUAL(hdr.restore_index, restore);
        CheckBase(p, base, cost, restore);

        // The order of TX_R's inputs does not matter, and neither does an unrelated input.
        std::reverse(p.txr.vin.begin(), p.txr.vin.end());
        p.txr.vin.push_back(CTxIn(COutPoint(uint256S("99"), 0), CScript() << OP_TRUE));
        BOOST_REQUIRE_MESSAGE(p.Reconstruct(error, &payload, &hdr, &base, &cost), "reordered, restore " << restore << ": " << error);
        CheckBase(p, base, cost, restore);
    }

    Pair d(MakePayload(PQScheme::DILITHIUM2, 2420), Same(3, 1));
    std::string error;
    CMutableTransaction base;
    CAmount cost;
    BOOST_REQUIRE_MESSAGE(d.Reconstruct(error, NULL, NULL, &base, &cost), error);
    CheckBase(d, base, cost, 1);
}

BOOST_AUTO_TEST_CASE(v2_reconstruction_refusals)
{
    {
        Pair p = FalconPair();
        p.txr.vin.pop_back();
        p.CheckRejected("carrier", "a missing part");
    }
    {
        Pair p = FalconPair();
        p.txr.vin.push_back(p.txr.vin[0]);
        p.CheckRejected("twice", "an input spent twice");
    }
    {
        Pair p = FalconPair();
        p.txr.vin.clear();
        p.CheckRejected("no inputs", "no inputs");
    }
    {
        Pair p = FalconPair();
        p.txc.vout.push_back(CTxOut(CARRIER_VALUE, CScript() << OP_TRUE)); // an output after the carriers
        p.Relink();
        p.CheckRejected("carrier", "an output after the carriers that TX_R does not spend");
    }
    {
        Pair p = FalconPair();
        p.txc.vout[p.firstCarrier].scriptPubKey = CScript() << OP_TRUE;
        p.Relink();
        p.CheckRejected("does not pay", "a carrier output that does not pay to the part's redeem script");
    }
    {
        // Another sender's key: its own redeem script, so a different output.
        Pair p = FalconPair();
        Bytes other = GOLDEN_SENDER_KEY;
        other[0] = 0x03;
        CScript redeem;
        BOOST_REQUIRE(PQCarrierPartRedeemScriptV2(p.payload.scheme, p.payload.pubkey, p.payload.sig, 0, 0, other, redeem));
        p.txc.vout[p.firstCarrier].scriptPubKey = GetScriptForDestination(CScriptID(redeem));
        p.Relink();
        p.CheckRejected("does not pay", "a carrier paid to another key's redeem script");
    }
    {
        Pair p = FalconPair();
        p.txc.vout[p.firstCarrier - 1].scriptPubKey = PQCommitmentScript(PQScheme::FALCON512, uint256S("1234"));
        p.Relink();
        p.CheckRejected("commitment", "a payload that does not hash to the commitment");
    }
    {
        Pair p = FalconPair();
        p.txc.vout[p.firstCarrier - 1].scriptPubKey = PQCommitmentScript(PQScheme::DILITHIUM2, PQCommitment(p.payload.pubkey, p.payload.sig));
        p.Relink();
        p.CheckRejected("scheme", "a commitment tagged for another scheme");
    }
    {
        Pair p = FalconPair();
        p.txc.vout[p.firstCarrier - 1].nValue = 1;
        p.Relink();
        p.CheckRejected("commitment output", "a commitment output with value");
    }
    {
        Pair p = FalconPair();
        std::swap(p.txc.vout[p.firstCarrier - 1], p.txc.vout[0]); // the commitment at index 0, so no TX_BASE output before it
        p.Relink();
        p.CheckRejected("commitment output", "a commitment at output 0");
    }
    {
        Pair p = FalconPair();
        p.txc.vout.push_back(p.txc.vout[p.firstCarrier - 1]);
        p.Relink();
        p.CheckRejected("commitment output", "two commitment outputs");
    }
    {
        Pair p = FalconPair();
        p.txc.vout.erase(p.txc.vout.begin() + p.firstCarrier - 1);
        p.Relink();
        p.CheckRejected("commitment output", "no commitment output");
    }
    {
        Pair p = FalconPair(2); // restore_index 2 with two base outputs: indexes 0 and 1 only
        p.CheckRejected("restore_index", "a restore_index past the last TX_BASE output");
    }
    {
        // Part 1 says restore_index 1, part 0 says 0. TX_C pays each part's own redeem script, so only the
        // comparison of the headers can catch it.
        std::vector<unsigned> restore(2, 0);
        restore[1] = 1;
        Pair p(MakePayload(PQScheme::FALCON512, 654), restore);
        p.CheckRejected("disagrees", "parts with different restore_index");
    }
    {
        Pair p = FalconPair();
        p.txc.vin.push_back(p.txc.vin[0]);
        p.Relink();
        p.CheckRejected("TX_C", "TX_C spending an outpoint twice");
    }
    {
        // A carrier worth more than the money supply can't be added back.
        Pair p = FalconPair();
        p.txc.vout[p.firstCarrier].nValue = MAX_MONEY + 1;
        p.Relink();
        p.CheckRejected("value", "a carrier outside the money range");
    }
    {
        // TX_BASE output 0 would be pushed past MAX_MONEY.
        Pair p = FalconPair();
        p.txc.vout[0].nValue = MAX_MONEY;
        p.txc.vout[p.firstCarrier].nValue = COIN;
        p.Relink();
        p.CheckRejected("value", "a restored output over MAX_MONEY");
    }
}

// Ed's signed Dilithium2 TX_C and TX_R: our code accepts it and rebuilds the message that the ML-DSA signature covers.
BOOST_AUTO_TEST_CASE(v2_ed_signed_transaction_pair)
{
    const CTransaction txc(DecodeTxHex(PQ_INTEROP_TXC_HEX)), txr(DecodeTxHex(PQ_INTEROP_TXR_HEX));
    const Bytes prev = ParseHex(PQ_INTEROP_PREV_HEX);
    const CScript previous(prev.begin(), prev.end());
    BOOST_CHECK_EQUAL(txr.vin.size(), 3u);

    BOOST_CHECK(PQCheckInput0(txc, previous));
    BOOST_CHECK(VerifyScript(txc.vin[0].scriptSig, previous, NULL, SCRIPT_VERIFY_P2SH, TransactionSignatureChecker(&txc, 0, 0)));
    // Every carrier input runs: the ECDSA signature, the data hashes, and the P2SH hash.
    for (size_t i = 0; i < txr.vin.size(); i++) {
        BOOST_REQUIRE(txr.vin[i].prevout.n < txc.vout.size());
        const CTxOut& carrier = txc.vout[txr.vin[i].prevout.n];
        ScriptError err = SCRIPT_ERR_OK;
        BOOST_CHECK_MESSAGE(VerifyScript(txr.vin[i].scriptSig, carrier.scriptPubKey, NULL, SCRIPT_VERIFY_P2SH,
                                         TransactionSignatureChecker(&txr, i, carrier.nValue), &err),
                            "carrier input " << i << ": script error " << (int)err);
    }

    PQPayload payload;
    PQCarrierHeader hdr;
    CMutableTransaction base;
    CAmount cost = -1;
    std::string error;
    BOOST_REQUIRE_MESSAGE(PQVerifyAndReconstructTxBaseV2(txc, txr, payload, hdr, base, cost, error), error);
    BOOST_CHECK(payload.scheme == PQScheme::DILITHIUM2);
    BOOST_CHECK_EQUAL(hdr.part_total, 3u);
    BOOST_CHECK_EQUAL(hdr.version, 2u);

    // The ML-DSA signature is over the legacy sighash of TX_BASE, input 0, with the previous output's script.
    const uint256 sighash = SignatureHash(previous, CTransaction(base), 0, SIGHASH_ALL, 0, SIGVERSION_BASE);
    const Bytes ctx = StrBytes("dogecoin-pqc-commitment-v1");
    BOOST_CHECK(PQVerify(payload.scheme, payload.pubkey, Bytes(sighash.begin(), sighash.end()), ctx, payload.sig));
    // Under the empty context of carrier v1 the same signature must fail.
    BOOST_CHECK(!PQVerify(payload.scheme, payload.pubkey, sighash, payload.sig));
}

// Real version-2 pairs from mainnet. The reconstructed TX_BASE must hash to the value in Ed's BIP.
BOOST_AUTO_TEST_CASE(v2_mainnet_pairs)
{
    struct Pair {
        const char *txc, *txr, *prev, *sighash;
        PQScheme scheme;
        unsigned parts;
    };
    const Pair pairs[] = {
        {PQ_MAINNET_V2_FALCON_TXC_HEX, PQ_MAINNET_V2_FALCON_TXR_HEX, PQ_MAINNET_V2_FALCON_PREV_HEX,
         PQ_MAINNET_V2_FALCON_SIGHASH_HEX, PQScheme::FALCON512, 2},
        {PQ_MAINNET_V2_MLDSA_TXC_HEX, PQ_MAINNET_V2_MLDSA_TXR_HEX, PQ_MAINNET_V2_MLDSA_PREV_HEX,
         PQ_MAINNET_V2_MLDSA_SIGHASH_HEX, PQScheme::DILITHIUM2, 3},
    };
    for (const Pair& p : pairs) {
        const CTransaction txc(DecodeTxHex(p.txc)), txr(DecodeTxHex(p.txr)), prevTx(DecodeTxHex(p.prev));
        BOOST_REQUIRE(prevTx.GetHash() == txc.vin[0].prevout.hash);
        const CScript previous = prevTx.vout.at(txc.vin[0].prevout.n).scriptPubKey;
        BOOST_CHECK(PQCheckInput0(txc, previous));
        for (size_t i = 0; i < txr.vin.size(); i++) {
            const CTxOut& carrier = txc.vout.at(txr.vin[i].prevout.n);
            BOOST_CHECK(VerifyScript(txr.vin[i].scriptSig, carrier.scriptPubKey, NULL, SCRIPT_VERIFY_P2SH,
                                     TransactionSignatureChecker(&txr, i, carrier.nValue)));
        }

        PQPayload payload;
        PQCarrierHeader hdr;
        CMutableTransaction base;
        CAmount cost = -1;
        std::string error;
        BOOST_REQUIRE_MESSAGE(PQVerifyAndReconstructTxBaseV2(txc, txr, payload, hdr, base, cost, error), error);
        BOOST_CHECK(payload.scheme == p.scheme);
        BOOST_CHECK_EQUAL(hdr.part_total, p.parts);
        BOOST_CHECK_EQUAL(hdr.restore_index, 1u);

        const uint256 sighash = SignatureHash(previous, CTransaction(base), 0, SIGHASH_ALL, 0, SIGVERSION_BASE);
        BOOST_CHECK_EQUAL(HexStr(sighash.begin(), sighash.end()), p.sighash);
        // The node cannot verify Falcon, so only the ML-DSA signature is checked here.
        if (p.scheme == PQScheme::DILITHIUM2) {
            const Bytes msg(sighash.begin(), sighash.end());
            BOOST_CHECK(PQVerify(p.scheme, payload.pubkey, msg, StrBytes("dogecoin-pqc-commitment-v1"), payload.sig));
            BOOST_CHECK(!PQVerify(p.scheme, payload.pubkey, sighash, payload.sig));
        }
    }
}

BOOST_AUTO_TEST_CASE(v2_input0_rule)
{
    const CTransaction txc(DecodeTxHex(PQ_INTEROP_TXC_HEX));
    const Bytes prev = ParseHex(PQ_INTEROP_PREV_HEX);
    const CScript previous(prev.begin(), prev.end());
    BOOST_REQUIRE(PQCheckInput0(txc, previous));

    const std::vector<Bytes> pushes = Pushes(txc.vin[0].scriptSig);
    BOOST_REQUIRE_EQUAL(pushes.size(), 2u);

    struct Case {
        CScript scriptSig;
        CScript previous;
        const char* label;
    };
    Bytes noAll = pushes[0];
    noAll.back() = 0x02;
    Bytes shortSig(8, 0x01);
    Bytes longSig(74, 0x01);
    Bytes otherKey = pushes[1];
    otherKey[0] ^= 0x01; // 02 <-> 03 is a different key and a different P2PKH hash
    Bytes uncompressed(65, 0x04);
    CScript otherPrev = previous;
    otherPrev[5] ^= 0x01;
    Case c[] = {
        {CScript() << noAll << pushes[1], previous, "a signature without SIGHASH_ALL"},
        {CScript() << shortSig << pushes[1], previous, "a signature of 8 bytes"},
        {CScript() << longSig << pushes[1], previous, "a signature of 74 bytes"},
        {CScript() << pushes[0] << otherKey, previous, "a key that does not match the previous output"},
        {CScript() << pushes[0] << uncompressed, previous, "an uncompressed key"},
        {CScript() << pushes[0], previous, "no key"},
        {CScript() << pushes[0] << pushes[1] << OP_0, previous, "an extra push"},
        {CScript() << pushes[1], previous, "a key in place of the signature"},
        {txc.vin[0].scriptSig, otherPrev, "the right scriptSig and another previous script"},
        {CScript(), previous, "an empty scriptSig"},
    };
    for (size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
        CMutableTransaction m(txc);
        m.vin[0].scriptSig = c[i].scriptSig;
        BOOST_CHECK_MESSAGE(!PQCheckInput0(CTransaction(m), c[i].previous), c[i].label << " was accepted");
    }
    CMutableTransaction none(txc);
    none.vin.clear();
    BOOST_CHECK(!PQCheckInput0(CTransaction(none), previous));
}

// ---- Carrier v2, signing a reveal ----

namespace {

// The private key behind GOLDEN_SENDER_KEY is 1, because that key is the generator point.
CKey GoldenKey()
{
    Bytes one(32, 0);
    one[31] = 1;
    CKey key;
    key.Set(one.begin(), one.end(), true);
    BOOST_REQUIRE(key.IsValid());
    BOOST_REQUIRE(key.GetPubKey() == CPubKey(GOLDEN_SENDER_KEY));
    return key;
}

// The unsigned reveal for a Pair: each input has the six pushes of an unsigned part.
CMutableTransaction UnsignedReveal(const Pair& p, unsigned restore = 0)
{
    CMutableTransaction txr(p.txr);
    for (size_t i = 0; i < p.parts; i++) {
        BOOST_REQUIRE(PQCarrierPartUnsignedScriptSigV2(p.payload.scheme, p.payload.pubkey, p.payload.sig, i, restore, GOLDEN_SENDER_KEY, txr.vin[i].scriptSig));
        BOOST_REQUIRE_EQUAL(Pushes(txr.vin[i].scriptSig).size(), 6u);
    }
    return txr;
}

// DER signatures (no hash type byte) over each input's hash.
std::vector<Bytes> SignInputs(const CMutableTransaction& unsignedTx, const CKey& key)
{
    std::vector<PQRevealInputV2> inputs;
    std::string error;
    BOOST_REQUIRE_MESSAGE(PQRevealInputsV2(CTransaction(unsignedTx), inputs, error), error);
    std::vector<Bytes> sigs;
    for (size_t i = 0; i < inputs.size(); i++) {
        Bytes der;
        BOOST_REQUIRE(key.Sign(inputs[i].sighash, der));
        sigs.push_back(der);
    }
    return sigs;
}

// The same signature with S replaced by n - S, which is valid ECDSA but high-S.
Bytes HighS(const Bytes& der)
{
    BOOST_REQUIRE(der.size() > 8 && der[0] == 0x30 && der[2] == 0x02);
    const size_t rLen = der[3];
    BOOST_REQUIRE(der[4 + rLen] == 0x02);
    const size_t sLen = der[5 + rLen];
    Bytes s32(32, 0);
    BOOST_REQUIRE(sLen <= 33);
    for (size_t i = 0; i < std::min<size_t>(sLen, 32); i++)
        s32[i] = der[5 + rLen + sLen - i]; // uint256 is little-endian, DER is big-endian
    arith_uint256 s = UintToArith256(uint256(s32));
    const arith_uint256 n = UintToArith256(uint256S("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"));
    s = n - s;
    uint256 sNew = ArithToUint256(s);
    Bytes sBytes(sNew.begin(), sNew.end());
    std::reverse(sBytes.begin(), sBytes.end());
    while (sBytes.size() > 1 && sBytes[0] == 0 && !(sBytes[1] & 0x80))
        sBytes.erase(sBytes.begin());
    if (sBytes[0] & 0x80)
        sBytes.insert(sBytes.begin(), 0);
    Bytes out(der.begin(), der.begin() + 4 + rLen);
    out.push_back(0x02);
    out.push_back((unsigned char)sBytes.size());
    out.insert(out.end(), sBytes.begin(), sBytes.end());
    out[1] = (unsigned char)(out.size() - 2);
    return out;
}

} // namespace

BOOST_AUTO_TEST_CASE(v2_sender_key_and_dummy_signature)
{
    BOOST_CHECK(PQValidSenderKey(GOLDEN_SENDER_KEY));
    Bytes odd = GOLDEN_SENDER_KEY;
    odd[0] = 0x03;
    BOOST_CHECK(PQValidSenderKey(odd));
    BOOST_CHECK(!PQValidSenderKey(Bytes(33, 0xff)));
    BOOST_CHECK(!PQValidSenderKey(Bytes(65, 0x04)));
    BOOST_CHECK(!PQValidSenderKey(Bytes()));
    Bytes bad = GOLDEN_SENDER_KEY;
    bad[0] = 0x04;
    BOOST_CHECK(!PQValidSenderKey(bad));

    BOOST_CHECK(PQDummySenderSigV2() == GoldenSenderSig());
    BOOST_CHECK_EQUAL(PQDummySenderSigV2().size(), 73u);
}

BOOST_AUTO_TEST_CASE(v2_carrier_version_of_a_scriptsig)
{
    BOOST_CHECK_EQUAL(PQCarrierScriptSigVersion(GoldenScriptSig()), 2u);
    BOOST_CHECK_EQUAL(PQCarrierScriptSigVersion(Falcon1()[0]), 1u);
    BOOST_CHECK_EQUAL(PQCarrierScriptSigVersion(CScript()), 0u);
    BOOST_CHECK_EQUAL(PQCarrierScriptSigVersion(CScript() << Bytes(71, 1) << Bytes(33, 2)), 0u);
    GoldenPushes g;
    g.hdr[0] = 0x03;
    BOOST_CHECK_EQUAL(PQCarrierScriptSigVersion(g.Build()), 0u);
    g.hdr[0] = 0x02;
    g.tag = StrBytes("XXXXFULL");
    BOOST_CHECK_EQUAL(PQCarrierScriptSigVersion(g.Build()), 0u);
    BOOST_CHECK_EQUAL(PQCarrierScriptSigVersion(CScript() << StrBytes("FLC1FULL")), 0u); // tag only
}

BOOST_AUTO_TEST_CASE(v2_unsigned_part_gets_its_signature)
{
    const Bytes pk(100, 0x11), sig(1235, 0x11);
    CScript unsignedPart, signedPart, expected;
    BOOST_REQUIRE(PQCarrierPartUnsignedScriptSigV2(PQScheme::FALCON512, pk, sig, 0, 0, GOLDEN_SENDER_KEY, unsignedPart));
    BOOST_REQUIRE(PQCarrierPartScriptSigV2(PQScheme::FALCON512, pk, sig, 0, 0, GOLDEN_SENDER_KEY, GoldenSenderSig(), expected));
    BOOST_CHECK_EQUAL(Pushes(unsignedPart).size(), 6u);
    BOOST_CHECK_EQUAL(unsignedPart.size(), expected.size() - 1 - 73); // the signature push is a length byte and 73 bytes

    std::string error;
    BOOST_REQUIRE_MESSAGE(PQCarrierPartAddSignatureV2(unsignedPart, GoldenSenderSig(), signedPart, error), error);
    BOOST_CHECK(signedPart == expected);
    BOOST_CHECK(signedPart == GoldenScriptSig());

    // Refusals: no SIGHASH_ALL, a part that is already signed, a part with a changed chunk, and no pushes.
    Bytes none = GoldenSenderSig();
    none.back() = 0x02;
    BOOST_CHECK(!PQCarrierPartAddSignatureV2(unsignedPart, none, signedPart, error));
    BOOST_CHECK_MESSAGE(error.find("SIGHASH_ALL") != std::string::npos, error);
    BOOST_CHECK(!PQCarrierPartAddSignatureV2(expected, GoldenSenderSig(), signedPart, error));
    BOOST_CHECK_MESSAGE(error.find("six pushes") != std::string::npos, error);
    {
        std::vector<Bytes> p = Pushes(unsignedPart);
        p[3][0] ^= 0x01;
        CScript changed;
        changed << p[0] << p[1] << p[2] << p[3] << p[4] << p[5];
        BOOST_CHECK(!PQCarrierPartAddSignatureV2(changed, GoldenSenderSig(), signedPart, error));
        BOOST_CHECK_MESSAGE(error.find("redeem script") != std::string::npos, error);
    }
    BOOST_CHECK(!PQCarrierPartAddSignatureV2(CScript(), GoldenSenderSig(), signedPart, error));

    // The builder refuses what the signed builder refuses.
    CScript ignored;
    BOOST_CHECK(!PQCarrierPartUnsignedScriptSigV2(PQScheme::FALCON512, pk, sig, 1, 0, GOLDEN_SENDER_KEY, ignored));
    BOOST_CHECK(!PQCarrierPartUnsignedScriptSigV2(PQScheme::FALCON512, pk, sig, 0, 0, Bytes(33, 0xff), ignored));
}

BOOST_AUTO_TEST_CASE(v2_reveal_is_signed_and_spends_the_carriers)
{
    const CKey key = GoldenKey();
    Pair p = FalconPair();
    const CMutableTransaction unsignedTx = UnsignedReveal(p);

    std::vector<PQRevealInputV2> inputs;
    std::string error;
    BOOST_REQUIRE_MESSAGE(PQRevealInputsV2(CTransaction(unsignedTx), inputs, error), error);
    BOOST_REQUIRE_EQUAL(inputs.size(), 2u);
    for (size_t i = 0; i < 2; i++) {
        BOOST_CHECK(inputs[i].senderKey == GOLDEN_SENDER_KEY);
        BOOST_CHECK_EQUAL(inputs[i].redeem.size(), 211u);
        BOOST_CHECK(inputs[i].sighash == SignatureHash(inputs[i].redeem, CTransaction(unsignedTx), i, SIGHASH_ALL, 0, SIGVERSION_BASE));
    }
    BOOST_CHECK(inputs[0].sighash != inputs[1].sighash);

    // With and without the hash type byte on the signatures, the result is the same and it runs.
    std::vector<Bytes> sigs = SignInputs(unsignedTx, key);
    std::vector<Bytes> withType = sigs;
    for (size_t i = 0; i < withType.size(); i++)
        withType[i].push_back(SIGHASH_ALL);
    CMutableTransaction a(unsignedTx), b(unsignedTx);
    BOOST_REQUIRE_MESSAGE(PQFinishRevealV2(a, sigs, error), error);
    BOOST_REQUIRE_MESSAGE(PQFinishRevealV2(b, withType, error), error);
    BOOST_CHECK(CTransaction(a).GetHash() == CTransaction(b).GetHash());
    const CTransaction finished(a);
    for (size_t i = 0; i < 2; i++) {
        ScriptError err = SCRIPT_ERR_OK;
        BOOST_CHECK_MESSAGE(VerifyScript(a.vin[i].scriptSig, p.txc.vout[p.firstCarrier + i].scriptPubKey, NULL, STANDARD_SCRIPT_VERIFY_FLAGS,
                                         TransactionSignatureChecker(&finished, i, p.txc.vout[p.firstCarrier + i].nValue), &err),
                            "input " << i << ": script error " << (int)err);
    }
    // And the reveal reconstructs TX_BASE against TX_C.
    p.txr = a;
    BOOST_CHECK_MESSAGE(p.Reconstruct(error), error);
}

BOOST_AUTO_TEST_CASE(v2_reveal_refuses_bad_signatures)
{
    const CKey key = GoldenKey();
    CKey thief;
    thief.MakeNewKey(true);
    const Pair p = FalconPair();
    const CMutableTransaction unsignedTx = UnsignedReveal(p);
    const std::vector<Bytes> good = SignInputs(unsignedTx, key);

    struct Case {
        std::vector<Bytes> sigs;
        const char* why;
        const char* label;
    };
    std::vector<Case> cases;
    {
        Case c = {SignInputs(unsignedTx, thief), "does not verify", "another key's signatures"};
        cases.push_back(c);
    }
    {
        std::vector<Bytes> swapped = good;
        std::swap(swapped[0], swapped[1]);
        Case c = {swapped, "does not verify", "signatures in the wrong order"};
        cases.push_back(c);
    }
    {
        std::vector<Bytes> one(good.begin(), good.begin() + 1);
        Case c = {one, "2 inputs but 1", "a missing signature"};
        cases.push_back(c);
    }
    {
        std::vector<Bytes> hi = good;
        hi[1] = HighS(good[1]);
        Case c = {hi, "low-S", "a high-S signature"};
        cases.push_back(c);
    }
    {
        std::vector<Bytes> typed = good;
        typed[0].push_back(0x02); // SIGHASH_NONE after the DER body
        Case c = {typed, "its hash type is not SIGHASH_ALL", "a signature for SIGHASH_NONE"};
        cases.push_back(c);
    }
    {
        std::vector<Bytes> junk = good;
        junk[0] = Bytes(70, 0x55);
        Case c = {junk, "signature is not DER", "a signature that is not DER"};
        cases.push_back(c);
    }
    {
        std::vector<Bytes> empty = good;
        empty[1].clear();
        Case c = {empty, "signature is not DER", "an empty signature"};
        cases.push_back(c);
    }
    {
        std::vector<Bytes> longer = good;
        longer[0].push_back(0x01);
        longer[0].push_back(0x01); // two bytes past the DER body
        Case c = {longer, "does not match its DER header", "a signature with trailing bytes"};
        cases.push_back(c);
    }
    {
        // The high-S signature is valid ECDSA, so the refusal below is the low-S rule and not a broken signature.
        std::vector<PQRevealInputV2> inputs;
        std::string error;
        BOOST_REQUIRE(PQRevealInputsV2(CTransaction(unsignedTx), inputs, error));
        BOOST_CHECK(CPubKey::CheckLowS(good[1]));
        BOOST_CHECK(!CPubKey::CheckLowS(HighS(good[1])));
        BOOST_CHECK(key.GetPubKey().Verify(inputs[1].sighash, HighS(good[1])));
    }
    for (size_t i = 0; i < cases.size(); i++) {
        CMutableTransaction tx(unsignedTx);
        std::string error;
        BOOST_CHECK_MESSAGE(!PQFinishRevealV2(tx, cases[i].sigs, error), cases[i].label << " was accepted");
        BOOST_CHECK_MESSAGE(error.find(cases[i].why) != std::string::npos, cases[i].label << ": error was '" << error << "', expected '" << cases[i].why << "'");
        BOOST_CHECK_MESSAGE(CTransaction(tx).GetHash() == CTransaction(unsignedTx).GetHash(), cases[i].label << " changed the transaction");
    }

    // A signature made for one transaction does not carry over to a changed reveal. The output is part of the hash.
    CMutableTransaction moved(unsignedTx);
    moved.vout[0].nValue -= 1;
    std::string error;
    BOOST_CHECK(!PQFinishRevealV2(moved, good, error));
    BOOST_CHECK_MESSAGE(error.find("does not verify") != std::string::npos, error);

    // An input that is not an unsigned part, and a reveal that is already finished.
    CMutableTransaction plain(unsignedTx);
    plain.vin[1].scriptSig = CScript() << Bytes(71, 1) << Bytes(33, 2);
    BOOST_CHECK(!PQFinishRevealV2(plain, good, error));
    CMutableTransaction done(unsignedTx);
    BOOST_REQUIRE(PQFinishRevealV2(done, good, error));
    BOOST_CHECK(!PQFinishRevealV2(done, good, error));
    BOOST_CHECK_MESSAGE(error.find("six pushes") != std::string::npos, error);
    CMutableTransaction empty;
    BOOST_CHECK(!PQFinishRevealV2(empty, std::vector<Bytes>(), error));
}

BOOST_AUTO_TEST_CASE(context_follows_the_carrier_version)
{
    Bytes ctx1, ctx2, untouched(3, 9);
    BOOST_REQUIRE(PQContextForCarrierVersion(1, ctx1));
    BOOST_REQUIRE(PQContextForCarrierVersion(2, ctx2));
    BOOST_CHECK(ctx1.empty());
    BOOST_CHECK(ctx2 == StrBytes("dogecoin-pqc-commitment-v1"));
    BOOST_CHECK_EQUAL(ctx2.size(), 26u); // no terminating NUL
    for (unsigned v = 0; v < 5; v++) {
        if (v == 1 || v == 2)
            continue;
        Bytes c = untouched;
        BOOST_CHECK_MESSAGE(!PQContextForCarrierVersion(v, c), "version " << v);
        BOOST_CHECK(c == untouched);
    }

    // A signature under each context verifies under its own version only, and the opcode context verifies under neither.
    Bytes pub, priv, sig1, sig2, sigOp;
    BOOST_REQUIRE(PQGenerateKeyPair(PQScheme::DILITHIUM2, pub, priv));
    const Bytes msg(32, 0x42);
    const Bytes opcodeCtx = StrBytes("dogecoin-checksigpq-v1");
    BOOST_REQUIRE(PQSign(PQScheme::DILITHIUM2, priv, msg, ctx1, sig1));
    BOOST_REQUIRE(PQSign(PQScheme::DILITHIUM2, priv, msg, ctx2, sig2));
    BOOST_REQUIRE(PQSign(PQScheme::DILITHIUM2, priv, msg, opcodeCtx, sigOp));
    BOOST_CHECK(PQVerify(PQScheme::DILITHIUM2, pub, msg, ctx1, sig1));
    BOOST_CHECK(PQVerify(PQScheme::DILITHIUM2, pub, msg, ctx2, sig2));
    BOOST_CHECK(!PQVerify(PQScheme::DILITHIUM2, pub, msg, ctx2, sig1));
    BOOST_CHECK(!PQVerify(PQScheme::DILITHIUM2, pub, msg, ctx1, sig2));
    BOOST_CHECK(!PQVerify(PQScheme::DILITHIUM2, pub, msg, ctx1, sigOp));
    BOOST_CHECK(!PQVerify(PQScheme::DILITHIUM2, pub, msg, ctx2, sigOp));
}

BOOST_AUTO_TEST_SUITE_END()
