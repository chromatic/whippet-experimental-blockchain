// Copyright (c) 2026 The Whippet Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Phase 1 changes no policy code. These tests prove that the transactions
// Ed Tubbs's commitments and carriers need are standard as the tree stands.
// If one fails, the fix is the smallest policy change that makes it pass.

#include "data/pq_mainnet_reveals.json.h"

#include "amount.h"
#include "coins.h"
#include "consensus/validation.h"
#include "pqcarrier.h"
#include "pqcommit.h"
#include "pqcrypto.h"
#include "policy/policy.h"
#include "primitives/transaction.h"
#include "pubkey.h"
#include "script/script.h"
#include "script/standard.h"
#include "serialize.h"
#include "test/pq_test_util.h"
#include "test/test_bitcoin.h"
#include "utilstrencodings.h"
#include "validation.h"
#include "version.h"
#include "whippet-fees.h"

#include <boost/test/unit_test.hpp>

#include <univalue.h>

extern UniValue read_json(const std::string& jsondata);

namespace {

typedef std::vector<unsigned char> Bytes;

const CAmount CARRIER_VALUE = COIN; // the BIP's stated minimum: 1 DOGE per carrier output

using pqtest::MakePayload;
using pqtest::P2PKH;

// A funding input with a normal push-only scriptSig, and one payment output.
CMutableTransaction BaseTx()
{
    CMutableTransaction tx;
    tx.vin.resize(1);
    tx.vin[0].prevout = COutPoint(uint256S("1111111111111111111111111111111111111111111111111111111111111111"), 0);
    tx.vin[0].scriptSig << Bytes(71, 1) << Bytes(33, 2);
    tx.vout.push_back(CTxOut(5 * COIN, P2PKH()));
    return tx;
}

// TX_C: the base transaction plus the commitment and `count` carrier outputs.
CMutableTransaction TxC(PQScheme scheme, size_t count, CAmount carrierValue)
{
    CMutableTransaction tx = BaseTx();
    tx.vout.push_back(CTxOut(0, PQCommitmentScript(scheme, uint256S("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"))));
    for (size_t i = 0; i < count; i++)
        tx.vout.push_back(CTxOut(carrierValue, pqtest::V1OutputScript()));
    return tx;
}

// TX_R: spends the carrier outputs of `txc` (they start at output 2), one input per scriptSig.
CMutableTransaction TxR(const uint256& txcHash, const std::vector<CScript>& scriptSigs)
{
    CMutableTransaction tx;
    tx.vin.resize(scriptSigs.size());
    for (size_t i = 0; i < scriptSigs.size(); i++) {
        tx.vin[i].prevout = COutPoint(txcHash, 2 + i);
        tx.vin[i].scriptSig = scriptSigs[i];
    }
    tx.vout.push_back(CTxOut(scriptSigs.size() * CARRIER_VALUE - COIN / 50, P2PKH()));
    return tx;
}


// Version 2: the sender's key is in every redeem script, and every reveal input carries a signature.
const char* V2_SENDER = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

std::vector<CScript> V2Redeems(const PQPayload& p)
{
    const Bytes sender = ParseHex(V2_SENDER);
    std::vector<CScript> out;
    for (size_t i = 0; i < PQCarrierPartCountV2(p.pubkey.size() + p.sig.size()); i++) {
        CScript r;
        BOOST_REQUIRE(PQCarrierPartRedeemScriptV2(p.scheme, p.pubkey, p.sig, i, 0, sender, r));
        out.push_back(r);
    }
    return out;
}

std::vector<CScript> V2ScriptSigs(const PQPayload& p)
{
    const Bytes sender = ParseHex(V2_SENDER);
    std::vector<CScript> out;
    for (size_t i = 0; i < PQCarrierPartCountV2(p.pubkey.size() + p.sig.size()); i++) {
        CScript ss;
        BOOST_REQUIRE(PQCarrierPartScriptSigV2(p.scheme, p.pubkey, p.sig, i, 0, sender, PQDummySenderSigV2(), ss));
        out.push_back(ss);
    }
    return out;
}

CMutableTransaction TxCV2(const PQPayload& p)
{
    CMutableTransaction tx = BaseTx();
    tx.vout.push_back(CTxOut(0, PQCommitmentScript(p.scheme, uint256S("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"))));
    std::vector<CScript> redeems = V2Redeems(p);
    for (size_t i = 0; i < redeems.size(); i++)
        tx.vout.push_back(CTxOut(CARRIER_VALUE, GetScriptForDestination(CScriptID(redeems[i]))));
    return tx;
}

bool Standard(const CMutableTransaction& m, std::string& reason)
{
    return IsStandardTx(CTransaction(m), reason);
}

size_t SerializedSize(const CMutableTransaction& m)
{
    return ::GetSerializeSize(CTransaction(m), SER_NETWORK, PROTOCOL_VERSION);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_policy_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(commitment_script_fits_the_relay_limit)
{
    // The datacarrier limit counts the whole script. 38 bytes leaves 45 to spare.
    BOOST_CHECK_EQUAL(nMaxDatacarrierBytes, 83u);
    BOOST_CHECK_LE(PQ_COMMIT_SCRIPT_SIZE, nMaxDatacarrierBytes);
}

BOOST_AUTO_TEST_CASE(commitment_output_is_standard)
{
    CMutableTransaction tx = BaseTx();
    tx.vout.push_back(CTxOut(0, PQCommitmentScript(PQScheme::FALCON512, uint256S("22"))));
    tx.vout.push_back(CTxOut(0, PQCommitmentScript(PQScheme::DILITHIUM2, uint256S("33"))));
    std::string reason;
    // Two OP_RETURN outputs are not standard, so check one at a time.
    BOOST_CHECK_MESSAGE(!Standard(tx, reason), "two commitments in one transaction");
    BOOST_CHECK_EQUAL(reason, "multi-op-return");
    tx.vout.pop_back();
    BOOST_CHECK_MESSAGE(Standard(tx, reason), reason);
}

BOOST_AUTO_TEST_CASE(carrier_tx_c_is_standard)
{
    const struct {
        PQScheme scheme;
        size_t carriers;
    } cases[] = {{PQScheme::FALCON512, 1}, {PQScheme::FALCON512, 2}, {PQScheme::DILITHIUM2, 3}};
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        CMutableTransaction tx = TxC(cases[i].scheme, cases[i].carriers, CARRIER_VALUE);
        std::string reason;
        BOOST_CHECK_MESSAGE(Standard(tx, reason), "case " << i << ": " << reason);
    }
    // Each carrier output is a standard P2SH output.
    txnouttype type;
    BOOST_CHECK(IsStandard(pqtest::V1OutputScript(), type));
    BOOST_CHECK(type == TX_SCRIPTHASH);
}

BOOST_AUTO_TEST_CASE(reveal_tx_r_is_standard)
{
    const struct {
        PQScheme scheme;
        size_t sigLen;
        size_t parts;
    } cases[] = {
        {PQScheme::FALCON512, 654, 1},
        {PQScheme::FALCON512, 663, 1}, // a full 1,560-byte part
        {PQScheme::FALCON512, 700, 2},
        {PQScheme::DILITHIUM2, 2420, 3},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        std::vector<CScript> sigs = pqtest::V1ScriptSigs(MakePayload(cases[i].scheme, cases[i].sigLen));
        BOOST_REQUIRE_EQUAL(sigs.size(), cases[i].parts);
        CMutableTransaction tx = TxR(uint256S("22"), sigs);
        std::string reason;
        BOOST_CHECK_MESSAGE(Standard(tx, reason), "case " << i << ": " << reason);
        BOOST_CHECK_LT(GetTransactionWeight(CTransaction(tx)), MAX_STANDARD_TX_WEIGHT);
    }
}

// The two reveals that were relayed and mined on mainnet.
BOOST_AUTO_TEST_CASE(mainnet_reveals_are_standard)
{
    UniValue v = read_json(std::string(json_tests::pq_mainnet_reveals, json_tests::pq_mainnet_reveals + sizeof(json_tests::pq_mainnet_reveals)))[0];
    const UniValue& vectors = v["vectors"].get_array();
    BOOST_REQUIRE_EQUAL(vectors.size(), 2u);
    for (size_t i = 0; i < vectors.size(); i++) {
        Bytes raw = ParseHex(vectors[i]["scriptsig"].get_str());
        CScript ss(raw.begin(), raw.end());
        BOOST_CHECK_LE(ss.size(), 1650u);
        CMutableTransaction tx = TxR(uint256S("22"), std::vector<CScript>(1, ss));
        std::string reason;
        BOOST_CHECK_MESSAGE(Standard(tx, reason), "block " << vectors[i]["height"].getValStr() << ": " << reason);
    }
}

// Relay policy also looks inside the P2SH redeem script (AreInputsStandard).
BOOST_AUTO_TEST_CASE(reveal_inputs_are_standard)
{
    CMutableTransaction txc = TxC(PQScheme::DILITHIUM2, 3, CARRIER_VALUE);
    CCoinsView coinsDummy;
    CCoinsViewCache coins(&coinsDummy);
    coins.ModifyCoins(txc.GetHash())->FromTx(CTransaction(txc), 0);

    std::vector<CScript> sigs = pqtest::V1ScriptSigs(MakePayload(PQScheme::DILITHIUM2, 2420));
    CMutableTransaction txr = TxR(txc.GetHash(), sigs);
    BOOST_CHECK(AreInputsStandard(CTransaction(txr), coins));
    BOOST_CHECK_EQUAL(coins.GetValueIn(CTransaction(txr)), 3 * CARRIER_VALUE);
}

BOOST_AUTO_TEST_CASE(reveal_rejected_when_scriptsig_too_big)
{
    // A scriptSig of one PUSHDATA2 push is N + 3 bytes.
    CMutableTransaction tx = TxR(uint256S("22"), std::vector<CScript>(1, CScript()));
    std::string reason;

    tx.vin[0].scriptSig = CScript() << Bytes(1647, 0x42); // 1,650 bytes
    BOOST_REQUIRE_EQUAL(tx.vin[0].scriptSig.size(), 1650u);
    BOOST_CHECK_MESSAGE(Standard(tx, reason), reason);

    tx.vin[0].scriptSig = CScript() << Bytes(1648, 0x42); // 1,651 bytes
    BOOST_REQUIRE_EQUAL(tx.vin[0].scriptSig.size(), 1651u);
    BOOST_CHECK(!Standard(tx, reason));
    BOOST_CHECK_EQUAL(reason, "scriptsig-size");
}

BOOST_AUTO_TEST_CASE(reveal_rejected_when_scriptsig_is_not_push_only)
{
    std::vector<CScript> sigs = pqtest::V1ScriptSigs(MakePayload(PQScheme::FALCON512, 654));
    sigs[0] << OP_DUP;
    CMutableTransaction tx = TxR(uint256S("22"), sigs);
    std::string reason;
    BOOST_CHECK(!Standard(tx, reason));
    BOOST_CHECK_EQUAL(reason, "scriptsig-not-pushonly");
}

// Hard dust: below it a transaction is not standard and is not relayed.
BOOST_AUTO_TEST_CASE(carrier_output_below_hard_dust_is_rejected)
{
    std::string reason;
    BOOST_CHECK_MESSAGE(Standard(TxC(PQScheme::FALCON512, 1, nHardDustLimit), reason), reason);
    BOOST_CHECK(!Standard(TxC(PQScheme::FALCON512, 1, nHardDustLimit - 1), reason));
    BOOST_CHECK_EQUAL(reason, "dust");
}

// Soft dust: below it the output is standard but adds a dustlimit to the minimum fee.
BOOST_AUTO_TEST_CASE(carrier_soft_dust_fee)
{
    CMutableTransaction full = TxC(PQScheme::DILITHIUM2, 3, CARRIER_VALUE);
    BOOST_CHECK_EQUAL(GetWhippetDustFee(CTransaction(full).vout, nDustLimit), 0);

    CMutableTransaction soft = TxC(PQScheme::DILITHIUM2, 3, nDustLimit - 1);
    BOOST_CHECK_EQUAL(GetWhippetDustFee(CTransaction(soft).vout, nDustLimit), 3 * nDustLimit);

    // The commitment output (0 value, unspendable) is never dust.
    CMutableTransaction c = BaseTx();
    c.vout.push_back(CTxOut(0, PQCommitmentScript(PQScheme::FALCON512, uint256S("22"))));
    BOOST_CHECK_EQUAL(GetWhippetDustFee(CTransaction(c).vout, nDustLimit), 0);
}

// The relay fee a reveal must pay, and the dust thresholds, recorded for doc/pq-phase1.md.
BOOST_AUTO_TEST_CASE(reveal_min_relay_fee)
{
    const struct {
        const char* name;
        PQScheme scheme;
        size_t sigLen;
    } cases[] = {{"falcon 1 part", PQScheme::FALCON512, 657}, {"falcon 2 parts", PQScheme::FALCON512, 700}, {"dilithium 3 parts", PQScheme::DILITHIUM2, 2420}};
    BOOST_TEST_MESSAGE("hard dust limit " << nHardDustLimit << " koinu, soft dust limit " << nDustLimit << " koinu");
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        std::vector<CScript> sigs = pqtest::V1ScriptSigs(MakePayload(cases[i].scheme, cases[i].sigLen));
        CMutableTransaction txr = TxR(uint256S("22"), sigs);
        const unsigned int size = SerializedSize(txr);
        const CAmount fee = GetWhippetMinRelayFee(CTransaction(txr), size, false);
        BOOST_TEST_MESSAGE(cases[i].name << ": " << size << " bytes, minimum relay fee " << fee << " koinu");
        // Carrier outputs are not dust, so the reveal pays the size-based rate only.
        BOOST_CHECK_EQUAL(fee, ::minRelayTxFeeRate.GetFee(size));
        // And a reveal funded by the 1 WHT carriers has far more than that to pay with.
        BOOST_CHECK_LT(fee, (CAmount)sigs.size() * CARRIER_VALUE);
    }
}

BOOST_AUTO_TEST_CASE(v2_carrier_and_reveal_are_standard)
{
    const struct {
        PQScheme scheme;
        size_t sigLen;
        size_t parts;
    } cases[] = {
        {PQScheme::FALCON512, 400, 1},
        {PQScheme::FALCON512, 657, 2},
        {PQScheme::FALCON512, 666, 2},
        {PQScheme::DILITHIUM2, 2420, 3},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        PQPayload p = MakePayload(cases[i].scheme, cases[i].sigLen);
        CMutableTransaction txc = TxCV2(p);
        BOOST_REQUIRE_EQUAL(txc.vout.size(), 2 + cases[i].parts);
        std::string reason;
        BOOST_CHECK_MESSAGE(Standard(txc, reason), "TX_C case " << i << ": " << reason);

        CCoinsView coinsDummy;
        CCoinsViewCache coins(&coinsDummy);
        coins.ModifyCoins(txc.GetHash())->FromTx(CTransaction(txc), 0);
        CMutableTransaction txr = TxR(txc.GetHash(), V2ScriptSigs(p));
        BOOST_CHECK_MESSAGE(Standard(txr, reason), "TX_R case " << i << ": " << reason);
        BOOST_CHECK_MESSAGE(AreInputsStandard(CTransaction(txr), coins), "inputs, case " << i);
        BOOST_CHECK_LT(GetTransactionWeight(CTransaction(txr)), MAX_STANDARD_TX_WEIGHT);
    }
}

// A full part is the largest scriptSig that policy accepts: 1,649 of 1,650 bytes.
BOOST_AUTO_TEST_CASE(v2_full_part_fits_the_scriptsig_limit)
{
    PQPayload p = MakePayload(PQScheme::DILITHIUM2, 2420);
    std::vector<CScript> sigs = V2ScriptSigs(p);
    BOOST_REQUIRE_EQUAL(sigs.size(), 3u);
    BOOST_CHECK_EQUAL(sigs[0].size(), 1649u);
    BOOST_CHECK_EQUAL(sigs[1].size(), 1649u);
    BOOST_CHECK_LT(sigs[2].size(), 1649u);
    std::string reason;
    BOOST_CHECK_MESSAGE(Standard(TxR(uint256S("22"), sigs), reason), reason);

    // One byte more and the builder refuses, and so does policy.
    CMutableTransaction tx = TxR(uint256S("22"), sigs);
    tx.vin[0].scriptSig << Bytes(1, 0x42); // 1,649 + 2 = 1,651 bytes
    BOOST_REQUIRE_EQUAL(tx.vin[0].scriptSig.size(), 1651u);
    BOOST_CHECK(!Standard(tx, reason));
    BOOST_CHECK_EQUAL(reason, "scriptsig-size");
}

// The redeem script has one sigop. Relay counts it against the P2SH limit.
BOOST_AUTO_TEST_CASE(v2_redeem_script_sigops)
{
    std::vector<CScript> redeems = V2Redeems(MakePayload(PQScheme::FALCON512, 400));
    BOOST_REQUIRE_EQUAL(redeems.size(), 1u);
    BOOST_CHECK_EQUAL(redeems[0].size(), 211u);
    BOOST_CHECK_EQUAL(redeems[0].GetSigOpCount(true), 1u);
}

// A reveal the sender has not signed is not standard to spend: the redeem script needs the signature.
BOOST_AUTO_TEST_CASE(v2_reveal_without_signature_is_not_a_part)
{
    PQPayload p = MakePayload(PQScheme::FALCON512, 400);
    std::vector<CScript> sigs = V2ScriptSigs(p);
    BOOST_REQUIRE_EQUAL(PQCarrierScriptSigVersion(sigs[0]), 2u);
    CScript unsignedSs;
    BOOST_REQUIRE(PQCarrierPartUnsignedScriptSigV2(p.scheme, p.pubkey, p.sig, 0, 0, ParseHex(V2_SENDER), unsignedSs));
    BOOST_CHECK_LT(unsignedSs.size(), sigs[0].size());
    PQCarrierPartV2 part;
    std::string err;
    BOOST_CHECK(!PQParseCarrierPartV2(unsignedSs, part, err));
}

// Size and fee of the version 2 reveals, recorded for doc/pq-phase1.md.
BOOST_AUTO_TEST_CASE(v2_reveal_min_relay_fee)
{
    const struct {
        const char* name;
        PQScheme scheme;
        size_t sigLen;
    } cases[] = {{"falcon 1 part", PQScheme::FALCON512, 400}, {"falcon 2 parts", PQScheme::FALCON512, 657}, {"dilithium 3 parts", PQScheme::DILITHIUM2, 2420}};
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        std::vector<CScript> sigs = V2ScriptSigs(MakePayload(cases[i].scheme, cases[i].sigLen));
        CMutableTransaction txr = TxR(uint256S("22"), sigs);
        const unsigned int size = SerializedSize(txr);
        const CAmount fee = GetWhippetMinRelayFee(CTransaction(txr), size, false);
        BOOST_TEST_MESSAGE(cases[i].name << ": " << size << " bytes, minimum relay fee " << fee << " koinu");
        BOOST_CHECK_EQUAL(fee, ::minRelayTxFeeRate.GetFee(size));
        BOOST_CHECK_LT(fee, (CAmount)sigs.size() * CARRIER_VALUE);
    }
}

BOOST_AUTO_TEST_SUITE_END()
