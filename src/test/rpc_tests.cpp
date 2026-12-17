// Copyright (c) 2012-2016 The Bitcoin Core developers
// Copyright (c) 2013-2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "rpc/server.h"
#include "rpc/client.h"

#include "base58.h"
#include "coins.h"
#include "core_io.h"
#include "key.h"
#include "netbase.h"
#include "pqcarrier.h"
#include "pqcommit.h"
#include "pqcrypto.h"
#include "primitives/transaction.h"
#include "script/interpreter.h"
#include "script/standard.h"
#include "test/pq_test_util.h"
#include "txmempool.h"
#include "utilstrencodings.h"
#include "validation.h"

#include "test/test_bitcoin.h"

#include <boost/algorithm/string.hpp>
#include <boost/assign/list_of.hpp>
#include <boost/test/unit_test.hpp>

#include <univalue.h>

#include "rpc/blockchain.h"

UniValue CallRPC(std::string args)
{
    std::vector<std::string> vArgs;
    boost::split(vArgs, args, boost::is_any_of(" \t"));
    std::string strMethod = vArgs[0];
    vArgs.erase(vArgs.begin());
    JSONRPCRequest request;
    request.strMethod = strMethod;
    request.params = RPCConvertValues(strMethod, vArgs);
    request.fHelp = false;
    BOOST_REQUIRE_MESSAGE(tableRPC[strMethod], "RPC method not registered: " << strMethod);
    rpcfn_type method = tableRPC[strMethod]->actor;
    try {
        UniValue result = (*method)(request);
        return result;
    }
    catch (const UniValue& objError) {
        throw std::runtime_error(find_value(objError, "message").get_str());
    }
}


namespace {

typedef std::vector<unsigned char> PQBytes;

const std::string PQ_MSG_A = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const std::string PQ_MSG_B = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100";

std::string PQAddress()
{
    uint160 h;
    PQBytes raw = ParseHex(pqtest::KEYHASH_HEX);
    memcpy(h.begin(), &raw[0], 20);
    return CBitcoinAddress(CKeyID(h)).ToString();
}

// A base transaction: one funding input, a 10 WHT payment, and 5 WHT of change.
CMutableTransaction PQBaseTx(unsigned char seed = 0x11)
{
    CMutableTransaction tx;
    tx.vin.resize(1);
    tx.vin[0].prevout = COutPoint(uint256S(std::string(64, "0123456789abcdef"[seed % 16])), 0);
    tx.vin[0].scriptSig << PQBytes(71, 1) << PQBytes(33, 2);
    tx.vout.push_back(CTxOut(10 * COIN, pqtest::P2PKH()));
    tx.vout.push_back(CTxOut(5 * COIN, pqtest::P2PKH()));
    return tx;
}

std::string PQHex(const CMutableTransaction& tx)
{
    return EncodeHexTx(CTransaction(tx));
}

CMutableTransaction PQDecode(const std::string& hex)
{
    CMutableTransaction tx;
    BOOST_REQUIRE(DecodeHexTx(tx, hex));
    return tx;
}

// True if the RPC throws and the message contains `needle`.
bool PQThrowsWith(const std::string& cmd, const std::string& needle)
{
    try {
        CallRPC(cmd);
    } catch (const std::runtime_error& e) {
        const bool found = std::string(e.what()).find(needle) != std::string::npos;
        BOOST_CHECK_MESSAGE(found, "'" << cmd.substr(0, 40) << "...' threw '" << e.what() << "', expected it to contain '" << needle << "'");
        return found;
    }
    BOOST_ERROR("'" << cmd.substr(0, 40) << "...' did not throw");
    return false;
}

// The sender key in these tests is the secp256k1 generator, whose private key is 1.
const std::string PQ_SENDER = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

CKey PQSenderKey()
{
    PQBytes one(32, 0);
    one[31] = 1;
    CKey key;
    key.Set(one.begin(), one.end(), true);
    return key;
}

std::string PQCarrierCmd(const CMutableTransaction& base, const std::string& scheme, const PQBytes& pub, const PQBytes& sig, const std::string& value = "1", const std::string& sender = PQ_SENDER)
{
    return "createpqcarrier " + PQHex(base) + " " + scheme + " " + HexStr(pub) + " " + HexStr(sig) + " " + value + " " + sender;
}

std::string PQRevealCmd(const std::string& txid, const std::string& vouts, const std::string& scheme, const PQBytes& pub, const PQBytes& sig, const std::string& address, const std::string& sender = PQ_SENDER)
{
    return "createpqreveal " + txid + " " + vouts + " " + scheme + " " + HexStr(pub) + " " + HexStr(sig) + " " + address + " " + sender;
}

// Sign the hashes that createpqreveal returned, as an outside signer would: DER only, no hash type byte.
UniValue PQSignatures(const UniValue& created, const CKey& key)
{
    UniValue sigs(UniValue::VARR);
    const UniValue& hashes = created["sighashes"].get_array();
    for (size_t i = 0; i < hashes.size(); i++) {
        PQBytes raw = ParseHex(hashes[i].get_str());
        BOOST_REQUIRE_EQUAL(raw.size(), 32u);
        uint256 h;
        memcpy(h.begin(), &raw[0], 32);
        PQBytes der;
        BOOST_REQUIRE(key.Sign(h, der));
        sigs.push_back(HexStr(der));
    }
    return sigs;
}

// createpqreveal, then the sender signs, then finishpqreveal: TX_R as hex.
std::string PQFinishedReveal(const std::string& createCmd, const CKey& key)
{
    UniValue created = CallRPC(createCmd);
    UniValue sigs = PQSignatures(created, key);
    return CallRPC("finishpqreveal " + created["hex"].get_str() + " " + sigs.write()).get_str();
}

// TX_C with a 3-part Dilithium carrier, added to the UTXO set.
CMutableTransaction PQMakeCarrierTx(const PQBytes& pub, const PQBytes& sig, bool toCoins = true, unsigned char seed = 0x11, const std::string& value = "1")
{
    UniValue r = CallRPC(PQCarrierCmd(PQBaseTx(seed), "dilithium2", pub, sig, value));
    CMutableTransaction txc = PQDecode(r["hex"].get_str());
    if (toCoins)
        pcoinsTip->ModifyCoins(txc.GetHash())->FromTx(CTransaction(txc), 1);
    return txc;
}

// The P2SH script that carrier part `index` of this payload must pay to.
CScript PQCarrierOutput(PQScheme scheme, const PQBytes& pub, const PQBytes& sig, size_t index, const std::string& senderHex = PQ_SENDER)
{
    CScript redeem;
    BOOST_REQUIRE(PQCarrierPartRedeemScriptV2(scheme, pub, sig, index, 0, ParseHex(senderHex), redeem));
    return GetScriptForDestination(CScriptID(redeem));
}

// The fee a reveal pays at `rate`: the size is priced with a 73-byte signature in every input.
CAmount PQExpectedFee(const CMutableTransaction& unsignedTx, PQScheme scheme, const PQBytes& pub, const PQBytes& sig, const CFeeRate& rate)
{
    CMutableTransaction sized(unsignedTx);
    for (size_t i = 0; i < sized.vin.size(); i++)
        BOOST_REQUIRE(PQCarrierPartScriptSigV2(scheme, pub, sig, i, 0, ParseHex(PQ_SENDER), PQDummySenderSigV2(), sized.vin[i].scriptSig));
    return rate.GetFee(::GetSerializeSize(CTransaction(sized), SER_NETWORK, PROTOCOL_VERSION));
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(rpc_tests, TestingSetup)

BOOST_AUTO_TEST_CASE(rpc_rawparams)
{
    // Test raw transaction API argument handling
    UniValue r;

    BOOST_CHECK_THROW(CallRPC("getrawtransaction"), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC("getrawtransaction not_hex"), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC("getrawtransaction a3b807410df0b60fcb9736768df5823938b2f838694939ba45f3c0a1bff150ed not_int"), std::runtime_error);

    BOOST_CHECK_THROW(CallRPC("createrawtransaction"), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC("createrawtransaction null null"), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC("createrawtransaction not_array"), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC("createrawtransaction [] []"), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC("createrawtransaction {} {}"), std::runtime_error);
    BOOST_CHECK_NO_THROW(CallRPC("createrawtransaction [] {}"));
    BOOST_CHECK_THROW(CallRPC("createrawtransaction [] {} extra"), std::runtime_error);

    BOOST_CHECK_THROW(CallRPC("decoderawtransaction"), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC("decoderawtransaction null"), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC("decoderawtransaction DEADBEEF"), std::runtime_error);
    std::string rawtx = "0100000001a15d57094aa7a21a28cb20b59aab8fc7d1149a3bdbcddba9c622e4f5f6a99ece010000006c493046022100f93bb0e7d8db7bd46e40132d1f8242026e045f03a0efe71bbb8e3f475e970d790221009337cd7f1f929f00cc6ff01f03729b069a7c21b59b1736ddfee5db5946c5da8c0121033b9b137ee87d5a812d6f506efdd37f0affa7ffc310711c06c7f3e097c9447c52ffffffff0100e1f505000000001976a9140389035a9225b3839e2bbf32d826a1e222031fd888ac00000000";
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("decoderawtransaction ")+rawtx));
    BOOST_CHECK_EQUAL(find_value(r.get_obj(), "size").get_int(), 193);
    BOOST_CHECK_EQUAL(find_value(r.get_obj(), "version").get_int(), 1);
    BOOST_CHECK_EQUAL(find_value(r.get_obj(), "locktime").get_int(), 0);
    BOOST_CHECK_THROW(r = CallRPC(std::string("decoderawtransaction ")+rawtx+" extra"), std::runtime_error);

    BOOST_CHECK_THROW(CallRPC("signrawtransaction"), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC("signrawtransaction null"), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC("signrawtransaction ff00"), std::runtime_error);
    BOOST_CHECK_NO_THROW(CallRPC(std::string("signrawtransaction ")+rawtx));
    BOOST_CHECK_NO_THROW(CallRPC(std::string("signrawtransaction ")+rawtx+" null null NONE|ANYONECANPAY"));
    BOOST_CHECK_NO_THROW(CallRPC(std::string("signrawtransaction ")+rawtx+" [] [] NONE|ANYONECANPAY"));
    BOOST_CHECK_THROW(CallRPC(std::string("signrawtransaction ")+rawtx+" null null badenum"), std::runtime_error);

    // Only check failure cases for sendrawtransaction, there's no network to send to...
    BOOST_CHECK_THROW(CallRPC("sendrawtransaction"), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC("sendrawtransaction null"), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC("sendrawtransaction DEADBEEF"), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC(std::string("sendrawtransaction ")+rawtx+" extra"), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(rpc_togglenetwork)
{
    UniValue r;

    r = CallRPC("getnetworkinfo");
    bool netState = find_value(r.get_obj(), "networkactive").get_bool();
    BOOST_CHECK_EQUAL(netState, true);

    BOOST_CHECK_NO_THROW(CallRPC("setnetworkactive false"));
    r = CallRPC("getnetworkinfo");
    int numConnection = find_value(r.get_obj(), "connections").get_int();
    BOOST_CHECK_EQUAL(numConnection, 0);

    netState = find_value(r.get_obj(), "networkactive").get_bool();
    BOOST_CHECK_EQUAL(netState, false);

    BOOST_CHECK_NO_THROW(CallRPC("setnetworkactive true"));
    r = CallRPC("getnetworkinfo");
    netState = find_value(r.get_obj(), "networkactive").get_bool();
    BOOST_CHECK_EQUAL(netState, true);
}

BOOST_AUTO_TEST_CASE(rpc_rawsign)
{
    UniValue r;
    // input is a 1-of-2 multisig (so is output):
    std::string prevout =
      "[{\"txid\":\"b4cc287e58f87cdae59417329f710f3ecd75a4ee1d2872b7248f50977c8493f3\","
      "\"vout\":1,\"scriptPubKey\":\"a914b10c9df5f7edf436c697f02f1efdba4cf399615187\","
      "\"redeemScript\":\"512103debedc17b3df2badbcdd86d5feb4562b86fe182e5998abd8bcd4f122c6155b1b21027e940bb73ab8732bfdf7f9216ecefca5b94d6df834e77e108f68e66f126044c052ae\"}]";
    r = CallRPC(std::string("createrawtransaction ")+prevout+" "+
      "{\"A8aRNzQnSFcgn2iXd7CzkbRHu9raZFHSkT\":11}"); // 3HqAe9LtNBjnsfM4CyYaWTnvCaUYT7v4oZ\":11}");
    std::string notsigned = r.get_str();
    std::string privkey1 = "\"QSGT8Sd8z8aBcc3o7HAGqeEicLjTCU8JzbVmUZcvp4hCx66fsLPE\"";
    std::string privkey2 = "\"QR6Yov9ta4v5JD38kFRx56Z5dYm4TsCLACrEXeeF5AdeBCNKeB44\"";
    r = CallRPC(std::string("signrawtransaction ")+notsigned+" "+prevout+" "+"[]");
    BOOST_CHECK(find_value(r.get_obj(), "complete").get_bool() == false);
    r = CallRPC(std::string("signrawtransaction ")+notsigned+" "+prevout+" "+"["+privkey1+","+privkey2+"]");
    BOOST_CHECK(find_value(r.get_obj(), "complete").get_bool() == true);
}

BOOST_AUTO_TEST_CASE(rpc_createraw_op_return)
{
    BOOST_CHECK_NO_THROW(CallRPC("createrawtransaction [{\"txid\":\"a3b807410df0b60fcb9736768df5823938b2f838694939ba45f3c0a1bff150ed\",\"vout\":0}] {\"data\":\"68656c6c6f776f726c64\"}"));

    // Allow more than one data transaction output
    BOOST_CHECK_NO_THROW(CallRPC("createrawtransaction [{\"txid\":\"a3b807410df0b60fcb9736768df5823938b2f838694939ba45f3c0a1bff150ed\",\"vout\":0}] {\"data\":\"68656c6c6f776f726c64\",\"data\":\"68656c6c6f776f726c64\"}"));

    // Key not "data" (bad address)
    BOOST_CHECK_THROW(CallRPC("createrawtransaction [{\"txid\":\"a3b807410df0b60fcb9736768df5823938b2f838694939ba45f3c0a1bff150ed\",\"vout\":0}] {\"somedata\":\"68656c6c6f776f726c64\"}"), std::runtime_error);

    // Bad hex encoding of data output
    BOOST_CHECK_THROW(CallRPC("createrawtransaction [{\"txid\":\"a3b807410df0b60fcb9736768df5823938b2f838694939ba45f3c0a1bff150ed\",\"vout\":0}] {\"data\":\"12345\"}"), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC("createrawtransaction [{\"txid\":\"a3b807410df0b60fcb9736768df5823938b2f838694939ba45f3c0a1bff150ed\",\"vout\":0}] {\"data\":\"12345g\"}"), std::runtime_error);

    // Data 81 bytes long
    BOOST_CHECK_NO_THROW(CallRPC("createrawtransaction [{\"txid\":\"a3b807410df0b60fcb9736768df5823938b2f838694939ba45f3c0a1bff150ed\",\"vout\":0}] {\"data\":\"010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081\"}"));
}

BOOST_AUTO_TEST_CASE(rpc_format_monetary_values)
{
    BOOST_CHECK(ValueFromAmount(0LL).write() == "0.00000000");
    BOOST_CHECK(ValueFromAmount(1LL).write() == "0.00000001");
    BOOST_CHECK(ValueFromAmount(17622195LL).write() == "0.17622195");
    BOOST_CHECK(ValueFromAmount(50000000LL).write() == "0.50000000");
    BOOST_CHECK(ValueFromAmount(89898989LL).write() == "0.89898989");
    BOOST_CHECK(ValueFromAmount(100000000LL).write() == "1.00000000");
    BOOST_CHECK(ValueFromAmount(2099999999999990LL).write() == "20999999.99999990");
    BOOST_CHECK(ValueFromAmount(2099999999999999LL).write() == "20999999.99999999");

    BOOST_CHECK_EQUAL(ValueFromAmount(0).write(), "0.00000000");
    BOOST_CHECK_EQUAL(ValueFromAmount((COIN/10000)*123456789).write(), "12345.67890000");
    BOOST_CHECK_EQUAL(ValueFromAmount(-COIN).write(), "-1.00000000");
    BOOST_CHECK_EQUAL(ValueFromAmount(-COIN/10).write(), "-0.10000000");

    BOOST_CHECK_EQUAL(ValueFromAmount(COIN*100000000).write(), "100000000.00000000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN*10000000).write(), "10000000.00000000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN*1000000).write(), "1000000.00000000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN*100000).write(), "100000.00000000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN*10000).write(), "10000.00000000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN*1000).write(), "1000.00000000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN*100).write(), "100.00000000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN*10).write(), "10.00000000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN).write(), "1.00000000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN/10).write(), "0.10000000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN/100).write(), "0.01000000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN/1000).write(), "0.00100000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN/10000).write(), "0.00010000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN/100000).write(), "0.00001000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN/1000000).write(), "0.00000100");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN/10000000).write(), "0.00000010");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN/100000000).write(), "0.00000001");
}

static UniValue ValueFromString(const std::string &str)
{
    UniValue value;
    BOOST_CHECK(value.setNumStr(str));
    return value;
}

BOOST_AUTO_TEST_CASE(rpc_parse_monetary_values)
{
    BOOST_CHECK_THROW(AmountFromValue(ValueFromString("-0.00000001")), UniValue);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0")), 0LL);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0.00000000")), 0LL);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0.00000001")), 1LL);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0.17622195")), 17622195LL);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0.5")), 50000000LL);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0.50000000")), 50000000LL);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0.89898989")), 89898989LL);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("1.00000000")), 100000000LL);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("20999999.9999999")), 2099999999999990LL);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("20999999.99999999")), 2099999999999999LL);

    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("1e-8")), COIN/100000000);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0.1e-7")), COIN/100000000);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0.01e-6")), COIN/100000000);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0.0000000000000000000000000000000000000000000000000000000000000000000000000001e+68")), COIN/100000000);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("10000000000000000000000000000000000000000000000000000000000000000e-64")), COIN);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0.000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000e64")), COIN);

    BOOST_CHECK_THROW(AmountFromValue(ValueFromString("1e-9")), UniValue); //should fail
    BOOST_CHECK_THROW(AmountFromValue(ValueFromString("0.000000019")), UniValue); //should fail
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0.00000001000000")), 1LL); //should pass, cut trailing 0
    BOOST_CHECK_THROW(AmountFromValue(ValueFromString("19e-9")), UniValue); //should fail
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0.19e-6")), 19); //should pass, leading 0 is present

    BOOST_CHECK_THROW(AmountFromValue(ValueFromString("92233720368.54775808")), UniValue); //overflow error
    BOOST_CHECK_THROW(AmountFromValue(ValueFromString("1e+11")), UniValue); //overflow error
    BOOST_CHECK_THROW(AmountFromValue(ValueFromString("1e11")), UniValue); //overflow error signless
    BOOST_CHECK_THROW(AmountFromValue(ValueFromString("93e+9")), UniValue); //overflow error
}

BOOST_AUTO_TEST_CASE(json_parse_errors)
{
    // Valid
    BOOST_CHECK_EQUAL(ParseNonRFCJSONValue("1.0").get_real(), 1.0);
    // Valid, with leading or trailing whitespace
    BOOST_CHECK_EQUAL(ParseNonRFCJSONValue(" 1.0").get_real(), 1.0);
    BOOST_CHECK_EQUAL(ParseNonRFCJSONValue("1.0 ").get_real(), 1.0);

    BOOST_CHECK_THROW(AmountFromValue(ParseNonRFCJSONValue(".19e-6")), std::runtime_error); //should fail, missing leading 0, therefore invalid JSON
    BOOST_CHECK_EQUAL(AmountFromValue(ParseNonRFCJSONValue("0.00000000000000000000000000000000000001e+30 ")), 1);
    // Invalid, initial garbage
    BOOST_CHECK_THROW(ParseNonRFCJSONValue("[1.0"), std::runtime_error);
    BOOST_CHECK_THROW(ParseNonRFCJSONValue("a1.0"), std::runtime_error);
    // Invalid, trailing garbage
    BOOST_CHECK_THROW(ParseNonRFCJSONValue("1.0sds"), std::runtime_error);
    BOOST_CHECK_THROW(ParseNonRFCJSONValue("1.0]"), std::runtime_error);
    // BTC addresses should fail parsing
    BOOST_CHECK_THROW(ParseNonRFCJSONValue("175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W"), std::runtime_error);
    BOOST_CHECK_THROW(ParseNonRFCJSONValue("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNL"), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(rpc_ban)
{
    BOOST_CHECK_NO_THROW(CallRPC(std::string("clearbanned")));

    UniValue r;
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("setban 127.0.0.0 add")));
    BOOST_CHECK_THROW(r = CallRPC(std::string("setban 127.0.0.0:8334")), std::runtime_error); //portnumber for setban not allowed
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("listbanned")));
    UniValue ar = r.get_array();
    UniValue o1 = ar[0].get_obj();
    UniValue adr = find_value(o1, "address");
    BOOST_CHECK_EQUAL(adr.get_str(), "127.0.0.0/32");
    BOOST_CHECK_NO_THROW(CallRPC(std::string("setban 127.0.0.0 remove")));
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("listbanned")));
    ar = r.get_array();
    BOOST_CHECK_EQUAL(ar.size(), 0);

    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("setban 127.0.0.0/24 add 4102444800 true")));
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("listbanned")));
    ar = r.get_array();
    o1 = ar[0].get_obj();
    adr = find_value(o1, "address");
    UniValue banned_until = find_value(o1, "banned_until");
    BOOST_CHECK_EQUAL(adr.get_str(), "127.0.0.0/24");
    BOOST_CHECK_EQUAL(banned_until.get_int64(), 4102444800); // absolute time check

    BOOST_CHECK_NO_THROW(CallRPC(std::string("clearbanned")));

    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("setban 127.0.0.0/24 add 200")));
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("listbanned")));
    ar = r.get_array();
    o1 = ar[0].get_obj();
    adr = find_value(o1, "address");
    banned_until = find_value(o1, "banned_until");
    BOOST_CHECK_EQUAL(adr.get_str(), "127.0.0.0/24");
    int64_t now = GetTime();
    BOOST_CHECK(banned_until.get_int64() > now);
    BOOST_CHECK(banned_until.get_int64()-now <= 200);

    // must throw an exception because 127.0.0.1 is in already banned suubnet range
    BOOST_CHECK_THROW(r = CallRPC(std::string("setban 127.0.0.1 add")), std::runtime_error);

    BOOST_CHECK_NO_THROW(CallRPC(std::string("setban 127.0.0.0/24 remove")));
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("listbanned")));
    ar = r.get_array();
    BOOST_CHECK_EQUAL(ar.size(), 0);

    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("setban 127.0.0.0/255.255.0.0 add")));
    BOOST_CHECK_THROW(r = CallRPC(std::string("setban 127.0.1.1 add")), std::runtime_error);

    BOOST_CHECK_NO_THROW(CallRPC(std::string("clearbanned")));
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("listbanned")));
    ar = r.get_array();
    BOOST_CHECK_EQUAL(ar.size(), 0);


    BOOST_CHECK_THROW(r = CallRPC(std::string("setban test add")), std::runtime_error); //invalid IP

    //IPv6 tests
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("setban FE80:0000:0000:0000:0202:B3FF:FE1E:8329 add")));
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("listbanned")));
    ar = r.get_array();
    o1 = ar[0].get_obj();
    adr = find_value(o1, "address");
    BOOST_CHECK_EQUAL(adr.get_str(), "fe80::202:b3ff:fe1e:8329/128");

    BOOST_CHECK_NO_THROW(CallRPC(std::string("clearbanned")));
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("setban 2001:db8::/ffff:fffc:0:0:0:0:0:0 add")));
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("listbanned")));
    ar = r.get_array();
    o1 = ar[0].get_obj();
    adr = find_value(o1, "address");
    BOOST_CHECK_EQUAL(adr.get_str(), "2001:db8::/30");

    BOOST_CHECK_NO_THROW(CallRPC(std::string("clearbanned")));
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("setban 2001:4d48:ac57:400:cacf:e9ff:fe1d:9c63/128 add")));
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("listbanned")));
    ar = r.get_array();
    o1 = ar[0].get_obj();
    adr = find_value(o1, "address");
    BOOST_CHECK_EQUAL(adr.get_str(), "2001:4d48:ac57:400:cacf:e9ff:fe1d:9c63/128");
}

BOOST_AUTO_TEST_CASE(rpc_convert_values_generatetoaddress)
{
    UniValue result;

    BOOST_CHECK_NO_THROW(result = RPCConvertValues("generatetoaddress", boost::assign::list_of("101")("mkESjLZW66TmHhiFX8MCaBjrhZ543PPh9a")));
    BOOST_CHECK_EQUAL(result[0].get_int(), 101);
    BOOST_CHECK_EQUAL(result[1].get_str(), "mkESjLZW66TmHhiFX8MCaBjrhZ543PPh9a");

    BOOST_CHECK_NO_THROW(result = RPCConvertValues("generatetoaddress", boost::assign::list_of("101")("mhMbmE2tE9xzJYCV9aNC8jKWN31vtGrguU")));
    BOOST_CHECK_EQUAL(result[0].get_int(), 101);
    BOOST_CHECK_EQUAL(result[1].get_str(), "mhMbmE2tE9xzJYCV9aNC8jKWN31vtGrguU");

    BOOST_CHECK_NO_THROW(result = RPCConvertValues("generatetoaddress", boost::assign::list_of("1")("mkESjLZW66TmHhiFX8MCaBjrhZ543PPh9a")("9")));
    BOOST_CHECK_EQUAL(result[0].get_int(), 1);
    BOOST_CHECK_EQUAL(result[1].get_str(), "mkESjLZW66TmHhiFX8MCaBjrhZ543PPh9a");
    BOOST_CHECK_EQUAL(result[2].get_int(), 9);

    BOOST_CHECK_NO_THROW(result = RPCConvertValues("generatetoaddress", boost::assign::list_of("1")("mhMbmE2tE9xzJYCV9aNC8jKWN31vtGrguU")("9")));
    BOOST_CHECK_EQUAL(result[0].get_int(), 1);
    BOOST_CHECK_EQUAL(result[1].get_str(), "mhMbmE2tE9xzJYCV9aNC8jKWN31vtGrguU");
    BOOST_CHECK_EQUAL(result[2].get_int(), 9);

    BOOST_CHECK_NO_THROW(result = RPCConvertValues("generatetoaddress", boost::assign::list_of("1")("mhMbmE2tE9xzJYCV9aNC8jKWN31vtGrguU")("9")("1")));
    BOOST_CHECK_EQUAL(result[0].get_int(), 1);
    BOOST_CHECK_EQUAL(result[1].get_str(), "mhMbmE2tE9xzJYCV9aNC8jKWN31vtGrguU");
    BOOST_CHECK_EQUAL(result[2].get_int(), 9);
    BOOST_CHECK_EQUAL(result[3].get_int(), 1);
}

BOOST_AUTO_TEST_CASE(rpc_getblockstats_calculate_percentiles_by_size)
{
    int64_t total_size = 200;
    std::vector<std::pair<CAmount, int64_t>> feerates;
    CAmount result[NUM_GETBLOCKSTATS_PERCENTILES] = { 0 };

    for (int64_t i = 0; i < 100; i++) {
        feerates.emplace_back(std::make_pair(1 ,1));
    }

    for (int64_t i = 0; i < 100; i++) {
        feerates.emplace_back(std::make_pair(2 ,1));
    }

    CalculatePercentilesBySize(result, feerates, total_size);
    BOOST_CHECK_EQUAL(result[0], 1);
    BOOST_CHECK_EQUAL(result[1], 1);
    BOOST_CHECK_EQUAL(result[2], 1);
    BOOST_CHECK_EQUAL(result[3], 2);
    BOOST_CHECK_EQUAL(result[4], 2);

    // Test with more pairs, and two pairs overlapping 2 percentiles.
    total_size = 100;
    CAmount result2[NUM_GETBLOCKSTATS_PERCENTILES] = { 0 };
    feerates.clear();

    feerates.emplace_back(std::make_pair(1, 9));
    feerates.emplace_back(std::make_pair(2 , 16)); //10th + 25th percentile
    feerates.emplace_back(std::make_pair(4 ,50)); //50th + 75th percentile
    feerates.emplace_back(std::make_pair(5 ,10));
    feerates.emplace_back(std::make_pair(9 ,15));  // 90th percentile

    CalculatePercentilesBySize(result2, feerates, total_size);

    BOOST_CHECK_EQUAL(result2[0], 2);
    BOOST_CHECK_EQUAL(result2[1], 2);
    BOOST_CHECK_EQUAL(result2[2], 4);
    BOOST_CHECK_EQUAL(result2[3], 4);
    BOOST_CHECK_EQUAL(result2[4], 9);

    // Same test as above, but one of the percentile-overlapping pairs is split in 2.
    total_size = 100;
    CAmount result3[NUM_GETBLOCKSTATS_PERCENTILES] = { 0 };
    feerates.clear();

    feerates.emplace_back(std::make_pair(1, 9));
    feerates.emplace_back(std::make_pair(2 , 11)); // 10th percentile
    feerates.emplace_back(std::make_pair(2 , 5)); // 25th percentile
    feerates.emplace_back(std::make_pair(4 ,50)); //50th + 75th percentile
    feerates.emplace_back(std::make_pair(5 ,10));
    feerates.emplace_back(std::make_pair(9 ,15)); // 90th percentile

    CalculatePercentilesBySize(result3, feerates, total_size);

    BOOST_CHECK_EQUAL(result3[0], 2);
    BOOST_CHECK_EQUAL(result3[1], 2);
    BOOST_CHECK_EQUAL(result3[2], 4);
    BOOST_CHECK_EQUAL(result3[3], 4);
    BOOST_CHECK_EQUAL(result3[4], 9);

    // Test with one transaction spanning all percentiles.
    total_size = 104;
    CAmount result4[NUM_GETBLOCKSTATS_PERCENTILES] = { 0 };
    feerates.clear();

    feerates.emplace_back(std::make_pair(1, 100));
    feerates.emplace_back(std::make_pair(2, 1));
    feerates.emplace_back(std::make_pair(3, 1));
    feerates.emplace_back(std::make_pair(3, 1));
    feerates.emplace_back(std::make_pair(999999, 1));

    CalculatePercentilesBySize(result4, feerates, total_size);

    for (int64_t i = 0; i < NUM_GETBLOCKSTATS_PERCENTILES; i++) {
        BOOST_CHECK_EQUAL(result4[i], 1);
    }
}

BOOST_AUTO_TEST_CASE(pq_keypair_sizes)
{
    UniValue r = CallRPC("generatepqkeypair dilithium2");
    BOOST_CHECK_EQUAL(r["pubkey"].get_str().size(), 2u * 1312);
    BOOST_CHECK_EQUAL(r["privkey"].get_str().size(), 2u * 2560);
    BOOST_CHECK(r["pubkey"].get_str() != CallRPC("generatepqkeypair dilithium2")["pubkey"].get_str());

    BOOST_CHECK(PQThrowsWith("generatepqkeypair falcon512", "Falcon"));
    BOOST_CHECK(PQThrowsWith("generatepqkeypair raccoong", "scheme"));
    BOOST_CHECK_THROW(CallRPC("generatepqkeypair"), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(pq_sign_verify_roundtrip)
{
    UniValue k = CallRPC("generatepqkeypair dilithium2");
    const std::string pub = k["pubkey"].get_str(), priv = k["privkey"].get_str();
    std::string sig = CallRPC("signpq dilithium2 " + priv + " " + PQ_MSG_A).get_str();
    BOOST_CHECK_EQUAL(sig.size(), 2u * 2420);
    BOOST_CHECK(CallRPC("verifypq dilithium2 " + pub + " " + PQ_MSG_A + " " + sig).get_bool());

    // Falcon-512 can be neither signed nor verified: the node has no Falcon library.
    BOOST_CHECK(PQThrowsWith("signpq falcon512 " + priv + " " + PQ_MSG_A, "Falcon"));
    BOOST_CHECK(PQThrowsWith("verifypq falcon512 " + std::string(2 * 897, '1') + " " + PQ_MSG_A + " " + std::string(2 * 657, '2'), "Falcon"));
}

BOOST_AUTO_TEST_CASE(pq_context_follows_carrier_version)
{
    UniValue k = CallRPC("generatepqkeypair dilithium2");
    const std::string pub = k["pubkey"].get_str(), priv = k["privkey"].get_str();
    const std::string v1 = CallRPC("signpq dilithium2 " + priv + " " + PQ_MSG_A + " 1").get_str();
    const std::string v2 = CallRPC("signpq dilithium2 " + priv + " " + PQ_MSG_A + " 2").get_str();
    const std::string dflt = CallRPC("signpq dilithium2 " + priv + " " + PQ_MSG_A).get_str();
    const std::string verify = "verifypq dilithium2 " + pub + " " + PQ_MSG_A + " ";

    // The default is version 2, and each signature verifies under its own version only.
    BOOST_CHECK(CallRPC(verify + dflt).get_bool());
    BOOST_CHECK(CallRPC(verify + v2).get_bool());
    BOOST_CHECK(!CallRPC(verify + v1).get_bool());
    const uint256 commitment = PQCommitment(ParseHex(pub), ParseHex(v1));
    const std::string c = HexStr(commitment.begin(), commitment.end());
    BOOST_CHECK(CallRPC(verify + v1 + " " + c + " 1").get_bool());
    BOOST_CHECK(!CallRPC(verify + v1 + " " + c + " 2").get_bool());
    BOOST_CHECK(!CallRPC(verify + v2 + " " + c + " 1").get_bool()); // the commitment is for v1's signature

    BOOST_CHECK(PQThrowsWith("signpq dilithium2 " + priv + " " + PQ_MSG_A + " 3", "carrierversion"));
    BOOST_CHECK(PQThrowsWith("signpq dilithium2 " + priv + " " + PQ_MSG_A + " 0", "carrierversion"));
    BOOST_CHECK(PQThrowsWith(verify + v2 + " " + c + " 9", "carrierversion"));
}

BOOST_AUTO_TEST_CASE(pq_verify_negative_cases)
{
    UniValue k = CallRPC("generatepqkeypair dilithium2");
    const std::string pub = k["pubkey"].get_str(), priv = k["privkey"].get_str();
    const std::string sig = CallRPC("signpq dilithium2 " + priv + " " + PQ_MSG_A).get_str();

    // Tampered signature, signature over another message, and another key: false, never a crash.
    std::string bad = sig;
    bad[100] = (bad[100] == '0') ? '1' : '0';
    BOOST_CHECK(!CallRPC("verifypq dilithium2 " + pub + " " + PQ_MSG_A + " " + bad).get_bool());
    BOOST_CHECK(!CallRPC("verifypq dilithium2 " + pub + " " + PQ_MSG_B + " " + sig).get_bool());
    std::string other = CallRPC("generatepqkeypair dilithium2")["pubkey"].get_str();
    BOOST_CHECK(!CallRPC("verifypq dilithium2 " + other + " " + PQ_MSG_A + " " + sig).get_bool());
    // Wrong lengths are false too.
    BOOST_CHECK(!CallRPC("verifypq dilithium2 " + pub + " " + PQ_MSG_A + " " + sig.substr(2)).get_bool());
    BOOST_CHECK(!CallRPC("verifypq dilithium2 " + pub.substr(2) + " " + PQ_MSG_A + " " + sig).get_bool());

    // A message that is not 32 bytes, or not hex, is a usage error.
    BOOST_CHECK(PQThrowsWith("verifypq dilithium2 " + pub + " " + PQ_MSG_A.substr(2) + " " + sig, "32 bytes"));
    BOOST_CHECK(PQThrowsWith("verifypq dilithium2 " + pub + " nothex " + sig, "hex"));
    BOOST_CHECK(PQThrowsWith("signpq dilithium2 " + priv + " " + PQ_MSG_A.substr(2), "32 bytes"));
}

BOOST_AUTO_TEST_CASE(pq_verify_rejects_wrong_commitment)
{
    UniValue k = CallRPC("generatepqkeypair dilithium2");
    const std::string pub = k["pubkey"].get_str();
    const std::string sig = CallRPC("signpq dilithium2 " + k["privkey"].get_str() + " " + PQ_MSG_A).get_str();
    uint256 c = PQCommitment(ParseHex(pub), ParseHex(sig));
    const std::string good = HexStr(c.begin(), c.end());
    const std::string base = "verifypq dilithium2 " + pub + " " + PQ_MSG_A + " " + sig + " ";

    BOOST_CHECK(CallRPC(base + good).get_bool());
    std::string wrong = good;
    wrong[0] = (wrong[0] == '0') ? '1' : '0';
    BOOST_CHECK(!CallRPC(base + wrong).get_bool());
    BOOST_CHECK(PQThrowsWith(base + good.substr(2), "32 bytes"));
}

BOOST_AUTO_TEST_CASE(pq_getpqsighash)
{
    CMutableTransaction base = PQBaseTx();
    CScript code = pqtest::P2PKH();
    const std::string cmd = "getpqsighash " + PQHex(base) + " 0 " + HexStr(code.begin(), code.end());

    // Legacy SignatureHash over the base transaction, in raw digest byte order (not reversed like a txid).
    uint256 want = SignatureHash(code, CTransaction(base), 0, SIGHASH_ALL, 0, SIGVERSION_BASE);
    BOOST_CHECK_EQUAL(CallRPC(cmd).get_str(), HexStr(want.begin(), want.end()));
    BOOST_CHECK_EQUAL(CallRPC(cmd + " ALL").get_str(), HexStr(want.begin(), want.end()));

    // Every hash type name maps to its own flag combination.
    const struct {
        const char* name;
        int type;
    } types[] = {
        {"ALL", SIGHASH_ALL},
        {"NONE", SIGHASH_NONE},
        {"SINGLE", SIGHASH_SINGLE},
        {"ALL|ANYONECANPAY", SIGHASH_ALL | SIGHASH_ANYONECANPAY},
        {"NONE|ANYONECANPAY", SIGHASH_NONE | SIGHASH_ANYONECANPAY},
        {"SINGLE|ANYONECANPAY", SIGHASH_SINGLE | SIGHASH_ANYONECANPAY},
    };
    for (size_t i = 0; i < sizeof(types) / sizeof(types[0]); i++) {
        uint256 h = SignatureHash(code, CTransaction(base), 0, types[i].type, 0, SIGVERSION_BASE);
        BOOST_CHECK_MESSAGE(CallRPC(cmd + " " + types[i].name).get_str() == HexStr(h.begin(), h.end()), types[i].name);
    }

    // SIGHASH_SINGLE has no output to sign for an input past the last output.
    CMutableTransaction two = PQBaseTx();
    two.vin.push_back(PQBaseTx(0x22).vin[0]);
    two.vout.resize(1);
    const std::string twoCmd = "getpqsighash " + PQHex(two) + " 1 " + HexStr(code.begin(), code.end());
    BOOST_CHECK_NO_THROW(CallRPC(twoCmd + " ALL"));
    BOOST_CHECK(PQThrowsWith(twoCmd + " SINGLE", "same index"));
    BOOST_CHECK(PQThrowsWith(twoCmd + " SINGLE|ANYONECANPAY", "same index"));

    BOOST_CHECK(PQThrowsWith("getpqsighash " + PQHex(base) + " 1 " + HexStr(code.begin(), code.end()), "input"));
    BOOST_CHECK(PQThrowsWith("getpqsighash " + PQHex(base) + " -1 " + HexStr(code.begin(), code.end()), "input"));
    BOOST_CHECK(PQThrowsWith(cmd + " BOGUS", "hash type"));
    BOOST_CHECK(PQThrowsWith("getpqsighash nothex 0 " + HexStr(code.begin(), code.end()), "decode"));
}

BOOST_AUTO_TEST_CASE(pq_createpqcarrier)
{
    PQBytes pub = pqtest::Pattern(1312, 1), sig = pqtest::Pattern(2420, 2);
    UniValue r = CallRPC(PQCarrierCmd(PQBaseTx(), "dilithium2", pub, sig));
    CMutableTransaction tx = PQDecode(r["hex"].get_str());

    // The base outputs stay, then the commitment, then one carrier per part.
    BOOST_REQUIRE_EQUAL(tx.vout.size(), 2u + 1 + 3);
    BOOST_CHECK_EQUAL(tx.vout[1].nValue, 5 * COIN);
    // The carrier cost comes out of the first output, as Ed's TX_BASE rule requires (restore_index 0).
    BOOST_CHECK_EQUAL(tx.vout[0].nValue, 10 * COIN - 3 * COIN);
    PQScheme scheme;
    uint256 commitment;
    BOOST_REQUIRE(PQParseCommitmentScript(tx.vout[2].scriptPubKey, scheme, commitment));
    BOOST_CHECK(scheme == PQScheme::DILITHIUM2);
    BOOST_CHECK(commitment == PQCommitment(pub, sig));
    BOOST_CHECK_EQUAL(HexStr(commitment.begin(), commitment.end()), r["commitment"].get_str());
    BOOST_CHECK_EQUAL(tx.vout[2].nValue, 0);
    const UniValue& vouts = r["carrier_vouts"].get_array();
    BOOST_REQUIRE_EQUAL(vouts.size(), 3u);
    for (size_t i = 0; i < 3; i++) {
        BOOST_CHECK_EQUAL(vouts[i].get_int(), (int)(3 + i));
        // Each carrier pays to its own redeem script, which holds the sender's key and the hashes of that part.
        BOOST_CHECK(tx.vout[3 + i].scriptPubKey == PQCarrierOutput(PQScheme::DILITHIUM2, pub, sig, i));
        BOOST_CHECK_EQUAL(tx.vout[3 + i].nValue, COIN);
    }
    BOOST_CHECK(tx.vout[3].scriptPubKey != tx.vout[4].scriptPubKey);

    // A different sender key is a different set of outputs.
    PQBytes other = ParseHex(PQ_SENDER);
    other[0] = 0x03;
    CMutableTransaction tx2 = PQDecode(CallRPC(PQCarrierCmd(PQBaseTx(), "dilithium2", pub, sig, "1", HexStr(other)))["hex"].get_str());
    BOOST_CHECK(tx2.vout[3].scriptPubKey != tx.vout[3].scriptPubKey);

    // Falcon needs two parts now, with a larger carrier value.
    r = CallRPC(PQCarrierCmd(PQBaseTx(), "falcon512", pqtest::Pattern(897, 3), pqtest::Pattern(654, 4), "2.5"));
    tx = PQDecode(r["hex"].get_str());
    BOOST_REQUIRE_EQUAL(tx.vout.size(), 2u + 1 + 2);
    BOOST_CHECK_EQUAL(tx.vout[0].nValue, 10 * COIN - 5 * COIN);
    BOOST_CHECK_EQUAL(tx.vout[3].nValue, 5 * COIN / 2);
    BOOST_CHECK_EQUAL(r["carrier_vouts"].get_array().size(), 2u);
    BOOST_REQUIRE(PQParseCommitmentScript(tx.vout[2].scriptPubKey, scheme, commitment));
    BOOST_CHECK(scheme == PQScheme::FALCON512);
}

BOOST_AUTO_TEST_CASE(pq_createpqcarrier_refusals)
{
    PQBytes pub = pqtest::Pattern(1312, 1), sig = pqtest::Pattern(2420, 2);
    CMutableTransaction base = PQBaseTx();

    BOOST_CHECK(PQThrowsWith(PQCarrierCmd(base, "dilithium2", pub, sig, "0.5"), "carriervalue"));
    BOOST_CHECK(PQThrowsWith(PQCarrierCmd(base, "dilithium2", pqtest::Pattern(1311, 1), sig), "public key"));
    // An empty hex string is not valid hex to the shared parser, and the message names the argument.
    BOOST_CHECK(PQThrowsWith(PQCarrierCmd(base, "dilithium2", pub, PQBytes()), "sighex"));
    BOOST_CHECK(PQThrowsWith(PQCarrierCmd(base, "dilithium2", pub, pqtest::Pattern(65535, 1)), "signature"));
    BOOST_CHECK(PQThrowsWith(PQCarrierCmd(base, "raccoong", pub, sig), "scheme"));

    // The sender key has to be a compressed key on the curve.
    BOOST_CHECK(PQThrowsWith(PQCarrierCmd(base, "dilithium2", pub, sig, "1", std::string(66, 'f')), "senderpubkeyhex"));
    BOOST_CHECK(PQThrowsWith(PQCarrierCmd(base, "dilithium2", pub, sig, "1", "04" + std::string(128, '1')), "senderpubkeyhex"));
    BOOST_CHECK(PQThrowsWith(PQCarrierCmd(base, "dilithium2", pub, sig, "1", "02"), "senderpubkeyhex"));
    BOOST_CHECK(PQThrowsWith(PQCarrierCmd(base, "dilithium2", pub, sig, "1", "zz"), "senderpubkeyhex"));
    BOOST_CHECK_THROW(CallRPC(PQCarrierCmd(base, "dilithium2", pub, sig).substr(0, PQCarrierCmd(base, "dilithium2", pub, sig).size() - PQ_SENDER.size() - 1)), std::runtime_error);

    // The first output must be able to pay for the carriers and stay above dust.
    base.vout[0].nValue = 3 * COIN;
    BOOST_CHECK(PQThrowsWith(PQCarrierCmd(base, "dilithium2", pub, sig), "first output"));
    base.vout[0].nValue = 3 * COIN + nHardDustLimit - 1;
    BOOST_CHECK(PQThrowsWith(PQCarrierCmd(base, "dilithium2", pub, sig), "first output"));
    base.vout[0].nValue = 3 * COIN + nHardDustLimit;
    BOOST_CHECK_NO_THROW(CallRPC(PQCarrierCmd(base, "dilithium2", pub, sig)));

    // Only one OP_RETURN output is standard, so a base that has one is refused.
    base = PQBaseTx();
    base.vout.push_back(CTxOut(0, CScript() << OP_RETURN << PQBytes(4, 7)));
    BOOST_CHECK(PQThrowsWith(PQCarrierCmd(base, "dilithium2", pub, sig), "OP_RETURN"));

    base = PQBaseTx();
    base.vout.clear();
    BOOST_CHECK(PQThrowsWith(PQCarrierCmd(base, "dilithium2", pub, sig), "output"));
    base = PQBaseTx();
    base.vin.clear();
    BOOST_CHECK(PQThrowsWith(PQCarrierCmd(base, "dilithium2", pub, sig), "no inputs"));
}

BOOST_AUTO_TEST_CASE(pq_createpqcarrier_checks_input_zero)
{
    PQBytes pub, priv, sig;
    BOOST_REQUIRE(PQKeyPairFromSeed(PQScheme::DILITHIUM2, pqtest::Pattern(32, 9), pub, priv));
    PQBytes ctx;
    BOOST_REQUIRE(PQContextForCarrierVersion(2, ctx));
    CMutableTransaction base = PQBaseTx(0x55);

    // When input 0's previous output is in the UTXO set, the sender key has to be the one it pays to.
    CMutableTransaction funding;
    funding.vin.resize(1);
    funding.vin[0].prevout = COutPoint(uint256S("5555"), 0);
    funding.vout.push_back(CTxOut(20 * COIN, GetScriptForDestination(CPubKey(ParseHex(PQ_SENDER)).GetID())));
    pcoinsTip->ModifyCoins(funding.GetHash())->FromTx(CTransaction(funding), 1);
    base.vin[0].prevout = COutPoint(funding.GetHash(), 0);

    const uint256 msg = SignatureHash(funding.vout[0].scriptPubKey, CTransaction(base), 0, SIGHASH_ALL, 0, SIGVERSION_BASE);
    BOOST_REQUIRE(PQSign(PQScheme::DILITHIUM2, priv, PQBytes(msg.begin(), msg.end()), ctx, sig));
    BOOST_CHECK_NO_THROW(CallRPC(PQCarrierCmd(base, "dilithium2", pub, sig)));

    // Once input 0's output is known, the node can tell that a DIL2 signature does not fit this base.
    PQBytes wrong = sig;
    wrong[100] ^= 1;
    BOOST_CHECK(PQThrowsWith(PQCarrierCmd(base, "dilithium2", pub, wrong), "does not verify"));
    // A signature under the version 1 (empty) context would not verify in a version 2 reveal either.
    PQBytes emptyContext;
    BOOST_REQUIRE(PQSign(PQScheme::DILITHIUM2, priv, msg, emptyContext));
    BOOST_CHECK(PQThrowsWith(PQCarrierCmd(base, "dilithium2", pub, emptyContext), "does not verify"));
    // The node cannot verify Falcon, so it must not refuse it.
    BOOST_CHECK_NO_THROW(CallRPC(PQCarrierCmd(base, "falcon512", pqtest::Pattern(897, 3), pqtest::Pattern(656, 4))));
    PQBytes other = ParseHex(PQ_SENDER);
    other[0] = 0x03; // the same x with the other parity is another key
    BOOST_CHECK(PQThrowsWith(PQCarrierCmd(base, "dilithium2", pub, sig, "1", HexStr(other)), "input 0"));

    // An output that does not pay to a P2PKH script at all.
    CMutableTransaction odd;
    odd.vin.resize(1);
    odd.vin[0].prevout = COutPoint(uint256S("6666"), 0);
    odd.vout.push_back(CTxOut(20 * COIN, CScript() << OP_TRUE));
    pcoinsTip->ModifyCoins(odd.GetHash())->FromTx(CTransaction(odd), 1);
    base.vin[0].prevout = COutPoint(odd.GetHash(), 0);
    BOOST_CHECK(PQThrowsWith(PQCarrierCmd(base, "dilithium2", pub, sig), "input 0"));
}

BOOST_AUTO_TEST_CASE(pq_createpqcarrier_payload_limits)
{
    // 897 + 64,638 is the 65,535 bytes a carrier header can describe: 50 parts of 1,335, so a base with room for 50 WHT.
    CMutableTransaction base = PQBaseTx();
    base.vout[0].nValue = 100 * COIN;
    PQBytes pub = pqtest::Pattern(897, 3);
    UniValue r = CallRPC(PQCarrierCmd(base, "falcon512", pub, pqtest::Pattern(64638, 4)));
    BOOST_CHECK_EQUAL(r["carrier_vouts"].get_array().size(), 50u);
    BOOST_CHECK(PQThrowsWith(PQCarrierCmd(base, "falcon512", pub, pqtest::Pattern(64639, 4)), "between 1 and 64638 bytes"));
}

BOOST_AUTO_TEST_CASE(pq_createpqcarrier_value_overflow)
{
    // 897 + 15,000 bytes is 12 parts of 1,335. 12 carriers of 9.2e9 WHT is more than an int64 holds,
    // so the cost has to be range-checked before it is compared with the first output.
    PQBytes pub = pqtest::Pattern(897, 3), sig = pqtest::Pattern(15000, 4);
    BOOST_CHECK(PQThrowsWith(PQCarrierCmd(PQBaseTx(), "falcon512", pub, sig, "9200000000"), "first output"));
}

BOOST_AUTO_TEST_CASE(pq_reveal_roundtrip)
{
    PQBytes pub = pqtest::Pattern(1312, 1), sig = pqtest::Pattern(2420, 2);
    CMutableTransaction txc = PQMakeCarrierTx(pub, sig);
    const std::string txid = txc.GetHash().GetHex();
    const CKey key = PQSenderKey();

    UniValue created = CallRPC(PQRevealCmd(txid, "[3,4,5]", "dilithium2", pub, sig, PQAddress()));
    CMutableTransaction unsignedTx = PQDecode(created["hex"].get_str());
    BOOST_REQUIRE_EQUAL(unsignedTx.vin.size(), 3u);
    BOOST_REQUIRE_EQUAL(created["sighashes"].get_array().size(), 3u);
    BOOST_REQUIRE_EQUAL(created["redeemscripts"].get_array().size(), 3u);
    for (size_t i = 0; i < 3; i++) {
        BOOST_CHECK(unsignedTx.vin[i].prevout == COutPoint(txc.GetHash(), 3 + i));
        BOOST_CHECK(unsignedTx.vin[i].scriptSig.IsPushOnly());
        BOOST_CHECK_EQUAL(created["sighashes"][i].get_str().size(), 64u);
        BOOST_CHECK_EQUAL(created["redeemscripts"][i].get_str().size(), 2 * 211u);
        // The script code the hash is made under is the one the carrier output pays to.
        PQBytes redeem = ParseHex(created["redeemscripts"][i].get_str());
        BOOST_CHECK(GetScriptForDestination(CScriptID(CScript(redeem.begin(), redeem.end()))) == txc.vout[3 + i].scriptPubKey);
    }
    // An unsigned reveal is refused by the decoder: it has no signature to read a sender key from.
    BOOST_CHECK(PQThrowsWith("decodepqcarrier " + created["hex"].get_str(), "Malformed carrier"));

    const std::string rhex = PQFinishedReveal(PQRevealCmd(txid, "[3,4,5]", "dilithium2", pub, sig, PQAddress()), key);
    CMutableTransaction txr = PQDecode(rhex);
    BOOST_REQUIRE_EQUAL(txr.vin.size(), 3u);
    const CTransaction finished(txr);
    for (size_t i = 0; i < 3; i++) {
        BOOST_CHECK(txr.vin[i].scriptSig.IsPushOnly());
        // The finished reveal spends each carrier output under the standard relay rules.
        ScriptError err = SCRIPT_ERR_OK;
        BOOST_CHECK_MESSAGE(VerifyScript(txr.vin[i].scriptSig, txc.vout[3 + i].scriptPubKey, NULL, STANDARD_SCRIPT_VERIFY_FLAGS,
                                         TransactionSignatureChecker(&finished, i, txc.vout[3 + i].nValue), &err),
                            "input " << i << ": script error " << (int)err);
    }

    UniValue d = CallRPC("decodepqcarrier " + rhex);
    BOOST_CHECK_EQUAL(d["version"].get_int(), 2);
    BOOST_CHECK_EQUAL(d["scheme"].get_str(), "dilithium2");
    BOOST_CHECK_EQUAL(d["pubkey"].get_str(), HexStr(pub));
    BOOST_CHECK_EQUAL(d["sig"].get_str(), HexStr(sig));
    BOOST_CHECK_EQUAL(d["parts"].get_int(), 3);
    BOOST_CHECK_EQUAL(d["sender_pubkey"].get_str(), PQ_SENDER);
    BOOST_CHECK_EQUAL(d["restore_index"].get_int(), 0);
    uint256 c = PQCommitment(pub, sig);
    BOOST_CHECK_EQUAL(d["commitment"].get_str(), HexStr(c.begin(), c.end()));

    // The decoded commitment is the one createpqcarrier put in TX_C's OP_RETURN.
    BOOST_CHECK_EQUAL(d["commitment"].get_str(), CallRPC(PQCarrierCmd(PQBaseTx(), "dilithium2", pub, sig))["commitment"].get_str());

    // Inputs that are not carrier parts are ignored.
    CMutableTransaction mixed = txr;
    mixed.vin.insert(mixed.vin.begin(), PQBaseTx().vin[0]);
    BOOST_CHECK_EQUAL(CallRPC("decodepqcarrier " + PQHex(mixed))["pubkey"].get_str(), HexStr(pub));

    // A transaction with no carrier input, and one with a missing part, are refused.
    BOOST_CHECK(PQThrowsWith("decodepqcarrier " + PQHex(PQBaseTx()), "No carrier"));
    CMutableTransaction broken = txr;
    broken.vin.pop_back();
    BOOST_CHECK(PQThrowsWith("decodepqcarrier " + PQHex(broken), "parts"));
    BOOST_CHECK(PQThrowsWith("decodepqcarrier nothex", "decode"));
    mempool.clear();
}

BOOST_AUTO_TEST_CASE(pq_decode_reads_version_1_reveals)
{
    // The two mainnet Falcon reveals are version 1. They still decode, and the version says which context to verify under.
    PQPayload payload = pqtest::MakePayload(PQScheme::FALCON512, 654);
    // A version 1 part, written the way the v1 builder wrote it: five OP_DROP and OP_TRUE as the redeem script.
    PQBytes data = payload.pubkey;
    data.insert(data.end(), payload.sig.begin(), payload.sig.end());
    const PQBytes hdr = ParseHex("010001000381060f"); // version 1, part 0 of 1, pk_len 897 (0x0381), full_len 1551 (0x060f)
    const std::string tag = "FLC1FULL";
    CScript v1;
    v1 << PQBytes(tag.begin(), tag.end()) << hdr;
    for (size_t i = 0; i < 3; i++) {
        const size_t off = std::min(i * 520, data.size());
        v1 << PQBytes(data.begin() + off, data.begin() + std::min(off + 520, data.size()));
    }
    v1 << ParseHex("757575757551");
    CMutableTransaction tx = PQBaseTx();
    tx.vin[0].scriptSig = v1;
    UniValue d = CallRPC("decodepqcarrier " + PQHex(tx));
    BOOST_CHECK_EQUAL(d["version"].get_int(), 1);
    BOOST_CHECK_EQUAL(d["scheme"].get_str(), "falcon512");
    BOOST_CHECK_EQUAL(d["pubkey"].get_str(), HexStr(payload.pubkey));
    BOOST_CHECK_EQUAL(d["parts"].get_int(), 1);
    BOOST_CHECK(d["sender_pubkey"].isNull());
    BOOST_CHECK(d["restore_index"].isNull());
}

BOOST_AUTO_TEST_CASE(pq_reveal_fee)
{
    PQBytes pub = pqtest::Pattern(1312, 1), sig = pqtest::Pattern(2420, 2);
    CMutableTransaction txc = PQMakeCarrierTx(pub, sig);
    const std::string base = PQRevealCmd(txc.GetHash().GetHex(), "[3,4,5]", "dilithium2", pub, sig, PQAddress());

    // Default: the default miner rate (-blockmintxfee), not the lower relay rate. The size is priced with a
    // 73-byte signature in each input, the longest there is.
    CMutableTransaction txr = PQDecode(CallRPC(base)["hex"].get_str());
    BOOST_REQUIRE_EQUAL(txr.vout.size(), 1u);
    BOOST_CHECK(txr.vout[0].scriptPubKey == GetScriptForDestination(CBitcoinAddress(PQAddress()).Get()));
    BOOST_CHECK_EQUAL(3 * COIN - txr.vout[0].nValue, PQExpectedFee(txr, PQScheme::DILITHIUM2, pub, sig, CFeeRate(DEFAULT_BLOCK_MIN_TX_FEE)));

    // An explicit rate in WHT per kB.
    txr = PQDecode(CallRPC(base + " 0.5")["hex"].get_str());
    BOOST_CHECK_EQUAL(3 * COIN - txr.vout[0].nValue, PQExpectedFee(txr, PQScheme::DILITHIUM2, pub, sig, CFeeRate(COIN / 2)));

    // The finished reveal is no larger than the estimate, so it pays at least the rate asked for.
    const CKey key = PQSenderKey();
    CMutableTransaction done = PQDecode(PQFinishedReveal(base + " 0.5", key));
    const size_t size = ::GetSerializeSize(CTransaction(done), SER_NETWORK, PROTOCOL_VERSION);
    BOOST_CHECK_GE(3 * COIN - done.vout[0].nValue, CFeeRate(COIN / 2).GetFee(size));

    // A fee that eats the carriers is refused.
    BOOST_CHECK(PQThrowsWith(base + " 1000", "fee"));
}

BOOST_AUTO_TEST_CASE(pq_reveal_pays_the_carrier_value)
{
    // The reveal spends whatever the carriers hold, not a fixed 1 WHT each.
    PQBytes pub = pqtest::Pattern(1312, 1), sig = pqtest::Pattern(2420, 2);
    CMutableTransaction txc = PQMakeCarrierTx(pub, sig, true, 0x44, "2.5");
    CMutableTransaction txr = PQDecode(CallRPC(PQRevealCmd(txc.GetHash().GetHex(), "[3,4,5]", "dilithium2", pub, sig, PQAddress()))["hex"].get_str());
    BOOST_CHECK_EQUAL(15 * COIN / 2 - txr.vout[0].nValue, PQExpectedFee(txr, PQScheme::DILITHIUM2, pub, sig, CFeeRate(DEFAULT_BLOCK_MIN_TX_FEE)));
}

BOOST_AUTO_TEST_CASE(pq_createpqreveal_refusals)
{
    PQBytes pub = pqtest::Pattern(1312, 1), sig = pqtest::Pattern(2420, 2);
    CMutableTransaction txc = PQMakeCarrierTx(pub, sig);
    const std::string txid = txc.GetHash().GetHex();
    const std::string tail = " dilithium2 " + HexStr(pub) + " " + HexStr(sig) + " " + PQAddress() + " " + PQ_SENDER;

    // Output 0 is a P2PKH payment, not a carrier.
    BOOST_CHECK(PQThrowsWith("createpqreveal " + txid + " [0,4,5]" + tail, "not the PQ carrier output for part 0"));
    // Output 1 is the 5 WHT change.
    BOOST_CHECK(PQThrowsWith("createpqreveal " + txid + " [1,4,5]" + tail, "not the PQ carrier output for part 0"));
    // Output 2 is the OP_RETURN commitment. The UTXO set never holds it, so it reads as not found.
    BOOST_CHECK(PQThrowsWith("createpqreveal " + txid + " [2,4,5]" + tail, "not found or already spent"));
    // Carrier outputs given in the wrong order: part 0 has to go through the output built for part 0.
    BOOST_CHECK(PQThrowsWith("createpqreveal " + txid + " [4,3,5]" + tail, "not the PQ carrier output for part 0"));
    // An output that does not exist, and a transaction that does not exist.
    BOOST_CHECK(PQThrowsWith("createpqreveal " + txid + " [3,4,9]" + tail, "not found"));
    BOOST_CHECK(PQThrowsWith("createpqreveal " + uint256S("77").GetHex() + " [3,4,5]" + tail, "not found"));
    // The wrong number of outputs for this payload, and duplicates.
    BOOST_CHECK(PQThrowsWith("createpqreveal " + txid + " [3,4]" + tail, "needs 3 carrier outputs, but 2 were given"));
    BOOST_CHECK(PQThrowsWith("createpqreveal " + txid + " [3,4,5,3]" + tail, "needs 3 carrier outputs, but 4 were given"));
    BOOST_CHECK(PQThrowsWith("createpqreveal " + txid + " [-1,4,5]" + tail, "negative"));
    BOOST_CHECK(PQThrowsWith("createpqreveal " + txid + " [3,3,4]" + tail, "duplicate"));
    // A bad address, and a payload that cannot be encoded.
    BOOST_CHECK(PQThrowsWith(PQRevealCmd(txid, "[3,4,5]", "dilithium2", pub, sig, "notanaddress"), "address"));
    BOOST_CHECK(PQThrowsWith(PQRevealCmd(txid, "[3,4,5]", "dilithium2", pqtest::Pattern(1311, 1), sig, PQAddress()), "public key"));

    // The wrong sender key, and a payload other than the one committed to, fit no carrier output.
    PQBytes otherKey = ParseHex(PQ_SENDER);
    otherKey[0] = 0x03;
    BOOST_CHECK(PQThrowsWith(PQRevealCmd(txid, "[3,4,5]", "dilithium2", pub, sig, PQAddress(), HexStr(otherKey)), "not the PQ carrier output for part 0"));
    PQBytes otherSig = sig;
    otherSig[7] ^= 1;
    BOOST_CHECK(PQThrowsWith(PQRevealCmd(txid, "[3,4,5]", "dilithium2", pub, otherSig, PQAddress()), "not the PQ carrier output for part 0"));
    BOOST_CHECK(PQThrowsWith(PQRevealCmd(txid, "[3,4,5]", "dilithium2", pub, sig, PQAddress(), "02"), "senderpubkeyhex"));

    // Spent in the UTXO set.
    pcoinsTip->ModifyCoins(txc.GetHash())->Spend(4);
    BOOST_CHECK(PQThrowsWith("createpqreveal " + txid + " [3,4,5]" + tail, "already spent"));
}

BOOST_AUTO_TEST_CASE(pq_finishpqreveal_refusals)
{
    PQBytes pub = pqtest::Pattern(1312, 1), sig = pqtest::Pattern(2420, 2);
    CMutableTransaction txc = PQMakeCarrierTx(pub, sig, true, 0x66);
    UniValue created = CallRPC(PQRevealCmd(txc.GetHash().GetHex(), "[3,4,5]", "dilithium2", pub, sig, PQAddress()));
    const std::string hex = created["hex"].get_str();
    const CKey key = PQSenderKey();
    UniValue good = PQSignatures(created, key);
    BOOST_REQUIRE_EQUAL(good.size(), 3u);

    BOOST_CHECK_NO_THROW(CallRPC("finishpqreveal " + hex + " " + good.write()));

    // A signature that carries its hash type byte is the same as one that does not.
    UniValue typed(UniValue::VARR);
    for (size_t i = 0; i < good.size(); i++)
        typed.push_back(good[i].get_str() + "01");
    BOOST_CHECK_EQUAL(CallRPC("finishpqreveal " + hex + " " + typed.write()).get_str(), CallRPC("finishpqreveal " + hex + " " + good.write()).get_str());

    // Too few signatures, signatures in the wrong order, and another key's signatures.
    UniValue two(UniValue::VARR);
    two.push_back(good[0]);
    two.push_back(good[1]);
    BOOST_CHECK(PQThrowsWith("finishpqreveal " + hex + " " + two.write(), "3 inputs but 2"));
    UniValue swapped(UniValue::VARR);
    swapped.push_back(good[1]);
    swapped.push_back(good[0]);
    swapped.push_back(good[2]);
    BOOST_CHECK(PQThrowsWith("finishpqreveal " + hex + " " + swapped.write(), "does not verify"));
    CKey thief;
    thief.MakeNewKey(true);
    BOOST_CHECK(PQThrowsWith("finishpqreveal " + hex + " " + PQSignatures(created, thief).write(), "does not verify"));

    // Not DER, not hex, not an array.
    UniValue junk(UniValue::VARR);
    junk.push_back(std::string(140, '5'));
    junk.push_back(good[1]);
    junk.push_back(good[2]);
    BOOST_CHECK(PQThrowsWith("finishpqreveal " + hex + " " + junk.write(), "not DER"));
    BOOST_CHECK_THROW(CallRPC("finishpqreveal " + hex + " nothex"), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC("finishpqreveal " + hex), std::runtime_error);

    // A reveal that was already finished cannot be finished again, and a changed output invalidates the signatures.
    std::string done = CallRPC("finishpqreveal " + hex + " " + good.write()).get_str();
    BOOST_CHECK(PQThrowsWith("finishpqreveal " + done + " " + good.write(), "six pushes"));
    CMutableTransaction moved = PQDecode(hex);
    moved.vout[0].nValue -= 1;
    BOOST_CHECK(PQThrowsWith("finishpqreveal " + PQHex(moved) + " " + good.write(), "does not verify"));
}

BOOST_AUTO_TEST_CASE(pq_createpqreveal_double_spend)
{
    PQBytes pub = pqtest::Pattern(1312, 1), sig = pqtest::Pattern(2420, 2);
    CMutableTransaction txc = PQMakeCarrierTx(pub, sig, true, 0x22);
    const std::string cmd = PQRevealCmd(txc.GetHash().GetHex(), "[3,4,5]", "dilithium2", pub, sig, PQAddress());

    CMutableTransaction first = PQDecode(PQFinishedReveal(cmd, PQSenderKey()));
    {
        LOCK(mempool.cs);
        mempool.addUnchecked(first.GetHash(), TestMemPoolEntryHelper().FromTx(first));
    }
    // The carrier outputs are now spent by a transaction in the mempool.
    BOOST_CHECK(PQThrowsWith(cmd, "mempool"));
    mempool.clear();
    BOOST_CHECK_NO_THROW(CallRPC(cmd));
}

BOOST_AUTO_TEST_CASE(pq_createpqreveal_from_the_mempool)
{
    // An unconfirmed TX_C is enough: the carrier outputs come from the mempool.
    PQBytes pub = pqtest::Pattern(897, 1), sig = pqtest::Pattern(657, 2);
    UniValue r = CallRPC(PQCarrierCmd(PQBaseTx(0x33), "falcon512", pub, sig));
    CMutableTransaction txc = PQDecode(r["hex"].get_str());
    {
        LOCK(mempool.cs);
        mempool.addUnchecked(txc.GetHash(), TestMemPoolEntryHelper().FromTx(txc));
    }
    // 897 + 657 = 1,554 bytes: two parts.
    const std::string rhex = PQFinishedReveal(PQRevealCmd(txc.GetHash().GetHex(), "[3,4]", "falcon512", pub, sig, PQAddress()), PQSenderKey());
    UniValue d = CallRPC("decodepqcarrier " + rhex);
    BOOST_CHECK_EQUAL(d["version"].get_int(), 2);
    BOOST_CHECK_EQUAL(d["scheme"].get_str(), "falcon512");
    BOOST_CHECK_EQUAL(d["pubkey"].get_str(), HexStr(pub));
    BOOST_CHECK_EQUAL(d["sig"].get_str(), HexStr(sig));
    BOOST_CHECK_EQUAL(d["parts"].get_int(), 2);
    mempool.clear();
}

BOOST_AUTO_TEST_SUITE_END()
