// Copyright (c) 2012-2016 The Bitcoin Core developers
// Copyright (c) 2013-2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "rpc/server.h"
#include "rpc/client.h"

#include "base58.h"
#include "coins.h"
#include "core_io.h"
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

#include "data/pq_mainnet_reveals.json.h"

#include "test/test_bitcoin.h"

#include <boost/algorithm/string.hpp>
#include <boost/assign/list_of.hpp>
#include <boost/test/unit_test.hpp>

#include <univalue.h>

extern UniValue read_json(const std::string& jsondata);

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

std::string PQCarrierCmd(const CMutableTransaction& base, const std::string& scheme, const PQBytes& pub, const PQBytes& sig, const std::string& value = "1")
{
    return "createpqcarrier " + PQHex(base) + " " + scheme + " " + HexStr(pub) + " " + HexStr(sig) + " " + value;
}

std::string PQRevealCmd(const std::string& txid, const std::string& vouts, const std::string& scheme, const PQBytes& pub, const PQBytes& sig, const std::string& address)
{
    return "createpqreveal " + txid + " " + vouts + " " + scheme + " " + HexStr(pub) + " " + HexStr(sig) + " " + address;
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

    // Falcon-512 can be verified but not signed: the node has no Falcon signer.
    BOOST_CHECK(PQThrowsWith("signpq falcon512 " + priv + " " + PQ_MSG_A, "Falcon"));
    BOOST_CHECK(!CallRPC("verifypq falcon512 " + std::string(2 * 897, '1') + " " + PQ_MSG_A + " " + std::string(2 * 657, '2')).get_bool());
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

// A real mainnet Falcon reveal, through the RPC: the signature, then the signature with its commitment.
BOOST_AUTO_TEST_CASE(pq_verify_falcon_mainnet)
{
    UniValue data = read_json(std::string(json_tests::pq_mainnet_reveals, json_tests::pq_mainnet_reveals + sizeof(json_tests::pq_mainnet_reveals)))[0];
    const UniValue& vectors = data["vectors"].get_array();
    BOOST_REQUIRE_EQUAL(vectors.size(), 2u);
    for (size_t i = 0; i < vectors.size(); i++) {
        std::vector<unsigned char> raw = ParseHex(vectors[i]["scriptsig"].get_str());
        PQPayload p;
        std::string error;
        BOOST_REQUIRE_MESSAGE(PQParseCarrier(std::vector<CScript>(1, CScript(raw.begin(), raw.end())), p, error), error);
        const std::string base = "verifypq falcon512 " + HexStr(p.pubkey) + " " + vectors[i]["message"].get_str() + " " + HexStr(p.sig);
        const std::string commitment = vectors[i]["commitment"].get_str();

        BOOST_CHECK(CallRPC(base).get_bool());
        BOOST_CHECK(CallRPC(base + " " + commitment).get_bool());
        std::string wrong = commitment;
        wrong[0] = (wrong[0] == '0') ? '1' : '0';
        BOOST_CHECK(!CallRPC(base + " " + wrong).get_bool());
        // The other vector's message does not verify.
        const std::string other = vectors[1 - i]["message"].get_str();
        BOOST_CHECK(!CallRPC("verifypq falcon512 " + HexStr(p.pubkey) + " " + other + " " + HexStr(p.sig)).get_bool());
    }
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
    // The carrier cost comes out of the first output, as Ed's TX_BASE rule requires.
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
        BOOST_CHECK(tx.vout[3 + i].scriptPubKey == PQCarrierOutputScript());
        BOOST_CHECK_EQUAL(tx.vout[3 + i].nValue, COIN);
    }

    // One Falcon part, with a larger carrier value.
    r = CallRPC(PQCarrierCmd(PQBaseTx(), "falcon512", pqtest::Pattern(897, 3), pqtest::Pattern(654, 4), "2.5"));
    tx = PQDecode(r["hex"].get_str());
    BOOST_REQUIRE_EQUAL(tx.vout.size(), 2u + 1 + 1);
    BOOST_CHECK_EQUAL(tx.vout[0].nValue, 10 * COIN - 5 * COIN / 2);
    BOOST_CHECK_EQUAL(tx.vout[3].nValue, 5 * COIN / 2);
    BOOST_CHECK_EQUAL(r["carrier_vouts"].get_array().size(), 1u);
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
}

BOOST_AUTO_TEST_CASE(pq_createpqcarrier_payload_limits)
{
    // 897 + 64,638 is the 65,535 bytes a carrier header can describe: 43 parts, so a base with room for 43 WHT.
    CMutableTransaction base = PQBaseTx();
    base.vout[0].nValue = 100 * COIN;
    PQBytes pub = pqtest::Pattern(897, 3);
    UniValue r = CallRPC(PQCarrierCmd(base, "falcon512", pub, pqtest::Pattern(64638, 4)));
    BOOST_CHECK_EQUAL(r["carrier_vouts"].get_array().size(), 43u);
    BOOST_CHECK(PQThrowsWith(PQCarrierCmd(base, "falcon512", pub, pqtest::Pattern(64639, 4)), "between 1 and 64638 bytes"));
}

BOOST_AUTO_TEST_CASE(pq_createpqcarrier_value_overflow)
{
    // 897 + 15,000 bytes is 11 parts. 11 carriers of 9.2e9 WHT is more than an int64 holds,
    // so the cost has to be range-checked before it is compared with the first output.
    PQBytes pub = pqtest::Pattern(897, 3), sig = pqtest::Pattern(15000, 4);
    BOOST_CHECK(PQThrowsWith(PQCarrierCmd(PQBaseTx(), "falcon512", pub, sig, "9200000000"), "first output"));
}

BOOST_AUTO_TEST_CASE(pq_decode_roundtrip)
{
    PQBytes pub = pqtest::Pattern(1312, 1), sig = pqtest::Pattern(2420, 2);
    CMutableTransaction txc = PQMakeCarrierTx(pub, sig);
    const std::string txid = txc.GetHash().GetHex();

    std::string rhex = CallRPC(PQRevealCmd(txid, "[3,4,5]", "dilithium2", pub, sig, PQAddress())).get_str();
    CMutableTransaction txr = PQDecode(rhex);
    BOOST_REQUIRE_EQUAL(txr.vin.size(), 3u);
    for (size_t i = 0; i < 3; i++) {
        BOOST_CHECK(txr.vin[i].prevout == COutPoint(txc.GetHash(), 3 + i));
        BOOST_CHECK(txr.vin[i].scriptSig.IsPushOnly());
    }

    UniValue d = CallRPC("decodepqcarrier " + rhex);
    BOOST_CHECK_EQUAL(d["scheme"].get_str(), "dilithium2");
    BOOST_CHECK_EQUAL(d["pubkey"].get_str(), HexStr(pub));
    BOOST_CHECK_EQUAL(d["sig"].get_str(), HexStr(sig));
    BOOST_CHECK_EQUAL(d["parts"].get_int(), 3);
    uint256 c = PQCommitment(pub, sig);
    BOOST_CHECK_EQUAL(d["commitment"].get_str(), HexStr(c.begin(), c.end()));

    // The decoded commitment is the one createpqcarrier put in TX_C's OP_RETURN.
    BOOST_CHECK_EQUAL(d["commitment"].get_str(), CallRPC(PQCarrierCmd(PQBaseTx(), "dilithium2", pub, sig))["commitment"].get_str());

    // Inputs that are not carrier parts are ignored.
    CMutableTransaction mixed = txr;
    mixed.vin.insert(mixed.vin.begin(), PQBaseTx().vin[0]);
    BOOST_CHECK_EQUAL(CallRPC("decodepqcarrier " + PQHex(mixed))["pubkey"].get_str(), HexStr(pub));

    // A transaction with no carrier input, and one with a broken part, are refused.
    BOOST_CHECK(PQThrowsWith("decodepqcarrier " + PQHex(PQBaseTx()), "No carrier"));
    CMutableTransaction broken = txr;
    broken.vin.pop_back();
    BOOST_CHECK(PQThrowsWith("decodepqcarrier " + PQHex(broken), "parts"));
    BOOST_CHECK(PQThrowsWith("decodepqcarrier nothex", "decode"));
    mempool.clear();
}

BOOST_AUTO_TEST_CASE(pq_reveal_fee)
{
    PQBytes pub = pqtest::Pattern(1312, 1), sig = pqtest::Pattern(2420, 2);
    CMutableTransaction txc = PQMakeCarrierTx(pub, sig);
    const std::string base = PQRevealCmd(txc.GetHash().GetHex(), "[3,4,5]", "dilithium2", pub, sig, PQAddress());

    // Default: the default miner rate (-blockmintxfee), not the lower relay rate.
    CMutableTransaction txr = PQDecode(CallRPC(base).get_str());
    const size_t size = ::GetSerializeSize(CTransaction(txr), SER_NETWORK, PROTOCOL_VERSION);
    BOOST_REQUIRE_EQUAL(txr.vout.size(), 1u);
    BOOST_CHECK(txr.vout[0].scriptPubKey == GetScriptForDestination(CBitcoinAddress(PQAddress()).Get()));
    BOOST_CHECK_EQUAL(3 * COIN - txr.vout[0].nValue, CFeeRate(DEFAULT_BLOCK_MIN_TX_FEE).GetFee(size));

    // An explicit rate in WHT per kB.
    txr = PQDecode(CallRPC(base + " 0.5").get_str());
    BOOST_CHECK_EQUAL(3 * COIN - txr.vout[0].nValue, CFeeRate(COIN / 2).GetFee(size));

    // A fee that eats the carriers is refused.
    BOOST_CHECK(PQThrowsWith(base + " 1000", "fee"));
}

BOOST_AUTO_TEST_CASE(pq_reveal_pays_the_carrier_value)
{
    // The reveal spends whatever the carriers hold, not a fixed 1 WHT each.
    PQBytes pub = pqtest::Pattern(1312, 1), sig = pqtest::Pattern(2420, 2);
    CMutableTransaction txc = PQMakeCarrierTx(pub, sig, true, 0x44, "2.5");
    CMutableTransaction txr = PQDecode(CallRPC(PQRevealCmd(txc.GetHash().GetHex(), "[3,4,5]", "dilithium2", pub, sig, PQAddress())).get_str());
    const size_t size = ::GetSerializeSize(CTransaction(txr), SER_NETWORK, PROTOCOL_VERSION);
    BOOST_CHECK_EQUAL(15 * COIN / 2 - txr.vout[0].nValue, CFeeRate(DEFAULT_BLOCK_MIN_TX_FEE).GetFee(size));
}

BOOST_AUTO_TEST_CASE(pq_createpqreveal_refusals)
{
    PQBytes pub = pqtest::Pattern(1312, 1), sig = pqtest::Pattern(2420, 2);
    CMutableTransaction txc = PQMakeCarrierTx(pub, sig);
    const std::string txid = txc.GetHash().GetHex();
    const std::string tail = " dilithium2 " + HexStr(pub) + " " + HexStr(sig) + " " + PQAddress();

    // Output 0 is a P2PKH payment, not a carrier.
    BOOST_CHECK(PQThrowsWith("createpqreveal " + txid + " [0,4,5]" + tail, "not a PQ carrier"));
    // Output 1 is the 5 WHT change.
    BOOST_CHECK(PQThrowsWith("createpqreveal " + txid + " [1,4,5]" + tail, "not a PQ carrier"));
    // Output 2 is the OP_RETURN commitment. The UTXO set never holds it, so it reads as not found.
    BOOST_CHECK(PQThrowsWith("createpqreveal " + txid + " [2,4,5]" + tail, "not found or already spent"));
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

    // Spent in the UTXO set.
    pcoinsTip->ModifyCoins(txc.GetHash())->Spend(4);
    BOOST_CHECK(PQThrowsWith("createpqreveal " + txid + " [3,4,5]" + tail, "already spent"));
}

BOOST_AUTO_TEST_CASE(pq_createpqreveal_double_spend)
{
    PQBytes pub = pqtest::Pattern(1312, 1), sig = pqtest::Pattern(2420, 2);
    CMutableTransaction txc = PQMakeCarrierTx(pub, sig, true, 0x22);
    const std::string cmd = PQRevealCmd(txc.GetHash().GetHex(), "[3,4,5]", "dilithium2", pub, sig, PQAddress());

    CMutableTransaction first = PQDecode(CallRPC(cmd).get_str());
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
    const std::string rhex = CallRPC(PQRevealCmd(txc.GetHash().GetHex(), "[3]", "falcon512", pub, sig, PQAddress())).get_str();
    UniValue d = CallRPC("decodepqcarrier " + rhex);
    BOOST_CHECK_EQUAL(d["scheme"].get_str(), "falcon512");
    BOOST_CHECK_EQUAL(d["pubkey"].get_str(), HexStr(pub));
    BOOST_CHECK_EQUAL(d["sig"].get_str(), HexStr(sig));
    BOOST_CHECK_EQUAL(d["parts"].get_int(), 1);
    mempool.clear();
}

BOOST_AUTO_TEST_SUITE_END()
