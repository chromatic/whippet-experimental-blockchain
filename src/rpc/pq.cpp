// Copyright (c) 2026 The Whippet Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// RPCs for Phase 1 of post-quantum signatures: Ed Tubbs's commitments and
// P2SH carriers (see doc/pq-phase1.md). Nothing here changes consensus.
//
// Byte order: every 32-byte message and commitment in these RPCs is in raw
// digest order, the order Ed's code signs and writes to the OP_RETURN. It is
// not the reversed order that a txid is displayed in.

#include "amount.h"
#include "base58.h"
#include "coins.h"
#include "core_io.h"
#include "policy/policy.h"
#include "pqcarrier.h"
#include "pqcommit.h"
#include "pqcrypto.h"
#include "primitives/transaction.h"
#include "rpc/server.h"
#include "script/interpreter.h"
#include "script/script.h"
#include "script/standard.h"
#include "serialize.h"
#include "sync.h"
#include "txmempool.h"
#include "uint256.h"
#include "utilmoneystr.h"
#include "utilstrencodings.h"
#include "validation.h"
#include "version.h"

#include <set>
#include <stdint.h>

#include <univalue.h>

using namespace std;

namespace {

typedef std::vector<unsigned char> Bytes;

/** The BIP's stated minimum for one carrier output (1 DOGE). Also enough to fund the reveal. */
const CAmount PQ_MIN_CARRIER_VALUE = COIN;

// "falcon512 or dilithium2"
std::string SchemeChoices()
{
    const std::vector<PQScheme>& all = PQAllSchemes();
    std::string out;
    for (size_t i = 0; i < all.size(); i++)
        out += (i ? " or " : "") + std::string(PQSchemeName(all[i]));
    return out;
}

PQScheme ParseScheme(const UniValue& v)
{
    const std::string s = v.get_str();
    PQScheme scheme;
    if (!PQSchemeFromName(s, scheme))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Unknown scheme '" + s + "'. Use " + SchemeChoices() + ".");
    return scheme;
}

void RequireCrypto(PQScheme scheme)
{
    if (!PQSchemeHasCrypto(scheme))
        throw JSONRPCError(RPC_INVALID_REQUEST,
            "Falcon-512 has no library in this node, so it cannot be generated, signed, or verified. "
            "Use decodepqcarrier to read a Falcon commitment and compare it yourself.");
}

Bytes Hex(const UniValue& v, const std::string& name)
{
    return ParseHexV(v, name);
}

Bytes Message32(const UniValue& v)
{
    Bytes b = ParseHexV(v, "message32hex");
    if (b.size() != 32)
        throw JSONRPCError(RPC_INVALID_PARAMETER, "message32hex must be 32 bytes (64 hex characters)");
    return b;
}

uint256 ToUint256(const Bytes& b)
{
    uint256 u;
    memcpy(u.begin(), &b[0], 32);
    return u;
}

CMutableTransaction DecodeTx(const UniValue& v)
{
    CMutableTransaction tx;
    if (!DecodeHexTx(tx, v.get_str(), true))
        throw JSONRPCError(RPC_DESERIALIZATION_ERROR, "TX decode failed");
    return tx;
}

// A payload that cannot be encoded gets a specific message rather than a part count of zero.
PQPayload ParsePayload(const UniValue& scheme, const UniValue& pub, const UniValue& sig)
{
    PQPayload p;
    p.scheme = ParseScheme(scheme);
    p.pubkey = Hex(pub, "pubkeyhex");
    p.sig = Hex(sig, "sighex");
    if (p.pubkey.size() != PQPubKeySize(p.scheme))
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("The public key must be %u bytes for %s", PQPubKeySize(p.scheme), PQSchemeName(p.scheme)));
    if (p.sig.empty() || p.pubkey.size() + p.sig.size() > PQ_CARRIER_FULL_LEN_MAX)
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("The signature must be between 1 and %u bytes", PQ_CARRIER_FULL_LEN_MAX - p.pubkey.size()));
    return p;
}

int ParseHashType(const std::string& s)
{
    static const struct {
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
        if (s == types[i].name)
            return types[i].type;
    }
    throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid hash type '" + s + "'");
}

} // namespace

UniValue generatepqkeypair(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size() != 1)
        throw runtime_error(
            "generatepqkeypair \"scheme\"\n"
            "\nGenerate a post-quantum key pair. This is a development tool: the node stores nothing.\n"
            "\nArguments:\n"
            "1. \"scheme\"   (string, required) \"dilithium2\" (FIPS 204 ML-DSA-44). \"falcon512\" is refused: the node has no Falcon library.\n"
            "\nResult:\n"
            "{\n"
            "  \"pubkey\": \"hex\",    (string) the public key\n"
            "  \"privkey\": \"hex\"    (string) the private key. Treat it as a secret.\n"
            "}\n"
            "\nExamples:\n"
            + HelpExampleCli("generatepqkeypair", "dilithium2"));

    PQScheme scheme = ParseScheme(request.params[0]);
    RequireCrypto(scheme);
    Bytes pub, priv;
    if (!PQGenerateKeyPair(scheme, pub, priv))
        throw JSONRPCError(RPC_INTERNAL_ERROR, "Key generation failed");
    UniValue result(UniValue::VOBJ);
    result.pushKV("pubkey", HexStr(pub));
    result.pushKV("privkey", HexStr(priv));
    return result;
}

UniValue getpqsighash(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size() < 3 || request.params.size() > 4)
        throw runtime_error(
            "getpqsighash \"txhex\" nin \"scriptcodehex\" ( \"hashtype\" )\n"
            "\nCompute the 32-byte message that Ed Tubbs's carriers sign: the legacy signature hash of the\n"
            "base transaction (TX_BASE), before the commitment and carrier outputs are added.\n"
            "\nArguments:\n"
            "1. \"txhex\"          (string, required) the base transaction\n"
            "2. nin              (numeric, required) the input index to hash for (Ed's code uses 0)\n"
            "3. \"scriptcodehex\"  (string, required) the script of the output that input spends (for P2PKH, the 25-byte script)\n"
            "4. \"hashtype\"       (string, optional, default=ALL) ALL, NONE, SINGLE, or one of those with |ANYONECANPAY\n"
            "\nResult:\n"
            "\"hex\"   (string) the 32-byte message in raw digest order (not reversed like a txid)\n"
            "\nExamples:\n"
            + HelpExampleCli("getpqsighash", "\"txhex\" 0 \"76a914...88ac\""));

    CMutableTransaction mtx = DecodeTx(request.params[0]);
    const int nin = request.params[1].get_int();
    if (nin < 0 || (size_t)nin >= mtx.vin.size())
        throw JSONRPCError(RPC_INVALID_PARAMETER, "nin: input index out of range");
    Bytes code = Hex(request.params[2], "scriptcodehex");
    const int hashType = request.params.size() > 3 ? ParseHashType(request.params[3].get_str()) : SIGHASH_ALL;
    if ((hashType & 0x1f) == SIGHASH_SINGLE && (size_t)nin >= mtx.vout.size())
        throw JSONRPCError(RPC_INVALID_PARAMETER, "SIGHASH_SINGLE needs an output with the same index as the input");

    uint256 hash = SignatureHash(CScript(code.begin(), code.end()), CTransaction(mtx), nin, hashType, 0, SIGVERSION_BASE);
    return HexStr(hash.begin(), hash.end());
}

UniValue signpq(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size() != 3)
        throw runtime_error(
            "signpq \"scheme\" \"privkeyhex\" \"message32hex\"\n"
            "\nSign a 32-byte message with a post-quantum private key (FIPS 204 pure signing, empty context).\n"
            "\nArguments:\n"
            "1. \"scheme\"        (string, required) \"dilithium2\". \"falcon512\" is refused: the node has no Falcon library.\n"
            "2. \"privkeyhex\"    (string, required) the private key\n"
            "3. \"message32hex\"  (string, required) the message, 32 bytes in raw digest order (see getpqsighash)\n"
            "\nResult:\n"
            "\"hex\"   (string) the signature\n"
            "\nExamples:\n"
            + HelpExampleCli("signpq", "dilithium2 \"privkeyhex\" \"message32hex\""));

    PQScheme scheme = ParseScheme(request.params[0]);
    RequireCrypto(scheme);
    Bytes priv = Hex(request.params[1], "privkeyhex");
    Bytes msg = Message32(request.params[2]);
    Bytes sig;
    if (!PQSign(scheme, priv, ToUint256(msg), sig))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Signing failed. Check the private key length.");
    return HexStr(sig);
}

UniValue verifypq(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size() < 4 || request.params.size() > 5)
        throw runtime_error(
            "verifypq \"scheme\" \"pubkeyhex\" \"message32hex\" \"sighex\" ( \"commitmenthex\" )\n"
            "\nVerify a post-quantum signature. With a commitment, also check that it equals\n"
            "SHA256(pubkey || signature).\n"
            "\nArguments:\n"
            "1. \"scheme\"         (string, required) \"dilithium2\". \"falcon512\" is refused: the node cannot verify Falcon,\n"
            "                    and a true here would read as a valid signature.\n"
            "2. \"pubkeyhex\"      (string, required) the public key\n"
            "3. \"message32hex\"   (string, required) the message, 32 bytes in raw digest order\n"
            "4. \"sighex\"         (string, required) the signature\n"
            "5. \"commitmenthex\"  (string, optional) the 32-byte commitment from the OP_RETURN, in raw digest order\n"
            "\nResult:\n"
            "true|false   (boolean) true only if the signature verifies and any given commitment matches\n"
            "\nExamples:\n"
            + HelpExampleCli("verifypq", "dilithium2 \"pubkeyhex\" \"message32hex\" \"sighex\""));

    PQScheme scheme = ParseScheme(request.params[0]);
    RequireCrypto(scheme);
    Bytes pub = Hex(request.params[1], "pubkeyhex");
    Bytes msg = Message32(request.params[2]);
    Bytes sig = Hex(request.params[3], "sighex");

    bool commitmentOk = true;
    if (request.params.size() > 4) {
        Bytes c = Hex(request.params[4], "commitmenthex");
        if (c.size() != 32)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "commitmenthex must be 32 bytes (64 hex characters)");
        commitmentOk = (ToUint256(c) == PQCommitment(pub, sig));
    }
    return commitmentOk && PQVerify(scheme, pub, ToUint256(msg), sig);
}

UniValue createpqcarrier(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size() != 5)
        throw runtime_error(
            "createpqcarrier \"txhex\" \"scheme\" \"pubkeyhex\" \"sighex\" carriervalue\n"
            "\nBuild TX_C from the base transaction: append the OP_RETURN commitment, then one P2SH carrier\n"
            "output per part. The carrier cost is taken out of the first output, because Ed's verifiers add it\n"
            "back to recover TX_BASE. Sign the result with signrawtransaction.\n"
            "\nArguments:\n"
            "1. \"txhex\"         (string, required) the base transaction that the PQ signature was made over\n"
            "2. \"scheme\"        (string, required) \"falcon512\" or \"dilithium2\"\n"
            "3. \"pubkeyhex\"     (string, required) the public key\n"
            "4. \"sighex\"        (string, required) the signature\n"
            "5. carriervalue    (numeric, required) value of each carrier output, at least 1\n"
            "\nResult:\n"
            "{\n"
            "  \"hex\": \"hex\",             (string) TX_C, unsigned\n"
            "  \"carrier_vouts\": [n,...],  (array) the carrier output indexes, in part order\n"
            "  \"commitment\": \"hex\"       (string) SHA256(pubkey || signature), in raw digest order\n"
            "}\n"
            "\nExamples:\n"
            + HelpExampleCli("createpqcarrier", "\"txhex\" dilithium2 \"pubkeyhex\" \"sighex\" 1"));

    CMutableTransaction tx = DecodeTx(request.params[0]);
    PQPayload payload = ParsePayload(request.params[1], request.params[2], request.params[3]);
    const CAmount value = AmountFromValue(request.params[4]);
    if (value < PQ_MIN_CARRIER_VALUE)
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("carriervalue must be at least %s", FormatMoney(PQ_MIN_CARRIER_VALUE)));
    if (tx.vout.empty())
        throw JSONRPCError(RPC_INVALID_PARAMETER, "The transaction has no outputs to take the carrier cost from");
    for (size_t i = 0; i < tx.vout.size(); i++) {
        if (tx.vout[i].scriptPubKey.IsUnspendable() && !tx.vout[i].scriptPubKey.empty() && tx.vout[i].scriptPubKey[0] == OP_RETURN)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "The transaction already has an OP_RETURN output, and only one is standard");
    }

    const size_t parts = PQCarrierPartCount(payload);
    // Divide instead of multiplying, because parts * value can pass the range of an int64.
    // value is at least PQ_MIN_CARRIER_VALUE here, so the divisor is never zero. The first test
    // also keeps the subtraction from underflowing for a decoded output with a huge negative value.
    if (tx.vout[0].nValue < nHardDustLimit || (CAmount)parts > (tx.vout[0].nValue - nHardDustLimit) / value)
        throw JSONRPCError(RPC_INVALID_PARAMETER,
            strprintf("The first output (%s) is too small to pay for %u carriers of %s and stay above dust",
                      FormatMoney(tx.vout[0].nValue), parts, FormatMoney(value)));
    tx.vout[0].nValue -= (CAmount)parts * value;

    const uint256 commitment = PQCommitment(payload.pubkey, payload.sig);
    tx.vout.push_back(CTxOut(0, PQCommitmentScript(payload.scheme, commitment)));
    UniValue vouts(UniValue::VARR);
    for (size_t i = 0; i < parts; i++) {
        vouts.push_back((int)tx.vout.size());
        tx.vout.push_back(CTxOut(value, PQCarrierOutputScript()));
    }

    UniValue result(UniValue::VOBJ);
    result.pushKV("hex", EncodeHexTx(CTransaction(tx)));
    result.pushKV("carrier_vouts", vouts);
    result.pushKV("commitment", HexStr(commitment.begin(), commitment.end()));
    return result;
}

UniValue createpqreveal(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size() < 6 || request.params.size() > 7)
        throw runtime_error(
            "createpqreveal \"txid\" [vouts] \"scheme\" \"pubkeyhex\" \"sighex\" \"address\" ( feeperkb )\n"
            "\nBuild TX_R: spend the carrier outputs of TX_C and reveal the public key and signature in the\n"
            "scriptSigs. No signature is needed, because the carrier script is the whole spend. The carrier\n"
            "outputs are read from the UTXO set or the mempool. Part i is revealed through vouts[i].\n"
            "\nArguments:\n"
            "1. \"txid\"        (string, required) the TX_C transaction id\n"
            "2. [vouts]       (array, required) the carrier output indexes, one per part (see createpqcarrier)\n"
            "3. \"scheme\"      (string, required) \"falcon512\" or \"dilithium2\"\n"
            "4. \"pubkeyhex\"   (string, required) the public key\n"
            "5. \"sighex\"      (string, required) the signature\n"
            "6. \"address\"     (string, required) where the carrier value, less the fee, is paid\n"
            "7. feeperkb      (numeric, optional) fee rate in WHT per kB. Default: the default miner rate (-blockmintxfee).\n"
            "                 A reveal that pays only the lower relay rate relays but is not mined by default miners.\n"
            "\nResult:\n"
            "\"hex\"   (string) TX_R, ready to send\n"
            "\nExamples:\n"
            + HelpExampleCli("createpqreveal", "\"txid\" \"[3,4,5]\" dilithium2 \"pubkeyhex\" \"sighex\" \"address\""));

    RPCTypeCheckArgument(request.params[1], UniValue::VARR);
    const uint256 txid = ParseHashV(request.params[0], "txid");
    const UniValue& voutsIn = request.params[1].get_array();
    PQPayload payload = ParsePayload(request.params[2], request.params[3], request.params[4]);
    CBitcoinAddress address(request.params[5].get_str());
    if (!address.IsValid())
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid Whippet address: " + request.params[5].get_str());
    const CFeeRate feeRate = request.params.size() > 6 ? CFeeRate(AmountFromValue(request.params[6])) : CFeeRate(DEFAULT_BLOCK_MIN_TX_FEE);

    const size_t parts = PQCarrierPartCount(payload);
    if (voutsIn.size() != parts)
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("This payload needs %u carrier outputs, but %u were given", parts, voutsIn.size()));
    std::vector<uint32_t> vouts;
    std::set<uint32_t> seen;
    for (size_t i = 0; i < voutsIn.size(); i++) {
        const int n = voutsIn[i].get_int();
        if (n < 0)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "vout must not be negative");
        if (!seen.insert((uint32_t)n).second)
            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("duplicate vout %d", n));
        vouts.push_back((uint32_t)n);
    }

    CMutableTransaction tx;
    CAmount total = 0;
    {
        LOCK2(cs_main, mempool.cs);
        CCoinsViewMemPool viewMemPool(pcoinsTip, mempool);
        CCoinsViewCache view(&viewMemPool);
        const CCoins* coins = view.AccessCoins(txid);
        if (!coins)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Transaction " + txid.GetHex() + " not found in the UTXO set or the mempool");
        for (size_t i = 0; i < vouts.size(); i++) {
            const uint32_t n = vouts[i];
            if (!coins->IsAvailable(n))
                throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Output %u not found or already spent", n));
            if (mempool.mapNextTx.count(COutPoint(txid, n)))
                throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Output %u is already spent by a transaction in the mempool", n));
            if (coins->vout[n].scriptPubKey != PQCarrierOutputScript())
                throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Output %u is not a PQ carrier output", n));
            total += coins->vout[n].nValue;
        }
    }

    std::vector<CScript> sigs = PQCarrierScriptSigs(payload);
    tx.vin.resize(sigs.size());
    for (size_t i = 0; i < sigs.size(); i++) {
        tx.vin[i].prevout = COutPoint(txid, vouts[i]);
        tx.vin[i].scriptSig = sigs[i];
    }
    tx.vout.push_back(CTxOut(total, GetScriptForDestination(address.Get())));

    // The scriptSigs are the whole spend, so the size is known before the fee comes off the output.
    const CAmount fee = feeRate.GetFee(::GetSerializeSize(CTransaction(tx), SER_NETWORK, PROTOCOL_VERSION));
    if (fee >= total || total - fee < nHardDustLimit)
        throw JSONRPCError(RPC_INVALID_PARAMETER,
            strprintf("The reveal fee of %s would leave the output below dust (the carriers hold %s)", FormatMoney(fee), FormatMoney(total)));
    tx.vout[0].nValue = total - fee;
    return EncodeHexTx(CTransaction(tx));
}

UniValue decodepqcarrier(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size() != 1)
        throw runtime_error(
            "decodepqcarrier \"txrhex\"\n"
            "\nRead the public key and signature out of a reveal transaction (TX_R). Inputs that are not\n"
            "carrier parts are ignored. The parts are checked strictly, and nothing is verified: use\n"
            "verifypq for that.\n"
            "\nArguments:\n"
            "1. \"txrhex\"   (string, required) the reveal transaction\n"
            "\nResult:\n"
            "{\n"
            "  \"scheme\": \"falcon512|dilithium2\",\n"
            "  \"pubkey\": \"hex\",\n"
            "  \"sig\": \"hex\",\n"
            "  \"commitment\": \"hex\",   (string) SHA256(pubkey || signature), in raw digest order\n"
            "  \"parts\": n             (numeric) the number of carrier inputs\n"
            "}\n"
            "\nExamples:\n"
            + HelpExampleCli("decodepqcarrier", "\"txrhex\""));

    CMutableTransaction tx = DecodeTx(request.params[0]);
    std::vector<CScript> sigs;
    for (size_t i = 0; i < tx.vin.size(); i++) {
        if (PQLooksLikeCarrierScriptSig(tx.vin[i].scriptSig))
            sigs.push_back(tx.vin[i].scriptSig);
    }
    if (sigs.empty())
        throw JSONRPCError(RPC_INVALID_PARAMETER, "No carrier inputs found in this transaction");

    PQPayload payload;
    std::string error;
    if (!PQParseCarrier(sigs, payload, error))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Malformed carrier: " + error);

    const uint256 commitment = PQCommitment(payload.pubkey, payload.sig);
    UniValue result(UniValue::VOBJ);
    result.pushKV("scheme", PQSchemeName(payload.scheme));
    result.pushKV("pubkey", HexStr(payload.pubkey));
    result.pushKV("sig", HexStr(payload.sig));
    result.pushKV("commitment", HexStr(commitment.begin(), commitment.end()));
    result.pushKV("parts", (int)sigs.size());
    return result;
}

static const CRPCCommand commands[] =
{ //  category   name                 actor (function)     okSafeMode
  //  ---------  -------------------  -------------------  ----------
    { "pq",      "generatepqkeypair", &generatepqkeypair,  true,  {"scheme"} },
    { "pq",      "getpqsighash",      &getpqsighash,       true,  {"txhex", "nin", "scriptcodehex", "hashtype"} },
    { "pq",      "signpq",            &signpq,             true,  {"scheme", "privkeyhex", "message32hex"} },
    { "pq",      "verifypq",          &verifypq,           true,  {"scheme", "pubkeyhex", "message32hex", "sighex", "commitmenthex"} },
    { "pq",      "createpqcarrier",   &createpqcarrier,    true,  {"txhex", "scheme", "pubkeyhex", "sighex", "carriervalue"} },
    { "pq",      "createpqreveal",    &createpqreveal,     true,  {"txid", "vouts", "scheme", "pubkeyhex", "sighex", "address", "feeperkb"} },
    { "pq",      "decodepqcarrier",   &decodepqcarrier,    true,  {"txrhex"} },
};

void RegisterPQRPCCommands(CRPCTable& t)
{
    for (unsigned int vcidx = 0; vcidx < ARRAYLEN(commands); vcidx++)
        t.appendCommand(commands[vcidx].name, &commands[vcidx]);
}
