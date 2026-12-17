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

// The ML-DSA context for the carrier version an RPC was asked about. The default is 2, the version this node builds.
Bytes ContextForVersion(const UniValue& version)
{
    Bytes ctx;
    const int v = version.isNull() ? 2 : version.get_int();
    if (v < 0 || !PQContextForCarrierVersion((unsigned)v, ctx))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "carrierversion must be 1 or 2");
    return ctx;
}

int ParseHashType(const std::string& s)
{
    int type;
    if (!ParseSighashName(s, type))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid hash type '" + s + "'");
    return type;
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
    if (request.fHelp || request.params.size() < 3 || request.params.size() > 4)
        throw runtime_error(
            "signpq \"scheme\" \"privkeyhex\" \"message32hex\" ( carrierversion )\n"
            "\nSign a 32-byte message with a post-quantum private key (FIPS 204 pure signing). The context string\n"
            "follows the carrier version: empty for version 1, \"dogecoin-pqc-commitment-v1\" for version 2.\n"
            "\nArguments:\n"
            "1. \"scheme\"          (string, required) \"dilithium2\". \"falcon512\" is refused: the node has no Falcon library.\n"
            "2. \"privkeyhex\"      (string, required) the private key\n"
            "3. \"message32hex\"    (string, required) the message, 32 bytes in raw digest order (see getpqsighash)\n"
            "4. carrierversion      (numeric, optional, default=2) 1 or 2. The carriers this node builds are version 2.\n"
            "\nResult:\n"
            "\"hex\"   (string) the signature\n"
            "\nExamples:\n"
            + HelpExampleCli("signpq", "dilithium2 \"privkeyhex\" \"message32hex\""));

    const Bytes ctx = ContextForVersion(request.params.size() > 3 ? request.params[3] : NullUniValue);

    PQScheme scheme = ParseScheme(request.params[0]);
    RequireCrypto(scheme);
    Bytes priv = Hex(request.params[1], "privkeyhex");
    Bytes msg = Message32(request.params[2]);
    Bytes sig;
    if (!PQSign(scheme, priv, msg, ctx, sig))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Signing failed. Check the private key length.");
    return HexStr(sig);
}

UniValue verifypq(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size() < 4 || request.params.size() > 6)
        throw runtime_error(
            "verifypq \"scheme\" \"pubkeyhex\" \"message32hex\" \"sighex\" ( \"commitmenthex\" carrierversion )\n"
            "\nVerify a post-quantum signature under the context of a carrier version. With a commitment, also check\n"
            "that it equals SHA256(pubkey || signature).\n"
            "\nArguments:\n"
            "1. \"scheme\"         (string, required) \"dilithium2\". \"falcon512\" is refused: the node cannot verify Falcon,\n"
            "                    and a true here would read as a valid signature.\n"
            "2. \"pubkeyhex\"      (string, required) the public key\n"
            "3. \"message32hex\"   (string, required) the message, 32 bytes in raw digest order\n"
            "4. \"sighex\"         (string, required) the signature\n"
            "5. \"commitmenthex\"  (string, optional) the 32-byte commitment from the OP_RETURN, in raw digest order\n"
            "6. carrierversion   (numeric, optional, default=2) the version in the reveal's header: decodepqcarrier reports it.\n"
            "                  A version 1 reveal needs 1 here, or a valid signature reads as false.\n"
            "\nResult:\n"
            "true|false   (boolean) true only if the signature verifies and any given commitment matches\n"
            "\nExamples:\n"
            + HelpExampleCli("verifypq", "dilithium2 \"pubkeyhex\" \"message32hex\" \"sighex\""));

    PQScheme scheme = ParseScheme(request.params[0]);
    RequireCrypto(scheme);
    Bytes pub = Hex(request.params[1], "pubkeyhex");
    Bytes msg = Message32(request.params[2]);
    Bytes sig = Hex(request.params[3], "sighex");

    const Bytes ctx = ContextForVersion(request.params.size() > 5 ? request.params[5] : NullUniValue);

    bool commitmentOk = true;
    if (request.params.size() > 4 && !request.params[4].isNull()) {
        Bytes c = Hex(request.params[4], "commitmenthex");
        if (c.size() != 32)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "commitmenthex must be 32 bytes (64 hex characters)");
        commitmentOk = (ToUint256(c) == PQCommitment(pub, sig));
    }
    return commitmentOk && PQVerify(scheme, pub, msg, ctx, sig);
}

// The compressed key that will sign input 0 of TX_C, and has to sign every reveal input. It goes into each
// carrier's redeem script, so a wrong key makes carriers that nobody can spend.
Bytes ParseSenderKey(const UniValue& v)
{
    Bytes key = Hex(v, "senderpubkeyhex");
    if (!PQValidSenderKey(key))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "senderpubkeyhex must be a valid 33-byte compressed public key (the key that signs input 0 of TX_C)");
    return key;
}

UniValue createpqcarrier(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size() != 6)
        throw runtime_error(
            "createpqcarrier \"txhex\" \"scheme\" \"pubkeyhex\" \"sighex\" carriervalue \"senderpubkeyhex\"\n"
            "\nBuild TX_C from the base transaction: append the OP_RETURN commitment, then one P2SH carrier\n"
            "output per part. The carrier cost is taken out of the first output, because Ed's verifiers add it\n"
            "back to recover TX_BASE (restore_index 0). Each carrier pays to a redeem script that holds the sender's\n"
            "key, so only the sender can reveal it. Sign the result with signrawtransaction.\n"
            "\nInput 0 must be a spend of the sender's P2PKH output with a compressed key and SIGHASH_ALL (Ed's rule).\n"
            "If the output that input 0 spends is known to this node, the key is checked against it here. If not,\n"
            "the check happens when the reveal is built.\n"
            "For dilithium2, when that output is known, the signature is also checked against the message that this\n"
            "transaction gives (version 2 context). A signature made over another base is refused.\n"
            "\nArguments:\n"
            "1. \"txhex\"            (string, required) the base transaction that the PQ signature was made over\n"
            "2. \"scheme\"           (string, required) \"falcon512\" or \"dilithium2\"\n"
            "3. \"pubkeyhex\"        (string, required) the public key\n"
            "4. \"sighex\"           (string, required) the signature\n"
            "5. carriervalue         (numeric, required) value of each carrier output, at least 1\n"
            "6. \"senderpubkeyhex\"  (string, required) the compressed public key that signs input 0 of TX_C\n"
            "\nResult:\n"
            "{\n"
            "  \"hex\": \"hex\",             (string) TX_C, unsigned\n"
            "  \"carrier_vouts\": [n,...],  (array) the carrier output indexes, in part order\n"
            "  \"commitment\": \"hex\"       (string) SHA256(pubkey || signature), in raw digest order\n"
            "}\n"
            "\nExamples:\n"
            + HelpExampleCli("createpqcarrier", "\"txhex\" dilithium2 \"pubkeyhex\" \"sighex\" 1 \"senderpubkeyhex\""));

    CMutableTransaction tx = DecodeTx(request.params[0]);
    PQPayload payload = ParsePayload(request.params[1], request.params[2], request.params[3]);
    const CAmount value = AmountFromValue(request.params[4]);
    const Bytes sender = ParseSenderKey(request.params[5]);
    if (value < PQ_MIN_CARRIER_VALUE)
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("carriervalue must be at least %s", FormatMoney(PQ_MIN_CARRIER_VALUE)));
    if (tx.vin.empty())
        throw JSONRPCError(RPC_INVALID_PARAMETER, "The transaction has no inputs, so nothing can sign it");
    if (tx.vout.empty())
        throw JSONRPCError(RPC_INVALID_PARAMETER, "The transaction has no outputs to take the carrier cost from");
    for (size_t i = 0; i < tx.vout.size(); i++) {
        if (tx.vout[i].scriptPubKey.IsUnspendable() && !tx.vout[i].scriptPubKey.empty() && tx.vout[i].scriptPubKey[0] == OP_RETURN)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "The transaction already has an OP_RETURN output, and only one is standard");
    }

    // If input 0's previous output is known, the key has to be the one it pays to. The PQ signature has to verify
    // over this transaction too, or the carriers would lock coins behind a reveal that can never verify.
    {
        LOCK2(cs_main, mempool.cs);
        CCoinsViewMemPool viewMemPool(pcoinsTip, mempool);
        CCoinsViewCache view(&viewMemPool);
        const CCoins* coins = view.AccessCoins(tx.vin[0].prevout.hash);
        if (coins && coins->IsAvailable(tx.vin[0].prevout.n)) {
            const CScript& previous = coins->vout[tx.vin[0].prevout.n].scriptPubKey;
            if (previous != GetScriptForDestination(CPubKey(sender).GetID()))
                throw JSONRPCError(RPC_INVALID_PARAMETER, "senderpubkeyhex is not the key that input 0 of this transaction spends (its output does not pay to that key's P2PKH script)");
            if (PQSchemeHasCrypto(payload.scheme)) {
                const uint256 msg = SignatureHash(previous, CTransaction(tx), 0, SIGHASH_ALL, 0, SIGVERSION_BASE);
                Bytes ctx;
                if (!PQContextForCarrierVersion(2, ctx) ||
                    !PQVerify(payload.scheme, payload.pubkey, Bytes(msg.begin(), msg.end()), ctx, payload.sig))
                    throw JSONRPCError(RPC_INVALID_PARAMETER, "The post-quantum signature does not verify over this transaction");
            }
        }
    }

    const size_t parts = PQCarrierPartCountV2(payload.pubkey.size() + payload.sig.size());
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
        CScript redeem;
        if (!PQCarrierPartRedeemScriptV2(payload.scheme, payload.pubkey, payload.sig, i, 0, sender, redeem))
            throw JSONRPCError(RPC_INTERNAL_ERROR, "Could not build the carrier redeem script");
        vouts.push_back((int)tx.vout.size());
        tx.vout.push_back(CTxOut(value, GetScriptForDestination(CScriptID(redeem))));
    }

    UniValue result(UniValue::VOBJ);
    result.pushKV("hex", EncodeHexTx(CTransaction(tx)));
    result.pushKV("carrier_vouts", vouts);
    result.pushKV("commitment", HexStr(commitment.begin(), commitment.end()));
    return result;
}

UniValue createpqreveal(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size() < 7 || request.params.size() > 8)
        throw runtime_error(
            "createpqreveal \"txid\" [vouts] \"scheme\" \"pubkeyhex\" \"sighex\" \"address\" \"senderpubkeyhex\" ( feeperkb )\n"
            "\nBuild TX_R unsigned: it spends the carrier outputs of TX_C and reveals the public key and signature\n"
            "in the scriptSigs. Each carrier is a version 2 part, so the sender has to sign every input. Give the\n"
            "result to signpqreveal (a wallet that holds the sender's key) or sign the hashes yourself and give the\n"
            "signatures to finishpqreveal. The carrier outputs are read from the UTXO set or the mempool. Part i is\n"
            "revealed through vouts[i].\n"
            "\nArguments:\n"
            "1. \"txid\"             (string, required) the TX_C transaction id\n"
            "2. [vouts]              (array, required) the carrier output indexes, one per part (see createpqcarrier)\n"
            "3. \"scheme\"           (string, required) \"falcon512\" or \"dilithium2\"\n"
            "4. \"pubkeyhex\"        (string, required) the public key\n"
            "5. \"sighex\"           (string, required) the signature\n"
            "6. \"address\"          (string, required) where the carrier value, less the fee, is paid\n"
            "7. \"senderpubkeyhex\"  (string, required) the key given to createpqcarrier\n"
            "8. feeperkb             (numeric, optional) fee rate in WHT per kB. Default: the built-in default of -blockmintxfee, not the value this node was started with.\n"
            "                        A reveal that pays only the lower relay rate relays but is not mined by default miners.\n"
            "                        The fee assumes a 73-byte signature per input, the longest there is, so the final fee\n"
            "                        is a little over the rate.\n"
            "\nResult:\n"
            "{\n"
            "  \"hex\": \"hex\",                (string) TX_R without the signatures: six pushes per input\n"
            "  \"sighashes\": [\"hex\",...],   (array) for each input, the 32 bytes the sender signs (raw digest order)\n"
            "  \"redeemscripts\": [\"hex\",...] (array) for each input, the script code the hash is made under\n"
            "}\n"
            "\nExamples:\n"
            + HelpExampleCli("createpqreveal", "\"txid\" \"[3,4,5]\" dilithium2 \"pubkeyhex\" \"sighex\" \"address\" \"senderpubkeyhex\""));

    RPCTypeCheckArgument(request.params[1], UniValue::VARR);
    const uint256 txid = ParseHashV(request.params[0], "txid");
    const UniValue& voutsIn = request.params[1].get_array();
    PQPayload payload = ParsePayload(request.params[2], request.params[3], request.params[4]);
    CBitcoinAddress address(request.params[5].get_str());
    if (!address.IsValid())
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid Whippet address: " + request.params[5].get_str());
    const Bytes sender = ParseSenderKey(request.params[6]);
    const CFeeRate feeRate = request.params.size() > 7 ? CFeeRate(AmountFromValue(request.params[7])) : CFeeRate(DEFAULT_BLOCK_MIN_TX_FEE);

    const size_t parts = PQCarrierPartCountV2(payload.pubkey.size() + payload.sig.size());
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

    // The carrier output for part i is fixed by the payload, the part index, and the sender's key.
    std::vector<CScript> unsignedSigs(parts), dummySigs(parts);
    for (size_t i = 0; i < parts; i++) {
        if (!PQCarrierPartUnsignedScriptSigV2(payload.scheme, payload.pubkey, payload.sig, i, 0, sender, unsignedSigs[i]) ||
            !PQCarrierPartScriptSigV2(payload.scheme, payload.pubkey, payload.sig, i, 0, sender, PQDummySenderSigV2(), dummySigs[i]))
            throw JSONRPCError(RPC_INTERNAL_ERROR, "Could not build the reveal part");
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
            PQCarrierPartV2 part;
            std::string error;
            if (!PQParseCarrierPartV2(dummySigs[i], part, error) || coins->vout[n].scriptPubKey != GetScriptForDestination(CScriptID(part.redeem)))
                throw JSONRPCError(RPC_INVALID_PARAMETER,
                    strprintf("Output %u is not the PQ carrier output for part %u of this payload and sender key", n, i));
            total += coins->vout[n].nValue;
        }
    }

    tx.vin.resize(parts);
    for (size_t i = 0; i < parts; i++)
        tx.vin[i].prevout = COutPoint(txid, vouts[i]);
    tx.vout.push_back(CTxOut(total, GetScriptForDestination(address.Get())));

    // The size is known before the fee comes off the output: price it with the longest signature.
    CMutableTransaction sized(tx);
    for (size_t i = 0; i < parts; i++)
        sized.vin[i].scriptSig = dummySigs[i];
    const CAmount fee = feeRate.GetFee(::GetSerializeSize(CTransaction(sized), SER_NETWORK, PROTOCOL_VERSION));
    if (fee >= total || total - fee < nHardDustLimit)
        throw JSONRPCError(RPC_INVALID_PARAMETER,
            strprintf("The reveal fee of %s would leave the output below dust (the carriers hold %s)", FormatMoney(fee), FormatMoney(total)));
    tx.vout[0].nValue = total - fee;
    for (size_t i = 0; i < parts; i++)
        tx.vin[i].scriptSig = unsignedSigs[i];

    std::vector<PQRevealInputV2> inputs;
    std::string error;
    if (!PQRevealInputsV2(CTransaction(tx), inputs, error))
        throw JSONRPCError(RPC_INTERNAL_ERROR, "Could not prepare the reveal for signing: " + error);
    UniValue hashes(UniValue::VARR), redeems(UniValue::VARR);
    for (size_t i = 0; i < inputs.size(); i++) {
        hashes.push_back(HexStr(inputs[i].sighash.begin(), inputs[i].sighash.end()));
        redeems.push_back(HexStr(inputs[i].redeem.begin(), inputs[i].redeem.end()));
    }
    UniValue result(UniValue::VOBJ);
    result.pushKV("hex", EncodeHexTx(CTransaction(tx)));
    result.pushKV("sighashes", hashes);
    result.pushKV("redeemscripts", redeems);
    return result;
}

UniValue finishpqreveal(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size() != 2)
        throw runtime_error(
            "finishpqreveal \"txhex\" [\"sig\",...]\n"
            "\nPut the sender's signatures into the unsigned TX_R from createpqreveal. Each signature is DER, for the\n"
            "hash at the same position in sighashes, made by the sender key in that input's redeem script. A missing\n"
            "SIGHASH_ALL byte is added. Every signature is checked against its hash, and must be low-S, or the reveal\n"
            "would not relay. Nothing is sent.\n"
            "\nArguments:\n"
            "1. \"txhex\"   (string, required) the unsigned TX_R\n"
            "2. [\"sig\"]   (array, required) one DER signature in hex per input, in input order\n"
            "\nResult:\n"
            "\"hex\"   (string) TX_R, ready to send\n"
            "\nExamples:\n"
            + HelpExampleCli("finishpqreveal", "\"txhex\" \"[\\\"3045...\\\"]\""));

    RPCTypeCheckArgument(request.params[1], UniValue::VARR);
    CMutableTransaction tx = DecodeTx(request.params[0]);
    const UniValue& sigsIn = request.params[1].get_array();
    std::vector<Bytes> sigs;
    for (size_t i = 0; i < sigsIn.size(); i++)
        sigs.push_back(ParseHexV(sigsIn[i], "sig"));
    std::string error;
    if (!PQFinishRevealV2(tx, sigs, error))
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Cannot finish the reveal: " + error);
    return EncodeHexTx(CTransaction(tx));
}

UniValue decodepqcarrier(const JSONRPCRequest& request)
{
    if (request.fHelp || request.params.size() != 1)
        throw runtime_error(
            "decodepqcarrier \"txrhex\"\n"
            "\nRead the public key and signature out of a reveal transaction (TX_R), version 1 or 2. Inputs that are\n"
            "not carrier parts are ignored. The parts are checked strictly, and nothing is verified: use verifypq\n"
            "for that, with the version reported here.\n"
            "\nArguments:\n"
            "1. \"txrhex\"   (string, required) the reveal transaction\n"
            "\nResult:\n"
            "{\n"
            "  \"version\": n,          (numeric) the carrier header version, 1 or 2\n"
            "  \"scheme\": \"falcon512|dilithium2\",\n"
            "  \"pubkey\": \"hex\",\n"
            "  \"sig\": \"hex\",\n"
            "  \"commitment\": \"hex\",   (string) SHA256(pubkey || signature), in raw digest order\n"
            "  \"parts\": n,            (numeric) the number of carrier inputs\n"
            "  \"sender_pubkey\": \"hex\",  (string, version 2) the key in the redeem scripts, from part 0\n"
            "  \"restore_index\": n     (numeric, version 2) the TX_BASE output that got the carrier value back\n"
            "}\n"
            "\nExamples:\n"
            + HelpExampleCli("decodepqcarrier", "\"txrhex\""));

    CMutableTransaction tx = DecodeTx(request.params[0]);
    std::vector<CScript> sigs;
    unsigned version = 0;
    for (size_t i = 0; i < tx.vin.size(); i++) {
        if (!PQLooksLikeCarrierScriptSig(tx.vin[i].scriptSig))
            continue;
        const unsigned v = PQCarrierScriptSigVersion(tx.vin[i].scriptSig);
        if (v == 0)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Malformed carrier: an input has a carrier tag and no valid header version (1 or 2)");
        if (version != 0 && v != version)
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Malformed carrier: the parts do not all have the same header version");
        version = v;
        sigs.push_back(tx.vin[i].scriptSig);
    }
    if (sigs.empty())
        throw JSONRPCError(RPC_INVALID_PARAMETER, "No carrier inputs found in this transaction");

    PQPayload payload;
    PQCarrierHeader header;
    std::string error;
    Bytes senderKey;
    if (version == 1) {
        if (!PQParseCarrier(sigs, payload, error))
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Malformed carrier: " + error);
    } else {
        if (!PQParseCarrierV2(sigs, payload, header, error))
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Malformed carrier: " + error);
        PQCarrierPartV2 first;
        if (!PQParseCarrierPartV2(sigs[0], first, error))
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Malformed carrier: " + error);
        senderKey = first.senderPubKey;
    }

    const uint256 commitment = PQCommitment(payload.pubkey, payload.sig);
    UniValue result(UniValue::VOBJ);
    result.pushKV("version", (int)version);
    result.pushKV("scheme", PQSchemeName(payload.scheme));
    result.pushKV("pubkey", HexStr(payload.pubkey));
    result.pushKV("sig", HexStr(payload.sig));
    result.pushKV("commitment", HexStr(commitment.begin(), commitment.end()));
    result.pushKV("parts", (int)sigs.size());
    if (version == 2) {
        result.pushKV("sender_pubkey", HexStr(senderKey));
        result.pushKV("restore_index", (int)header.restore_index);
    }
    return result;
}

static const CRPCCommand commands[] =
{ //  category   name                 actor (function)     okSafeMode
  //  ---------  -------------------  -------------------  ----------
    { "pq",      "generatepqkeypair", &generatepqkeypair,  true,  {"scheme"} },
    { "pq",      "getpqsighash",      &getpqsighash,       true,  {"txhex", "nin", "scriptcodehex", "hashtype"} },
    { "pq",      "signpq",            &signpq,             true,  {"scheme", "privkeyhex", "message32hex", "carrierversion"} },
    { "pq",      "verifypq",          &verifypq,           true,  {"scheme", "pubkeyhex", "message32hex", "sighex", "commitmenthex", "carrierversion"} },
    { "pq",      "createpqcarrier",   &createpqcarrier,    true,  {"txhex", "scheme", "pubkeyhex", "sighex", "carriervalue", "senderpubkeyhex"} },
    { "pq",      "createpqreveal",    &createpqreveal,     true,  {"txid", "vouts", "scheme", "pubkeyhex", "sighex", "address", "senderpubkeyhex", "feeperkb"} },
    { "pq",      "finishpqreveal",    &finishpqreveal,     true,  {"txhex", "sigs"} },
    { "pq",      "decodepqcarrier",   &decodepqcarrier,    true,  {"txrhex"} },
};

void RegisterPQRPCCommands(CRPCTable& t)
{
    for (unsigned int vcidx = 0; vcidx < ARRAYLEN(commands); vcidx++)
        t.appendCommand(commands[vcidx].name, &commands[vcidx]);
}
