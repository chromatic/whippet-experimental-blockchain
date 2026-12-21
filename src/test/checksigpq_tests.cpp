// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "crypto/falcon.h"
#include "chainparams.h"
#include "consensus/validation.h"
#include "crypto/mldsa.h"
#include "crypto/sha256.h"
#include "crypto/shrincs.h"
#include "crypto/sphincs.h"
#include "data/shrincs_spend.json.h"
#include "consensus/consensus.h"
#include "key.h"
#include "policy/policy.h"
#include "primitives/transaction.h"
#include "script/interpreter.h"
#include "script/script.h"
#include "script/script_error.h"
#include "script/sigcache.h"
#include "script/standard.h"
#include "test/test_bitcoin.h"
#include "txmempool.h"
#include "util.h"
#include "utilstrencodings.h"
#include "validation.h"

#include <univalue.h>

#include <limits>
#include <vector>

#include <boost/test/unit_test.hpp>

typedef std::vector<unsigned char> valtype;

extern UniValue read_json(const std::string& jsondata);

namespace {

const unsigned int PQ_FLAGS = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_CHECKSIGPQ | SCRIPT_VERIFY_CHECKSIGPQ_FALCON;
const CAmount AMOUNT = 0;

struct PQSpend {
    CFalcon512KeyPair key;
    CScript redeemScript;
    CScript scriptPubKey;
    CMutableTransaction tx;
    CAmount amount = AMOUNT; // of the output tx spends
    std::vector<CTxOut> others; // what inputs after the first spend
    valtype sig; // padded signature and hash type

    PQSpend()
    {
        BOOST_REQUIRE(key.Generate());
        redeemScript = Redeem(PQ_ALG_FALCON512, key.GetPubKey());
        scriptPubKey = GetScriptForDestination(CScriptID(redeemScript));

        tx.nVersion = 1;
        tx.vin.resize(1);
        tx.vin[0].prevout = COutPoint(uint256S("01"), 0);
        tx.vout.resize(1);
        tx.vout[0].nValue = 1 * COIN;
        tx.vout[0].scriptPubKey = CScript() << OP_1;

        sig = Sign();
    }

    static CScript Redeem(unsigned char alg, const valtype& pubkey)
    {
        valtype commit(33);
        commit[0] = alg;
        CSHA256().Write(pubkey.data(), pubkey.size()).Finalize(&commit[1]);
        return CScript() << commit << OP_CHECKSIGPQVERIFY
                         << OP_2DROP << OP_2DROP << OP_DROP << OP_1;
    }

    // the outputs tx spends: the one locked to the key, then the others
    std::vector<CTxOut> SpentOutputs() const
    {
        std::vector<CTxOut> spent(1, CTxOut(amount, scriptPubKey));
        spent.insert(spent.end(), others.begin(), others.end());
        return spent;
    }

    // the post-quantum digest of input 0 for a script code
    uint256 Hash(const CScript& scriptCode, int nHashType = SIGHASH_ALL) const
    {
        const CTransaction ctx(tx);
        PrecomputedTransactionData txdata(ctx);
        txdata.InitPQ(ctx, SpentOutputs());
        uint256 hash;
        BOOST_REQUIRE(PQSignatureHash(hash, scriptCode, ctx, 0, nHashType, txdata));
        return hash;
    }

    valtype Sign(int nHashType = SIGHASH_ALL) const
    {
        uint256 hash = Hash(redeemScript, nHashType);
        const valtype msg = PQFalconMessage(hash);
        valtype s;
        do {
            BOOST_REQUIRE(key.Sign(msg.data(), msg.size(), s));
        } while (s.size() > PQ_FALCON512_SIG_SIZE);
        s.resize(PQ_FALCON512_SIG_SIZE, 0);
        s.push_back((unsigned char)nHashType);
        return s;
    }

    static CScript ScriptSig(const valtype& s, const valtype& pubkey, const CScript& redeem, size_t split = MAX_SCRIPT_ELEMENT_SIZE)
    {
        return CScript() << valtype(s.begin(), s.begin() + split)
                         << valtype(s.begin() + split, s.end())
                         << valtype(pubkey.begin(), pubkey.begin() + MAX_SCRIPT_ELEMENT_SIZE)
                         << valtype(pubkey.begin() + MAX_SCRIPT_ELEMENT_SIZE, pubkey.end())
                         << valtype(redeem.begin(), redeem.end());
    }

    ScriptError Run(const CScript& scriptSig, unsigned int flags = PQ_FLAGS) const
    {
        ScriptError err = SCRIPT_ERR_UNKNOWN_ERROR;
        const CTransaction ctx(tx);
        PrecomputedTransactionData txdata(ctx);
        txdata.InitPQ(ctx, SpentOutputs());
        bool ok = VerifyScript(scriptSig, scriptPubKey, NULL, flags,
                               TransactionSignatureChecker(&ctx, 0, amount, txdata), &err);
        BOOST_CHECK_EQUAL(ok, err == SCRIPT_ERR_OK);
        return err;
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(checksigpq_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(valid_spend)
{
    PQSpend s;
    BOOST_CHECK_EQUAL(s.Run(PQSpend::ScriptSig(s.sig, s.key.GetPubKey(), s.redeemScript)), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(signature_commits_to_the_amount)
{
    PQSpend s;
    CScript scriptSig = PQSpend::ScriptSig(s.sig, s.key.GetPubKey(), s.redeemScript);
    BOOST_CHECK_EQUAL(s.Run(scriptSig), SCRIPT_ERR_OK);

    // the same signature on the same transaction, spending an output of another amount
    s.amount += 1;
    BOOST_CHECK_EQUAL(s.Run(scriptSig), SCRIPT_ERR_PQ_SIG);
}

// The digest commits to every output the transaction spends, not only the one being signed for,
// so a signer cannot be told the wrong amount for another input. BIP143's does not.
BOOST_AUTO_TEST_CASE(signature_commits_to_every_spent_output)
{
    PQSpend s;
    s.tx.vin.push_back(CTxIn(COutPoint(uint256S("02"), 0)));
    s.others.push_back(CTxOut(5 * COIN, CScript() << OP_TRUE));
    s.sig = s.Sign();
    CScript scriptSig = PQSpend::ScriptSig(s.sig, s.key.GetPubKey(), s.redeemScript);
    BOOST_CHECK_EQUAL(s.Run(scriptSig), SCRIPT_ERR_OK);
    const uint256 bip143 = SignatureHash(s.redeemScript, s.tx, 0, SIGHASH_ALL, s.amount, SIGVERSION_WITNESS_V0);

    // the other input's amount, then its scriptPubKey
    s.others[0].nValue += 1;
    BOOST_CHECK_EQUAL(s.Run(scriptSig), SCRIPT_ERR_PQ_SIG);
    s.others[0].nValue -= 1;
    s.others[0].scriptPubKey = CScript() << OP_2;
    BOOST_CHECK_EQUAL(s.Run(scriptSig), SCRIPT_ERR_PQ_SIG);
    BOOST_CHECK(SignatureHash(s.redeemScript, s.tx, 0, SIGHASH_ALL, s.amount, SIGVERSION_WITNESS_V0) == bip143);

    // and a checker given no spent outputs cannot check at all
    ScriptError err;
    BOOST_CHECK(!VerifyScript(scriptSig, s.scriptPubKey, NULL, PQ_FLAGS,
                              MutableTransactionSignatureChecker(&s.tx, 0, s.amount), &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_PQ_SIG);
}

BOOST_AUTO_TEST_CASE(hash_types)
{
    PQSpend s;
    s.tx.vin.push_back(CTxIn(COutPoint(uint256S("02"), 0)));
    s.others.push_back(CTxOut(5 * COIN, CScript() << OP_TRUE));
    s.tx.vout.push_back(CTxOut(2 * COIN, CScript() << OP_2));
    const PQSpend base(s);
    auto Signed = [&](int nHashType) { return PQSpend::ScriptSig(s.Sign(nHashType), s.key.GetPubKey(), s.redeemScript); };

    // ANYONECANPAY: other inputs may change or be added, the outputs may not
    CScript acp = Signed(SIGHASH_ALL | SIGHASH_ANYONECANPAY);
    s.others[0].nValue += 1;
    s.tx.vin.push_back(CTxIn(COutPoint(uint256S("03"), 0)));
    s.others.push_back(CTxOut(COIN, CScript() << OP_TRUE));
    BOOST_CHECK_EQUAL(s.Run(acp), SCRIPT_ERR_OK);
    s.tx.vout[1].nValue += 1;
    BOOST_CHECK_EQUAL(s.Run(acp), SCRIPT_ERR_PQ_SIG);
    s = base;

    // NONE: the outputs may change, the inputs may not
    CScript none = Signed(SIGHASH_NONE);
    s.tx.vout[1].nValue += 1;
    BOOST_CHECK_EQUAL(s.Run(none), SCRIPT_ERR_OK);
    s.others[0].nValue += 1;
    BOOST_CHECK_EQUAL(s.Run(none), SCRIPT_ERR_PQ_SIG);
    s = base;

    // SINGLE: only the output at the input's index is bound
    CScript single = Signed(SIGHASH_SINGLE);
    s.tx.vout[1].nValue += 1;
    BOOST_CHECK_EQUAL(s.Run(single), SCRIPT_ERR_OK);
    s.tx.vout[0].nValue += 1;
    BOOST_CHECK_EQUAL(s.Run(single), SCRIPT_ERR_PQ_SIG);
    s = base;

    // SINGLE with no output at the index has no digest, where BIP143 hashes a zero hashOutputs
    {
        CMutableTransaction mtx(s.tx);
        mtx.vout.clear();
        const CTransaction ctx(mtx);
        PrecomputedTransactionData txdata(ctx);
        txdata.InitPQ(ctx, s.SpentOutputs());
        uint256 hash;
        BOOST_CHECK(!PQSignatureHash(hash, s.redeemScript, ctx, 0, SIGHASH_SINGLE, txdata));
        BOOST_CHECK(PQSignatureHash(hash, s.redeemScript, ctx, 0, SIGHASH_NONE, txdata));
    }

    // a hash type outside the six is refused, however the signature was made
    for (int nHashType : {0x00, 0x04, 0x41, 0x84, 0xff}) {
        valtype sig = s.Sign();
        sig.back() = (unsigned char)nHashType;
        BOOST_CHECK_EQUAL(s.Run(PQSpend::ScriptSig(sig, s.key.GetPubKey(), s.redeemScript)), SCRIPT_ERR_PQ_SIG);
    }
}

BOOST_AUTO_TEST_CASE(falcon_only_where_accepted)
{
    PQSpend s;
    CScript scriptSig = PQSpend::ScriptSig(s.sig, s.key.GetPubKey(), s.redeemScript);
    BOOST_CHECK_EQUAL(s.Run(scriptSig), SCRIPT_ERR_OK);

    // where it is not accepted the commitment is an unknown one: it passes, signed or not, and policy refuses it
    const unsigned int NO_FALCON = PQ_FLAGS & ~SCRIPT_VERIFY_CHECKSIGPQ_FALCON;
    BOOST_CHECK_EQUAL(s.Run(scriptSig, NO_FALCON), SCRIPT_ERR_OK);
    valtype bad = s.sig;
    bad[100] ^= 1;
    BOOST_CHECK_EQUAL(s.Run(PQSpend::ScriptSig(bad, s.key.GetPubKey(), s.redeemScript), NO_FALCON), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(s.Run(scriptSig, NO_FALCON | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PQ), SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PQ);
    BOOST_CHECK_EQUAL(s.Run(scriptSig, PQ_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PQ), SCRIPT_ERR_OK);
    BOOST_CHECK(STANDARD_SCRIPT_VERIFY_FLAGS & SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PQ);
    BOOST_CHECK(!(MANDATORY_SCRIPT_VERIFY_FLAGS & SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PQ));

    // regtest accepts it, and no other chain does
    BOOST_CHECK(Params(CBaseChainParams::REGTEST).GetConsensus(0).fCheckSigPQFalcon);
    BOOST_CHECK(!Params(CBaseChainParams::MAIN).GetConsensus(0).fCheckSigPQFalcon);
    BOOST_CHECK(!Params(CBaseChainParams::TESTNET).GetConsensus(0).fCheckSigPQFalcon);
}

BOOST_AUTO_TEST_CASE(activation_by_network)
{
    // Mainnet never schedules the opcode, whatever the height. Nothing in 1.5.0 may change
    // mainnet consensus, so a change here has to be deliberate.
    const CChainParams& main = Params(CBaseChainParams::MAIN);
    BOOST_CHECK_EQUAL(main.GetConsensus(0).nCheckSigPQHeight, std::numeric_limits<int>::max());
    CBlockIndex far;
    far.nHeight = std::numeric_limits<int>::max() - 1;
    BOOST_CHECK(!IsCheckSigPQEnabled(&far, main));
    BOOST_CHECK(!IsCheckSigPQEnabled(NULL, main));
    BOOST_CHECK(!main.GetConsensus(0).fCheckSigPQFalcon);
    BOOST_CHECK(!main.GetConsensus(0).fCheckSigPQShrincs);

    // Testnet turns it on at a fixed height, and not before. Falcon-512 and SHRINCS stay off.
    const CChainParams& test = Params(CBaseChainParams::TESTNET);
    const int h = test.GetConsensus(0).nCheckSigPQHeight;
    BOOST_REQUIRE(h > 0 && h < std::numeric_limits<int>::max());
    CBlockIndex below, at;
    below.nHeight = h - 2; // the next block is h - 1
    at.nHeight = h - 1;    // the next block is h
    BOOST_CHECK(!IsCheckSigPQEnabled(&below, test));
    BOOST_CHECK(IsCheckSigPQEnabled(&at, test));
    BOOST_CHECK(!test.GetConsensus(0).fCheckSigPQShrincs);

    // Regtest has it from genesis.
    BOOST_CHECK(IsCheckSigPQEnabled(NULL, Params(CBaseChainParams::REGTEST)));
}

BOOST_AUTO_TEST_CASE(bad_signature)
{
    PQSpend s;
    valtype sig = s.sig;
    sig[100] ^= 1;
    BOOST_CHECK_EQUAL(s.Run(PQSpend::ScriptSig(sig, s.key.GetPubKey(), s.redeemScript)), SCRIPT_ERR_PQ_SIG);

    // signature by a different key over the same transaction
    CFalcon512KeyPair other;
    BOOST_REQUIRE(other.Generate());
    uint256 hash = s.Hash(s.redeemScript);
    const valtype msg = PQFalconMessage(hash);
    valtype forged;
    do {
        BOOST_REQUIRE(other.Sign(msg.data(), msg.size(), forged));
    } while (forged.size() > PQ_FALCON512_SIG_SIZE);
    forged.resize(PQ_FALCON512_SIG_SIZE, 0);
    forged.push_back(SIGHASH_ALL);
    BOOST_CHECK_EQUAL(s.Run(PQSpend::ScriptSig(forged, s.key.GetPubKey(), s.redeemScript)), SCRIPT_ERR_PQ_SIG);

    // signature by the right key over the digest alone, without the context string
    valtype bare;
    do {
        BOOST_REQUIRE(s.key.Sign(hash.begin(), 32, bare));
    } while (bare.size() > PQ_FALCON512_SIG_SIZE);
    bare.resize(PQ_FALCON512_SIG_SIZE, 0);
    bare.push_back(SIGHASH_ALL);
    BOOST_CHECK_EQUAL(s.Run(PQSpend::ScriptSig(bare, s.key.GetPubKey(), s.redeemScript)), SCRIPT_ERR_PQ_SIG);
}

BOOST_AUTO_TEST_CASE(wrong_key)
{
    PQSpend s;
    CFalcon512KeyPair other;
    BOOST_REQUIRE(other.Generate());
    BOOST_CHECK_EQUAL(s.Run(PQSpend::ScriptSig(s.sig, other.GetPubKey(), s.redeemScript)), SCRIPT_ERR_PQ_PUBKEY);
}

BOOST_AUTO_TEST_CASE(altered_transaction)
{
    PQSpend s;
    CScript scriptSig = PQSpend::ScriptSig(s.sig, s.key.GetPubKey(), s.redeemScript);
    s.tx.vout[0].nValue += 1;
    BOOST_CHECK_EQUAL(s.Run(scriptSig), SCRIPT_ERR_PQ_SIG);
}

BOOST_AUTO_TEST_CASE(signature_cache)
{
    PQSpend s;
    const CScript scriptSig = PQSpend::ScriptSig(s.sig, s.key.GetPubKey(), s.redeemScript);
    auto run = [&](const CScript& sigIn, bool store) {
        const CTransaction tx(s.tx);
        PrecomputedTransactionData txdata(tx);
        txdata.InitPQ(tx, s.SpentOutputs());
        ScriptError err = SCRIPT_ERR_UNKNOWN_ERROR;
        VerifyScript(sigIn, s.scriptPubKey, NULL, PQ_FLAGS,
                     CachingTransactionSignatureChecker(&tx, 0, s.amount, store, txdata), &err);
        return err;
    };

    // a failed check is not stored
    valtype bad = s.sig;
    bad[40] ^= 1;
    const CScript scriptSigBad = PQSpend::ScriptSig(bad, s.key.GetPubKey(), s.redeemScript);
    BOOST_CHECK_EQUAL(run(scriptSigBad, true), SCRIPT_ERR_PQ_SIG);
    BOOST_CHECK_EQUAL(run(scriptSigBad, true), SCRIPT_ERR_PQ_SIG);

    BOOST_CHECK_EQUAL(run(scriptSig, true), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(run(scriptSig, true), SCRIPT_ERR_OK);

    // the stored entry is for one digest: another amount or another transaction misses it
    s.amount += 1;
    BOOST_CHECK_EQUAL(run(scriptSig, true), SCRIPT_ERR_PQ_SIG);
    s.amount -= 1;
    s.tx.vout[0].nValue += 1;
    BOOST_CHECK_EQUAL(run(scriptSig, true), SCRIPT_ERR_PQ_SIG);
    s.tx.vout[0].nValue -= 1;

    // a check that does not store takes the entry out and then verifies in full
    BOOST_CHECK_EQUAL(run(scriptSig, false), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(run(scriptSig, false), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(one_encoding)
{
    PQSpend s;
    valtype pubkey = s.key.GetPubKey();

    // the same bytes pushed with a different split
    BOOST_CHECK_EQUAL(s.Run(PQSpend::ScriptSig(s.sig, pubkey, s.redeemScript, MAX_SCRIPT_ELEMENT_SIZE - 1)), SCRIPT_ERR_PQ_ENCODING);

    // the unpadded encoding of a signature the bare verifier accepts
    uint256 hash = s.Hash(s.redeemScript);
    const valtype msg = PQFalconMessage(hash);
    valtype raw;
    do {
        BOOST_REQUIRE(s.key.Sign(msg.data(), msg.size(), raw));
    } while (raw.size() >= PQ_FALCON512_SIG_SIZE);
    BOOST_CHECK(CFalcon512Verify(pubkey, msg.data(), msg.size(), raw));
    valtype padded(raw);
    padded.resize(PQ_FALCON512_SIG_SIZE, 0);
    BOOST_CHECK(CFalcon512Verify(pubkey, msg.data(), msg.size(), padded));

    raw.push_back(SIGHASH_ALL);
    BOOST_CHECK_EQUAL(s.Run(PQSpend::ScriptSig(raw, pubkey, s.redeemScript)), SCRIPT_ERR_PQ_ENCODING);

    // padding that is not zero
    padded.back() = 1;
    padded.push_back(SIGHASH_ALL);
    BOOST_CHECK_EQUAL(s.Run(PQSpend::ScriptSig(padded, pubkey, s.redeemScript)), SCRIPT_ERR_PQ_SIG);
}

BOOST_AUTO_TEST_CASE(commitment)
{
    PQSpend s;
    valtype pubkey = s.key.GetPubKey();

    // unknown algorithm bytes pass and are refused by policy
    for (unsigned char alg : {0x00, 0x05, 0xff}) {
        CScript redeem = PQSpend::Redeem(alg, pubkey);
        s.scriptPubKey = GetScriptForDestination(CScriptID(redeem));
        BOOST_CHECK_EQUAL(s.Run(PQSpend::ScriptSig(s.sig, pubkey, redeem)), SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(s.Run(PQSpend::ScriptSig(s.sig, pubkey, redeem), PQ_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PQ),
                          SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PQ);
        BOOST_CHECK(GetScriptForPQ(valtype(redeem.begin() + 1, redeem.begin() + 34)).empty());
    }
    CScript redeem;

    // a commitment of another size is unknown too, and an empty one fails
    redeem = CScript() << valtype(32, 1) << OP_CHECKSIGPQVERIFY << OP_2DROP << OP_2DROP << OP_DROP << OP_1;
    s.scriptPubKey = GetScriptForDestination(CScriptID(redeem));
    BOOST_CHECK_EQUAL(s.Run(PQSpend::ScriptSig(s.sig, pubkey, redeem)), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(s.Run(PQSpend::ScriptSig(s.sig, pubkey, redeem), PQ_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PQ),
                      SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PQ);
    redeem = CScript() << OP_0 << OP_CHECKSIGPQVERIFY << OP_2DROP << OP_2DROP << OP_DROP << OP_1;
    s.scriptPubKey = GetScriptForDestination(CScriptID(redeem));
    BOOST_CHECK_EQUAL(s.Run(PQSpend::ScriptSig(s.sig, pubkey, redeem)), SCRIPT_ERR_PQ_COMMITMENT);

    // too few items under the commitment
    redeem = s.redeemScript;
    s.scriptPubKey = GetScriptForDestination(CScriptID(redeem));
    CScript shortSig = CScript() << valtype(1, 0) << valtype(1, 0) << valtype(1, 0)
                                 << valtype(redeem.begin(), redeem.end());
    BOOST_CHECK_EQUAL(s.Run(shortSig), SCRIPT_ERR_INVALID_STACK_OPERATION);
}

BOOST_AUTO_TEST_CASE(flag_off)
{
    PQSpend s;
    valtype sig = s.sig;
    sig[100] ^= 1;
    CScript scriptSig = PQSpend::ScriptSig(sig, s.key.GetPubKey(), s.redeemScript);

    // a NOP9 without the flag, whatever the signature
    BOOST_CHECK_EQUAL(s.Run(scriptSig, SCRIPT_VERIFY_P2SH), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(s.Run(scriptSig, SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS),
                      SCRIPT_ERR_DISCOURAGE_UPGRADABLE_NOPS);
    // and the flag takes precedence over the discouragement
    BOOST_CHECK_EQUAL(s.Run(PQSpend::ScriptSig(s.sig, s.key.GetPubKey(), s.redeemScript),
                            PQ_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS),
                      SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(sigops)
{
    PQSpend s;
    CScript scriptSig = PQSpend::ScriptSig(s.sig, s.key.GetPubKey(), s.redeemScript);

    // once for Falcon-512, and only where the opcode is enabled
    BOOST_CHECK_EQUAL(s.redeemScript.GetSigOpCount(true), 0U);
    BOOST_CHECK_EQUAL(s.redeemScript.GetSigOpCount(true, true), 1U);
    BOOST_CHECK_EQUAL(s.scriptPubKey.GetSigOpCount(scriptSig), 0U);
    BOOST_CHECK_EQUAL(s.scriptPubKey.GetSigOpCount(scriptSig, true), 1U);

    // as SLH-DSA unless a Falcon-512 commitment is pushed just before it
    CScript bare = CScript() << OP_CHECKSIGPQVERIFY << OP_CHECKSIG << OP_NOP10;
    BOOST_CHECK_EQUAL(bare.GetSigOpCount(false), 1U);
    BOOST_CHECK_EQUAL(bare.GetSigOpCount(false, true), 1 + PQ_SPHINCS128S_SIGOPS);
    const valtype commit(s.redeemScript.begin() + 1, s.redeemScript.begin() + 34);
    BOOST_CHECK_EQUAL((CScript() << commit << OP_CHECKSIGPQVERIFY << OP_CHECKSIGPQVERIFY).GetSigOpCount(false, true), 1 + PQ_SPHINCS128S_SIGOPS);
    BOOST_CHECK_EQUAL((CScript() << commit << OP_NOP << OP_CHECKSIGPQVERIFY).GetSigOpCount(false, true), PQ_SPHINCS128S_SIGOPS);

    // as ML-DSA-44 after an ML-DSA-44 commitment, and as SLH-DSA after an unknown one
    valtype mldsa(commit);
    mldsa[0] = PQ_ALG_MLDSA44;
    BOOST_CHECK_EQUAL((CScript() << mldsa << OP_CHECKSIGPQVERIFY).GetSigOpCount(false, true), PQ_MLDSA44_SIGOPS);
    BOOST_CHECK_EQUAL((CScript() << mldsa << OP_CHECKSIGPQVERIFY).GetSigOpCount(false, false), 0U);
    valtype unknown(commit);
    unknown[0] = 0x05;
    BOOST_CHECK_EQUAL((CScript() << unknown << OP_CHECKSIGPQVERIFY).GetSigOpCount(false, true), PQ_SPHINCS128S_SIGOPS);
}

BOOST_AUTO_TEST_CASE(sphincs)
{
    PQSpend s; // for the transaction only
    CSphincsKeyPair key;
    BOOST_REQUIRE(key.Generate());
    valtype pubkey = key.GetPubKey();
    CScript redeem = PQSpend::Redeem(PQ_ALG_SPHINCS128S, pubkey);
    // sixteen signature pushes, the key and the commitment to clear
    redeem = CScript(redeem.begin(), redeem.begin() + 35);
    for (int i = 0; i < 9; i++) redeem << OP_2DROP;
    redeem << OP_1;
    s.scriptPubKey = GetScriptForDestination(CScriptID(redeem));

    uint256 hash = s.Hash(redeem);
    valtype sig;
    BOOST_REQUIRE(key.Sign(hash.begin(), 32, sig, (const unsigned char*)PQ_SIG_CONTEXT.data(), PQ_SIG_CONTEXT.size()));
    BOOST_REQUIRE_EQUAL(sig.size(), PQ_SPHINCS128S_SIG_SIZE);
    sig.push_back(SIGHASH_ALL);

    struct Build {
        static CScript ScriptSig(const valtype& sig, const valtype& pubkey, const CScript& redeem, size_t first = MAX_SCRIPT_ELEMENT_SIZE)
        {
            CScript scriptSig;
            size_t pos = 0;
            for (size_t n = first; pos < sig.size(); n = MAX_SCRIPT_ELEMENT_SIZE) {
                n = std::min(n, sig.size() - pos);
                scriptSig << valtype(sig.begin() + pos, sig.begin() + pos + n);
                pos += n;
            }
            return scriptSig << pubkey << valtype(redeem.begin(), redeem.end());
        }
    };

    CScript scriptSig = Build::ScriptSig(sig, pubkey, redeem);
    BOOST_CHECK(scriptSig.size() <= MAX_SCRIPT_SIZE);
    BOOST_CHECK_EQUAL(s.Run(scriptSig), SCRIPT_ERR_OK);
    // and where Falcon-512 is not accepted
    BOOST_CHECK_EQUAL(s.Run(scriptSig, PQ_FLAGS & ~SCRIPT_VERIFY_CHECKSIGPQ_FALCON), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(s.scriptPubKey.GetSigOpCount(scriptSig, true), PQ_SPHINCS128S_SIGOPS);

    valtype bad = sig;
    bad[4000] ^= 1;
    BOOST_CHECK_EQUAL(s.Run(Build::ScriptSig(bad, pubkey, redeem)), SCRIPT_ERR_PQ_SIG);

    // signed with the empty context string
    BOOST_REQUIRE(key.Sign(hash.begin(), 32, bad));
    bad.push_back(SIGHASH_ALL);
    BOOST_CHECK_EQUAL(s.Run(Build::ScriptSig(bad, pubkey, redeem)), SCRIPT_ERR_PQ_SIG);

    // the same bytes with the first push one short
    BOOST_CHECK_EQUAL(s.Run(Build::ScriptSig(sig, pubkey, redeem, MAX_SCRIPT_ELEMENT_SIZE - 1)), SCRIPT_ERR_PQ_ENCODING);

    CSphincsKeyPair other;
    BOOST_REQUIRE(other.Generate());
    BOOST_CHECK_EQUAL(s.Run(Build::ScriptSig(sig, other.GetPubKey(), redeem)), SCRIPT_ERR_PQ_PUBKEY);

    CScript scriptSigGood = Build::ScriptSig(sig, pubkey, redeem);
    s.tx.vout[0].nValue += 1;
    BOOST_CHECK_EQUAL(s.Run(scriptSigGood), SCRIPT_ERR_PQ_SIG);
}

BOOST_AUTO_TEST_CASE(mldsa)
{
    PQSpend s; // for the transaction only
    CMLDSA44KeyPair key;
    BOOST_REQUIRE(key.Generate());
    valtype pubkey = key.GetPubKey();
    valtype commit(33);
    commit[0] = PQ_ALG_MLDSA44;
    CSHA256().Write(pubkey.data(), pubkey.size()).Finalize(&commit[1]);
    // five signature pushes, three key pushes and the commitment to clear
    CScript redeem = GetScriptForPQ(commit);
    BOOST_CHECK(redeem == (CScript() << commit << OP_CHECKSIGPQVERIFY << OP_2DROP << OP_2DROP << OP_2DROP << OP_2DROP << OP_DROP << OP_1));
    s.scriptPubKey = GetScriptForDestination(CScriptID(redeem));

    uint256 hash = s.Hash(redeem);
    valtype sig;
    BOOST_REQUIRE(key.Sign(hash.begin(), 32, sig, (const unsigned char*)PQ_SIG_CONTEXT.data(), PQ_SIG_CONTEXT.size()));
    BOOST_REQUIRE_EQUAL(sig.size(), PQ_MLDSA44_SIG_SIZE);
    sig.push_back(SIGHASH_ALL);

    struct Build {
        static void Push(CScript& script, const valtype& data, size_t first)
        {
            for (size_t pos = 0, n = first; pos < data.size(); pos += n, n = MAX_SCRIPT_ELEMENT_SIZE) {
                n = std::min(n, data.size() - pos);
                script << valtype(data.begin() + pos, data.begin() + pos + n);
            }
        }
        static CScript ScriptSig(const valtype& sig, const valtype& pubkey, const CScript& redeem, size_t first = MAX_SCRIPT_ELEMENT_SIZE)
        {
            CScript scriptSig;
            Push(scriptSig, sig, first);
            Push(scriptSig, pubkey, MAX_SCRIPT_ELEMENT_SIZE);
            return scriptSig << valtype(redeem.begin(), redeem.end());
        }
    };

    CScript scriptSig = Build::ScriptSig(sig, pubkey, redeem);
    BOOST_CHECK(IsPQSpend(scriptSig));
    BOOST_CHECK(scriptSig.size() <= MAX_STANDARD_PQ_SCRIPTSIG_SIZE);
    BOOST_CHECK_EQUAL(s.Run(scriptSig), SCRIPT_ERR_OK);
    // and where Falcon-512 is not accepted
    BOOST_CHECK_EQUAL(s.Run(scriptSig, PQ_FLAGS & ~SCRIPT_VERIFY_CHECKSIGPQ_FALCON), SCRIPT_ERR_OK);
    // a NOP9 where the opcode is not enabled
    BOOST_CHECK_EQUAL(s.Run(scriptSig, SCRIPT_VERIFY_P2SH), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(s.scriptPubKey.GetSigOpCount(scriptSig, true), PQ_MLDSA44_SIGOPS);

    valtype bad = sig;
    bad[1000] ^= 1;
    BOOST_CHECK_EQUAL(s.Run(Build::ScriptSig(bad, pubkey, redeem)), SCRIPT_ERR_PQ_SIG);
    bad = sig;
    bad.back() = SIGHASH_NONE;
    BOOST_CHECK_EQUAL(s.Run(Build::ScriptSig(bad, pubkey, redeem)), SCRIPT_ERR_PQ_SIG);

    // signed with the empty context string
    BOOST_REQUIRE(key.Sign(hash.begin(), 32, bad));
    bad.push_back(SIGHASH_ALL);
    BOOST_CHECK_EQUAL(s.Run(Build::ScriptSig(bad, pubkey, redeem)), SCRIPT_ERR_PQ_SIG);

    // the same bytes with the first push one short
    BOOST_CHECK_EQUAL(s.Run(Build::ScriptSig(sig, pubkey, redeem, MAX_SCRIPT_ELEMENT_SIZE - 1)), SCRIPT_ERR_PQ_ENCODING);

    CMLDSA44KeyPair other;
    BOOST_REQUIRE(other.Generate());
    BOOST_CHECK_EQUAL(s.Run(Build::ScriptSig(sig, other.GetPubKey(), redeem)), SCRIPT_ERR_PQ_PUBKEY);

    // the signature commits to the outputs and to the amount
    CMutableTransaction tx(s.tx);
    s.tx.vout[0].nValue += 1;
    BOOST_CHECK_EQUAL(s.Run(scriptSig), SCRIPT_ERR_PQ_SIG);
    s.tx = tx;
    s.amount += 1;
    BOOST_CHECK_EQUAL(s.Run(scriptSig), SCRIPT_ERR_PQ_SIG);
}

BOOST_AUTO_TEST_CASE(digest_vectors)
{
    // a fixed two-input transaction, signed at input 0
    valtype commit(33, 0x11);
    commit[0] = PQ_ALG_SPHINCS128S;
    const CScript scriptCode = GetScriptForPQ(commit);

    CMutableTransaction mtx;
    mtx.nVersion = 1;
    mtx.nLockTime = 0;
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("01"), 0), CScript(), 0xffffffff));
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("02"), 1), CScript(), 0xfffffffe));
    mtx.vout.push_back(CTxOut(1 * COIN, CScript() << OP_1));
    mtx.vout.push_back(CTxOut(2 * COIN, CScript() << OP_2));
    std::vector<CTxOut> spent;
    spent.push_back(CTxOut(5 * COIN, GetScriptForDestination(CScriptID(scriptCode))));
    spent.push_back(CTxOut(7 * COIN, CScript() << OP_TRUE));

    const CTransaction tx(mtx);
    PrecomputedTransactionData txdata(tx);
    txdata.InitPQ(tx, std::move(spent));

    const std::pair<int, const char*> vectors[] = {
        {0x01, "1623b05dcf045234515d43227a127436a1764d48b4c2fa02a2ca3f0bd640af1a"}, {0x02, "d71aa94637d964197124fa64bdba58582f67c61187a881a3d8518a08da02d8cd"}, {0x03, "ecd7a6cbc0fba6e31b7f366838bef5004b9145a906b1053b9ae12c8d9cb2fd44"}, {0x81, "8cfee54291d5d8499b8f7c33ae3febfb131f010ccb3ca781e307eace06e63259"}, {0x82, "53231aef6141e021fd28163fdac7c1cddc5d9dbd9328d3ee65b60b2521acc73f"}, {0x83, "7502bdf5aaecb8cec3faec0bdc7b6a6f7d20ef81471c3a047712f79744ebabc7"},
    };
    for (const std::pair<int, const char*>& v : vectors) {
        uint256 hash;
        BOOST_REQUIRE(PQSignatureHash(hash, scriptCode, tx, 0, v.first, txdata));
        BOOST_CHECK_EQUAL(HexStr(hash.begin(), hash.end()), v.second);
    }
}

BOOST_AUTO_TEST_CASE(two_checks)
{
    // one redeem script that needs an SLH-DSA signature and a second scheme's
    PQSpend s; // for the transaction and its Falcon-512 key
    CSphincsKeyPair slh;
    CMLDSA44KeyPair mldsa;
    BOOST_REQUIRE(slh.Generate() && mldsa.Generate());

    struct Build {
        static valtype Commit(unsigned char alg, const valtype& pubkey)
        {
            valtype commit(33);
            commit[0] = alg;
            CSHA256().Write(pubkey.data(), pubkey.size()).Finalize(&commit[1]);
            return commit;
        }
        static size_t Items(size_t n) { return (n + MAX_SCRIPT_ELEMENT_SIZE - 1) / MAX_SCRIPT_ELEMENT_SIZE; }
        static void Push(CScript& script, const valtype& data)
        {
            for (size_t pos = 0; pos < data.size(); pos += MAX_SCRIPT_ELEMENT_SIZE)
                script << valtype(data.begin() + pos, data.begin() + std::min(data.size(), pos + MAX_SCRIPT_ELEMENT_SIZE));
        }
        static void Check(CScript& script, unsigned char alg, const valtype& pubkey, size_t nSigSize)
        {
            script << Commit(alg, pubkey) << OP_CHECKSIGPQVERIFY;
            size_t nItems = 1 + Items(pubkey.size()) + Items(nSigSize + 1);
            for (; nItems >= 2; nItems -= 2)
                script << OP_2DROP;
            if (nItems)
                script << OP_DROP;
        }
    };

    const unsigned char* ctx = (const unsigned char*)PQ_SIG_CONTEXT.data();
    for (unsigned char alg : {PQ_ALG_FALCON512, PQ_ALG_MLDSA44}) {
        const bool fFalcon = alg == PQ_ALG_FALCON512;
        const valtype second = fFalcon ? s.key.GetPubKey() : mldsa.GetPubKey();
        CScript redeem;
        Build::Check(redeem, alg, second, fFalcon ? PQ_FALCON512_SIG_SIZE : PQ_MLDSA44_SIG_SIZE);
        Build::Check(redeem, PQ_ALG_SPHINCS128S, slh.GetPubKey(), PQ_SPHINCS128S_SIG_SIZE);
        redeem << OP_1;
        s.redeemScript = redeem;
        s.scriptPubKey = GetScriptForDestination(CScriptID(redeem));

        const uint256 hash = s.Hash(redeem);
        valtype sigSlh, sigSecond;
        BOOST_REQUIRE(slh.Sign(hash.begin(), 32, sigSlh, ctx, PQ_SIG_CONTEXT.size()));
        sigSlh.push_back(SIGHASH_ALL);
        if (fFalcon) {
            sigSecond = s.Sign();
        } else {
            BOOST_REQUIRE(mldsa.Sign(hash.begin(), 32, sigSecond, ctx, PQ_SIG_CONTEXT.size()));
            sigSecond.push_back(SIGHASH_ALL);
        }

        auto ScriptSig = [&](const valtype& sig1, const valtype& sig2) {
            CScript scriptSig;
            Build::Push(scriptSig, sig1);
            Build::Push(scriptSig, slh.GetPubKey());
            Build::Push(scriptSig, sig2);
            Build::Push(scriptSig, second);
            return scriptSig << valtype(redeem.begin(), redeem.end());
        };
        const CScript scriptSig = ScriptSig(sigSlh, sigSecond);

        if (fFalcon) {
            // both signatures fit in one scriptSig, and each is needed
            BOOST_CHECK_EQUAL(scriptSig.size(), 9596U);
            BOOST_CHECK_EQUAL(s.Run(scriptSig), SCRIPT_ERR_OK);
            valtype bad = sigSlh;
            bad[100] ^= 1;
            BOOST_CHECK_EQUAL(s.Run(ScriptSig(bad, sigSecond)), SCRIPT_ERR_PQ_SIG);
            bad = sigSecond;
            bad[100] ^= 1;
            BOOST_CHECK_EQUAL(s.Run(ScriptSig(sigSlh, bad)), SCRIPT_ERR_PQ_SIG);
        } else {
            // SLH-DSA with ML-DSA is over the script size limit
            BOOST_CHECK_EQUAL(scriptSig.size(), 11780U);
            BOOST_CHECK(scriptSig.size() > MAX_SCRIPT_SIZE);
            BOOST_CHECK_EQUAL(s.Run(scriptSig), SCRIPT_ERR_SCRIPT_SIZE);
        }
    }
}

BOOST_AUTO_TEST_CASE(standardness)
{
    PQSpend s;
    s.tx.vout[0].scriptPubKey = GetScriptForDestination(CKeyID(uint160()));
    s.tx.vin[0].scriptSig = PQSpend::ScriptSig(s.sig, s.key.GetPubKey(), s.redeemScript);
    BOOST_CHECK(IsPQSpend(s.tx.vin[0].scriptSig));

    // a Falcon spend is under the existing scriptSig limit either way
    std::string reason;
    BOOST_CHECK(s.tx.vin[0].scriptSig.size() <= 1650);
    BOOST_CHECK(IsStandardTx(s.tx, reason, false, false));
    BOOST_CHECK(IsStandardTx(s.tx, reason, false, true));

    // the allowance is for a post-quantum spend only, which the check of the inputs decides
    CMutableTransaction other(s.tx);
    other.vin[0].scriptSig = CScript() << valtype(520, 0) << valtype(520, 0) << valtype(520, 0) << valtype(520, 0);
    BOOST_CHECK(!IsPQSpend(other.vin[0].scriptSig));
    BOOST_CHECK(!IsStandardTx(other, reason, false, false));
    BOOST_CHECK_EQUAL(reason, "scriptsig-size");
    BOOST_CHECK(IsStandardTx(other, reason, false, true));
    {
        CMutableTransaction create;
        create.nVersion = 1;
        create.vin.resize(1);
        create.vout.assign(1, CTxOut(1, GetScriptForDestination(CScriptID(CScript() << OP_2DROP << OP_2DROP << OP_1))));
        other.vin[0].prevout = COutPoint(create.GetHash(), 0);
        CCoinsView dummy;
        CCoinsViewCache coins(&dummy);
        coins.ModifyCoins(create.GetHash())->FromTx(create, 0);
        BOOST_CHECK(!AreInputsStandard(CTransaction(other), coins));
        other.vin[0].scriptSig = CScript() << valtype(520, 0) << valtype(520, 0) << valtype(520, 0);
        BOOST_CHECK(other.vin[0].scriptSig.size() <= 1650);
        BOOST_CHECK(AreInputsStandard(CTransaction(other), coins));
        other.vin[0].prevout = s.tx.vin[0].prevout;
    }

    // the redeem script form is not standard to spend, under the scriptSig limit or over it
    {
        CMutableTransaction create;
        create.nVersion = 1;
        create.vin.resize(1);
        create.vout.assign(1, CTxOut(COIN, GetScriptForDestination(CScriptID(s.redeemScript))));
        create.vout.push_back(CTxOut(COIN, s.redeemScript));
        CCoinsView dummy;
        CCoinsViewCache coins(&dummy);
        coins.ModifyCoins(create.GetHash())->FromTx(create, 0);
        CMutableTransaction spend(s.tx);
        spend.vin[0].prevout = COutPoint(create.GetHash(), 0);
        BOOST_CHECK(spend.vin[0].scriptSig.size() <= 1650);
        BOOST_CHECK(!AreInputsStandard(CTransaction(spend), coins));
        spend.vin[0].prevout.n = 1;
        BOOST_CHECK(AreInputsStandard(CTransaction(spend), coins));
        spend.vin[0].prevout.n = 0;
        spend.vin[0].scriptSig = CScript() << valtype(520, 0) << valtype(520, 0) << valtype(520, 0) << valtype(520, 0) << valtype(s.redeemScript.begin(), s.redeemScript.end());
        BOOST_CHECK(!AreInputsStandard(CTransaction(spend), coins));
    }

    // the redeem script matches the template whole, not by its opening bytes
    BOOST_CHECK(s.redeemScript == GetScriptForPQ(valtype(s.redeemScript.begin() + 1, s.redeemScript.begin() + 34)));
    CScript extended = CScript(s.redeemScript) << OP_NOP;
    other.vin[0].scriptSig = PQSpend::ScriptSig(s.sig, s.key.GetPubKey(), extended);
    BOOST_CHECK(!IsPQSpend(other.vin[0].scriptSig));
    CScript shorter(s.redeemScript.begin(), s.redeemScript.end() - 1);
    other.vin[0].scriptSig = PQSpend::ScriptSig(s.sig, s.key.GetPubKey(), shorter);
    BOOST_CHECK(!IsPQSpend(other.vin[0].scriptSig));

    // an SLH-DSA spend fits where the opcode is enabled, and one more push does not
    valtype commit(33, 0);
    commit[0] = PQ_ALG_SPHINCS128S;
    CScript redeem = CScript() << commit << OP_CHECKSIGPQVERIFY;
    for (int i = 0; i < 9; i++) redeem << OP_2DROP;
    redeem << OP_1;
    CScript scriptSig;
    for (int i = 0; i < 15; i++) scriptSig << valtype(520, 0);
    scriptSig << valtype(57, 0) << valtype(32, 0);
    CScript longer = CScript() << valtype(520, 0);
    longer += scriptSig;
    scriptSig << valtype(redeem.begin(), redeem.end());
    longer << valtype(redeem.begin(), redeem.end());
    other.vin[0].scriptSig = scriptSig;
    BOOST_CHECK(scriptSig.size() <= MAX_STANDARD_PQ_SCRIPTSIG_SIZE);
    BOOST_CHECK(!IsStandardTx(other, reason, false, false));
    BOOST_CHECK_EQUAL(reason, "scriptsig-size");
    BOOST_CHECK(IsStandardTx(other, reason, false, true));
    other.vin[0].scriptSig = longer;
    BOOST_CHECK(!IsStandardTx(other, reason, false, true));
    BOOST_CHECK_EQUAL(reason, "scriptsig-size");
}

// The script that pays to a key, in the output itself: no 160-bit hash stands between the output and the key
BOOST_AUTO_TEST_CASE(bare_output)
{
    PQSpend s;
    const valtype pubkey = s.key.GetPubKey();
    const valtype commit(s.redeemScript.begin() + 1, s.redeemScript.begin() + 34);

    // the template is the whole script GetScriptForPQ makes, for the three algorithms
    for (unsigned char alg : {PQ_ALG_FALCON512, PQ_ALG_SPHINCS128S, PQ_ALG_MLDSA44}) {
        valtype c(commit);
        c[0] = alg;
        const CScript script = GetScriptForPQ(c);
        txnouttype type;
        std::vector<valtype> solutions;
        BOOST_CHECK(Solver(script, type, solutions));
        BOOST_CHECK_EQUAL(type, TX_PQ);
        BOOST_REQUIRE_EQUAL(solutions.size(), 1U);
        BOOST_CHECK(solutions[0] == c);
        BOOST_CHECK_EQUAL(std::string(GetTxnOutputType(type)), "pq");
        CTxDestination dest;
        BOOST_CHECK(!ExtractDestination(script, dest));

        // standard once the opcode is enforced, and Falcon-512 only where it is accepted
        BOOST_CHECK(!IsStandard(script, type));
        BOOST_CHECK(!IsStandard(script, type, false, false, true));
        BOOST_CHECK_EQUAL(IsStandard(script, type, false, true, false), alg != PQ_ALG_FALCON512);
        BOOST_CHECK(IsStandard(script, type, false, true, true));

        BOOST_CHECK(!Solver(CScript(script) << OP_NOP, type, solutions) || type == TX_NONSTANDARD);
        BOOST_CHECK(!Solver(CScript(script.begin(), script.end() - 1), type, solutions) || type == TX_NONSTANDARD);
        BOOST_CHECK(Solver(GetScriptForDestination(CScriptID(script)), type, solutions));
        BOOST_CHECK_EQUAL(type, TX_SCRIPTHASH);
    }
    valtype unknown(commit);
    unknown[0] = 0x04;
    txnouttype type;
    std::vector<valtype> solutions;
    BOOST_CHECK(!Solver(CScript() << unknown << OP_CHECKSIGPQVERIFY << OP_2DROP << OP_2DROP << OP_DROP << OP_1, type, solutions) || type == TX_NONSTANDARD);

    // spent with the signature and the key, and no script after them
    s.scriptPubKey = s.redeemScript;
    s.sig = s.Sign();
    const CScript withScript = PQSpend::ScriptSig(s.sig, pubkey, s.redeemScript);
    CScript scriptSig = CScript() << valtype(s.sig.begin(), s.sig.begin() + MAX_SCRIPT_ELEMENT_SIZE)
                                  << valtype(s.sig.begin() + MAX_SCRIPT_ELEMENT_SIZE, s.sig.end())
                                  << valtype(pubkey.begin(), pubkey.begin() + MAX_SCRIPT_ELEMENT_SIZE)
                                  << valtype(pubkey.begin() + MAX_SCRIPT_ELEMENT_SIZE, pubkey.end());
    BOOST_CHECK_EQUAL(s.Run(scriptSig), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(s.Run(scriptSig, PQ_FLAGS | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_CLEANSTACK | SCRIPT_VERIFY_SIGPUSHONLY | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PQ), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(s.Run(withScript, PQ_FLAGS | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_CLEANSTACK), SCRIPT_ERR_PQ_ENCODING);

    // the digest commits to the script of the output, so a signature for the P2SH form does not spend this one
    PQSpend wrapped(s);
    wrapped.scriptPubKey = GetScriptForDestination(CScriptID(s.redeemScript));
    BOOST_CHECK(wrapped.Sign() != s.sig);
    BOOST_CHECK_EQUAL(wrapped.Run(withScript), SCRIPT_ERR_PQ_SIG);

    valtype bad = s.sig;
    bad[100] ^= 1;
    CScript scriptSigBad = CScript() << valtype(bad.begin(), bad.begin() + MAX_SCRIPT_ELEMENT_SIZE)
                                     << valtype(bad.begin() + MAX_SCRIPT_ELEMENT_SIZE, bad.end())
                                     << valtype(pubkey.begin(), pubkey.begin() + MAX_SCRIPT_ELEMENT_SIZE)
                                     << valtype(pubkey.begin() + MAX_SCRIPT_ELEMENT_SIZE, pubkey.end());
    BOOST_CHECK_EQUAL(s.Run(scriptSigBad), SCRIPT_ERR_PQ_SIG);
    // before the opcode is enforced anyone can spend it, which is why it is not standard then
    BOOST_CHECK_EQUAL(s.Run(scriptSigBad, SCRIPT_VERIFY_P2SH), SCRIPT_ERR_OK);

    // sigops: nothing for the transaction that creates it, the check's weight for the one that spends it
    CMutableTransaction create;
    create.nVersion = 1;
    create.vin.resize(1);
    valtype slh(commit);
    slh[0] = PQ_ALG_SPHINCS128S;
    const CScript slhScript = GetScriptForPQ(slh);
    create.vout.assign(1, CTxOut(1, slhScript));
    create.vout.push_back(CTxOut(1, GetScriptForDestination(CKeyID(uint160()))));
    BOOST_CHECK_EQUAL(GetLegacySigOpCount(CTransaction(create), true), 1U);
    CMutableTransaction spend;
    spend.nVersion = 1;
    spend.vin.assign(1, CTxIn(COutPoint(create.GetHash(), 0)));
    spend.vout.assign(1, CTxOut(COIN, GetScriptForDestination(CKeyID(uint160()))));
    CCoinsView dummy;
    CCoinsViewCache coins(&dummy);
    coins.ModifyCoins(create.GetHash())->FromTx(create, 0);
    BOOST_CHECK_EQUAL(GetTransactionSigOpCost(CTransaction(spend), coins, SCRIPT_VERIFY_P2SH), 1 * WITNESS_SCALE_FACTOR);
    BOOST_CHECK_EQUAL(GetTransactionSigOpCost(CTransaction(spend), coins, PQ_FLAGS), (1 + PQ_SPHINCS128S_SIGOPS) * WITNESS_SCALE_FACTOR);

    // a scriptSig over the usual limit is standard for this output, and for no other kind
    for (int i = 0; i < 15; i++) spend.vin[0].scriptSig << valtype(520, 0);
    spend.vin[0].scriptSig << valtype(57, 0) << valtype(32, 0);
    std::string reason;
    BOOST_CHECK(spend.vin[0].scriptSig.size() > 1650 && spend.vin[0].scriptSig.size() <= MAX_STANDARD_PQ_SCRIPTSIG_SIZE);
    BOOST_CHECK(!IsStandardTx(spend, reason, false, false));
    BOOST_CHECK(IsStandardTx(spend, reason, false, true));
    BOOST_CHECK(AreInputsStandard(CTransaction(spend), coins));
    spend.vin[0].prevout.n = 1;
    BOOST_CHECK(!AreInputsStandard(CTransaction(spend), coins));
}

namespace {

const unsigned int SHRINCS_FLAGS = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_CHECKSIGPQ | SCRIPT_VERIFY_CHECKSIGPQ_SHRINCS;
const size_t SHRINCS_SIG_ITEMS = 12;

/** A spend of the PQSpend transaction signed by the reference code of the draft, which the tree has no signer for. */
struct ShrincsSpend : PQSpend {
    std::string label;
    valtype pubkey;
    valtype shrincsSig; // with the hash type

    explicit ShrincsSpend(const UniValue& row)
    {
        label = row[0].get_str();
        pubkey = ParseHex(row[2].get_str());
        shrincsSig = ParseHex(row[3].get_str());
        shrincsSig.push_back((unsigned char)row[1].get_int());
        valtype commit(33);
        commit[0] = PQ_ALG_SHRINCS;
        CSHA256().Write(pubkey.data(), pubkey.size()).Finalize(&commit[1]);
        redeemScript = GetScriptForPQ(commit);
        scriptPubKey = GetScriptForDestination(CScriptID(redeemScript));
        amount = 5 * COIN;
    }

    /** The signature in full pushes and a remainder, then empty pushes up to twelve. */
    static std::vector<valtype> Items(const valtype& s)
    {
        std::vector<valtype> items;
        for (size_t pos = 0; pos < s.size(); pos += MAX_SCRIPT_ELEMENT_SIZE)
            items.push_back(valtype(s.begin() + pos, s.begin() + std::min(s.size(), pos + MAX_SCRIPT_ELEMENT_SIZE)));
        items.resize(std::max(items.size(), SHRINCS_SIG_ITEMS));
        return items;
    }

    CScript ScriptSig(const std::vector<valtype>& items, const valtype& key) const
    {
        CScript scriptSig;
        for (size_t i = 0; i < items.size(); i++)
            scriptSig << items[i];
        return scriptSig << key << valtype(redeemScript.begin(), redeemScript.end());
    }

    CScript ScriptSig(const valtype& s) const { return ScriptSig(Items(s), pubkey); }
};

std::vector<UniValue> ShrincsRows()
{
    UniValue rows = read_json(std::string(json_tests::shrincs_spend, json_tests::shrincs_spend + sizeof(json_tests::shrincs_spend)));
    std::vector<UniValue> out;
    for (unsigned int i = 0; i < rows.size(); i++)
        if (rows[i].size() == 4) out.push_back(rows[i]);
    return out;
}

} // namespace

BOOST_AUTO_TEST_CASE(shrincs)
{
    const std::vector<UniValue> rows = ShrincsRows();
    BOOST_REQUIRE_EQUAL(rows.size(), 4U);
    std::set<size_t> sizes;
    for (size_t r = 0; r < rows.size(); r++) {
        const ShrincsSpend s(rows[r]);
        sizes.insert(s.shrincsSig.size());
        const valtype commit(s.redeemScript.begin() + 1, s.redeemScript.begin() + 34);
        // twelve signature pushes, the key and the commitment to clear
        BOOST_CHECK(s.redeemScript == (CScript() << commit << OP_CHECKSIGPQVERIFY << OP_2DROP << OP_2DROP << OP_2DROP << OP_2DROP
                                                 << OP_2DROP << OP_2DROP << OP_2DROP << OP_1));

        const CScript scriptSig = s.ScriptSig(s.shrincsSig);
        BOOST_CHECK_MESSAGE(s.Run(scriptSig, SHRINCS_FLAGS) == SCRIPT_ERR_OK, s.label);
        BOOST_CHECK_EQUAL(s.Run(scriptSig, SHRINCS_FLAGS | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_CLEANSTACK | SCRIPT_VERIFY_SIGPUSHONLY | SCRIPT_VERIFY_MINIMALDATA | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PQ), SCRIPT_ERR_OK);
        BOOST_CHECK(IsPQSpend(scriptSig));
        BOOST_CHECK(IsPQSpend(scriptSig, false));
        BOOST_CHECK(!IsPQSpend(scriptSig, true, false));
        // the bare output is standard only where SHRINCS is accepted
        txnouttype type;
        BOOST_CHECK(!IsStandard(s.redeemScript, type, false, true, true, false));
        BOOST_CHECK_EQUAL(type, TX_PQ);
        BOOST_CHECK(IsStandard(s.redeemScript, type, false, true, false, true));
        BOOST_CHECK(!IsStandard(s.redeemScript, type, false, false, true, true));
        BOOST_CHECK(scriptSig.size() <= MAX_STANDARD_PQ_SCRIPTSIG_SIZE);
        BOOST_CHECK_EQUAL(s.scriptPubKey.GetSigOpCount(scriptSig, true), PQ_SHRINCS_SIGOPS);
        BOOST_CHECK_EQUAL(s.scriptPubKey.GetSigOpCount(scriptSig, false), 0U);
        BOOST_CHECK(PQ_SHRINCS_SIGOPS != PQ_SPHINCS128S_SIGOPS);
        // the signature is over the digest under the context, and the hash type is not part of it
        const uint256 hash = s.Hash(s.redeemScript, s.shrincsSig.back());
        BOOST_CHECK(ShrincsVerify(s.pubkey.data(), s.pubkey.size(), hash.begin(), 32, (const unsigned char*)PQ_SIG_CONTEXT.data(), PQ_SIG_CONTEXT.size(),
                                  s.shrincsSig.data(), s.shrincsSig.size() - 1));
        BOOST_CHECK(!ShrincsVerify(s.pubkey.data(), s.pubkey.size(), hash.begin(), 32, NULL, 0, s.shrincsSig.data(), s.shrincsSig.size() - 1));

        // what was signed: the amount, the hash type and the transaction
        ShrincsSpend other(rows[r]);
        other.amount += 1;
        BOOST_CHECK_EQUAL(other.Run(scriptSig, SHRINCS_FLAGS), SCRIPT_ERR_PQ_SIG);
        other.amount -= 1;
        other.tx.nLockTime = 1;
        BOOST_CHECK_EQUAL(other.Run(scriptSig, SHRINCS_FLAGS), SCRIPT_ERR_PQ_SIG);
        valtype bad = s.shrincsSig;
        bad.back() ^= SIGHASH_ALL ^ SIGHASH_NONE;
        BOOST_CHECK_EQUAL(s.Run(s.ScriptSig(bad), SHRINCS_FLAGS), SCRIPT_ERR_PQ_SIG);
        bad.back() = 0;
        BOOST_CHECK_EQUAL(s.Run(s.ScriptSig(bad), SHRINCS_FLAGS), SCRIPT_ERR_PQ_SIG);

        // a changed bit anywhere past the first byte is a bad signature
        for (size_t at = 1; at + 1 < s.shrincsSig.size(); at += s.shrincsSig.size() / 37) {
            bad = s.shrincsSig;
            bad[at] ^= 0x20;
            BOOST_CHECK_EQUAL(s.Run(s.ScriptSig(bad), SHRINCS_FLAGS), SCRIPT_ERR_PQ_SIG);
        }
        // and in the first byte a different length, which the pushes do not have
        for (int indicator = 0; indicator < 256; indicator++) {
            if (indicator == s.shrincsSig[0]) continue;
            bad = s.shrincsSig;
            bad[0] = (unsigned char)indicator;
            BOOST_CHECK_EQUAL(s.Run(s.ScriptSig(bad), SHRINCS_FLAGS), SCRIPT_ERR_PQ_ENCODING);
        }

        // the pushes are fixed: no byte moves between them, and the spare ones stay empty
        const std::vector<valtype> items = ShrincsSpend::Items(s.shrincsSig);
        BOOST_REQUIRE_EQUAL(items.size(), SHRINCS_SIG_ITEMS);
        std::vector<valtype> moved = items;
        const size_t used = (s.shrincsSig.size() + MAX_SCRIPT_ELEMENT_SIZE - 1) / MAX_SCRIPT_ELEMENT_SIZE;
        moved[used - 1].push_back(moved[0].back());
        moved[0].pop_back();
        BOOST_CHECK_EQUAL(s.Run(s.ScriptSig(moved, s.pubkey), SHRINCS_FLAGS), SCRIPT_ERR_PQ_ENCODING);
        for (size_t i = used; i < SHRINCS_SIG_ITEMS; i++) {
            std::vector<valtype> padded = items;
            padded[i] = valtype(1, 0);
            BOOST_CHECK_EQUAL(s.Run(s.ScriptSig(padded, s.pubkey), SHRINCS_FLAGS), SCRIPT_ERR_PQ_ENCODING);
        }
        if (used < SHRINCS_SIG_ITEMS) {
            // an empty push in front in place of one behind
            std::vector<valtype> shifted(items.begin(), items.end() - 1);
            shifted.insert(shifted.begin(), valtype());
            BOOST_CHECK_EQUAL(s.Run(s.ScriptSig(shifted, s.pubkey), SHRINCS_FLAGS), SCRIPT_ERR_PQ_ENCODING);
        }
        std::vector<valtype> fewer(items.begin() + 1, items.end());
        BOOST_CHECK_EQUAL(s.Run(s.ScriptSig(fewer, s.pubkey), SHRINCS_FLAGS), SCRIPT_ERR_INVALID_STACK_OPERATION);
        std::vector<valtype> trimmed(items.begin(), items.end() - 1);
        BOOST_CHECK(s.Run(s.ScriptSig(trimmed, s.pubkey), SHRINCS_FLAGS) != SCRIPT_ERR_OK);

        // another key than the committed one
        valtype key = s.pubkey;
        key[20] ^= 1;
        BOOST_CHECK_EQUAL(s.Run(s.ScriptSig(items, key), SHRINCS_FLAGS), SCRIPT_ERR_PQ_PUBKEY);
        key = s.pubkey;
        key.push_back(0);
        BOOST_CHECK_EQUAL(s.Run(s.ScriptSig(items, key), SHRINCS_FLAGS), SCRIPT_ERR_PQ_ENCODING);

        // where it is not accepted the commitment is an unknown one: it passes unsigned and policy refuses it
        const unsigned int NO_SHRINCS = SHRINCS_FLAGS & ~SCRIPT_VERIFY_CHECKSIGPQ_SHRINCS;
        bad = s.shrincsSig;
        bad[40] ^= 1;
        BOOST_CHECK_EQUAL(s.Run(s.ScriptSig(bad), NO_SHRINCS), SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(s.Run(s.ScriptSig(bad), NO_SHRINCS | SCRIPT_VERIFY_CHECKSIGPQ_FALCON), SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(s.Run(scriptSig, NO_SHRINCS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PQ), SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PQ);
        // a NOP9 where the opcode is not enabled
        BOOST_CHECK_EQUAL(s.Run(s.ScriptSig(bad), SCRIPT_VERIFY_P2SH), SCRIPT_ERR_OK);
    }
    // both ends of the stateful range's pushes, and the stateless one
    BOOST_CHECK(sizes.count(549) && sizes.count(5778) && sizes.size() == 4);
    BOOST_CHECK_EQUAL((PQ_SHRINCS_SIG_SIZE_MAX + 1 + MAX_SCRIPT_ELEMENT_SIZE - 1) / MAX_SCRIPT_ELEMENT_SIZE, SHRINCS_SIG_ITEMS);
    BOOST_CHECK_EQUAL(PQ_SHRINCS_SIG_SIZE_MAX, SHRINCS_STATELESS_SIG_BYTES);
    BOOST_CHECK_EQUAL(PQ_SHRINCS_PUBKEY_SIZE, SHRINCS_PUBLICKEY_BYTES);

    // regtest accepts it, and no other chain does
    BOOST_CHECK(Params(CBaseChainParams::REGTEST).GetConsensus(0).fCheckSigPQShrincs);
    BOOST_CHECK(!Params(CBaseChainParams::MAIN).GetConsensus(0).fCheckSigPQShrincs);
    BOOST_CHECK(!Params(CBaseChainParams::TESTNET).GetConsensus(0).fCheckSigPQShrincs);
}


BOOST_AUTO_TEST_CASE(checksigpq_v2_carrier_redeem_is_not_a_pq_spend)
{
    // phase 1 v2 carrier redeem: <33 byte key> OP_CHECKSIGVERIFY, five OP_SHA256 <hash> OP_EQUALVERIFY, OP_TRUE
    for (unsigned char prefix : {0x02, 0x03}) {
        valtype key(33, 0x11);
        key[0] = prefix;
        CScript redeem = CScript() << key << OP_CHECKSIGVERIFY;
        for (int i = 0; i < 5; i++)
            redeem << OP_SHA256 << valtype(32, 0x20 + i) << OP_EQUALVERIFY;
        redeem << OP_TRUE;
        BOOST_CHECK_EQUAL(redeem.size(), 211U);
        const valtype vchRedeem(redeem.begin(), redeem.end());
        const CScript scriptSig = CScript() << valtype(72, 0x30) << valtype(445, 0x01) << valtype(445, 0x02) << valtype(445, 0x03) << vchRedeem;
        BOOST_CHECK(!IsPQSpend(scriptSig));
        // the same 33 bytes are a commitment GetScriptForPQ accepts, so only the whole compare rejects it
        const CScript pq = GetScriptForPQ(key);
        BOOST_CHECK(!pq.empty());
        BOOST_CHECK(IsPQSpend(CScript() << valtype(pq.begin(), pq.end())));
    }
}

BOOST_AUTO_TEST_CASE(checksigpq_v2_carrier_reveal_is_standard)
{
    // part 0 of an ML-DSA-44 reveal, laid out as PQCBuildCarrierPartScriptSigV2 does at edtubbs/dogecoin 74dc6b8659
    valtype payload(1312, 0x44);
    payload.resize(1312 + 2420, 0x55);
    const valtype tag = ParseHex("44494c3246554c4c"), hdr = ParseHex("0200030005200e94");
    const valtype chunk[3] = {valtype(payload.begin(), payload.begin() + 445), valtype(payload.begin() + 445, payload.begin() + 890),
                              valtype(payload.begin() + 890, payload.begin() + 1335)};
    valtype sig(73, 0x01);
    sig[0] = 0x30;
    sig[1] = 0x44;
    CScript redeem = CScript() << ParseHex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798") << OP_CHECKSIGVERIFY;
    for (const valtype* item : {&chunk[2], &chunk[1], &chunk[0], &hdr, &tag}) {
        valtype hash(CSHA256::OUTPUT_SIZE);
        CSHA256().Write(item->data(), item->size()).Finalize(hash.data());
        redeem << OP_SHA256 << hash << OP_EQUALVERIFY;
    }
    redeem << OP_TRUE;
    const CScript scriptSig = CScript() << tag << hdr << chunk[0] << chunk[1] << chunk[2] << sig << valtype(redeem.begin(), redeem.end());

    // the same bytes that builder returns
    valtype hash(CSHA256::OUTPUT_SIZE);
    CSHA256().Write(scriptSig.data(), scriptSig.size()).Finalize(hash.data());
    BOOST_CHECK_EQUAL(HexStr(hash), "fee040f7ac1c2d9e468f60a73a8984f434ddfdd6f396666c94b4e7202adf1478");
    BOOST_CHECK_EQUAL(redeem.size(), 211U);
    BOOST_CHECK_EQUAL(scriptSig.size(), 1649U);

    CMutableTransaction create;
    create.nVersion = 1;
    create.vin.resize(1);
    create.vout.assign(1, CTxOut(COIN, GetScriptForDestination(CScriptID(redeem))));
    CMutableTransaction spend;
    spend.nVersion = 1;
    spend.vin.resize(1);
    spend.vin[0].prevout = COutPoint(create.GetHash(), 0);
    spend.vin[0].scriptSig = scriptSig;
    spend.vout.assign(1, CTxOut(COIN / 2, GetScriptForDestination(CKeyID(uint160()))));
    CCoinsView dummy;
    CCoinsViewCache coins(&dummy);
    coins.ModifyCoins(create.GetHash())->FromTx(create, 0);

    std::string reason;
    BOOST_CHECK(!IsPQSpend(scriptSig));
    BOOST_CHECK_MESSAGE(IsStandardTx(CTransaction(spend), reason, false, false), reason);
    BOOST_CHECK_MESSAGE(IsStandardTx(CTransaction(spend), reason, false, true), reason);
    BOOST_CHECK(AreInputsStandard(CTransaction(spend), coins));

    // two bytes more is over the limit
    spend.vin[0].scriptSig = CScript() << OP_0 << OP_0;
    spend.vin[0].scriptSig += scriptSig;
    BOOST_CHECK_EQUAL(spend.vin[0].scriptSig.size(), 1651U);
    BOOST_CHECK(!IsStandardTx(CTransaction(spend), reason, false, false));
    BOOST_CHECK_EQUAL(reason, "scriptsig-size");
    BOOST_CHECK(!AreInputsStandard(CTransaction(spend), coins));

    // the same layout under a real key runs to completion with the standard flags and the opcode active
    CKey key;
    key.MakeNewKey(true);
    const CPubKey pubkey = key.GetPubKey();
    CScript live = CScript() << ToByteVector(pubkey);
    live.insert(live.end(), redeem.begin() + 34, redeem.end());
    BOOST_CHECK_EQUAL(live.size(), 211U);
    create.vout[0].scriptPubKey = GetScriptForDestination(CScriptID(live));
    spend.vin[0].prevout = COutPoint(create.GetHash(), 0);
    spend.vin[0].scriptSig = CScript();
    valtype liveSig;
    BOOST_REQUIRE(key.Sign(SignatureHash(live, CTransaction(spend), 0, SIGHASH_ALL, COIN, SIGVERSION_BASE), liveSig));
    liveSig.push_back(SIGHASH_ALL);
    spend.vin[0].scriptSig = CScript() << tag << hdr << chunk[0] << chunk[1] << chunk[2] << liveSig << valtype(live.begin(), live.end());
    BOOST_CHECK(spend.vin[0].scriptSig.size() <= 1650);
    const unsigned int flags = STANDARD_SCRIPT_VERIFY_FLAGS | PQ_FLAGS | SCRIPT_VERIFY_CHECKSIGPQ_SHRINCS;
    ScriptError err;
    const CTransaction txSpend(spend);
    BOOST_CHECK(VerifyScript(txSpend.vin[0].scriptSig, create.vout[0].scriptPubKey, NULL, flags, TransactionSignatureChecker(&txSpend, 0, COIN), &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_OK);
    // a changed chunk no longer matches its hash
    valtype changed(chunk[1]);
    changed[0] ^= 1;
    const CScript scriptSigChanged = CScript() << tag << hdr << chunk[0] << changed << chunk[2] << liveSig << valtype(live.begin(), live.end());
    BOOST_CHECK(!VerifyScript(scriptSigChanged, create.vout[0].scriptPubKey, NULL, flags, TransactionSignatureChecker(&txSpend, 0, COIN), &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_EQUALVERIFY);
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(checksigpq_chain_tests)

static bool ToMemPool(const CMutableTransaction& tx)
{
    LOCK(cs_main);
    CValidationState state;
    return AcceptToMemoryPool(mempool, state, MakeTransactionRef(tx), false, NULL, NULL, true, 0);
}

BOOST_FIXTURE_TEST_CASE(mined_spend, TestChain240Setup)
{
    BOOST_REQUIRE(IsCheckSigPQEnabled(chainActive.Tip(), Params()));
    const bool fRequireStandardWas = fRequireStandard;
    fRequireStandard = false; // the scriptSig is over the standard size

    CScript scriptCoinbase = CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG;
    PQSpend s;

    // lock a mature coinbase to the Falcon key
    CMutableTransaction fund;
    fund.nVersion = 1;
    fund.vin.resize(1);
    fund.vin[0].prevout = COutPoint(coinbaseTxns[0].GetHash(), 0);
    fund.vout.resize(1);
    fund.vout[0].nValue = coinbaseTxns[0].vout[0].nValue - COIN;
    fund.vout[0].scriptPubKey = s.scriptPubKey;
    {
        valtype vchSig;
        uint256 hash = SignatureHash(scriptCoinbase, fund, 0, SIGHASH_ALL, 0, SIGVERSION_BASE);
        BOOST_REQUIRE(coinbaseKey.Sign(hash, vchSig));
        vchSig.push_back((unsigned char)SIGHASH_ALL);
        fund.vin[0].scriptSig << vchSig;
    }
    CBlock block = CreateAndProcessBlock(std::vector<CMutableTransaction>(1, fund), scriptCoinbase);
    BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == block.GetHash());

    s.tx.vin[0].prevout = COutPoint(fund.GetHash(), 0);
    s.tx.vout[0].nValue = fund.vout[0].nValue - COIN;
    s.tx.vout[0].scriptPubKey = scriptCoinbase;
    s.amount = fund.vout[0].nValue;
    s.sig = s.Sign();

    // a spend whose signature does not verify
    CMutableTransaction bad(s.tx);
    valtype sig = s.sig;
    sig[100] ^= 1;
    bad.vin[0].scriptSig = PQSpend::ScriptSig(sig, s.key.GetPubKey(), s.redeemScript);
    BOOST_CHECK(!ToMemPool(bad));
    block = CreateAndProcessBlock(std::vector<CMutableTransaction>(1, bad), scriptCoinbase);
    BOOST_CHECK(chainActive.Tip()->GetBlockHash() != block.GetHash());

    // a spend with no signature at all, which a NOP9 would let through
    CMutableTransaction unsignedSpend(s.tx);
    unsignedSpend.vin[0].scriptSig = CScript() << valtype(1, 0) << valtype(1, 0) << valtype(1, 0) << valtype(1, 0)
                                               << valtype(s.redeemScript.begin(), s.redeemScript.end());
    BOOST_CHECK(!ToMemPool(unsignedSpend));
    block = CreateAndProcessBlock(std::vector<CMutableTransaction>(1, unsignedSpend), scriptCoinbase);
    BOOST_CHECK(chainActive.Tip()->GetBlockHash() != block.GetHash());

    // the signed spend
    CMutableTransaction good(s.tx);
    good.vin[0].scriptSig = PQSpend::ScriptSig(s.sig, s.key.GetPubKey(), s.redeemScript);
    BOOST_CHECK(ToMemPool(good));
    block = CreateAndProcessBlock(std::vector<CMutableTransaction>(1, good), scriptCoinbase);
    BOOST_CHECK(chainActive.Tip()->GetBlockHash() == block.GetHash());
    BOOST_CHECK_EQUAL(mempool.size(), 0U);

    fRequireStandard = fRequireStandardWas;
}

BOOST_FIXTURE_TEST_CASE(block_sigop_limit, TestChain240Setup)
{
    CScript scriptCoinbase = CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG;
    const unsigned int nLimit = MAX_BLOCK_SIGOPS_COST / WITNESS_SCALE_FACTOR;

    // The opcode is counted where it runs. Outputs holding nPQ of them at the SLH-DSA weight are
    // created in one block, which counts them as nothing, and spent in the next by a transaction
    // whose output holds OP_CHECKSIG for the rest of n. With the coinbase's one sigop, nLimit is
    // one over and nLimit - 1 is at the limit.
    const unsigned int nPQ = (nLimit - 1) / PQ_SPHINCS128S_SIGOPS;
    const unsigned int nPerOutput = 200; // under the 201 opcodes a script may run
    for (int i = 0; i < 2; i++) {
        const unsigned int n = nLimit - i;
        CMutableTransaction create;
        create.nVersion = 1;
        create.vin.resize(1);
        create.vin[0].prevout = COutPoint(coinbaseTxns[i].GetHash(), 0);
        for (unsigned int left = nPQ; left > 0;) {
            const unsigned int here = std::min(left, nPerOutput);
            left -= here;
            // a one-byte commitment is an unknown one, which every check passes
            CScript script = CScript() << OP_1;
            for (unsigned int k = 0; k < here; k++) script << OP_CHECKSIGPQVERIFY;
            create.vout.push_back(CTxOut(COIN, script));
        }
        BOOST_CHECK_EQUAL(GetLegacySigOpCount(CTransaction(create), true), 0U);

        valtype vchSig;
        uint256 hash = SignatureHash(scriptCoinbase, create, 0, SIGHASH_ALL, 0, SIGVERSION_BASE);
        BOOST_REQUIRE(coinbaseKey.Sign(hash, vchSig));
        vchSig.push_back((unsigned char)SIGHASH_ALL);
        create.vin[0].scriptSig << vchSig;
        CBlock created = CreateAndProcessBlock(std::vector<CMutableTransaction>(1, create), scriptCoinbase);
        BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == created.GetHash());

        CMutableTransaction tx;
        tx.nVersion = 1;
        for (unsigned int k = 0; k < create.vout.size(); k++) tx.vin.push_back(CTxIn(COutPoint(create.GetHash(), k)));
        tx.vout.resize(1);
        tx.vout[0].nValue = COIN;
        valtype ops(n - nPQ * PQ_SPHINCS128S_SIGOPS, (unsigned char)OP_CHECKSIG);
        tx.vout[0].scriptPubKey = CScript(ops.begin(), ops.end());

        CBlock block = CreateAndProcessBlock(std::vector<CMutableTransaction>(1, tx), scriptCoinbase);
        BOOST_CHECK_EQUAL(chainActive.Tip()->GetBlockHash() == block.GetHash(), i == 1);
    }
}

BOOST_AUTO_TEST_CASE(bare_output_counted_when_spent)
{
    // a bare output of SLH-DSA checks, which a block before activation counted as nothing
    CScript scriptPubKey;
    for (int i = 0; i < 3; i++)
        scriptPubKey << valtype(33, PQ_ALG_SPHINCS128S) << OP_CHECKSIGPQVERIFY;
    scriptPubKey << OP_TRUE;
    CMutableTransaction create;
    create.nVersion = 1;
    create.vin.resize(1);
    create.vout.assign(1, CTxOut(1, scriptPubKey));
    CMutableTransaction spend;
    spend.nVersion = 1;
    spend.vin.assign(1, CTxIn(COutPoint(create.GetHash(), 0)));
    spend.vout.assign(1, CTxOut(1, CScript() << OP_TRUE));

    CCoinsView dummy;
    CCoinsViewCache coins(&dummy);
    coins.ModifyCoins(create.GetHash())->FromTx(create, 0);
    BOOST_CHECK_EQUAL(GetTransactionSigOpCost(CTransaction(spend), coins, SCRIPT_VERIFY_P2SH), 0);
    BOOST_CHECK_EQUAL(GetTransactionSigOpCost(CTransaction(spend), coins, PQ_FLAGS),
                      3 * PQ_SPHINCS128S_SIGOPS * WITNESS_SCALE_FACTOR);
    // and not where it is created, which checks nothing
    BOOST_CHECK_EQUAL(GetLegacySigOpCount(CTransaction(create), true), 0U);
    BOOST_CHECK_EQUAL(GetLegacySigOpCount(CTransaction(create), false), 0U);

    // a pay-to-script-hash output is counted from its redeem script, not twice
    PQSpend s;
    coins.ModifyCoins(create.GetHash())->vout[0].scriptPubKey = s.scriptPubKey;
    spend.vin[0].scriptSig = CScript() << valtype(s.redeemScript.begin(), s.redeemScript.end());
    BOOST_CHECK_EQUAL(GetTransactionSigOpCost(CTransaction(spend), coins, PQ_FLAGS), WITNESS_SCALE_FACTOR);
}

BOOST_FIXTURE_TEST_CASE(activation_height, TestChain240Setup)
{
    // the chain is at 240; the opcode is a NOP9 until 243
    UpdateRegtestCheckSigPQHeight(243);

    CScript scriptCoinbase = CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG;
    PQSpend s;

    // two outputs locked to the Falcon key, in block 241
    CMutableTransaction fund;
    fund.nVersion = 1;
    fund.vin.resize(1);
    fund.vin[0].prevout = COutPoint(coinbaseTxns[0].GetHash(), 0);
    fund.vout.resize(2);
    fund.vout[0].nValue = fund.vout[1].nValue = (coinbaseTxns[0].vout[0].nValue - COIN) / 2;
    fund.vout[0].scriptPubKey = fund.vout[1].scriptPubKey = s.scriptPubKey;
    {
        valtype vchSig;
        uint256 hash = SignatureHash(scriptCoinbase, fund, 0, SIGHASH_ALL, 0, SIGVERSION_BASE);
        BOOST_REQUIRE(coinbaseKey.Sign(hash, vchSig));
        vchSig.push_back((unsigned char)SIGHASH_ALL);
        fund.vin[0].scriptSig << vchSig;
    }
    CBlock block = CreateAndProcessBlock(std::vector<CMutableTransaction>(1, fund), scriptCoinbase);
    BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == block.GetHash());
    BOOST_REQUIRE_EQUAL(chainActive.Height(), 241);

    // a spend carrying no signature
    CScript scriptNoSig = CScript() << valtype(1, 0) << valtype(1, 0) << valtype(1, 0) << valtype(1, 0)
                                    << valtype(s.redeemScript.begin(), s.redeemScript.end());
    CMutableTransaction spend;
    spend.nVersion = 1;
    spend.vin.resize(1);
    spend.vout.resize(1);
    spend.vout[0].nValue = fund.vout[0].nValue - COIN;
    spend.vout[0].scriptPubKey = scriptCoinbase;

    // connects in block 242, where the opcode does nothing
    spend.vin[0].prevout = COutPoint(fund.GetHash(), 0);
    spend.vin[0].scriptSig = scriptNoSig;
    block = CreateAndProcessBlock(std::vector<CMutableTransaction>(1, spend), scriptCoinbase);
    BOOST_CHECK(chainActive.Tip()->GetBlockHash() == block.GetHash());
    BOOST_CHECK_EQUAL(chainActive.Height(), 242);

    // and is refused in block 243
    spend.vin[0].prevout = COutPoint(fund.GetHash(), 1);
    block = CreateAndProcessBlock(std::vector<CMutableTransaction>(1, spend), scriptCoinbase);
    BOOST_CHECK(chainActive.Tip()->GetBlockHash() != block.GetHash());
    BOOST_CHECK_EQUAL(chainActive.Height(), 242);

    // where the signed spend connects
    s.tx = spend;
    s.tx.vin[0].scriptSig = CScript();
    s.amount = fund.vout[1].nValue;
    s.sig = s.Sign();
    s.tx.vin[0].scriptSig = PQSpend::ScriptSig(s.sig, s.key.GetPubKey(), s.redeemScript);
    block = CreateAndProcessBlock(std::vector<CMutableTransaction>(1, s.tx), scriptCoinbase);
    BOOST_CHECK(chainActive.Tip()->GetBlockHash() == block.GetHash());
    BOOST_CHECK_EQUAL(chainActive.Height(), 243);

    UpdateRegtestCheckSigPQHeight(0);
}

BOOST_AUTO_TEST_SUITE_END()
