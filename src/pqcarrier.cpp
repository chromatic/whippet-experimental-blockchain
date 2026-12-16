// Copyright (c) 2026 The Whippet Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "pqcarrier.h"

#include "crypto/sha256.h"
#include "amount.h"
#include "pqcommit.h"
#include "pubkey.h"
#include "script/interpreter.h"
#include "script/standard.h"
#include "utilstrencodings.h"

#include <algorithm>
#include <set>
#include <sstream>

namespace {

typedef std::vector<unsigned char> Bytes;

const size_t CHUNK_MAX = 520;
const size_t CHUNKS_PER_PART = 3;
const size_t PART_MAX = CHUNK_MAX * CHUNKS_PER_PART; // 1,560
const size_t HDR_SIZE = 8;
const size_t TAG8_SIZE = 8;
const unsigned char VERSION = 0x01;
const char* const REVEAL_SUFFIX = "FULL";

std::string Tag8(PQScheme scheme)
{
    return std::string(PQTag(scheme)) + REVEAL_SUFFIX;
}

// The scheme whose reveal tag is exactly these bytes. The length check comes first:
// std::equal over a longer range would read past the end of the expected tag.
bool SchemeFromTag8(const Bytes& tag, PQScheme& scheme)
{
    if (tag.size() != TAG8_SIZE)
        return false;
    const std::vector<PQScheme>& all = PQAllSchemes();
    for (size_t i = 0; i < all.size(); i++) {
        const std::string want = Tag8(all[i]);
        if (std::equal(tag.begin(), tag.end(), want.begin())) {
            scheme = all[i];
            return true;
        }
    }
    return false;
}

Bytes MakeHeader(size_t index, size_t total, size_t pkLen, size_t fullLen)
{
    Bytes h(HDR_SIZE);
    h[0] = VERSION;
    h[1] = (unsigned char)index;
    h[2] = (unsigned char)total;
    h[3] = 0x00;
    h[4] = (unsigned char)(pkLen >> 8);
    h[5] = (unsigned char)pkLen;
    h[6] = (unsigned char)(fullLen >> 8);
    h[7] = (unsigned char)fullLen;
    return h;
}

// The version 1 redeem script. The parser reads it, and nothing builds it.
CScript RedeemV1()
{
    CScript s;
    for (int i = 0; i < 5; i++)
        s << OP_DROP;
    s << OP_TRUE;
    return s;
}

// The one place a reveal scriptSig is written. The parser re-runs this on what
// it read and requires the same bytes, so only canonical encodings are accepted.
CScript BuildPart(const std::string& tag8, const Bytes& hdr, const Bytes& data)
{
    CScript s;
    s << Bytes(tag8.begin(), tag8.end()) << hdr;
    for (size_t i = 0; i < CHUNKS_PER_PART; i++) {
        const size_t off = std::min(i * CHUNK_MAX, data.size());
        const size_t end = std::min(off + CHUNK_MAX, data.size());
        s << Bytes(data.begin() + off, data.begin() + end);
    }
    CScript redeem = RedeemV1();
    s << Bytes(redeem.begin(), redeem.end());
    return s;
}

// Parts needed for a payload of this many bytes.
size_t PartsFor(size_t fullLen)
{
    return (fullLen + PART_MAX - 1) / PART_MAX;
}

struct ParsedPart {
    PQScheme scheme;
    size_t index, total, pkLen, fullLen;
    Bytes data;
};

std::string Err(size_t part, const std::string& what)
{
    std::ostringstream ss;
    ss << "part " << part << ": " << what;
    return ss.str();
}

bool ParsePart(const CScript& s, size_t n, ParsedPart& out, std::string& error)
{
    std::vector<Bytes> pushes;
    CScript::const_iterator pc = s.begin();
    opcodetype op;
    Bytes v;
    while (pc < s.end()) {
        if (!s.GetOp(pc, op, v)) {
            error = Err(n, "truncated push");
            return false;
        }
        if (op > OP_PUSHDATA4) {
            error = Err(n, "scriptSig has a non-push opcode");
            return false;
        }
        pushes.push_back(v);
    }
    if (pushes.size() != 2 + CHUNKS_PER_PART + 1) {
        error = Err(n, "scriptSig must have exactly six pushes");
        return false;
    }

    if (!SchemeFromTag8(pushes[0], out.scheme)) {
        error = Err(n, "unknown reveal tag");
        return false;
    }

    const Bytes& hdr = pushes[1];
    if (hdr.size() != HDR_SIZE) {
        error = Err(n, "header is not 8 bytes");
        return false;
    }
    if (hdr[0] != VERSION) {
        error = Err(n, "unsupported header version");
        return false;
    }
    if (hdr[3] != 0x00) {
        error = Err(n, "reserved header byte is not zero");
        return false;
    }
    out.index = hdr[1];
    out.total = hdr[2];
    out.pkLen = ((size_t)hdr[4] << 8) | hdr[5];
    out.fullLen = ((size_t)hdr[6] << 8) | hdr[7];
    if (out.index >= out.total) { // also true for a total of zero
        error = Err(n, "part_index is not below part_total (indexes are zero-based)");
        return false;
    }

    out.data.clear();
    for (size_t i = 2; i < 2 + CHUNKS_PER_PART; i++) {
        if (pushes[i].size() > CHUNK_MAX) {
            error = Err(n, "chunk is larger than 520 bytes");
            return false;
        }
        out.data.insert(out.data.end(), pushes[i].begin(), pushes[i].end());
    }

    CScript redeem = RedeemV1();
    if (pushes[5] != Bytes(redeem.begin(), redeem.end())) {
        error = Err(n, "redeem script is not five OP_DROP and OP_TRUE");
        return false;
    }

    if (BuildPart(Tag8(out.scheme), hdr, out.data) != s) {
        error = Err(n, "scriptSig is not in canonical form (non-minimal push or misplaced empty chunk)");
        return false;
    }
    return true;
}

} // namespace

// The version 1 builders fail closed, as Ed's do. A v1 carrier output can be spent by anyone who sees TX_C, so
// nothing here may make one. The parser below still reads v1 reveals, such as the two on mainnet.
CScript PQCarrierRedeemScript()
{
    return CScript();
}

CScript PQCarrierOutputScript()
{
    return CScript();
}

size_t PQCarrierPartCount(const PQPayload&)
{
    return 0;
}

std::vector<CScript> PQCarrierScriptSigs(const PQPayload&)
{
    return std::vector<CScript>();
}

bool PQLooksLikeCarrierScriptSig(const CScript& scriptSig)
{
    if (scriptSig.size() < 1 + TAG8_SIZE || scriptSig[0] != TAG8_SIZE)
        return false;
    PQScheme ignored;
    return SchemeFromTag8(Bytes(scriptSig.begin() + 1, scriptSig.begin() + 1 + TAG8_SIZE), ignored);
}

bool PQParseCarrier(const std::vector<CScript>& scriptSigs, PQPayload& out, std::string& error)
{
    error.clear();
    if (scriptSigs.empty()) {
        error = "no carrier scriptSigs";
        return false;
    }

    std::vector<ParsedPart> parts(scriptSigs.size());
    for (size_t i = 0; i < scriptSigs.size(); i++) {
        if (!ParsePart(scriptSigs[i], i, parts[i], error))
            return false;
    }

    const ParsedPart& first = parts[0];
    for (size_t i = 1; i < parts.size(); i++) {
        if (parts[i].scheme != first.scheme || parts[i].total != first.total || parts[i].pkLen != first.pkLen || parts[i].fullLen != first.fullLen) {
            error = Err(i, "header or tag disagrees with part 0");
            return false;
        }
    }
    if (parts.size() != first.total) {
        std::ostringstream ss;
        ss << "carrier has " << first.total << " parts but " << parts.size() << " scriptSigs were given";
        error = ss.str();
        return false;
    }

    if (first.pkLen != PQPubKeySize(first.scheme)) {
        error = "pk_len is not the public key size for this scheme";
        return false;
    }
    if (first.pkLen >= first.fullLen) {
        error = "pk_len must be smaller than full_len (a signature is required)";
        return false;
    }
    if (PartsFor(first.fullLen) != first.total) {
        error = "part_total does not match full_len";
        return false;
    }

    std::vector<const ParsedPart*> byIndex(first.total, (const ParsedPart*)NULL);
    for (size_t i = 0; i < parts.size(); i++) {
        if (byIndex[parts[i].index]) {
            error = Err(i, "duplicate part_index");
            return false;
        }
        byIndex[parts[i].index] = &parts[i];
    }

    Bytes all;
    for (size_t i = 0; i < byIndex.size(); i++) {
        const size_t want = (i + 1 < first.total) ? PART_MAX : first.fullLen - PART_MAX * (first.total - 1);
        if (byIndex[i]->data.size() != want) {
            std::ostringstream ss;
            ss << "part_index " << i << " carries " << byIndex[i]->data.size() << " bytes, expected " << want;
            error = ss.str();
            return false;
        }
        all.insert(all.end(), byIndex[i]->data.begin(), byIndex[i]->data.end());
    }

    out.scheme = first.scheme;
    out.pubkey.assign(all.begin(), all.begin() + first.pkLen);
    out.sig.assign(all.begin() + first.pkLen, all.end());
    return true;
}


// ---- Carrier v2 ----

namespace {

const unsigned char VERSION_V2 = 0x02;
const size_t SENDER_KEY_SIZE = 33;
const size_t REDEEM_V2_SIZE = 211; // 34 (key push) + 1 (CHECKSIGVERIFY) + 5 * 35 (SHA256, 32-byte push, EQUALVERIFY) + 1 (TRUE)

// A push that passes MINIMALDATA. The vector form of CScript::operator<< always pushes a one-byte value directly,
// which the standard flags refuse for 1 to 16 and 0x81.
void PushMinimal(CScript& s, const Bytes& b)
{
    if (b.size() == 1 && b[0] >= 1 && b[0] <= 16)
        s << (opcodetype)(OP_1 + b[0] - 1);
    else if (b.size() == 1 && b[0] == 0x81)
        s << OP_1NEGATE;
    else
        s << b;
}

Bytes Sha256(const Bytes& b)
{
    Bytes h(CSHA256::OUTPUT_SIZE);
    CSHA256().Write(b.data(), b.size()).Finalize(h.data());
    return h;
}

bool ValidSenderKey(const Bytes& key)
{
    return PQValidSenderKey(key);
}

// Chunk i of a part's data: the first 445 bytes, the next 445, then the rest, so later chunks may be empty.
Bytes ChunkV2(const Bytes& data, size_t i)
{
    const size_t off = std::min(i * PQ_CARRIER_V2_CHUNK_MAX, data.size());
    const size_t end = std::min(off + PQ_CARRIER_V2_CHUNK_MAX, data.size());
    return Bytes(data.begin() + off, data.begin() + end);
}

Bytes MakeHeaderV2(size_t index, size_t total, size_t restore, size_t pkLen, size_t fullLen)
{
    Bytes h = MakeHeader(index, total, pkLen, fullLen);
    h[0] = VERSION_V2;
    h[3] = (unsigned char)restore;
    return h;
}

CScript RedeemV2(const Bytes& senderKey, const Bytes& tag8, const Bytes& hdr, const Bytes& data)
{
    const Bytes* checked[5] = {NULL, NULL, NULL, &hdr, &tag8};
    const Bytes c2 = ChunkV2(data, 2), c1 = ChunkV2(data, 1), c0 = ChunkV2(data, 0);
    checked[0] = &c2;
    checked[1] = &c1;
    checked[2] = &c0;
    CScript s;
    s << senderKey << OP_CHECKSIGVERIFY;
    for (int i = 0; i < 5; i++)
        s << OP_SHA256 << Sha256(*checked[i]) << OP_EQUALVERIFY;
    s << OP_TRUE;
    return s;
}

// The one place a v2 reveal scriptSig is written. The parser re-runs it on what it read.
CScript BuildPartV2(const std::string& tag8, const Bytes& hdr, const Bytes& data, const Bytes& senderKey, const Bytes* senderSig)
{
    const Bytes tag(tag8.begin(), tag8.end());
    const CScript redeem = RedeemV2(senderKey, tag, hdr, data);
    CScript s;
    PushMinimal(s, tag);
    PushMinimal(s, hdr);
    for (size_t i = 0; i < CHUNKS_PER_PART; i++)
        PushMinimal(s, ChunkV2(data, i));
    if (senderSig)
        PushMinimal(s, *senderSig);
    PushMinimal(s, Bytes(redeem.begin(), redeem.end()));
    return s;
}

// The parts of a build request that every v2 builder checks, and what they work out.
struct PartPlan {
    std::string tag8;
    Bytes hdr, data;
};

bool PlanPartV2(PQScheme scheme, const Bytes& pubkey, const Bytes& sig, size_t partIndex, unsigned restoreIndex, const Bytes& senderKey, PartPlan& plan)
{
    const size_t fullLen = pubkey.size() + sig.size();
    const size_t total = PQCarrierPartCountV2(fullLen);
    if (pubkey.empty() || sig.empty() || total == 0 || partIndex >= total || restoreIndex > 255 || !ValidSenderKey(senderKey))
        return false;
    Bytes all(pubkey);
    all.insert(all.end(), sig.begin(), sig.end());
    const size_t off = partIndex * PQ_CARRIER_V2_PART_MAX;
    plan.tag8 = Tag8(scheme);
    plan.hdr = MakeHeaderV2(partIndex, total, restoreIndex, pubkey.size(), fullLen);
    plan.data.assign(all.begin() + off, all.begin() + std::min(off + PQ_CARRIER_V2_PART_MAX, all.size()));
    return true;
}

bool PartError(std::string& error, const std::string& what)
{
    error = what;
    return false;
}

// The pushes of a v2 scriptSig as the stack sees them: OP_1 to OP_16 and OP_1NEGATE give their one-byte value.
bool SplitPushesV2(const CScript& s, std::vector<Bytes>& pushes, std::string& error)
{
    pushes.clear();
    CScript::const_iterator pc = s.begin();
    opcodetype op;
    Bytes v;
    while (pc < s.end()) {
        if (!s.GetOp(pc, op, v))
            return PartError(error, "truncated push");
        if (op == OP_1NEGATE)
            v.assign(1, 0x81);
        else if (op >= OP_1 && op <= OP_16)
            v.assign(1, (unsigned char)(op - OP_1 + 1));
        else if (op > OP_PUSHDATA4)
            return PartError(error, "scriptSig has a non-push opcode");
        pushes.push_back(v);
    }
    return true;
}

} // namespace

size_t PQCarrierPartCountV2(size_t fullLen)
{
    if (fullLen == 0 || fullLen > PQ_CARRIER_FULL_LEN_MAX)
        return 0;
    return (fullLen + PQ_CARRIER_V2_PART_MAX - 1) / PQ_CARRIER_V2_PART_MAX;
}

bool PQCarrierPartRedeemScriptV2(PQScheme scheme, const Bytes& pubkey, const Bytes& sig, size_t partIndex, unsigned restoreIndex,
                                 const Bytes& senderPubKey, CScript& redeemOut)
{
    PartPlan plan;
    if (!PlanPartV2(scheme, pubkey, sig, partIndex, restoreIndex, senderPubKey, plan))
        return false;
    redeemOut = RedeemV2(senderPubKey, Bytes(plan.tag8.begin(), plan.tag8.end()), plan.hdr, plan.data);
    return true;
}

bool PQCarrierPartScriptSigV2(PQScheme scheme, const Bytes& pubkey, const Bytes& sig, size_t partIndex, unsigned restoreIndex,
                              const Bytes& senderPubKey, const Bytes& senderSig, CScript& scriptSigOut)
{
    PartPlan plan;
    if (!PlanPartV2(scheme, pubkey, sig, partIndex, restoreIndex, senderPubKey, plan))
        return false;
    if (senderSig.empty() || senderSig.back() != SIGHASH_ALL)
        return false;
    CScript s = BuildPartV2(plan.tag8, plan.hdr, plan.data, senderPubKey, &senderSig);
    if (s.size() > PQ_CARRIER_V2_SCRIPTSIG_MAX)
        return false;
    scriptSigOut = s;
    return true;
}

bool PQParseCarrierPartV2(const CScript& s, PQCarrierPartV2& out, std::string& error)
{
    error.clear();
    if (s.size() > PQ_CARRIER_V2_SCRIPTSIG_MAX)
        return PartError(error, "scriptSig is larger than 1650 bytes");

    std::vector<Bytes> pushes;
    if (!SplitPushesV2(s, pushes, error))
        return false;
    if (pushes.size() != 2 + CHUNKS_PER_PART + 2)
        return PartError(error, "scriptSig must have exactly seven pushes");

    PQCarrierPartV2 part;
    if (!SchemeFromTag8(pushes[0], part.scheme))
        return PartError(error, "unknown reveal tag");

    const Bytes& hdr = pushes[1];
    if (hdr.size() != HDR_SIZE)
        return PartError(error, "header is not 8 bytes");
    if (hdr[0] != VERSION_V2)
        return PartError(error, "unsupported header version (carrier v2 is version 2)");
    PQCarrierHeader& h = part.header;
    h.version = hdr[0];
    h.part_index = hdr[1];
    h.part_total = hdr[2];
    h.restore_index = hdr[3];
    h.pk_len = ((unsigned)hdr[4] << 8) | hdr[5];
    h.full_len = ((unsigned)hdr[6] << 8) | hdr[7];
    if (h.part_index >= h.part_total)
        return PartError(error, "part_index is not below part_total (indexes are zero-based)");

    for (size_t i = 2; i < 2 + CHUNKS_PER_PART; i++) {
        if (pushes[i].size() > PQ_CARRIER_V2_CHUNK_MAX)
            return PartError(error, "chunk is larger than 445 bytes");
        part.data.insert(part.data.end(), pushes[i].begin(), pushes[i].end());
    }

    part.senderSig = pushes[5];
    if (part.senderSig.empty() || part.senderSig.back() != SIGHASH_ALL)
        return PartError(error, "sender signature does not end in SIGHASH_ALL");

    if (h.pk_len >= h.full_len)
        return PartError(error, "pk_len must be smaller than full_len (a signature is required)");
    if (PQCarrierPartCountV2(h.full_len) != h.part_total)
        return PartError(error, "part_total does not match full_len");
    const size_t want = (h.part_index + 1 < h.part_total) ? PQ_CARRIER_V2_PART_MAX : h.full_len - PQ_CARRIER_V2_PART_MAX * (h.part_total - 1);
    if (part.data.size() != want) {
        std::ostringstream ss;
        ss << "part carries " << part.data.size() << " bytes, expected " << want;
        return PartError(error, ss.str());
    }

    const Bytes& redeem = pushes[6];
    if (redeem.size() != REDEEM_V2_SIZE || redeem[0] != SENDER_KEY_SIZE)
        return PartError(error, "redeem script is not the 211-byte v2 carrier script");
    part.senderPubKey.assign(redeem.begin() + 1, redeem.begin() + 1 + SENDER_KEY_SIZE);
    if (!ValidSenderKey(part.senderPubKey))
        return PartError(error, "sender key in the redeem script is not a valid compressed public key");
    const CScript expected = RedeemV2(part.senderPubKey, pushes[0], hdr, part.data);
    if (Bytes(expected.begin(), expected.end()) != redeem)
        return PartError(error, "redeem script does not match the pushed data");
    part.redeem = CScript(redeem.begin(), redeem.end());

    if (BuildPartV2(Tag8(part.scheme), hdr, part.data, part.senderPubKey, &part.senderSig) != s)
        return PartError(error, "scriptSig is not in canonical form (non-minimal push or misplaced empty chunk)");

    out = part;
    return true;
}


// ---- Carrier v2: payloads and TX_BASE ----

namespace {

// The parts of a v2 carrier, put together. Returns false with an error. out and header are set only on success.
bool AssembleV2(const std::vector<PQCarrierPartV2>& parts, PQPayload& out, PQCarrierHeader& header, std::string& error)
{
    if (parts.empty())
        return PartError(error, "no carrier scriptSigs");
    const PQCarrierPartV2& first = parts[0];
    for (size_t i = 1; i < parts.size(); i++) {
        const PQCarrierHeader& h = parts[i].header;
        if (parts[i].scheme != first.scheme || h.part_total != first.header.part_total || h.restore_index != first.header.restore_index ||
            h.pk_len != first.header.pk_len || h.full_len != first.header.full_len)
            return PartError(error, Err(i, "header or tag disagrees with part 0"));
    }
    if (parts.size() != first.header.part_total) {
        std::ostringstream ss;
        ss << "carrier has " << first.header.part_total << " parts but " << parts.size() << " scriptSigs were given";
        return PartError(error, ss.str());
    }
    if (first.header.pk_len != PQPubKeySize(first.scheme))
        return PartError(error, "pk_len is not the public key size for this scheme");

    std::vector<const PQCarrierPartV2*> byIndex(first.header.part_total, (const PQCarrierPartV2*)NULL);
    for (size_t i = 0; i < parts.size(); i++) {
        if (byIndex[parts[i].header.part_index])
            return PartError(error, Err(i, "duplicate part_index"));
        byIndex[parts[i].header.part_index] = &parts[i];
    }
    Bytes all;
    for (size_t i = 0; i < byIndex.size(); i++)
        all.insert(all.end(), byIndex[i]->data.begin(), byIndex[i]->data.end());
    // Each part's length was checked against full_len when it parsed, so the total is full_len.
    out.scheme = first.scheme;
    out.pubkey.assign(all.begin(), all.begin() + first.header.pk_len);
    out.sig.assign(all.begin() + first.header.pk_len, all.end());
    header = first.header;
    header.part_index = 0;
    return true;
}

bool HasDuplicateOutpoint(const CTransaction& tx)
{
    std::set<COutPoint> seen;
    for (size_t i = 0; i < tx.vin.size(); i++)
        if (!seen.insert(tx.vin[i].prevout).second)
            return true;
    return false;
}

} // namespace

bool PQParseCarrierV2(const std::vector<CScript>& scriptSigs, PQPayload& payload, PQCarrierHeader& header, std::string& error)
{
    error.clear();
    std::vector<PQCarrierPartV2> parts(scriptSigs.size());
    for (size_t i = 0; i < scriptSigs.size(); i++) {
        std::string e;
        if (!PQParseCarrierPartV2(scriptSigs[i], parts[i], e))
            return PartError(error, Err(i, e));
    }
    PQPayload p;
    PQCarrierHeader h;
    if (!AssembleV2(parts, p, h, error))
        return false;
    payload = p;
    header = h;
    return true;
}

bool PQCheckInput0(const CTransaction& txc, const CScript& previousScript)
{
    if (txc.vin.empty())
        return false;
    const CScript& script = txc.vin[0].scriptSig;
    CScript::const_iterator pc = script.begin();
    opcodetype op;
    Bytes sig, key;
    // Two direct pushes and nothing else: a DER signature of 9 to 73 bytes that ends in SIGHASH_ALL, then a compressed key.
    if (!script.GetOp(pc, op, sig) || op != sig.size() || sig.size() < 9 || sig.size() > 73 || sig.back() != SIGHASH_ALL)
        return false;
    if (!script.GetOp(pc, op, key) || op != key.size() || pc != script.end() || key.size() != 33 || (key[0] != 2 && key[0] != 3))
        return false;
    return previousScript == GetScriptForDestination(CPubKey(key).GetID());
}

bool PQVerifyAndReconstructTxBaseV2(const CTransaction& txc, const CTransaction& txr, PQPayload& payload, PQCarrierHeader& header,
                                    CMutableTransaction& txBase, CAmount& carrierCost, std::string& error)
{
    error.clear();
    if (txc.vin.empty() || txc.vout.empty())
        return PartError(error, "TX_C has no inputs or no outputs");
    if (txr.vin.empty())
        return PartError(error, "TX_R has no inputs");
    if (HasDuplicateOutpoint(txc))
        return PartError(error, "TX_C spends an outpoint twice");
    if (HasDuplicateOutpoint(txr))
        return PartError(error, "TX_R spends an outpoint twice");

    // One commitment output, above output 0, worth nothing, with only carriers after it.
    size_t commitIndex = 0;
    size_t commitments = 0;
    PQScheme commitScheme = PQScheme::FALCON512;
    uint256 commitment;
    for (size_t i = 0; i < txc.vout.size(); i++) {
        PQScheme scheme;
        uint256 c;
        if (PQParseCommitmentScript(txc.vout[i].scriptPubKey, scheme, c)) {
            commitIndex = i;
            commitScheme = scheme;
            commitment = c;
            commitments++;
        }
    }
    if (commitments != 1 || commitIndex == 0 || txc.vout[commitIndex].nValue != 0 || commitIndex + 1 >= txc.vout.size())
        return PartError(error, "TX_C must have exactly one commitment output, worth 0, after output 0 and before at least one carrier");
    const size_t carriers = txc.vout.size() - commitIndex - 1;
    if (carriers > 255)
        return PartError(error, "TX_C has more than 255 carrier outputs");

    const uint256 txcHash = txc.GetHash();
    std::vector<PQCarrierPartV2> parts;
    std::vector<size_t> carrierOutputs;
    for (size_t i = 0; i < txr.vin.size(); i++) {
        const COutPoint& prevout = txr.vin[i].prevout;
        if (prevout.hash != txcHash || prevout.n <= commitIndex || prevout.n >= txc.vout.size())
            continue; // not one of TX_C's carriers
        PQCarrierPartV2 part;
        std::string e;
        if (!PQParseCarrierPartV2(txr.vin[i].scriptSig, part, e))
            return PartError(error, Err(i, e));
        if (txc.vout[prevout.n].scriptPubKey != GetScriptForDestination(CScriptID(part.redeem)))
            return PartError(error, Err(i, "carrier output does not pay to the part's redeem script"));
        if (!MoneyRange(txc.vout[prevout.n].nValue))
            return PartError(error, Err(i, "carrier value is outside the money range"));
        parts.push_back(part);
        carrierOutputs.push_back(prevout.n);
    }
    if (parts.size() != carriers) {
        std::ostringstream ss;
        ss << "TX_R spends " << parts.size() << " carrier outputs but TX_C has " << carriers;
        return PartError(error, ss.str());
    }

    PQPayload p;
    PQCarrierHeader h;
    if (!AssembleV2(parts, p, h, error))
        return false;
    if (p.scheme != commitScheme)
        return PartError(error, "the carrier's scheme is not the scheme in the commitment");
    if (PQCommitment(p.pubkey, p.sig) != commitment)
        return PartError(error, "the payload does not hash to the commitment");

    CMutableTransaction base;
    base.nVersion = txc.nVersion;
    base.nLockTime = txc.nLockTime;
    for (size_t i = 0; i < txc.vin.size(); i++)
        base.vin.push_back(CTxIn(txc.vin[i].prevout, CScript(), txc.vin[i].nSequence));
    CAmount cost = 0;
    for (size_t i = 0; i < txc.vout.size(); i++) {
        if (i == commitIndex)
            continue;
        if (i > commitIndex) { // a carrier, because the count above matched
            cost += txc.vout[i].nValue; // each was checked to be in MoneyRange, and at most 255 of them fit in an int64
            continue;
        }
        base.vout.push_back(txc.vout[i]);
    }
    if (h.restore_index >= base.vout.size())
        return PartError(error, "restore_index is past the last TX_BASE output");
    CTxOut& restore = base.vout[h.restore_index];
    if (!MoneyRange(cost) || !MoneyRange(restore.nValue) || !MoneyRange(restore.nValue + cost))
        return PartError(error, "restored output value is outside the money range");
    restore.nValue += cost;

    payload = p;
    header = h;
    txBase = base;
    carrierCost = cost;
    return true;
}


// ---- Carrier v2: signing a reveal ----

bool PQValidSenderKey(const Bytes& key)
{
    return key.size() == SENDER_KEY_SIZE && (key[0] == 0x02 || key[0] == 0x03) && CPubKey(key).IsFullyValid();
}

Bytes PQDummySenderSigV2()
{
    Bytes sig(73, 0x01);
    sig[0] = 0x30;
    sig[1] = 0x44;
    return sig;
}

bool PQCarrierPartUnsignedScriptSigV2(PQScheme scheme, const Bytes& pubkey, const Bytes& sig, size_t partIndex, unsigned restoreIndex,
                                      const Bytes& senderPubKey, CScript& scriptSigOut)
{
    PartPlan plan;
    if (!PlanPartV2(scheme, pubkey, sig, partIndex, restoreIndex, senderPubKey, plan))
        return false;
    scriptSigOut = BuildPartV2(plan.tag8, plan.hdr, plan.data, senderPubKey, NULL);
    return true;
}

bool PQCarrierPartAddSignatureV2(const CScript& unsignedScriptSig, const Bytes& senderSig, CScript& scriptSigOut, std::string& error)
{
    error.clear();
    std::vector<Bytes> pushes;
    if (!SplitPushesV2(unsignedScriptSig, pushes, error))
        return false;
    if (pushes.size() != 2 + CHUNKS_PER_PART + 1)
        return PartError(error, "an unsigned part must have exactly six pushes (the signature goes before the redeem script)");
    CScript s;
    for (size_t i = 0; i < 2 + CHUNKS_PER_PART; i++)
        PushMinimal(s, pushes[i]);
    PushMinimal(s, senderSig);
    PushMinimal(s, pushes.back());
    PQCarrierPartV2 ignored;
    if (!PQParseCarrierPartV2(s, ignored, error))
        return false;
    scriptSigOut = s;
    return true;
}

unsigned PQCarrierScriptSigVersion(const CScript& s)
{
    // <8> TAG8 <8> HDR8: the header's first byte is the version.
    if (!PQLooksLikeCarrierScriptSig(s) || s.size() < 1 + TAG8_SIZE + 1 + HDR_SIZE || s[1 + TAG8_SIZE] != HDR_SIZE)
        return 0;
    const unsigned v = s[1 + TAG8_SIZE + 1];
    return (v == VERSION || v == VERSION_V2) ? v : 0;
}

bool PQRevealInputsV2(const CTransaction& txr, std::vector<PQRevealInputV2>& inputs, std::string& error)
{
    error.clear();
    std::vector<PQRevealInputV2> out;
    if (txr.vin.empty())
        return PartError(error, "TX_R has no inputs");
    for (size_t i = 0; i < txr.vin.size(); i++) {
        CScript signedForm;
        std::string e;
        if (!PQCarrierPartAddSignatureV2(txr.vin[i].scriptSig, PQDummySenderSigV2(), signedForm, e))
            return PartError(error, Err(i, e));
        PQCarrierPartV2 part;
        if (!PQParseCarrierPartV2(signedForm, part, e))
            return PartError(error, Err(i, e));
        PQRevealInputV2 in;
        in.redeem = part.redeem;
        in.senderKey = part.senderPubKey;
        in.sighash = SignatureHash(part.redeem, txr, i, SIGHASH_ALL, 0, SIGVERSION_BASE);
        out.push_back(in);
    }
    inputs = out;
    return true;
}

bool PQFinishRevealV2(CMutableTransaction& txr, const std::vector<Bytes>& senderSigs, std::string& error)
{
    error.clear();
    std::vector<PQRevealInputV2> inputs;
    if (!PQRevealInputsV2(CTransaction(txr), inputs, error))
        return false;
    if (senderSigs.size() != inputs.size()) {
        std::ostringstream ss;
        ss << "TX_R has " << inputs.size() << " inputs but " << senderSigs.size() << " signatures were given";
        return PartError(error, ss.str());
    }
    CMutableTransaction done(txr);
    for (size_t i = 0; i < inputs.size(); i++) {
        Bytes sig = senderSigs[i];
        // DER: 0x30, a length byte, then that many bytes. A signature made for CPubKey::Verify has no hash type byte.
        if (sig.size() < 9 || sig[0] != 0x30 || sig[1] >= 0x80)
            return PartError(error, Err(i, "signature is not DER"));
        const size_t derLen = (size_t)sig[1] + 2;
        if (sig.size() == derLen)
            sig.push_back(SIGHASH_ALL);
        else if (sig.size() != derLen + 1 || sig.back() != SIGHASH_ALL)
            return PartError(error, Err(i, "signature length does not match its DER header, or its hash type is not SIGHASH_ALL"));
        if (sig.size() > 73)
            return PartError(error, Err(i, "signature is longer than 73 bytes"));
        const Bytes der(sig.begin(), sig.end() - 1);
        if (!CPubKey(inputs[i].senderKey).Verify(inputs[i].sighash, der))
            return PartError(error, Err(i, "signature does not verify against the sender key in the redeem script"));
        if (!CPubKey::CheckLowS(der))
            return PartError(error, Err(i, "signature is not low-S, so it would not relay"));
        std::string e;
        if (!PQCarrierPartAddSignatureV2(txr.vin[i].scriptSig, sig, done.vin[i].scriptSig, e))
            return PartError(error, Err(i, e));
    }
    txr = done;
    return true;
}

bool PQContextForCarrierVersion(unsigned version, Bytes& ctx)
{
    if (version == 1) {
        ctx.clear();
        return true;
    }
    if (version == 2) {
        const std::string name = "dogecoin-pqc-commitment-v1";
        ctx.assign(name.begin(), name.end());
        return true;
    }
    return false;
}
