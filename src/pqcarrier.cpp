// Copyright (c) 2026 The Whippet Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "pqcarrier.h"

#include "pqcommit.h"
#include "pubkey.h"
#include "script/standard.h"
#include "utilstrencodings.h"

#include <algorithm>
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
    CScript redeem = PQCarrierRedeemScript();
    s << Bytes(redeem.begin(), redeem.end());
    return s;
}

// Parts needed for a payload of this many bytes.
size_t PartsFor(size_t fullLen)
{
    return (fullLen + PART_MAX - 1) / PART_MAX;
}

bool Valid(const PQPayload& p)
{
    if (p.pubkey.size() != PQPubKeySize(p.scheme) || p.sig.empty())
        return false;
    return p.pubkey.size() + p.sig.size() <= PQ_CARRIER_FULL_LEN_MAX;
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

    CScript redeem = PQCarrierRedeemScript();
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

CScript PQCarrierRedeemScript()
{
    CScript s;
    for (int i = 0; i < 5; i++)
        s << OP_DROP;
    s << OP_TRUE;
    return s;
}

CScript PQCarrierOutputScript()
{
    return GetScriptForDestination(CScriptID(PQCarrierRedeemScript()));
}

size_t PQCarrierPartCount(const PQPayload& payload)
{
    if (!Valid(payload))
        return 0;
    return PartsFor(payload.pubkey.size() + payload.sig.size());
}

std::vector<CScript> PQCarrierScriptSigs(const PQPayload& payload)
{
    std::vector<CScript> parts;
    const size_t count = PQCarrierPartCount(payload);
    if (count == 0)
        return parts;

    Bytes all(payload.pubkey);
    all.insert(all.end(), payload.sig.begin(), payload.sig.end());
    const std::string tag8 = Tag8(payload.scheme);
    for (size_t i = 0; i < count; i++) {
        const size_t off = i * PART_MAX;
        const size_t end = std::min(off + PART_MAX, all.size());
        parts.push_back(BuildPart(tag8, MakeHeader(i, count, payload.pubkey.size(), all.size()), Bytes(all.begin() + off, all.begin() + end)));
    }
    return parts;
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
