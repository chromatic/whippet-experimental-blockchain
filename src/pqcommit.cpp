// Copyright (c) 2026 The Whippet Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "pqcommit.h"

#include "crypto/sha256.h"

#include <string.h>

namespace {

const unsigned char OP_RETURN_BYTE = 0x6a;
const unsigned char PUSH_36_BYTE = 0x24;
const size_t TAG_SIZE = 4;

struct TagEntry {
    PQScheme scheme;
    const char* tag;
};

const TagEntry TAGS[] = {
    {PQScheme::FALCON512, "FLC1"},
    {PQScheme::DILITHIUM2, "DIL2"},
};

} // namespace

const char* PQTag(PQScheme scheme)
{
    for (size_t i = 0; i < sizeof(TAGS) / sizeof(TAGS[0]); i++) {
        if (TAGS[i].scheme == scheme)
            return TAGS[i].tag;
    }
    return "";
}

uint256 PQCommitment(const std::vector<unsigned char>& pub, const std::vector<unsigned char>& sig)
{
    CSHA256 hasher;
    if (!pub.empty())
        hasher.Write(&pub[0], pub.size());
    if (!sig.empty())
        hasher.Write(&sig[0], sig.size());
    uint256 out;
    hasher.Finalize(out.begin());
    return out;
}

CScript PQCommitmentScript(PQScheme scheme, const uint256& commitment)
{
    std::vector<unsigned char> raw;
    raw.reserve(PQ_COMMIT_SCRIPT_SIZE);
    raw.push_back(OP_RETURN_BYTE);
    raw.push_back(PUSH_36_BYTE);
    const char* tag = PQTag(scheme);
    raw.insert(raw.end(), tag, tag + TAG_SIZE);
    raw.insert(raw.end(), commitment.begin(), commitment.end());
    return CScript(raw.begin(), raw.end());
}

bool PQParseCommitmentScript(const CScript& script, PQScheme& scheme, uint256& commitment)
{
    if (script.size() != PQ_COMMIT_SCRIPT_SIZE)
        return false;
    if (script[0] != OP_RETURN_BYTE || script[1] != PUSH_36_BYTE)
        return false;
    unsigned char tag[TAG_SIZE];
    for (size_t i = 0; i < TAG_SIZE; i++)
        tag[i] = script[2 + i];
    for (size_t i = 0; i < sizeof(TAGS) / sizeof(TAGS[0]); i++) {
        if (memcmp(tag, TAGS[i].tag, TAG_SIZE) == 0) {
            scheme = TAGS[i].scheme;
            for (size_t j = 0; j < 32; j++)
                commitment.begin()[j] = script[2 + TAG_SIZE + j];
            return true;
        }
    }
    return false;
}
