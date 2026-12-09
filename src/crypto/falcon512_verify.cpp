// Copyright (c) 2017-2019 Falcon Project
// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// Falcon-512 verification only. This is the first 212 lines of src/crypto/falcon512.cpp
// from pq/checksigpq-inhouse at fce1416 (xanimo/whippet),
// with the signing, key generation, FFT, and floating-point includes dropped. They
// are not needed to verify. Do not edit it here. Take changes from upstream.

#include "crypto/falcon512_verify.h"

#include "crypto/shake.h"

#include <stdint.h>
#include <string.h>

namespace
{
const uint32_t Q = 12289;
const unsigned int N = 512, LOGN = 9;
const size_t NONCE = 40;
const uint32_t BOUND = 34034726; // floor(beta^2)

/** [0, 2q) to [0, q) without a branch. */
inline uint32_t Reduce(uint32_t t)
{
    t -= Q;
    return t + (Q & (0 - (t >> 31)));
}

inline uint32_t AddQ(uint32_t a, uint32_t b) { return Reduce(a + b); }
inline uint32_t SubQ(uint32_t a, uint32_t b) { return Reduce(a + Q - b); }

/** Barrett reduction of a product below q^2 with floor(2^40 / q). */
inline uint32_t MulQ(uint32_t a, uint32_t b)
{
    const uint32_t x = a * b;
    return Reduce(x - (uint32_t)(((uint64_t)x * 89471204) >> 40) * Q);
}

uint32_t PowQ(uint32_t base, uint32_t e)
{
    uint32_t r = 1;
    for (; e; e >>= 1) {
        if (e & 1) r = MulQ(r, base);
        base = MulQ(base, base);
    }
    return r;
}

/** z[m] = psi^BitRev9(m) for a primitive 1024th root of unity psi; ninv = 512^-1. */
struct Roots {
    uint32_t z[N];
    uint32_t ninv;
    Roots()
    {
        uint32_t psi = 0;
        for (uint32_t g = 2; PowQ(psi, N) != Q - 1; g++)
            psi = PowQ(g, (Q - 1) / (2 * N));
        for (unsigned int m = 0; m < N; m++) {
            unsigned int rev = 0;
            for (unsigned int b = 0; b < LOGN; b++)
                rev |= ((m >> b) & 1) << (LOGN - 1 - b);
            z[m] = PowQ(psi, rev);
        }
        ninv = PowQ(N, Q - 2);
    }
};

const Roots& GetRoots()
{
    static const Roots roots;
    return roots;
}

/** Negacyclic NTT over Z_q[x]/(x^512 + 1). */
void NTT(uint32_t w[N])
{
    const uint32_t* z = GetRoots().z;
    unsigned int m = 0;
    for (unsigned int len = N / 2; len >= 1; len >>= 1) {
        for (unsigned int start = 0; start < N; start += 2 * len) {
            const uint32_t zeta = z[++m];
            for (unsigned int j = start; j < start + len; j++) {
                uint32_t t = MulQ(zeta, w[j + len]);
                w[j + len] = SubQ(w[j], t);
                w[j] = AddQ(w[j], t);
            }
        }
    }
}

void InvNTT(uint32_t w[N])
{
    const Roots& roots = GetRoots();
    unsigned int m = N;
    for (unsigned int len = 1; len < N; len <<= 1) {
        for (unsigned int start = 0; start < N; start += 2 * len) {
            const uint32_t zeta = Q - roots.z[--m];
            for (unsigned int j = start; j < start + len; j++) {
                uint32_t t = w[j];
                w[j] = AddQ(t, w[j + len]);
                w[j + len] = MulQ(zeta, SubQ(t, w[j + len]));
            }
        }
    }
    for (unsigned int j = 0; j < N; j++)
        w[j] = MulQ(roots.ninv, w[j]);
}

/** Big-endian bit reader that fails past the end. */
class BitReader
{
    const unsigned char* buf;
    size_t bits, pos;

public:
    BitReader(const unsigned char* bufIn, size_t len) : buf(bufIn), bits(len * 8), pos(0) {}
    bool Read(unsigned int n, uint32_t& out)
    {
        if (bits - pos < n) return false;
        out = 0;
        for (unsigned int i = 0; i < n; i++, pos++)
            out = (out << 1) | ((buf[pos / 8] >> (7 - pos % 8)) & 1);
        return true;
    }
    /** Bytes touched so far, or 0 if the last one has a set bit left unread. */
    size_t Finish() const
    {
        if (pos % 8 && (buf[pos / 8] & (0xff >> (pos % 8)))) return 0;
        return (pos + 7) / 8;
    }
};

/** Decompress s2 (specification algorithm 18). Returns the bytes used, or 0. */
size_t Decompress(uint32_t s2[N], uint32_t& norm, const unsigned char* in, size_t len)
{
    BitReader r(in, len);
    norm = 0;
    for (unsigned int i = 0; i < N; i++) {
        uint32_t head, bit;
        if (!r.Read(8, head)) return 0;
        uint32_t mag = head & 127;
        for (;;) {
            if (!r.Read(1, bit)) return 0;
            if (bit) break;
            mag += 128;
            if (mag > 2047) return 0;
        }
        const bool neg = (head & 128) != 0;
        if (neg && mag == 0) return 0; // -0 has one encoding
        s2[i] = neg ? Q - mag : mag;
        norm += mag * mag;
    }
    return r.Finish();
}

/** c = HashToPoint(nonce || msg) (algorithm 3). Not constant time: both are public. */
void HashToPoint(uint32_t c[N], const unsigned char* nonce, const unsigned char* msg, size_t msglen)
{
    CShake shake(CShake::SHAKE256_RATE);
    shake.Absorb(nonce, NONCE);
    if (msglen) shake.Absorb(msg, msglen);
    for (unsigned int i = 0; i < N;) {
        unsigned char b[2];
        shake.Squeeze(b, 2);
        const uint32_t t = ((uint32_t)b[0] << 8) | b[1];
        if (t < 5 * Q) c[i++] = t % Q;
    }
}
} // namespace

bool Falcon512Verify(const unsigned char* pk, size_t pklen,
                     const unsigned char* msg, size_t msglen,
                     const unsigned char* sig, size_t siglen)
{
    if (pklen != FALCON512_VERIFY_PUBLICKEY_BYTES || pk[0] != LOGN) return false;
    if (siglen <= 1 + NONCE || sig[0] != 0x30 + LOGN) return false;

    // h: 512 coefficients of 14 bits, each below q.
    uint32_t h[N];
    BitReader keyBits(pk + 1, pklen - 1);
    for (unsigned int i = 0; i < N; i++) {
        if (!keyBits.Read(14, h[i]) || h[i] >= Q) return false;
    }

    uint32_t s2[N], norm;
    const unsigned char* body = sig + 1 + NONCE;
    const size_t bodyLen = siglen - 1 - NONCE;
    size_t used = Decompress(s2, norm, body, bodyLen);
    if (used == 0) return false;
    if (used != bodyLen) {
        if (siglen != FALCON512_VERIFY_PADDED_SIG_BYTES) return false;
        for (; used < bodyLen; used++)
            if (body[used] != 0) return false;
    }

    uint32_t c[N];
    HashToPoint(c, sig + 1, msg, msglen);

    // s1 = c - s2 h, centred. Accept if |s1|^2 + |s2|^2 <= floor(beta^2).
    NTT(s2);
    NTT(h);
    for (unsigned int i = 0; i < N; i++)
        s2[i] = MulQ(s2[i], h[i]);
    InvNTT(s2);
    uint64_t total = norm;
    for (unsigned int i = 0; i < N; i++) {
        uint32_t s1 = SubQ(c[i], s2[i]);
        if (s1 > Q / 2) s1 = Q - s1;
        total += (uint64_t)s1 * s1;
    }
    return total <= BOUND;
}
