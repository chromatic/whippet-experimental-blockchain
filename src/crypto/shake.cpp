// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "crypto/shake.h"

#include <string.h>

namespace
{
const uint64_t RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};
inline uint64_t Rol(uint64_t v, int n) { return (v << n) | (v >> (64 - n)); }

/** Keccak-f[1600] (FIPS 202): two rounds per pass, a to e and back, one plane at a time. */
void KeccakF(uint64_t s[25])
{
    uint64_t a0 = s[0], a1 = s[1], a2 = s[2], a3 = s[3], a4 = s[4], a5 = s[5], a6 = s[6], a7 = s[7], a8 = s[8], a9 = s[9], a10 = s[10], a11 = s[11], a12 = s[12], a13 = s[13], a14 = s[14], a15 = s[15], a16 = s[16], a17 = s[17], a18 = s[18], a19 = s[19], a20 = s[20], a21 = s[21], a22 = s[22], a23 = s[23], a24 = s[24];
    uint64_t e0, e1, e2, e3, e4, e5, e6, e7, e8, e9, e10, e11, e12, e13, e14, e15, e16, e17, e18, e19, e20, e21, e22, e23, e24;
    uint64_t c0, c1, c2, c3, c4, d0, d1, d2, d3, d4, b0, b1, b2, b3, b4;
    for (int round = 0; round < 24; round += 2) {
        c0 = a0 ^ a5 ^ a10 ^ a15 ^ a20;
        c1 = a1 ^ a6 ^ a11 ^ a16 ^ a21;
        c2 = a2 ^ a7 ^ a12 ^ a17 ^ a22;
        c3 = a3 ^ a8 ^ a13 ^ a18 ^ a23;
        c4 = a4 ^ a9 ^ a14 ^ a19 ^ a24;
        d0 = c4 ^ Rol(c1, 1);
        d1 = c0 ^ Rol(c2, 1);
        d2 = c1 ^ Rol(c3, 1);
        d3 = c2 ^ Rol(c4, 1);
        d4 = c3 ^ Rol(c0, 1);
        b0 = a0 ^ d0;
        b1 = Rol(a6 ^ d1, 44);
        b2 = Rol(a12 ^ d2, 43);
        b3 = Rol(a18 ^ d3, 21);
        b4 = Rol(a24 ^ d4, 14);
        e0 = b0 ^ (~b1 & b2) ^ RC[round];
        e1 = b1 ^ (~b2 & b3);
        e2 = b2 ^ (~b3 & b4);
        e3 = b3 ^ (~b4 & b0);
        e4 = b4 ^ (~b0 & b1);
        b0 = Rol(a3 ^ d3, 28);
        b1 = Rol(a9 ^ d4, 20);
        b2 = Rol(a10 ^ d0, 3);
        b3 = Rol(a16 ^ d1, 45);
        b4 = Rol(a22 ^ d2, 61);
        e5 = b0 ^ (~b1 & b2);
        e6 = b1 ^ (~b2 & b3);
        e7 = b2 ^ (~b3 & b4);
        e8 = b3 ^ (~b4 & b0);
        e9 = b4 ^ (~b0 & b1);
        b0 = Rol(a1 ^ d1, 1);
        b1 = Rol(a7 ^ d2, 6);
        b2 = Rol(a13 ^ d3, 25);
        b3 = Rol(a19 ^ d4, 8);
        b4 = Rol(a20 ^ d0, 18);
        e10 = b0 ^ (~b1 & b2);
        e11 = b1 ^ (~b2 & b3);
        e12 = b2 ^ (~b3 & b4);
        e13 = b3 ^ (~b4 & b0);
        e14 = b4 ^ (~b0 & b1);
        b0 = Rol(a4 ^ d4, 27);
        b1 = Rol(a5 ^ d0, 36);
        b2 = Rol(a11 ^ d1, 10);
        b3 = Rol(a17 ^ d2, 15);
        b4 = Rol(a23 ^ d3, 56);
        e15 = b0 ^ (~b1 & b2);
        e16 = b1 ^ (~b2 & b3);
        e17 = b2 ^ (~b3 & b4);
        e18 = b3 ^ (~b4 & b0);
        e19 = b4 ^ (~b0 & b1);
        b0 = Rol(a2 ^ d2, 62);
        b1 = Rol(a8 ^ d3, 55);
        b2 = Rol(a14 ^ d4, 39);
        b3 = Rol(a15 ^ d0, 41);
        b4 = Rol(a21 ^ d1, 2);
        e20 = b0 ^ (~b1 & b2);
        e21 = b1 ^ (~b2 & b3);
        e22 = b2 ^ (~b3 & b4);
        e23 = b3 ^ (~b4 & b0);
        e24 = b4 ^ (~b0 & b1);

        c0 = e0 ^ e5 ^ e10 ^ e15 ^ e20;
        c1 = e1 ^ e6 ^ e11 ^ e16 ^ e21;
        c2 = e2 ^ e7 ^ e12 ^ e17 ^ e22;
        c3 = e3 ^ e8 ^ e13 ^ e18 ^ e23;
        c4 = e4 ^ e9 ^ e14 ^ e19 ^ e24;
        d0 = c4 ^ Rol(c1, 1);
        d1 = c0 ^ Rol(c2, 1);
        d2 = c1 ^ Rol(c3, 1);
        d3 = c2 ^ Rol(c4, 1);
        d4 = c3 ^ Rol(c0, 1);
        b0 = e0 ^ d0;
        b1 = Rol(e6 ^ d1, 44);
        b2 = Rol(e12 ^ d2, 43);
        b3 = Rol(e18 ^ d3, 21);
        b4 = Rol(e24 ^ d4, 14);
        a0 = b0 ^ (~b1 & b2) ^ RC[round + 1];
        a1 = b1 ^ (~b2 & b3);
        a2 = b2 ^ (~b3 & b4);
        a3 = b3 ^ (~b4 & b0);
        a4 = b4 ^ (~b0 & b1);
        b0 = Rol(e3 ^ d3, 28);
        b1 = Rol(e9 ^ d4, 20);
        b2 = Rol(e10 ^ d0, 3);
        b3 = Rol(e16 ^ d1, 45);
        b4 = Rol(e22 ^ d2, 61);
        a5 = b0 ^ (~b1 & b2);
        a6 = b1 ^ (~b2 & b3);
        a7 = b2 ^ (~b3 & b4);
        a8 = b3 ^ (~b4 & b0);
        a9 = b4 ^ (~b0 & b1);
        b0 = Rol(e1 ^ d1, 1);
        b1 = Rol(e7 ^ d2, 6);
        b2 = Rol(e13 ^ d3, 25);
        b3 = Rol(e19 ^ d4, 8);
        b4 = Rol(e20 ^ d0, 18);
        a10 = b0 ^ (~b1 & b2);
        a11 = b1 ^ (~b2 & b3);
        a12 = b2 ^ (~b3 & b4);
        a13 = b3 ^ (~b4 & b0);
        a14 = b4 ^ (~b0 & b1);
        b0 = Rol(e4 ^ d4, 27);
        b1 = Rol(e5 ^ d0, 36);
        b2 = Rol(e11 ^ d1, 10);
        b3 = Rol(e17 ^ d2, 15);
        b4 = Rol(e23 ^ d3, 56);
        a15 = b0 ^ (~b1 & b2);
        a16 = b1 ^ (~b2 & b3);
        a17 = b2 ^ (~b3 & b4);
        a18 = b3 ^ (~b4 & b0);
        a19 = b4 ^ (~b0 & b1);
        b0 = Rol(e2 ^ d2, 62);
        b1 = Rol(e8 ^ d3, 55);
        b2 = Rol(e14 ^ d4, 39);
        b3 = Rol(e15 ^ d0, 41);
        b4 = Rol(e21 ^ d1, 2);
        a20 = b0 ^ (~b1 & b2);
        a21 = b1 ^ (~b2 & b3);
        a22 = b2 ^ (~b3 & b4);
        a23 = b3 ^ (~b4 & b0);
        a24 = b4 ^ (~b0 & b1);
    }
    s[0] = a0;
    s[1] = a1;
    s[2] = a2;
    s[3] = a3;
    s[4] = a4;
    s[5] = a5;
    s[6] = a6;
    s[7] = a7;
    s[8] = a8;
    s[9] = a9;
    s[10] = a10;
    s[11] = a11;
    s[12] = a12;
    s[13] = a13;
    s[14] = a14;
    s[15] = a15;
    s[16] = a16;
    s[17] = a17;
    s[18] = a18;
    s[19] = a19;
    s[20] = a20;
    s[21] = a21;
    s[22] = a22;
    s[23] = a23;
    s[24] = a24;
}
} // namespace

const size_t CShake::SHAKE128_RATE;
const size_t CShake::SHAKE256_RATE;

CShake::CShake(size_t rateIn) : rate(rateIn), pos(0), squeezing(false)
{
    memset(s, 0, sizeof(s));
}

void CShake::Absorb(const unsigned char* in, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        s[pos / 8] ^= (uint64_t)in[i] << (8 * (pos % 8));
        if (++pos == rate) {
            KeccakF(s);
            pos = 0;
        }
    }
}

void CShake::Squeeze(unsigned char* out, size_t len)
{
    if (!squeezing) {
        s[pos / 8] ^= (uint64_t)0x1f << (8 * (pos % 8));
        s[(rate - 1) / 8] ^= (uint64_t)0x80 << (8 * ((rate - 1) % 8));
        pos = rate;
        squeezing = true;
    }
    for (size_t i = 0; i < len;) {
        if (pos == rate) {
            KeccakF(s);
            pos = 0;
        }
        if (pos % 8 == 0 && len - i >= 8) {
            // Whole lane, little-endian.
            const uint64_t lane = s[pos / 8];
            for (int b = 0; b < 8; b++)
                out[i + b] = (unsigned char)(lane >> (8 * b));
            i += 8;
            pos += 8;
        } else {
            out[i++] = (unsigned char)(s[pos / 8] >> (8 * (pos % 8)));
            pos++;
        }
    }
}
