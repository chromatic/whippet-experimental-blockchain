// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef DOGECOIN_CRYPTO_SHAKE_H
#define DOGECOIN_CRYPTO_SHAKE_H

#include <stddef.h>
#include <stdint.h>

/** SHAKE128 and SHAKE256 (FIPS 202). Absorb any number of times, then squeeze. */
class CShake
{
    uint64_t s[25];
    size_t rate, pos;
    bool squeezing;

public:
    static const size_t SHAKE128_RATE = 168;
    static const size_t SHAKE256_RATE = 136;

    explicit CShake(size_t rateIn);
    void Absorb(const unsigned char* in, size_t len);
    void Squeeze(unsigned char* out, size_t len);
};

#endif // DOGECOIN_CRYPTO_SHAKE_H
