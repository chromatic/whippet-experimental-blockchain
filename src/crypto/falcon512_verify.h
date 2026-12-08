// Copyright (c) 2026 The Dogecoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// Verification half of src/crypto/falcon512.h from pq/checksigpq-inhouse at fce1416 (xanimo/whippet).

#ifndef BITCOIN_CRYPTO_FALCON512_VERIFY_H
#define BITCOIN_CRYPTO_FALCON512_VERIFY_H

#include <stddef.h>
#include <stdint.h>

static const size_t FALCON512_VERIFY_PUBLICKEY_BYTES = 897;
static const size_t FALCON512_VERIFY_PADDED_SIG_BYTES = 666;

/**
 * Falcon-512 verification (round 3 specification, section 3.10). Handles no secrets.
 * sig is 0x39, a 40-byte nonce and the compressed s2. It must end with s2,
 * or be 666 bytes with zeros after s2.
 */
bool Falcon512Verify(const unsigned char* pk, size_t pklen,
                     const unsigned char* msg, size_t msglen,
                     const unsigned char* sig, size_t siglen);

#endif // BITCOIN_CRYPTO_FALCON512_VERIFY_H
