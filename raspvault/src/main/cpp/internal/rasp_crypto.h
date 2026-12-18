//
// Created by Vishal on 17/12/26.
//

#ifndef RASP_CRYPTO_H
#define RASP_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

namespace rasp {

    void sha256(const uint8_t* data, size_t len, uint8_t out[32]);

    void hmac_sha256(const uint8_t* key, size_t key_len,
            const uint8_t* msg, size_t msg_len,
            uint8_t out[32]);

    void hmac_ctr_xor(const uint8_t enc_key[32],
            const uint8_t nonce[16],
            const uint8_t* in,
            uint8_t* out,
            size_t len);

    int ct_memcmp(const uint8_t* a, const uint8_t* b, size_t len);

    void secure_zero(void* ptr, size_t len);

} // namespace rasp

#endif // RASP_CRYPTO_H