#ifndef XOR_CRYPT_H
#define XOR_CRYPT_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint64_t k0;
    uint64_t k1;
    uint64_t enc0;
    uint64_t enc1;
    uint64_t mac0;
    uint64_t mac1;
    int initialized;
} xor_key_cache_t;

void xor_crypt_load_key(xor_key_cache_t *cache, const uint8_t key[16]);
void xor_crypt_tea_to_bytes(const uint32_t tea_key[4], uint8_t out_key[16]);

int xor_crypt_encrypt(const uint8_t *plaintext, size_t plain_len,
                      const uint8_t key[16], uint16_t cmd, uint32_t nonce,
                      uint8_t *out_ciphertext, size_t *out_cipher_len);

int xor_crypt_decrypt(const uint8_t *ciphertext, size_t cipher_len,
                      const uint8_t key[16], uint16_t cmd,
                      uint8_t *out_plaintext, size_t *out_plain_len,
                      uint32_t *out_nonce);

#ifdef __cplusplus
}
#endif

#endif
