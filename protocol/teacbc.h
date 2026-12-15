#ifndef TEA_CBC_H
#define TEA_CBC_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

int tea_cbc_transform(const uint8_t *data, size_t data_len, const uint32_t key[4], int decrypt, uint8_t *out);

int tea_cbc_decrypt_packet(const uint8_t *ciphertext, size_t cipher_len, const uint32_t key[4],
                           uint8_t *out_plaintext, size_t *out_plain_len);

int tea_cbc_encrypt_packet(const uint8_t *plaintext, size_t plain_len, const uint32_t key[4],
                           uint8_t *out_ciphertext, size_t *out_cipher_len);

int tea_parse_hex_key(const char *hex_str, uint32_t key[4]);

#ifdef __cplusplus
}
#endif

#endif
