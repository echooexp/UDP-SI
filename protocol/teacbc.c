#include "teacbc.h"
#include <string.h>
#include <stdlib.h>

static inline uint32_t read_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void write_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFF);
    p[1] = (uint8_t)((v >> 8) & 0xFF);
    p[2] = (uint8_t)((v >> 16) & 0xFF);
    p[3] = (uint8_t)((v >> 24) & 0xFF);
}

int tea_cbc_transform(const uint8_t *data, size_t data_len, const uint32_t key[4], int decrypt, uint8_t *out) {
    if (!data || !key || !out) return -1;
    if (data_len < 16 || data_len > 4096 || (data_len & 7) != 0) return -2;

    uint32_t k0 = key[0];
    uint32_t k1 = key[1];
    uint32_t k2 = key[2];
    uint32_t k3 = key[3];

    if (decrypt) {
        uint32_t i5 = 0;
        uint32_t i6 = 0;
        uint32_t i7 = 0;
        uint32_t i8 = 0;
        for (size_t i = 0; i < data_len; i += 8) {
            uint32_t g = read_le32(data + i);
            uint32_t g2 = read_le32(data + i + 4);
            i5 ^= g;
            i6 ^= g2;
            uint32_t sum_val = 0xE3779B90U;
            for (int r = 0; r < 16; r++) {
                i6 -= (((i5 << 4) + k2) ^ (i5 + sum_val)) ^ ((i5 >> 5) + k3);
                i5 -= (((i6 << 4) + k0) ^ (i6 + sum_val)) ^ ((i6 >> 5) + k1);
                sum_val += 0x61C88647U;
            }
            write_le32(out + i, i5 ^ i7);
            write_le32(out + i + 4, i6 ^ i8);
            i7 = g;
            i8 = g2;
        }
    } else {
        uint32_t i4 = 0;
        uint32_t i5 = 0;
        uint32_t i6 = 0;
        uint32_t i7 = 0;
        for (size_t i = 0; i < data_len; i += 8) {
            uint32_t pt0 = read_le32(data + i);
            uint32_t pt1 = read_le32(data + i + 4);
            uint32_t g = i4 ^ pt0;
            uint32_t g2 = i5 ^ pt1;
            uint32_t i9 = g;
            uint32_t i10 = g2;
            uint32_t sum_val = 0;
            for (int r = 0; r < 16; r++) {
                sum_val -= 0x61C88647U;
                i9 += (((i10 << 4) + k0) ^ (i10 + sum_val)) ^ ((i10 >> 5) + k1);
                i10 += (((i9 << 4) + k2) ^ (i9 + sum_val)) ^ ((i9 >> 5) + k3);
            }
            uint32_t i13 = i6 ^ i9;
            uint32_t i14 = i7 ^ i10;
            write_le32(out + i, i13);
            write_le32(out + i + 4, i14);
            i6 = g;
            i7 = g2;
            i4 = i13;
            i5 = i14;
        }
    }

    return 0;
}

int tea_cbc_decrypt_packet(const uint8_t *ciphertext, size_t cipher_len, const uint32_t key[4],
                           uint8_t *out_plaintext, size_t *out_plain_len) {
    if (!ciphertext || !key || !out_plaintext || !out_plain_len) return -1;
    if (cipher_len < 16 || cipher_len > 4096 || (cipher_len & 7) != 0) return -2;

    uint8_t raw[4096];
    int res = tea_cbc_transform(ciphertext, cipher_len, key, 1, raw);
    if (res != 0) return res;

    int pad_len = raw[0] & 7;
    if (pad_len + 10 > (int)cipher_len) return -3;

    int trailing_start = (int)cipher_len - 7;
    for (int i = trailing_start; i < (int)cipher_len; i++) {
        if (raw[i] != 0) return -4;
    }

    size_t payload_offset = (size_t)(pad_len + 3);
    size_t payload_len = (size_t)(trailing_start - (int)payload_offset);

    memcpy(out_plaintext, raw + payload_offset, payload_len);
    *out_plain_len = payload_len;
    return 0;
}

int tea_cbc_encrypt_packet(const uint8_t *plaintext, size_t plain_len, const uint32_t key[4],
                           uint8_t *out_ciphertext, size_t *out_cipher_len) {
    if (!plaintext || !key || !out_ciphertext || !out_cipher_len) return -1;
    if (plain_len > 4000) return -2;

    int pad_len = ((- (int)plain_len) - 10) & 7;
    size_t total_len = plain_len + (size_t)pad_len + 10;
    if (total_len > 4096 || (total_len & 7) != 0) return -3;

    uint8_t raw[4096];
    for (size_t i = 0; i < (size_t)(pad_len + 3); i++) {
        raw[i] = (uint8_t)(rand() & 0xFF);
    }
    raw[0] = (uint8_t)((uint8_t)pad_len | (raw[0] & 0xF8));

    memcpy(raw + pad_len + 3, plaintext, plain_len);
    memset(raw + total_len - 7, 0, 7);

    int res = tea_cbc_transform(raw, total_len, key, 0, out_ciphertext);
    if (res != 0) return res;

    *out_cipher_len = total_len;
    return 0;
}

static int hex_char_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int tea_parse_hex_key(const char *hex_str, uint32_t key[4]) {
    if (!hex_str || strlen(hex_str) != 32 || !key) return -1;

    key[0] = key[1] = key[2] = key[3] = 0;
    for (int i = 0; i < 16; i++) {
        int h = hex_char_val(hex_str[i * 2]);
        int l = hex_char_val(hex_str[i * 2 + 1]);
        if (h < 0 || l < 0) return -2;
        uint32_t byte_val = (uint32_t)((h << 4) | l);
        int key_idx = i / 4;
        int shift = (i % 4) * 8;
        key[key_idx] |= (byte_val << shift);
    }
    return 0;
}
