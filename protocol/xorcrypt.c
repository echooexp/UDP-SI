#include "xorcrypt.h"
#include <string.h>

static inline uint32_t read_le32(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline uint64_t read_le64(const uint8_t *p) {
    return (uint64_t)read_le32(p) | ((uint64_t)read_le32(p + 4) << 32);
}

static inline void write_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFF);
    p[1] = (uint8_t)((v >> 8) & 0xFF);
    p[2] = (uint8_t)((v >> 16) & 0xFF);
    p[3] = (uint8_t)((v >> 24) & 0xFF);
}

static inline uint64_t rotl64(uint64_t x, int b) {
    return (x << b) | (x >> (64 - b));
}

static inline void sip_round(uint64_t *v0, uint64_t *v1, uint64_t *v2, uint64_t *v3) {
    *v0 += *v1;
    *v1 = rotl64(*v1, 13);
    *v1 ^= *v0;
    *v0 = rotl64(*v0, 32);

    *v2 += *v3;
    *v3 = rotl64(*v3, 16);
    *v3 ^= *v2;

    *v0 += *v3;
    *v3 = rotl64(*v3, 21);
    *v3 ^= *v0;

    *v2 += *v1;
    *v1 = rotl64(*v1, 17);
    *v1 ^= *v2;
    *v2 = rotl64(*v2, 32);
}

static uint64_t siphash_with_head(uint64_t k0, uint64_t k1, uint64_t head,
                                  const uint8_t *msg, size_t n,
                                  int c_rounds, int d_rounds) {
    uint64_t v0 = k0 ^ 0x736f6d6570736575ULL;
    uint64_t v1 = k1 ^ 0x646f72616e646f6dULL;
    uint64_t v2 = k0 ^ 0x6c7967656e657261ULL;
    uint64_t v3 = k1 ^ 0x7465646279746573ULL;

    v3 ^= head;
    for (int r = 0; r < c_rounds; r++) {
        sip_round(&v0, &v1, &v2, &v3);
    }
    v0 ^= head;

    size_t off = 0;
    while (n - off >= 8) {
        uint64_t m = read_le64(msg + off);
        v3 ^= m;
        for (int r = 0; r < c_rounds; r++) {
            sip_round(&v0, &v1, &v2, &v3);
        }
        v0 ^= m;
        off += 8;
    }

    uint64_t tail = (uint64_t)((n + 8) & 0xFF) << 56;
    for (size_t i = 0; i < n - off; i++) {
        tail |= ((uint64_t)msg[off + i]) << (i * 8);
    }

    v3 ^= tail;
    for (int r = 0; r < c_rounds; r++) {
        sip_round(&v0, &v1, &v2, &v3);
    }
    v0 ^= tail;

    v2 ^= 0xffULL;
    for (int r = 0; r < d_rounds; r++) {
        sip_round(&v0, &v1, &v2, &v3);
    }

    return v0 ^ v1 ^ v2 ^ v3;
}

static inline uint64_t xor_head(uint32_t nonce, uint16_t cmd, uint32_t n) {
    return (uint64_t)nonce | (((uint64_t)cmd | ((uint64_t)n << 16)) << 32);
}

static uint64_t xor_seed(const xor_key_cache_t *c, uint64_t head) {
    return siphash_with_head(c->enc0, c->enc1, head, NULL, 0, 2, 4);
}

static void xor_stream(uint64_t seed, const uint8_t *src, uint8_t *dst, size_t n) {
    if (n == 0) return;
    uint64_t x = seed ? seed : 0x9e3779b97f4a7c15ULL;
    size_t i = 0;

    while (i + 8 <= n) {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        uint64_t ks = x * 0x2545F4914F6CDD1DULL;
        for (size_t b = 0; b < 8; b++) {
            dst[i + b] = src[i + b] ^ (uint8_t)((ks >> (b * 8)) & 0xFF);
        }
        i += 8;
    }

    if (i < n) {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        uint64_t ks = x * 0x2545F4914F6CDD1DULL;
        for (size_t b = 0; i + b < n; b++) {
            dst[i + b] = src[i + b] ^ (uint8_t)((ks >> (b * 8)) & 0xFF);
        }
    }
}

static uint32_t xor_tag(const xor_key_cache_t *c, uint64_t head, const uint8_t *ct, size_t n) {
    uint64_t h = siphash_with_head(c->mac0, c->mac1, head, ct, n, 1, 3);
    return (uint32_t)(h ^ (h >> 32));
}

void xor_crypt_tea_to_bytes(const uint32_t tea_key[4], uint8_t out_key[16]) {
    if (!tea_key || !out_key) return;
    for (int i = 0; i < 4; i++) {
        write_le32(out_key + i * 4, tea_key[i]);
    }
}

void xor_crypt_load_key(xor_key_cache_t *cache, const uint8_t key[16]) {
    if (!cache || !key) return;
    uint64_t k0 = read_le64(key);
    uint64_t k1 = read_le64(key + 8);
    if (cache->initialized && cache->k0 == k0 && cache->k1 == k1) {
        return;
    }
    cache->k0 = k0;
    cache->k1 = k1;
    cache->enc0 = siphash_with_head(k0, k1, (1ULL << 32) | 0x58454e43ULL, NULL, 0, 2, 4);
    cache->enc1 = siphash_with_head(k0, k1, (2ULL << 32) | 0x58454e43ULL, NULL, 0, 2, 4);
    cache->mac0 = siphash_with_head(k0, k1, (1ULL << 32) | 0x584d4143ULL, NULL, 0, 2, 4);
    cache->mac1 = siphash_with_head(k0, k1, (2ULL << 32) | 0x584d4143ULL, NULL, 0, 2, 4);
    cache->initialized = 1;
}

int xor_crypt_encrypt(const uint8_t *plaintext, size_t plain_len,
                      const uint8_t key[16], uint16_t cmd, uint32_t nonce,
                      uint8_t *out_ciphertext, size_t *out_cipher_len) {
    if (!key || !out_ciphertext || !out_cipher_len) return -1;
    if (plain_len > 0 && !plaintext) return -1;
    if (plain_len > 8192) return -2;

    xor_key_cache_t cache;
    memset(&cache, 0, sizeof(cache));
    xor_crypt_load_key(&cache, key);

    uint64_t head = xor_head(nonce, cmd, (uint32_t)plain_len);
    write_le32(out_ciphertext, nonce);
    if (plain_len > 0) {
        xor_stream(xor_seed(&cache, head), plaintext, out_ciphertext + 4, plain_len);
    }
    uint32_t tag = xor_tag(&cache, head, out_ciphertext + 4, plain_len);
    write_le32(out_ciphertext + 4 + plain_len, tag);
    *out_cipher_len = plain_len + 8;
    return 0;
}

int xor_crypt_decrypt(const uint8_t *ciphertext, size_t cipher_len,
                      const uint8_t key[16], uint16_t cmd,
                      uint8_t *out_plaintext, size_t *out_plain_len,
                      uint32_t *out_nonce) {
    if (!ciphertext || !key || !out_plaintext || !out_plain_len) return -1;
    if (cipher_len < 8 || cipher_len > 8200) return -2;

    size_t n = cipher_len - 8;
    xor_key_cache_t cache;
    memset(&cache, 0, sizeof(cache));
    xor_crypt_load_key(&cache, key);

    uint32_t nonce = read_le32(ciphertext);
    uint64_t head = xor_head(nonce, cmd, (uint32_t)n);
    uint32_t expected_tag = read_le32(ciphertext + 4 + n);
    uint32_t actual_tag = xor_tag(&cache, head, ciphertext + 4, n);
    if (expected_tag != actual_tag) {
        return -3;
    }

    if (n > 0) {
        xor_stream(xor_seed(&cache, head), ciphertext + 4, out_plaintext, n);
    }
    *out_plain_len = n;
    if (out_nonce) *out_nonce = nonce;
    return 0;
}
