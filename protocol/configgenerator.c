#include "configgenerator.h"
#include "leb128.h"
#include "teacbc.h"
#include "sessiontracker.h"
#include "collidertables.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

size_t config_generator_generate(int mode, int weapon_index, int spread_pct, int col_count,
                                 uint8_t *out_buffer, size_t max_buffer) {
    if (!out_buffer || max_buffer < 4096 || col_count <= 0) return 0;

    int g = (spread_pct >= 100) ? 96 : (spread_pct < 0 ? 0 : spread_pct);

    if (mode == 0) {
        if (weapon_index < 0 || weapon_index >= 17 || col_count != 137) return 0;
    } else if (mode == 1) {
        if (weapon_index < 0 || weapon_index >= 645 || (col_count != 137 && col_count != 138)) return 0;
    } else {
        return 0;
    }

    char spread_str[32];
    snprintf(spread_str, sizeof(spread_str), "0.%02d;0.%02d", g, 100 - g);
    size_t spread_len = strlen(spread_str);

    size_t pos = 0;

    pos += leb128_write_u32(out_buffer + pos, (uint32_t)mode);
    out_buffer[pos++] = 0;
    out_buffer[pos++] = 2;
    pos += leb128_write_u32(out_buffer + pos, (uint32_t)(col_count * 2));

    for (int col = 0; col < col_count; col++) {
        const char *val = "";
        size_t len = 0;

        if (col == 50) {
            val = spread_str;
            len = spread_len;
        } else {
            uint32_t offset;
            if (mode == 0) {
                offset = ac_primary[weapon_index * 137 + col];
            } else {
                offset = ac_secondary[weapon_index * 138 + col];
            }
            if (offset < sizeof(ac_pool)) {
                val = (const char *)&ac_pool[offset];
                len = strlen(val);
            }
        }

        pos += leb128_write_u32(out_buffer + pos, (uint32_t)(len * 2));
        if (len > 0) {
            if (pos + len >= max_buffer - 4) return 0;
            memcpy(out_buffer + pos, val, len);
            pos += len;
        }
    }

    out_buffer[pos++] = 1;

    if (pos > 4000) return 0;
    return pos;
}

size_t config_generator_build_packet(int profile_idx, int spread_pct, uint8_t lead_byte,
                                     const uint32_t tea_key[4], uint8_t xor_mask,
                                     const int perm[5], uint8_t *out_packet, size_t max_packet) {
    if (profile_idx < 0 || profile_idx >= TOTAL_WEAPON_PROFILES || !out_packet || max_packet < 4096) {
        return 0;
    }

    int mode = (profile_idx < 17) ? 0 : 1;
    int weapon_index = (profile_idx < 17) ? profile_idx : (profile_idx - 17);
    int col_count = 137;

    uint8_t plain[4096];
    size_t plain_len = config_generator_generate(mode, weapon_index, spread_pct, col_count, plain, sizeof(plain));
    if (plain_len == 0) return 0;

    uint8_t enc_payload[4096];
    size_t enc_len = 0;
    if (tea_cbc_encrypt_packet(plain, plain_len, tea_key, enc_payload, &enc_len) != 0) {
        return 0;
    }

    int base_lead = (int)lead_byte;
    if (base_lead < 100) {
        base_lead += 10;
    }
    if (base_lead < 100) base_lead = 100;

    out_packet[0] = (uint8_t)base_lead;
    out_packet[1] = 0;

    int in_pos = 2;
    for (int i = 0; i < 5; i++) {
        int idx = perm[i];
        if (idx == 2) continue;

        uint32_t val = 0;
        if (idx == 0) {
            val = 0;
        } else if (idx == 1) {
            val = 849;
        } else if (idx == 3) {
            val = 1;
        } else if (idx == 4) {
            val = (uint32_t)enc_len;
        }

        out_packet[in_pos++] = (uint8_t)((val & 0xFF) ^ xor_mask);
        if (idx != 0 && idx != 3) {
            out_packet[in_pos++] = (uint8_t)(((val >> 8) & 0xFF) ^ xor_mask);
        }
    }

    if (in_pos != 8) return 0;

    memcpy(out_packet + 8, enc_payload, enc_len);
    size_t total_packet_len = 8 + enc_len;

    out_packet[1] = session_tracker_calc_crc(out_packet, total_packet_len);

    return total_packet_len;
}
