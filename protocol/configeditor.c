#include "configeditor.h"
#include "leb128.h"
#include "collidertables.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static int parse_decimal(const uint8_t *p, size_t len, uint32_t *out_val) {
    if (len == 0 || len > 10) return 0;
    uint64_t val = 0;
    for (size_t i = 0; i < len; i++) {
        uint8_t c = p[i];
        if (c < '0' || c > '9') return 0;
        val = val * 10 + (c - '0');
        if (val > 4294967295ULL) return 0;
    }
    *out_val = (uint32_t)val;
    return 1;
}

int config_editor_edit(const uint8_t *in_buf, size_t in_len, int spread_pct,
                       uint8_t *out_buf, size_t max_out, size_t *out_len,
                       config_editor_stats_t *out_stats) {
    if (!in_buf || in_len < 1 || in_len > 8192 || !out_buf || !out_len) {
        return -1;
    }

    int g = (spread_pct >= 100) ? 96 : (spread_pct < 0 ? 0 : spread_pct);
    char spread_str[32];
    snprintf(spread_str, sizeof(spread_str), "0.%02d;0.%02d", g, 100 - g);
    size_t spread_len = strlen(spread_str);

    size_t in_pos = 0;
    size_t out_pos = 0;

    uint64_t config_type = leb128_read_u64(in_buf, in_len, &in_pos);
    if (config_type > 65535 || in_pos >= in_len) {
        return -2;
    }

    uint8_t config_flag = in_buf[in_pos++];
    if (config_flag != 0 || in_pos >= in_len) {
        return -3;
    }

    out_pos += leb128_write_u32(out_buf + out_pos, (uint32_t)config_type);
    out_buf[out_pos++] = config_flag;

    int match_count = 0;
    int end_flag = 0;

    uint64_t raw_row_count = leb128_read_u64(in_buf, in_len, &in_pos);
    if ((raw_row_count & 1) != 0 || raw_row_count < 2 || raw_row_count > 512 || in_pos >= in_len) {
        return -4;
    }
    uint64_t row_count = raw_row_count / 2;
    out_pos += leb128_write_u32(out_buf + out_pos, (uint32_t)raw_row_count);

    for (uint64_t r = 0; r < row_count && in_pos < in_len; r++) {
        uint64_t raw_col_count = leb128_read_u64(in_buf, in_len, &in_pos);
        if ((raw_col_count & 1) != 0 || raw_col_count < 2 || raw_col_count > 1024) {
            return -5;
        }
        uint64_t col_count = raw_col_count / 2;
        out_pos += leb128_write_u32(out_buf + out_pos, (uint32_t)raw_col_count);

        int match_weapon = 0;

        for (uint64_t c = 0; c < col_count && in_pos < in_len; c++) {
            uint64_t raw_len = leb128_read_u64(in_buf, in_len, &in_pos);
            if ((raw_len & 1) != 0) {
                return -6;
            }
            uint64_t str_len = raw_len / 2;

            if (in_pos + str_len > in_len) {
                return -7;
            }

            if (out_pos + str_len + 64 >= max_out) {
                return -8;
            }

            const uint8_t *col_str = in_buf + in_pos;

            if (c == 0 && col_count == OB56_WEAPON_COLS) {
                uint32_t wid = 0;
                if (parse_decimal(col_str, str_len, &wid)) {
                    if (ac_known(wid)) {
                        match_weapon = 1;
                    }
                }
            }

            if (c == OB56_ABSORB_HEIGHT_COL && match_weapon) {
                if (str_len == spread_len && memcmp(col_str, spread_str, spread_len) == 0) {
                    out_pos += leb128_write_u32(out_buf + out_pos, (uint32_t)raw_len);
                    if (str_len > 0) {
                        memcpy(out_buf + out_pos, col_str, str_len);
                        out_pos += str_len;
                    }
                } else {
                    out_pos += leb128_write_u32(out_buf + out_pos, (uint32_t)(spread_len * 2));
                    memcpy(out_buf + out_pos, spread_str, spread_len);
                    out_pos += spread_len;
                    match_count++;
                }
            } else {
                out_pos += leb128_write_u32(out_buf + out_pos, (uint32_t)raw_len);
                if (str_len > 0) {
                    memcpy(out_buf + out_pos, col_str, str_len);
                    out_pos += str_len;
                }
            }
            in_pos += str_len;
        }
    }

    if (in_pos < in_len && out_pos < max_out) {
        end_flag = in_buf[in_pos++];
        out_buf[out_pos++] = (uint8_t)end_flag;
    }

    *out_len = out_pos;

    if (out_stats) {
        out_stats->valid = 1;
        out_stats->rows = (int)row_count;
        out_stats->modified_count = match_count;
        out_stats->end_flag = end_flag;
    }

    return 0;
}
