#include "sessiontracker.h"
#include "teacbc.h"
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winsock2.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static uint8_t g_crc_table[256];
static int g_crc_initialized = 0;

static void init_crc_table(void) {
    if (g_crc_initialized) return;
    for (int i = 0; i < 256; i++) {
        int v = 0;
        for (int bit = 7; bit >= 0; bit--) {
            int x = ((v >> 6) ^ (i >> bit)) & 1;
            v = (v << 1) & 127;
            if (x != 0) {
                v ^= 9;
            }
        }
        g_crc_table[i] = (uint8_t)v;
    }
    g_crc_initialized = 1;
}

uint8_t session_tracker_calc_crc(const uint8_t *data, size_t len) {
    init_crc_table();
    if (!data || len < 3) return 0;

    int crc = 0;
    for (size_t i = 2; i < len; i++) {
        for (int bit = 7; bit >= 0; bit--) {
            int x = ((crc >> 6) ^ ((data[i] & 0xFF) >> bit)) & 1;
            crc = (crc << 1) & 127;
            if (x != 0) crc ^= 9;
        }
    }
    return (uint8_t)crc;
}

static uint64_t get_current_time_ms(void) {
    return (uint64_t)GetTickCount64();
}

void session_tracker_init(session_context_t *ctx) {
    if (!ctx) return;
    memset(ctx, 0, sizeof(*ctx));
    init_crc_table();

    ctx->permutation[0] = 0;
    ctx->permutation[1] = 2;
    ctx->permutation[2] = 1;
    ctx->permutation[3] = 4;
    ctx->permutation[4] = 3;
    ctx->active_candidate_idx = -1;
    ctx->in_match = 0;
    ctx->match_count = 0;
    ctx->last_rotation_time_ms = get_current_time_ms();
}

void session_tracker_reset_match(session_context_t *ctx) {
    if (!ctx) return;
    if (ctx->in_match) {
        ctx->match_count++;
        ctx->in_match = 0;
    }
    ctx->last_packet_time = 0;
    ctx->last_rotation_time_ms = get_current_time_ms();
}

void session_tracker_notify_match_transition(session_context_t *ctx, uint32_t server_ip, uint16_t server_port) {
    if (!ctx) return;
    session_tracker_reset_match(ctx);
    ctx->last_server_ip = server_ip;
    ctx->last_server_port = server_port;
}

static uint64_t pb_read_varint(const uint8_t *buf, size_t len, size_t *pos) {
    uint64_t res = 0;
    int shift = 0;
    while (*pos < len && shift < 64) {
        uint8_t b = buf[(*pos)++];
        res |= ((uint64_t)(b & 0x7F)) << shift;
        if ((b & 0x80) == 0) break;
        shift += 7;
    }
    return res;
}

static int is_hex32(const uint8_t *data, size_t len) {
    if (len != 32) return 0;
    for (size_t i = 0; i < 32; i++) {
        uint8_t c = data[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
            return 0;
        }
    }
    return 1;
}

static int is_perm5(const uint8_t *data, size_t len, int out_perm[5]) {
    if (len != 5) return 0;
    int seen[5] = {0};
    for (size_t i = 0; i < 5; i++) {
        int d = data[i] - '0';
        if (d < 0 || d > 4 || seen[d]) return 0;
        seen[d] = 1;
        if (out_perm) out_perm[i] = d;
    }
    return 1;
}

static void parse_endpoint(const char *endpoint, uint32_t *out_ip, uint16_t *out_port) {
    if (!endpoint || !out_ip || !out_port) return;
    *out_ip = 0;
    *out_port = 0;
    const char *p = endpoint;
    const char *scheme = strstr(p, "://");
    if (scheme) p = scheme + 3;
    char buf[64];
    strncpy_s(buf, sizeof(buf), p, _TRUNCATE);
    char *slash = strchr(buf, '/');
    if (slash) *slash = '\0';
    char *colon = strchr(buf, ':');
    if (!colon) return;
    *colon = '\0';
    unsigned long ip = inet_addr(buf);
    if (ip != INADDR_NONE) {
        *out_ip = (uint32_t)ip;
    }
    int port = atoi(colon + 1);
    if (port > 0 && port <= 65535) {
        *out_port = (uint16_t)port;
    }
}

int session_tracker_add_candidate_endpoint(session_context_t *ctx, const char *key_hex, const int perm[5],
                                           const char *endpoint, uint32_t server_ip, uint16_t server_port) {
    if (!ctx || !key_hex || strlen(key_hex) != 32) return 0;

    uint64_t now = get_current_time_ms();

    for (int i = 0; i < ctx->num_candidates; i++) {
        if (_strnicmp(ctx->candidates[i].key_hex, key_hex, 32) == 0) {
            if (perm) {
                memcpy(ctx->candidates[i].permutation, perm, sizeof(int) * 5);
            }
            if (endpoint && endpoint[0]) {
                strncpy_s(ctx->candidates[i].server_endpoint, sizeof(ctx->candidates[i].server_endpoint), endpoint, _TRUNCATE);
            }
            if (server_ip != 0) {
                ctx->candidates[i].server_ip = server_ip;
                ctx->candidates[i].server_port = server_port;
            }
            ctx->candidates[i].timestamp = now;
            return 1;
        }
    }

    int idx = ctx->num_candidates;
    if (idx >= MAX_CANDIDATE_KEYS) {
        int replace_idx = -1;
        for (int i = 0; i < MAX_CANDIDATE_KEYS; i++) {
            if (!ctx->candidates[i].verified && ctx->active_candidate_idx != i) {
                replace_idx = i;
                break;
            }
        }
        if (replace_idx == -1) {
            replace_idx = (ctx->active_candidate_idx == 0) ? 1 : 0;
        }
        idx = replace_idx;
    } else {
        ctx->num_candidates++;
    }

    session_key_candidate_t *cand = &ctx->candidates[idx];
    memset(cand, 0, sizeof(*cand));
    memcpy(cand->key_hex, key_hex, 32);
    cand->key_hex[32] = '\0';
    cand->timestamp = now;
    cand->verified = 0;

    tea_parse_hex_key(cand->key_hex, cand->tea_key);

    char xor_str[3] = {cand->key_hex[0], cand->key_hex[1], '\0'};
    cand->xor_mask = (uint8_t)strtoul(xor_str, NULL, 16);

    if (perm) {
        memcpy(cand->permutation, perm, sizeof(int) * 5);
    } else {
        cand->permutation[0] = 0;
        cand->permutation[1] = 2;
        cand->permutation[2] = 1;
        cand->permutation[3] = 4;
        cand->permutation[4] = 3;
    }

    if (endpoint && endpoint[0]) {
        strncpy_s(cand->server_endpoint, sizeof(cand->server_endpoint), endpoint, _TRUNCATE);
    }
    if (server_ip != 0) {
        cand->server_ip = server_ip;
        cand->server_port = server_port;
    }

    if (!ctx->has_valid_key) {
        memcpy(ctx->session_key_hex, cand->key_hex, 33);
        memcpy(ctx->tea_key, cand->tea_key, sizeof(uint32_t) * 4);
        ctx->xor_mask = cand->xor_mask;
        memcpy(ctx->permutation, cand->permutation, sizeof(int) * 5);
        ctx->has_valid_key = 1;
        ctx->active_candidate_idx = idx;
        ctx->last_rotation_time_ms = now;
    }

    return 1;
}

int session_tracker_set_auth_key(session_context_t *ctx, const char *key_hex, const int perm[5],
                                 const char *endpoint, uint32_t server_ip, uint16_t server_port) {
    if (!ctx || !key_hex || strlen(key_hex) != 32) return 0;

    session_tracker_add_candidate_endpoint(ctx, key_hex, perm, endpoint, server_ip, server_port);

    uint64_t now = get_current_time_ms();
    int key_changed = (ctx->has_valid_key && _strnicmp(ctx->session_key_hex, key_hex, 32) != 0);

    if (key_changed && !ctx->in_match) {
        ctx->match_count++;
    }

    memcpy(ctx->session_key_hex, key_hex, 33);
    tea_parse_hex_key(ctx->session_key_hex, ctx->tea_key);
    char xor_str[3] = {ctx->session_key_hex[0], ctx->session_key_hex[1], '\0'};
    ctx->xor_mask = (uint8_t)strtoul(xor_str, NULL, 16);
    if (perm) {
        memcpy(ctx->permutation, perm, sizeof(int) * 5);
    }
    ctx->has_valid_key = 1;
    ctx->last_rotation_time_ms = now;

    if (server_ip != 0) {
        ctx->last_server_ip = server_ip;
        ctx->last_server_port = server_port;
    }

    for (int i = 0; i < ctx->num_candidates; i++) {
        if (_strnicmp(ctx->candidates[i].key_hex, key_hex, 32) == 0) {
            ctx->candidates[i].verified = 1;
            ctx->active_candidate_idx = i;
            break;
        }
    }

    return 1;
}

int session_tracker_add_candidate(session_context_t *ctx, const char *key_hex, const int perm[5]) {
    return session_tracker_add_candidate_endpoint(ctx, key_hex, perm, NULL, 0, 0);
}

static int register_session_triple(session_context_t *ctx,
                                   const uint8_t *key_data, size_t key_len,
                                   const uint8_t *perm_data, size_t perm_len,
                                   const uint8_t *ep_data, size_t ep_len,
                                   int set_primary) {
    if (!key_data || !is_hex32(key_data, key_len)) return 0;

    char key_str[33];
    memcpy(key_str, key_data, 32);
    key_str[32] = '\0';

    int perm[5] = {0, 2, 1, 4, 3};
    if (perm_data) {
        is_perm5(perm_data, perm_len, perm);
    }

    char endpoint_str[64] = {0};
    uint32_t server_ip = 0;
    uint16_t server_port = 0;
    if (ep_data && ep_len > 0 && ep_len < sizeof(endpoint_str)) {
        memcpy(endpoint_str, ep_data, ep_len);
        endpoint_str[ep_len] = '\0';
        parse_endpoint(endpoint_str, &server_ip, &server_port);
    }

    if (set_primary) {
        return session_tracker_set_auth_key(ctx, key_str, perm, endpoint_str, server_ip, server_port);
    }
    return session_tracker_add_candidate_endpoint(ctx, key_str, perm, endpoint_str, server_ip, server_port);
}

static int parse_inner_session(session_context_t *ctx, const uint8_t *data, size_t len) {
    size_t pos = 0;
    const uint8_t *key_data = NULL;
    size_t key_len = 0;
    const uint8_t *perm_data = NULL;
    size_t perm_len = 0;
    const uint8_t *endpoint_data = NULL;
    size_t endpoint_len = 0;

    const uint8_t *proxy_key_data = NULL;
    size_t proxy_key_len = 0;
    const uint8_t *proxy_perm_data = NULL;
    size_t proxy_perm_len = 0;
    const uint8_t *proxy_endpoint_data = NULL;
    size_t proxy_endpoint_len = 0;
    const uint8_t *server_proxy_data = NULL;
    size_t server_proxy_len = 0;

    while (pos < len) {
        uint64_t tag_val = pb_read_varint(data, len, &pos);
        uint32_t field_num = (uint32_t)(tag_val >> 3);
        uint32_t wire_type = (uint32_t)(tag_val & 7);

        if (field_num == 0) break;

        if (wire_type == 0) {
            pb_read_varint(data, len, &pos);
        } else if (wire_type == 2) {
            uint64_t str_len = pb_read_varint(data, len, &pos);
            if (pos + str_len > len) break;

            if (field_num == 2) {
                endpoint_data = data + pos;
                endpoint_len = (size_t)str_len;
            } else if (field_num == 3) {
                key_data = data + pos;
                key_len = (size_t)str_len;
            } else if (field_num == 42) {
                perm_data = data + pos;
                perm_len = (size_t)str_len;
            } else if (field_num == 47) {
                proxy_endpoint_data = data + pos;
                proxy_endpoint_len = (size_t)str_len;
            } else if (field_num == 48) {
                proxy_key_data = data + pos;
                proxy_key_len = (size_t)str_len;
            } else if (field_num == 49) {
                server_proxy_data = data + pos;
                server_proxy_len = (size_t)str_len;
            } else if (field_num == 50) {
                proxy_perm_data = data + pos;
                proxy_perm_len = (size_t)str_len;
            }
            pos += (size_t)str_len;
        } else if (wire_type == 1) {
            pos += 8;
        } else if (wire_type == 5) {
            pos += 4;
        } else {
            break;
        }
    }

    int registered = 0;
    if (proxy_key_data && is_hex32(proxy_key_data, proxy_key_len)) {
        const uint8_t *ep = proxy_endpoint_data ? proxy_endpoint_data : server_proxy_data;
        size_t ep_len = proxy_endpoint_data ? proxy_endpoint_len : server_proxy_len;
        const uint8_t *pm = proxy_perm_data ? proxy_perm_data : perm_data;
        size_t pm_len = proxy_perm_data ? proxy_perm_len : perm_len;
        int is_primary = !(key_data && is_hex32(key_data, key_len));
        registered += register_session_triple(ctx, proxy_key_data, proxy_key_len, pm, pm_len, ep, ep_len, is_primary);
    }

    if (key_data && is_hex32(key_data, key_len)) {
        const uint8_t *ep = endpoint_data ? endpoint_data : server_proxy_data;
        size_t ep_len = endpoint_data ? endpoint_len : server_proxy_len;
        registered += register_session_triple(ctx, key_data, key_len, perm_data, perm_len, ep, ep_len, 1);
    }

    return registered;
}

int session_tracker_feed_tcp(session_context_t *ctx, const uint8_t *data, size_t len) {
    if (!ctx || !data || len == 0) return 0;
    ctx->total_tcp_bytes += len;

    uint64_t now = get_current_time_ms();
    if (ctx->in_match && ctx->last_packet_time > 0 && (now - ctx->last_packet_time > MATCH_INACTIVITY_TIMEOUT_MS)) {
        ctx->in_match = 0;
    }

    if (ctx->tcp_stream_len + len > TCP_STREAM_BUF_SIZE) {
        size_t keep_len = TCP_STREAM_BUF_SIZE / 4;
        if (ctx->tcp_stream_len > keep_len) {
            size_t shift = ctx->tcp_stream_len - keep_len;
            memmove(ctx->tcp_stream, ctx->tcp_stream + shift, keep_len);
            ctx->tcp_stream_len = keep_len;
        } else {
            ctx->tcp_stream_len = 0;
        }
    }

    size_t copy_len = len;
    if (ctx->tcp_stream_len + copy_len > TCP_STREAM_BUF_SIZE) {
        copy_len = TCP_STREAM_BUF_SIZE - ctx->tcp_stream_len;
    }
    memcpy(ctx->tcp_stream + ctx->tcp_stream_len, data, copy_len);
    ctx->tcp_stream_len += copy_len;

    uint8_t *stream = ctx->tcp_stream;
    size_t slen = ctx->tcp_stream_len;
    int keys_found = 0;
    size_t last_consumed = 0;

    for (size_t i = 0; i + 5 <= slen; i++) {
        uint8_t lead = stream[i];
        if (lead != 3 && lead != 14) continue;

        uint32_t msg_len = ((uint32_t)stream[i + 1] << 24) |
                           ((uint32_t)stream[i + 2] << 16) |
                           ((uint32_t)stream[i + 3] << 8)  |
                           (uint32_t)stream[i + 4];

        if (msg_len < 2 || msg_len > 32768) continue;
        if (i + 5 + msg_len > slen) break;

        const uint8_t *pb_buf = stream + i + 5;
        size_t pb_pos = 0;
        uint64_t cmd = lead;
        uint64_t subcmd = 0;
        const uint8_t *payload = NULL;
        size_t payload_len = 0;

        while (pb_pos < msg_len) {
            uint64_t tag_val = pb_read_varint(pb_buf, msg_len, &pb_pos);
            uint32_t field_num = (uint32_t)(tag_val >> 3);
            uint32_t wire_type = (uint32_t)(tag_val & 7);

            if (field_num == 0) break;

            if (wire_type == 0) {
                uint64_t val = pb_read_varint(pb_buf, msg_len, &pb_pos);
                if (field_num == 2) cmd = val;
                else if (field_num == 4) subcmd = val;
            } else if (wire_type == 2) {
                uint64_t f_len = pb_read_varint(pb_buf, msg_len, &pb_pos);
                if (pb_pos + f_len > msg_len) break;
                if (field_num == 5) {
                    payload = pb_buf + pb_pos;
                    payload_len = (size_t)f_len;
                }
                pb_pos += (size_t)f_len;
            } else if (wire_type == 1) {
                pb_pos += 8;
            } else if (wire_type == 5) {
                pb_pos += 4;
            } else {
                break;
            }
        }

        if (payload && payload_len > 0) {
            if ((cmd == 3 && (subcmd == 5 || subcmd == 69)) || (cmd == 14 && subcmd == 16)) {
                int added = parse_inner_session(ctx, payload, payload_len);
                if (added > 0) {
                    keys_found += added;
                }
            }
        }

        last_consumed = i + 5 + msg_len;
        i = last_consumed - 1;
    }

    if (keys_found == 0 && ctx->num_candidates == 0) {
        for (size_t i = 0; i + 32 <= slen; i++) {
            if (is_hex32(stream + i, 32)) {
                char key_str[33];
                memcpy(key_str, stream + i, 32);
                key_str[32] = '\0';

                int perm[5] = {0, 2, 1, 4, 3};
                for (size_t k = i + 32; k + 5 <= slen && k < i + 96; k++) {
                    if (is_perm5(stream + k, 5, perm)) {
                        break;
                    }
                }
                if (session_tracker_add_candidate(ctx, key_str, perm)) {
                    keys_found++;
                }
            }
        }
    }

    if (last_consumed > 0 && last_consumed <= ctx->tcp_stream_len) {
        size_t remain = ctx->tcp_stream_len - last_consumed;
        if (remain > 0) {
            memmove(ctx->tcp_stream, ctx->tcp_stream + last_consumed, remain);
        }
        ctx->tcp_stream_len = remain;
    }

    return keys_found;
}

int session_tracker_decode_subpacket(const uint8_t *data, size_t len, uint8_t mask, const int perm[5],
                                     int is_first_in_datagram, udp_packet_info_t *out_info) {
    if (!data || len < 8 || !perm || !out_info) return 0;

    uint8_t lead = data[0];
    if (lead < 90 || lead > 110) return 0;

    int base_hdr_len = (lead < 100) ? 10 : 8;
    if (len < (size_t)base_hdr_len) return 0;

    size_t in_pos = 2;
    int f_sendopt = -1;
    int f_cmd = -1;
    int f_flags = -1;
    int f_payload_len = -1;

    for (int i = 0; i < 5; i++) {
        int idx = perm[i];
        if (base_hdr_len == 8 && idx == 2) {
            continue;
        }

        if (in_pos >= len) return 0;

        uint32_t val = (uint32_t)(data[in_pos++] ^ mask);
        if (idx != 0 && idx != 3) {
            if (in_pos >= len) return 0;
            val |= ((uint32_t)(data[in_pos++] ^ mask)) << 8;
        }

        if (idx == 0) {
            f_sendopt = (int)val;
        } else if (idx == 1) {
            f_cmd = (int)val;
        } else if (idx == 3) {
            f_flags = (int)val;
        } else if (idx == 4) {
            f_payload_len = (int)val;
        }
    }

    if (f_cmd < 0 || f_flags < 0 || f_payload_len < 0) return 0;
    if (f_flags > 31) return 0;

    int total_hdr_len = base_hdr_len;
    if ((f_flags & 4) != 0) {
        if (len < (size_t)(base_hdr_len + 3)) return 0;
        uint32_t ext_extra = (uint32_t)(data[base_hdr_len + 2] ^ mask);
        if (ext_extra > 25) return 0;
        total_hdr_len = (int)(base_hdr_len + 3 + ext_extra);
    }

    if ((size_t)total_hdr_len + (size_t)f_payload_len > len) return 0;
    if (is_first_in_datagram && (f_flags & 8) == 0 && f_payload_len != (int)(len - (size_t)total_hdr_len)) {
        return 0;
    }
    if (f_payload_len > 8192) return 0;

    if (is_first_in_datagram) {
        uint8_t calculated_crc = session_tracker_calc_crc(data, len);
        if (calculated_crc != data[1]) {
            return 0;
        }
    }

    memset(out_info, 0, sizeof(*out_info));
    out_info->is_game_packet = 1;
    out_info->is_extended = (base_hdr_len == 10);
    out_info->header_len = total_hdr_len;
    out_info->packet_cmd = (uint32_t)f_cmd;
    out_info->flags = (uint32_t)f_flags;
    out_info->payload_len = (uint32_t)f_payload_len;
    out_info->crc = data[1];
    out_info->send_option = (f_sendopt >= 0) ? (uint8_t)(f_sendopt & 0xFF) : 0;

    return 1;
}

static int try_decode_header(const uint8_t *data, size_t len, uint8_t mask, const int perm[5],
                             udp_packet_info_t *out_info) {
    return session_tracker_decode_subpacket(data, len, mask, perm, 1, out_info);
}

int session_tracker_inspect_udp_endpoint(session_context_t *ctx, const uint8_t *data, size_t len,
                                        uint32_t server_ip, uint16_t server_port,
                                        udp_packet_info_t *out_info) {
    if (!ctx || !data || len < 8 || !out_info) return 0;
    memset(out_info, 0, sizeof(*out_info));

    uint8_t lead = data[0];
    if (lead < 90 || lead > 110) return 0;

    uint64_t now = get_current_time_ms();

    if (ctx->in_match && ctx->last_packet_time > 0 && (now - ctx->last_packet_time > MATCH_INACTIVITY_TIMEOUT_MS)) {
        ctx->in_match = 0;
        ctx->last_packet_time = 0;
    }

    int server_changed = 0;
    if (server_ip != 0 && ctx->last_server_ip != 0 && server_ip != ctx->last_server_ip) {
        server_changed = 1;
        ctx->last_server_ip = server_ip;
        ctx->last_server_port = server_port;
    }

    if (ctx->has_valid_key) {
        if (try_decode_header(data, len, ctx->xor_mask, ctx->permutation, out_info)) {
            out_info->candidate_idx = ctx->active_candidate_idx;
            ctx->total_udp_packets++;
            ctx->last_packet_time = now;
            if (!ctx->in_match) {
                ctx->match_count++;
                ctx->in_match = 1;
            } else if (server_changed) {
                ctx->match_count++;
            }
            if (server_ip != 0) {
                ctx->last_server_ip = server_ip;
                ctx->last_server_port = server_port;
            }
            if (ctx->active_candidate_idx >= 0 && ctx->active_candidate_idx < ctx->num_candidates) {
                ctx->candidates[ctx->active_candidate_idx].verified = 1;
            }
            return 1;
        }
    }

    for (int i = ctx->num_candidates - 1; i >= 0; i--) {
        session_key_candidate_t *cand = &ctx->candidates[i];
        if (try_decode_header(data, len, cand->xor_mask, cand->permutation, out_info)) {
            int key_changed = (_strnicmp(ctx->session_key_hex, cand->key_hex, 32) != 0);

            memcpy(ctx->session_key_hex, cand->key_hex, 33);
            memcpy(ctx->tea_key, cand->tea_key, sizeof(uint32_t) * 4);
            ctx->xor_mask = cand->xor_mask;
            memcpy(ctx->permutation, cand->permutation, sizeof(int) * 5);
            ctx->has_valid_key = 1;
            ctx->active_candidate_idx = i;
            cand->verified = 1;

            if (!ctx->in_match) {
                ctx->match_count++;
                ctx->in_match = 1;
            } else if (server_changed || key_changed) {
                ctx->match_count++;
            }

            ctx->last_packet_time = now;
            ctx->last_rotation_time_ms = now;
            if (server_ip != 0) {
                ctx->last_server_ip = server_ip;
                ctx->last_server_port = server_port;
                cand->server_ip = server_ip;
                cand->server_port = server_port;
            }

            out_info->candidate_idx = i;
            ctx->total_udp_packets++;
            return 1;
        }
    }

    return 0;
}

int session_tracker_inspect_udp(session_context_t *ctx, const uint8_t *data, size_t len,
                                udp_packet_info_t *out_info) {
    return session_tracker_inspect_udp_endpoint(ctx, data, len, 0, 0, out_info);
}


