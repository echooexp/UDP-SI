#include "packetdispatcher.h"
#include "checksum.h"
#include "../protocol/teacbc.h"
#include "../protocol/xorcrypt.h"
#include "../protocol/configeditor.h"
#include "../protocol/leb128.h"
#include <string.h>
#include <stdlib.h>

static int rebuild_subpacket_849(const session_context_t *ctx, int target_spread_pct,
                                 const uint8_t *sub_pkt, const udp_packet_info_t *info,
                                 uint8_t *out_sub, size_t max_out, size_t *out_sub_len,
                                 dispatcher_stats_t *stats) {
    if (info->packet_cmd != 849) return 0;
    if ((info->flags & 2) != 0) return 0;

    size_t game_hdr_len = (size_t)info->header_len;
    size_t enc_len = (size_t)info->payload_len;
    const uint8_t *enc_payload = sub_pkt + game_hdr_len;

    uint8_t plaintext[8192];
    size_t plain_len = 0;
    uint32_t xor_nonce = 0;
    int dec_res = 0;

    if ((info->flags & 16) != 0) {
        uint8_t key_bytes[16];
        xor_crypt_tea_to_bytes(ctx->tea_key, key_bytes);
        dec_res = xor_crypt_decrypt(enc_payload, enc_len, key_bytes,
                                    (uint16_t)info->packet_cmd, plaintext, &plain_len, &xor_nonce);
    } else if ((info->flags & 1) != 0) {
        dec_res = tea_cbc_decrypt_packet(enc_payload, enc_len, ctx->tea_key, plaintext, &plain_len);
    } else {
        if (enc_len > sizeof(plaintext)) return 0;
        memcpy(plaintext, enc_payload, enc_len);
        plain_len = enc_len;
        dec_res = 0;
    }

    if (dec_res != 0) {
        if (stats) stats->errors++;
        return 0;
    }

    uint8_t edited_plain[8192];
    size_t edited_len = 0;
    config_editor_stats_t ed_stats = {0};

    int edit_res = config_editor_edit(plaintext, plain_len, target_spread_pct,
                                      edited_plain, sizeof(edited_plain), &edited_len, &ed_stats);
    if (edit_res != 0 || ed_stats.modified_count == 0) {
        return 0;
    }

    uint8_t new_enc_payload[8200];
    size_t new_enc_len = 0;

    if ((info->flags & 16) != 0) {
        uint8_t key_bytes[16];
        xor_crypt_tea_to_bytes(ctx->tea_key, key_bytes);
        if (xor_crypt_encrypt(edited_plain, edited_len, key_bytes,
                              (uint16_t)info->packet_cmd, xor_nonce,
                              new_enc_payload, &new_enc_len) != 0) {
            if (stats) stats->errors++;
            return 0;
        }
    } else if ((info->flags & 1) != 0) {
        if (tea_cbc_encrypt_packet(edited_plain, edited_len, ctx->tea_key,
                                   new_enc_payload, &new_enc_len) != 0) {
            if (stats) stats->errors++;
            return 0;
        }
    } else {
        if (edited_len > sizeof(new_enc_payload)) return 0;
        memcpy(new_enc_payload, edited_plain, edited_len);
        new_enc_len = edited_len;
    }

    size_t total_sub_len = game_hdr_len + new_enc_len;
    if (total_sub_len > max_out) return 0;

    memcpy(out_sub, sub_pkt, game_hdr_len);

    uint8_t mask = ctx->xor_mask;
    const int *perm = ctx->permutation;
    int base_hdr_len = info->is_extended ? 10 : 8;

    size_t in_pos = 2;
    for (int i = 0; i < 5; i++) {
        int idx = perm[i];
        if (base_hdr_len == 8 && idx == 2) continue;

        if (idx == 4) {
            uint16_t encoded_len = (uint16_t)new_enc_len;
            out_sub[in_pos] = (uint8_t)((encoded_len & 0xFF) ^ mask);
            out_sub[in_pos + 1] = (uint8_t)(((encoded_len >> 8) & 0xFF) ^ mask);
            break;
        }

        in_pos++;
        if (idx != 0 && idx != 3) in_pos++;
    }

    memcpy(out_sub + game_hdr_len, new_enc_payload, new_enc_len);
    *out_sub_len = total_sub_len;
    return 1;
}

int packet_dispatcher_process(session_context_t *ctx, int target_spread_pct,
                              uint8_t *packet_buf, size_t packet_len,
                              size_t max_buf_len, size_t *out_new_len,
                              dispatcher_stats_t *stats) {
    if (!ctx || !packet_buf || packet_len < 20 || !out_new_len) return -1;
    *out_new_len = packet_len;

    if (stats) stats->total_packets++;

    uint8_t ver = packet_buf[0] >> 4;
    if (ver != 4) return -1;

    size_t ip_hdr_len = (packet_buf[0] & 0x0F) * 4;
    if (ip_hdr_len < 20 || ip_hdr_len > packet_len) return -1;

    uint8_t proto = packet_buf[9];

    if (proto == 6) {
        if (stats) stats->tcp_packets++;
        if (packet_len < ip_hdr_len + 20) return 0;

        uint8_t *tcp_hdr = packet_buf + ip_hdr_len;
        size_t tcp_hdr_len = ((tcp_hdr[12] >> 4) & 0x0F) * 4;
        if (tcp_hdr_len < 20 || ip_hdr_len + tcp_hdr_len > packet_len) return 0;

        uint8_t *tcp_payload = packet_buf + ip_hdr_len + tcp_hdr_len;
        size_t tcp_payload_len = packet_len - (ip_hdr_len + tcp_hdr_len);

        if (tcp_payload_len > 0) {
            session_tracker_feed_tcp(ctx, tcp_payload, tcp_payload_len);
        }
        return 0;
    }

    if (proto == 17) {
        if (stats) stats->udp_packets++;
        if (packet_len < ip_hdr_len + 8) return 0;

        uint8_t *udp_hdr = packet_buf + ip_hdr_len;
        uint16_t udp_len = ((uint16_t)udp_hdr[4] << 8) | udp_hdr[5];
        if (udp_len < 8 || ip_hdr_len + udp_len > packet_len) return 0;

        uint8_t *udp_payload = udp_hdr + 8;
        size_t udp_payload_len = udp_len - 8;
        if (udp_payload_len < 8) return 0;

        uint32_t src_ip = *(uint32_t*)(packet_buf + 12);
        uint32_t dst_ip = *(uint32_t*)(packet_buf + 16);
        uint16_t src_port = ((uint16_t)udp_hdr[0] << 8) | udp_hdr[1];
        uint16_t dst_port = ((uint16_t)udp_hdr[2] << 8) | udp_hdr[3];

        uint32_t server_ip = 0;
        uint16_t server_port = 0;
        if ((dst_port >= 10000 && dst_port <= 10500) ||
            (dst_port >= 7000 && dst_port <= 7100) ||
            (dst_port >= 39000 && dst_port <= 40000) ||
            (ctx->last_server_port != 0 && dst_port == ctx->last_server_port)) {
            server_ip = dst_ip;
            server_port = dst_port;
        } else if ((src_port >= 10000 && src_port <= 10500) ||
                   (src_port >= 7000 && src_port <= 7100) ||
                   (src_port >= 39000 && src_port <= 40000) ||
                   (ctx->last_server_port != 0 && src_port == ctx->last_server_port)) {
            server_ip = src_ip;
            server_port = src_port;
        }

        udp_packet_info_t info = {0};
        if (!session_tracker_inspect_udp_endpoint(ctx, udp_payload, udp_payload_len, server_ip, server_port, &info)) {
            return 0;
        }

        if (stats) stats->game_packets++;

        int is_bundle = (info.flags & 8) != 0;
        uint8_t rebuilt_udp[16384];
        size_t rebuilt_len = 0;
        int any_modified = 0;

        size_t offset = 0;
        int sub_idx = 0;
        udp_packet_info_t sub_info = info;

        while (offset + 8 <= udp_payload_len) {
            if (sub_idx > 0) {
                if (!session_tracker_decode_subpacket(udp_payload + offset, udp_payload_len - offset,
                                                      ctx->xor_mask, ctx->permutation, 0, &sub_info)) {
                    break;
                }
            }

            size_t orig_sub_len = (size_t)sub_info.header_len + (size_t)sub_info.payload_len;
            if (offset + orig_sub_len > udp_payload_len) break;

            uint8_t mod_sub[9000];
            size_t mod_sub_len = 0;
            if (rebuild_subpacket_849(ctx, target_spread_pct, udp_payload + offset, &sub_info,
                                      mod_sub, sizeof(mod_sub), &mod_sub_len, stats)) {
                if (!any_modified) {
                    if (offset > sizeof(rebuilt_udp)) return 0;
                    if (offset > 0) {
                        memcpy(rebuilt_udp, udp_payload, offset);
                    }
                    rebuilt_len = offset;
                    any_modified = 1;
                }
                if (rebuilt_len + mod_sub_len > sizeof(rebuilt_udp)) return 0;
                memcpy(rebuilt_udp + rebuilt_len, mod_sub, mod_sub_len);
                rebuilt_len += mod_sub_len;
            } else if (any_modified) {
                if (rebuilt_len + orig_sub_len > sizeof(rebuilt_udp)) return 0;
                memcpy(rebuilt_udp + rebuilt_len, udp_payload + offset, orig_sub_len);
                rebuilt_len += orig_sub_len;
            }

            offset += orig_sub_len;
            sub_idx++;
            if (!is_bundle) break;
        }

        if (any_modified) {
            if (offset < udp_payload_len) {
                size_t rem = udp_payload_len - offset;
                if (rebuilt_len + rem > sizeof(rebuilt_udp)) return 0;
                memcpy(rebuilt_udp + rebuilt_len, udp_payload + offset, rem);
                rebuilt_len += rem;
            }

            size_t new_packet_len = ip_hdr_len + 8 + rebuilt_len;
            if (new_packet_len > max_buf_len) return 0;

            rebuilt_udp[1] = session_tracker_calc_crc(rebuilt_udp, rebuilt_len);
            memcpy(udp_payload, rebuilt_udp, rebuilt_len);

            uint16_t new_udp_len = (uint16_t)(8 + rebuilt_len);
            udp_hdr[4] = (uint8_t)(new_udp_len >> 8);
            udp_hdr[5] = (uint8_t)(new_udp_len & 0xFF);

            packet_buf[2] = (uint8_t)(new_packet_len >> 8);
            packet_buf[3] = (uint8_t)(new_packet_len & 0xFF);

            recalculate_ipv4_checksum(packet_buf);
            recalculate_udp_checksum(packet_buf, udp_hdr, new_udp_len);

            *out_new_len = new_packet_len;
            if (stats) stats->modified_packets++;
            return 1;
        }
    }

    return 0;
}
