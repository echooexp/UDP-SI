#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winsock2.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>

#include "WinDivert.h"
#include "engine.h"
#include "../protocol/sessiontracker.h"
#include "../protocol/configgenerator.h"
#include "../tunnel/packetdispatcher.h"

#define PKT_BUF_SIZE 65600

typedef struct {
    session_context_t    *ctx;
    volatile int         *spread_pct;
    windivert_status_t   *status;
    volatile bool        *should_exit;
} engine_ctx_t;

static void InjectWeaponConfigs(HANDLE hWD, const WINDIVERT_ADDRESS *inbound_addr,
                                uint32_t src_ip, uint16_t src_port,
                                uint32_t dst_ip, uint16_t dst_port,
                                session_context_t *ctx, int spread_pct,
                                windivert_status_t *st) {
    if (!ctx || !ctx->has_valid_key || !inbound_addr) return;

    uint8_t game_payload[4096];
    uint8_t syn_pkt[4096];
    static uint16_t ident = 2000;

    uint8_t lead = 100;

    for (int p_idx = 0; p_idx < 17; p_idx++) {
        size_t game_len = config_generator_build_packet(p_idx, spread_pct, lead,
                                                       ctx->tea_key, ctx->xor_mask, ctx->permutation,
                                                       game_payload, sizeof(game_payload));
        if (game_len == 0 || game_len > 3500) continue;

        size_t total_ip_len = 20 + 8 + game_len;
        if (total_ip_len > sizeof(syn_pkt)) continue;

        syn_pkt[0] = 0x45;
        syn_pkt[1] = 0x00;
        syn_pkt[2] = (uint8_t)(total_ip_len >> 8);
        syn_pkt[3] = (uint8_t)(total_ip_len & 0xFF);
        syn_pkt[4] = (uint8_t)(ident >> 8);
        syn_pkt[5] = (uint8_t)(ident & 0xFF);
        ident++;
        syn_pkt[6] = 0x00; syn_pkt[7] = 0x00;
        syn_pkt[8] = 64;
        syn_pkt[9] = 17;
        syn_pkt[10] = 0x00; syn_pkt[11] = 0x00;
        *(uint32_t*)(syn_pkt + 12) = src_ip;
        *(uint32_t*)(syn_pkt + 16) = dst_ip;

        syn_pkt[20] = (uint8_t)(src_port >> 8);
        syn_pkt[21] = (uint8_t)(src_port & 0xFF);
        syn_pkt[22] = (uint8_t)(dst_port >> 8);
        syn_pkt[23] = (uint8_t)(dst_port & 0xFF);
        size_t udp_len = 8 + game_len;
        syn_pkt[24] = (uint8_t)(udp_len >> 8);
        syn_pkt[25] = (uint8_t)(udp_len & 0xFF);
        syn_pkt[26] = 0x00; syn_pkt[27] = 0x00;

        memcpy(syn_pkt + 28, game_payload, game_len);

        WINDIVERT_ADDRESS inj_addr = *inbound_addr;
        inj_addr.Outbound = 0;

        WinDivertHelperCalcChecksums(syn_pkt, (UINT)total_ip_len, &inj_addr, 0);

        UINT sent = 0;
        if (WinDivertSend(hWD, syn_pkt, (UINT)total_ip_len, &sent, &inj_addr)) {
            st->pkt_modified++;
        }
        Sleep(2);
    }
}

static DWORD WINAPI EngineThread(LPVOID param)
{
    engine_ctx_t *ec = (engine_ctx_t *)param;
    windivert_status_t *st = ec->status;

    const char *primary_filter =
        "ip and ((tcp and ("
        "(tcp.DstPort >= 10000 and tcp.DstPort <= 10500) or (tcp.SrcPort >= 10000 and tcp.SrcPort <= 10500) or "
        "(tcp.DstPort >= 7000 and tcp.DstPort <= 7100) or (tcp.SrcPort >= 7000 and tcp.SrcPort <= 7100) or "
        "(tcp.DstPort >= 39000 and tcp.DstPort <= 40000) or (tcp.SrcPort >= 39000 and tcp.SrcPort <= 40000))) or "
        "(udp and ("
        "(udp.DstPort >= 10000 and udp.DstPort <= 10500) or (udp.SrcPort >= 10000 and udp.SrcPort <= 10500) or "
        "(udp.DstPort >= 7000 and udp.DstPort <= 7100) or (udp.SrcPort >= 7000 and udp.SrcPort <= 7100) or "
        "(udp.DstPort >= 39000 and udp.DstPort <= 40000) or (udp.SrcPort >= 39000 and udp.SrcPort <= 40000))))";
    const char *fallback_filter = "ip and (tcp or udp)";

    HANDLE hWD = WinDivertOpen(
        primary_filter,
        WINDIVERT_LAYER_NETWORK,
        0,
        0
    );

    if (hWD != INVALID_HANDLE_VALUE) {
        strncpy_s(st->filter_str, sizeof(st->filter_str), primary_filter, _TRUNCATE);
    } else {
        hWD = WinDivertOpen(
            fallback_filter,
            WINDIVERT_LAYER_NETWORK,
            0,
            0
        );
        if (hWD != INVALID_HANDLE_VALUE) {
            strncpy_s(st->filter_str, sizeof(st->filter_str), fallback_filter, _TRUNCATE);
        }
    }

    if (hWD == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        snprintf(st->error_msg, sizeof(st->error_msg),
                 "WinDivertOpen failed: error %lu",
                 err);
        InterlockedExchange(&st->has_error, 1);
        free(ec);
        return 1;
    }

    WinDivertSetParam(hWD, WINDIVERT_PARAM_QUEUE_LENGTH, 8192);
    WinDivertSetParam(hWD, WINDIVERT_PARAM_QUEUE_SIZE,   33554432);
    WinDivertSetParam(hWD, WINDIVERT_PARAM_QUEUE_TIME,   2000);

    InterlockedExchange(&st->active, 1);

    uint8_t *pkt = (uint8_t *)malloc(PKT_BUF_SIZE);
    if (!pkt) {
        snprintf(st->error_msg, sizeof(st->error_msg), "malloc failed");
        InterlockedExchange(&st->has_error, 1);
        WinDivertClose(hWD);
        free(ec);
        return 2;
    }

    WINDIVERT_ADDRESS addr;
    uint32_t last_injected_match = 0;
    int last_injected_spread = 0;

    while (!(*ec->should_exit)) {
        UINT recv_len = 0;
        if (!WinDivertRecv(hWD, pkt, PKT_BUF_SIZE, &recv_len, &addr)) {
            DWORD err = GetLastError();
            if (err == ERROR_NO_DATA || err == ERROR_OPERATION_ABORTED) break;
            Sleep(5);
            continue;
        }

        if (recv_len < 20) {
            WinDivertSend(hWD, pkt, recv_len, NULL, &addr);
            continue;
        }

        st->pkt_recv++;

        uint8_t ip_proto = pkt[9];
        bool modified = false;

        if (ip_proto == 6) {
            st->pkt_tcp++;

            size_t ip_hdr_len = (size_t)(pkt[0] & 0x0F) * 4;
            if (recv_len > ip_hdr_len + 20) {
                uint8_t *tcp_hdr = pkt + ip_hdr_len;
                size_t tcp_hdr_len = (size_t)((tcp_hdr[12] >> 4) & 0x0F) * 4;
                uint8_t *tcp_payload = tcp_hdr + tcp_hdr_len;
                int tcp_payload_len = (int)recv_len - (int)(ip_hdr_len + tcp_hdr_len);

                if (tcp_payload_len > 0) {
                    session_tracker_feed_tcp(
                        ec->ctx,
                        tcp_payload,
                        (size_t)tcp_payload_len
                    );
                }
            }
        } else if (ip_proto == 17) {
            st->pkt_udp++;

            size_t ip_hdr_len = (size_t)(pkt[0] & 0x0F) * 4;
            if (recv_len > ip_hdr_len + 8) {
                uint8_t *udp_hdr  = pkt + ip_hdr_len;
                uint8_t *udp_data = udp_hdr + 8;
                int      udp_data_len = (int)recv_len - (int)(ip_hdr_len + 8);

                if (udp_data_len >= 1 &&
                    udp_data[0] >= 90  &&
                    udp_data[0] <= 110)
                {
                    st->pkt_game++;

                    if (ec->ctx->has_valid_key && !addr.Outbound) {
                        if (last_injected_match != ec->ctx->match_count || last_injected_spread != *ec->spread_pct) {
                            uint32_t s_ip = *(uint32_t*)(pkt + 12);
                            uint32_t c_ip = *(uint32_t*)(pkt + 16);
                            uint16_t s_port = ((uint16_t)udp_hdr[0] << 8) | udp_hdr[1];
                            uint16_t c_port = ((uint16_t)udp_hdr[2] << 8) | udp_hdr[3];

                            last_injected_match = ec->ctx->match_count;
                            last_injected_spread = *ec->spread_pct;

                            InjectWeaponConfigs(hWD, &addr, s_ip, s_port, c_ip, c_port,
                                                ec->ctx, *ec->spread_pct, st);
                        }
                    }

                    if (ec->ctx->has_valid_key || ec->ctx->num_candidates > 0) {
                        size_t out_len = recv_len;
                        dispatcher_stats_t ds = {0};

                        int res = packet_dispatcher_process(
                            ec->ctx,
                            *ec->spread_pct,
                            pkt,
                            (size_t)recv_len,
                            PKT_BUF_SIZE,
                            &out_len,
                            &ds
                        );

                        if (res == 1) {
                            WinDivertHelperCalcChecksums(pkt, (UINT)out_len, &addr, 0);
                            recv_len = (UINT)out_len;
                            st->pkt_modified++;
                            modified = true;
                        }
                    }
                }
            }
        }

        UINT sent_len = 0;
        WinDivertSend(hWD, pkt, recv_len, &sent_len, &addr);
        if (sent_len > 0) st->pkt_sent++;

        (void)modified;
    }

    free(pkt);
    WinDivertShutdown(hWD, WINDIVERT_SHUTDOWN_BOTH);
    WinDivertClose(hWD);
    InterlockedExchange(&st->active, 0);
    free(ec);
    return 0;
}

HANDLE windivert_engine_start(
    session_context_t  *ctx,
    volatile int       *spread_pct,
    windivert_status_t *status,
    volatile bool      *should_exit)
{
    if (!ctx || !spread_pct || !status || !should_exit) return NULL;

    memset(status, 0, sizeof(*status));

    engine_ctx_t *ec = (engine_ctx_t *)malloc(sizeof(engine_ctx_t));
    if (!ec) return NULL;

    ec->ctx        = ctx;
    ec->spread_pct = spread_pct;
    ec->status     = status;
    ec->should_exit = should_exit;

    HANDLE h = CreateThread(NULL, 0, EngineThread, ec, 0, NULL);
    if (!h) {
        free(ec);
        snprintf(status->error_msg, sizeof(status->error_msg),
                 "CreateThread failed: error %lu", GetLastError());
        InterlockedExchange(&status->has_error, 1);
    }
    return h;
}

void windivert_engine_stop(HANDLE thread, DWORD timeout_ms)
{
    if (!thread) return;
    WaitForSingleObject(thread, timeout_ms);
    CloseHandle(thread);
}
