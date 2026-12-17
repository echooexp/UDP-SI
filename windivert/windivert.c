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
    volatile bool        *enabled;
    windivert_status_t   *status;
    volatile bool        *should_exit;
} engine_ctx_t;

static HANDLE g_hWD = INVALID_HANDLE_VALUE;
static HANDLE g_hSniff = INVALID_HANDLE_VALUE;
static CRITICAL_SECTION g_ctx_cs;
static volatile LONG g_cs_init = 0;

static void ensure_ctx_cs(void) {
    if (InterlockedCompareExchange(&g_cs_init, 1, 0) == 0) {
        InitializeCriticalSection(&g_ctx_cs);
        InterlockedExchange(&g_cs_init, 2);
    } else {
        while (InterlockedCompareExchange(&g_cs_init, 2, 2) != 2) {
            Sleep(0);
        }
    }
}

static void send_one_weapon_packet(HANDLE hWD,
                                   const WINDIVERT_ADDRESS *inbound_addr,
                                   uint32_t src_ip, uint16_t src_port,
                                   uint32_t dst_ip, uint16_t dst_port,
                                   const uint32_t tea_key[4], uint8_t xor_mask, const int perm[5],
                                   int profile_idx, int spread_pct, uint16_t *ident,
                                   windivert_status_t *status) {
    uint8_t game_payload[4096];
    uint8_t syn_pkt[4096];
    const uint8_t lead = 100;

    size_t game_len = config_generator_build_packet_ex(
        profile_idx, spread_pct, lead, 0,
        tea_key, xor_mask, perm,
        game_payload, sizeof(game_payload));
    if (game_len == 0 || game_len > 3500) return;

    size_t total_ip_len = 20 + 8 + game_len;
    if (total_ip_len > sizeof(syn_pkt)) return;

    uint16_t id = (*ident)++;
    syn_pkt[0] = 0x45;
    syn_pkt[1] = 0x00;
    syn_pkt[2] = (uint8_t)(total_ip_len >> 8);
    syn_pkt[3] = (uint8_t)(total_ip_len & 0xFF);
    syn_pkt[4] = (uint8_t)(id >> 8);
    syn_pkt[5] = (uint8_t)(id & 0xFF);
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
    if (WinDivertSend(hWD, syn_pkt, (UINT)total_ip_len, &sent, &inj_addr) && sent > 0 && status) {
        InterlockedIncrement64((volatile LONG64 *)&status->pkt_modified);
    }
}

static DWORD WINAPI TcpSniffThreadProc(LPVOID param) {
    engine_ctx_t *ec = (engine_ctx_t *)param;
    windivert_status_t *st = ec->status;

    const char *tcp_filter =
        "ip and tcp and inbound and ("
        "(tcp.SrcPort >= 10000 and tcp.SrcPort <= 10500) or "
        "(tcp.SrcPort >= 7000 and tcp.SrcPort <= 7100) or "
        "(tcp.SrcPort >= 39000 and tcp.SrcPort <= 40000))";
    const char *tcp_fallback = "ip and tcp and inbound";

    HANDLE hSniff = WinDivertOpen(tcp_filter, WINDIVERT_LAYER_NETWORK, 0, WINDIVERT_FLAG_SNIFF);
    if (hSniff == INVALID_HANDLE_VALUE) {
        hSniff = WinDivertOpen(tcp_fallback, WINDIVERT_LAYER_NETWORK, 0, WINDIVERT_FLAG_SNIFF);
    }
    if (hSniff == INVALID_HANDLE_VALUE) {
        return 1;
    }
    g_hSniff = hSniff;

    uint8_t *pkt = (uint8_t *)malloc(PKT_BUF_SIZE);
    if (!pkt) {
        g_hSniff = INVALID_HANDLE_VALUE;
        WinDivertClose(hSniff);
        return 2;
    }

    WINDIVERT_ADDRESS addr;
    while (!(*ec->should_exit)) {
        UINT recv_len = 0;
        if (!WinDivertRecv(hSniff, pkt, PKT_BUF_SIZE, &recv_len, &addr)) {
            DWORD err = GetLastError();
            if (err == ERROR_NO_DATA || err == ERROR_OPERATION_ABORTED) break;
            Sleep(5);
            continue;
        }
        if (recv_len < 40 || pkt[9] != 6) continue;

        InterlockedIncrement64((volatile LONG64 *)&st->pkt_tcp);
        size_t ip_hdr_len = (size_t)(pkt[0] & 0x0F) * 4;
        if (recv_len > ip_hdr_len + 20) {
            uint8_t *tcp_hdr = pkt + ip_hdr_len;
            size_t tcp_hdr_len = (size_t)((tcp_hdr[12] >> 4) & 0x0F) * 4;
            if (tcp_hdr_len >= 20 && recv_len > ip_hdr_len + tcp_hdr_len) {
                uint8_t *tcp_payload = tcp_hdr + tcp_hdr_len;
                size_t tcp_payload_len = (size_t)recv_len - (ip_hdr_len + tcp_hdr_len);
                if (tcp_payload_len > 0) {
                    EnterCriticalSection(&g_ctx_cs);
                    session_tracker_feed_tcp(ec->ctx, tcp_payload, tcp_payload_len);
                    LeaveCriticalSection(&g_ctx_cs);
                }
            }
        }
    }

    free(pkt);
    g_hSniff = INVALID_HANDLE_VALUE;
    WinDivertClose(hSniff);
    return 0;
}

static DWORD WINAPI EngineThread(LPVOID param) {
    engine_ctx_t *ec = (engine_ctx_t *)param;
    windivert_status_t *st = ec->status;

    ensure_ctx_cs();

    const char *primary_filter =
        "ip and udp and ("
        "(udp.DstPort >= 10000 and udp.DstPort <= 10500) or (udp.SrcPort >= 10000 and udp.SrcPort <= 10500) or "
        "(udp.DstPort >= 7000 and udp.DstPort <= 7100) or (udp.SrcPort >= 7000 and udp.SrcPort <= 7100) or "
        "(udp.DstPort >= 39000 and udp.DstPort <= 40000) or (udp.SrcPort >= 39000 and udp.SrcPort <= 40000))";
    const char *fallback_filter = "ip and udp";

    HANDLE hWD = WinDivertOpen(primary_filter, WINDIVERT_LAYER_NETWORK, 0, 0);
    if (hWD != INVALID_HANDLE_VALUE) {
        strncpy_s(st->filter_str, sizeof(st->filter_str), primary_filter, _TRUNCATE);
    } else {
        hWD = WinDivertOpen(fallback_filter, WINDIVERT_LAYER_NETWORK, 0, 0);
        if (hWD != INVALID_HANDLE_VALUE) {
            strncpy_s(st->filter_str, sizeof(st->filter_str), fallback_filter, _TRUNCATE);
        }
    }

    if (hWD == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        snprintf(st->error_msg, sizeof(st->error_msg), "WinDivertOpen failed: error %lu", err);
        InterlockedExchange(&st->has_error, 1);
        free(ec);
        return 1;
    }

    g_hWD = hWD;
    WinDivertSetParam(hWD, WINDIVERT_PARAM_QUEUE_LENGTH, 8192);
    WinDivertSetParam(hWD, WINDIVERT_PARAM_QUEUE_SIZE,   33554432);
    WinDivertSetParam(hWD, WINDIVERT_PARAM_QUEUE_TIME,   2000);

    HANDLE tcp_thread = CreateThread(NULL, 0, TcpSniffThreadProc, ec, 0, NULL);

    InterlockedExchange(&st->active, 1);

    uint8_t *pkt = (uint8_t *)malloc(PKT_BUF_SIZE);
    if (!pkt) {
        snprintf(st->error_msg, sizeof(st->error_msg), "malloc failed");
        InterlockedExchange(&st->has_error, 1);
        if (g_hSniff != INVALID_HANDLE_VALUE) WinDivertShutdown(g_hSniff, WINDIVERT_SHUTDOWN_BOTH);
        if (tcp_thread) { WaitForSingleObject(tcp_thread, 2000); CloseHandle(tcp_thread); }
        g_hWD = INVALID_HANDLE_VALUE;
        WinDivertClose(hWD);
        free(ec);
        return 2;
    }

    WINDIVERT_ADDRESS addr;

    #define MAX_INJ_SLOTS 4
    typedef struct {
        bool              in_use;
        bool              active;
        bool              injected;
        bool              ended_by_byebye;
        uint32_t          src_ip;
        uint16_t          src_port;
        uint32_t          dst_ip;
        uint16_t          dst_port;
        WINDIVERT_ADDRESS inbound_addr;
        uint32_t          tea_key[4];
        uint8_t           xor_mask;
        int               permutation[5];
        int               inj_idx;
        int               inj_spread;
        ULONGLONG         last_pkt_ms;
        ULONGLONG         byebye_ms;
    } inj_slot_t;

    inj_slot_t slots[MAX_INJ_SLOTS];
    memset(slots, 0, sizeof(slots));
    int rr_cursor = 0;

    bool was_enabled = *ec->enabled;
    ULONGLONG last_inj_tick = 0;
    int last_spread = *ec->spread_pct;
    int pending_spread = *ec->spread_pct;
    ULONGLONG spread_change_ms = 0;
    bool spread_dirty = false;
    uint16_t syn_ident = 2000;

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

        InterlockedIncrement64((volatile LONG64 *)&st->pkt_recv);

        bool cur_enabled = *ec->enabled;
        int cur_spread = *ec->spread_pct;
        ULONGLONG loop_now = GetTickCount64();

        if (was_enabled && !cur_enabled) {
            memset(slots, 0, sizeof(slots));
            rr_cursor = 0;
            last_inj_tick = 0;
            spread_dirty = false;
        }
        was_enabled = cur_enabled;

        if (cur_spread != pending_spread) {
            pending_spread = cur_spread;
            spread_change_ms = loop_now;
            spread_dirty = (cur_spread != last_spread);
        }

        if (pkt[9] == 17) {
            InterlockedIncrement64((volatile LONG64 *)&st->pkt_udp);

            size_t ip_hdr_len = (size_t)(pkt[0] & 0x0F) * 4;
            if (recv_len > ip_hdr_len + 8) {
                uint8_t *udp_hdr  = pkt + ip_hdr_len;
                uint8_t *udp_data = udp_hdr + 8;
                int      udp_data_len = (int)recv_len - (int)(ip_hdr_len + 8);

                if (udp_data_len >= 8 && udp_data[0] >= 90 && udp_data[0] <= 110) {
                    InterlockedIncrement64((volatile LONG64 *)&st->pkt_game);

                    uint32_t src_ip = *(uint32_t*)(pkt + 12);
                    uint32_t dst_ip = *(uint32_t*)(pkt + 16);
                    uint16_t src_port = ((uint16_t)udp_hdr[0] << 8) | udp_hdr[1];
                    uint16_t dst_port = ((uint16_t)udp_hdr[2] << 8) | udp_hdr[3];
                    uint32_t ep_ip = addr.Outbound ? dst_ip : src_ip;
                    uint16_t ep_port = addr.Outbound ? dst_port : src_port;

                    EnterCriticalSection(&g_ctx_cs);

                    int has_key = (ec->ctx->has_valid_key || ec->ctx->num_candidates > 0);
                    int is_byebye = 0;

                    if (has_key) {
                        if (cur_enabled) {
                            size_t out_len = recv_len;
                            dispatcher_stats_t ds = {0};
                            int res = packet_dispatcher_process(
                                ec->ctx, cur_spread, pkt, (size_t)recv_len,
                                PKT_BUF_SIZE, &out_len, &ds);
                            if (res == 1) {
                                WinDivertHelperCalcChecksums(pkt, (UINT)out_len, &addr, 0);
                                recv_len = (UINT)out_len;
                                udp_data_len = (int)recv_len - (int)(ip_hdr_len + 8);
                                InterlockedIncrement64((volatile LONG64 *)&st->pkt_modified);
                            }
                        }

                        udp_packet_info_t uinfo = {0};
                        if (udp_data_len >= 8 &&
                            session_tracker_inspect_udp_endpoint(ec->ctx, udp_data, (size_t)udp_data_len,
                                                                 ep_ip, ep_port, &uinfo)) {
                            if (uinfo.send_option == 3) {
                                is_byebye = 1;
                            }
                        }
                    }

                    if (is_byebye) {
                        LeaveCriticalSection(&g_ctx_cs);
                        for (int s = 0; s < MAX_INJ_SLOTS; s++) {
                            if (slots[s].in_use && slots[s].src_ip == ep_ip && slots[s].src_port == ep_port) {
                                slots[s].active = false;
                                slots[s].injected = false;
                                slots[s].ended_by_byebye = true;
                                slots[s].byebye_ms = loop_now;
                            }
                        }
                    } else if (!addr.Outbound && ec->ctx->has_valid_key) {
                        int idx = -1;
                        int free_idx = -1;
                        int oldest_idx = 0;
                        for (int s = 0; s < MAX_INJ_SLOTS; s++) {
                            if (slots[s].in_use && slots[s].src_ip == src_ip && slots[s].src_port == src_port) {
                                idx = s;
                                break;
                            }
                            if (!slots[s].in_use && free_idx < 0) free_idx = s;
                            if (slots[s].last_pkt_ms < slots[oldest_idx].last_pkt_ms) oldest_idx = s;
                        }
                        if (idx < 0) {
                            idx = (free_idx >= 0) ? free_idx : oldest_idx;
                            memset(&slots[idx], 0, sizeof(slots[idx]));
                            slots[idx].in_use = true;
                        }

                        inj_slot_t *sl = &slots[idx];
                        bool key_changed = sl->injected &&
                            (memcmp(sl->tea_key, ec->ctx->tea_key, sizeof(sl->tea_key)) != 0);
                        bool idle_gap = (sl->last_pkt_ms != 0 && (loop_now - sl->last_pkt_ms) > 15000);

                        if (sl->ended_by_byebye) {
                            if (key_changed || idle_gap || (loop_now - sl->byebye_ms) >= 2500) {
                                sl->ended_by_byebye = false;
                                sl->injected = false;
                                sl->active = false;
                            }
                        } else if (key_changed || idle_gap) {
                            sl->injected = false;
                            sl->active = false;
                        }

                        sl->last_pkt_ms = loop_now;
                        sl->inbound_addr = addr;
                        sl->src_ip = src_ip;
                        sl->src_port = src_port;
                        sl->dst_ip = dst_ip;
                        sl->dst_port = dst_port;
                        memcpy(sl->tea_key, ec->ctx->tea_key, sizeof(sl->tea_key));
                        sl->xor_mask = ec->ctx->xor_mask;
                        memcpy(sl->permutation, ec->ctx->permutation, sizeof(sl->permutation));

                        LeaveCriticalSection(&g_ctx_cs);

                        if (cur_enabled && !sl->ended_by_byebye && !sl->injected) {
                            sl->injected = true;
                            sl->active = true;
                            sl->inj_idx = 0;
                            sl->inj_spread = cur_spread;
                            last_spread = cur_spread;
                            pending_spread = cur_spread;
                            spread_dirty = false;
                            last_inj_tick = 0;
                        }
                    } else {
                        LeaveCriticalSection(&g_ctx_cs);
                    }
                }
            }
        }

        if (cur_enabled && spread_dirty && (loop_now - spread_change_ms >= 400)) {
            for (int s = 0; s < MAX_INJ_SLOTS; s++) {
                if (slots[s].in_use && !slots[s].ended_by_byebye) {
                    slots[s].injected = true;
                    slots[s].active = true;
                    slots[s].inj_idx = 0;
                    slots[s].inj_spread = pending_spread;
                }
            }
            last_spread = pending_spread;
            spread_dirty = false;
            last_inj_tick = 0;
        }

        UINT sent_len = 0;
        WinDivertSend(hWD, pkt, recv_len, &sent_len, &addr);
        if (sent_len > 0) InterlockedIncrement64((volatile LONG64 *)&st->pkt_sent);

        if (cur_enabled && !(*ec->should_exit)) {
            bool any_active = false;
            for (int s = 0; s < MAX_INJ_SLOTS; s++) {
                if (slots[s].in_use && slots[s].active && !slots[s].ended_by_byebye) {
                    any_active = true;
                    break;
                }
            }
            if (any_active) {
                ULONGLONG now_inj = GetTickCount64();
                int budget = (last_inj_tick == 0) ? 16 : (int)((now_inj - last_inj_tick) / 2);
                if (budget > 16) budget = 16;

                while (budget > 0) {
                    inj_slot_t *picked = NULL;
                    for (int n = 0; n < MAX_INJ_SLOTS; n++) {
                        int si = (rr_cursor + n) % MAX_INJ_SLOTS;
                        if (slots[si].in_use && slots[si].active && !slots[si].ended_by_byebye) {
                            picked = &slots[si];
                            rr_cursor = (si + 1) % MAX_INJ_SLOTS;
                            break;
                        }
                    }
                    if (!picked) break;

                    while (picked->inj_idx < TOTAL_WEAPON_PROFILES &&
                           !config_generator_should_inject(picked->inj_idx)) {
                        picked->inj_idx++;
                    }
                    if (picked->inj_idx < TOTAL_WEAPON_PROFILES) {
                        send_one_weapon_packet(hWD, &picked->inbound_addr,
                                               picked->src_ip, picked->src_port,
                                               picked->dst_ip, picked->dst_port,
                                               picked->tea_key, picked->xor_mask, picked->permutation,
                                               picked->inj_idx, picked->inj_spread, &syn_ident, st);
                        picked->inj_idx++;
                        last_inj_tick = now_inj;
                        budget--;
                    }
                    while (picked->inj_idx < TOTAL_WEAPON_PROFILES &&
                           !config_generator_should_inject(picked->inj_idx)) {
                        picked->inj_idx++;
                    }
                    if (picked->inj_idx >= TOTAL_WEAPON_PROFILES) {
                        picked->active = false;
                    }
                }
            }
        }
    }

    free(pkt);

    if (g_hSniff != INVALID_HANDLE_VALUE) {
        WinDivertShutdown(g_hSniff, WINDIVERT_SHUTDOWN_BOTH);
    }
    if (tcp_thread) {
        WaitForSingleObject(tcp_thread, 2000);
        CloseHandle(tcp_thread);
    }

    g_hWD = INVALID_HANDLE_VALUE;
    WinDivertShutdown(hWD, WINDIVERT_SHUTDOWN_BOTH);
    WinDivertClose(hWD);
    InterlockedExchange(&st->active, 0);
    free(ec);
    return 0;
}

HANDLE windivert_engine_start(
    session_context_t  *ctx,
    volatile int       *spread_pct,
    volatile bool      *enabled,
    windivert_status_t *status,
    volatile bool      *should_exit)
{
    if (!ctx || !spread_pct || !enabled || !status || !should_exit) return NULL;

    memset(status, 0, sizeof(*status));

    engine_ctx_t *ec = (engine_ctx_t *)malloc(sizeof(engine_ctx_t));
    if (!ec) return NULL;

    ec->ctx         = ctx;
    ec->spread_pct  = spread_pct;
    ec->enabled     = enabled;
    ec->status      = status;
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
    if (g_hSniff != INVALID_HANDLE_VALUE) {
        WinDivertShutdown(g_hSniff, WINDIVERT_SHUTDOWN_RECV);
    }
    if (g_hWD != INVALID_HANDLE_VALUE) {
        WinDivertShutdown(g_hWD, WINDIVERT_SHUTDOWN_RECV);
    }
    if (!thread) return;
    WaitForSingleObject(thread, timeout_ms);
    CloseHandle(thread);
}
