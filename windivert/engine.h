#ifndef WINDIVERT_ENGINE_H
#define WINDIVERT_ENGINE_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <stdint.h>
#include <stdbool.h>
#include "../protocol/sessiontracker.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    volatile LONG   active;
    volatile LONG   has_error;
    char            error_msg[256];
    char            filter_str[512];

    uint64_t        pkt_recv;
    uint64_t        pkt_sent;
    uint64_t        pkt_tcp;
    uint64_t        pkt_udp;
    uint64_t        pkt_game;
    uint64_t        pkt_modified;
} windivert_status_t;

HANDLE windivert_engine_start(
    session_context_t    *ctx,
    volatile int         *spread_pct,
    volatile bool        *enabled,
    windivert_status_t   *status,
    volatile bool        *should_exit
);

void windivert_engine_stop(HANDLE thread, DWORD timeout_ms);

#ifdef __cplusplus
}
#endif

#endif
