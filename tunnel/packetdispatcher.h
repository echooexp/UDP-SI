#ifndef PACKET_DISPATCHER_H
#define PACKET_DISPATCHER_H

#include <stdint.h>
#include <stddef.h>
#include "../protocol/sessiontracker.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint64_t total_packets;
    uint64_t tcp_packets;
    uint64_t udp_packets;
    uint64_t game_packets;
    uint64_t modified_packets;
    uint64_t errors;
} dispatcher_stats_t;

int packet_dispatcher_process(session_context_t *ctx, int target_spread_pct,
                              uint8_t *packet_buf, size_t packet_len,
                              size_t max_buf_len, size_t *out_new_len,
                              dispatcher_stats_t *stats);

#ifdef __cplusplus
}
#endif

#endif
