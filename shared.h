#ifndef INSANE_SHARED_H
#define INSANE_SHARED_H

#include <stdint.h>
#include <stdbool.h>

#define INSANE_SHM_NAME L"Local\\UDP-SI"
#define INSANE_SHM_MAGIC 0x494E5341

#pragma pack(push, 8)
typedef struct {
    uint32_t magic;
    uint32_t target_spread_pct;
    int target_region;

    int has_valid_key;
    char session_key_hex[33];
    uint32_t tea_key[4];
    uint8_t xor_mask;
    int permutation[5];

    uint32_t match_count;
    uint32_t current_server_ip;
    uint16_t current_server_port;
    uint16_t reserved16;
    char     target_package[64];

    uint64_t total_packets;
    uint64_t tcp_packets;
    uint64_t udp_game_packets;
    uint64_t modified_weapons;
    uint64_t hook_recvfrom_calls;
    uint64_t hook_wsarecvfrom_calls;
    uint64_t hook_sendto_calls;
    uint64_t hook_wsasendto_calls;

    uint32_t log_write_idx;
    char latest_log[256];
    uint32_t enabled;
} insane_shared_mem_t;
#pragma pack(pop)

#endif

