#ifndef SESSION_TRACKER_H
#define SESSION_TRACKER_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MAX_CANDIDATE_KEYS          16
#define TCP_STREAM_BUF_SIZE         65536
#define MATCH_INACTIVITY_TIMEOUT_MS 30000

typedef struct {
    char     key_hex[33];
    uint32_t tea_key[4];
    uint8_t  xor_mask;
    int      permutation[5];
    uint64_t timestamp;
    int      verified;
    char     server_endpoint[64];
    uint32_t server_ip;
    uint16_t server_port;
} session_key_candidate_t;

typedef struct {
    char session_key_hex[33];
    uint32_t tea_key[4];
    uint8_t xor_mask;
    int permutation[5];
    int has_valid_key;
    uint64_t total_tcp_bytes;
    uint64_t total_udp_packets;
    uint64_t modified_packets;

    session_key_candidate_t candidates[MAX_CANDIDATE_KEYS];
    int num_candidates;
    int active_candidate_idx;

    uint8_t tcp_stream[TCP_STREAM_BUF_SIZE];
    size_t  tcp_stream_len;

    uint32_t last_server_ip;
    uint16_t last_server_port;
    uint64_t last_packet_time;
    uint32_t match_count;
    uint64_t last_rotation_time_ms;
    int      in_match;
} session_context_t;

typedef struct {
    int is_game_packet;
    int is_extended;
    int header_len;
    uint32_t packet_cmd;
    uint32_t flags;
    uint32_t payload_len;
    uint8_t crc;
    uint8_t send_option;
    int candidate_idx;
} udp_packet_info_t;

void session_tracker_init(session_context_t *ctx);
void session_tracker_reset_match(session_context_t *ctx);
int session_tracker_add_candidate(session_context_t *ctx, const char *key_hex, const int perm[5]);
int session_tracker_add_candidate_endpoint(session_context_t *ctx, const char *key_hex, const int perm[5],
                                           const char *endpoint, uint32_t server_ip, uint16_t server_port);
int session_tracker_set_auth_key(session_context_t *ctx, const char *key_hex, const int perm[5],
                                 const char *endpoint, uint32_t server_ip, uint16_t server_port);
void session_tracker_notify_match_transition(session_context_t *ctx, uint32_t server_ip, uint16_t server_port);
int session_tracker_feed_tcp(session_context_t *ctx, const uint8_t *data, size_t len);
int session_tracker_decode_subpacket(const uint8_t *data, size_t len, uint8_t mask, const int perm[5],
                                     int is_first_in_datagram, udp_packet_info_t *out_info);
int session_tracker_inspect_udp_endpoint(session_context_t *ctx, const uint8_t *data, size_t len,
                                        uint32_t server_ip, uint16_t server_port,
                                        udp_packet_info_t *out_info);
int session_tracker_inspect_udp(session_context_t *ctx, const uint8_t *data, size_t len,
                                udp_packet_info_t *out_info);
uint8_t session_tracker_calc_crc(const uint8_t *data, size_t len);

#ifdef __cplusplus
}
#endif

#endif
