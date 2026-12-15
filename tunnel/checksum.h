#ifndef CHECKSUM_H
#define CHECKSUM_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

uint16_t ip_checksum(const void *data, size_t len);
void recalculate_ipv4_checksum(uint8_t *ip_header);
void recalculate_udp_checksum(uint8_t *ip_header, uint8_t *udp_header, size_t udp_len);
void recalculate_tcp_checksum(uint8_t *ip_header, uint8_t *tcp_header, size_t tcp_len);

#ifdef __cplusplus
}
#endif

#endif
