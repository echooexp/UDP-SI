#include "checksum.h"
#include <string.h>

uint16_t ip_checksum(const void *data, size_t len) {
    const uint16_t *p = (const uint16_t *)data;
    uint32_t sum = 0;

    while (len > 1) {
        sum += *p++;
        len -= 2;
    }

    if (len == 1) {
        uint16_t last_byte = 0;
        *(uint8_t *)&last_byte = *(const uint8_t *)p;
        sum += last_byte;
    }

    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    return (uint16_t)(~sum);
}

void recalculate_ipv4_checksum(uint8_t *ip_header) {
    if (!ip_header) return;
    int ihl = (ip_header[0] & 0x0F) * 4;
    if (ihl < 20) return;

    ip_header[10] = 0;
    ip_header[11] = 0;

    uint16_t cs = ip_checksum(ip_header, (size_t)ihl);
    *(uint16_t *)(ip_header + 10) = cs;
}

void recalculate_udp_checksum(uint8_t *ip_header, uint8_t *udp_header, size_t udp_len) {
    if (!ip_header || !udp_header || udp_len < 8) return;

    udp_header[6] = 0;
    udp_header[7] = 0;

    uint32_t sum = 0;
    const uint16_t *src_ip = (const uint16_t *)(ip_header + 12);
    const uint16_t *dst_ip = (const uint16_t *)(ip_header + 16);

    sum += src_ip[0] + src_ip[1];
    sum += dst_ip[0] + dst_ip[1];
    sum += (uint16_t)((17 << 8) & 0xFF00);
    sum += (uint16_t)(((udp_len & 0xFF) << 8) | ((udp_len >> 8) & 0xFF));

    const uint16_t *p = (const uint16_t *)udp_header;
    size_t len = udp_len;
    while (len > 1) {
        sum += *p++;
        len -= 2;
    }

    if (len == 1) {
        uint16_t last_byte = 0;
        *(uint8_t *)&last_byte = *(const uint8_t *)p;
        sum += last_byte;
    }

    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    uint16_t cs = (uint16_t)(~sum);
    if (cs == 0) cs = 0xFFFF;

    *(uint16_t *)(udp_header + 6) = cs;
}

void recalculate_tcp_checksum(uint8_t *ip_header, uint8_t *tcp_header, size_t tcp_len) {
    if (!ip_header || !tcp_header || tcp_len < 20) return;

    tcp_header[16] = 0;
    tcp_header[17] = 0;

    uint32_t sum = 0;
    const uint16_t *src_ip = (const uint16_t *)(ip_header + 12);
    const uint16_t *dst_ip = (const uint16_t *)(ip_header + 16);

    sum += src_ip[0] + src_ip[1];
    sum += dst_ip[0] + dst_ip[1];
    sum += (uint16_t)((6 << 8) & 0xFF00);
    sum += (uint16_t)(((tcp_len & 0xFF) << 8) | ((tcp_len >> 8) & 0xFF));

    const uint16_t *p = (const uint16_t *)tcp_header;
    size_t len = tcp_len;
    while (len > 1) {
        sum += *p++;
        len -= 2;
    }

    if (len == 1) {
        uint16_t last_byte = 0;
        *(uint8_t *)&last_byte = *(const uint8_t *)p;
        sum += last_byte;
    }

    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    *(uint16_t *)(tcp_header + 16) = (uint16_t)(~sum);
}
