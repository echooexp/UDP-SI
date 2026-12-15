#include "leb128.h"

size_t leb128_write_u32(uint8_t *buf, uint32_t value) {
    size_t count = 0;
    do {
        uint8_t byte = (uint8_t)(value & 0x7F);
        value >>= 7;
        if (value != 0) {
            byte |= 0x80;
        }
        if (buf) {
            buf[count] = byte;
        }
        count++;
    } while (value != 0);
    return count;
}

size_t leb128_write_u64(uint8_t *buf, uint64_t value) {
    size_t count = 0;
    do {
        uint8_t byte = (uint8_t)(value & 0x7F);
        value >>= 7;
        if (value != 0) {
            byte |= 0x80;
        }
        if (buf) {
            buf[count] = byte;
        }
        count++;
    } while (value != 0);
    return count;
}

uint64_t leb128_read_u64(const uint8_t *buf, size_t buf_len, size_t *pos) {
    uint64_t result = 0;
    int shift = 0;
    while (*pos < buf_len && shift < 64) {
        uint8_t byte = buf[(*pos)++];
        result |= ((uint64_t)(byte & 0x7F)) << shift;
        if ((byte & 0x80) == 0) {
            break;
        }
        shift += 7;
    }
    return result;
}
