#ifndef LEB128_H
#define LEB128_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

size_t leb128_write_u32(uint8_t *buf, uint32_t value);
size_t leb128_write_u64(uint8_t *buf, uint64_t value);
uint64_t leb128_read_u64(const uint8_t *buf, size_t buf_len, size_t *pos);

#ifdef __cplusplus
}
#endif

#endif
