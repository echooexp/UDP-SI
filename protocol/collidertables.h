#ifndef COLLIDER_TABLES_H
#define COLLIDER_TABLES_H

#include <stdint.h>
#include <stddef.h>

extern const int32_t COLLIDER_INFO[4];
extern const uint32_t ac_ids17[17];
extern const uint32_t ac_ids645[645];
extern const uint32_t ac_headers[17];
extern const uint8_t ac_pool[24189];
extern const uint32_t ac_primary[2329];
extern const uint32_t ac_secondary[89010];
extern const uint32_t ac_whitelist[666];

int ac_known(uint32_t wid);

#endif
