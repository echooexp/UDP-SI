#ifndef COLLIDER_TABLES_H
#define COLLIDER_TABLES_H

#include <stdint.h>
#include <stddef.h>

#define OB56_WEAPON_COLS        146
#define OB56_ABSORB_HEIGHT_COL  53
#define OB56_PRIMARY_COUNT      17
#define OB56_SECONDARY_COUNT    749
#define OB56_WHITELIST_COUNT    766

extern const int32_t COLLIDER_INFO[4];
extern const uint32_t ac_ids17[17];
extern const uint32_t ac_ids_sec[749];
extern const uint32_t ac_headers[17];
extern const uint8_t ac_pool[29490];
extern const uint32_t ac_primary[2482];
extern const uint32_t ac_secondary[109354];
extern const uint32_t ac_whitelist[766];

int ac_known(uint32_t wid);

#endif
