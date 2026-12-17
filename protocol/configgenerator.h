#ifndef CONFIG_GENERATOR_H
#define CONFIG_GENERATOR_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#include "collidertables.h"

size_t config_generator_generate_ex(int mode, int weapon_index, int spread_pct, int col_count,
                                    int restore_default, uint8_t *out_buffer, size_t max_buffer);

size_t config_generator_generate(int mode, int weapon_index, int spread_pct, int col_count,
                                 uint8_t *out_buffer, size_t max_buffer);

#define TOTAL_WEAPON_PROFILES OB56_WHITELIST_COUNT

int config_generator_should_inject(int profile_idx);
int config_generator_injectable_count(void);

size_t config_generator_build_packet_ex(int profile_idx, int spread_pct, uint8_t lead_byte,
                                        int restore_default, const uint32_t tea_key[4],
                                        uint8_t xor_mask, const int perm[5],
                                        uint8_t *out_packet, size_t max_packet);

size_t config_generator_build_packet(int profile_idx, int spread_pct, uint8_t lead_byte,
                                     const uint32_t tea_key[4], uint8_t xor_mask,
                                     const int perm[5], uint8_t *out_packet, size_t max_packet);

#ifdef __cplusplus
}
#endif

#endif
