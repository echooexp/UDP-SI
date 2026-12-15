#ifndef CONFIG_EDITOR_H
#define CONFIG_EDITOR_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    int valid;
    int rows;
    int modified_count;
    int end_flag;
} config_editor_stats_t;

int config_editor_edit(const uint8_t *in_buf, size_t in_len, int spread_pct,
                       uint8_t *out_buf, size_t max_out, size_t *out_len,
                       config_editor_stats_t *out_stats);

#ifdef __cplusplus
}
#endif

#endif
