#ifndef APP_STATE_H
#define APP_STATE_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>
#include <stdint.h>
#include <stdbool.h>
#include "../shared.h"
#include "../protocol/sessiontracker.h"
#include "../tunnel/packetdispatcher.h"
#include "../windivert/engine.h"

#define MAX_LOG_ENTRIES 128
#define LOG_LINE_LEN    256

typedef struct {
    char lines[MAX_LOG_ENTRIES][LOG_LINE_LEN];
    int  count;
    int  head;
} log_buffer_t;

typedef struct {
    int target_region;
    volatile int spread_pct;
    volatile bool enabled;

    session_context_t session;
    windivert_status_t wd_status;
    dispatcher_stats_t stats;

    insane_shared_mem_t *shm;
    HANDLE             shm_handle;

    log_buffer_t logs;
    volatile bool should_exit;
} app_state_t;

#ifdef __cplusplus
extern "C" {
#endif

void app_state_init(app_state_t *state);
void app_state_log(app_state_t *state, const char *fmt, ...);
int  app_get_active_ipv4(char *out_ip, size_t max_len);

#ifdef __cplusplus
}
#endif

#endif
