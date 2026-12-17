#include "appstate.h"
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <stdio.h>
#include <stdarg.h>
#include <time.h>
#include <stdlib.h>
#include <string.h>

#pragma comment(lib, "iphlpapi.lib")

int app_get_active_ipv4(char *out_ip, size_t max_len)
{
    ULONG buf_size = 15000;
    PIP_ADAPTER_ADDRESSES addresses = (PIP_ADAPTER_ADDRESSES)malloc(buf_size);
    if (!addresses) return -1;

    DWORD flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    DWORD res = GetAdaptersAddresses(AF_INET, flags, NULL, addresses, &buf_size);
    if (res == ERROR_BUFFER_OVERFLOW) {
        free(addresses);
        addresses = (PIP_ADAPTER_ADDRESSES)malloc(buf_size);
        if (!addresses) return -1;
        res = GetAdaptersAddresses(AF_INET, flags, NULL, addresses, &buf_size);
    }
    if (res != NO_ERROR) { free(addresses); return -2; }

    int found = 0;
    for (PIP_ADAPTER_ADDRESSES curr = addresses; curr; curr = curr->Next) {
        if (curr->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        if (curr->OperStatus != IfOperStatusUp)        continue;
        if (!curr->FirstGatewayAddress)                continue;

        for (PIP_ADAPTER_UNICAST_ADDRESS ua = curr->FirstUnicastAddress; ua; ua = ua->Next) {
            if (ua->Address.lpSockaddr->sa_family == AF_INET) {
                struct sockaddr_in *sin = (struct sockaddr_in *)ua->Address.lpSockaddr;
                char ip_str[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, &(sin->sin_addr), ip_str, sizeof(ip_str));
                strncpy_s(out_ip, max_len, ip_str, _TRUNCATE);
                found = 1;
                break;
            }
        }
        if (found) break;
    }

    free(addresses);
    return found ? 0 : -3;
}

void app_state_init(app_state_t *state)
{
    if (!state) return;
    memset(state, 0, sizeof(*state));

    state->target_region = 0;
    state->spread_pct    = 96;
    state->enabled       = true;

    session_tracker_init(&state->session);

    state->shm_handle = CreateFileMappingW(
        INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0,
        sizeof(insane_shared_mem_t), INSANE_SHM_NAME);
    if (state->shm_handle) {
        state->shm = (insane_shared_mem_t *)MapViewOfFile(
            state->shm_handle, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(insane_shared_mem_t));
        if (state->shm) {
            memset(state->shm, 0, sizeof(insane_shared_mem_t));
            state->shm->magic            = INSANE_SHM_MAGIC;
            state->shm->target_spread_pct = 96;
            state->shm->target_region     = 0;
            state->shm->match_count       = 0;
            state->shm->enabled           = 1;
        }
    }
}

void app_state_log(app_state_t *state, const char *fmt, ...)
{
    if (!state || !fmt) return;

    time_t rawtime;
    struct tm timeinfo;
    time(&rawtime);
    localtime_s(&timeinfo, &rawtime);

    char time_str[32];
    strftime(time_str, sizeof(time_str), "[%H:%M:%S] ", &timeinfo);

    char msg[LOG_LINE_LEN - 32];
    va_list args;
    va_start(args, fmt);
    vsnprintf(msg, sizeof(msg), fmt, args);
    va_end(args);

    char full_line[LOG_LINE_LEN];
    snprintf(full_line, sizeof(full_line), "%s%s", time_str, msg);

    int idx = (state->logs.head + state->logs.count) % MAX_LOG_ENTRIES;
    if (state->logs.count < MAX_LOG_ENTRIES) {
        state->logs.count++;
    } else {
        state->logs.head = (state->logs.head + 1) % MAX_LOG_ENTRIES;
    }
    strncpy_s(state->logs.lines[idx], LOG_LINE_LEN, full_line, _TRUNCATE);
}
