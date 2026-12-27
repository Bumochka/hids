#ifndef HIDS_H
#define HIDS_H

#include <stddef.h>
#include <stdint.h>

/* Increment when the binary interface changes incompatibly. */
#define HIDS_ABI_VERSION 1u

uint32_t hids_abi_version(void);

/* Identifiers of the calling process, its parent and its real user. */
int32_t hids_getpid(void);
int32_t hids_getppid(void);
uint32_t hids_getuid(void);

typedef struct {
    int32_t pid;
    int32_t ppid;
    uint32_t uid;
} HidsProcessInfo;

/* The caller owns out. Return 0 on success or EINVAL for NULL. */
int hids_get_current_process(HidsProcessInfo *out);

typedef struct {
    int32_t pid;
    int32_t ppid;
    uint32_t uid;
    char name[64];
    char state;
} HidsProcessStatus;

/* Read /proc/<pid>/status. On failure return an errno code and leave out unchanged. */
int hids_read_process_status(int32_t pid, HidsProcessStatus *out);

/* Capacity is measured in PIDs. On ENOSPC, count gives the required capacity.
 * Pass NULL and zero capacity to count only. The caller owns both buffers. */
int hids_list_pids(int32_t *pids, size_t capacity, size_t *count);

/* On success, release *out once with hids_free_processes. Empty results and
 * failures with valid output arguments leave *out NULL and *count zero. */
int hids_list_processes(HidsProcessStatus **out, size_t *count);
void hids_free_processes(HidsProcessStatus *processes);

typedef struct {
    char local_address[16];
    char remote_address[16];
    uint16_t local_port;
    uint16_t remote_port;
    uint8_t state;
} HidsTcp4Socket;

/* Parse the first four fields of a /proc/net/tcp row. Leave out unchanged on error. */
int hids_parse_tcp4_line(const char *line, HidsTcp4Socket *out);

/* Caller owns the array. On ENOSPC, count includes rows beyond capacity.
 * NULL with zero capacity is valid for counting. Other errors invalidate the scan. */
int hids_list_tcp4_sockets(HidsTcp4Socket *items, size_t capacity, size_t *count);

#endif
