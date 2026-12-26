#include "hids.h"

#include <errno.h>
#include <stddef.h>
#include <sys/types.h>
#include <unistd.h>

_Static_assert(sizeof(pid_t) == sizeof(int32_t), "Expected a 32-bit pid_t");
_Static_assert(sizeof(uid_t) == sizeof(uint32_t), "Expected a 32-bit uid_t");

/* Keep the C layout in sync with ProcessInfo in hids/native.py. */
_Static_assert(sizeof(HidsProcessInfo) == 12, "Unexpected process info size");
_Static_assert(_Alignof(HidsProcessInfo) == 4, "Unexpected process info alignment");
_Static_assert(offsetof(HidsProcessInfo, pid) == 0, "Unexpected PID offset");
_Static_assert(offsetof(HidsProcessInfo, ppid) == 4, "Unexpected PPID offset");
_Static_assert(offsetof(HidsProcessInfo, uid) == 8, "Unexpected UID offset");

uint32_t hids_abi_version(void)
{
    return HIDS_ABI_VERSION;
}

int32_t hids_getpid(void)
{
    return getpid();
}

int32_t hids_getppid(void)
{
    return getppid();
}

uint32_t hids_getuid(void)
{
    return getuid();
}

int hids_get_current_process(HidsProcessInfo *out)
{
    if (out == NULL) {
        return EINVAL;
    }

    out->pid = hids_getpid();
    out->ppid = hids_getppid();
    out->uid = hids_getuid();
    return 0;
}
