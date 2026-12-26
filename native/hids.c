#include "hids.h"

#include <sys/types.h>
#include <unistd.h>

_Static_assert(sizeof(pid_t) == sizeof(int32_t), "Expected a 32-bit pid_t");
_Static_assert(sizeof(uid_t) == sizeof(uint32_t), "Expected a 32-bit uid_t");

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
