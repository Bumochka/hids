#ifndef HIDS_H
#define HIDS_H

#include <stdint.h>

/* Increment when the binary interface changes incompatibly. */
#define HIDS_ABI_VERSION 1u

uint32_t hids_abi_version(void);

/* Identifiers of the calling process, its parent and its real user. */
int32_t hids_getpid(void);
int32_t hids_getppid(void);
uint32_t hids_getuid(void);

#endif
