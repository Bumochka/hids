#ifndef HIDS_H
#define HIDS_H

#include <stdint.h>

/* Increment when the binary interface changes incompatibly. */
#define HIDS_ABI_VERSION 1u

uint32_t hids_abi_version(void);

#endif
