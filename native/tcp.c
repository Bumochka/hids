#define _POSIX_C_SOURCE 200809L
#include "hids.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

_Static_assert(sizeof(HidsTcp4Socket) == 38, "Unexpected TCP/IPv4 socket size");

/* Validate the full field before converting it. Each value fits in 32 bits. */
static int parse_endpoint(const char *text, char *address, uint16_t *port)
{
    const char *hex = "0123456789abcdefABCDEF";
    if (strlen(text) != 13 || text[8] != ':' ||
        strspn(text, hex) != 8 || strspn(text + 9, hex) != 4) {
        return EINVAL;
    }

    /* procfs prints the network-order bytes as a native integer. Restoring
     * that integer in memory already gives inet_ntop the correct bytes. */
    struct in_addr ip = {.s_addr = (uint32_t)strtoul(text, NULL, 16)};
    if (inet_ntop(AF_INET, &ip, address, INET_ADDRSTRLEN) == NULL) {
        return errno;
    }
    /* The kernel prints the port as a numeric value in host order. */
    *port = (uint16_t)strtoul(text + 9, NULL, 16);
    return 0;
}

int hids_parse_tcp4_line(const char *line, HidsTcp4Socket *out)
{
    if (line == NULL || out == NULL) {
        return EINVAL;
    }

    const char *slot = line + strspn(line, " \t");
    size_t digits = strspn(slot, "0123456789");
    if (digits == 0 || slot[digits] != ':' ||
        (slot[digits + 1] != ' ' && slot[digits + 1] != '\t')) {
        return EINVAL;
    }

    /* Read one extra character to detect overlong fields, plus room for NUL. */
    char local[15], remote[15], state[4];
    if (sscanf(slot + digits + 1, "%14s %14s %3s", local, remote, state) != 3 ||
        strlen(state) != 2 || strspn(state, "0123456789abcdefABCDEF") != 2) {
        return EINVAL;
    }

    HidsTcp4Socket info = {0};
    int error = parse_endpoint(local, info.local_address, &info.local_port);
    if (error != 0) {
        return error;
    }
    error = parse_endpoint(remote, info.remote_address, &info.remote_port);
    if (error != 0) {
        return error;
    }
    info.state = (uint8_t)strtoul(state, NULL, 16);
    *out = info;
    return 0;
}

int hids_list_tcp4_sockets(HidsTcp4Socket *items, size_t capacity, size_t *count)
{
    if (count == NULL || (capacity > 0 && items == NULL)) {
        return EINVAL;
    }
    FILE *stream = fopen("/proc/net/tcp", "r");
    if (stream == NULL) {
        return errno;
    }

    char *line = NULL;
    size_t bytes = 0;
    size_t total = 0;
    int error = 0;
    errno = 0;
    if (getline(&line, &bytes, stream) < 0) {
        error = errno ? errno : EIO;
    } else if (strstr(line, "local_address") == NULL) {
        error = EINVAL;
    }
    while (error == 0) {
        errno = 0;
        if (getline(&line, &bytes, stream) < 0) {
            if (!feof(stream)) {
                error = errno ? errno : EIO;
            }
            break;
        }
        HidsTcp4Socket info;
        error = hids_parse_tcp4_line(line, &info);
        if (error != 0) {
            break;
        }
        if (total < capacity) {
            items[total] = info;
        }
        ++total;
    }
    free(line);
    if (fclose(stream) != 0 && error == 0) {
        error = errno;
    }
    if (error != 0) {
        return error;
    }
    *count = total;
    return total > capacity ? ENOSPC : 0;
}
