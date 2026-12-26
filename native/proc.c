#define _POSIX_C_SOURCE 200809L
#include "hids.h"

#include <dirent.h>
#include <errno.h>
#include <inttypes.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

_Static_assert(offsetof(HidsProcessStatus, name) == 12, "Unexpected name offset");
_Static_assert(offsetof(HidsProcessStatus, state) == 76, "Unexpected state offset");
_Static_assert(sizeof(HidsProcessStatus) == 80, "Unexpected process status size");

/* Uid has four columns. Only the first one is the real UID. */
static int parse_number(const char *text, uint32_t limit, uint32_t *out)
{
    if (*text < '0' || *text > '9') {
        return EINVAL;
    }

    char *end;
    errno = 0;
    unsigned long value = strtoul(text, &end, 10);
    if (errno == ERANGE || value > limit) {
        return ERANGE;
    }
    if (*end != '\0' && *end != '\t' && *end != ' ') {
        return EINVAL;
    }
    *out = (uint32_t)value;
    return 0;
}

static int read_fields(FILE *stream, HidsProcessStatus *info)
{
    enum { NAME = 1, STATE = 2, PID = 4, PPID = 8, UID = 16 };
    const unsigned required = NAME | STATE | PID | PPID | UID;
    unsigned found = 0;
    char *line = NULL;
    size_t capacity = 0;
    int error = 0;

    while (found != required) {
        errno = 0;
        if (getline(&line, &capacity, stream) < 0) {
            error = errno ? errno : EIO;
            break;
        }
        line[strcspn(line, "\n")] = '\0';
        char *colon = strchr(line, ':');
        if (colon == NULL) {
            continue;
        }
        *colon = '\0';
        char *value = colon + 1;
        /* Remove the kernel's separator, preserving spaces in process names. */
        if (*value == '\t') {
            ++value;
        }

        if (strcmp(line, "Name") == 0) {
            size_t length = strlen(value);
            if (length >= sizeof(info->name)) {
                error = EOVERFLOW;
                break;
            }
            memcpy(info->name, value, length + 1);
            found |= NAME;
        } else if (strcmp(line, "State") == 0) {
            if (*value == '\0') {
                error = EINVAL;
                break;
            }
            info->state = *value;
            found |= STATE;
        } else if (strcmp(line, "Pid") == 0 || strcmp(line, "PPid") == 0) {
            uint32_t number;
            error = parse_number(value, INT32_MAX, &number);
            if (error != 0) {
                break;
            }
            if (strcmp(line, "Pid") == 0) {
                info->pid = (int32_t)number;
                found |= PID;
            } else {
                info->ppid = (int32_t)number;
                found |= PPID;
            }
        } else if (strcmp(line, "Uid") == 0) {
            error = parse_number(value, UINT32_MAX, &info->uid);
            if (error != 0) {
                break;
            }
            found |= UID;
        }
    }
    free(line);
    return error;
}

int hids_read_process_status(int32_t pid, HidsProcessStatus *out)
{
    if (pid <= 0 || out == NULL) {
        return EINVAL;
    }

    char path[64];
    int length = snprintf(path, sizeof(path), "/proc/%" PRId32 "/status", pid);
    if (length < 0 || (size_t)length >= sizeof(path)) {
        return ENAMETOOLONG;
    }

    FILE *stream = fopen(path, "r");
    if (stream == NULL) {
        return errno;
    }

    HidsProcessStatus info = {0};
    int error = read_fields(stream, &info);
    if (fclose(stream) != 0 && error == 0) {
        error = errno;
    }
    if (error != 0) {
        return error;
    }
    if (info.pid != pid) {
        return EIO;
    }
    *out = info;
    return 0;
}

/* PID zero marks the end of the directory on a successful return. */
static int next_pid(DIR *dir, int32_t *out)
{
    for (;;) {
        /* NULL means either end of directory or a read error. */
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (entry == NULL) {
            *out = 0;
            return errno;
        }

        const char *name = entry->d_name;
        size_t digits = strspn(name, "0123456789");
        if (digits == 0 || name[digits] != '\0') {
            continue;
        }
        uint32_t pid;
        if (parse_number(name, INT32_MAX, &pid) != 0 || pid == 0) {
            continue;
        }
        *out = (int32_t)pid;
        return 0;
    }
}

int hids_list_pids(int32_t *pids, size_t capacity, size_t *count)
{
    if (count == NULL || (capacity > 0 && pids == NULL)) {
        return EINVAL;
    }

    DIR *dir = opendir("/proc");
    if (dir == NULL) {
        return errno;
    }

    size_t total = 0;
    int error;
    int32_t pid;
    while ((error = next_pid(dir, &pid)) == 0 && pid != 0) {
        if (total < capacity) {
            pids[total] = pid;
        }
        ++total;
    }

    if (closedir(dir) != 0 && error == 0) {
        error = errno;
    }
    if (error != 0) {
        return error;
    }
    *count = total;
    return total > capacity ? ENOSPC : 0;
}

int hids_list_processes(HidsProcessStatus **out, size_t *count)
{
    if (out == NULL || count == NULL) {
        return EINVAL;
    }
    *out = NULL;
    *count = 0;
    DIR *dir = opendir("/proc");
    if (dir == NULL) {
        return errno;
    }

    HidsProcessStatus *items = NULL;
    size_t used = 0;
    size_t capacity = 0;
    int error;
    int32_t pid;
    while ((error = next_pid(dir, &pid)) == 0 && pid != 0) {
        HidsProcessStatus info;
        error = hids_read_process_status(pid, &info);
        /* A process may disappear or be inaccessible to this user. */
        if (error == ENOENT || error == ESRCH || error == EACCES || error == EPERM) {
            continue;
        }
        if (error != 0) {
            break;
        }

        if (used == capacity) {
            if (capacity > SIZE_MAX / sizeof(*items) / 2) {
                error = EOVERFLOW;
                break;
            }
            size_t new_capacity = capacity == 0 ? 8 : capacity * 2;
            size_t bytes = new_capacity * sizeof(*items);
            /* Keep the old address for cleanup if realloc fails. */
            HidsProcessStatus *tmp = items == NULL ? malloc(bytes) : realloc(items, bytes);
            if (tmp == NULL) {
                error = ENOMEM;
                break;
            }
            items = tmp;
            capacity = new_capacity;
        }
        items[used] = info;
        ++used;
    }

    if (closedir(dir) != 0 && error == 0) {
        error = errno;
    }
    if (error != 0) {
        free(items);
        return error;
    }
    *out = items;
    *count = used;
    return 0;
}

void hids_free_processes(HidsProcessStatus *processes)
{
    free(processes);
}
