/* Exercise the public C API without the Python interpreter. */
#include "hids.h"

/* Test calls must run even when the caller sets CPPFLAGS=-DNDEBUG. */
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

static size_t check_processes(void)
{
    int32_t pid;
    size_t count = 0;
    int rc = hids_list_pids(&pid, 1, &count);
    assert(rc == (count > 1 ? ENOSPC : 0));
    assert(count > 0 && pid > 0);

    HidsProcessStatus *items = NULL;
    assert(hids_list_processes(&items, &count) == 0);
    assert(count > 0 && items != NULL);
    int found = 0;
    for (size_t i = 0; i < count; ++i) {
        assert(items[i].pid > 0);
        assert(memchr(items[i].name, '\0', sizeof items[i].name));
        if (items[i].pid == hids_getpid()) {
            found = 1;
        }
    }
    hids_free_processes(items);
    assert(found);
    return count;
}

static void check_tcp(void)
{
    HidsTcp4Socket item;
    assert(hids_parse_tcp4_line("invalid", &item) != 0);
    assert(hids_parse_tcp4_line("0: 0100007F:1F90 00000000:0000 0A", &item) == 0);
    assert(strcmp(item.local_address, "127.0.0.1") == 0);
    assert(item.local_port == 8080);

    /* A live TCP table may be empty or larger than the one-element buffer. */
    size_t count = 0;
    int rc = hids_list_tcp4_sockets(&item, 1, &count);
    assert(rc == (count > 1 ? ENOSPC : 0));
}

int main(void)
{
    HidsProcessInfo info;
    assert(hids_abi_version() == HIDS_ABI_VERSION);
    assert(hids_get_current_process(&info) == 0);
    assert(info.pid == hids_getpid() && info.uid == hids_getuid());
    HidsProcessStatus status;
    assert(hids_read_process_status(info.pid, &status) == 0);
    assert(status.pid == info.pid);
    hids_free_processes(NULL);

    size_t largest = 0;
    for (int i = 0; i < 10; ++i) {
        size_t count = check_processes();
        if (count > largest) {
            largest = count;
        }
        check_tcp();
    }
    printf("10 scans OK, largest process array: %zu entries\n", largest);
    return 0;
}
