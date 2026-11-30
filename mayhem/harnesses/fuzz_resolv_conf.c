/* Fuzz the host /etc/resolv.conf parser of the Linux PAL (pal/src/host/linux-common/etc_host_info.c)
 * through its public entry point parse_resolv_conf(). The file read is mocked: read_text_file_to_cstr
 * (the PAL's file helper, linux_utils.h) returns a copy of the fuzz input instead of reading the host
 * file. Also feeds the input to the public IPv4/IPv6 address parsers. */
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "pal.h"
#include "etc_host_info.h"
#include "etc_host_info_internal.h"

static const uint8_t* g_data;
static size_t g_size;

int read_text_file_to_cstr(const char* path, char** out) {
    (void)path;
    char* buf = malloc(g_size + 1);
    if (!buf)
        return -12;
    memcpy(buf, g_data, g_size);
    buf[g_size] = '\0';
    *out = buf;
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    g_data = data;
    g_size = size;
    struct pal_dns_host_conf conf;
    memset(&conf, 0, sizeof(conf));
    if (parse_resolv_conf(&conf) == 0) {
        if (conf.nsaddr_list_count > PAL_MAX_NAMESPACES || conf.dn_search_count > PAL_MAX_DN_SEARCH)
            abort();
    }

    char* s = malloc(size + 1);
    if (!s)
        return 0;
    memcpy(s, data, size);
    s[size] = '\0';
    const char* p = s;
    uint32_t v4;
    if (parse_ip_addr_ipv4(&p, &v4) && (p < s || p > s + size))
        abort();
    p = s;
    uint16_t v6[8];
    if (parse_ip_addr_ipv6(&p, v6) && (p < s || p > s + size))
        abort();
    free(s);
    return 0;
}
