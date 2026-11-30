/* Fuzz Gramine's path normalization (common/src/path_utils.c), used on every application-supplied
 * path and manifest URI. Input byte 0 picks the output buffer size (small sizes exercise the
 * overflow checks); the rest is the NUL-terminated path. */
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "path_utils.h"

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1)
        return 0;
    size_t bufsz_sel = data[0];
    data++; size--;

    char* path = malloc(size + 1);
    if (!path)
        return 0;
    memcpy(path, data, size);
    path[size] = '\0';
    size_t path_len = strlen(path);

    /* sizes 0..255 from the selector, or the documented "big enough" size (strlen + 1) */
    size_t bufsz = bufsz_sel == 0xff ? path_len + 1 : bufsz_sel;
    char* buf = malloc(bufsz ? bufsz : 1);
    if (!buf) {
        free(path);
        return 0;
    }
    size_t sz = bufsz;
    if (get_norm_path(path, buf, &sz)) {
        if (sz > bufsz || strlen(buf) + 1 != sz)
            abort();
        /* normalization is idempotent */
        char* buf2 = malloc(sz);
        size_t sz2 = sz;
        if (buf2) {
            if (!get_norm_path(buf, buf2, &sz2) || sz2 != sz || memcmp(buf, buf2, sz) != 0)
                abort();
            free(buf2);
        }
        size_t bsz = sz;
        char* base = malloc(bsz);
        if (base) {
            get_base_name(buf, base, &bsz);
            free(base);
        }
    }
    sz = bufsz;
    get_base_name(path, buf, &sz);
    (void)is_dot_or_dotdot(path);
    free(buf);
    free(path);
    return 0;
}
