/* Fuzz the SGX quote viewer/verifier shared by gramine-sgx-quote-view and RA-TLS
 * (tools/sgx/common/quote.c): display_quote() on the raw quote, then the quote-body checks with
 * expected values that also come from the input.
 *
 * Input layout:
 *   byte 0  flags: bit0 expected_as_str (the RA-TLS callers' string form), bit1 verbose output,
 *           bit2 allow_debug_enclave, bits3..7 which expected values are given
 *           (mr_signer, mr_enclave, isv_prod_id, isv_svn, report_data)
 *   rest    Q: the quote, passed whole to display_quote(). When Q holds a quote body, the bytes
 *           after the body supply the expected values: in string mode, NUL-separated strings
 *           (hex for the measurements and report_data, decimal for the ids); in binary mode,
 *           raw fields of 32, 32, 2, 2 and 64 bytes in that order. A value the flags ask for but
 *           the tail cannot supply is passed as NULL, like a missing RA-TLS env variable. */
#include <fcntl.h>
#include <stdalign.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "quote.h"
#include "sgx_attest.h"
#include "util.h"

#define N_EXPECTED 5

int LLVMFuzzerInitialize(int* argc, char*** argv) {
    (void)argc; (void)argv;
    int fd = open("/dev/null", O_WRONLY);
    if (fd >= 0)
        util_set_fd(fd, fd);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1)
        return -1;
    uint8_t flags = data[0];
    data++;
    size--;

    bool as_str = flags & 1;
    set_verbose(flags & 2); /* process-global: set from every input */
    bool allow_debug = flags & 4;

    /* display_quote() documents an aligned sgx_quote_t buffer (it asserts it) */
    size_t alloc = size ? (size + alignof(sgx_quote_t) - 1) / alignof(sgx_quote_t) * alignof(sgx_quote_t)
                        : alignof(sgx_quote_t);
    void* q = aligned_alloc(alignof(sgx_quote_t), alloc);
    if (!q)
        return 0;
    memcpy(q, data, size);
    display_quote(q, size);

    if (size >= sizeof(sgx_quote_body_t)) {
        sgx_quote_body_t* body = q;
        const uint8_t* tail = data + sizeof(sgx_quote_body_t);
        size_t tail_size = size - sizeof(sgx_quote_body_t);

        /* one NUL-terminated scratch copy of the tail; strings / raw fields point into it */
        char* scratch = malloc(tail_size + 1);
        if (!scratch) {
            free(q);
            return 0;
        }
        memcpy(scratch, tail, tail_size);
        scratch[tail_size] = '\0';

        const char* expected[N_EXPECTED] = {0};
        static const size_t raw_size[N_EXPECTED] = {
            sizeof(sgx_measurement_t), sizeof(sgx_measurement_t), sizeof(sgx_prod_id_t),
            sizeof(sgx_isv_svn_t), sizeof(sgx_report_data_t)};
        size_t off = 0;
        for (int i = 0; i < N_EXPECTED; i++) {
            if (as_str) {
                if (off > tail_size)
                    break;
                const char* s = scratch + off;
                off += strlen(s) + 1;
                if (flags & (8 << i))
                    expected[i] = s;
            } else {
                if (tail_size - off < raw_size[i])
                    break;
                if (flags & (8 << i))
                    expected[i] = scratch + off;
                off += raw_size[i];
            }
        }

        (void)verify_quote_body(body, expected[0], expected[1], expected[2], expected[3],
                                expected[4], as_str);
        (void)verify_quote_body_enclave_attributes(body, allow_debug);
        free(scratch);
    }
    set_verbose(false);
    free(q);
    return 0;
}
