/* Fuzz the SGX enclave-boundary pointer checks and copy helpers
 * (pal/src/host/linux-sgx/enclave_framework.c: sgx_is_valid_untrusted_ptr,
 * sgx_is_completely_within_enclave, sgx_copy_to_enclave, sgx_copy_from_enclave,
 * sgx_import_array_to_enclave) — the code upstream commit 8a0de9bbb6 added alignment checks to.
 * The "enclave" is a heap buffer whose bounds become g_enclave_base/g_enclave_top; "untrusted"
 * memory is a page-aligned mmap outside it. Every check is compared against an independent model;
 * copies run only when the model says both ranges are valid AND the untrusted range lies in mapped
 * host memory (the copy helpers' own contract: they dereference uptr). */
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include "enclave_api.h"

extern uintptr_t g_enclave_base;
extern uintptr_t g_enclave_top;

#define ENCL_SIZE 4096
#define UNTR_PAGES 4
#define PAGE 4096

static uint8_t* g_untrusted;

int LLVMFuzzerInitialize(int* argc, char*** argv) {
    (void)argc; (void)argv;
    g_untrusted = mmap(NULL, UNTR_PAGES * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS,
                       -1, 0);
    if (g_untrusted == MAP_FAILED)
        abort();
    return 0;
}

static uint64_t rd64(const uint8_t** p, size_t* n) {
    uint64_t v = 0;
    for (int i = 0; i < 8 && *n; i++, (*p)++, (*n)--)
        v |= (uint64_t)**p << (8 * i);
    return v;
}

static bool model_untrusted(uintptr_t a, size_t s, size_t al) {
    if (a > UINTPTR_MAX - s)
        return false;
    bool outside = (a + s <= g_enclave_base) || (a >= g_enclave_top);
    return outside && a % al == 0;
}

static bool model_within(uintptr_t a, size_t s) {
    if (a > UINTPTR_MAX - s)
        return false;
    return a >= g_enclave_base && a + s <= g_enclave_top;
}

#define CHECK(c) do { if (!(c)) abort(); } while (0)

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    uint8_t* encl = malloc(ENCL_SIZE);
    if (!encl)
        return 0;
    g_enclave_base = (uintptr_t)encl;
    g_enclave_top = (uintptr_t)encl + ENCL_SIZE;
    memset(g_untrusted, 0x5a, UNTR_PAGES * PAGE);

    while (size >= 1) {
        uint8_t op = *data++; size--;
        uint64_t x = rd64(&data, &size), y = rd64(&data, &size), z = rd64(&data, &size);
        /* addresses are either raw or relative to one of the two regions */
        uintptr_t ua = (op & 0x10) ? (uintptr_t)x : (uintptr_t)g_untrusted + (x % (UNTR_PAGES * PAGE + 64));
        uintptr_t ea = (op & 0x20) ? (uintptr_t)y : g_enclave_base + (y % (ENCL_SIZE + 64)) - 32;
        size_t len = (op & 0x40) ? (size_t)z : (size_t)(z % (2 * PAGE));
        size_t al = (size_t)1 << ((z >> 56) % 13);
        bool untr_mapped = ua >= (uintptr_t)g_untrusted && len <= UNTR_PAGES * PAGE &&
                           ua - (uintptr_t)g_untrusted <= UNTR_PAGES * PAGE - len;

        switch (op % 5) {
        case 0:
            CHECK(sgx_is_valid_untrusted_ptr((void*)ua, len, al) == model_untrusted(ua, len, al));
            CHECK(sgx_is_valid_untrusted_ptr((void*)ea, len, al) == model_untrusted(ea, len, al));
            break;
        case 1:
            CHECK(sgx_is_completely_within_enclave((void*)ea, len) == model_within(ea, len));
            CHECK(sgx_is_completely_within_enclave((void*)ua, len) == model_within(ua, len));
            break;
        case 2: {
            size_t maxsize = len + (size_t)(y >> 48) % 64;
            bool ok = len <= maxsize && model_untrusted(ua, len, 1) && model_within(ea, maxsize);
            if (ok && untr_mapped) {
                CHECK(sgx_copy_to_enclave((void*)ea, maxsize, (void*)ua, len));
                CHECK(memcmp((void*)ea, (void*)ua, len) == 0);
            } else if (!ok) {
                CHECK(!sgx_copy_to_enclave((void*)ea, maxsize, (void*)ua, len));
            }
            break;
        }
        case 3: {
            bool ok = model_untrusted(ua, len, 1) && model_within(ea, len);
            if (ok && untr_mapped) {
                CHECK(sgx_copy_from_enclave((void*)ua, (void*)ea, len));
                CHECK(memcmp((void*)ea, (void*)ua, len) == 0);
            } else if (!ok) {
                CHECK(!sgx_copy_from_enclave((void*)ua, (void*)ea, len));
            }
            break;
        }
        case 4: {
            size_t esz = (size_t)(z >> 32) % 256, ecnt = (size_t)z & 0xffffffff;
            if (!(op & 0x40))
                ecnt %= 64;
            size_t total;
            bool ovf = __builtin_mul_overflow(esz, ecnt, &total);
            /* the import copies from uptr: only call it on mapped host memory or when it must fail
             * before touching it */
            bool must_fail = ovf || !model_untrusted(ua, total, 1) || total > (1u << 20);
            bool mapped = !ovf && ua >= (uintptr_t)g_untrusted && total <= UNTR_PAGES * PAGE &&
                          ua - (uintptr_t)g_untrusted <= UNTR_PAGES * PAGE - total;
            if (must_fail && !ovf && total > (1u << 20))
                break; /* would only exercise malloc of a huge buffer */
            if (mapped || must_fail) {
                void* r = sgx_import_array_to_enclave((void*)ua, esz, ecnt);
                if (must_fail)
                    CHECK(r == NULL);
                else if (r && total)
                    CHECK(memcmp(r, (void*)ua, total) == 0);
                free(r);
            }
            break;
        }
        }
    }
    free(encl);
    return 0;
}
