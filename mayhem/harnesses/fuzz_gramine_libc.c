/* Fuzz Gramine's own libc (common/src/string/*.c, common/src/printf.c), the code LibOS and PAL use
 * instead of glibc (rewritten for UB in upstream commit ca469e4a5c). Each input selects one function;
 * results are compared with glibc where the C standard fixes the result. The gr_ names are Gramine's
 * implementations (see gramine_libc_rename.h). */
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

long gr_strtol(const char* str, char** out_end, int base);
long long gr_strtoll(const char* s, char** endptr, int base);
int gr_atoi(const char* str);
long gr_atol(const char* str);
char* gr_strchr(const char* s, int c);
int gr_strcmp(const char* lhs, const char* rhs);
int gr_strncmp(const char* lhs, const char* rhs, size_t maxlen);
size_t gr_strnlen(const char* str, size_t maxlen);
size_t gr_strlen(const char* str);
size_t gr_strspn(const char* s, const char* c);
char* gr_strstr(const char* haystack, const char* needle);
int gr_memcmp(const void* lhs, const void* rhs, size_t count);
int gr_snprintf(char* buf, size_t buf_size, const char* fmt, ...);

static int sgn(long v) { return (v > 0) - (v < 0); }

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "check failed: %s\n", #c); abort(); } } while (0)

/* printf: the format is built from a fixed grammar so every conversion gets an argument of the
 * matching type (a raw fuzzer-controlled format with no arguments would be UB by construction). */
static void fuzz_printf(const uint8_t* d, size_t n) {
    static const char* const conv[] = { "d", "i", "u", "x", "X", "o", "c", "s", "p", "ld", "lu",
                                        "lld", "llx", "zu", "zd", "hhd", "hu", "lx", "%" };
    char out[512];
    for (size_t i = 0; i + 4 <= n; i += 4) {
        char fmt[64];
        size_t f = 0;
        fmt[f++] = '%';
        uint8_t flags = d[i];
        if (flags & 1) fmt[f++] = '-';
        if (flags & 2) fmt[f++] = '0';
        if (flags & 4) fmt[f++] = '+';
        if (flags & 8) fmt[f++] = ' ';
        if (flags & 16) fmt[f++] = '#';
        if (flags & 32) f += (size_t)sprintf(fmt + f, "%u", d[i + 1] % 200);
        if (flags & 64) f += (size_t)sprintf(fmt + f, ".%u", d[i + 2] % 200);
        const char* c = conv[d[i + 3] % (sizeof(conv) / sizeof(*conv))];
        f += (size_t)sprintf(fmt + f, "%s", c);
        fmt[f] = '\0';
        size_t bsz = (flags & 128) ? (d[i + 1] % 16) : sizeof(out);
        long long iv = (long long)((uint64_t)d[i] << 56 | (uint64_t)d[i + 1] << 32 | (uint64_t)d[i + 2] << 8 | d[i + 3]);
        int r;
        char str[8] = { 'a' + d[i + 2] % 26, 'b', 'c', 0 };
        if (*c == 's')
            r = gr_snprintf(out, bsz, fmt, str);
        else if (*c == 'p')
            r = gr_snprintf(out, bsz, fmt, (void*)(uintptr_t)iv);
        else if (*c == 'c')
            r = gr_snprintf(out, bsz, fmt, (int)(d[i + 2] | 1)); /* %c of NUL would end the string early */
        else if (*c == '%')
            r = gr_snprintf(out, bsz, "%%");
        else if (c[0] == 'l' && c[1] == 'l')
            r = gr_snprintf(out, bsz, fmt, iv);
        else if (c[0] == 'l')
            r = gr_snprintf(out, bsz, fmt, (long)iv);
        else if (c[0] == 'z')
            r = gr_snprintf(out, bsz, fmt, (size_t)iv);
        else
            r = gr_snprintf(out, bsz, fmt, (int)iv);
        if (r >= 0 && bsz) {
            CHECK(strlen(out) == ((size_t)r < bsz ? (size_t)r : bsz - 1));
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2)
        return 0;
    uint8_t op = data[0], arg = data[1];
    data += 2; size -= 2;

    if (op % 4 == 3) {
        fuzz_printf(data, size);
        return 0;
    }

    /* two NUL-terminated strings: split the input at its midpoint */
    size_t half = size / 2;
    char* a = malloc(half + 1);
    char* b = malloc(size - half + 1);
    if (!a || !b) { free(a); free(b); return 0; }
    memcpy(a, data, half); a[half] = '\0';
    memcpy(b, data + half, size - half); b[size - half] = '\0';

    switch (op % 4) {
    case 0: {
        /* On overflow Gramine's strtol returns LONG_MAX/LONG_MIN without storing *out_end (unlike
         * ISO C), so `end` starts at the string, which is in bounds either way. */
        char* end = a;
        int base = arg % 38;
        if (base == 1) base = 0;
        if (base == 37) base = 10;
        long v = gr_strtol(a, &end, base);
        CHECK(end >= a && end <= a + strlen(a));
        end = a;
        long long vv = gr_strtoll(a, &end, base);
        CHECK(end >= a && end <= a + strlen(a));
        (void)v; (void)vv;
        /* ISO C leaves atoi/atol undefined when the value is not representable, so only call them
         * on strings glibc's strtol converts in range. */
        errno = 0;
        long ref = strtol(a, NULL, 10);
        if (errno == 0 && ref >= INT_MIN && ref <= INT_MAX)
            (void)gr_atoi(a);
        errno = 0;
        (void)strtol(b, NULL, 10);
        if (errno == 0)
            (void)gr_atol(b);
        break;
    }
    case 1:
        CHECK(gr_strlen(a) == strlen(a));
        CHECK(gr_strnlen(a, arg) == strnlen(a, arg));
        /* Gramine's strchr compares `*s == c` without converting c to char, so it is only
         * equivalent to C's strchr for c in char range; every in-tree caller passes a char. */
        CHECK(gr_strchr(a, (char)arg) == strchr(a, (char)arg));
        CHECK(gr_strspn(a, b) == strspn(a, b));
        CHECK(gr_strstr(a, b) == strstr(a, b));
        break;
    case 2:
        CHECK(sgn(gr_strcmp(a, b)) == sgn(strcmp(a, b)));
        CHECK(sgn(gr_strncmp(a, b, arg)) == sgn(strncmp(a, b, arg)));
        {
            size_t n = half < size - half ? half : size - half;
            CHECK(sgn(gr_memcmp(data, data + half, n)) == sgn(memcmp(data, data + half, n)));
        }
        break;
    }
    free(a);
    free(b);
    return 0;
}
