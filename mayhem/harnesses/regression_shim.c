/* Hosted shim so upstream's pal/regression unit programs (normalize_path.c, ipv4_parser.c,
 * ipv6_parser.c, printf_test.c, strtoll_test.c) run as ordinary executables: pal_printf -> stdout,
 * PalProcessExit -> exit, and the PAL memory calls printf_test.c uses -> mmap/mprotect. */
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>

void pal_printf(const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    fflush(stdout);
}

void PalProcessExit(int exit_code) {
    exit(exit_code);
}

/* PAL_PROT_READ = 1, PAL_PROT_WRITE = 2 (pal/include/pal/pal.h), the same bits as PROT_READ/WRITE */
int memory_alloc(size_t size, int prot, void** out_addr) {
    void* p = mmap(NULL, size, prot & 3, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED)
        return -1;
    *out_addr = p;
    return 0;
}

int PalVirtualMemoryProtect(void* addr, size_t size, int prot) {
    return mprotect(addr, size, prot & 3) == 0 ? 0 : -1;
}
