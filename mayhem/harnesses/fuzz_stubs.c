/* Environment stubs for Gramine's common/ code built as a hosted library: the logging callback
 * that LibOS/PAL normally provide (callbacks.h). Logging is silenced; abort() stays libc's. */
#include <stdarg.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>


void describe_location(uintptr_t addr, char* buf, size_t buf_size) {
    (void)addr;
    if (buf_size)
        buf[0] = '\0';
}

/* Raw-syscall entry of the Linux PAL (pal/src/host/linux-common/syscall.h). Only get_hosts_hostname()
 * in etc_host_info.c uses it, and no harness calls that; fail closed if anything does. */
long do_syscall(long nr, ...) {
    (void)nr;
    return -38; /* -ENOSYS */
}

void _log(int level, const char* file, const char* func, uint64_t line, const char* fmt, ...) {
    (void)level; (void)file; (void)func; (void)line; (void)fmt;
}

/* PAL-side callbacks (callbacks.h with IN_PAL), for enclave_framework.c in fuzz_sgx_untrusted_ptr:
 * a failed assert() there must still be a real abort. */
void abort(void);
void pal_log(int level, const char* file, const char* func, uint64_t line, const char* fmt, ...) {
    (void)level; (void)file; (void)func; (void)line; (void)fmt;
}
void pal_abort(void) {
    abort();
}
