/* Force-included (-include) when compiling Gramine's own libc pieces (common/src/string/*.c,
 * common/src/printf.c) into a hosted fuzz binary. Gramine defines the standard names (strtol,
 * strlen, vsnprintf, ...); in a hosted binary those would collide with glibc and with the sanitizer
 * interceptors, so they are given a gr_ prefix. The code itself is unchanged; the harness calls the
 * gr_ names and keeps glibc as the reference implementation. */
#pragma once
#define strtol    gr_strtol
#define strtoll   gr_strtoll
#define atoi      gr_atoi
#define atol      gr_atol
#define strchr    gr_strchr
#define strcmp    gr_strcmp
#define strncmp   gr_strncmp
#define strnlen   gr_strnlen
#define strlen    gr_strlen
#define strspn    gr_strspn
#define strstr    gr_strstr
#define memcmp    gr_memcmp
#define vsnprintf gr_vsnprintf
#define snprintf  gr_snprintf
#define __vsnprintf_chk gr___vsnprintf_chk
#define __snprintf_chk  gr___snprintf_chk
