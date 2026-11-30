/* Fuzz Gramine's manifest parsing: the (Gramine-patched) tomlc99 parser plus the dotted-key lookup
 * helpers in common/src/string/toml_utils.c, querying the keys PAL/LibOS read from a real manifest. */
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "toml.h"
#include "toml_utils.h"

static const char* const g_bool_keys[] = {
    "loader.insecure__use_cmdline_argv", "loader.insecure__disable_aslr", "sgx.debug",
    "sgx.edmm_enable", "libos.check_invalid_pointers", "sys.enable_sigterm_injection",
    "sys.disallow_subprocesses", "sgx.require_avx", "sys.insecure__allow_eventfd",
    "fs.\"start_dir\".x",
};
static const char* const g_int_keys[] = {
    "sgx.max_threads", "sgx.isvprodid", "sgx.isvsvn", "sgx.thread_num", "sys.brk.max_size_int",
};
static const char* const g_str_keys[] = {
    "loader.entrypoint.uri", "libos.entrypoint", "loader.log_level", "fs.start_dir",
    "sgx.remote_attestation", "loader.argv_src_file", "sys.experimental__enable_flock",
};
static const char* const g_size_keys[] = {
    "sgx.enclave_size", "sys.stack.size", "sys.brk.max_size", "loader.pal_internal_mem_size",
    "fs.tmpfs_size",
};

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    char* text = malloc(size + 1);
    if (!text)
        return 0;
    memcpy(text, data, size);
    text[size] = '\0';

    char errbuf[256];
    toml_table_t* root = toml_parse(text, errbuf, sizeof(errbuf));
    free(text);
    if (!root)
        return 0;

    for (size_t i = 0; i < sizeof(g_bool_keys) / sizeof(*g_bool_keys); i++) {
        bool b;
        (void)toml_key_exists(root, g_bool_keys[i]);
        (void)toml_bool_in(root, g_bool_keys[i], false, &b);
    }
    for (size_t i = 0; i < sizeof(g_int_keys) / sizeof(*g_int_keys); i++) {
        int64_t v;
        (void)toml_int_in(root, g_int_keys[i], 0, &v);
    }
    for (size_t i = 0; i < sizeof(g_str_keys) / sizeof(*g_str_keys); i++) {
        char* s = NULL;
        if (toml_string_in(root, g_str_keys[i], &s) == 0 && s) {
            (void)strlen(s);
            free(s);
        }
    }
    for (size_t i = 0; i < sizeof(g_size_keys) / sizeof(*g_size_keys); i++) {
        uint64_t v;
        (void)toml_sizestring_in(root, g_size_keys[i], 0, &v);
    }

    /* walk fs.mounts like the LibOS mount code does */
    toml_array_t* mounts = toml_array_in(toml_table_in(root, "fs") ?: root, "mounts");
    if (mounts) {
        for (int i = 0; i < toml_array_nelem(mounts); i++) {
            toml_table_t* m = toml_table_at(mounts, i);
            if (!m)
                continue;
            char* s = NULL;
            if (toml_string_in(m, "uri", &s) == 0)
                free(s);
            s = NULL;
            if (toml_string_in(m, "path", &s) == 0)
                free(s);
            uint64_t sz;
            (void)toml_sizestring_in(m, "size", 0, &sz);
        }
    }
    toml_free(root);
    return 0;
}
