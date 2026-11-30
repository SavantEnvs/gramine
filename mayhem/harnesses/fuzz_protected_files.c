/* Fuzz the protected-files on-disk format (common/src/protected_files/protected_files.c): metadata
 * node, MHT nodes, LRU cache, read/write/truncate paths. I/O callbacks serve an in-memory file built
 * from the input; crypto callbacks are pass-through (GCM decrypt copies and accepts any MAC), so the
 * parser past the MAC checks is reachable. Input: byte 0 = op selector, byte 1..8 = op parameters,
 * rest = the protected file's bytes. */
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "protected_files.h"

struct mem_file {
    uint8_t* buf;
    size_t size;
};

static pf_status_t cb_read(pf_handle_t h, void* buffer, uint64_t offset, size_t size) {
    struct mem_file* f = h;
    if (offset > f->size || size > f->size - offset)
        return PF_STATUS_CALLBACK_FAILED;
    memcpy(buffer, f->buf + offset, size);
    return PF_STATUS_SUCCESS;
}

static pf_status_t cb_truncate(pf_handle_t h, uint64_t size) {
    struct mem_file* f = h;
    if (size > (1u << 24))
        return PF_STATUS_CALLBACK_FAILED;
    uint8_t* nb = realloc(f->buf, size ? size : 1);
    if (!nb)
        return PF_STATUS_CALLBACK_FAILED;
    if (size > f->size)
        memset(nb + f->size, 0, size - f->size);
    f->buf = nb;
    f->size = size;
    return PF_STATUS_SUCCESS;
}

static pf_status_t cb_write(pf_handle_t h, const void* buffer, uint64_t offset, size_t size) {
    struct mem_file* f = h;
    if (offset + size > f->size && cb_truncate(h, offset + size) != PF_STATUS_SUCCESS)
        return PF_STATUS_CALLBACK_FAILED;
    memcpy(f->buf + offset, buffer, size);
    return PF_STATUS_SUCCESS;
}

static pf_status_t cb_fsync(pf_handle_t h) { (void)h; return PF_STATUS_SUCCESS; }

static pf_status_t cb_cmac(const pf_key_t* key, const void* input, size_t input_size, pf_mac_t* mac) {
    (void)key;
    memset(mac, 0, sizeof(*mac));
    const uint8_t* in = input;
    for (size_t i = 0; i < input_size; i++)
        (*mac)[i % sizeof(*mac)] ^= in[i];
    return PF_STATUS_SUCCESS;
}

static pf_status_t cb_enc(const pf_key_t* key, const pf_iv_t* iv, const void* aad, size_t aad_size,
                          const void* input, size_t input_size, void* output, pf_mac_t* mac) {
    (void)key; (void)iv; (void)aad; (void)aad_size;
    if (input_size)
        memmove(output, input, input_size);
    memset(mac, 0, sizeof(*mac));
    return PF_STATUS_SUCCESS;
}

static pf_status_t cb_dec(const pf_key_t* key, const pf_iv_t* iv, const void* aad, size_t aad_size,
                          const void* input, size_t input_size, void* output, const pf_mac_t* mac) {
    (void)key; (void)iv; (void)aad; (void)aad_size; (void)mac;
    if (input_size)
        memmove(output, input, input_size);
    return PF_STATUS_SUCCESS;
}

static pf_status_t cb_random(uint8_t* buffer, size_t size) {
    memset(buffer, 0x5a, size);
    return PF_STATUS_SUCCESS;
}

int LLVMFuzzerInitialize(int* argc, char*** argv) {
    (void)argc; (void)argv;
    pf_set_callbacks(cb_read, cb_write, cb_fsync, cb_truncate, cb_cmac, cb_enc, cb_dec, cb_random,
                     NULL);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 9)
        return 0;
    uint8_t sel = data[0];
    uint32_t p1 = (uint32_t)data[1] | (uint32_t)data[2] << 8 | (uint32_t)data[3] << 16;
    uint32_t p2 = (uint32_t)data[4] | (uint32_t)data[5] << 8;
    uint32_t p3 = (uint32_t)data[6] | (uint32_t)data[7] << 8 | (uint32_t)data[8] << 16;
    data += 9; size -= 9;

    struct mem_file f = { .buf = malloc(size ? size : 1), .size = size };
    if (!f.buf)
        return 0;
    memcpy(f.buf, data, size);

    pf_key_t key;
    memset(key, 0x11, sizeof(key));
    bool writable = sel & 1;
    pf_context_t* pf = NULL;
    pf_status_t st = pf_open(&f, "fuzz.pf", f.size,
                             writable ? PF_FILE_MODE_READ | PF_FILE_MODE_WRITE : PF_FILE_MODE_READ,
                             /*create=*/false, &key, NULL, 0, false, &pf);
    if (PF_SUCCESS(st) && pf) {
        uint64_t fsize = 0;
        pf_get_size(pf, &fsize);
        size_t rd = p2 % 9000;
        uint8_t* out = malloc(rd ? rd : 1);
        if (out) {
            size_t got = 0;
            pf_read(pf, 0, rd, out, &got);
            pf_read(pf, p1, rd, out, &got);
            if (writable) {
                if (sel & 2)
                    pf_write(pf, p3 % (1u << 20), rd, out);
                if (sel & 4)
                    pf_set_size(pf, p1 % (1u << 20));
                if (sel & 8)
                    pf_read(pf, p3 % (1u << 20), rd, out, &got);
                if (sel & 16)
                    pf_flush(pf);
            }
            free(out);
        }
        pf_close(pf);
    }
    free(f.buf);
    return 0;
}
