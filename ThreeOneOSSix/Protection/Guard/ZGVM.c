// language: C, file: ZGVM.c, target: iOS 16+, arm64
//
// Interpreter for the entitlement program. The opcode table and the two
// keystream keys come from zgvm_map.h, which tools/zaka-vm/vmgen.py generates
// per release: the same source assembles to a different byte stream every time
// the seed changes, so reversing one build teaches an attacker nothing about
// the next.
//
// Threat model, stated honestly: this raises the cost per release, it is not a
// wall. Somebody willing to emulate this VM by hand for a week will read the
// policy out of it. The value is that it costs a week per version instead of
// ten minutes, and that the branch they want to flip is not a branch until the
// ISA has been rebuilt.
#include "ZGVM.h"

#include "zgvm_map.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__APPLE__)
#include <CoreFoundation/CoreFoundation.h>
#endif

// MARK: - Image format
//
//   0  'Z' 'V' 'M' 'B'
//   4  version (1)
//   5  flags
//   6  entry index        u16
//   8  instruction count  u16
//  10  data length        u16
//  12  payload tag        u64  (per-build keyed hash, corruption check)
//  20  reserved
//  32  payload: code[insns*8] then data[data_len]
//
// Every field after the magic is validated before use. A bad image leaves the
// VM unloaded, which the licence layer turns into a refusal.

#define ZG_VM_HEADER_SIZE 32u
#define ZG_VM_MAX_INSNS 4096u
#define ZG_VM_MAX_DATA 8192u
#define ZG_VM_MAX_STEPS 2000000u
#define ZG_VM_MAX_DEPTH 64

static const uint8_t kZGVMagic[4] = {'Z', 'V', 'M', 'B'};

// MARK: - Keystream (must stay bit-identical to isa.py)

static inline uint32_t zg_xs32(uint32_t x) {
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    return x;
}

static inline void zg_ks(const unsigned char *key, uint32_t seed_const,
                         uint32_t index, unsigned char out[8]) {
    uint32_t k0 = (uint32_t)key[0] | ((uint32_t)key[1] << 8) |
                  ((uint32_t)key[2] << 16) | ((uint32_t)key[3] << 24);
    uint32_t state = k0 ^ (index * seed_const);
    for (int word = 0; word < 2; word++) {
        state = zg_xs32(state);
        out[word * 4 + 0] = (unsigned char)(state);
        out[word * 4 + 1] = (unsigned char)(state >> 8);
        out[word * 4 + 2] = (unsigned char)(state >> 16);
        out[word * 4 + 3] = (unsigned char)(state >> 24);
    }
}

#define ZG_CODE_SEED 0x9E3779B1u
#define ZG_DATA_SEED 0x85EBCA6Bu

// MARK: - State

static uint8_t *gCode = NULL;      // decrypted instruction stream
static uint8_t *gData = NULL;      // decrypted constant pool
static uint32_t gInsns = 0;
static uint32_t gDataLen = 0;
static uint32_t gEntry = 0;
static const ZGVMHostFn *gHosts = NULL;
static int gHostCount = 0;
static pthread_mutex_t gVMLock = PTHREAD_MUTEX_INITIALIZER;

static uint16_t zg_read_u16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint64_t zg_read_u64(const uint8_t *p) {
    uint64_t value = 0;
    for (int index = 7; index >= 0; index--) value = (value << 8) | p[index];
    return value;
}

static uint64_t zg_fnv1a(const uint8_t *bytes, size_t length) {
    uint64_t hash = 0xcbf29ce484222325ull;
    for (size_t index = 0; index < length; index++) {
        hash ^= (uint64_t)bytes[index];
        hash *= 0x100000001b3ull;
    }
    return hash;
}

// Per-build key derived from the generated opcode key, so a payload lifted from
// a different release does not authenticate here.
static uint64_t zg_payload_key(void) {
    uint64_t key = 0;
    for (int index = 0; index < 8; index++) {
        key = (key << 8) | (uint64_t)kZGCodeKey[index];
    }
    return key;
}

void zg_vm_unload(void) {
    pthread_mutex_lock(&gVMLock);
    if (gCode) { free(gCode); gCode = NULL; }
    if (gData) { free(gData); gData = NULL; }
    gInsns = 0;
    gDataLen = 0;
    gEntry = 0;
    pthread_mutex_unlock(&gVMLock);
}

bool zg_vm_load(const uint8_t *container, size_t length) {
    if (!container || length < ZG_VM_HEADER_SIZE) return false;
    if (memcmp(container, kZGVMagic, 4) != 0) return false;
    if (container[4] != 1) return false;

    uint32_t entry = zg_read_u16(container + 6);
    uint32_t insns = zg_read_u16(container + 8);
    uint32_t dataLen = zg_read_u16(container + 10);

    if (insns == 0 || insns > ZG_VM_MAX_INSNS) return false;
    if (dataLen > ZG_VM_MAX_DATA) return false;

    size_t codeBytes = (size_t)insns * 8u;
    size_t need = ZG_VM_HEADER_SIZE + codeBytes + dataLen;
    if (length < need) return false;

    const uint8_t *payload = container + ZG_VM_HEADER_SIZE;
    uint64_t tag = zg_read_u64(container + 12);
    if (tag != (zg_fnv1a(payload, codeBytes + dataLen) ^ zg_payload_key())) {
        // Truncated, edited, or built with a different seed. Either way the
        // program is not the program this binary was built to run.
        return false;
    }

    uint8_t *code = (uint8_t *)malloc(codeBytes);
    uint8_t *data = dataLen ? (uint8_t *)malloc(dataLen) : NULL;
    if (!code || (dataLen && !data)) {
        free(code);
        free(data);
        return false;
    }

    for (uint32_t index = 0; index < insns; index++) {
        unsigned char ks[8];
        zg_ks(kZGCodeKey, ZG_CODE_SEED, index, ks);
        for (int byte = 0; byte < 8; byte++) {
            code[(size_t)index * 8u + (size_t)byte] = payload[(size_t)index * 8u + (size_t)byte] ^ ks[byte];
        }
    }
    for (uint32_t index = 0; index < dataLen; index += 8u) {
        unsigned char ks[8];
        zg_ks(kZGDataKey, ZG_DATA_SEED, index / 8u, ks);
        for (int byte = 0; byte < 8 && index + (uint32_t)byte < dataLen; byte++) {
            data[index + (uint32_t)byte] = payload[codeBytes + index + (uint32_t)byte] ^ ks[byte];
        }
    }

    pthread_mutex_lock(&gVMLock);
    free(gCode);
    free(gData);
    gCode = code;
    gData = data;
    gInsns = insns;
    gDataLen = dataLen;
    gEntry = entry < insns ? entry : 0;
    pthread_mutex_unlock(&gVMLock);
    return true;
}

#if defined(__APPLE__)
bool zg_vm_load_bundle(const char *basename) {
    if (!basename) return false;
    CFStringRef name = CFStringCreateWithCString(kCFAllocatorDefault, basename,
                                                 kCFStringEncodingUTF8);
    if (!name) return false;
    CFURLRef url = CFBundleCopyResourceURL(CFBundleGetMainBundle(), name,
                                           CFSTR("zvm"), NULL);
    CFRelease(name);
    if (!url) return false;

    UInt8 path[1024];
    bool loaded = false;
    if (CFURLGetFileSystemRepresentation(url, true, path, sizeof(path))) {
        FILE *file = fopen((const char *)path, "rb");
        if (file) {
            if (fseek(file, 0, SEEK_END) == 0) {
                long size = ftell(file);
                if (size > 0 && size <= 1024 * 1024 && fseek(file, 0, SEEK_SET) == 0) {
                    uint8_t *buffer = (uint8_t *)malloc((size_t)size);
                    if (buffer) {
                        if (fread(buffer, 1, (size_t)size, file) == (size_t)size) {
                            loaded = zg_vm_load(buffer, (size_t)size);
                        }
                        free(buffer);
                    }
                }
            }
            fclose(file);
        }
    }
    CFRelease(url);
    return loaded;
}
#endif

bool zg_vm_ready(void) {
    pthread_mutex_lock(&gVMLock);
    bool ready = (gCode != NULL && gInsns > 0);
    pthread_mutex_unlock(&gVMLock);
    return ready;
}

uint32_t zg_vm_entry(void) { return gEntry; }

size_t zg_vm_insn_count(void) { return (size_t)gInsns; }

void zg_vm_set_hosts(const ZGVMHostFn *hosts, int count) {
    gHosts = hosts;
    gHostCount = hosts ? count : 0;
}

bool zg_vm_owns(const void *pointer) {
    if (!pointer || !gData || gDataLen == 0) return false;
    const uint8_t *bytes = (const uint8_t *)pointer;
    return bytes >= gData && bytes < gData + gDataLen;
}

// MARK: - Execution

uint64_t zg_vm_run(uint32_t entry, const uint64_t *args, int argc, bool *ok) {
    if (ok) *ok = false;

    pthread_mutex_lock(&gVMLock);
    if (!gCode || gInsns == 0) {
        pthread_mutex_unlock(&gVMLock);
        return 0;
    }

    uint64_t r[32];
    uint64_t stack[ZG_VM_MAX_DEPTH];
    uint32_t pc = entry < gInsns ? entry : gEntry;
    int depth = 0;
    uint32_t steps = 0;
    bool failed = false;
    uint64_t result = 0;

    memset(r, 0, sizeof(r));
    for (int index = 0; index < argc && index < 8; index++) {
        r[1 + index] = args[index];
    }

    for (;;) {
#if defined(ZGVM_TRACE)
        fprintf(stderr, "[vm] step pc=%u insns=%u\n", pc, gInsns);
#endif
        if (pc >= gInsns) break;
        if (++steps > ZG_VM_MAX_STEPS) { failed = true; break; }

        // The instruction stream was unsealed once, at load time; re-applying
        // the keystream here would XOR the plaintext a second time.
        unsigned char raw[8];
        for (int byte = 0; byte < 8; byte++) {
            raw[byte] = gCode[(size_t)pc * 8u + (size_t)byte];
        }

        int op = kZGOpMap[raw[0]];
        unsigned dst = raw[1] & 31u;
        unsigned a = raw[2] & 31u;
        unsigned b = raw[3] & 31u;
        uint32_t imm = (uint32_t)raw[4] | ((uint32_t)raw[5] << 8) |
                       ((uint32_t)raw[6] << 16) | ((uint32_t)raw[7] << 24);
        int32_t simm = (int32_t)imm;

#if defined(ZGVM_TRACE)
        fprintf(stderr, "[vm] pc=%u op=%d dst=%u a=%u b=%u imm=%u\n",
                pc, op, dst, a, b, imm);
#endif
        switch (op) {
        case 0:  // HALT
            result = r[0];
            goto done;

        case 1:  // NOP
            pc++;
            break;

        case 2:  // MOVI
            r[dst] = (uint64_t)(int64_t)simm;
            pc++;
            break;

        case 3:  // MOV
            r[dst] = r[a];
            pc++;
            break;

        case 4: r[dst] = r[a] + r[b]; pc++; break;
        case 5: r[dst] = r[a] - r[b]; pc++; break;
        case 6: r[dst] = r[a] * r[b]; pc++; break;
        case 7: r[dst] = r[a] & r[b]; pc++; break;
        case 8: r[dst] = r[a] | r[b]; pc++; break;
        case 9: r[dst] = r[a] ^ r[b]; pc++; break;
        case 10: r[dst] = r[a] << (imm & 63u); pc++; break;
        case 11: r[dst] = r[a] >> (imm & 63u); pc++; break;

        case 12: r[dst] = (r[a] == r[b]) ? 1u : 0u; pc++; break;
        case 13: r[dst] = (r[a] < r[b]) ? 1u : 0u; pc++; break;
        case 14: r[dst] = (r[a] > r[b]) ? 1u : 0u; pc++; break;

        case 15:  // JMP
            if (imm >= gInsns) { failed = true; goto done; }
            pc = imm;
            break;

        case 16:  // JZ
            if (r[a] == 0) {
                if (imm >= gInsns) { failed = true; goto done; }
                pc = imm;
            } else {
                pc++;
            }
            break;

        case 17:  // JNZ
            if (r[a] != 0) {
                if (imm >= gInsns) { failed = true; goto done; }
                pc = imm;
            } else {
                pc++;
            }
            break;

        case 18:  // LEA
            r[dst] = r[a] + r[b];
            pc++;
            break;

        // The guard never dereferences a VM-supplied address: the program is
        // built here, but a patched image must not be able to turn this into an
        // arbitrary read. LD*/ST* are therefore rejected at load time below.
        case 19: case 20: case 21: case 22:
        case 23: case 24: case 25: case 26:
            failed = true;
            goto done;

        case 27:  // LDC
            if ((uint32_t)simm >= gDataLen) { failed = true; goto done; }
            r[dst] = (uint64_t)(uintptr_t)&gData[simm];
            pc++;
            break;

        case 28: {  // HOST
            int index = (int)simm;
            if (gHosts && index >= 0 && index < gHostCount && gHosts[index]) {
                r[0] = gHosts[index](r);
            } else {
                r[0] = 0;
            }
            pc++;
            break;
        }

        case 29:  // CALL
            if (depth >= ZG_VM_MAX_DEPTH || imm >= gInsns) { failed = true; goto done; }
            stack[depth++] = pc + 1;
            pc = imm;
            break;

        case 30:  // RET
            if (depth == 0) { result = r[0]; goto done; }
            pc = (uint32_t)stack[--depth];
            break;

        default:  // TRAP and every unmapped byte
            failed = true;
            goto done;
        }
    }

done:
    pthread_mutex_unlock(&gVMLock);
    if (ok) *ok = !failed;
    return failed ? 0 : result;
}
