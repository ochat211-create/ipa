// language: C, file: ZGTamper.c, target: iOS 16+, arm64
//
// Anti-tamper and anti-dump, in C.
//
// Three checks live here:
//
//   1. `__TEXT,__text` is hashed with the same SHA-256 the guard already carries
//      and compared against a digest that scripts/zg_embed_text_hash.py writes
//      into a reserved slot after the build. Signing does not touch section
//      contents, so the baseline survives codesign, install_name_tool and a
//      re-sign with somebody else's certificate. When the slot was never patched
//      (a plain local build) the check reports "no baseline" and stays silent
//      rather than failing a build that was never through the pipeline.
//
//   2. Every mapping in the process is walked looking for pages that are both
//      executable and writable. A hardened iOS process has none; a dumped or
//      hooked process usually has one, because the tool that patched it needs a
//      writable page it can jump from. The `__TEXT` segment itself is checked
//      separately: it must never be writable, and if it is, the page table has
//      been altered in place.
//
//   3. A guard function that no longer resolves to the main executable image is
//      a guard function that has been replaced by a library.
//
// None of this terminates the process. A hit is a bit; the gate decides what a
// bit costs.
#include "ZGInternal.h"

#include <stdio.h>
#include <string.h>
#include <time.h>
#include <pthread.h>
#include <unistd.h>
#include <dlfcn.h>

#if defined(__APPLE__)
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach/mach.h>
#include <mach/vm_map.h>
#include <mach/vm_region.h>
#include <mach/vm_prot.h>
#endif

// MARK: - Baseline slot
//
// Fixed layout so the post-build patcher can find it with a four byte magic and
// overwrite exactly 64 characters: "ZGTX" + 64 lowercase hex + NUL. It is a
// mutable array on purpose; a `const` one would land in __TEXT and patching it
// would change the very section the digest describes.

#define ZG_TEXT_SLOT_CHARS 64
#define ZG_TEXT_SLOT_SIZE 72

static char kTextHashSlot[ZG_TEXT_SLOT_SIZE] __attribute__((used)) =
    "ZGTX0000000000000000000000000000000000000000000000000000000000000000";

static int zg_nibble(char value) {
    if (value >= '0' && value <= '9') return value - '0';
    if (value >= 'a' && value <= 'f') return value - 'a' + 10;
    if (value >= 'A' && value <= 'F') return value - 'A' + 10;
    return -1;
}

static bool zg_hex32(const char *text, uint8_t out[32]) {
    if (!text) return false;
    for (size_t index = 0; index < 32; index++) {
        int high = zg_nibble(text[index * 2]);
        int low = zg_nibble(text[index * 2 + 1]);
        if (high < 0 || low < 0) return false;
        out[index] = (uint8_t)((high << 4) | low);
    }
    return true;
}

bool zg_text_expected(uint8_t out[32]) {
    if (!out) return false;
    if (strncmp(kTextHashSlot, "ZGTX", 4) != 0) return false;
    uint8_t digest[32];
    if (!zg_hex32(kTextHashSlot + 4, digest)) return false;
    // All-zero means the post-build step did not run. There is nothing to
    // compare against, and a build that never went through the pipeline must
    // still launch.
    uint8_t aggregate = 0;
    for (size_t index = 0; index < sizeof(digest); index++) aggregate |= digest[index];
    if (aggregate == 0) return false;
    memcpy(out, digest, sizeof(digest));
    return true;
}

// MARK: - Mach-O

#if defined(__APPLE__)

static const struct mach_header_64 *zg_main_header(void) {
    const struct mach_header_64 *header =
        (const struct mach_header_64 *)_dyld_get_image_header(0);
    if (!header || header->magic != MH_MAGIC_64) return NULL;
    return header;
}

/// Walks the load commands and hands back the file range of one section.
static bool zg_find_section(const char *segment, const char *section,
                            const uint8_t **base, size_t *length) {
    const struct mach_header_64 *header = zg_main_header();
    if (!header) return false;

    const uint8_t *cursor = (const uint8_t *)(header + 1);
    uint32_t remaining = header->sizeofcmds;
    for (uint32_t index = 0; index < header->ncmds && remaining >= sizeof(struct load_command); index++) {
        const struct load_command *command = (const struct load_command *)cursor;
        if (command->cmdsize < sizeof(struct load_command) || command->cmdsize > remaining) return false;
        if (command->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *candidate = (const struct segment_command_64 *)command;
            if (strncmp(candidate->segname, segment, sizeof(candidate->segname)) == 0) {
                const struct section_64 *entry = (const struct section_64 *)(candidate + 1);
                for (uint32_t section_index = 0; section_index < candidate->nsects; section_index++, entry++) {
                    if (strncmp(entry->sectname, section, sizeof(entry->sectname)) != 0) continue;
                    if (entry->size == 0 || entry->offset == 0) return false;
                    *base = (const uint8_t *)header + entry->offset;
                    *length = (size_t)entry->size;
                    return true;
                }
            }
        }
        cursor += command->cmdsize;
        remaining -= command->cmdsize;
    }
    return false;
}

/// Virtual range of a whole segment, used to prove a function pointer still
/// lives in the executable the process was launched from.
static bool zg_segment_range(const char *segment, uintptr_t *start, uintptr_t *end) {
    const struct mach_header_64 *header = zg_main_header();
    if (!header) return false;

    const uint8_t *cursor = (const uint8_t *)(header + 1);
    uint32_t remaining = header->sizeofcmds;
    for (uint32_t index = 0; index < header->ncmds && remaining >= sizeof(struct load_command); index++) {
        const struct load_command *command = (const struct load_command *)cursor;
        if (command->cmdsize < sizeof(struct load_command) || command->cmdsize > remaining) return false;
        if (command->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *candidate = (const struct segment_command_64 *)command;
            if (strncmp(candidate->segname, segment, sizeof(candidate->segname)) == 0) {
                // The header of a main executable is the first byte of __TEXT,
                // so the loaded segment begins exactly at the header pointer.
                *start = (uintptr_t)header;
                *end = *start + (uintptr_t)candidate->vmsize;
                return true;
            }
        }
        cursor += command->cmdsize;
        remaining -= command->cmdsize;
    }
    return false;
}

#endif /* __APPLE__ */

bool zg_text_digest(uint8_t out[32]) {
    if (!out) return false;
#if defined(__APPLE__)
    const uint8_t *base = NULL;
    size_t length = 0;
    if (!zg_find_section("__TEXT", "__text", &base, &length)) return false;
    if (!base || length < 32) return false;
    zg_sha256(base, length, out);
    return true;
#else
    memset(out, 0, 32);
    return false;
#endif
}

int zg_text_state(void) {
    // Hashing __text is not free on a large binary, and both the watchdog and
    // the gate ask for it. Two minutes is well inside the time an attacker needs
    // to patch and rebuild, and it keeps the launch path cheap.
    static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    static int cached = -2;
    static uint64_t cachedAt = 0;

    uint64_t now = 0;
    struct timespec stamp;
    if (clock_gettime(CLOCK_MONOTONIC, &stamp) == 0) {
        now = (uint64_t)stamp.tv_sec * 1000u + (uint64_t)(stamp.tv_nsec / 1000000);
    }

    pthread_mutex_lock(&lock);
    if (cached != -2 && now - cachedAt < 120000) {
        int value = cached;
        pthread_mutex_unlock(&lock);
        return value;
    }

    uint8_t expected[32];
    int value = -1;
    if (zg_text_expected(expected)) {
        uint8_t actual[32];
        if (zg_text_digest(actual)) {
            uint8_t difference = 0;
            for (size_t index = 0; index < sizeof(actual); index++) {
                difference |= (uint8_t)(actual[index] ^ expected[index]);
            }
            value = difference == 0 ? 1 : 0;
        }
    }
    cached = value;
    cachedAt = now;
    pthread_mutex_unlock(&lock);
    return value;
}

// MARK: - Self image

ZGSignal zg_probe_self_image(uint8_t *count) {
    if (count) *count = 0;
#if defined(__APPLE__)
    const char *mainPath = _dyld_get_image_name(0);
    uintptr_t textStart = 0, textEnd = 0;
    if (!zg_segment_range("__TEXT", &textStart, &textEnd)) return ZGSignalNone;

    void (*targets[3])(void) = {
        (void (*)(void))zg_guard_probe,
        (void (*)(void))zg_guard_stop,
        (void (*)(void))zg_probe_self_image,
    };

    uint8_t hits = 0;
    for (size_t index = 0; index < sizeof(targets) / sizeof(targets[0]); index++) {
        void *address = NULL;
        memcpy(&address, &targets[index], sizeof(address));
        if (!address) continue;

        uintptr_t numeric = (uintptr_t)address;
        // A guard function outside __TEXT either lives in a library that
        // replaced it or in a page allocated by an injector.
        if (numeric < textStart || numeric >= textEnd) { hits++; continue; }

        Dl_info info;
        memset(&info, 0, sizeof(info));
        // dladdr failing is not evidence of anything: the range check above
        // already proved the pointer is inside our own __TEXT. Only a resolved
        // image that is a different one counts.
        if (dladdr(address, &info) == 0 || !info.dli_fname) continue;

        // Compare the image base, not the path text: a path can differ by a
        // /private prefix or by how dyld was handed the bundle, and a guard that
        // refuses a legitimate install is a worse bug than the one it prevents.
        if (info.dli_fbase) {
            if (info.dli_fbase != (const void *)_dyld_get_image_header(0)) hits++;
            continue;
        }
        const char *resolved = strrchr(info.dli_fname, '/');
        const char *launched = mainPath ? strrchr(mainPath, '/') : NULL;
        if (resolved && launched && strcmp(resolved, launched) != 0) hits++;
    }

    if (count) *count = hits;
    return hits > 0 ? ZGSignalSelfImage : ZGSignalNone;
#else
    return ZGSignalNone;
#endif
}

// MARK: - Writable executable pages
//
// The map is walked with vm_region_64, not mach_vm_region. <mach/mach_vm.h> is
// a macOS-only header: the iOS SDK ships it as a stub whose entire body is
// "#error mach_vm.h unsupported", so including it fails the build on the first
// line. vm_region_64 is the same walk in its iOS-safe form, declared in
// <mach/vm_map.h>, which every iOS SDK has.

ZGSignal zg_probe_rwx(uint8_t *count) {
    if (count) *count = 0;
#if defined(__APPLE__)
    uint8_t hits = 0;

    // The executable's own segment must be read+execute only. A writable
    // __TEXT means the page table was edited after launch, which is what a
    // patcher does instead of writing through a mapped file.
    uintptr_t textStart = 0, textEnd = 0;
    bool haveText = zg_segment_range("__TEXT", &textStart, &textEnd);
    bool textChecked = false;

    vm_address_t address = 0;
    for (uint32_t iteration = 0; iteration < 20000; iteration++) {
        vm_size_t size = 0;
        vm_region_basic_info_data_64_t info;
        mach_msg_type_number_t infoCount = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t object = MACH_PORT_NULL;
        memset(&info, 0, sizeof(info));

        kern_return_t result = vm_region_64(mach_task_self(), &address, &size,
                                           VM_REGION_BASIC_INFO_64,
                                           (vm_region_info_t)&info, &infoCount, &object);
        if (result != KERN_SUCCESS || size == 0) {
            if (object != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), object);
            break;
        }

        uintptr_t regionStart = (uintptr_t)address;
        uintptr_t regionEnd = regionStart + (uintptr_t)size;
        address = (vm_address_t)regionEnd;

        if (object != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), object);

        vm_prot_t protection = info.protection;
        bool writable = (protection & VM_PROT_WRITE) != 0;

        if (haveText && !textChecked && textStart >= regionStart && textStart < regionEnd) {
            textChecked = true;
            if (writable) hits++;
            continue;
        }

        bool executable = (protection & VM_PROT_EXECUTE) != 0;
        if (!executable || !writable) continue;

        // Small RWX mappings are not unusual: a single JIT page, a language
        // runtime's code buffer. The threshold keeps those out and leaves the
        // large anonymous executable arena a hook engine allocates.
        if (size < (vm_size_t)(64 * 1024)) continue;
        hits++;
    }

    if (count) *count = hits;
    return hits > 0 ? ZGSignalRWXRegion : ZGSignalNone;
#else
    return ZGSignalNone;
#endif
}
