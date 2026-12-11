// language: C, file: ZGEvidence.c, target: iOS 16+, arm64
//
// Writes the `.vlizer` evidence file. One probe run writes the same document to
// four container locations, so deleting the visible folder in Files.app does not
// clear the trail: Documents, Library/Caches, Library/Application Support and
// tmp. Each file is named after the UTC time plus the per-build watermark, and
// carries an HMAC over its own body keyed with the watermark and build salt, so
// two copies can be compared and a hand-edited copy is obvious.
//
// The body deliberately records counts, not the names of what was found. The
// file is readable from the container by whoever is attacking the binary, and a
// document that names the probe that fired is a map to the patch.
#include "ZGInternal.h"

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#if defined(__APPLE__)
#include <sys/sysctl.h>
#include <CoreFoundation/CoreFoundation.h>
#endif

#define ZG_EVIDENCE_LIMIT 40
#define ZG_MAX_EVIDENCE_DIRS 6
#define ZG_NAME_CAPACITY 192

static char gWatermark[64] = "unwatermarked";
static char gSalt[64] = "0";
static char gLastPath[512];
static uint32_t gSequence = 0;
static uint64_t gLastWriteMs = 0;

// MARK: - Configuration

static void zg_copy_bounded(char *destination, size_t capacity, const char *source) {
    if (capacity == 0) return;
    if (!source) { destination[0] = '\0'; return; }
    size_t length = strnlen(source, capacity - 1);
    memcpy(destination, source, length);
    destination[length] = '\0';
}

void zg_evidence_configure(const char *watermark, const char *buildSalt) {
    if (watermark && watermark[0] != '\0') {
        zg_copy_bounded(gWatermark, sizeof(gWatermark), watermark);
    }
    if (buildSalt && buildSalt[0] != '\0') {
        zg_copy_bounded(gSalt, sizeof(gSalt), buildSalt);
    }
}

const char *zg_evidence_last_path(void) {
    return gLastPath[0] != '\0' ? gLastPath : NULL;
}

// MARK: - Paths

static bool zg_mkdir_p(const char *path) {
    if (!path || path[0] == '\0') return false;
    char scratch[512];
    zg_copy_bounded(scratch, sizeof(scratch), path);
    size_t length = strlen(scratch);
    if (length == 0) return false;

    for (size_t index = 1; index < length; index++) {
        if (scratch[index] != '/') continue;
        scratch[index] = '\0';
        if (mkdir(scratch, 0755) != 0 && errno != EEXIST) {
            scratch[index] = '/';
            return false;
        }
        scratch[index] = '/';
    }
    if (mkdir(scratch, 0755) != 0 && errno != EEXIST) return false;
    return true;
}

static size_t zg_evidence_dirs(char paths[ZG_MAX_EVIDENCE_DIRS][512]) {
    const char *home = getenv("HOME");
    const char *temp = getenv("TMPDIR");
    size_t count = 0;

    if (home && home[0] != '\0') {
        static const char *suffixes[] = {
            // Documents itself, not only the subfolder: the first file somebody
            // sees in Files.app is the warning, and it survives deleting the
            // folder that holds the rest.
            "/Documents",
            "/Documents/VLIZER",
            "/Library/Caches/VLIZER",
            "/Library/Application Support/VLIZER",
            "/tmp/VLIZER",
        };
        for (size_t index = 0; index < sizeof(suffixes) / sizeof(suffixes[0]); index++) {
            if (count >= ZG_MAX_EVIDENCE_DIRS) break;
            snprintf(paths[count], 512, "%s%s", home, suffixes[index]);
            // A directory that does not exist yet but whose parent does is still
            // useful; mkdir_p will create it below.
            count++;
        }
    }
    if (temp && temp[0] != '\0' && count < ZG_MAX_EVIDENCE_DIRS) {
        size_t length = strlen(temp);
        const char *separator = (length > 0 && temp[length - 1] == '/') ? "" : "/";
        snprintf(paths[count], 512, "%s%sVLIZER", temp, separator);
        count++;
    }
    return count;
}

// MARK: - Host details

static void zg_os_description(char *out, size_t capacity) {
    if (!out || capacity == 0) return;
    out[0] = '\0';
#if defined(__APPLE__)
    char version[64] = { 0 };
    size_t size = sizeof(version);
    if (sysctlbyname("kern.osproductversion", version, &size, NULL, 0) == 0 && version[0] != '\0') {
        snprintf(out, capacity, "ios %s", version);
        return;
    }
#endif
    snprintf(out, capacity, "unknown");
}

static void zg_device_model(char *out, size_t capacity) {
    if (!out || capacity == 0) return;
    out[0] = '\0';
#if defined(__APPLE__)
    char model[64] = { 0 };
    size_t size = sizeof(model);
    if (sysctlbyname("hw.machine", model, &size, NULL, 0) == 0 && model[0] != '\0') {
        zg_copy_bounded(out, capacity, model);
        return;
    }
#endif
    zg_copy_bounded(out, capacity, "unknown");
}

static void zg_app_version(char *out, size_t capacity) {
    if (!out || capacity == 0) return;
    out[0] = '\0';
#if defined(__APPLE__)
    CFBundleRef bundle = CFBundleGetMainBundle();
    if (!bundle) { zg_copy_bounded(out, capacity, "unknown"); return; }
    CFTypeRef value = CFBundleGetValueForInfoDictionaryKey(bundle, CFSTR("CFBundleShortVersionString"));
    if (value && CFGetTypeID(value) == CFStringGetTypeID()) {
        char buffer[64] = { 0 };
        if (CFStringGetCString((CFStringRef)value, buffer, sizeof(buffer), kCFStringEncodingUTF8)) {
            zg_copy_bounded(out, capacity, buffer);
            return;
        }
    }
#endif
    zg_copy_bounded(out, capacity, "unknown");
}

// MARK: - Body

static void zg_sanitize_watermark(char *out, size_t capacity) {
    size_t written = 0;
    for (size_t index = 0; gWatermark[index] && written + 1 < capacity; index++) {
        unsigned char value = (unsigned char)gWatermark[index];
        if ((value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z') ||
            (value >= '0' && value <= '9')) {
            out[written++] = (char)value;
        }
    }
    out[written] = '\0';
    if (written == 0) zg_copy_bounded(out, capacity, "unmarked");
}

static size_t zg_build_body(const ZGReport *report, const char *stamp,
                            char *out, size_t capacity) {
    char os[80], model[64], app[64], mark[64];
    zg_os_description(os, sizeof(os));
    zg_device_model(model, sizeof(model));
    zg_app_version(app, sizeof(app));
    zg_sanitize_watermark(mark, sizeof(mark));

    int written = snprintf(out, capacity,
        "{\"schema\":\"vlizer/3\",\"at\":\"%s\",\"reason\":\"%s\","
        "\"signals\":\"0x%08x\",\"bits\":%u,\"hostile\":%s,"
        "\"images\":%u,\"threads\":%u,\"ports\":%u,\"hooked\":%u,"
        "\"proxy\":%s,\"debugger\":%s,"
        "\"watermark\":\"%s\",\"seed\":\"%08x\",\"app\":\"%s\","
        "\"os\":\"%s\",\"model\":\"%s\",\"pid\":%d}",
        stamp,
        report->reason,
        (unsigned)report->signals,
        (unsigned)__builtin_popcount(report->signals),
        report->hostile ? "true" : "false",
        (unsigned)report->imageCount,
        (unsigned)report->threadCount,
        (unsigned)report->portCount,
        (unsigned)report->hookCount,
        report->proxy ? "true" : "false",
        report->debugger ? "true" : "false",
        mark,
        (unsigned)zg_guard_seed(),
        app, os, model, (int)getpid());

    if (written < 0) { out[0] = '\0'; return 0; }
    return (size_t)written < capacity ? (size_t)written : capacity - 1;
}

static void zg_seal(const char *body, size_t length, char out[65]) {
    char key[160];
    snprintf(key, sizeof(key), "%s|%s|%08x", gWatermark, gSalt, (unsigned)zg_guard_seed());
    uint8_t digest[32];
    zg_hmac_sha256(key, strlen(key), body, length, digest);
    zg_hex(digest, sizeof(digest), out, 65);
}

// MARK: - Trim

static int zg_name_compare(const void *left, const void *right) {
    return strcmp((const char *)left, (const char *)right);
}

static void zg_trim(const char *directory) {
    DIR *handle = opendir(directory);
    if (!handle) return;

    static char names[ZG_EVIDENCE_LIMIT * 2][ZG_NAME_CAPACITY];
    size_t count = 0;
    struct dirent *entry = NULL;

    while ((entry = readdir(handle)) != NULL) {
        size_t length = strlen(entry->d_name);
        if (length < 8 || length >= ZG_NAME_CAPACITY) continue;
        if (strcmp(entry->d_name + length - 7, ".vlizer") != 0) continue;
        if (count >= ZG_EVIDENCE_LIMIT * 2) break;
        zg_copy_bounded(names[count], ZG_NAME_CAPACITY, entry->d_name);
        count++;
    }
    closedir(handle);
    if (count <= ZG_EVIDENCE_LIMIT) return;

    // Names start with a UTC timestamp, so a plain string sort is a time sort.
    qsort(names, count, ZG_NAME_CAPACITY, zg_name_compare);
    size_t excess = count - ZG_EVIDENCE_LIMIT;
    for (size_t index = 0; index < excess; index++) {
        char path[768];
        snprintf(path, sizeof(path), "%s/%s", directory, names[index]);
        unlink(path);
    }
}

// MARK: - Write

static bool zg_write_file(const char *path, const char *bytes, size_t length) {
    FILE *handle = fopen(path, "wb");
    if (!handle) return false;
    size_t written = fwrite(bytes, 1, length, handle);
    fflush(handle);
    fclose(handle);
    return written == length;
}

void zg_evidence_force(void) {
    gLastWriteMs = 0;
}

void zg_evidence_write(const ZGReport *report) {
    if (!report) return;

    uint64_t now = zg_uptime_ms();
    // One write per probe burst. The watchdog runs on the order of ten seconds,
    // so this only collapses a launch probe and a foreground probe into one file.
    if (gLastWriteMs != 0 && now - gLastWriteMs < 1200) return;
    gLastWriteMs = now;

    // Keep the ISO form in the document, and a filesystem-safe copy for the
    // name: ':' is legal on APFS but confuses every tool that later reads these
    // files, and the name has to stay sortable.
    char stamp[32];
    char compact[32];
    zg_now_iso8601(stamp, sizeof(stamp));
    zg_copy_bounded(compact, sizeof(compact), stamp);
    for (size_t index = 0; compact[index]; index++) {
        if (compact[index] == ':' || compact[index] == '-') compact[index] = 'Z';
    }

    char body[1200];
    size_t bodyLength = zg_build_body(report, stamp, body, sizeof(body));
    if (bodyLength == 0) return;

    char seal[65];
    zg_seal(body, bodyLength, seal);

    // body ends with '}', the seal is inserted as the last member.
    char document[1400];
    int documentLength = snprintf(document, sizeof(document), "%.*s,\"seal\":\"%s\"}",
                                  (int)(bodyLength - 1), body, seal);
    if (documentLength <= 0 || (size_t)documentLength >= sizeof(document)) return;

    char mark[64];
    zg_sanitize_watermark(mark, sizeof(mark));
    unsigned sequence = ++gSequence;

    char dirs[ZG_MAX_EVIDENCE_DIRS][512];
    size_t dirCount = zg_evidence_dirs(dirs);

    for (size_t index = 0; index < dirCount; index++) {
        if (!zg_mkdir_p(dirs[index])) continue;

        char name[ZG_NAME_CAPACITY];
        snprintf(name, sizeof(name), "ZG-%s-%s-%03u.vlizer", compact, mark, sequence);

        char path[768];
        snprintf(path, sizeof(path), "%s/%s", dirs[index], name);
        if (!zg_write_file(path, document, (size_t)documentLength)) continue;

        zg_copy_bounded(gLastPath, sizeof(gLastPath), path);
        zg_trim(dirs[index]);
    }
}
