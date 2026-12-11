// language: C, file: ZGGuard.c, target: iOS 16+, arm64
//
// Orchestration: install, probe, snapshot, watchdog. Nothing here interprets the
// signals — that is the Swift verdict's job, which keeps the policy in one place
// and this file honest about being observation only.
//
// Two design rules, both of which exist because the alternative breaks a
// legitimate build:
//   1. No probe terminates the process. A wrong answer costs a score.
//   2. Only a combination of signals escalates. One bit is a developer's Mac,
//      two bits at once is someone working on the binary.
#include "ZGInternal.h"
#include "ZGLicense.h"

#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#if defined(__APPLE__)
#include <sys/types.h>

// The iPhoneOS SDK does not ship <sys/ptrace.h>; that header exists in the
// macOS SDK only. Both the function and its request constant are still present
// at runtime on iOS, so they are declared here instead of included. The guard
// keeps this a no-op on a macOS SDK where the real header would be available.
#ifndef PT_DENY_ATTACH
#define PT_DENY_ATTACH 31
#endif
extern int ptrace(int request, pid_t pid, caddr_t addr, int data);
#endif

// MARK: - State

static pthread_mutex_t gLock = PTHREAD_MUTEX_INITIALIZER;
static ZGSignal gSignals = ZGSignalNone;
static uint32_t gSeed = 0;
static bool gInstalled = false;
static bool gStop = false;
static bool gWatchdogRunning = false;
static pthread_t gWatchdog;
static char gWatermark[64] = "unwatermarked";
static char gSalt[64] = "0";

// MARK: - Guarded functions
//
// The first instructions of every one of these are captured once at install and
// compared on every probe. Frida's Interceptor, Substrate's MSHookFunction and
// Frida's inline hook all rewrite a function prologue with a branch, so a
// prologue that no longer matches its own snapshot is the cheapest reliable
// inline-hook signal there is. Sixteen bytes covers an arm64 branch plus the
// trampoline slot; the range is inside __TEXT, which is always mapped.

#define ZG_SNAPSHOT_BYTES 16

typedef struct {
    const uint8_t *code;
    bool captured;
    uint8_t snapshot[ZG_SNAPSHOT_BYTES];
} zg_guarded_function;

// No names in this table: the previous version spelled out which probe each
// snapshot belonged to, which is a labelled index for whoever opens the binary.
static zg_guarded_function gGuarded[] = {
    { NULL, false, { 0 } },
    { NULL, false, { 0 } },
    { NULL, false, { 0 } },
    { NULL, false, { 0 } },
    { NULL, false, { 0 } },
    { NULL, false, { 0 } },
    { NULL, false, { 0 } },
    { NULL, false, { 0 } },
    { NULL, false, { 0 } },
    { NULL, false, { 0 } },
};

static const uint8_t *zg_code_pointer(void (*function)(void)) {
    const void *address = NULL;
    // memcpy instead of a cast: converting a function pointer to an object
    // pointer is not something the C standard promises, and Apple clang is
    // entitled to warn about it under -pedantic.
    memcpy(&address, &function, sizeof(address));
    return (const uint8_t *)address;
}

static void zg_bind_guarded(void) {
    gGuarded[0].code = zg_code_pointer((void (*)(void))zg_probe_frida_images);
    gGuarded[1].code = zg_code_pointer((void (*)(void))zg_probe_frida_threads);
    gGuarded[2].code = zg_code_pointer((void (*)(void))zg_probe_frida_ports);
    gGuarded[3].code = zg_code_pointer((void (*)(void))zg_probe_debugger);
    gGuarded[4].code = zg_code_pointer((void (*)(void))zg_probe_frida_symbol);
    gGuarded[5].code = zg_code_pointer((void (*)(void))zg_probe_proxy);
    gGuarded[6].code = zg_code_pointer((void (*)(void))zg_hook_check);
    gGuarded[7].code = zg_code_pointer((void (*)(void))zg_evidence_write);
    gGuarded[8].code = zg_code_pointer((void (*)(void))zg_probe_self_image);
    gGuarded[9].code = zg_code_pointer((void (*)(void))zg_probe_rwx);
}

void zg_hook_snapshot(void) {
    zg_bind_guarded();
    for (size_t index = 0; index < sizeof(gGuarded) / sizeof(gGuarded[0]); index++) {
        if (!gGuarded[index].code) continue;
        memcpy(gGuarded[index].snapshot, gGuarded[index].code, ZG_SNAPSHOT_BYTES);
        gGuarded[index].captured = true;
    }
}

ZGSignal zg_hook_check(uint8_t *modifiedCount) {
    if (modifiedCount) *modifiedCount = 0;
    uint8_t modified = 0;
    for (size_t index = 0; index < sizeof(gGuarded) / sizeof(gGuarded[0]); index++) {
        zg_guarded_function *entry = &gGuarded[index];
        if (!entry->captured || !entry->code) continue;
        if (memcmp(entry->snapshot, entry->code, ZG_SNAPSHOT_BYTES) != 0) modified++;
    }
    if (modifiedCount) *modifiedCount = modified;
    return modified > 0 ? ZGSignalInlineHook : ZGSignalNone;
}

// MARK: - Report

void zg_report_build(ZGReport *report, ZGSignal signals, const char *reason,
                     uint8_t images, uint8_t threads, uint8_t ports,
                     uint8_t hooks) {
    if (!report) return;
    memset(report, 0, sizeof(*report));
    report->signals = signals;
    report->imageCount = images;
    report->threadCount = threads;
    report->portCount = ports;
    report->hookCount = hooks;
    report->proxy = (signals & ZGSignalProxy) != 0;
    report->debugger = (signals & ZGSignalDebugger) != 0;
    report->hostile = __builtin_popcount(signals & ZG_INSTRUMENTATION_BITS) >= 2;
    snprintf(report->reason, sizeof(report->reason), "%s", reason ? reason : "probe");
}

// MARK: - Probes

ZGSignal zg_guard_probe(void) {
    uint8_t images = 0, threads = 0, ports = 0, hooks = 0, rwx = 0, selfImage = 0;
    ZGSignal signals = ZGSignalNone;

    pthread_mutex_lock(&gLock);
    signals |= zg_probe_debugger();
    signals |= zg_probe_frida_images(&images);
    signals |= zg_probe_frida_threads(&threads);
    signals |= zg_probe_frida_ports(&ports);
    signals |= zg_probe_frida_environment();
    signals |= zg_probe_frida_symbol();
    signals |= zg_probe_proxy();
    signals |= zg_probe_environment_injection();
    signals |= zg_probe_self_image(&selfImage);
    signals |= zg_probe_rwx(&rwx);
    signals |= zg_hook_check(&hooks);
    if (zg_text_state() == 0) signals |= ZGSignalTextModified;
    // Accumulate, never replace. A Frida hit seen by one watchdog tick must not
    // be cleared by the next cheap foreground probe: that reset was why a live
    // attachment could look clean a second later.
    ZGSignal fresh = signals;
    gSignals |= signals;
    signals = gSignals;

    ZGReport report;
    zg_report_build(&report, fresh, "probe", images, threads, ports, hooks);
    report.rwxCount = rwx;
    pthread_mutex_unlock(&gLock);

    // Evidence describes what this run saw, not the accumulated state: writing
    // on every sticky bit would turn the gate's poll into a file churn.
    if (fresh != ZGSignalNone) zg_evidence_write(&report);
    return signals;
}

ZGSignal zg_guard_quick_probe(void) {
    uint8_t threads = 0, hooks = 0, selfImage = 0;
    ZGSignal signals = ZGSignalNone;

    pthread_mutex_lock(&gLock);
    signals |= zg_probe_debugger();
    signals |= zg_probe_frida_threads(&threads);
    signals |= zg_probe_self_image(&selfImage);
    // getenv and dlsym cost nothing and catch the two cheapest injection
    // vectors; leaving them out of the probe the gate runs meant the gate could
    // not see a Frida environment at all.
    signals |= zg_probe_frida_environment();
    signals |= zg_probe_frida_symbol();
    signals |= zg_hook_check(&hooks);
    ZGSignal fresh = signals;
    gSignals |= signals;
    signals = gSignals;

    ZGReport report;
    zg_report_build(&report, fresh, "foreground", 0, threads, 0, hooks);
    pthread_mutex_unlock(&gLock);

    if (fresh != ZGSignalNone) zg_evidence_write(&report);
    return signals;
}

ZGSignal zg_guard_signals(void) {
    pthread_mutex_lock(&gLock);
    ZGSignal signals = gSignals;
    pthread_mutex_unlock(&gLock);
    return signals;
}

bool zg_guard_hostile(void) {
    ZGSignal signals = zg_guard_signals();
    return __builtin_popcount(signals & ZG_INSTRUMENTATION_BITS) >= 2;
}

bool zg_guard_frida_seen(void) {
    ZGSignal signals = zg_guard_signals();
    ZGSignal frida = ZGSignalFridaImage | ZGSignalFridaThread | ZGSignalFridaPort |
                     ZGSignalFridaEnvironment | ZGSignalFridaSymbol;
    return (signals & frida) != 0;
}

uint32_t zg_guard_seed(void) { return gSeed; }

void zg_guard_note_evidence(const char *reason) {
    ZGReport report;
    pthread_mutex_lock(&gLock);
    zg_report_build(&report, gSignals, reason, 0, 0, 0, 0);
    pthread_mutex_unlock(&gLock);
    zg_evidence_force();
    zg_evidence_write(&report);
}

// MARK: - Watchdog
//
// A pthread, not a dispatch timer: this has to keep running when the main queue
// is blocked, and a frida script that stops the main run loop must not also stop
// the probe. The interval is seed-derived so two builds do not tick in step.

static void *zg_watchdog_main(void *context) {
    (void)context;
    while (!gStop) {
        uint32_t interval = 6u + (zg_guard_seed() % 9u);
        for (uint32_t second = 0; second < interval && !gStop; second++) {
            sleep(1);
        }
        if (gStop) break;
        zg_guard_probe();
    }
    return NULL;
}

static void zg_watchdog_start(void) {
    if (gWatchdogRunning) return;
    gStop = false;
    if (pthread_create(&gWatchdog, NULL, zg_watchdog_main, NULL) != 0) return;
    gWatchdogRunning = true;
}

void zg_guard_stop(void) {
    gStop = true;
    if (gWatchdogRunning) {
        pthread_join(gWatchdog, NULL);
        gWatchdogRunning = false;
    }
}

// MARK: - Install

static void zg_apply_watermark(const char *watermark, const char *buildSalt) {
    if (watermark && watermark[0] != '\0') {
        size_t length = strnlen(watermark, sizeof(gWatermark) - 1);
        memcpy(gWatermark, watermark, length);
        gWatermark[length] = '\0';
    }
    if (buildSalt && buildSalt[0] != '\0') {
        size_t length = strnlen(buildSalt, sizeof(gSalt) - 1);
        memcpy(gSalt, buildSalt, length);
        gSalt[length] = '\0';
    }
    zg_evidence_configure(gWatermark, gSalt);
}

static void zg_derive_seed(void) {
    char material[160];
    snprintf(material, sizeof(material), "%s|%s|%d", gWatermark, gSalt, (int)getpid());
    gSeed = zg_fnv1a(material, strlen(material), 2166136261u);
    if (gSeed == 0) gSeed = 0x2f6e2b1u;
}

ZGSignal zg_guard_install(const char *watermark, const char *buildSalt) {
    pthread_mutex_lock(&gLock);
    bool alreadyInstalled = gInstalled;
    if (!alreadyInstalled) {
        gInstalled = true;
        zg_apply_watermark(watermark, buildSalt);
        zg_derive_seed();
        // Snapshot before anything else can run: a hook installed after this
        // point is visible, a hook installed before it is not, and the other
        // probes cover that case.
        zg_hook_snapshot();
    }
    pthread_mutex_unlock(&gLock);

    if (alreadyInstalled) return zg_guard_signals();

#if defined(__APPLE__) && !defined(ZG_GUARD_ALLOW_DEBUGGER)
    // Denies a future attach outright. Xcode debugging needs this off, so the
    // build script sets ZG_GUARD_ALLOW_DEBUGGER for Debug configurations only.
    ptrace(PT_DENY_ATTACH, 0, NULL, 0);
#endif

    ZGSignal signals = zg_guard_probe();
    zg_watchdog_start();

    // Load the entitlement program now, on the install path, and not lazily on
    // the first licence call. Two reasons: the interpreter, the Ed25519 code and
    // the asset become reachable code in the shipped binary instead of being
    // dead-stripped the moment nothing references them, and a missing or
    // mis-sealed Aurora.zvm is discovered at launch rather than at the first
    // premium action. A failed load leaves the VM unloaded; the licence layer
    // turns that into a refusal, it never crashes.
    zg_license_install();

    return signals;
}

const char *zg_guard_last_evidence(void) { return zg_evidence_last_path(); }
