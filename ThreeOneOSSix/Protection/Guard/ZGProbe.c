// language: C, file: ZGProbe.c, target: iOS 16+, arm64
//
// Every probe in one translation unit, in C, so none of them can be neutralised
// by swizzling a Swift method or an Objective-C class. Each probe returns a bit
// and never blocks for longer than its own timeout.
#include "ZGInternal.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>
#include <dlfcn.h>

#if defined(__APPLE__)
#include <mach/mach.h>
#include <mach/exception_types.h>
#include <mach/thread_info.h>
#include <mach/thread_status.h>
#include <mach-o/dyld.h>
#include <CoreFoundation/CoreFoundation.h>
#include <CFNetwork/CFNetwork.h>
#endif

// MARK: - Debugger

ZGSignal zg_probe_debugger(void) {
#if defined(__APPLE__)
    // The classic P_TRACED check lives in <sys/proc.h> and `struct kinfo_proc`,
    // neither of which the iPhoneOS SDK exposes. A debugger has to install a
    // breakpoint exception port on the task it attaches to, so an owned port is
    // the same signal P_TRACED carries, obtained through headers that do exist
    // on both SDKs.
    exception_mask_t masks[EXC_TYPES_COUNT];
    mach_port_t ports[EXC_TYPES_COUNT];
    exception_behavior_t behaviors[EXC_TYPES_COUNT];
    thread_state_flavor_t flavors[EXC_TYPES_COUNT];
    mach_msg_type_number_t received = 0;

    memset(masks, 0, sizeof(masks));
    memset(ports, 0, sizeof(ports));
    memset(behaviors, 0, sizeof(behaviors));
    memset(flavors, 0, sizeof(flavors));

    kern_return_t result = task_get_exception_ports(mach_task_self(), EXC_MASK_BREAKPOINT,
                                                    masks, &received, ports,
                                                    behaviors, flavors);
    if (result != KERN_SUCCESS) return ZGSignalNone;

    bool attached = false;
    for (mach_msg_type_number_t index = 0; index < received; index++) {
        if (ports[index] != MACH_PORT_NULL) { attached = true; break; }
    }

    // Every returned port is a send right handed to us. The watchdog calls this
    // every few seconds, so a missing deallocate would leak a port name per tick.
    for (mach_msg_type_number_t index = 0; index < received; index++) {
        if (ports[index] != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ports[index]);
    }

    return attached ? ZGSignalDebugger : ZGSignalNone;
#else
    return ZGSignalNone;
#endif
}

// MARK: - Loaded images

#if defined(__APPLE__)
static bool zg_system_image(const char *path) {
    static const char *prefixes[] = {
        "/System/", "/usr/lib/", "/private/preboot/", "/Developer/", "/Library/",
    };
    for (size_t index = 0; index < sizeof(prefixes) / sizeof(prefixes[0]); index++) {
        if (strncmp(path, prefixes[index], strlen(prefixes[index])) == 0) return true;
    }
    return false;
}
#endif

ZGSignal zg_probe_frida_images(uint8_t *count) {
    if (count) *count = 0;
#if defined(__APPLE__)
    const char *markers[] = {
        zg_str(ZGStrFrida), zg_str(ZGStrGadget), zg_str(ZGStrLinjector),
        zg_str(ZGStrSubstrate), zg_str(ZGStrMobileSubstrate),
        zg_str(ZGStrTweakInject), zg_str(ZGStrVarPath),
        zg_str(ZGStrSubstitute), zg_str(ZGStrLibhooker), zg_str(ZGStrEllekit),
    };
    uint32_t total = _dyld_image_count();
    uint8_t hits = 0;
    for (uint32_t index = 0; index < total; index++) {
        const char *name = _dyld_get_image_name(index);
        if (!name || name[0] == '\0') continue;
        bool matched = false;
        for (size_t marker = 0; marker < sizeof(markers) / sizeof(markers[0]); marker++) {
            if (zg_contains_ci(name, markers[marker])) { matched = true; break; }
        }
        if (!matched) continue;
        // A rootless jailbreak puts its injection libraries under /usr/lib and
        // /var/jb, so the system-prefix filter cannot run before the marker
        // test: doing that in the other order is exactly how this probe used to
        // miss libhooker on a rootless device.
        if (zg_system_image(name) && !zg_contains_ci(name, zg_str(ZGStrVarPath))) continue;
        hits++;
    }
    if (count) *count = hits;
    return hits > 0 ? ZGSignalFridaImage : ZGSignalNone;
#else
    return ZGSignalNone;
#endif
}

// MARK: - Threads

ZGSignal zg_probe_frida_threads(uint8_t *count) {
    if (count) *count = 0;
#if defined(__APPLE__)
    const char *markers[] = {
        zg_str(ZGStrGumJS), zg_str(ZGStrGMain), zg_str(ZGStrGDbus),
        zg_str(ZGStrPoolSpawner), zg_str(ZGStrFrida),
    };

    thread_act_array_t threads = NULL;
    mach_msg_type_number_t total = 0;
    if (task_threads(mach_task_self(), &threads, &total) != KERN_SUCCESS || !threads) {
        return ZGSignalNone;
    }

    uint8_t hits = 0;
    for (mach_msg_type_number_t index = 0; index < total; index++) {
        thread_extended_info_data_t info;
        mach_msg_type_number_t infoCount = THREAD_EXTENDED_INFO_COUNT;
        if (thread_info(threads[index], THREAD_EXTENDED_INFO,
                        (thread_info_t)&info, &infoCount) != KERN_SUCCESS) {
            continue;
        }
        info.pth_name[sizeof(info.pth_name) - 1] = '\0';
        if (info.pth_name[0] == '\0') continue;
        for (size_t marker = 0; marker < sizeof(markers) / sizeof(markers[0]); marker++) {
            if (zg_contains_ci(info.pth_name, markers[marker])) { hits++; break; }
        }
    }

    vm_deallocate(mach_task_self(), (vm_address_t)threads,
                  (vm_size_t)(total * sizeof(thread_t)));
    if (count) *count = hits;
    return hits > 0 ? ZGSignalFridaThread : ZGSignalNone;
#else
    return ZGSignalNone;
#endif
}

// MARK: - Loopback ports

static bool zg_port_open(uint16_t port) {
    int descriptor = socket(AF_INET, SOCK_STREAM, 0);
    if (descriptor < 0) return false;

    int flags = fcntl(descriptor, F_GETFL, 0);
    if (flags >= 0) fcntl(descriptor, F_SETFL, flags | O_NONBLOCK);

    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    bool open = false;
    int result = connect(descriptor, (struct sockaddr *)&address, sizeof(address));
    if (result == 0) {
        open = true;
    } else if (errno == EINPROGRESS) {
        fd_set writable;
        FD_ZERO(&writable);
        FD_SET(descriptor, &writable);
        struct timeval timeout;
        timeout.tv_sec = 0;
        timeout.tv_usec = 40000;
        if (select(descriptor + 1, NULL, &writable, NULL, &timeout) > 0) {
            int error = 0;
            socklen_t length = sizeof(error);
            if (getsockopt(descriptor, SOL_SOCKET, SO_ERROR, &error, &length) == 0 && error == 0) {
                open = true;
            }
        }
    }

    close(descriptor);
    return open;
}

ZGSignal zg_probe_frida_ports(uint8_t *count) {
    if (count) *count = 0;
    // 27042 is the default control port and 27043 the default cluster port.
    // Both are closed on any device that is not running frida-server.
    static const uint16_t ports[] = { 27042, 27043 };
    uint8_t hits = 0;
    for (size_t index = 0; index < sizeof(ports) / sizeof(ports[0]); index++) {
        if (zg_port_open(ports[index])) hits++;
    }
    if (count) *count = hits;
    return hits > 0 ? ZGSignalFridaPort : ZGSignalNone;
}

// MARK: - Environment

ZGSignal zg_probe_frida_environment(void) {
    const char *keys[] = {
        zg_str(ZGStrFridaEnv), zg_str(ZGStrFridaServerEnv), zg_str(ZGStrDyldInsert),
    };
    for (size_t index = 0; index < sizeof(keys) / sizeof(keys[0]); index++) {
        if (keys[index][0] == '\0') continue;
        const char *value = getenv(keys[index]);
        if (value && zg_contains_ci(value, zg_str(ZGStrFrida))) return ZGSignalFridaEnvironment;
    }
    return ZGSignalNone;
}

// MARK: - Symbols

ZGSignal zg_probe_frida_symbol(void) {
    const char *symbol = zg_str(ZGStrFridaSymbol);
    if (symbol[0] == '\0') return ZGSignalNone;
    return dlsym(RTLD_DEFAULT, symbol) != NULL ? ZGSignalFridaSymbol : ZGSignalNone;
}

// MARK: - Proxy

#if defined(__APPLE__)
static CFStringRef zg_cfstring(ZGStringID id) {
    const char *text = zg_str(id);
    if (text[0] == '\0') return NULL;
    return CFStringCreateWithCString(kCFAllocatorDefault, text, kCFStringEncodingUTF8);
}

typedef struct {
    CFStringRef http;
    CFStringRef https;
    bool *found;
} zg_scoped_context;

static void zg_scoped_visit(const void *key, const void *value, void *context) {
    (void)key;
    zg_scoped_context *state = (zg_scoped_context *)context;
    if (*state->found) return;
    if (!value || CFGetTypeID(value) != CFDictionaryGetTypeID()) return;
    CFDictionaryRef entry = (CFDictionaryRef)value;
    if ((state->http && CFDictionaryContainsKey(entry, state->http)) ||
        (state->https && CFDictionaryContainsKey(entry, state->https))) {
        *state->found = true;
    }
}
#endif

ZGSignal zg_probe_proxy(void) {
#if defined(__APPLE__)
    bool active = false;
    CFStringRef http = zg_cfstring(ZGStrHttpProxy);
    CFStringRef https = zg_cfstring(ZGStrHttpsProxy);
    CFStringRef scopedKey = zg_cfstring(ZGStrScoped);

    CFDictionaryRef settings = CFNetworkCopySystemProxySettings();
    if (settings) {
        if ((http && CFDictionaryContainsKey(settings, http)) ||
            (https && CFDictionaryContainsKey(settings, https))) {
            active = true;
        }
        if (!active && scopedKey) {
            CFTypeRef scoped = CFDictionaryGetValue(settings, scopedKey);
            if (scoped && CFGetTypeID(scoped) == CFDictionaryGetTypeID()) {
                zg_scoped_context state = { http, https, &active };
                CFDictionaryApplyFunction((CFDictionaryRef)scoped, zg_scoped_visit, &state);
            }
        }
        CFRelease(settings);
    }
    if (http) CFRelease(http);
    if (https) CFRelease(https);
    if (scopedKey) CFRelease(scopedKey);
    if (active) return ZGSignalProxy;
#endif
    // Environment proxies matter for the processes Frida spawns, and for any
    // build started from a terminal on a jailbroken device.
    const char *keys[] = { "http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY" };
    for (size_t index = 0; index < sizeof(keys) / sizeof(keys[0]); index++) {
        const char *value = getenv(keys[index]);
        if (value && value[0] != '\0') return ZGSignalProxy;
    }
    return ZGSignalNone;
}

// MARK: - DYLD injection

ZGSignal zg_probe_environment_injection(void) {
    const char *keys[] = {
        zg_str(ZGStrDyldInsert), zg_str(ZGStrDyldLibrary), zg_str(ZGStrDyldFramework),
    };
    for (size_t index = 0; index < sizeof(keys) / sizeof(keys[0]); index++) {
        if (keys[index][0] == '\0') continue;
        const char *value = getenv(keys[index]);
        if (value && value[0] != '\0') return ZGSignalEnvInjection;
    }
    return ZGSignalNone;
}
