// language: Objective-C, file: AuroraProtection.m, target: iOS 16+, arm64
// All probes are observation-only. Severity is computed by Swift; this file
// only answers "what is true right now".
#import "AuroraProtection.h"
#import "ProtectionConfig.h"
#import "Guard/ZGGuard.h"

#import <CommonCrypto/CommonDigest.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <sys/sysctl.h>
#include <sys/stat.h>
#include <mach/mach.h>
#include <mach/exception_types.h>
#include <mach/thread_status.h>
// P_TRACED and struct kinfo_proc come from <sys/proc.h>, which is a macOS
// header. Include it when the SDK ships it and fall back to the breakpoint
// exception port check below when it does not.
#if __has_include(<sys/proc.h>)
#include <sys/proc.h>
#define AURORA_HAS_KINFO_PROC 1
#endif
#include <stdarg.h>
#include <string.h>
#include <unistd.h>
#import <Security/Security.h>
#if __has_include(<Security/SecCode.h>)
#import <Security/SecCode.h>
#endif
#if __has_include(<Security/SecTask.h>)
#import <Security/SecTask.h>
#endif

static uint32_t g_threats = AuroraThreatNone;
static dispatch_once_t g_started;

static NSString *const kInfoWatermark = @"AuroraWatermark";
static NSString *const kInfoTextDigest = @"AuroraTextSHA256";
static NSString *const kManifestName = @"asset-manifest.json";

#pragma mark - Mach-O

static NSString *hex_digest(const void *bytes, size_t length) {
    if (!bytes || length == 0) return nil;
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(bytes, (CC_LONG)length, digest);
    NSMutableString *out = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) [out appendFormat:@"%02x", digest[i]];
    return out;
}

/// Walks the load commands of the main image and finds the section by name.
/// Returns the section's file range, which does not move when load commands are
/// added by install_name_tool or codesign.
static BOOL find_section(const char *segment, const char *section,
                         const uint8_t **base, size_t *length) {
    const struct mach_header_64 *header =
        (const struct mach_header_64 *)_dyld_get_image_header(0);
    if (!header || header->magic != MH_MAGIC_64) return NO;

    const uint8_t *cursor = (const uint8_t *)(header + 1);
    uint32_t remaining = header->sizeofcmds;
    for (uint32_t i = 0; i < header->ncmds && remaining >= sizeof(struct load_command); i++) {
        const struct load_command *cmd = (const struct load_command *)cursor;
        if (cmd->cmdsize < sizeof(struct load_command) || cmd->cmdsize > remaining) return NO;
        if (cmd->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)cmd;
            if (strncmp(seg->segname, segment, sizeof(seg->segname)) == 0) {
                const struct section_64 *sect = (const struct section_64 *)(seg + 1);
                for (uint32_t s = 0; s < seg->nsects; s++, sect++) {
                    if (strncmp(sect->sectname, section, sizeof(sect->sectname)) == 0) {
                        if (sect->size == 0 || sect->offset == 0) return NO;
                        *base = (const uint8_t *)header + sect->offset;
                        *length = (size_t)sect->size;
                        return YES;
                    }
                }
            }
        }
        cursor += cmd->cmdsize;
        remaining -= cmd->cmdsize;
    }
    return NO;
}

NSString *aurora_protection_text_digest(void) {
    const uint8_t *base = NULL;
    size_t length = 0;
    if (!find_section("__TEXT", "__text", &base, &length)) return nil;
    return hex_digest(base, length);
}

#pragma mark - Bundle values

static id bundle_value(NSString *key) {
    return [[NSBundle mainBundle] objectForInfoDictionaryKey:key];
}

NSString *aurora_protection_watermark(void) {
    id value = bundle_value(kInfoWatermark);
    if ([value isKindOfClass:NSString.class] && [value length] > 0) return value;
    return [NSString stringWithUTF8String:AURORA_WATERMARK];
}

NSString *aurora_protection_manifest_digest(void) {
    NSURL *url = [[NSBundle mainBundle] URLForResource:kManifestName withExtension:nil];
    if (!url) url = [[[NSBundle mainBundle] resourceURL] URLByAppendingPathComponent:kManifestName];
    NSData *data = [NSData dataWithContentsOfURL:url options:NSDataReadingMappedIfSafe error:NULL];
    if (data.length == 0) return nil;
    return hex_digest(data.bytes, data.length);
}

/// Per-build salt written into Info.plist by scripts/harden_ipa.sh. Falls back to
/// the compile-time default so an unpackaged build still runs.
NSString *aurora_protection_build_salt(void) {
    id value = bundle_value(@"AuroraBuildSalt");
    if ([value isKindOfClass:NSString.class] && [value length] > 0) return value;
    return [NSString stringWithUTF8String:AURORA_BUILD_SALT];
}

NSString *aurora_protection_build_digest(void) {
    NSString *material = [NSString stringWithFormat:@"%@|%@|%@",
        [[NSBundle mainBundle] bundleIdentifier] ?: @"",
        [NSString stringWithUTF8String:AURORA_BUILD_SALT],
        aurora_protection_text_digest() ?: @""];
    return hex_digest(material.UTF8String, material.length);
}

#pragma mark - Debugger

BOOL aurora_protection_is_debugged(void) {
#if defined(AURORA_HAS_KINFO_PROC)
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid() };
    struct kinfo_proc info;
    memset(&info, 0, sizeof(info));
    size_t size = sizeof(info);
    if (sysctl(mib, 4, &info, &size, NULL, 0) != 0) return NO;
    return (info.kp_proc.p_flag & P_TRACED) != 0;
#else
    exception_mask_t masks[EXC_TYPES_COUNT];
    mach_port_t ports[EXC_TYPES_COUNT];
    exception_behavior_t behaviors[EXC_TYPES_COUNT];
    thread_state_flavor_t flavors[EXC_TYPES_COUNT];
    mach_msg_type_number_t received = 0;
    memset(masks, 0, sizeof(masks));
    memset(ports, 0, sizeof(ports));
    memset(behaviors, 0, sizeof(behaviors));
    memset(flavors, 0, sizeof(flavors));
    if (task_get_exception_ports(mach_task_self(), EXC_MASK_BREAKPOINT, masks, &received,
                                 ports, behaviors, flavors) != KERN_SUCCESS) return NO;
    BOOL attached = NO;
    for (mach_msg_type_number_t index = 0; index < received; index++) {
        if (ports[index] != MACH_PORT_NULL) attached = YES;
        if (ports[index] != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), ports[index]);
    }
    return attached;
#endif
}

#pragma mark - Entitlement

static BOOL has_debug_entitlement(void) {
#if __has_include(<Security/SecTask.h>)
    SecTaskRef task = SecTaskCreateFromSelf(kCFAllocatorDefault);
    if (!task) return NO;
    CFTypeRef value = SecTaskCopyValueForEntitlement(task, CFSTR("get-task-allow"), NULL);
    CFRelease(task);
    BOOL enabled = NO;
    if (value) {
        enabled = CFGetTypeID(value) == CFBooleanGetTypeID() && CFBooleanGetValue(value);
        CFRelease(value);
    }
    return enabled;
#else
    return NO;
#endif
}

#pragma mark - Signer

/// Lowercase hex SHA-256 of the leaf signing certificate. Nil when the process
/// is unsigned or the Security API is unavailable.
static NSString *signing_certificate_digest(void) {
#if __has_include(<Security/SecCode.h>)
    SecCodeRef code = NULL;
    if (SecCodeCopySelf(kSecCSDefaultFlags, &code) != errSecSuccess || !code) return nil;
    CFDictionaryRef info = NULL;
    OSStatus status = SecCodeCopySigningInformation(code, kSecCSSigningInformation, &info);
    CFRelease(code);
    if (status != errSecSuccess || !info) return nil;
    CFArrayRef certs = CFDictionaryGetValue(info, kSecCodeInfoCertificates);
    NSString *result = nil;
    if (certs && CFArrayGetCount(certs) > 0) {
        SecCertificateRef leaf = (SecCertificateRef)CFArrayGetValueAtIndex(certs, 0);
        CFDataRef der = SecCertificateCopyData(leaf);
        if (der) {
            result = hex_digest(CFDataGetBytePtr(der), CFDataGetLength(der));
            CFRelease(der);
        }
    }
    CFRelease(info);
    return result;
#else
    return nil;
#endif
}

static NSString *signing_team_id(void) {
#if __has_include(<Security/SecCode.h>)
    SecCodeRef code = NULL;
    if (SecCodeCopySelf(kSecCSDefaultFlags, &code) != errSecSuccess || !code) return nil;
    CFDictionaryRef info = NULL;
    OSStatus status = SecCodeCopySigningInformation(code, kSecCSSigningInformation, &info);
    CFRelease(code);
    if (status != errSecSuccess || !info) return nil;
    CFStringRef team = CFDictionaryGetValue(info, kSecCodeInfoTeamIdentifier);
    NSString *result = team ? [(__bridge NSString *)team copy] : nil;
    CFRelease(info);
    return result;
#else
    return nil;
#endif
}

static BOOL digest_list_contains(NSString *digest, const char *csv) {
    if (digest.length == 0 || !csv || csv[0] == '\0') return NO;
    NSString *list = [NSString stringWithUTF8String:csv];
    for (NSString *entry in [list componentsSeparatedByString:@","]) {
        if ([[entry stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet]
                caseInsensitiveCompare:digest] == NSOrderedSame) return YES;
    }
    return NO;
}

#pragma mark - Images

static BOOL is_system_prefix(NSString *path) {
    static NSArray<NSString *> *prefixes;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        prefixes = @[@"/System/", @"/usr/lib/", @"/private/preboot/", @"/Developer/"];
    });
    for (NSString *prefix in prefixes) if ([path hasPrefix:prefix]) return YES;
    NSString *bundle = [[NSBundle mainBundle] bundlePath];
    return bundle.length > 0 && [path hasPrefix:bundle];
}

NSArray<NSString *> *aurora_protection_injected_images(void) {
    static NSArray<NSString *> *markers;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        markers = @[@"Substrate", @"libsubstitute", @"Substitute", @"libhooker",
                    @"ElleKit", @"Frida", @"frida", @"Cycript", @"cycript",
                    @"TweakInject", @"CydiaSubstrate"];
    });
    NSMutableArray<NSString *> *found = [NSMutableArray array];
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name) continue;
        NSString *path = [NSString stringWithUTF8String:name];
        if (path.length == 0 || is_system_prefix(path)) continue;
        for (NSString *marker in markers) {
            if ([path rangeOfString:marker options:NSCaseInsensitiveSearch].location != NSNotFound) {
                [found addObject:path];
                break;
            }
        }
    }
    return found;
}

#pragma mark - Restrict segment

/// `-sectcreate __RESTRICT __restrict` stops DYLD_INSERT_LIBRARIES from taking
/// effect. Its absence is not fatal; it is a cheap signal that a build skipped
/// post-processing.
static BOOL has_restrict_section(void) {
    const uint8_t *base = NULL;
    size_t length = 0;
    return find_section("__RESTRICT", "__restrict", &base, &length);
}

#pragma mark - Signature and images

BOOL aurora_protection_signature_valid(void) {
#if __has_include(<Security/SecCode.h>)
    SecCodeRef code = NULL;
    if (SecCodeCopySelf(kSecCSDefaultFlags, &code) != errSecSuccess || !code) return NO;
    OSStatus status = SecCodeCheckValidity(code, kSecCSStrictValidate, NULL);
    CFRelease(code);
    return status == errSecSuccess;
#else
    return NO;
#endif
}

NSArray<NSDictionary<NSString *, NSString *> *> *aurora_protection_bundle_images(void) {
    NSString *bundle = [[NSBundle mainBundle] bundlePath];
    NSMutableArray *found = [NSMutableArray array];
    if (bundle.length == 0) return found;
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name) continue;
        NSString *path = [NSString stringWithUTF8String:name];
        if (![path hasPrefix:bundle]) continue;
        if (![path containsString:@".framework/"] && ![path hasSuffix:@".dylib"]) continue;
        NSData *data = [NSData dataWithContentsOfFile:path options:NSDataReadingMappedIfSafe error:NULL];
        if (data.length == 0) continue;
        NSString *digest = hex_digest(data.bytes, data.length);
        if (digest) [found addObject:@{@"path": path, @"sha256": digest}];
    }
    return found;
}

#pragma mark - Guard core

/// Translates the C guard's signal mask into this file's threat bits. The C
/// layer owns the probes; this only renames them, so there is exactly one place
/// where a signal becomes a severity.
static uint32_t aurora_guard_mask(void) {
    ZGSignal signals = zg_guard_signals();
    uint32_t mask = AuroraThreatNone;

    ZGSignal frida = ZGSignalFridaImage | ZGSignalFridaThread | ZGSignalFridaPort |
                     ZGSignalFridaEnvironment | ZGSignalFridaSymbol;
    if (signals & frida) mask |= AuroraThreatFrida;
    if (signals & ZGSignalInlineHook) mask |= AuroraThreatHook;
    if (signals & ZGSignalProxy) mask |= AuroraThreatProxy;
    if (signals & ZGSignalEnvInjection) mask |= AuroraThreatEnvInjection;
    if (signals & ZGSignalTextModified) mask |= AuroraThreatTextDigest;
    if (signals & ZGSignalRWXRegion) mask |= AuroraThreatRWXMemory;
    if (signals & ZGSignalSelfImage) mask |= AuroraThreatSelfImage;
    if (zg_guard_hostile()) mask |= AuroraThreatHostile;
    return mask;
}

/// Bits this file does not probe itself; recomputed wholesale on every recheck.
static const uint32_t AuroraGuardBits =
    AuroraThreatFrida | AuroraThreatHook | AuroraThreatProxy |
    AuroraThreatEnvInjection | AuroraThreatHostile |
    AuroraThreatTextDigest | AuroraThreatRWXMemory | AuroraThreatSelfImage;

#pragma mark - Entry points

static uint32_t run_static_probes(void) {
    uint32_t mask = AuroraThreatNone;

    if (aurora_protection_is_debugged()) mask |= AuroraThreatDebugger;
    if (has_debug_entitlement()) mask |= AuroraThreatDebugEntitlement;

    NSFileManager *fm = NSFileManager.defaultManager;
    for (NSString *path in @[@"/var/jb", @"/Applications/Cydia.app",
                             @"/usr/sbin/sshd", @"/private/var/lib/dpkg",
                             @"/usr/lib/libsubstrate.dylib",
                             @"/usr/lib/libsubstitute.dylib"]) {
        if ([fm fileExistsAtPath:path]) { mask |= AuroraThreatJailbreak; break; }
    }

    if (aurora_protection_injected_images().count > 0) mask |= AuroraThreatInjectedImage;
    if (!has_restrict_section()) mask |= AuroraThreatRestrictMissing;

    NSString *expected = bundle_value(kInfoTextDigest);
    NSString *actual = aurora_protection_text_digest();
    if ([expected isKindOfClass:NSString.class] && expected.length > 0 && actual.length > 0
        && ![expected.lowercaseString isEqualToString:actual]) {
        mask |= AuroraThreatTextModified;
    }

    NSString *cert = signing_certificate_digest();
    NSString *team = signing_team_id();
    if (AURORA_TEAM_ID[0] != '\0' && team.length > 0
        && ![team isEqualToString:[NSString stringWithUTF8String:AURORA_TEAM_ID]]) {
        mask |= AuroraThreatForeignSigner;
    }
    if (cert && !digest_list_contains(cert, AURORA_CERT_SHA256)) {
        mask |= AuroraThreatForeignSigner;
    }
    if (aurora_protection_bundle_images().count > 0
        && !aurora_protection_signature_valid()) {
        mask |= AuroraThreatSignatureInvalid;
    }

    mask |= aurora_guard_mask();
    return mask;
}

uint32_t aurora_protection_start(void) {
    dispatch_once(&g_started, ^{
        // Arm the guard first: it snapshots the code of every probe before any
        // third-party image has had a chance to run, and it starts the watchdog.
        // Passing the packaged values in keeps the evidence file attributable to
        // one build even after the app has been re-signed.
        zg_guard_install(aurora_protection_watermark().UTF8String,
                         aurora_protection_build_salt().UTF8String);
        g_threats = run_static_probes();
        // One opaque character. The old format spelled out the mask, the hostile
        // flag and the evidence path, which is a debugging map for the attacker
        // and is visible in the app's own log screen.
        aurora_protection_log(@"%c", g_threats == 0 ? '.' : '!');
    });
    return g_threats;
}

uint32_t aurora_protection_recheck(void) {
    // Thread names and prologue checks only: this runs on the main thread when
    // the app returns to the foreground, and a socket probe there would be felt.
    zg_guard_quick_probe();

    uint32_t mask = g_threats & ~AuroraGuardBits;
    if (aurora_protection_is_debugged()) mask |= AuroraThreatDebugger;
    else mask &= ~AuroraThreatDebugger;
    if (aurora_protection_injected_images().count > 0) mask |= AuroraThreatInjectedImage;
    else mask &= ~AuroraThreatInjectedImage;
    mask |= aurora_guard_mask();
    g_threats = mask;
    return mask;
}

uint32_t aurora_protection_threats(void) { return g_threats; }

BOOL aurora_protection_has(AuroraThreat bit) { return (g_threats & bit) != 0; }

void aurora_protection_log(NSString *format, ...) {
    va_list args;
    va_start(args, format);
    NSString *message = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    NSLog(@"%@", message);
}
