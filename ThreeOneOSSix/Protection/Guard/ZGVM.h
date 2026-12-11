// language: C, file: ZGVM.h, target: iOS 16+, arm64
//
// The virtual machine that carries the entitlement policy.
//
// Why the policy is bytecode and not C: `if (claims.tier == "pro")` in C is one
// comparison a disassembler hands back on a single screen, and patching it is a
// two-byte edit. The same decision compiled to this VM is a stream of opcodes
// whose byte values are a per-build permutation and whose payload is XOR-sealed
// with a per-build keystream, so the branch an attacker wants to flip does not
// look like a branch until the ISA for *that* release has been rebuilt by hand.
//
// The division of labour matters:
//
//   ZGCrypto.c   SHA-512 + Ed25519 verification (the hard part, in C)
//   ZGLicense.c  JWS parse, claim extraction, host functions
//   ZGVM.c       executes the policy: binding checks, clock skew, expiry,
//                grace window, tier requirements
//
// So the crypto is real and testable, while the *order and the thresholds* —
// the part that says which mismatch is fatal and how long a grace window runs —
// live in the sealed program.
#ifndef ZG_VM_H
#define ZG_VM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/// Host function ABI: receives the register file, returns the value placed in r0.
typedef uint64_t (*ZGVMHostFn)(uint64_t *regs);

/// Loads and unseals a program image produced by tools/zaka-vm/pack.py.
/// The image is authenticated against the per-build key before a single
/// instruction runs, so a truncated or patched asset is refused up front.
bool zg_vm_load(const uint8_t *container, size_t length);

#if defined(__APPLE__)
/// Loads `<basename>.zvm` from the main bundle. Returns false when the asset is
/// missing, which the licence layer reports as a refusal rather than a crash.
bool zg_vm_load_bundle(const char *basename);
#endif

void zg_vm_unload(void);
bool zg_vm_ready(void);

/// Entry index recorded in the image by the assembler.
uint32_t zg_vm_entry(void);
size_t zg_vm_insn_count(void);

/// Registers the host function table. `hosts` must outlive the program; the
/// table in ZGLicense.c is static, so this is satisfied there.
void zg_vm_set_hosts(const ZGVMHostFn *hosts, int count);

/// True when `pointer` lies inside the decrypted constant pool. Host functions
/// use this before dereferencing anything the program hands them: a patched
/// image must not be able to turn a host call into an arbitrary read.
bool zg_vm_owns(const void *pointer);

/// Runs with `args[0..argc)` placed in r1..r8 and returns r0.
/// A run that hits a limit, a bad opcode or an out-of-range jump returns 0 and
/// sets *ok to false: a broken program must deny, never grant.
uint64_t zg_vm_run(uint32_t entry, const uint64_t *args, int argc, bool *ok);

#ifdef __cplusplus
}
#endif

#endif /* ZG_VM_H */
