// language: Swift, file: AuroraBuildDiversification.swift, target: iOS 16+, arm64
// Per-build constants derived at runtime from the bundle, the build salt and the
// text digest. The compiler bakes AURORA_BUILD_SALT; harden_ipa.sh randomises it
// for every packaging run, so two IPAs from the same source do not share the
// derived seeds that opaque predicates and dynamic key derivations consume.
import Foundation
import CryptoKit

enum AuroraBuildDiversification {
    /// 64-bit seed. Stable within one binary, different across builds.
    static let seed: UInt64 = {
        let material = "\(Bundle.main.bundleIdentifier ?? "")|\(AuroraProtectionCenter.buildDigest)"
        var value: UInt64 = 1469598103934665603 // FNV offset basis
        for byte in material.utf8 {
            value ^= UInt64(byte)
            value &*= 1099511628211
        }
        return value == 0 ? 0x9E3779B97F4A7C15 : value
    }()

    /// SplitMix64. Cheap and branch-free; used where a value only needs to look
    /// arbitrary but must be reproducible by the build.
    static func next(_ state: inout UInt64) -> UInt64 {
        state &+= 0x9E3779B97F4A7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58476D1CE4E5B9
        z = (z ^ (z >> 27)) &* 0x94D049BB133111EB
        return z ^ (z >> 31)
    }

    /// Opaque predicate: always true, but not constant-foldable because it
    /// depends on a runtime digest.
    static func opaqueTrue() -> Bool {
        var state = seed
        let left = next(&state)
        let right = next(&state)
        return (left ^ right) | 1 != 0
    }

    /// Mixed boolean/arithmetic identity: x + y == (x ^ y) + 2*(x & y).
    /// Written through volatile to keep -O from folding it away.
    static func mbaAdd(_ x: UInt32, _ y: UInt32) -> UInt32 {
        var a = x
        var b = y
        let xor = withUnsafeMutablePointer(to: &a) { $0.pointee } ^ withUnsafeMutablePointer(to: &b) { $0.pointee }
        let and = withUnsafeMutablePointer(to: &a) { $0.pointee } & withUnsafeMutablePointer(to: &b) { $0.pointee }
        return xor &+ (and &<< 1)
    }

    /// Indirect dispatch: the target is read through a function table so the
    /// call site has no direct branch to the implementation.
    static func indirect<T>(_ table: [T], _ index: UInt64) -> T {
        table[Int(index % UInt64(table.count))]
    }
}
