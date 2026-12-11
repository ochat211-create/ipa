// language: Swift, file: AuroraObfuscatedConstants.swift, target: iOS 16+, arm64
// Compiled strings that never appear in __cstring. Each byte is XORed with a
// rolling key derived from its index, so `strings` shows noise and the plaintext
// exists only on the stack for the lifetime of the call.
//
// This covers secrets the binary must know. Foundation paths, format strings and
// UI text stay plaintext on purpose: encrypting those would need a decode on
// every use and buys nothing.
import Foundation

enum AuroraObfuscatedConstants {
    private static func reveal(_ bytes: [UInt8]) -> String {
        var out = [UInt8]()
        out.reserveCapacity(bytes.count)
        for (index, byte) in bytes.enumerated() {
            out.append(byte ^ UInt8((0x5A + index * 7) & 0xff))
        }
        return String(decoding: out, as: UTF8.self)
    }

    private static let protectionBaseURLBytes: [UInt8] = [
        0x32, 0x15, 0x1c, 0x1f, 0x05, 0x47, 0xab, 0xa4, 0xa6, 0xaa, 0x8d, 0x96,
        0x9b, 0x83, 0x91, 0xf7, 0xfe, 0xfc, 0xea, 0xee, 0xdf, 0xc3, 0x87, 0x88,
        0x6e, 0x60, 0x60, 0x39, 0x77, 0x4a, 0x03, 0x52, 0x4a, 0x28, 0x67, 0x39,
        0x67, 0x72, 0x0d, 0x1b, 0x13, 0x56, 0xf6, 0xb5, 0xa1, 0xe5, 0xee, 0xcc,
        0xde, 0xd4, 0xdb, 0xcb, 0xaf, 0xa2, 0xba,
    ]

    static var protectionBaseURL: String { reveal(protectionBaseURLBytes) }

    /// Device-key Keychain service name, hidden for the same reason.
    private static let deviceKeyServiceBytes: [UInt8] = [
        0x39, 0x0e, 0x05, 0x41, 0x17, 0x08, 0xf6, 0xe4, 0xe0, 0xf8, 0x8e, 0xce,
        0xc1, 0xc6, 0x92, 0xa7, 0xaf, 0xa7, 0xb1, 0xbc, 0x83, 0xc0, 0x9f, 0x9e,
        0x7b
    ]

    static var deviceKeyService: String { reveal(deviceKeyServiceBytes) }
}
