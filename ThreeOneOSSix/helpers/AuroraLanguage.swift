import SwiftUI

enum AuroraLanguage: String, CaseIterable, Identifiable {
    case english = "en", indonesian = "id", portuguese = "pt", vietnamese = "vi"
    case turkish = "tr", arabic = "ar", hindi = "hi", thai = "th", khmer = "km", malay = "ms"
    var id: String { rawValue }
    var displayName: String {
        switch self {
        case .english: return "English"
        case .indonesian: return "Bahasa Indonesia"
        case .portuguese: return "Português"
        case .vietnamese: return "Tiếng Việt"
        case .turkish: return "Türkçe"
        case .arabic: return "العربية"
        case .hindi: return "हिन्दी"
        case .thai: return "ไทย"
        case .khmer: return "ភាសាខ្មែរ"
        case .malay: return "Bahasa Melayu"
        }
    }
    var locale: Locale { Locale(identifier: rawValue) }
    var direction: LayoutDirection { self == .arabic ? .rightToLeft : .leftToRight }

    func text(_ key: String) -> String {
        if let path = Bundle.main.path(forResource: rawValue, ofType: "lproj"),
           let bundle = Bundle(path: path) {
            let value = bundle.localizedString(forKey: key, value: "", table: "Aurora")
            if !value.isEmpty, value != key { return value }
        }
        if let path = Bundle.main.path(forResource: "en", ofType: "lproj"), let bundle = Bundle(path: path) {
            return bundle.localizedString(forKey: key, value: key, table: "Aurora")
        }
        return key
    }

    /// VPN failures arrive either as one of our own codes or as a readable
    /// NetworkExtension message; only the codes get translated.
    func accessMessage(_ value: String) -> String {
        switch value {
        case "LICENSE_REQUIRED", "BINARY_MODIFIED": return message(value)
        default: return value
        }
    }

    func message(_ code: String) -> String {
        let key: String
        switch code {
        case "INVALID_KEY_FORMAT": key = "error.key_format"
        case "INVALID_KEY": key = "error.key_invalid"
        case "KEY_EXPIRED": key = "error.key_expired"
        case "KEY_BANNED", "KEY_PAUSED", "KEY_DELETED": key = "error.key_inactive"
        case "HWID_MISMATCH": key = "error.device_bound"
        case "MAINTENANCE": key = "error.maintenance"
        case "VERSION_UNSUPPORTED", "UPDATE_REQUIRED": key = "error.update"
        case "RATE_LIMITED": key = "error.rate_limit"
        case "INVALID_SESSION", "SESSION_EXPIRED", "LICENSE_REQUIRED", "BINARY_MODIFIED":
            key = "error.session"
        case "NETWORK_ERROR": key = "error.network"
        case "VPN_REQUIRED": key = "vpn.required"
        case "INVALID_LICENSE_PROOF", "NONCE_REQUIRED", "NONCE_REPLAY", "SIGNING_UNAVAILABLE", "INVALID_RESPONSE", "INVALID_REQUEST", "SERVER_ERROR", "HTTPS_REQUIRED": key = "error.server"
        case "IDENTITY_UNAVAILABLE": key = "error.identity"
        case "KEY_STORAGE_UNAVAILABLE": key = "error.key_storage"
        case "FILES_MISSING", "FILES_INVALID": key = "error.files"
        case "GAME_UNAVAILABLE", "APP_NOT_FOUND": key = "error.game"
        case "ACCESS_DENIED": key = "error.access"
        case "OS_UNSUPPORTED": key = "error.unsupported"
        case "ACCESS_FAILED", "PATCH_FAILED": key = "error.patch"
        case "RESTORE_FIRST": key = "error.patch"
        case "NO_BACKUP": key = "error.patch"
        case "RESTORE_FAILED": key = "error.patch"
        case "PATCH_DONE": key = "patch_done"
        case "LAUNCH_FAILED": key = "error.launch"
        case "LOGOUT_LOCAL_ONLY": key = "error.logout"
        case "FOLDER_ACCESS": key = "error.folder"
        case "FOLDER_MISMATCH": key = "error.folder_mismatch"
        case "TARGET_CHANGED": key = "error.target_changed"
        case "BACKUP_INVALID": key = "error.patch"
        case "UNSAFE_FILE", "WRITE_VERIFY_FAILED": key = "error.patch"
        default: key = "error.server"
        }
        return text(key)
    }
}

enum AuroraDevice {
    /// Identifier/name facts checked against DeviceKit's mapToDevice on
    /// 2026-12-10: github.com/devicekit/DeviceKit/Source/Device.generated.swift.
    /// Unknown identifiers are displayed unchanged; no model is guessed.
    static var model: String {
        let names = [
            "iPhone10,1": "iPhone 8", "iPhone10,4": "iPhone 8", "iPhone10,2": "iPhone 8 Plus",
            "iPhone10,5": "iPhone 8 Plus", "iPhone10,3": "iPhone X", "iPhone10,6": "iPhone X",
            "iPhone11,2": "iPhone XS", "iPhone11,4": "iPhone XS Max", "iPhone11,6": "iPhone XS Max",
            "iPhone11,8": "iPhone XR", "iPhone12,1": "iPhone 11", "iPhone12,3": "iPhone 11 Pro",
            "iPhone12,5": "iPhone 11 Pro Max", "iPhone12,8": "iPhone SE (2nd generation)",
            "iPhone13,1": "iPhone 12 mini", "iPhone13,2": "iPhone 12", "iPhone13,3": "iPhone 12 Pro",
            "iPhone13,4": "iPhone 12 Pro Max", "iPhone14,4": "iPhone 13 mini", "iPhone14,5": "iPhone 13",
            "iPhone14,2": "iPhone 13 Pro", "iPhone14,3": "iPhone 13 Pro Max", "iPhone14,6": "iPhone SE (3rd generation)",
            "iPhone14,7": "iPhone 14", "iPhone14,8": "iPhone 14 Plus", "iPhone15,2": "iPhone 14 Pro",
            "iPhone15,3": "iPhone 14 Pro Max", "iPhone15,4": "iPhone 15", "iPhone15,5": "iPhone 15 Plus",
            "iPhone16,1": "iPhone 15 Pro", "iPhone16,2": "iPhone 15 Pro Max", "iPhone17,3": "iPhone 16",
            "iPhone17,4": "iPhone 16 Plus", "iPhone17,1": "iPhone 16 Pro", "iPhone17,2": "iPhone 16 Pro Max",
            "iPhone17,5": "iPhone 16e", "iPhone18,3": "iPhone 17", "iPhone18,1": "iPhone 17 Pro",
            "iPhone18,2": "iPhone 17 Pro Max", "iPhone18,4": "iPhone Air", "iPhone18,5": "iPhone 17e"
        ]
        return names[AppInfo.displayMachineName] ?? AppInfo.displayMachineName
    }
}
