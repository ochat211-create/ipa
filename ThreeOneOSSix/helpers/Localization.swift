import SwiftUI

enum AppLanguage: String, CaseIterable, Identifiable {
    static let storageKey = "appLanguage"

    case english = "en"
    case vietnamese = "vi"
    case simplifiedChinese = "zh-Hans"
    case korean = "ko"
    case indonesian = "id"
    case portuguese = "pt"
    case turkish = "tr"
    case arabic = "ar"
    case hindi = "hi"
    case thai = "th"
    case khmer = "km"
    case malay = "ms"

    var id: String { rawValue }
    var locale: Locale { Locale(identifier: rawValue) }

    var displayName: String {
        switch self {
        case .english: return "English"
        case .vietnamese: return "Tiếng Việt"
        case .simplifiedChinese: return "简体中文"
        case .korean: return "한국어"
        case .indonesian: return "Bahasa Indonesia"
        case .portuguese: return "Português"
        case .turkish: return "Türkçe"
        case .arabic: return "العربية"
        case .hindi: return "हिन्दी"
        case .thai: return "ไทย"
        case .khmer: return "ភាសាខ្មែរ"
        case .malay: return "Bahasa Melayu"
        }
    }

    func text(_ key: String) -> String {
        localizedBundle.localizedString(forKey: key, value: key, table: nil)
    }

    func text(_ key: String, _ arguments: CVarArg...) -> String {
        String(format: text(key), locale: locale, arguments: arguments)
    }

    /// Same as `text(_:_:)` but takes a pre-built argument array. Needed where
    /// the format arguments come from data (`RejectionReason.arguments`)
    /// rather than from a call site with a fixed arity — Swift's variadic
    /// parameters cannot be splatted from an array.
    func text(_ key: String, arguments: [String]) -> String {
        String(format: text(key), locale: locale, arguments: arguments)
    }

    /// True when the current bundle defines `key`. text() falls back to the
    /// key itself, so absence is detected by comparing against it (a real
    /// translation equal to the key is not a case that occurs).
    func hasText(_ key: String) -> Bool {
        localizedBundle.localizedString(forKey: key, value: "", table: nil) != ""
    }

    /// Resolve a LocalizedError whose errorDescription carries a localization
    /// KEY (the services return keys so alerts translate per language).
    /// Falls back to the raw description when it is not a known key.
    func errorText(_ error: Error) -> String {
        let description = error.localizedDescription
        if hasText(description) {
            return text(description)
        }
        // Non-key descriptions (Foundation's generic text) pass through.
        return description
    }

    private var localizedBundle: Bundle {
        guard let path = Bundle.main.path(forResource: rawValue, ofType: "lproj"),
              let bundle = Bundle(path: path),
              bundle.url(forResource: "Localizable", withExtension: "strings") != nil else {
            if let english = Bundle.main.path(forResource: "en", ofType: "lproj"), let fallback = Bundle(path: english) { return fallback }
            return .main
        }
        return bundle
    }
}

private struct AppLanguageEnvironmentKey: EnvironmentKey {
    static let defaultValue = AppLanguage.english
}

extension EnvironmentValues {
    var appLanguage: AppLanguage {
        get { self[AppLanguageEnvironmentKey.self] }
        set { self[AppLanguageEnvironmentKey.self] = newValue }
    }
}

extension ExploitStatus {
    func displayText(language: AppLanguage) -> String {
        switch self {
        case .notStarted:
            return language.text("status.not_attempted")
        case .success(let method):
            let localizedMethod = method == "Simulator preview"
                ? language.text("method.simulator_preview")
                : method
            return language.text("status.ok_via", localizedMethod)
        case .failed(let method, let code):
            return language.text("status.failed_via", method, code)
        case .unsupported(let message):
            return language.text("status.unsupported_reason", message)
        }
    }
}
