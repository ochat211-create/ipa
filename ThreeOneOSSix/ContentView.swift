import SwiftUI
import UIKit

struct ContentView: View {
    @AppStorage("aurora.appearance") private var appearance = "dark"
    @AppStorage("aurora.language") private var languageCode = "en"
    @AppStorage("aurora.language.chosen") private var languageChosen = false
    @StateObject private var session = AuroraSessionStore()
    @StateObject private var patch = AuroraPatchStore()
    @StateObject private var vpn = AuroraVPNManager()
    @StateObject private var policy = AuroraRemotePolicyStore()
    @State private var selectedTab = 0
    @State private var showLanguages = false
    /// Mirrors the guard's session seal. A live session plus a live seal is what
    /// opens the app; one of them alone is not enough.
    @State private var accessUnlocked = true
    @State private var showAnnouncements = false
    @Environment(\.scenePhase) private var scenePhase

    private var language: AuroraLanguage { AuroraLanguage(rawValue: languageCode) ?? .english }

    var body: some View {
        Group {
            if !languageChosen {
                AuroraLanguagePicker(selection: $languageCode) { languageChosen = true }
            } else if !policy.isAllowed {
                AuroraPolicyGate(policy: policy, language: language)
            } else if !session.isAuthenticated {
                AuroraLoginView(session: session, patch: patch, language: language) { showLanguages = true }
            } else if !accessUnlocked {
                AuroraLockedView(session: session, language: language) { accessUnlocked = false }
            } else {
                TabView(selection: $selectedTab) {
                    NavigationStack {
                        AuroraMenuView(session: session, patch: patch, vpn: vpn, language: language)
                    }
                    .tabItem { Label(language.text("menu"), systemImage: "square.grid.2x2") }
                    .tag(0)
                    NavigationStack {
                        AuroraSettingsView(session: session, patch: patch, language: language,
                                           showLanguages: { showLanguages = true })
                    }
                    .tabItem { Label(language.text("settings"), systemImage: "gearshape") }
                    .tag(1)
                }
                .toolbarBackground(AuroraPalette.card, for: .tabBar)
                .toolbarBackground(.visible, for: .tabBar)
            }
        }
        .tint(AuroraPalette.ink)
        .preferredColorScheme(appearance == "light" ? .light : .dark)
        .environment(\.locale, language.locale)
        .environment(\.layoutDirection, language.direction)
        .safeAreaInset(edge: .top, spacing: 0) {
            if languageChosen, let announcements = policy.status?.announcements, !announcements.isEmpty {
                Button { showAnnouncements = true } label: {
                    HStack(spacing: 10) {
                        Image(systemName: "megaphone")
                        Text(announcements[0].title).lineLimit(1)
                        Spacer(minLength: 0)
                        Image(systemName: "chevron.right").font(.caption)
                    }
                    .font(.subheadline.weight(.medium))
                    .padding(.horizontal, 24).padding(.vertical, 12)
                    .background(AuroraPalette.card)
                }
            }
        }
        .sheet(isPresented: $showAnnouncements) {
            NavigationStack {
                ScrollView {
                    VStack(spacing: 16) {
                        ForEach(policy.status?.announcements ?? []) { item in
                            AuroraCard {
                                VStack(alignment: .leading, spacing: 10) {
                                    Text(item.title).font(.headline)
                                    Text(item.content).font(.body).textSelection(.enabled)
                                }.frame(maxWidth: .infinity, alignment: .leading)
                            }
                        }
                    }.padding(24)
                }
                .background(AuroraPalette.canvas)
                .navigationTitle(language.text("remote.announcements"))
                .toolbar { ToolbarItem(placement: .navigationBarTrailing) { Button(language.text("remote.close")) { showAnnouncements = false } } }
            }
            .preferredColorScheme(appearance == "light" ? .light : .dark)
        }
        .sheet(isPresented: $showLanguages) {
            AuroraLanguagePicker(selection: $languageCode) { showLanguages = false }
                .environment(\.layoutDirection, language.direction)
        }
        .task {
            session.onAccessRevoked = { [weak vpn] in Task { await vpn?.revokeConfiguration() } }
            policy.onBlocked = { [weak session] code in session?.suspendAccess(code) }
            await policy.refresh()
            if policy.isAllowed { await session.restoreSavedKey() }
            accessUnlocked = AuroraAccess.isUnlocked
            if !session.isAuthenticated { await vpn.revokeConfiguration() }
            while !Task.isCancelled {
                do { try await Task.sleep(nanoseconds: 30_000_000_000) } catch { return }
                await policy.refresh()
                accessUnlocked = AuroraAccess.isUnlocked
            }
        }
        .onChange(of: policy.isAllowed) { allowed in
            if allowed { Task { await session.refreshOnForeground() } }
            else { patch.messageCode = nil }
        }
        .onChange(of: session.isAuthenticated) { _ in
            selectedTab = 0
            patch.messageCode = nil
            accessUnlocked = AuroraAccess.isUnlocked
        }
        .onChange(of: patch.selectedGame) { _ in patch.messageCode = nil }
        .onChange(of: vpn.canInject) { ready in
            if ready, patch.messageCode == "VPN_REQUIRED" {
                patch.messageCode = nil
                patch.hasError = false
            }
        }
        .onChange(of: scenePhase) { phase in
            if phase == .active {
                AuroraProtectionCenter.recheck()
            }
            if phase == .active, !patch.isBusy {
                Task {
                    await policy.refresh()
                    if policy.isAllowed { await session.refreshOnForeground() }
                    accessUnlocked = AuroraAccess.isUnlocked
                    if session.isAuthenticated { await vpn.reload() }
                    else { await vpn.revokeConfiguration() }
                }
            }
        }
    }
}

private struct AuroraPolicyGate: View {
    @ObservedObject var policy: AuroraRemotePolicyStore
    let language: AuroraLanguage
    private var title: String {
        switch policy.blockCode {
        case "UPDATE_REQUIRED": return language.text("remote.update")
        case "MAINTENANCE": return language.text("remote.maintenance")
        case "CHECKING": return language.text("remote.checking")
        default: return language.text("remote.network")
        }
    }
    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 24) {
                    AuroraHeading(subtitle: title)
                    if policy.blockCode == "MAINTENANCE", let message = policy.status?.maintenance.message, !message.isEmpty {
                        Text(message).foregroundStyle(.secondary)
                    }
                    if policy.isLoading { ProgressView() }
                    if policy.blockCode == "UPDATE_REQUIRED", let url = policy.status?.updateURL {
                        Link(language.text("remote.download"), destination: url).buttonStyle(AuroraPrimaryButtonStyle())
                    }
                    Button(language.text("remote.retry")) { Task { await policy.refresh() } }
                        .buttonStyle(AuroraPrimaryButtonStyle()).disabled(policy.isLoading)
                }.padding(24)
            }.background(AuroraPalette.canvas)
            .toolbar { ToolbarItem(placement: .navigationBarTrailing) { AuroraAppearanceButton(language: language) } }
        }
    }
}

private enum AuroraPalette {
    static let ink = Color(uiColor: UIColor { $0.userInterfaceStyle == .dark ? .white : .black })
    static let buttonText = Color(uiColor: UIColor { $0.userInterfaceStyle == .dark ? .black : .white })
    static let canvas = Color(uiColor: UIColor { $0.userInterfaceStyle == .dark ? .black : UIColor(white: 0.97, alpha: 1) })
    static let card = Color(uiColor: UIColor { $0.userInterfaceStyle == .dark ? UIColor(white: 0.07, alpha: 1) : .white })
    static let field = Color(uiColor: UIColor { $0.userInterfaceStyle == .dark ? UIColor(white: 0.13, alpha: 1) : UIColor(white: 0.95, alpha: 1) })
}

private struct AuroraAppearanceButton: View {
    @AppStorage("aurora.appearance") private var appearance = "dark"
    let language: AuroraLanguage
    var body: some View {
        Button { appearance = appearance == "dark" ? "light" : "dark" } label: {
            Image(systemName: appearance == "dark" ? "sun.max" : "moon")
                .accessibilityLabel(language.text(appearance == "dark" ? "theme.light" : "theme.dark"))
        }
    }
}

private struct AuroraLanguagePicker: View {
    @Binding var selection: String
    let onContinue: () -> Void
    private var language: AuroraLanguage { AuroraLanguage(rawValue: selection) ?? .english }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 26) {
                    AuroraHeading(subtitle: language.text("choose_language"))
                    VStack(spacing: 0) {
                        ForEach(AuroraLanguage.allCases) { item in
                            Button {
                                selection = item.rawValue
                            } label: {
                                HStack {
                                    Text(item.displayName)
                                        .font(.body.weight(.medium))
                                        .foregroundStyle(AuroraPalette.ink)
                                    Spacer()
                                    Image(systemName: selection == item.rawValue ? "checkmark.circle.fill" : "circle")
                                        .foregroundStyle(selection == item.rawValue ? AuroraPalette.ink : Color.gray.opacity(0.4))
                                }
                                .padding(.vertical, 16)
                                .padding(.horizontal, 18)
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            if item != AuroraLanguage.allCases.last { Divider().padding(.horizontal, 18) }
                        }
                    }
                    .background(AuroraPalette.card, in: RoundedRectangle(cornerRadius: 20))
                    .overlay(RoundedRectangle(cornerRadius: 20).stroke(AuroraPalette.ink.opacity(0.1)))
                }
                .padding(24)
            }
            .background(AuroraPalette.canvas)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) { AuroraAppearanceButton(language: language) }
            }
            .safeAreaInset(edge: .bottom) {
                Button(language.text("continue"), action: onContinue)
                    .buttonStyle(AuroraPrimaryButtonStyle())
                    .padding(24)
                    .background(AuroraPalette.card)
            }
        }
    }
}

private struct AuroraHeading: View {
    let subtitle: String
    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Image(systemName: "a.square.fill")
                .font(.system(size: 42, weight: .semibold))
                .accessibilityHidden(true)
            Text("AURORA")
                .font(.system(size: 32, weight: .black, design: .rounded))
                .tracking(5)
                .minimumScaleFactor(0.75)
                .lineLimit(1)
            Text(subtitle)
                .font(.subheadline)
                .foregroundStyle(.secondary)
        }
        .foregroundStyle(AuroraPalette.ink)
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

private struct AuroraPrimaryButtonStyle: ButtonStyle {
    @Environment(\.isEnabled) private var enabled
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.headline)
            .foregroundStyle(AuroraPalette.buttonText)
            .frame(maxWidth: .infinity, minHeight: 54)
            .padding(.horizontal, 14)
            .background(AuroraPalette.ink.opacity(enabled ? (configuration.isPressed ? 0.75 : 1) : 0.3),
                        in: RoundedRectangle(cornerRadius: 16))
    }
}

private struct AuroraCard<Content: View>: View {
    let content: Content
    init(@ViewBuilder content: () -> Content) { self.content = content() }
    var body: some View {
        content.padding(20)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(AuroraPalette.card, in: RoundedRectangle(cornerRadius: 20))
            .overlay(RoundedRectangle(cornerRadius: 20).stroke(AuroraPalette.ink.opacity(0.09)))
    }
}

private struct AuroraDeviceTable: View {
    let language: AuroraLanguage
    private var supported: Bool { AuroraPatchService.isSupported }
    var body: some View {
        AuroraCard {
            VStack(spacing: 15) {
                row(language.text("device_model"), AuroraDevice.model)
                Divider()
                row(language.text("ios_version"), AppInfo.osVersion)
                Divider()
                HStack(alignment: .center) {
                    VStack(alignment: .leading, spacing: 5) {
                        Text(language.text("compatibility").uppercased())
                            .font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                        Text(language.text(supported ? "supported" : "unsupported"))
                            .font(.subheadline.weight(.semibold))
                    }
                    Spacer()
                    Label(language.text(supported ? "verified" : "unsupported"),
                          systemImage: supported ? "checkmark.seal.fill" : "xmark.circle.fill")
                        .font(.caption.weight(.bold))
                        .foregroundStyle(supported ? Color.green : Color.red)
                        .padding(.horizontal, 10).padding(.vertical, 8)
                        .background((supported ? Color.green : Color.red).opacity(0.08), in: Capsule())
                }
            }
        }
    }
    private func row(_ title: String, _ value: String) -> some View {
        HStack(alignment: .firstTextBaseline) {
            Text(title.uppercased()).font(.caption.weight(.semibold)).foregroundStyle(.secondary)
            Spacer(minLength: 10)
            Text(value).font(.subheadline.weight(.semibold)).multilineTextAlignment(.trailing)
        }
    }
}

private struct AuroraLoginView: View {
    @ObservedObject var session: AuroraSessionStore
    @ObservedObject var patch: AuroraPatchStore
    let language: AuroraLanguage
    let showLanguages: () -> Void
    @State private var key = ""
    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 26) {
                    AuroraHeading(subtitle: language.text("login_subtitle"))
                    AuroraCard {
                        VStack(alignment: .leading, spacing: 16) {
                            Text(language.text("license_key")).font(.headline)
                            SecureField(language.text("key_hint"), text: $key)
                                .keyboardType(.asciiCapable)
                                .textInputAutocapitalization(.characters)
                                .autocorrectionDisabled()
                                .privacySensitive()
                                .padding(15)
                                .background(AuroraPalette.field, in: RoundedRectangle(cornerRadius: 12))
                                .onSubmit { login() }
                            Button(action: login) {
                                HStack(spacing: 10) {
                                    if session.isBusy { ProgressView().tint(AuroraPalette.buttonText) }
                                    Text(language.text(session.isBusy ? "verifying" : "sign_in"))
                                }
                            }
                            .buttonStyle(AuroraPrimaryButtonStyle())
                            .disabled(session.isBusy || patch.isBusy || key.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                            if let code = session.errorCode {
                                Text(language.message(code)).font(.footnote).foregroundStyle(.red)
                            }
                        }
                    }
                    AuroraDeviceTable(language: language)
                }
                .padding(24)
            }
            .background(AuroraPalette.canvas)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    HStack(spacing: 18) {
                        AuroraAppearanceButton(language: language)
                        Button(action: showLanguages) { Label(language.displayName, systemImage: "globe") }
                    }
                    .disabled(session.isBusy || patch.isBusy)
                }
            }
        }
    }
    private func login() {
        guard !session.isBusy, !patch.isBusy else { return }
        let input = key
        Task {
            await session.login(input)
            if session.isAuthenticated { key = "" }
        }
    }
}

private struct AuroraMenuView: View {
    @ObservedObject var session: AuroraSessionStore
    @ObservedObject var patch: AuroraPatchStore
    @ObservedObject var vpn: AuroraVPNManager
    let language: AuroraLanguage
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                AuroraHeading(subtitle: language.text("select_game"))
                AuroraVPNCard(vpn: vpn, session: session, language: language)
                VStack(spacing: 12) {
                    ForEach(AuroraGame.allCases) { game in
                        Button {
                            patch.selectedGame = game
                            patch.messageCode = nil
                        } label: {
                            AuroraCard {
                                HStack(spacing: 16) {
                                    AuroraGameIcon(game: game)
                                    Text(game.name).font(.headline).foregroundStyle(AuroraPalette.ink)
                                    Spacer(minLength: 4)
                                    Image(systemName: patch.selectedGame == game ? "checkmark.circle.fill" : "circle")
                                        .foregroundStyle(patch.selectedGame == game ? AuroraPalette.ink : Color.gray.opacity(0.4))
                                }
                            }
                        }
                        .buttonStyle(.plain)
                        .disabled(patch.isBusy)
                    }
                }
                Button {
                    Task { await patch.inject(session: session, vpn: vpn) }
                } label: {
                    HStack(spacing: 10) {
                        if patch.isBusy { ProgressView().tint(AuroraPalette.buttonText) }
                        Text(language.text(patch.isBusy ? "injecting" : "inject"))
                        if !patch.isBusy { Image(systemName: "arrow.up.right") }
                    }
                }
                .buttonStyle(AuroraPrimaryButtonStyle())
                .disabled(patch.isBusy || session.isBusy || !session.isAuthenticated || !vpn.canInject || !AuroraPatchService.isSupported)
                if !vpn.canInject {
                    Label(language.text("vpn.required"), systemImage: "lock.fill")
                        .font(.footnote).foregroundStyle(.secondary)
                }
                if let code = patch.messageCode {
                    Label(language.message(code), systemImage: patch.hasError ? "exclamationmark.circle" : "checkmark.circle")
                        .font(.subheadline).foregroundStyle(patch.hasError ? Color.red : AuroraPalette.ink)
                }
            }
            .padding(24)
        }
        .background(AuroraPalette.canvas)
        .navigationTitle(language.text("menu"))
        .navigationBarTitleDisplayMode(.inline)
    }
}

private struct AuroraVPNCard: View {
    @ObservedObject var vpn: AuroraVPNManager
    @ObservedObject var session: AuroraSessionStore
    let language: AuroraLanguage
    private var canStop: Bool { [.connected, .connecting, .reasserting].contains(vpn.status) }
    var body: some View {
        AuroraCard {
            VStack(alignment: .leading, spacing: 15) {
                HStack {
                    Label("AURORA BYPASS", systemImage: "shield.lefthalf.filled")
                        .font(.headline)
                        .foregroundStyle(AuroraPalette.ink)
                        .lineLimit(1)
                        .minimumScaleFactor(0.8)
                        .layoutPriority(1)
                    Spacer()
                    Text(language.text(vpn.statusKey))
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(vpn.isConnected ? Color.green : Color.secondary)
                }
                Button {
                    if canStop { vpn.disconnect() }
                    else { Task { await vpn.connect(session: session) } }
                } label: {
                    HStack(spacing: 10) {
                        if vpn.isTransitioning { ProgressView().tint(AuroraPalette.buttonText) }
                        Text(language.text(canStop ? "vpn.disconnect" : "vpn.connect"))
                    }
                }
                .buttonStyle(AuroraPrimaryButtonStyle())
                .disabled(vpn.isBusy || vpn.status == .disconnecting)
                if let message = vpn.errorMessage {
                    Text(language.text("vpn.error") + " " + language.accessMessage(message))
                        .font(.footnote).foregroundStyle(.red)
                }
            }
        }
    }
}

private struct AuroraGameIcon: View {
    let game: AuroraGame
    var body: some View {
        Group {
            if let image = UIImage(named: game.artwork) {
                Image(uiImage: image).resizable().scaledToFill()
            } else {
                Text(game.region)
                    .font(.system(size: 18, weight: .black, design: .rounded))
                    .foregroundStyle(AuroraPalette.ink)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .background(AuroraPalette.field)
            }
        }
        .frame(width: 54, height: 54)
        .clipShape(RoundedRectangle(cornerRadius: 14))
    }
}

private struct AuroraSettingsView: View {
    @AppStorage("aurora.appearance") private var appearance = "dark"
    @ObservedObject var session: AuroraSessionStore
    @ObservedObject var patch: AuroraPatchStore
    let language: AuroraLanguage
    let showLanguages: () -> Void
    var body: some View {
        ScrollView {
            VStack(spacing: 18) {
                AuroraDeviceTable(language: language)
                AuroraCard {
                    VStack(alignment: .leading, spacing: 14) {
                        Text(language.text("appearance")).font(.headline)
                        Picker(language.text("appearance"), selection: $appearance) {
                            Text(language.text("theme.dark")).tag("dark")
                            Text(language.text("theme.light")).tag("light")
                        }
                        .pickerStyle(.segmented)
                    }
                }
                AuroraCard {
                    VStack(alignment: .leading, spacing: 16) {
                        if let value = session.session {
                            HStack {
                                Text(language.text("expires")).foregroundStyle(.secondary)
                                Spacer()
                                TimelineView(.periodic(from: .now, by: 1)) { context in
                                    Text(AuroraLicensePolicy.countdown(expiresAt: value.expiresAt, now: context.date,
                                                                      daySuffix: language.text("days.short")))
                                        .font(.subheadline.weight(.semibold)).monospacedDigit()
                                }
                            }
                        }
                        Divider()
                        Button(action: showLanguages) {
                            HStack {
                                Label(language.text("language"), systemImage: "globe")
                                Spacer()
                                Text(language.displayName).foregroundStyle(.secondary)
                            }
                        }
                    }
                }
                Button(role: .destructive) { Task { await session.logout() } } label: {
                    Label(language.text("logout"), systemImage: "rectangle.portrait.and.arrow.right")
                        .font(.subheadline.weight(.semibold))
                }
                .padding(.vertical, 12)
            }
            .padding(24)
            .disabled(patch.isBusy)
        }
        .background(AuroraPalette.canvas)
        .navigationTitle(language.text("settings"))
        .navigationBarTitleDisplayMode(.inline)
    }
}

/// Shown when the session exists but the guard's seal is gone: the key expired,
/// the server rejected it, or the process is one the guard no longer trusts.
///
/// It is a sign-in prompt, not a crash and not an error dump. The app stays
/// responsive, the tunnel is already torn down by `AuroraSessionStore.clear()`,
/// and entering a key again re-seals the session.
private struct AuroraLockedView: View {
    @ObservedObject var session: AuroraSessionStore
    let language: AuroraLanguage
    let onLocked: () -> Void

    var body: some View {
        VStack(spacing: 18) {
            Image(systemName: "lock.shield")
                .font(.system(size: 44, weight: .semibold))
                .foregroundStyle(AuroraPalette.ink)
            Text(language.text("error.session"))
                .font(.body)
                .multilineTextAlignment(.center)
                .foregroundStyle(AuroraPalette.ink)
            Button {
                onLocked()
                Task { await session.logout() }
            } label: {
                Text(language.text("logout"))
            }
            .buttonStyle(AuroraPrimaryButtonStyle())
        }
        .padding(32)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(AuroraPalette.canvas)
    }
}
