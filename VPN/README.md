# AURORA local VPN

The AURORA BYPASS display profile retains the original owner-supplied BPF bytes
and normalized sing-box configuration. These assets are linked into the host and
VPN executables, with an actual `NEPacketTunnelProvider` extension. Menu → Connect
requests the normal iOS VPN configuration permission. Status comes from
`NEVPNConnection.status`. Disconnect and sign-out stop this app's tunnel.

The host controls the extension through NetworkExtension. The engine runs without
opening its unused gRPC control listener; this avoids Unix socket path limits
inside the extension sandbox. Native failures show their stage, domain and code.

The profile uses a local TUN, DNS and routing rules with a direct outbound.
It does not supply a remote VPN server or change the public IP address.
The BPF bytes and config are checked against `manifest.json` at startup in both
the host and extension. `scripts/prepare_aurora_vpn.py` decodes the original
version-1 local profile. Only its unused legacy block outbound is removed;
the original DNS and routing rules are retained.

## Build on macOS

Use Xcode with the iOS SDK and Go 1.26.0. The engine source commit, gomobile
version, iOS minimum and build tags are pinned in `engine.lock.json`.

```bash
python3 scripts/prepare_aurora_vpn.py
bash scripts/build_aurora_libbox.sh
python3 scripts/build_aurora_assets.py
bash Tests/run_policy_tests.sh
bash Tests/run_aurora_tests.sh
xcodebuild -project ThreeOneOSSix.xcodeproj -scheme Aurora \
  -configuration Release -sdk iphoneos -derivedDataPath /tmp/aurora-dd \
  CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO CODE_SIGN_IDENTITY="" build
python3 Tests/check_vpn_package.py /tmp/aurora-dd/Build/Products/Release-iphoneos/Aurora.app
```

The GitHub workflow performs these checks and packages the unsigned IPA.
`Libbox.xcframework` is generated from pinned source and cached, not committed.

## Device signing and verification

Both app IDs (`com.aurora.ios` and `com.aurora.ios.vpn`) require the Network
Extensions capability, including `packet-tunnel-provider`, and matching Apple
provisioning profiles. Sign the embedded extension and app using the same team.
The app reads the actual embedded extension ID if a legitimate signing workflow
changes the IDs. Adding an entitlement file alone does not grant the capability.
No signing credentials or provisioning profiles are included in this repository.

On a provisioned iPhone: sign in, tap Connect, allow the iOS VPN configuration,
and verify both the app status and Settings → VPN show Connected. Check ordinary
DNS/network access, switch Wi-Fi/mobile data, then tap Disconnect and verify
Settings shows Disconnected. Also verify sign-out stops the tunnel. An unsigned
build does not establish any of these device results.

Apple documentation:
[NEPacketTunnelProvider](https://developer.apple.com/documentation/networkextension/nepackettunnelprovider),
[Network Extensions entitlement](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.networking.networkextension).


## Binary asset layout and sessions

The linker adds `Vendor/AuroraHostAssets.bin` and `Vendor/AuroraVPNAssets.bin`
to `__TEXT,__aurora_assets` in their respective executables. The archives use
binary plists and SHA256 integrity checks. `file`, `VPN` and `Legal` are build
inputs only and are absent as directories inside the IPA. Legal notices remain included as binary data. The native extension must remain in `PlugIns/AuroraVPN.appex`
so iOS can discover and start the packet tunnel; it cannot run from a server or
be replaced by resource data inside the host executable.

Settings provides Dark and Light choices, with Dark selected by default. A key
is stored in Keychain only after successful server authentication. Reopening the
app verifies the saved key with the server before restoring Menu. The app checks
a live session at most 30 seconds apart while scheduled, on returning to the
foreground and before protected actions. License expiry also invalidates the
local session. Expired/banned/deleted/paused/invalid keys are removed from saved
credentials; sign-out clears saved credentials and stops the VPN. iOS can suspend
or terminate the app in the background, so remote revocation cannot be detected
while the process has no execution or network access. Foreground verification
runs again when the app resumes. Temporary server/network failures retain the
saved key but do not authorize protected actions.


## Release symbols

Release builds enable deployment postprocessing, full symbol stripping, Swift
symbol stripping, hidden C/C++ symbol visibility and dead-code removal. Debug
information is generated separately as dSYM files, which are not included in the
IPA. `Tests/check_release_symbols.py` checks the actual app/extension Mach-O
symbol tables and packaged directories.

These are standard release settings, not an assurance against reverse engineering.
iOS runtime class/selector metadata needed to start the packet tunnel remains.
The code and configuration still have to be available to the process at runtime;
stripping does not encrypt them or make them inaccessible to runtime inspection.
`PlugIns/AuroraVPN.appex` remains required for the native VPN extension. License
acceptance continues to be decided by the existing server API.

Settings source: [Apple's build settings reference](https://developer.apple.com/documentation/xcode/build-settings-reference).


## License-gated Settings starts (3.2.16)

Every `startTunnel` must load a grant from the shared Keychain and obtain a fresh
`/license/heartbeat` decision before opening the engine. It does not depend on
host start options, a cached login Boolean or the visibility of the Connect
button. Old profiles without a grant reference are rejected. A running extension
revalidates independently, enforces its license expiry deadline and revokes its
grant on failure. The host removes all VPN grants before publishing sign-out.
Only `accessGrantID` and the profile digest are placed in VPN preferences; no key,
token or HWID is put in the preferences plist or logs.

Both signed targets require Keychain Sharing in addition to Network Extensions:
`$(AppIdentifierPrefix)com.aurora.ios.vpn-access`. The private application group
stays first in each target's `keychain-access-groups`, preserving existing saved
keys and installation identity. The implementation obtains the actual signing
prefix from an item attribute returned by Keychain; it does not invent a Team ID.
Provisioning and signing must authorize the same shared group for both targets.
A missing sharing entitlement fails closed. Adding this source entitlement alone
does not grant access on a device.

The host stops and removes its own VPN profiles after access is revoked, waiting
for pending saves to settle. The extension also requests owned-profile removal
on rejection. iOS limits preference access to the configuration's owning app and
may terminate/suspend the provider, so extension-side removal is best effort.
When no process is executing, immediate deletion of a Settings row cannot be
promised. A remaining row cannot establish a tunnel without a fresh successful
server decision. Cleanup is requested again when the host next runs without an
authenticated session. Device signing, Keychain sharing, Settings starts and
preference removal still require actual iPhone verification.

The visible restore/version/notices controls and explanatory text have been
removed. Original bytes are still journaled internally for interrupted-write
rollback. Expiry is shown as a countdown. The two tabs remain Menu and Settings.
