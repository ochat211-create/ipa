# 版权与第三方声明

本文件用于满足 GPL-3.0 的版权、来源与许可声明要求，不是推广或致谢内容。

本项目包含或参考了以下第三方代码与技术：

- **3105**，作者 YangJiii，GPL-3.0。3106 基于 3105 2.0 源码修改。
- **worse_query**，作者 Taj C（forcequitOS），GPL-3.0-or-later。iOS 26.7+/27.x 的沙箱逃逸实现。
- **GestaltX**，作者 huamidev，GPL-3.0。MobileGestalt 预设键名与机型映射交叉核对来源。
- **WCMigrate (XChatTransfer)**，作者 yangokok886，GPL-3.0。双应用文件夹迁移（替换/合并/转换）、持久化检查点续传、配置备份包与重命名审计的**设计参考**——本仓库为独立实现，未复制任何代码；迁移引擎见 `MigrationEngine.swift` 等文件。
- **YumEdit**，作者 H4CNPE，GPL-3.0。Siri AI 机型映射与区域修改护栏参考。
- **Erosion-CN**，作者 Kianuni，GPL-3.0。Erosion 简中加固版：防重启反弹规则、类型保真方法与出厂基线发现（Audio Intelligence 真机验证）。v1.0.5 的 Wi-Fi HTTP 互传与 chmod 权限编辑为功能参考；v1.0.6 的 MobileGestalt `CacheData` 布局解析与运行中 `libMobileGestalt.dylib` 段扫描（`MGCacheLayout.swift` / `MGImageReader.m`）为移植实现。
- **Regitela**，作者贡献者列表见上游仓库。A10 + iOS 17 内核链挂死判定、从已加载镜像判断越狱环境的方法、`regionInfo` 双键兼容与 15 项区域表为参考来源；本仓库为独立实现，见 `SupportPolicy.swift` / `JailbreakDetector.swift` / `RegionKeyPolicy.swift` / `RegionTargets.swift`。
- **WQManager**，作者 hseons，GPL-3.0。清理器安全策略与测量预算制设计参考。
- **WQ Files**，作者 kolbicz，GPL-3.0-or-later。LaunchServices 数据库直读、CSStore2 记录布局（含 iOS 26.5）与扫描诊断日志的参考实现。
- **AltGallery**，作者 bebound。软件源默认清单（AltStore 格式，61 个应用的聚合目录）。
- **WQ Files**，作者 Christoph Kolbicz，GPL-3.0-or-later。Caches 交换安全、授权缓存、容器标识回退等产品化实现参考；`ThreeOneOSSix/helpers/LaunchServicesStore.swift` 是 `WQLaunchServices.m` 中 LaunchServices `bdsl` CSStore 解析器的 Swift 移植（容器路径 ↔ bundle id、显示名、布局选择与边界检查）。
- **FilzaSlop**，作者 0xjohnnydev 及贡献者。MHA-C2 应用发现与沙盒逃逸基础。
- **Pocket Poster / Nugget**，作者 LeminLimez 及贡献者，GPL-3.0。`.tendies` 壁纸格式与相关实现基础。
- **Dopamine**，作者 opa334 及贡献者。iOS 17/18 内核利用基础。
- **CrazyMind90**。FilzaSlop 沙盒逃逸基础。

本项目的原始部分按 GPL-3.0 发布。上述第三方代码仍受其各自版权与许可证约束；本项目不重新许可这些代码。

二次修改或再分发时，必须保留本文件与 `LICENSE`，并注明修改内容。

## AURORA modifications — 2026-12-10

The AURORA distribution adds a monochrome interface, a ten-language entry flow,
AuroraManager license activation/session handling, and a three-region game selector.
The original implementation and third-party notices above are retained.
Device identifier/name facts in `AuroraLanguage.swift` were checked against
[DeviceKit mapToDevice](https://github.com/devicekit/DeviceKit/blob/master/Source/Device.generated.swift) on 2026-12-10.


## AURORA local VPN — 2026-12-10

- [SagerNet/sing-box](https://github.com/SagerNet/sing-box/tree/b5576563db0e9cd475f2140d40c269e99dab0085), v1.14.8, commit `b5576563db0e9cd475f2140d40c269e99dab0085`, GPL-3.0. The linked engine is built from this pinned source; its license is bundled in `Legal/sing-box-LICENSE.txt`.
- [SagerNet/sing-box-for-apple](https://github.com/SagerNet/sing-box-for-apple/tree/1f7f6b953730e75382a1049a6aaa43c144e5932c), GPL-3.0. `AuroraVPNPlatform.swift` adapts the documented platform interface and route conversion from `Library/Network/ExtensionPlatformInterface.swift`. The actual generated gomobile header determines the API signatures.
- Go 1.26.0 and SagerNet gomobile v0.1.12 build the iOS engine. Go's license is bundled in `Legal/Go-LICENSE.txt`; pinned versions and build tags are in `VPN/engine.lock.json`.
- `Tubebong.bpf` is the user-supplied local profile. Its original bytes and SHA256 are retained. Preparation removes only an unreferenced legacy `block` outbound, unsupported by the current core; DNS and route rules are preserved. The profile is local and its selected outbound is direct.


## AURORA packaging and session changes — 2026-12-10

The distribution links asset data and these notices into a read-only Mach-O
section. The original license/notice texts remain included in the binary assets. The source inputs remain in this repository. Binary
embedding is a packaging choice and does not encrypt or make the assets secret.
The local profile's display name is AURORA BYPASS; its original user-supplied BPF
bytes and routing configuration are retained. Saved license keys use Apple's
Security framework Keychain APIs; a restored key
requires a new server decision before protected UI is available.


## AURORA VPN license enforcement — 2026-12-10

The packet tunnel validates its own server session before starting, including
starts requested from iOS Settings. Only a credential reference and profile hash
are stored in VPN preferences. A dedicated, device-only Keychain service shares
the server-issued VPN session token with the extension through a signed access
group. Missing credentials and unsuccessful server decisions deny tunnel startup.
The host revokes shared credentials before sign-out and requests removal of its
own VPN configuration. The extension also requests cleanup after authorization
failure and closes its tunnel at license expiry or failed revalidation.
