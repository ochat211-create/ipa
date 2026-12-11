import Foundation
import Network
import NetworkExtension
import Libbox
import os.log

/// Implements the API emitted by gomobile v0.1.12 for sing-box v1.14.8.
/// Route conversion follows SagerNet's ExtensionPlatformInterface (GPL-3.0).
final class AuroraVPNPlatform: NSObject, LibboxPlatformInterfaceProtocol, LibboxCommandServerHandlerProtocol {
    private weak var provider: PacketTunnelProvider?
    private let lock = NSLock()
    private var monitor: NWPathMonitor?
    private var tunnelName: String?
    init(provider: PacketTunnelProvider) { self.provider = provider }

    func openTun(_ options: LibboxTunOptionsProtocol?, ret0_: UnsafeMutablePointer<Int32>?) throws {
        guard let options, let ret0_, let provider else { throw unavailable("Missing TUN options") }
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        settings.mtu = NSNumber(value: options.getMTU())
        var addresses4: [String] = [], masks: [String] = []
        if let values = options.getInet4Address() {
            while values.hasNext() {
                guard let prefix = values.next() else { throw unavailable("Invalid IPv4 prefix") }
                addresses4.append(prefix.address()); masks.append(prefix.mask())
            }
        }
        var addresses6: [String] = [], lengths: [NSNumber] = []
        if let values = options.getInet6Address() {
            while values.hasNext() {
                guard let prefix = values.next() else { throw unavailable("Invalid IPv6 prefix") }
                addresses6.append(prefix.address()); lengths.append(NSNumber(value: prefix.prefix()))
            }
        }
        guard options.getAutoRoute(), !addresses4.isEmpty || !addresses6.isEmpty else {
            throw unavailable("This local profile requires automatic TUN routes")
        }
        if !addresses4.isEmpty {
            let ipv4 = NEIPv4Settings(addresses: addresses4, subnetMasks: masks)
            var routes: [NEIPv4Route] = [], excluded: [NEIPv4Route] = []
            if let values = options.getInet4RouteAddress() {
                while values.hasNext() {
                    guard let prefix = values.next() else { throw unavailable("Invalid IPv4 route") }
                    routes.append(NEIPv4Route(destinationAddress: prefix.address(), subnetMask: prefix.mask()))
                }
            }
            if routes.isEmpty { routes = [.default()] }
            if let values = options.getInet4RouteExcludeAddress() {
                while values.hasNext() {
                    guard let prefix = values.next() else { throw unavailable("Invalid IPv4 excluded route") }
                    excluded.append(NEIPv4Route(destinationAddress: prefix.address(), subnetMask: prefix.mask()))
                }
            }
            ipv4.includedRoutes = routes; ipv4.excludedRoutes = excluded
            settings.ipv4Settings = ipv4
        }
        if !addresses6.isEmpty {
            let ipv6 = NEIPv6Settings(addresses: addresses6, networkPrefixLengths: lengths)
            var routes: [NEIPv6Route] = [], excluded: [NEIPv6Route] = []
            if let values = options.getInet6RouteAddress() {
                while values.hasNext() {
                    guard let prefix = values.next() else { throw unavailable("Invalid IPv6 route") }
                    routes.append(NEIPv6Route(destinationAddress: prefix.address(), networkPrefixLength: NSNumber(value: prefix.prefix())))
                }
            }
            if routes.isEmpty { routes = [.default()] }
            if let values = options.getInet6RouteExcludeAddress() {
                while values.hasNext() {
                    guard let prefix = values.next() else { throw unavailable("Invalid IPv6 excluded route") }
                    excluded.append(NEIPv6Route(destinationAddress: prefix.address(), networkPrefixLength: NSNumber(value: prefix.prefix())))
                }
            }
            ipv6.includedRoutes = routes; ipv6.excludedRoutes = excluded
            settings.ipv6Settings = ipv6
        }
        var dns: [String] = []
        let dnsValues = try options.getDNSServerAddress()
        while dnsValues.hasNext() { dns.append(dnsValues.next()) }
        if !dns.isEmpty { settings.dnsSettings = NEDNSSettings(servers: dns) }
        guard !options.isHTTPProxyEnabled() else { throw unavailable("System HTTP proxy is not enabled for this profile") }
        try provider.applyNetworkSettings(settings)
        // The engine duplicates this descriptor; packetFlow remains its owner.
        let descriptor = LibboxGetTunnelFileDescriptor()
        guard descriptor >= 0 else { throw unavailable("The iOS TUN descriptor is unavailable") }
        ret0_.pointee = descriptor
    }

    func startDefaultInterfaceMonitor(_ listener: LibboxInterfaceUpdateListenerProtocol?) throws {
        guard let listener else { throw unavailable("Missing interface listener") }
        let current = NWPathMonitor()
        let ready = DispatchSemaphore(value: 0)
        lock.lock(); let old = monitor; monitor = current; lock.unlock()
        old?.cancel()
        current.pathUpdateHandler = { [weak self, weak current] path in
            guard let self, let current else { return }
            self.lock.lock(); let active = self.monitor === current; self.lock.unlock()
            guard active else { return }
            listener.updateNetworkPath(String(describing: path.status))
            if path.status != .unsatisfied, let interface = path.availableInterfaces.first {
                listener.updateDefaultInterface(interface.name, interfaceIndex: Int32(interface.index),
                                                isExpensive: path.isExpensive, isConstrained: path.isConstrained)
            } else {
                listener.updateDefaultInterface("", interfaceIndex: -1, isExpensive: false, isConstrained: false)
            }
            ready.signal()
        }
        current.start(queue: DispatchQueue(label: "AURORA.VPN.Path"))
        guard ready.wait(timeout: .now() + 15) == .success else {
            reset(); throw unavailable("No initial network path")
        }
    }
    func closeDefaultInterfaceMonitor(_ listener: LibboxInterfaceUpdateListenerProtocol?) throws { reset() }
    func reset() {
        lock.lock(); let current = monitor; monitor = nil; tunnelName = nil; lock.unlock()
        current?.cancel()
    }
    func getInterfaces() throws -> LibboxNetworkInterfaceIteratorProtocol {
        lock.lock(); let current = monitor; let excluded = tunnelName; lock.unlock()
        guard let current else { throw unavailable("Interface monitoring has not started") }
        let path = current.currentPath
        var result: [LibboxNetworkInterface] = []
        if path.status != .unsatisfied {
            for value in path.availableInterfaces where value.name != excluded {
                let interface = LibboxNetworkInterface()
                interface.name = value.name; interface.index = Int32(value.index)
                switch value.type {
                case .wifi: interface.type = LibboxInterfaceTypeWIFI
                case .cellular: interface.type = LibboxInterfaceTypeCellular
                case .wiredEthernet: interface.type = LibboxInterfaceTypeEthernet
                default: interface.type = LibboxInterfaceTypeOther
                }
                interface.metered = path.isExpensive
                result.append(interface)
            }
        }
        return Interfaces(result)
    }
    private final class Interfaces: NSObject, LibboxNetworkInterfaceIteratorProtocol {
        private let values: [LibboxNetworkInterface]
        private var index = 0
        init(_ values: [LibboxNetworkInterface]) { self.values = values }
        func hasNext() -> Bool { index < values.count }
        func next() -> LibboxNetworkInterface? {
            guard hasNext() else { return nil }
            defer { index += 1 }
            return values[index]
        }
    }
    private final class NoNeighbors: NSObject, LibboxNeighborEntryIteratorProtocol {
        func hasNext() -> Bool { false }
        func next() -> LibboxNeighborEntry? { nil }
    }

    func usePlatformAutoDetectControl() -> Bool { false }
    func autoDetectControl(_ fd: Int32) throws { throw unavailable("External socket control") }
    func underNetworkExtension() -> Bool { true }
    func includeAllNetworks() -> Bool { false }
    func localDNSTransport() -> LibboxLocalDNSTransportProtocol? { nil }
    func readWIFIState() -> LibboxWIFIState? { nil }
    func registerMyInterface(_ name: String?) { lock.lock(); tunnelName = name; lock.unlock() }
    func clearDNSCache() { provider?.clearSystemDNSCache() }
    func startNeighborMonitor(_ listener: LibboxNeighborUpdateListenerProtocol?) throws {
        // iOS exposes no neighbor table; publish an empty platform snapshot.
        listener?.updateNeighborTable(NoNeighbors())
    }
    func closeNeighborMonitor(_ listener: LibboxNeighborUpdateListenerProtocol?) throws { listener?.updateNeighborTable(NoNeighbors()) }
    func findConnectionOwner(_ ipProtocol: Int32, sourceAddress: String?, sourcePort: Int32,
                             destinationAddress: String?, destinationPort: Int32) throws -> LibboxConnectionOwner {
        throw unavailable("Connection-owner inspection")
    }
    func send(_ notification: LibboxNotification?) throws { throw unavailable("Notifications") }
    func cancelNotification(_ identifier: String?, typeID: Int32) throws { throw unavailable("Notifications") }
    func usePlatformShell() -> Bool { false }
    func checkPlatformShell() throws { throw unavailable("Platform shell") }
    func openShellSession(_ user: LibboxPlatformUser?, command: String?, environ: LibboxStringIteratorProtocol?,
                          term: String?, rows: Int32, cols: Int32) throws -> LibboxShellSessionProtocol { throw unavailable("Platform shell") }
    func lookupUser(_ username: String?) throws -> LibboxPlatformUser { throw unavailable("System users") }
    func lookupSFTPServer(_ error: NSErrorPointer) -> String { error?.pointee = unavailable("SFTP server"); return "" }
    func readSystemSSHHostKey(_ error: NSErrorPointer) -> String { error?.pointee = unavailable("SSH host keys"); return "" }
    func tailscaleHostname() -> String { ProcessInfo.processInfo.hostName }
    func usePlatformBridge() -> Bool { false }
    func createBridge(_ options: LibboxBridgeOptions?) throws -> LibboxBridgeSessionProtocol { throw unavailable("Network bridges") }

    func serviceStop() throws { provider?.cancelTunnelWithError(nil) }
    func serviceReload() throws {
        guard let provider else { throw unavailable("Stopped VPN provider") }
        try provider.reloadService()
    }
    func getSystemProxyStatus() throws -> LibboxSystemProxyStatus {
        let value = LibboxSystemProxyStatus(); value.available = false; value.enabled = false; return value
    }
    func setSystemProxyEnabled(_ enabled: Bool) throws { throw unavailable("System HTTP proxy") }
    func triggerNativeCrash() throws { throw unavailable("Native crash requests") }
    func connectSSHAgent(_ ret0_: UnsafeMutablePointer<Int32>?) throws { throw unavailable("SSH agent") }
    func writeDebugMessage(_ message: String?) {
        #if DEBUG
        if let message { os_log("VPN engine: %{private}@", message) }
        #endif
    }
    private func unavailable(_ feature: String) -> NSError { AuroraVPNConfiguration.failure(feature + " is unavailable.") }
}
