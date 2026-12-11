import SwiftUI

@MainActor
final class AuroraRemotePolicyStore: ObservableObject {
    @Published private(set) var status: AuroraRemoteStatus?
    @Published private(set) var errorCode: String?
    @Published private(set) var isLoading = false
    var onBlocked: ((String) -> Void)?
    var isAllowed: Bool { errorCode == nil && status?.access.allowed == true }
    var blockCode: String { errorCode ?? status?.access.code ?? "CHECKING" }
    private let client: AuroraRemotePolicyClient
    private var pending: Task<AuroraRemoteStatus, Error>?

    init(client: AuroraRemotePolicyClient = AuroraRemotePolicyClient()) { self.client = client }
    deinit { pending?.cancel() }

    func refresh() async {
        if let pending { _ = try? await pending.value; return }
        isLoading = true
        let client = client
        let task = Task { try await client.status() }
        pending = task
        defer { pending = nil; isLoading = false }
        do {
            status = try await task.value
            errorCode = nil
            if let status, !status.access.allowed { onBlocked?(status.access.code) }
        } catch is CancellationError { }
        catch {
            errorCode = (error as? AuroraClientError)?.code ?? "NETWORK_ERROR"
            onBlocked?(errorCode ?? "NETWORK_ERROR")
        }
    }
}
