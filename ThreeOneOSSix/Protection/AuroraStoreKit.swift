// language: Swift, file: AuroraStoreKit.swift, target: iOS 16+, arm64
// StoreKit 2 entitlement bridge. Only verified transactions count. The server
// still re-verifies the JWS on every premium call, so a patched client cannot
// mint a purchase locally.
import Foundation
import StoreKit

actor AuroraStoreKit {
    static let shared = AuroraStoreKit()

    private var observer: Task<Void, Never>?
    private(set) var productIDs: Set<String> = []

    func start(productIDs: Set<String> = []) {
        self.productIDs = productIDs
        guard observer == nil else { return }
        observer = Task.detached(priority: .background) {
            for await update in Transaction.updates {
                guard case .verified(let transaction) = update else { continue }
                await transaction.finish()
            }
        }
    }

    func stop() {
        observer?.cancel()
        observer = nil
    }

    /// True when a verified, unexpired, non-revoked transaction covers any of
    /// the configured products (or the whole app, when the set is empty).
    func hasEntitlement() async -> Bool {
        for await result in Transaction.currentEntitlements {
            guard case .verified(let transaction) = result else { continue }
            if transaction.revocationDate != nil { continue }
            if let expiry = transaction.expirationDate, expiry <= Date() { continue }
            if productIDs.isEmpty || productIDs.contains(transaction.productID) { return true }
        }
        return false
    }

    /// JWS of the newest verified transaction, for server-side re-verification.
    func latestSignedTransaction() async -> String? {
        for await result in Transaction.currentEntitlements {
            guard case .verified(let transaction) = result else { continue }
            if transaction.revocationDate != nil { continue }
            return transaction.jsonRepresentation.base64EncodedString()
        }
        return nil
    }

    func restore() async throws {
        try await AppStore.sync()
    }
}
