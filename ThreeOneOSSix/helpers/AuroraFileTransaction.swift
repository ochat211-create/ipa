import Foundation
import CryptoKit

/// Ordinary file operations on a directory supplied by the iOS document picker.
/// This type never discovers app containers or requests privileged access.
enum AuroraFileTransaction {
    static let filenames = ["Assembly-CSharp-patch.bytes", "localConfig.json"]
    private static let maximumOriginalSize = 128 * 1024 * 1024
    enum State: String, Codable { case prepared, applied, restored, rolledBack, recoveryRequired }
    struct Record: Codable {
        let name: String
        let originalDigest: String?
        let replacementDigest: String
        let permissions: Int?
    }
    struct Receipt: Codable {
        let id: UUID
        let game: AuroraGame
        let folderDigest: String
        let createdAt: Date
        var state: State
        let records: [Record]
    }
    private struct Snapshot {
        let data: Data?
        let permissions: Int?
    }
    struct RecoveryFailure: Error {
        let original: Error
        let recoveryErrors: [Error]
    }

    static func digest(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    static func latest(game: AuroraGame, backupRoot: URL) -> (Receipt, URL)? {
        let root = backupRoot.appendingPathComponent(game.rawValue, isDirectory: true)
        let directories = (try? FileManager.default.contentsOfDirectory(at: root, includingPropertiesForKeys: nil)) ?? []
        return directories.compactMap { directory -> (Receipt, URL)? in
            guard let bytes = try? Data(contentsOf: directory.appendingPathComponent("journal.json")),
                  let receipt = try? JSONDecoder().decode(Receipt.self, from: bytes), receipt.game == game,
                  directory.lastPathComponent == receipt.id.uuidString,
                  [.prepared, .applied, .recoveryRequired].contains(receipt.state) else { return nil }
            return (receipt, directory)
        }.max { $0.0.createdAt < $1.0.createdAt }
    }

    static func install(game: AuroraGame, payloads: [String: Data], folder: URL, backupRoot: URL,
                        beforeWrite: ((Int) throws -> Void)? = nil) throws {
        guard Set(payloads.keys) == Set(filenames), payloads.values.allSatisfy({ !$0.isEmpty }) else {
            throw AuroraClientError("FILES_INVALID")
        }
        try validateFolder(folder)
        var receipt: Receipt
        let directory: URL
        let isNew: Bool
        if let current = latest(game: game, backupRoot: backupRoot) {
            receipt = current.0
            directory = current.1
            isNew = false
            try validate(receipt, game: game, folder: folder)
            guard receipt.state == .applied,
                  receipt.records.allSatisfy({ digest(payloads[$0.name]!) == $0.replacementDigest }) else {
                throw AuroraClientError("RESTORE_FIRST")
            }
            _ = try originals(receipt, directory: directory)
        } else {
            isNew = true
            let id = UUID()
            directory = backupRoot.appendingPathComponent(game.rawValue, isDirectory: true)
                .appendingPathComponent(id.uuidString, isDirectory: true)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            var records: [Record] = []
            do {
                for name in filenames {
                    let previous = try snapshot(folder.appendingPathComponent(name))
                    if let data = previous.data {
                        try data.write(to: directory.appendingPathComponent(name), options: .atomic)
                        guard try digest(Data(contentsOf: directory.appendingPathComponent(name))) == digest(data) else {
                            throw AuroraClientError("BACKUP_INVALID")
                        }
                    }
                    records.append(Record(name: name, originalDigest: previous.data.map(digest),
                                          replacementDigest: digest(payloads[name]!), permissions: previous.permissions))
                }
            } catch {
                try? FileManager.default.removeItem(at: directory)
                throw error
            }
            receipt = Receipt(id: id, game: game, folderDigest: folderDigest(folder), createdAt: Date(),
                              state: .prepared, records: records)
        }
        receipt.state = .prepared
        do { try save(receipt, in: directory) }
        catch {
            if isNew { try? FileManager.default.removeItem(at: directory) }
            throw error
        }
        let wanted = Dictionary(uniqueKeysWithValues: filenames.map { name in
            (name, Snapshot(data: payloads[name], permissions: receipt.records.first { $0.name == name }?.permissions))
        })
        do {
            try mutate(folder: folder, wanted: wanted, beforeWrite: beforeWrite)
        } catch {
            receipt.state = error is RecoveryFailure ? .recoveryRequired : (isNew ? .rolledBack : .applied)
            try? save(receipt, in: directory)
            pruneHistory(game: game, backupRoot: backupRoot)
            throw error
        }
        receipt.state = .applied
        do { try save(receipt, in: directory) }
        catch {
            receipt.state = .recoveryRequired
            try? save(receipt, in: directory)
            throw error
        }
        pruneHistory(game: game, backupRoot: backupRoot)
    }

    static func restore(game: AuroraGame, folder: URL, backupRoot: URL) throws {
        guard let current = latest(game: game, backupRoot: backupRoot) else { throw AuroraClientError("NO_BACKUP") }
        var receipt = current.0
        let directory = current.1
        try validateFolder(folder)
        try validate(receipt, game: game, folder: folder)
        let wanted = try originals(receipt, directory: directory)
        if receipt.state == .applied {
            for record in receipt.records {
                guard let data = try snapshot(folder.appendingPathComponent(record.name)).data,
                      digest(data) == record.replacementDigest else { throw AuroraClientError("TARGET_CHANGED") }
            }
        }
        let previousState = receipt.state
        receipt.state = .prepared
        try save(receipt, in: directory)
        do { try mutate(folder: folder, wanted: wanted) }
        catch {
            receipt.state = error is RecoveryFailure ? .recoveryRequired : previousState
            try? save(receipt, in: directory)
            throw error
        }
        receipt.state = .restored
        try save(receipt, in: directory)
        pruneHistory(game: game, backupRoot: backupRoot)
    }

    private static func validate(_ receipt: Receipt, game: AuroraGame, folder: URL) throws {
        guard receipt.game == game, receipt.folderDigest == folderDigest(folder),
              receipt.records.count == filenames.count, Set(receipt.records.map(\.name)) == Set(filenames) else {
            throw AuroraClientError("FOLDER_MISMATCH")
        }
    }

    private static func originals(_ receipt: Receipt, directory: URL) throws -> [String: Snapshot] {
        var result: [String: Snapshot] = [:]
        for record in receipt.records {
            guard filenames.contains(record.name) else { throw AuroraClientError("BACKUP_INVALID") }
            let data: Data?
            if let expected = record.originalDigest {
                let value = try snapshot(directory.appendingPathComponent(record.name)).data
                guard let value, digest(value) == expected else { throw AuroraClientError("BACKUP_INVALID") }
                data = value
            } else { data = nil }
            result[record.name] = Snapshot(data: data, permissions: record.permissions)
        }
        return result
    }

    private static func mutate(folder: URL, wanted: [String: Snapshot], beforeWrite: ((Int) throws -> Void)? = nil) throws {
        var previous: [String: Snapshot] = [:]
        for name in filenames { previous[name] = try snapshot(folder.appendingPathComponent(name)) }
        var attempted: [String] = []
        do {
            for (index, name) in filenames.enumerated() {
                try beforeWrite?(index)
                attempted.append(name)
                try write(wanted[name]!, to: folder.appendingPathComponent(name))
            }
        } catch {
            var failures: [Error] = []
            for name in attempted.reversed() {
                do { try write(previous[name]!, to: folder.appendingPathComponent(name)) }
                catch { failures.append(error) }
            }
            if !failures.isEmpty { throw RecoveryFailure(original: error, recoveryErrors: failures) }
            throw error
        }
    }

    private static func snapshot(_ url: URL) throws -> Snapshot {
        let fm = FileManager.default
        if (try? fm.destinationOfSymbolicLink(atPath: url.path)) != nil { throw AuroraClientError("UNSAFE_FILE") }
        guard fm.fileExists(atPath: url.path) else { return Snapshot(data: nil, permissions: nil) }
        let attributes = try fm.attributesOfItem(atPath: url.path)
        guard attributes[.type] as? FileAttributeType == .typeRegular,
              ((attributes[.size] as? NSNumber)?.intValue ?? Int.max) <= maximumOriginalSize else {
            throw AuroraClientError("UNSAFE_FILE")
        }
        return Snapshot(data: try Data(contentsOf: url), permissions: (attributes[.posixPermissions] as? NSNumber)?.intValue)
    }

    private static func write(_ snapshot: Snapshot, to url: URL) throws {
        _ = try self.snapshot(url)
        if let data = snapshot.data {
            try data.write(to: url, options: .atomic)
            if let permissions = snapshot.permissions { try FileManager.default.setAttributes([.posixPermissions: permissions], ofItemAtPath: url.path) }
            guard try digest(Data(contentsOf: url)) == digest(data) else { throw AuroraClientError("WRITE_VERIFY_FAILED") }
        } else if FileManager.default.fileExists(atPath: url.path) {
            try FileManager.default.removeItem(at: url)
        }
    }

    private static func validateFolder(_ url: URL) throws {
        let values = try url.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
        guard url.isFileURL, values.isDirectory == true, values.isSymbolicLink != true else {
            throw AuroraClientError("FOLDER_ACCESS")
        }
    }
    private static func folderDigest(_ folder: URL) -> String {
        digest(Data(folder.standardizedFileURL.resolvingSymlinksInPath().path.utf8))
    }
    private static func save(_ receipt: Receipt, in directory: URL) throws {
        try JSONEncoder().encode(receipt).write(to: directory.appendingPathComponent("journal.json"), options: .atomic)
    }
    private static func pruneHistory(game: AuroraGame, backupRoot: URL) {
        let root = backupRoot.appendingPathComponent(game.rawValue)
        let directories = (try? FileManager.default.contentsOfDirectory(at: root, includingPropertiesForKeys: nil)) ?? []
        let closed = directories.compactMap { directory -> (Date, URL)? in
            guard let data = try? Data(contentsOf: directory.appendingPathComponent("journal.json")),
                  let value = try? JSONDecoder().decode(Receipt.self, from: data),
                  value.game == game, directory.lastPathComponent == value.id.uuidString,
                  [.restored, .rolledBack].contains(value.state) else { return nil }
            return (value.createdAt, directory)
        }.sorted { $0.0 > $1.0 }
        for item in closed.dropFirst(8) { try? FileManager.default.removeItem(at: item.1) }
    }
}
