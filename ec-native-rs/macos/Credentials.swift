import Foundation
import Darwin

/// Local per-user settings, outside the signed application and installation package.
/// Passwords are plaintext by the user's choice; the directory is 0700 and file 0600.
struct LocalCredentialStore {
    let directory: URL
    private var file: URL { directory.appendingPathComponent("credentials.json") }
    private let manager = FileManager.default

    private struct Credential: Codable {
        var server: String
        var username: String
        var password: String
    }
    private func key(_ server: String, _ user: String) -> String {
        server.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            .trimmingCharacters(in: CharacterSet(charactersIn: "/")) + "|" + user
    }
    private func failure(_ message: String) -> NSError {
        NSError(domain: "ECNative.LocalCredentials", code: 1,
                userInfo: [NSLocalizedDescriptionKey: message])
    }
    private func prepareDirectory() throws {
        if !manager.fileExists(atPath: directory.path) {
            try manager.createDirectory(at: directory, withIntermediateDirectories: true,
                                        attributes: [.posixPermissions: 0o700])
        }
        let attributes = try manager.attributesOfItem(atPath: directory.path)
        guard attributes[.type] as? FileAttributeType == .typeDirectory,
              (attributes[.ownerAccountID] as? NSNumber)?.uint32Value == getuid() else {
            throw failure("凭据目录不是当前用户拥有的普通目录")
        }
        try manager.setAttributes([.posixPermissions: 0o700], ofItemAtPath: directory.path)
    }
    private func read() throws -> [String: Credential] {
        try prepareDirectory()
        guard manager.fileExists(atPath: file.path) else { return [:] }
        let attributes = try manager.attributesOfItem(atPath: file.path)
        guard attributes[.type] as? FileAttributeType == .typeRegular,
              (attributes[.ownerAccountID] as? NSNumber)?.uint32Value == getuid() else {
            throw failure("凭据文件不是当前用户拥有的普通文件")
        }
        try manager.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
        return try JSONDecoder().decode([String: Credential].self, from: Data(contentsOf: file))
    }
    private func write(_ records: [String: Credential]) throws {
        try prepareDirectory()
        if records.isEmpty {
            if manager.fileExists(atPath: file.path) { try manager.removeItem(at: file) }
            return
        }
        let data = try JSONEncoder().encode(records)
        try data.write(to: file, options: .atomic)
        try manager.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
    }
    func save(server: String, user: String, password: String) throws {
        var records = try read()
        records[key(server, user)] = Credential(server: server, username: user, password: password)
        try write(records)
    }
    func load(server: String, user: String) throws -> String? {
        try read()[key(server, user)]?.password
    }
    func remove(server: String, user: String) throws {
        var records = try read()
        records.removeValue(forKey: key(server, user))
        try write(records)
    }
}

enum CredentialStore {
    private static var store: LocalCredentialStore {
        LocalCredentialStore(directory: FileManager.default.urls(for: .applicationSupportDirectory,
            in: .userDomainMask)[0].appendingPathComponent("ECNative", isDirectory: true))
    }
    static func save(server: String, user: String, password: String) throws {
        try store.save(server: server, user: user, password: password)
    }
    static func load(server: String, user: String) throws -> String? {
        try store.load(server: server, user: user)
    }
    static func remove(server: String, user: String) throws {
        try store.remove(server: server, user: user)
    }
    static func selfTest() -> Bool {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("ecnative-credentials-" + UUID().uuidString)
        let store = LocalCredentialStore(directory: directory)
        defer { try? FileManager.default.removeItem(at: directory) }
        do {
            try store.save(server: "https://local-test.invalid", user: "one", password: "test-value")
            try store.save(server: "https://local-test.invalid", user: "two", password: "second-value")
            let reopened = LocalCredentialStore(directory: directory)
            guard try reopened.load(server: "https://LOCAL-TEST.invalid/", user: "one") == "test-value" else { return false }
            try reopened.save(server: "https://local-test.invalid", user: "one", password: "updated-value")
            guard try store.load(server: "https://local-test.invalid", user: "one") == "updated-value" else { return false }
            let attributes = try FileManager.default.attributesOfItem(atPath: directory.appendingPathComponent("credentials.json").path)
            guard (attributes[.posixPermissions] as? NSNumber)?.intValue == 0o600 else { return false }
            try store.remove(server: "https://local-test.invalid", user: "one")
            guard try store.load(server: "https://local-test.invalid", user: "one") == nil,
                  try store.load(server: "https://local-test.invalid", user: "two") == "second-value" else { return false }
            try store.remove(server: "https://local-test.invalid", user: "two")
            return !FileManager.default.fileExists(atPath: directory.appendingPathComponent("credentials.json").path)
        } catch { return false }
    }
}
