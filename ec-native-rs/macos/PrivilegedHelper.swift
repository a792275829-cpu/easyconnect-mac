import Foundation
import Darwin

/// The only persistent privileged component. It accepts a private session socket,
/// never an executable, shell command, environment, or VPN credentials.
enum PrivilegedHelper {
    static let label = "local.ecnative.network-helper"
    /// 助手内含引擎副本; 版本取自引擎和助手 Swift 源码哈希(macos/BuildRevision.swift),
    /// 任一组件变化都触发升级，避免继续使用缺少新清理逻辑的旧助手。
    static let revision = BuildInfo.revision
    static let root = "/Library/PrivilegedHelperTools/" + label
    static let plist = "/Library/LaunchDaemons/" + label + ".plist"
    static func endpoint(_ uid: uid_t) -> String { "/var/run/" + label + ".\(uid).sock" }

    static func validSessionPath(_ path: String, owner: uid_t) -> Bool {
        let parent = (path as NSString).deletingLastPathComponent
        let name = (parent as NSString).lastPathComponent
        guard parent == "/tmp/" + name, name.hasPrefix("ecnative-"),
              UUID(uuidString: String(name.dropFirst(9))) != nil,
              (path as NSString).lastPathComponent == "control.sock" else { return false }
        var directory = stat(), node = stat()
        return lstat(parent, &directory) == 0 && directory.st_mode & S_IFMT == S_IFDIR
            && directory.st_uid == owner && directory.st_mode & 0o777 == 0o700
            && lstat(path, &node) == 0 && node.st_mode & S_IFMT == S_IFSOCK
            && node.st_uid == owner && node.st_mode & 0o777 == 0o600
    }

    static func selfTest() -> Bool {
        do {
            let bridge = try NativeBridge()
            defer { bridge.finish() }
            guard validSessionPath(bridge.path, owner: getuid()),
                  !validSessionPath(bridge.path, owner: getuid() + 1),
                  !validSessionPath("/tmp/ecnative-invalid/control.sock", owner: getuid()),
                  !validSessionPath(bridge.path + "/../control.sock", owner: getuid()),
                  !validSessionPath("/bin/sh", owner: getuid()) else { return false }
            guard chmod(bridge.path, 0o666) == 0,
                  !validSessionPath(bridge.path, owner: getuid()),
                  chmod(bridge.path, 0o600) == 0,
                  chmod(bridge.directory.path, 0o755) == 0,
                  !validSessionPath(bridge.path, owner: getuid()),
                  chmod(bridge.directory.path, 0o700) == 0 else { return false }
            let alias = "/tmp/ecnative-" + UUID().uuidString
            try FileManager.default.createSymbolicLink(atPath: alias, withDestinationPath: bridge.directory.path)
            defer { try? FileManager.default.removeItem(atPath: alias) }
            guard !validSessionPath(alias + "/control.sock", owner: getuid()),
                  install(owner: 0) == 2, serve(owner: 0) == 2 else { return false }
            var installed = false
            do { try startWorker(bridge.path, cancelled: { true }); installed = true } catch {}
            return !installed && validSessionPath(bridge.path, owner: getuid())
        } catch { return false }
    }

    private static func connectToHelper() throws -> Int32? {
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw BridgeError.message("无法连接网络助手") }
        var address = try socketAddress(endpoint(getuid()))
        guard withSocketAddress(&address, { Darwin.connect(fd, $0, $1) }) == 0 else {
            let error = errno; Darwin.close(fd)
            if error == ENOENT || error == ECONNREFUSED { return nil }
            throw BridgeError.message("网络助手通信失败（\(error)）")
        }
        var uid: uid_t = 0, gid: gid_t = 0
        guard getpeereid(fd, &uid, &gid) == 0, uid == 0 else {
            Darwin.close(fd); throw BridgeError.message("网络助手身份校验失败")
        }
        var timeout = timeval(tv_sec: 5, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        return fd
    }

    /// 向已连接的助手请求一个 worker; 返回 false 表示版本或配额不符。
    private static func requestWorker(_ fd: Int32, path: String) throws -> Bool {
        let connection = Wire(fd); defer { connection.close() }
        connection.send(["path": path, "revision": revision])
        var accepted = false
        connection.readLines { line in
            if let result = try? JSONSerialization.jsonObject(with: line) as? [String: Any] {
                accepted = result["accepted"] as? Bool == true
            }
            return false
        }
        return accepted
    }

    /// 一次管理员授权完成安装/升级。首次安装与应用升级走同一条路径。
    private static func installHelper() throws {
        guard let executable = Bundle.main.executableURL else { throw BridgeError.message("应用路径不可用") }
        let installer = Process()
        installer.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        let command = shellQuote(executable.path) + " --install-helper " + String(getuid())
        installer.arguments = ["-e", "do shell script " + appleScriptQuote(command) + " with administrator privileges"]
        installer.standardOutput = FileHandle.nullDevice
        installer.standardError = FileHandle.nullDevice
        try installer.run(); installer.waitUntilExit()
        guard installer.terminationStatus == 0 else {
            throw BridgeError.message("网络助手安装未完成。首次真实连接需要一次 macOS 管理员授权。")
        }
    }

    private static func waitForHelper(_ cancelled: () -> Bool) throws -> Int32 {
        // launchd starts asynchronously; cancellation still prevents a VPN session.
        for _ in 0..<50 {
            if cancelled() { throw BridgeError.message("连接已取消") }
            if let fd = try connectToHelper() { return fd }
            usleep(100_000)
        }
        throw BridgeError.message("网络助手未能启动，请重新连接")
    }

    static func startWorker(_ path: String, cancelled: () -> Bool) throws {
        if cancelled() { throw BridgeError.message("连接已取消") }
        if let fd = try connectToHelper() {
            if try requestWorker(fd, path: path) { return }
            // 已安装的助手版本落后于应用: 重新安装一次, 换成随包的新引擎。
            try installHelper()
            let upgraded = try waitForHelper(cancelled)
            guard try requestWorker(upgraded, path: path) else {
                throw BridgeError.message("网络助手拒绝连接请求，请检查助手版本和本地通信权限")
            }
            return
        }
        try installHelper()
        let fd = try waitForHelper(cancelled)
        guard try requestWorker(fd, path: path) else {
            throw BridgeError.message("网络助手拒绝连接请求，请检查助手版本和本地通信权限")
        }
    }

    private static func run(_ executable: String, _ arguments: [String], required: Bool = true) throws {
        let process = Process(); process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        process.standardOutput = FileHandle.nullDevice; process.standardError = FileHandle.nullDevice
        try process.run(); process.waitUntilExit()
        if required && process.terminationStatus != 0 { throw BridgeError.message("网络助手安装失败：" + executable) }
    }

    static func install(owner: uid_t) -> Int32 {
        guard geteuid() == 0, owner >= 501, getpwuid(owner) != nil else { return 2 }
        let manager = FileManager.default
        let destination = URL(fileURLWithPath: root, isDirectory: true)
        // Stage in a root-owned directory. Only the installed copy ever runs later.
        let stage = URL(fileURLWithPath: root + "." + UUID().uuidString)
        do {
            try manager.createDirectory(at: stage, withIntermediateDirectories: false,
                                        attributes: [.posixPermissions: 0o700])
            defer { try? manager.removeItem(at: stage) }
            let bundle = stage.appendingPathComponent("ECNative.app")
            try run("/usr/bin/ditto", [Bundle.main.bundlePath, bundle.path])
            try run("/usr/bin/codesign", ["--verify", "--deep", "--strict", bundle.path])
            try run("/usr/sbin/chown", ["-R", "root:wheel", stage.path])
            try run("/bin/chmod", ["-R", "go-w", stage.path])
            try run("/bin/launchctl", ["bootout", "system/" + label], required: false)
            if manager.fileExists(atPath: destination.path) { try manager.removeItem(at: destination) }
            try manager.moveItem(at: stage, to: destination)
            let binary = destination.appendingPathComponent("ECNative.app/Contents/MacOS/ECNative").path
            let config: [String: Any] = ["Label": label, "ProgramArguments": [binary, "--privileged-helper", String(owner)],
                "RunAtLoad": true, "KeepAlive": true, "Umask": 0o077,
                "StandardOutPath": "/dev/null", "StandardErrorPath": "/dev/null"]
            let data = try PropertyListSerialization.data(fromPropertyList: config, format: .xml, options: 0)
            try data.write(to: URL(fileURLWithPath: plist), options: .atomic)
            guard chown(plist, 0, 0) == 0, chmod(plist, 0o644) == 0 else { return 2 }
            try run("/bin/launchctl", ["bootstrap", "system", plist])
            return 0
        } catch { return 2 }
    }

    static func serve(owner: uid_t) -> Int32 {
        guard geteuid() == 0, owner >= 501,
              let executable = Bundle.main.executableURL,
              executable.path == root + "/ECNative.app/Contents/MacOS/ECNative" else { return 2 }
        let path = endpoint(owner)
        unlink(path)
        let listener = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard listener >= 0, var address = try? socketAddress(path) else { return 2 }
        defer { Darwin.close(listener); unlink(path) }
        guard withSocketAddress(&address, { Darwin.bind(listener, $0, $1) }) == 0,
              chown(path, owner, 0) == 0, chmod(path, 0o600) == 0, Darwin.listen(listener, 4) == 0 else { return 2 }
        let lock = NSLock()
        var children: [Int32: Process] = [:]
        while true {
            let fd = Darwin.accept(listener, nil, nil)
            if fd < 0 { if errno == EINTR { continue }; return 2 }
            var uid: uid_t = 0, gid: gid_t = 0
            guard getpeereid(fd, &uid, &gid) == 0, uid == owner else { Darwin.close(fd); continue }
            var timeout = timeval(tv_sec: 2, tv_usec: 0)
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
            let connection = Wire(fd)
            connection.readLines { line in
                guard line.count <= 1024,
                      let request = try? JSONSerialization.jsonObject(with: line) as? [String: Any],
                      request["revision"] as? String == revision,
                      let session = request["path"] as? String, validSessionPath(session, owner: owner) else {
                    connection.send(["accepted": false]); return false
                }
                lock.lock(); let count = children.count; lock.unlock()
                // Workers share system routes and the ECNative hosts block.
                guard count == 0 else { connection.send(["accepted": false]); return false }
                let child = Process(); child.executableURL = executable
                child.arguments = ["--worker", session]
                child.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": "/var/root"]
                child.standardOutput = FileHandle.nullDevice; child.standardError = FileHandle.nullDevice
                do {
                    try child.run()
                    let pid = child.processIdentifier
                    lock.lock(); children[pid] = child; lock.unlock()
                    DispatchQueue.global().async {
                        child.waitUntilExit()
                        lock.lock(); children.removeValue(forKey: pid); lock.unlock()
                    }
                    connection.send(["accepted": true])
                } catch { connection.send(["accepted": false]) }
                return false
            }
            connection.close()
        }
    }
}
