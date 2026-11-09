import Foundation
import AppKit
import Darwin
import SystemConfiguration

struct SessionRequest: Codable {
    var server: String
    var username: String
    var password: String
    var mode: String
    var routes: [String]
    var seconds: Int
}

final class Wire {
    private let lock = NSLock()
    private var descriptor: Int32
    private var pending = Data()
    init(_ fd: Int32) { descriptor = fd }
    func send(_ value: [String: Any]) {
        guard let body = try? JSONSerialization.data(withJSONObject: value) else { return }
        var data = body; data.append(10)
        lock.lock(); defer { lock.unlock() }
        guard descriptor >= 0 else { return }
        data.withUnsafeBytes { bytes in
            var offset = 0
            while offset < bytes.count {
                let n = Darwin.write(descriptor, bytes.baseAddress!.advanced(by: offset), bytes.count - offset)
                if n < 0 { if errno == EINTR { continue }; break }
                if n == 0 { break }
                offset += n
            }
        }
    }
    func readLines(_ handler: (Data) -> Bool) {
        var bytes = [UInt8](repeating: 0, count: 4096)
        // A second command may arrive in the same read as the initial request.
        while let newline = pending.firstIndex(of: 10) {
            let line = Data(pending[..<newline]); pending.removeSubrange(...newline)
            if !handler(line) { return }
        }
        while true {
            lock.lock(); let fd = descriptor; lock.unlock()
            if fd < 0 { break }
            let n = Darwin.read(fd, &bytes, bytes.count)
            if n < 0 && errno == EINTR { continue }
            if n <= 0 { break }
            pending.append(contentsOf: bytes.prefix(n))
            if pending.count > 1024 * 1024 { break }
            while let newline = pending.firstIndex(of: 10) {
                let line = Data(pending[..<newline]); pending.removeSubrange(...newline)
                if !handler(line) { return }
            }
        }
    }
    func close() {
        lock.lock(); defer { lock.unlock() }
        if descriptor >= 0 { Darwin.shutdown(descriptor, SHUT_RDWR); Darwin.close(descriptor); descriptor = -1 }
    }
    deinit { close() }
}

func socketAddress(_ path: String) throws -> sockaddr_un {
    var address = sockaddr_un()
    address.sun_family = sa_family_t(AF_UNIX)
    address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
    let bytes = Array(path.utf8) + [0]
    guard bytes.count <= MemoryLayout.size(ofValue: address.sun_path) else { throw BridgeError.message("本地通信路径过长") }
    withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes) }
    return address
}

func withSocketAddress<T>(_ address: inout sockaddr_un, _ body: (UnsafePointer<sockaddr>, socklen_t) -> T) -> T {
    withUnsafePointer(to: &address) { pointer in
        pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            body($0, socklen_t(MemoryLayout<sockaddr_un>.size))
        }
    }
}

enum BridgeError: LocalizedError {
    case message(String)
    var errorDescription: String? { if case let .message(text) = self { return text }; return nil }
}

func shellQuote(_ text: String) -> String { "'" + text.replacingOccurrences(of: "'", with: "'\\''") + "'" }
func appleScriptQuote(_ text: String) -> String { "\"" + text.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\"" }

final class NativeBridge {
    let directory: URL
    let path: String
    var listener: Int32 = -1
    var wire: Wire?
    var launcher: Process?
    private let lock = NSLock()
    private var cancelled = false
    private let uid = getuid()

    init() throws {
        directory = URL(fileURLWithPath: "/tmp/ecnative-" + UUID().uuidString)
        path = directory.appendingPathComponent("control.sock").path
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false,
                                               attributes: [.posixPermissions: 0o700])
        listener = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard listener >= 0 else { throw BridgeError.message("无法创建本地通信通道") }
        var address = try socketAddress(path)
        let result = withSocketAddress(&address) { Darwin.bind(listener, $0, $1) }
        guard result == 0, chmod(path, 0o600) == 0, Darwin.listen(listener, 1) == 0 else {
            Darwin.close(listener); listener = -1
            try? FileManager.default.removeItem(at: directory)
            throw BridgeError.message("无法启动本地通信通道")
        }
    }

    func start(_ request: SessionRequest, event: @escaping ([String: Any]) -> Void) throws {
        guard let executable = Bundle.main.executableURL else { throw BridgeError.message("应用程序路径不可用") }
        let launcher = Process()
        self.launcher = launcher
        DispatchQueue.global(qos: .userInitiated).async { [self] in
            do {
                if request.mode == "tun" {
                    event(["event": "helper", "message": "正在准备网络助手；首次安装需要一次系统授权。"])
                    try PrivilegedHelper.startWorker(path) {
                        self.lock.lock(); defer { self.lock.unlock() }; return self.cancelled
                    }
                } else {
                    launcher.executableURL = executable
                    launcher.arguments = ["--worker", path]
                    launcher.standardOutput = FileHandle.nullDevice
                    launcher.standardError = FileHandle.nullDevice
                    try launcher.run()
                }
            } catch {
                event(["event": "exit", "code": -1, "message": error.localizedDescription])
                finish(); return
            }
            let expires = Date().addingTimeInterval(180)
            var accepted: Int32 = -1
            while Date() < expires {
                lock.lock(); let stopped = cancelled; lock.unlock()
                if stopped || (request.mode != "tun" && !launcher.isRunning) { break }
                var pollFD = pollfd(fd: listener, events: Int16(POLLIN), revents: 0)
                if poll(&pollFD, 1, 200) > 0 { accepted = Darwin.accept(listener, nil, nil); break }
            }
            guard accepted >= 0 else {
                event(["event": "exit", "code": -1, "message": "授权已取消，或连接进程未能启动"])
                finish(); return
            }
            var peerUID: uid_t = 0, peerGID: gid_t = 0
            guard getpeereid(accepted, &peerUID, &peerGID) == 0,
                  peerUID == (request.mode == "tun" ? 0 : uid) else {
                Darwin.close(accepted)
                event(["event": "exit", "code": -1, "message": "本地通信身份校验失败"])
                finish(); return
            }
            let connection = Wire(accepted)
            lock.lock(); wire = connection; let stopped = cancelled; lock.unlock()
            guard let payload = try? JSONEncoder().encode(request),
                  let object = try? JSONSerialization.jsonObject(with: payload) as? [String: Any] else {
                connection.close(); finish(); return
            }
            connection.send(object)
            if stopped { connection.send(["command": "stop"]) }
            var gotExit = false
            connection.readLines { data in
                if let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
                    if object["event"] as? String == "exit" { gotExit = true }
                    event(object)
                }
                return true
            }
            if !gotExit { event(["event": "exit", "code": -1, "message": "连接进程已关闭"])}
            finish()
        }
    }

    func stop() {
        lock.lock(); cancelled = true; let connection = wire; lock.unlock()
        connection?.send(["command": "stop"])
        if connection == nil, let launcher, launcher.isRunning { launcher.terminate() }
    }
    func finish() {
        lock.lock(); wire?.close(); wire = nil
        if listener >= 0 { Darwin.close(listener); listener = -1 }
        lock.unlock()
        try? FileManager.default.removeItem(at: directory)
    }
    deinit { finish() }
}

func workerMain(_ path: String) -> Int32 {
    signal(SIGPIPE, SIG_IGN)
    // Verify the socket and its private parent; never open credential or script files.
    let parent = (path as NSString).deletingLastPathComponent
    var dir = stat(), node = stat()
    guard parent.hasPrefix("/tmp/ecnative-"), (path as NSString).lastPathComponent == "control.sock",
          lstat(parent, &dir) == 0, dir.st_mode & S_IFMT == S_IFDIR, dir.st_mode & 0o777 == 0o700,
          lstat(path, &node) == 0, node.st_mode & S_IFMT == S_IFSOCK, node.st_uid == dir.st_uid,
          let executable = Bundle.main.resourceURL?.appendingPathComponent("ecnative"),
          FileManager.default.isExecutableFile(atPath: executable.path) else { return 2 }
    let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0, var address = try? socketAddress(path) else { return 2 }
    guard withSocketAddress(&address, { Darwin.connect(fd, $0, $1) }) == 0 else { Darwin.close(fd); return 2 }
    var peerUID: uid_t = 0, peerGID: gid_t = 0
    guard getpeereid(fd, &peerUID, &peerGID) == 0, peerUID == dir.st_uid else { Darwin.close(fd); return 2 }
    let connection = Wire(fd)
    // A client that never sends a request must not retain an idle root worker.
    var requestTimeout = timeval(tv_sec: 10, tv_usec: 0)
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &requestTimeout, socklen_t(MemoryLayout<timeval>.size))
    var request: SessionRequest?
    connection.readLines { line in request = try? JSONDecoder().decode(SessionRequest.self, from: line); return false }
    requestTimeout = timeval(tv_sec: 0, tv_usec: 0)
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &requestTimeout, socklen_t(MemoryLayout<timeval>.size))
    // seconds = 0 表示永久保持(引擎不设到期时间), 上限一天用于显式指定时长。
    guard let request, ["dry", "tun"].contains(request.mode), request.mode != "tun" || geteuid() == 0,
          !request.username.isEmpty, !request.password.isEmpty, request.password.utf8.count <= 1024,
          (0...86400).contains(request.seconds) else {
        connection.send(["event": "exit", "code": 2, "message": "连接参数无效"]); return 2
    }
    let server = request.server.contains("://") ? request.server : "https://" + request.server
    guard let url = URLComponents(string: server), url.scheme == "https", let host = url.host,
          url.user == nil, url.password == nil, !host.hasPrefix("-"),
          (1...65535).contains(url.port ?? 443), host.range(of: #"^[A-Za-z0-9._:-]+$"#, options: .regularExpression) != nil else {
        connection.send(["event": "exit", "code": 2, "message": "请输入有效的 HTTPS 网关地址"]); return 2
    }
    for route in request.routes {
        let parts = route.split(separator: "/", omittingEmptySubsequences: false)
        let octets = parts.first?.split(separator: ".", omittingEmptySubsequences: false) ?? []
        guard parts.count == 2, let mask = Int(parts[1]), (0...32).contains(mask), octets.count == 4,
              octets.allSatisfy({ UInt8($0) != nil }) else {
            connection.send(["event": "exit", "code": 2, "message": "路由需要使用 IPv4 CIDR 格式"]); return 2
        }
    }
    let child = Process(), output = Pipe()
    child.executableURL = executable
    var arguments = ["up", host, String(url.port ?? 443), "--login", "--user", request.username,
                     "--seconds", String(request.seconds)]
    if request.mode == "dry" { arguments.append("--dry-run") }
    else { for route in request.routes { arguments += ["--route", route] } }
    child.arguments = arguments
    var environment = ProcessInfo.processInfo.environment
    environment["PATH"] = "/usr/bin:/bin:/usr/sbin:/sbin"
    environment["ECNATIVE_PASSWORD"] = request.password
    child.environment = environment
    child.standardOutput = output; child.standardError = output
    do { try child.run() } catch {
        connection.send(["event": "exit", "code": 2, "message": "无法启动内置 Rust 引擎"]); return 2
    }
    connection.send(["event": "started"])
    DispatchQueue.global().async {
        connection.readLines { data in
            if let command = try? JSONSerialization.jsonObject(with: data) as? [String: Any], command["command"] as? String == "stop" {
                if child.isRunning { child.interrupt() }
                DispatchQueue.global().asyncAfter(deadline: .now() + 8) { if child.isRunning { child.terminate() } }
            }
            return true
        }
        if child.isRunning { child.interrupt() }
        DispatchQueue.global().asyncAfter(deadline: .now() + 8) { if child.isRunning { child.terminate() } }
    }
    var buffer = Data()
    var hidden = [request.password, request.username]
    func publish(_ line: String) {
        if line.hasPrefix("[portal] "),
           let json = line.dropFirst(9).data(using: .utf8),
           let portal = try? JSONSerialization.jsonObject(with: json) as? [String: Any] {
            connection.send(["event": "portal", "data": portal])
            connection.send(["event": "log", "text": "[portal] 已读取授权资源列表"])
            return
        }
        if let range = line.range(of: #"TwfID=([^\s]+)"#, options: .regularExpression) {
            let value = String(line[range]).dropFirst(6)
            hidden.append(String(value)); hidden.append(value.utf8.map { String(format: "%02x", $0) }.joined())
        }
        var safe = line
        for secret in hidden where !secret.isEmpty { safe = safe.replacingOccurrences(of: secret, with: "[已隐藏]") }
        connection.send(["event": "log", "text": String(safe.prefix(8192))])
    }
    while true {
        let data = output.fileHandleForReading.availableData
        if data.isEmpty { break }
        buffer.append(data)
        while let newline = buffer.firstIndex(of: 10) {
            publish(String(decoding: buffer[..<newline], as: UTF8.self)); buffer.removeSubrange(...newline)
        }
        if buffer.count > 1024 * 1024 { buffer.removeAll() }
    }
    if !buffer.isEmpty { publish(String(decoding: buffer, as: UTF8.self)) }
    child.waitUntilExit()
    connection.send(["event": "exit", "code": child.terminationStatus])
    connection.close()
    return 0
}
