import SwiftUI
import AppKit
import Foundation
import UniformTypeIdentifiers
import Darwin
import Network

@main
struct Entry {
    static func main() {
        signal(SIGPIPE, SIG_IGN)
        let args = CommandLine.arguments
        if args.count == 3, let uid = UInt32(args[2]) {
            if args[1] == "--install-helper" { exit(PrivilegedHelper.install(owner: uid)) }
            if args[1] == "--privileged-helper" { exit(PrivilegedHelper.serve(owner: uid)) }
        }
        if args.count == 3 && args[1] == "--worker" { exit(workerMain(args[2])) }
        if args.contains("--helper-self-test") {
            let passed = PrivilegedHelper.selfTest()
            print(passed ? "Network helper boundaries: PASS" : "Network helper boundaries: FAIL")
            exit(passed ? 0 : 1)
        }
        if args.contains("--credentials-self-test") {
            let passed = CredentialStore.selfTest()
            print(passed ? "Local credentials round-trip: PASS" : "Local credentials round-trip: FAIL")
            exit(passed ? 0 : 1)
        }
        if args.contains("--smoke-test") {
            guard let engine = Bundle.main.resourceURL?.appendingPathComponent("ecnative") else { exit(2) }
            let process = Process(); process.executableURL = engine; process.arguments = ["test-rc4"]
            do { try process.run(); process.waitUntilExit(); exit(process.terminationStatus) } catch { exit(2) }
        }
        ECNativeApp.main()
    }
}

final class ApplicationDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
        if let index = CommandLine.arguments.firstIndex(of: "--import-manual"),
           CommandLine.arguments.count > index + 1 {
            SessionModel.shared.importManual(URL(fileURLWithPath: CommandLine.arguments[index + 1]))
        }
        if SessionModel.shared.autoLogin && !SessionModel.shared.password.isEmpty {
            DispatchQueue.main.async { SessionModel.shared.connect() }
        }
    }
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        let model = SessionModel.shared
        guard model.busy, model.engineAlive else { return .terminateNow }
        model.stop()
        // #[FIX] 退出等待期间 AppKit 会在 NSModalPanelRunLoopMode 下跑嵌套事件循环,
        // 计时器若只注册在默认模式就永远不触发, 应用会卡死在“正在退出”。
        // 这里注册到 .common(含 modal/eventTracking), 并保留硬超时兜底。
        var checks = 0
        let timer = Timer(timeInterval: 0.15, repeats: true) { timer in
            checks += 1
            if !model.busy || !model.engineAlive || checks > 34 {
                timer.invalidate()
                sender.reply(toApplicationShouldTerminate: true)
            }
        }
        RunLoop.main.add(timer, forMode: .common)
        return .terminateLater
    }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        let model = SessionModel.shared
        return !(model.busy && model.engineAlive)
    }
}

struct ECNativeApp: App {
    @NSApplicationDelegateAdaptor(ApplicationDelegate.self) var delegate
    @StateObject private var model = SessionModel.shared
    var body: some Scene {
        WindowGroup("ECNative") {
            MainView(model: model)
                .frame(width: 1120, height: 760)
                .preferredColorScheme(.light)
        }
        .windowStyle(.hiddenTitleBar)
        .windowResizability(.contentSize)
        .commands {
            CommandGroup(replacing: .newItem) {}
            CommandGroup(after: .appInfo) {
                Button("导入 VPN 手册…") { model.chooseManual() }.keyboardShortcut("o")
                Button("导出诊断日志…") { model.exportLogs() }.keyboardShortcut("s", modifiers: [.command, .shift])
            }
        }
    }
}

struct LogEntry: Identifiable {
    let id = UUID()
    let date = Date()
    let text: String
    var error: Bool { text.contains("❌") || text.contains("失败") || text.contains("拒绝") }
}

/// 连接时长的裸值(0 = 永久)。断开提示与设置项共用。
func durationValue(_ seconds: Int) -> String {
    if seconds <= 0 { return "永久" }
    if seconds >= 3600, seconds % 3600 == 0 { return "\(seconds / 3600) 小时" }
    if seconds >= 3600 { return String(format: "%.1f 小时", Double(seconds) / 3600) }
    return "\(max(1, seconds / 60)) 分钟"
}

/// 连接时长的人类可读描述(界面与断开提示共用)。
func durationLabel(_ seconds: Int) -> String {
    if seconds <= 0 { return "永久保持连接（不自动断开）" }
    return "最长连接时长：\(durationValue(seconds))"
}

/// 每日滚动日志: ~/Library/Logs/ECNative/ecnative-YYYY-MM-DD.log
/// 引擎输出在网桥侧已脱敏(不含密码/会话令牌), 这里只按时间落盘, 便于断线后复盘。
final class LogFile {
    static let shared = LogFile()
    private let queue = DispatchQueue(label: "local.ecnative.logfile")
    private var handle: FileHandle?
    private var day = ""
    private static let dayFormatter: DateFormatter = {
        let f = DateFormatter(); f.dateFormat = "yyyy-MM-dd"; f.locale = Locale(identifier: "en_US_POSIX"); return f
    }()
    private static let timeFormatter: DateFormatter = {
        let f = DateFormatter(); f.dateFormat = "HH:mm:ss.SSS"; f.locale = Locale(identifier: "en_US_POSIX"); return f
    }()
    private var directory: URL {
        FileManager.default.urls(for: .libraryDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("Logs/ECNative", isDirectory: true)
    }
    func write(_ text: String) {
        queue.async {
            let now = Date()
            let today = Self.dayFormatter.string(from: now)
            if self.handle == nil || today != self.day { self.open(today) }
            guard let handle = self.handle else { return }
            let line = Self.timeFormatter.string(from: now) + "  " + text + "\n"
            if let data = line.data(using: .utf8) { try? handle.write(contentsOf: data) }
        }
    }
    private func open(_ today: String) {
        try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let url = directory.appendingPathComponent("ecnative-\(today).log")
        if !FileManager.default.fileExists(atPath: url.path) {
            FileManager.default.createFile(atPath: url.path, contents: nil, attributes: [.posixPermissions: 0o600])
        }
        handle = try? FileHandle(forWritingTo: url)
        _ = try? handle?.seekToEnd()
        day = today
    }
    /// 供“导出诊断日志”合并今日文件用。
    func todayLogURL() -> URL {
        directory.appendingPathComponent("ecnative-\(Self.dayFormatter.string(from: Date())).log")
    }
}

/// 把引擎的 syscall 错误翻译成能指导操作的中文提示, 原始文本仍写进日志。
func friendlyError(_ raw: String) -> String {
    let lower = raw.lowercased()
    if lower.contains("保活") && lower.contains("应答") {
        return "VPN 数据通道未在期限内回应，连接已中断，需要重新建立通道。"
    }
    if lower.contains("系统休眠") || lower.contains("长时间暂停") {
        return "系统恢复运行后，正在重新建立 VPN 连接。"
    }
    if lower.contains("broken pipe") || lower.contains("os error 32") {
        return "VPN 通道写入失败，连接已中断。网络变化或会话失效均可能导致此错误，可重新连接。"
    }
    if lower.contains("connection reset") || lower.contains("os error 54") || lower.contains("econnreset") {
        return "网关重置了连接。多见于网络切换或网关重启；重连一般可恢复。"
    }
    if lower.contains("timed out") || lower.contains("os error 60") {
        return "与网关通信超时，可能是网络中断或网关不可达。"
    }
    if lower.contains("os error 61") || lower.contains("connection refused") {
        return "网关拒绝连接，请检查网关地址与端口是否正确。"
    }
    if lower.contains("down(t6) 对端关闭") {
        return "网关关闭了下行通道（t6），本次会话已结束。"
    }
    return raw
}

final class SessionModel: ObservableObject {
    static let shared = SessionModel()
    @Published var server = UserDefaults.standard.string(forKey: "gateway") ?? "https://vpn.tsintergy.com:4434"
    @Published var username = UserDefaults.standard.string(forKey: "username") ?? ""
    @Published var password = ""
    /// 连接模式固定为真实连接(界面不再提供协议测试开关)。
    @Published var mode = "tun"
    /// 留空 = 由引擎按门户 rclist.csp 的 L3VPN 地址区间自动生成(与原版一致)。
    @Published var routes = ""
    /// 连接最长保持时长(秒)。0 = 永久保持, 直到用户主动断开。
    @Published var seconds = 0
    @Published var busy = false
    @Published var stopping = false
    @Published var phase = "未连接"
    @Published var detail = "填写登录信息，或从 VPN 操作手册导入。"
    @Published var vip = "—"
    @Published var authenticated = false
    @Published var ready = false
    @Published var channels: Set<String> = []
    @Published var logs: [LogEntry] = []
    @Published var rx = 0
    @Published var tx = 0
    @Published var rxBytes = 0
    @Published var txBytes = 0
    @Published var advanced = false
    @Published var errorsOnly = false
    @Published var started: Date?
    @Published var ended: Date?
    @Published var errorMessage = ""
    @Published var showDiagnostics = false
    @Published var showNotice = false
    @Published var manualImported = false
    @Published var revealPassword = false
    @Published var rememberPassword = UserDefaults.standard.object(forKey: "rememberPassword") as? Bool ?? true
    @Published var autoLogin = UserDefaults.standard.bool(forKey: "autoLogin")
    /// 连续失败最多重试 3 次；稳定运行 60 秒后重置失败预算。
    @Published var autoReconnect = UserDefaults.standard.object(forKey: "autoReconnect") as? Bool ?? true
    @Published var reconnectAttempt = 0
    private var reconnectWork: DispatchWorkItem?
    private var readySince: Date?
    private let networkMonitor = NWPathMonitor()
    private var recoveryGate = RecoveryNetworkGate()
    private var attemptLostNetwork = false
    @Published var credentialsSaved = false
    @Published var showResources = false
    @Published var resources: [PortalResource] = []
    @Published var groups: [PortalGroup] = []
    @Published var resourceSearch = ""
    private var bridge: NativeBridge?

    init() {
        restoreCredentials()
        networkMonitor.pathUpdateHandler = { [weak self] path in
            let available = path.status == .satisfied
            DispatchQueue.main.async {
                guard let self else { return }
                let changed = self.recoveryGate.available != available
                self.recoveryGate.available = available
                if !available && self.busy { self.attemptLostNetwork = true }
                if changed { self.append("[network] 本机网络" + (available ? "已恢复" : "不可用")) }
                self.schedulePendingRecovery()
            }
        }
        networkMonitor.start(queue: DispatchQueue(label: "local.ecnative.network-path"))
    }
    deinit { networkMonitor.cancel() }
    func restoreCredentials() {
        guard rememberPassword, !username.isEmpty else { return }
        do {
            if let saved = try CredentialStore.load(server: server, user: username) {
                password = saved; credentialsSaved = true
            }
        } catch { errorMessage = "无法读取本机保存的密码：" + error.localizedDescription }
    }
    func saveCredentials() {
        UserDefaults.standard.set(server, forKey: "gateway")
        UserDefaults.standard.set(username, forKey: "username")
        UserDefaults.standard.set(rememberPassword, forKey: "rememberPassword")
        UserDefaults.standard.set(rememberPassword && autoLogin, forKey: "autoLogin")
        do {
            if rememberPassword {
                try CredentialStore.save(server: server, user: username, password: password)
                credentialsSaved = true
            } else {
                try CredentialStore.remove(server: server, user: username)
                credentialsSaved = false
            }
        } catch { errorMessage = "密码未能保存到本机配置：" + error.localizedDescription }
    }

    func append(_ line: String) {
        LogFile.shared.write(line)
        logs.append(LogEntry(text: line))
        if logs.count > 1500 { logs.removeFirst(logs.count - 1500) }
    }
    func connect() { connect(retry: false) }
    func connect(retry: Bool) {
        guard !busy else { return }
        reconnectWork?.cancel(); reconnectWork = nil
        recoveryGate.cancel()
        attemptLostNetwork = false
        if !retry { reconnectAttempt = 0 }
        errorMessage = ""
        guard !username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, !password.isEmpty else {
            errorMessage = "请填写账号和密码，或导入 VPN 操作手册。"; return
        }
        guard server.lowercased().hasPrefix("https://"), let url = URLComponents(string: server),
              url.host != nil, url.user == nil, url.password == nil else {
            errorMessage = "请输入完整的 HTTPS 网关地址，例如 https://vpn.example.com:4434。"; return
        }
        UserDefaults.standard.set(server, forKey: "gateway")
        authenticated = false; ready = false; channels = []; readySince = nil
        if !retry { logs = [] }
        resources = []; groups = []; showResources = false; resourceSearch = ""
        vip = "—"; rx = 0; tx = 0; rxBytes = 0; txBytes = 0
        started = Date(); ended = nil; busy = true; stopping = false
        phase = mode == "tun" ? "正在准备网络助手" : "正在连接"
        detail = mode == "tun" ? "首次安装网络助手时需要系统授权，后续连接自动复用。" : "正在登录网关并验证数据通道。"
        append("[app] ===== 开始连接 \(server) · 账号 \(username) · \(durationLabel(seconds)) · 第 \(reconnectAttempt + 1) 次尝试 =====")
        let request = SessionRequest(server: server, username: username, password: password, mode: mode,
            routes: routes.split(whereSeparator: { $0.isWhitespace || $0 == "," }).map(String.init), seconds: seconds)
        do {
            let connection = try NativeBridge(); bridge = connection
            try connection.start(request) { event in DispatchQueue.main.async { self.handle(event) } }
        } catch {
            busy = false; phase = "启动失败"; errorMessage = error.localizedDescription
            bridge?.finish(); bridge = nil
        }
    }
    /// 进程内是否还有活动引擎。busy 为真但引擎已消失时, 不应再阻止窗口关闭或退出。
    var engineAlive: Bool { bridge != nil }
    func cancelScheduledReconnect() {
        let pending = reconnectWork != nil || recoveryGate.pending != nil
        recoveryGate.cancel()
        reconnectWork?.cancel(); reconnectWork = nil
        if pending && !busy { phase = "已断开"; detail = "自动重连已取消。" }
    }
    func stop() {
        cancelScheduledReconnect()
        guard busy, !stopping else { return }
        stopping = true; phase = "正在断开"; detail = "正在停止转发并清理本次连接的网络资源。"
        guard let bridge else {
            // 引擎已不在(异常退出/助手连接已断): 直接收尾, 避免界面停在“正在断开”。
            busy = false; stopping = false; ended = Date(); ready = false; authenticated = false
            channels = []; phase = "已断开"; detail = "连接已结束，本次网络资源已释放。"
            return
        }
        bridge.stop()
    }
    private func numberMatches(_ pattern: String, _ line: String) -> [Int]? {
        guard let regex = try? NSRegularExpression(pattern: pattern),
              let match = regex.firstMatch(in: line, range: NSRange(line.startIndex..., in: line)) else { return nil }
        return (1..<match.numberOfRanges).compactMap { Range(match.range(at: $0), in: line).flatMap { Int(line[$0]) } }
    }
    private func handle(_ event: [String: Any]) {
        switch event["event"] as? String {
        case "portal":
            if let data = event["data"] as? [String: Any],
               let encoded = try? JSONSerialization.data(withJSONObject: data),
               let snapshot = try? JSONDecoder().decode(PortalSnapshot.self, from: encoded) {
                resources = snapshot.resources; groups = snapshot.groups
                authenticated = true; showResources = !stopping; saveCredentials()
                phase = "认证成功"; detail = "资源列表已加载，正在验证内网数据通道。"
            }
        case "helper":
            if !stopping { phase = "正在准备网络助手"; detail = event["message"] as? String ?? "正在准备连接。" }
        case "started":
            if !stopping { phase = "正在连接"; detail = "正在登录网关并建立四条通信通道。" }
        case "log":
            guard let line = event["text"] as? String else { return }
            append(line)
            if line.hasPrefix("[data-recovery] 开始") {
                ready = false; channels.remove("t5"); channels.remove("t6")
                if !stopping { phase = "正在恢复连接"; detail = "正在修复数据通道，保留现有 VPN 会话。" }
            }
            if line.hasPrefix("[data-recovery] 成功") {
                ready = true; readySince = Date(); errorMessage = ""
                channels.insert("t5"); channels.insert("t6")
                if !stopping { phase = mode == "tun" ? "已连接" : "协议验证通过"; detail = "数据通道已恢复。" }
            }
            if line.hasPrefix("[health-error]") {
                ready = false
                if !stopping { phase = "连接异常"; detail = "数据通道不可用，正在停止旧连接并准备恢复。" }
            }
            if line.hasPrefix("❌ ") { errorMessage = friendlyError(String(line.dropFirst(2))) }
            if line.contains("[login] ✅") { authenticated = true; showResources = !stopping; saveCredentials(); if !stopping { phase = "认证成功"; detail = "正在等待网关确认数据通道。" } }
            if let range = line.range(of: "[up] ✅ VIP=") { vip = String(line[range.upperBound...]); channels.insert("t0") }
            if line.contains("第4通道应答") { channels.insert("t4") }
            if line.contains("up(t5) 已确认") { channels.insert("t5") }
            if line.contains("down(t6) 已确认") { channels.insert("t6") }
            if line.contains("进入转发循环") {
                ready = true; readySince = Date(); errorMessage = ""
                if !stopping { phase = mode == "tun" ? "已连接" : "协议验证通过"; detail = mode == "tun" ? "隧道已就绪，仅指定网段经过 VPN。" : "数据通道已就绪；当前模式不接管系统网络。" }
            }
            if let values = numberMatches("📥 rx ([0-9]+)B", line), let bytes = values.first { rx += 1; rxBytes += bytes }
            if let values = numberMatches("ICMP echo →.*\\(([0-9]+)B,", line), let bytes = values.first { tx += 1; txBytes += bytes }
            if let values = numberMatches("rx=([0-9]+)包/([0-9]+)B tx=([0-9]+)包/([0-9]+)B", line), values.count == 4 {
                rx = values[0]; rxBytes = values[1]; tx = values[2]; txBytes = values[3]
            }
            if let values = numberMatches("存活 rx=([0-9]+)\\(([0-9]+)B\\) tx=([0-9]+)\\(([0-9]+)B\\)", line), values.count == 4 {
                rx = values[0]; rxBytes = values[1]; tx = values[2]; txBytes = values[3]
            }
        case "exit":
            let code = event["code"] as? Int ?? -1
            let wasStopping = stopping
            let hadTunnel = ready || authenticated
            let connectedSeconds = readySince.map { max(0, Date().timeIntervalSince($0)) } ?? 0
            readySince = nil
            let rawMessage = event["message"] as? String ?? ""
            busy = false; stopping = false; ended = Date()
            if wasStopping { phase = "已断开"; detail = "连接已结束，本次网络资源已释放。" }
            else if code == 0 {
                phase = "已断开"
                detail = seconds <= 0
                    ? "连接已结束，本次网络资源已释放。"
                    : "已达预设的最长连接时长（\(durationValue(seconds))），网络资源已自动清理。可在高级设置里调长后重新连接。"
            }
            else {
                let raw = rawMessage.isEmpty ? errorMessage : rawMessage
                phase = ready ? "连接已中断" : (authenticated ? "数据通道未就绪" : "连接失败")
                detail = friendlyError(raw.isEmpty ? "引擎异常退出（无错误信息）" : raw)
                errorMessage = detail
            }
            // 会话结束后回到连接表单，保留账号、模式、日志与收发统计，便于重连或诊断。
            ready = false; authenticated = false; channels = []
            showResources = false; showDiagnostics = false
            append("[app] 会话结束，退出码 \(code)")
            bridge = nil
            // Offline time must not exhaust the bounded gateway-failure budget.
            let recovering = hadTunnel || reconnectAttempt > 0
            let previous = RecoveryNetworkGate.previousAfterExit(attempt: reconnectAttempt,
                                                                 lostNetwork: attemptLostNetwork)
            if let recovery = ConnectionRecovery.next(previous: previous, connectedSeconds: connectedSeconds,
                enabled: autoReconnect, wasStopped: wasStopping, exitCode: code, hadSession: recovering) {
                reconnectAttempt = previous
                recoveryGate.pending = recovery
                schedulePendingRecovery()
            }

        default: break
        }
    }
    private func schedulePendingRecovery() {
        guard autoReconnect, !busy, !stopping, let recovery = recoveryGate.pending else { return }
        guard recoveryGate.available == true else {
            reconnectWork?.cancel(); reconnectWork = nil
            if phase != "等待网络恢复" { append("[app] 本机网络不可用，暂停重连计数并等待网络恢复") }
            phase = "等待网络恢复"
            detail = "本机网络不可用，恢复后自动重连；等待期间不消耗重试次数。"
            return
        }
        guard reconnectWork == nil else { return }
        phase = "正在重连（\(recovery.attempt)/3）"
        detail = "\(Int(recovery.delay)) 秒后自动重连（第 \(recovery.attempt) 次，最多 3 次）。"
        append("[app] 计划自动重连 第 \(recovery.attempt)/3 次")
        let work = DispatchWorkItem { [weak self] in
            guard let self else { return }
            self.reconnectWork = nil
            guard self.autoReconnect, !self.busy, !self.stopping else { return }
            guard let next = self.recoveryGate.takeReady() else {
                self.schedulePendingRecovery()
                return
            }
            self.reconnectAttempt = next.attempt
            self.connect(retry: true)
        }
        reconnectWork = work
        DispatchQueue.main.asyncAfter(deadline: .now() + recovery.delay, execute: work)
    }
    func chooseManual() {
        guard !busy else { return }
        let panel = NSOpenPanel(); panel.allowedContentTypes = [UTType(filenameExtension: "docx")!]
        panel.canChooseDirectories = false; panel.allowsMultipleSelection = false
        panel.message = "从操作手册读取网关和登录信息。勾选“记住密码”后保存至本机应用配置。"
        if panel.runModal() == .OK, let url = panel.url { importManual(url) }
    }
    func importManual(_ url: URL) {
        guard !busy else { return }
        do {
            let process = Process(), output = Pipe()
            process.executableURL = URL(fileURLWithPath: "/usr/bin/unzip")
            process.arguments = ["-p", url.path, "word/document.xml"]
            process.standardOutput = output; process.standardError = FileHandle.nullDevice
            try process.run()
            let data = output.fileHandleForReading.readDataToEndOfFile(); process.waitUntilExit()
            guard process.terminationStatus == 0, data.count < 2_000_000 else { throw BridgeError.message("无法读取此 DOCX 文件") }
            let reader = ManualXMLReader(); let parser = XMLParser(data: data); parser.delegate = reader
            guard parser.parse() else { throw BridgeError.message("手册内容格式无效") }
            func value(_ prefixes: [String]) -> String? {
                for line in reader.paragraphs {
                    for prefix in prefixes where line.hasPrefix(prefix) {
                        return String(line.dropFirst(prefix.count)).trimmingCharacters(in: .whitespacesAndNewlines)
                            .trimmingCharacters(in: CharacterSet(charactersIn: "。"))
                    }
                }
                return nil
            }
            guard let address = value(["网址：", "网址:"]), let user = value(["账号：", "帐号：", "账号:"]),
                  let secret = value(["密码：", "密码:"]), !secret.isEmpty else {
                throw BridgeError.message("手册中未找到完整的“网址、账号、密码”字段")
            }
            server = address; username = user; password = secret; revealPassword = false
            manualImported = true; errorMessage = ""; detail = "手册已导入，可以开始连接。"
            saveCredentials()
        } catch { errorMessage = error.localizedDescription }
    }
    func exportLogs() {
        let panel = NSSavePanel(); panel.nameFieldStringValue = "ECNative-诊断日志.txt"
        panel.allowedContentTypes = [.plainText]
        if panel.runModal() == .OK, let url = panel.url {
            let version = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "—"
            // 优先导出今天的落盘日志(含断线前完整上下文), 没有文件时退回内存中的会话日志。
            let header = "ECNative \(version)\n模式：\(mode)\n状态：\(phase)\n网关：\(server)\n\n"
            let body = (try? String(contentsOf: LogFile.shared.todayLogURL(), encoding: .utf8))
                ?? logs.map { $0.text }.joined(separator: "\n")
            do { try (header + body).write(to: url, atomically: true, encoding: .utf8) } catch { errorMessage = "日志导出失败：" + error.localizedDescription }
        }
    }
    func selfTest() {
        guard !busy, let engine = Bundle.main.resourceURL?.appendingPathComponent("ecnative") else { return }
        let process = Process(), output = Pipe(); process.executableURL = engine; process.arguments = ["test-rc4"]
        process.standardOutput = output; process.standardError = output
        do { try process.run(); let text = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            process.waitUntilExit(); text.split(separator: "\n").forEach { append(String($0)) }; showDiagnostics = true
        } catch { errorMessage = "无法运行引擎自检" }
    }
}

final class ManualXMLReader: NSObject, XMLParserDelegate {
    var paragraphs: [String] = []
    private var current = "", inText = false
    func parser(_ parser: XMLParser, didStartElement elementName: String, namespaceURI: String?, qualifiedName qName: String?, attributes attributeDict: [String : String] = [:]) {
        if elementName == "w:p" { current = "" }
        if elementName == "w:t" { inText = true }
    }
    func parser(_ parser: XMLParser, foundCharacters string: String) { if inText { current += string } }
    func parser(_ parser: XMLParser, didEndElement elementName: String, namespaceURI: String?, qualifiedName qName: String?) {
        if elementName == "w:t" { inText = false }
        if elementName == "w:p" { paragraphs.append(current) }
    }
}

private let accent = Color(red: 0.08, green: 0.29, blue: 0.84)

struct MainView: View {
    @ObservedObject var model: SessionModel
    var body: some View {
        Group {
            if model.showResources { ResourceHomeView(model: model) }
            else { loginFrame }
        }.sheet(isPresented: $model.showNotice) { noticeSheet }
    }
    var loginFrame: some View {
        HStack(spacing: 0) {
            brandPanel.frame(width: 330)
            VStack(alignment: .leading, spacing: 0) {
                HStack { Text("远程接入").font(.system(size: 12)).foregroundColor(.secondary); Spacer()
                    Circle().fill(model.ready ? Color.green : (model.busy ? Color.orange : Color.gray.opacity(0.4))).frame(width: 6, height: 6)
                    Text(model.phase).font(.system(size: 11)).foregroundColor(.secondary)
                }.padding(.bottom, 18)
                if model.showDiagnostics { diagnostics } else { login }
                Spacer(minLength: 10)
                HStack(spacing: 18) {
                    Button { model.showNotice = true } label: { Label("公告", systemImage: "bell") }
                    Button { model.showDiagnostics.toggle() } label: { Label(model.showDiagnostics ? "返回登录" : "诊断日志", systemImage: model.showDiagnostics ? "arrow.left" : "terminal") }
                    Spacer()
                    Text("Apple Silicon 原生 · v\(Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "—")").font(.system(size: 10)).foregroundColor(.secondary)
                }.buttonStyle(.plain).font(.system(size: 11)).foregroundColor(accent)
            }.padding(30).frame(maxWidth: .infinity, maxHeight: .infinity).background(Color.white)
        }.font(.system(size: 13)).tint(accent)
        .onChange(of: model.busy) { busy in if busy { model.advanced = false } }
    }
    var noticeSheet: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack { Text("公告").font(.system(size: 20, weight: .semibold))
                Spacer()
                Button("关闭") { model.showNotice = false }.font(.system(size: 12))
            }
            Divider()
            ScrollView { NoticeContent().frame(maxWidth: .infinity, alignment: .leading) }
        }.padding(26).frame(width: 560, height: 468).background(Color.white)
    }
    var brandPanel: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 10) {
                Image(systemName: "network.badge.shield.half.filled").font(.system(size: 27, weight: .medium))
                Text("ECNative").font(.system(size: 23, weight: .semibold, design: .rounded))
            }.foregroundColor(.white).padding(.top, 22)
            Text("安全接入，自在连接。").font(.system(size: 25, weight: .medium)).foregroundColor(.white).padding(.top, 48)
            Text("为 Apple Silicon 构建的\n轻量原生 VPN 客户端").font(.system(size: 13)).lineSpacing(6).foregroundColor(.white.opacity(0.65)).padding(.top, 16)
            GlobeView().frame(height: 226).padding(.vertical, 20)
            VStack(alignment: .leading, spacing: 12) {
                Label("原生 Rust 隧道引擎", systemImage: "cpu")
                Label("密码保存在本机应用配置", systemImage: "lock.shield")
                Label("按需授权，指定网段转发", systemImage: "point.3.connected.trianglepath.dotted")
            }.font(.system(size: 11)).foregroundColor(.white.opacity(0.78))
            Spacer(minLength: 20)
            HStack(spacing: 6) { Circle().fill(Color.green.opacity(0.8)).frame(width: 5, height: 5); Text("本机运行 · 无浏览器依赖").font(.system(size: 10)) }.foregroundColor(.white.opacity(0.55))
        }.padding(.horizontal, 30).padding(.bottom, 26)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(LinearGradient(colors: [Color(red: 0.04, green: 0.16, blue: 0.55), accent, Color(red: 0.06, green: 0.38, blue: 0.9)], startPoint: .topLeading, endPoint: .bottomTrailing))
    }
    var login: some View {
        VStack(alignment: .leading, spacing: 15) {
            HStack(alignment: .top) { VStack(alignment: .leading, spacing: 6) {
                Text(model.ready ? "连接已就绪" : "登录 VPN").font(.system(size: 26, weight: .semibold))
                Text("连接到企业专网，安全访问内部资源。").font(.system(size: 11)).foregroundColor(.secondary)
            }; Spacer(); Image(systemName: "lock.shield").font(.system(size: 29, weight: .ultraLight)).foregroundColor(accent.opacity(0.65)) }.padding(.bottom, 7)
            field("服务器地址", symbol: "globe") { TextField("https://vpn.example.com:443", text: $model.server) }
            field("账号", symbol: "person") { TextField("请输入 VPN 账号", text: $model.username).textContentType(.username) }
            field("密码", symbol: "lock") {
                HStack { Group { if model.revealPassword { TextField("请输入密码", text: $model.password) } else { SecureField("请输入密码", text: $model.password) } }.textContentType(.password)
                    Button { model.revealPassword.toggle() } label: { Image(systemName: model.revealPassword ? "eye.slash" : "eye").foregroundColor(.secondary) }.buttonStyle(.plain).accessibilityLabel("显示或隐藏密码")
                }
            }
            HStack(spacing: 24) {
                Toggle("记住密码", isOn: $model.rememberPassword)
                    .onChange(of: model.rememberPassword) { remember in
                        if !remember { model.autoLogin = false }
                        if !model.username.isEmpty && !model.password.isEmpty { model.saveCredentials() }
                        else { UserDefaults.standard.set(remember, forKey: "rememberPassword") }
                    }
                Toggle("自动登录", isOn: $model.autoLogin).disabled(!model.rememberPassword)
                    .onChange(of: model.autoLogin) { value in UserDefaults.standard.set(value, forKey: "autoLogin") }
                Spacer()
                Text(model.credentialsSaved ? "已保存到本机" : "密码可保存在本机").foregroundColor(.secondary)
            }.toggleStyle(.checkbox).font(.system(size: 11)).disabled(model.busy)
            if !model.errorMessage.isEmpty {
                HStack(alignment: .top, spacing: 8) { Image(systemName: "exclamationmark.circle"); Text(model.errorMessage).fixedSize(horizontal: false, vertical: true) }
                    .font(.system(size: 11)).foregroundColor(Color(red: 0.65, green: 0.25, blue: 0.15)).padding(11)
                    .frame(maxWidth: .infinity, alignment: .leading).background(Color.orange.opacity(0.07)).cornerRadius(7)
            }
            Button { model.busy ? model.stop() : model.connect() } label: {
                HStack(spacing: 9) {
                    if model.busy && !model.ready { ProgressView().controlSize(.small).tint(.white) }
                    else { Image(systemName: model.busy ? "power" : "arrow.right") }
                    Text(model.stopping ? "正在断开…" : (model.busy ? "断开连接" : "登录并连接")).fontWeight(.medium)
                }.frame(maxWidth: .infinity).frame(height: 44).foregroundColor(.white)
                    .background(model.busy ? Color(red: 0.35, green: 0.43, blue: 0.54) : accent).cornerRadius(7)
            }.buttonStyle(.plain).disabled(model.stopping).keyboardShortcut(.defaultAction)
            if !model.busy {
                DisclosureGroup("高级设置", isExpanded: $model.advanced) {
                    VStack(alignment: .leading, spacing: 7) {
                        Toggle("永久保持连接（不自动断开）", isOn: Binding(
                            get: { model.seconds <= 0 },
                            set: { model.seconds = $0 ? 0 : 3600 }
                        )).toggleStyle(.checkbox)
                        if model.seconds > 0 {
                            Stepper(durationLabel(model.seconds), value: $model.seconds, in: 300...86400, step: 300)
                        }
                        Toggle("断线自动重连（最多 3 次）", isOn: $model.autoReconnect)
                            .onChange(of: model.autoReconnect) { value in
                                UserDefaults.standard.set(value, forKey: "autoReconnect")
                                if !value { model.cancelScheduledReconnect() }
                            }
                        Text("自定义路由（每行一个 IPv4 CIDR；留空＝按网关下发自动生成）").font(.system(size: 10)).foregroundColor(.secondary)
                        TextEditor(text: $model.routes).font(.system(size: 10, design: .monospaced)).frame(height: 60).overlay(RoundedRectangle(cornerRadius: 4).stroke(Color.gray.opacity(0.2)))
                    }.padding(.top, 8)
                }.font(.system(size: 11)).foregroundColor(.secondary)
            }
        }
    }
    func field<Content: View>(_ title: String, symbol: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 7) {
            Text(title).font(.system(size: 11)).foregroundColor(.secondary)
            HStack(spacing: 10) { Image(systemName: symbol).frame(width: 15).foregroundColor(.gray.opacity(0.65)); content().textFieldStyle(.plain).font(.system(size: 13)) }
                .padding(.horizontal, 13).frame(height: 41).background(Color(red: 0.975, green: 0.98, blue: 0.99))
                .overlay(RoundedRectangle(cornerRadius: 6).stroke(Color.gray.opacity(0.19))).cornerRadius(6)
        }.disabled(model.busy)
    }
    var summary: some View {
        HStack { VStack(alignment: .leading, spacing: 5) { Text("虚拟 IP").foregroundColor(.secondary); Text(model.vip).font(.system(size: 12, design: .monospaced)) }; Spacer()
            VStack(alignment: .leading, spacing: 5) { Text("接收 / 发送").foregroundColor(.secondary); Text("\(model.rx) / \(model.tx) 包").font(.system(size: 12, design: .monospaced)) }; Spacer()
            TimelineView(.periodic(from: .now, by: 1)) { _ in
                let seconds = Int((model.ended ?? Date()).timeIntervalSince(model.started ?? Date()))
                VStack(alignment: .trailing, spacing: 5) { Text("本次时长").foregroundColor(.secondary); Text(String(format: "%02d:%02d", max(0, seconds / 60), max(0, seconds % 60))).font(.system(size: 12, design: .monospaced)) }
            }
        }.font(.system(size: 10)).padding(13).background(Color.blue.opacity(0.035)).cornerRadius(7)
    }
    var diagnostics: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack { Text("连接诊断").font(.system(size: 24, weight: .semibold)); Spacer(); Button("导出日志") { model.exportLogs() }.font(.system(size: 11)) }
            Text(model.detail).font(.system(size: 11)).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
            HStack(spacing: 9) { ForEach(["t4", "t0", "t5", "t6"], id: \.self) { channel in
                HStack(spacing: 6) { Circle().fill(model.channels.contains(channel) ? Color.green : Color.gray.opacity(0.25)).frame(width: 6, height: 6); Text(channel.uppercased()).font(.system(size: 11, design: .monospaced)) }.padding(9).frame(maxWidth: .infinity).background(Color.gray.opacity(0.05)).cornerRadius(6)
            }}
            summary
            HStack { Text("运行日志").fontWeight(.medium); Spacer(); Toggle("仅错误", isOn: $model.errorsOnly).toggleStyle(.checkbox).font(.system(size: 10)); Button("清空") { model.logs = [] }.buttonStyle(.plain).font(.system(size: 10)).foregroundColor(.secondary) }
            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 8) {
                        if model.logs.isEmpty { Text("等待客户端输出…").foregroundColor(.secondary).padding(12) }
                        ForEach(model.logs.filter { !model.errorsOnly || $0.error }) { log in
                            Text(log.text).font(.system(size: 10, design: .monospaced)).foregroundColor(log.error ? .red : Color(red: 0.3, green: 0.36, blue: 0.43))
                                .textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading).id(log.id)
                        }
                        Color.clear.frame(height: 1).id("bottom")
                    }.padding(12)
                }.background(Color(red: 0.975, green: 0.98, blue: 0.985)).cornerRadius(7)
                .onChange(of: model.logs.count) { _ in proxy.scrollTo("bottom", anchor: .bottom) }
            }.frame(maxHeight: .infinity)
            HStack { Button("引擎自检") { model.selfTest() }.disabled(model.busy); Spacer()
                if model.busy { Button("断开连接") { model.stop() }.disabled(model.stopping) }
            }.font(.system(size: 11))
        }
    }
}

struct GlobeView: View {
    var body: some View {
        GeometryReader { geometry in
            let width = geometry.size.width, height = geometry.size.height
            let side = min(width, height) - 18
            ZStack {
                Circle().fill(Color.white.opacity(0.035)).frame(width: side, height: side)
                ForEach(0..<7) { index in
                    Ellipse().stroke(Color.white.opacity(0.13), lineWidth: 0.7).frame(width: side, height: side * CGFloat(index + 1) / 7)
                    Ellipse().stroke(Color.white.opacity(0.13), lineWidth: 0.7).frame(width: side * CGFloat(index + 1) / 7, height: side)
                }
                Circle().stroke(Color.white.opacity(0.2), lineWidth: 1).frame(width: side, height: side)
                Image(systemName: "lock.shield.fill").font(.system(size: 43, weight: .light)).foregroundColor(Color.white.opacity(0.9))
                    .padding(23).background(Circle().fill(Color.white.opacity(0.11)))
                Circle().fill(Color(red: 0.37, green: 0.84, blue: 0.98)).frame(width: 7, height: 7).offset(x: -side * 0.39, y: -side * 0.22)
                Circle().fill(Color(red: 0.37, green: 0.84, blue: 0.98)).frame(width: 5, height: 5).offset(x: side * 0.37, y: side * 0.27)
            }.frame(width: width, height: height).rotationEffect(.degrees(-12))
        }
    }
}
