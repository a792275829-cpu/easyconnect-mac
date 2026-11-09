import SwiftUI
import AppKit

struct PortalSnapshot: Decodable {
    var resources: [PortalResource]
    var groups: [PortalGroup]
}
struct PortalGroup: Decodable, Identifiable {
    var id: String
    var name: String
}
struct PortalResource: Decodable, Identifiable {
    var id: String
    var name: String
    var host: String
    var port: String
    var service: String
    var group: String
    var addresses: [String] { host.split(separator: ";").map(String.init) }
    var webLinks: [URL] {
        let ports = port.split(separator: ";").map(String.init)
        return addresses.enumerated().compactMap { index, address in
            if let url = URL(string: address), ["http", "https"].contains(url.scheme?.lowercased() ?? "") { return url }
            guard ["HTTP", "HTTPS"].contains(service.uppercased()), !address.contains("~") else { return nil }
            let scheme = service.uppercased() == "HTTPS" ? "https" : "http"
            let range = index < ports.count ? ports[index].split(separator: "~") : []
            let number = range.count == 2 && range[0] == range[1] ? Int(range[0]) : nil
            guard let number else { return nil }
            return URL(string: "\(scheme)://\(address):\(number)")
        }
    }
}

/// 网关使用提示(与官方客户端登录页 Tips 一致的本地文本)。
/// 只有拿到真实地址的条目才做成可点击链接, 其余保持纯文本, 避免点了没反应。
struct NoticeContent: View {
    var compact = false
    private let link = Color(red: 0.10, green: 0.50, blue: 0.30)
    var body: some View {
        VStack(alignment: .leading, spacing: compact ? 7 : 9) {
            Text("欢迎使用 TsIntergyVPN，让数据更安全。深信服技术支持。").font(.system(size: compact ? 11 : 12, weight: .medium))
            text("修改/重置密码：自助密码服务")
            text("同名用户登录连续出错 5 次后锁定用户，60 秒后恢复正常状态。")
            linkLine("VPN 登录入口 1：", "https://vpn.tsintergy.com:4434")
            linkLine("VPN 登录入口 2：", "https://vpn0.tsintergy.com:4434")
            text("备份 VPN 方案：scritunl")
            text("临时账号申请：临时 VPN 账号登记表")
            text("VPN 安装或使用问题请联系客服：客服支持")
            text("VPN 客户端使用指南：文档")
            text("公司员工的 VPN 账号在入职时配置好钉钉通讯录的邮箱信息就会自动开通~")
        }.fixedSize(horizontal: false, vertical: true)
    }
    private func text(_ value: String) -> some View {
        Text(value).font(.system(size: compact ? 11 : 12)).foregroundColor(.secondary)
    }
    private func linkLine(_ title: String, _ address: String) -> some View {
        HStack(spacing: 0) {
            Text(title).font(.system(size: compact ? 11 : 12)).foregroundColor(.secondary)
            Button { if let url = URL(string: address) { NSWorkspace.shared.open(url) } } label: {
                Text(address).font(.system(size: compact ? 11 : 12)).underline()
            }.buttonStyle(.plain).foregroundColor(link).accessibilityLabel("用浏览器打开 \(address)")
        }
    }
}

/// 轻量提示条状态。用 ObservableObject 而不是 @State:
/// 直接 swiftc 构建时拿不到 SwiftUIMacros 插件, @State 宏无法展开。
final class ToastCenter: ObservableObject {
    @Published var text = ""
    private var token = 0
    func show(_ value: String) {
        text = value; token += 1
        let current = token
        DispatchQueue.main.asyncAfter(deadline: .now() + 2.8) { if current == self.token { self.text = "" } }
    }
}

struct ResourceHomeView: View {
    @ObservedObject var model: SessionModel
    @StateObject private var toast = ToastCenter()
    private let blue = Color(red: 0.12, green: 0.32, blue: 0.87)
    var visibleResources: [PortalResource] {
        let text = model.resourceSearch.trimmingCharacters(in: .whitespacesAndNewlines)
        return model.resources.filter { text.isEmpty || $0.name.localizedCaseInsensitiveContains(text) || $0.host.localizedCaseInsensitiveContains(text) }
    }
    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 16) {
                Image(systemName: "network.badge.shield.half.filled").font(.system(size: 27))
                Text("ECNative").font(.system(size: 24, weight: .medium, design: .rounded))
                Rectangle().fill(Color.white.opacity(0.3)).frame(width: 1, height: 28)
                Text("TsIntergy").font(.system(size: 18, weight: .medium))
                Spacer()
                HStack(spacing: 8) { Image(systemName: "magnifyingglass").foregroundColor(.gray)
                    TextField("搜索资源名称或地址", text: $model.resourceSearch).textFieldStyle(.plain).foregroundColor(.primary)
                }.padding(.horizontal, 12).frame(width: 260, height: 34).background(Color.white).cornerRadius(4)
                Menu { Button("连接设置") { model.showResources = false }; Button("诊断日志") { model.showDiagnostics = true }
                    if model.busy { Button("断开 VPN") { model.stop() }.disabled(model.stopping) }
                    Button("切换账号") { if model.busy { model.stop() }; model.showResources = false }
                } label: { Label(model.username.isEmpty ? "账号" : model.username, systemImage: "person.crop.circle").font(.system(size: 12)).foregroundColor(.white) }.menuStyle(.borderlessButton).frame(maxWidth: 160)
            }.foregroundColor(.white).padding(.horizontal, 26).frame(height: 82).background(blue)
            ScrollView {
                VStack(alignment: .leading, spacing: 22) {
                    HStack(alignment: .top, spacing: 12) {
                        Image(systemName: "speaker.wave.2").font(.system(size: 13)).foregroundColor(Color.orange.opacity(0.8))
                        VStack(alignment: .leading, spacing: 10) {
                            HStack { Text("公告").font(.system(size: 13, weight: .medium)); Spacer()
                                Text("登录后资源由网关实时下发").font(.system(size: 10)).foregroundColor(.secondary)
                            }
                            NoticeContent(compact: true)
                        }
                    }.padding(20).frame(maxWidth: .infinity, alignment: .leading).background(Color(red: 1, green: 0.985, blue: 0.88))
                        .overlay(RoundedRectangle(cornerRadius: 5).stroke(Color.orange.opacity(0.22))).cornerRadius(5)
                    HStack(spacing: 12) {
                        Circle().fill(model.ready ? Color.green : (model.busy ? Color.orange : Color.gray)).frame(width: 7, height: 7)
                        VStack(alignment: .leading, spacing: 4) { Text(model.phase).font(.system(size: 12, weight: .medium))
                            Text(model.detail).font(.system(size: 10)).foregroundColor(.secondary)
                        }; Spacer()
                        Text("VIP \(model.vip)").font(.system(size: 10, design: .monospaced)).foregroundColor(.secondary)
                        Button("查看诊断") { model.showDiagnostics = true }.font(.system(size: 11))
                        if model.busy { Button("断开") { model.stop() }.font(.system(size: 11)).disabled(model.stopping) }
                    }.padding(14).background(Color.white).cornerRadius(6)
                    if !model.errorMessage.isEmpty {
                        Label(model.errorMessage, systemImage: "exclamationmark.triangle").font(.system(size: 11)).foregroundColor(Color(red: 0.65, green: 0.36, blue: 0.12)).fixedSize(horizontal: false, vertical: true)
                    }
                    if model.resources.isEmpty {
                        VStack(spacing: 12) { Image(systemName: "square.grid.2x2").font(.system(size: 32)).foregroundColor(.secondary)
                            Text("未读取到可显示的授权资源").font(.system(size: 14))
                            Text("账号已完成认证。可以在诊断日志中检查资源加载结果。").font(.system(size: 11)).foregroundColor(.secondary)
                        }.frame(maxWidth: .infinity).padding(.vertical, 65)
                    } else if visibleResources.isEmpty {
                        Text("没有匹配的资源").foregroundColor(.secondary).frame(maxWidth: .infinity).padding(60)
                    } else {
                        ForEach(model.groups.filter { group in visibleResources.contains { $0.group == group.id } }) { group in
                            VStack(alignment: .leading, spacing: 14) {
                                Text(group.name).font(.system(size: 20, weight: .medium)).foregroundColor(Color(red: 0.35, green: 0.38, blue: 0.43))
                                LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 16), count: 3), spacing: 16) {
                                    ForEach(visibleResources.filter { $0.group == group.id }) { resource in resourceCard(resource) }
                                }
                            }
                        }
                    }
                    Spacer(minLength: 40)
                }.padding(30)
            }.background(Color(red: 0.965, green: 0.97, blue: 0.98))
            HStack { Label("网关资源 · \(model.resources.count) 项", systemImage: "checkmark.shield"); Spacer()
                Text(model.credentialsSaved ? "密码已保存在本机应用配置" : "密码未保存"); Text("· v\(Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "—")")
            }.font(.system(size: 10)).foregroundColor(.secondary).padding(.horizontal, 26).frame(height: 36).background(Color.white)
        }.tint(blue)
        .overlay(alignment: .bottom) {
            if !toast.text.isEmpty {
                Text(toast.text).font(.system(size: 11)).foregroundColor(.white)
                    .padding(.horizontal, 14).padding(.vertical, 8)
                    .background(Color.black.opacity(0.78)).cornerRadius(6)
                    .padding(.bottom, 54).transition(.opacity)
            }
        }.animation(.easeInOut(duration: 0.18), value: toast.text)
        .sheet(isPresented: $model.showDiagnostics) {
            VStack(alignment: .trailing, spacing: 14) { Button("关闭") { model.showDiagnostics = false }; MainView(model: model).diagnostics }.padding(24).frame(width: 730, height: 660)
        }
    }
    func resourceCard(_ resource: PortalResource) -> some View {
        Button { open(resource) } label: {
            HStack(spacing: 12) {
                Image(systemName: "square.grid.2x2").font(.system(size: 23, weight: .light)).foregroundColor(blue)
                Rectangle().fill(Color.gray.opacity(0.14)).frame(width: 1, height: 43)
                VStack(alignment: .leading, spacing: 7) { Text(resource.name).font(.system(size: 12, weight: .medium)).foregroundColor(.primary).lineLimit(1)
                    Text(resource.addresses.first ?? resource.host).font(.system(size: 10)).foregroundColor(.secondary).lineLimit(1)
                }.frame(maxWidth: .infinity, alignment: .leading)
                Image(systemName: resource.webLinks.isEmpty ? "doc.on.doc" : "arrow.up.forward.square").font(.system(size: 12)).foregroundColor(blue.opacity(0.75))
            }.padding(14).frame(height: 77).background(Color.white)
                .overlay(RoundedRectangle(cornerRadius: 5).stroke(Color.gray.opacity(0.18))).cornerRadius(5)
        }.buttonStyle(.plain)
            .help(resource.webLinks.first?.absoluteString ?? "复制资源地址")
            .contextMenu {
                ForEach(resource.webLinks, id: \.absoluteString) { url in
                    Button("用浏览器打开 \(url.host ?? url.absoluteString)") { NSWorkspace.shared.open(url) }
                }
                if resource.webLinks.isEmpty { Text("网络资源，请使用相应客户端连接") }
                Divider()
                Button("复制资源地址") { copyAddress(resource) }
            }
    }
    /// 点击资源: 有 HTTP/HTTPS 地址就直接在默认浏览器打开; 纯网络资源则复制地址并提示。
    private func open(_ resource: PortalResource) {
        if let url = resource.webLinks.first { NSWorkspace.shared.open(url); return }
        let address = resource.addresses.first ?? resource.host
        copyAddress(resource)
        toast.show("已复制 \(address)，该资源需用对应客户端访问")
    }
    private func copyAddress(_ resource: PortalResource) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(resource.host, forType: .string)
    }
}
