//! ECNative(Rust 版) —— Sangfor EasyConnect Apple Silicon 原生隧道客户端
//! (研究/互操作实验; Swift 版的零依赖 Rust 重写, 协议证据见 docs/RESEARCH.md)

mod agent_probe;
mod bignum;
mod error;
mod fake_tls;
mod frame;
mod hexutil;
mod health;
mod ipcpx;
#[cfg(test)]
mod json; // 仅测试用: 校验门户快照的 JSON 是否合法
mod login;
mod http;
mod netconfig;
mod portal;
mod pending;
mod rc4;
mod session;
mod sys;
mod transform;
mod tun;
mod tunnel_client;

use error::{EcError, Result};
use session::Kind;
use tunnel_client::{decode_session16, token_from_session16, TunnelClient};

fn arg_value(args: &[String], key: &str) -> Option<String> {
    args.iter()
        .position(|a| a == key)
        .and_then(|i| args.get(i + 1).cloned())
}

fn flag_values(args: &[String], key: &str) -> Vec<String> {
    args.iter()
        .enumerate()
        .filter(|(_, v)| *v == key)
        .filter_map(|(i, _)| args.get(i + 1).cloned())
        .collect()
}

fn has_flag(args: &[String], key: &str) -> bool {
    args.iter().any(|a| a == key)
}

/// 门户不可用时的兜底网段(覆盖历史实测的办公网, 正常路径不会用到)
const DEFAULT_ROUTES: [&str; 8] = [
    "10.10.0.0/16", "172.18.0.0/16", "172.30.0.0/16", "172.31.0.0/16",
    "192.168.100.0/22", "192.168.110.0/24", "192.168.169.0/24", "192.168.1.0/24",
];

const USAGE: &str = "\
ECNative(Rust) —— Sangfor EasyConnect Apple Silicon 原生隧道客户端 (研究/互操作实验)
  up           <host> <port> (--session-hex <32hex> | --login [--user U] [--password P])
               [--vip A.B.C.D] [--route CIDR]... [--seconds N] [--dry-run]
               完整客户端: 登录→协商VIP→utun→按门户下发路由→双向转发+心跳 (root=真转发)
               不给 --route 时按门户 rclist.csp 自动生成(推荐); --seconds 0 = 不限时
  routes       <rclist.xml> [--clash]                                            离线核对门户推导的路由
  connect      <host> <port> [--session-hex 16Bhex] [--seconds N]      握手/观察(调试用)
  test-tun     [--ip A.B.C.D] [--mtu N] [--route CIDR]... [--seconds N]  创建 utun 并打印收包
  test-rc4     RC4 已知向量自检
  demo-frame   帧编码/解码示例
  probe-agent  [--port N] <op> [args...]                               探测本地官方 ECAgent";

fn cmd_test_rc4() -> i32 {
    println!("--- RC4 已知向量 (RFC 6229 相关经典向量) ---");
    let cases: [(&str, &str, &str); 2] = [
        ("Key", "Plaintext", "bbf316e8d940af0ad3"),
        ("Wiki", "pedia", "1021bf0420"),
    ];
    let mut ok = true;
    for (key, plain, expect) in cases {
        let got = hexutil::hex_encode(&rc4::Rc4::new(key.as_bytes()).crypt(plain.as_bytes()));
        let pass = got == expect;
        ok = ok && pass;
        println!("{} key={key} → {got} (期望 {expect})", if pass { "✅" } else { "❌" });
    }
    let key: Vec<u8> = (0..16).collect();
    let mut send = rc4::Rc4::new(&key);
    let mut recv = rc4::Rc4::new(&key);
    let payload: Vec<u8> = (0..64u32).map(|i| (i * 89 + 13) as u8).collect();
    let roundtrip = recv.crypt(&send.crypt(&payload));
    println!(
        "{}",
        if roundtrip == payload { "✅ RC4 回环一致" } else { "❌ RC4 回环失败" }
    );
    if ok { 0 } else { 1 }
}

fn cmd_demo_frame() {
    println!("--- 命令隧道帧: SEND_IP (tunnel 0, 对应日志 HandCmdMsg SEND_IP) ---");
    let msg = frame::CmdMessage {
        type_: frame::SEND_IP_CMD,
        tap_ip: frame::CmdMessage::ip(172, 30, 1, 252),
        enc: 1,
        lan_ip: frame::CmdMessage::ip(172, 30, 1, 252),
        udp_port: 0,
        zip: 0,
    };
    let frame_bytes = msg.encode();
    println!("编码 {}B: {}", frame_bytes.len(), hexutil::hex_encode(&frame_bytes));
    println!("tapIP={} (期望 172.30.1.252, 对齐 L3VPN.log)", msg.tap_ip_string());
    println!(
        "{}",
        if frame::CmdMessage::parse(&frame_bytes) == Some(msg) {
            "✅ 解码回环一致"
        } else {
            "❌ 回环不一致"
        }
    );

    println!("--- 数据隧道帧: 12B 头 + payload ---");
    let data = frame::make_data_frame(&[0xde, 0xad, 0xbe, 0xef], 0);
    println!("编码 {}B: {}", data.len(), hexutil::hex_encode(&data));
    match frame::DataHeader::parse(&data) {
        Some(h) => println!(
            "{}",
            if h.total_length == 16 {
                "✅ totalLength=12+4".to_string()
            } else {
                format!("❌ totalLength 解析异常: {}", h.total_length)
            }
        ),
        None => println!("❌ 头解析失败"),
    }

    println!("--- 数据通道变换 (第三阶段破解) ---");
    let plain: Vec<u8> = [0x45, 0x00, 0x00, 0x1c, 0x12, 0x34, 0x56, 0x78].to_vec();
    let roundtrip = transform::xor40(&transform::xor40(&plain));
    println!("✅ XOR-0x40 混淆对称 (0x10015c410)");
    println!(
        "{}",
        if roundtrip == plain { "✅ XOR-0x40 解码回环" } else { "❌ 解码回环失败" }
    );
    let ka = transform::inner_keepalive("SESSION123", 7);
    let ok_ka = ka[0] == 0x45
        && ka[9] == 0x01
        && ka[0x14] == 0x08
        && &ka[0x1c..0x1c + 18] == b"SANGFORSCSIPCLIENT";
    println!(
        "{}",
        if ok_ka {
            format!("✅ 保活帧: 0x45头+0x1c布局+SANGFORSCSIPCLIENT 载荷 ({}B)", ka.len())
        } else {
            "❌ 保活帧异常".to_string()
        }
    );
}

fn cmd_test_tun(args: &[String]) -> Result<()> {
    let ip = arg_value(args, "--ip");
    let mtu: usize = arg_value(args, "--mtu")
        .and_then(|v| v.parse().ok())
        .unwrap_or(1400);
    let seconds: f64 = arg_value(args, "--seconds")
        .and_then(|v| v.parse().ok())
        .unwrap_or(10.0);
    let routes = flag_values(args, "--route");
    println!("开始创建 TunnelDevice ...");
    let tun = tun::TunnelDevice::open()?;
    if let Some(ip) = &ip {
        netconfig::configure_interface(&tun.interface_name, ip, mtu)?;
        println!(
            "✅ {} = {ip}, mtu {mtu} (点对点同 IP, 与线上 utun4 形态一致)",
            tun.interface_name
        );
        for r in &routes {
            netconfig::add_route(r, &tun.interface_name)?;
            println!("✅ 路由 {r} → {}", tun.interface_name);
        }
    }
    println!("⏳ 监听 {seconds}s ... (从另一终端 ping 该网段即可看到包)");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs_f64(seconds);
    let mut count = 0usize;
    while std::time::Instant::now() < deadline {
        let mut pfd = [sys::PollFd {
            fd: tun.fd(),
            events: sys::POLLIN,
            revents: 0,
        }];
        if sys::poll_wait(&mut pfd, 500)? == 0 || pfd[0].revents & sys::POLLIN == 0 {
            continue;
        }
        if let Some((family, pkt)) = tun.read_packet()? {
            if pkt.is_empty() {
                continue;
            }
            count += 1;
            println!(
                "📦 #{count} {}B af={family} [{}]",
                pkt.len(),
                hexutil::hex_prefix(&pkt, 24)
            );
        }
    }
    println!("完成, 共 {count} 包");
    Ok(())
}

fn cmd_probe_agent(args: &[String]) -> Result<()> {
    let mut port: u16 = 54530;
    let mut rest: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--port" && i + 1 < args.len() {
            port = args[i + 1].parse().map_err(|_| {
                EcError::Protocol(format!("--port 非法: {}", args[i + 1]))
            })?;
            i += 2;
        } else {
            rest.push(args[i].clone());
            i += 1;
        }
    }
    let Some(op) = rest.first() else {
        println!("用法: probe-agent [--port N] <op> [arg1 arg2 ...]  (需官方客户端在运行)");
        return Ok(());
    };
    println!("GET /ECAgent?op={op} ...");
    let resp = agent_probe::get(port, op, &rest[1..], "", 5)?;
    println!("{}", netconfig::truncate(&resp, 2000));
    Ok(())
}

fn cmd_connect(args: &[String]) -> Result<()> {
    if args.len() < 2 {
        println!("用法: connect <host> <port> [--seconds N] [--session-hex 16字节hex]");
        return Ok(());
    }
    let host = args[0].clone();
    let port: u16 = args[1]
        .parse()
        .map_err(|_| EcError::Protocol(format!("端口非法: {}", args[1])))?;
    let seconds: f64 = arg_value(args, "--seconds")
        .and_then(|v| v.parse().ok())
        .unwrap_or(60.0);
    let session16 = match arg_value(args, "--session-hex") {
        Some(hex) => decode_session16(&hex)?,
        None => [0u8; 16],
    };
    let mut ec = session::Session::new(&host, port);
    for kind in [Kind::Command, Kind::Uplink, Kind::Downlink] {
        ec.connect_channel(kind)?;
        ec.handshake_channel(kind, &session16, None)?;
    }
    println!("⏳ 读握手响应 {seconds}s ...");
    for kind in [Kind::Command, Kind::Uplink, Kind::Downlink] {
        match ec.read_handshake_reply(
            kind,
            std::time::Duration::from_secs(10),
            std::time::Duration::from_secs(3),
        ) {
            Ok((sh, confirm)) => {
                println!(
                    "[{}] ServerHello {}B: {}...",
                    kind.label(),
                    sh.len(),
                    hexutil::hex_prefix(&sh, 16)
                );
                if confirm.is_empty() {
                    println!("[{}] ⏳ 暂无 AABB 确认", kind.label());
                } else {
                    println!(
                        "[{}] ✅ 确认帧 {}B: {}",
                        kind.label(),
                        confirm.len(),
                        hexutil::hex_encode(&confirm)
                    );
                }
            }
            Err(e) => println!("[{}] 读应答失败: {e}", kind.label()),
        }
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs_f64(seconds);
    while std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    ec.close_all();
    Ok(())
}

/// 从保存的 rclist.csp 推导路由(离线核对用): ecnative routes <rclist.xml>
fn cmd_routes(args: &[String]) -> Result<()> {
    let path = args.first().cloned().unwrap_or_else(|| {
        println!("用法: routes <rclist.xml>   # 打印门户推导出的隧道路由");
        String::new()
    });
    if path.is_empty() {
        return Ok(());
    }
    let xml = std::fs::read_to_string(&path)
        .map_err(|e| EcError::Sys(format!("读取 {path}"), e))?;
    if has_flag(args, "--clash") { print!("{}", portal::clash_fragment(&xml)); return Ok(()); }
    let routes = portal::route_list(&xml);
    for route in &routes {
        println!("{route}");
    }
    println!("# 共 {} 条；DNS 覆盖 {} 条", routes.len(), portal::dns_overrides(&xml).len());
    Ok(())
}

fn cmd_up(args: &[String]) -> Result<()> {
    if args.len() < 2
        || arg_value(args, "--session-hex").is_none() && !has_flag(args, "--login")
    {
        println!("{USAGE}");
        // 参数错误必须以非 0 退出: 上层(应用/助手)靠退出码区分"正常到点结束"和"失败"。
        return Err(EcError::Protocol(
            "参数不完整: 需要 <host> <port>, 并指定 --login 或 --session-hex".into(),
        ));
    }
    let host = args[0].clone();
    let port: u16 = args[1]
        .parse()
        .map_err(|_| EcError::Protocol(format!("端口非法: {}", args[1])))?;

    // --login: 自动登录拿专属 TwfID(账号密码由应用通过 --user/--password 或
    // 环境变量 ECNATIVE_PASSWORD 传入; 不再读取官方客户端的配置文件)
    let connect_started = std::time::Instant::now();
    let mut session_hex = arg_value(args, "--session-hex").unwrap_or_default();
    let mut _login_lease = None;
    let mut portal_resources: Option<String> = None;
    let mut dns_overrides: Vec<(String, String)> = Vec::new();
    if has_flag(args, "--login") {
        let user = arg_value(args, "--user").unwrap_or_default();
        let password = arg_value(args, "--password")
            .or_else(|| std::env::var("ECNATIVE_PASSWORD").ok())
            .unwrap_or_default();
        if user.is_empty() || password.is_empty() {
            return Err(EcError::Protocol(
                "缺少登录凭据: 需要 --user/--password(或环境变量 ECNATIVE_PASSWORD)".into(),
            ));
        }
        println!("[login] 正在登录 {host}:{port} ...");
        let result = login::login(&host, port, &user, &password, 15.0)?;
        let twf = result.token;
        portal_resources = result.resources;
        _login_lease = Some(login::LoginLease::new(&host, port, &twf));
        session_hex = hexutil::hex_encode(twf.as_bytes());
        println!("[login] ✅ TwfID={twf} (已预热, 直接进入隧道协商)");
    }

    let seconds: f64 = arg_value(args, "--seconds")
        .and_then(|v| v.parse().ok())
        .unwrap_or(3600.0);
    // 路由来源优先级: 显式 --route > 门户下发(rclist.csp) > 内置兜底。
    // 门户里的 L3VPN 地址区间才是官方客户端实际安装的路由表, 缺一段就会
    // 出现"隧道通了但某个内网网站打不开"。
    let mut routes = flag_values(args, "--route");
    if routes.is_empty() {
        if let Some(xml) = &portal_resources {
            routes = portal::route_list(xml);
            dns_overrides = portal::dns_overrides(xml);
            if !dns_overrides.is_empty() {
                println!("[routes] 门户 DNS 映射 {} 条(如 {} → {})",
                    dns_overrides.len(), dns_overrides[0].0, dns_overrides[0].1);
            }
            println!("[routes] 按门户下发推导 {} 条路由", routes.len());
        }
    }
    if routes.is_empty() {
        println!("[routes-warning] 未取到门户地址区间, 回退内置网段");
        routes = DEFAULT_ROUTES.iter().map(|s| s.to_string()).collect();
    }
    let session16 = decode_session16(&session_hex)?;
    let token = token_from_session16(&session16)?;
    let dry = has_flag(args, "--dry-run") || !sys::is_root();
    if !sys::is_root() && !has_flag(args, "--dry-run") {
        println!("[提示] 非 root: 自动 dry-run(真正转发流量请 sudo)");
    }

    let probe_tcp = arg_value(args, "--probe-tcp").map(|value| {
        let endpoint: std::net::SocketAddrV4 = value.parse()
            .map_err(|_| EcError::Protocol("--probe-tcp 需要 IPv4:端口".into()))?;
        if endpoint.port() == 0 {
            return Err(EcError::Protocol("--probe-tcp 端口不能为 0".into()));
        }
        Ok((u32::from(*endpoint.ip()), endpoint.port()))
    }).transpose()?;
    let cfg = tunnel_client::Config {
        host,
        port,
        session_hex,
        session_token: token,
        routes,
        host_overrides: dns_overrides,
        mtu: 1400,
        vip_override: arg_value(args, "--vip"),
        dry_run: dry,
        probe_tcp,
    };
    println!("[routes] 本次将安装 {} 条路由", cfg.routes.len());
    let mut client = TunnelClient::new(cfg);
    sys::install_sigint();
    let phase_started = std::time::Instant::now();
    client.negotiate()?;
    println!("[timing] negotiate={}ms", phase_started.elapsed().as_millis());
    let phase_started = std::time::Instant::now();
    client.bring_up_device()?;
    println!("[timing] device_routes_dns={}ms total_ready={}ms", phase_started.elapsed().as_millis(), connect_started.elapsed().as_millis());
    // Ctrl-C: 信号处理器只置原子标志, run 循环每轮检查后优雅清理
    if seconds > 0.0 {
        println!("[up] 进入转发循环 {seconds}s (Ctrl-C 退出, 自动清理路由)");
    } else {
        println!("[up] 进入转发循环 永久保持 (Ctrl-C 退出, 自动清理路由)");
    }
    let result = client.run(seconds);
    client.cleanup();
    match result {
        Err(EcError::Io(e) | EcError::Sys(_, e))
            if sys::sigint_received() && e.kind() == std::io::ErrorKind::Interrupted =>
        {
            println!("[exit] 测试已取消");
            Ok(())
        }
        result => result,
    }
}

fn main() {
    // #[FIX] Swift 版从未处理 SIGPIPE: 服务器断开后一次 send 就把进程打死,
    // 来不及清理路由。启动即忽略(每个 socket 另配 SO_NOSIGPIPE 双保险)。
    sys::ignore_sigpipe();

    let args: Vec<String> = std::env::args().skip(1).collect();
    let code: Result<i32> = match args.first().map(|s| s.as_str()) {
        None => {
            println!("{USAGE}");
            Ok(0)
        }
        Some("up") => cmd_up(&args[1..]).map(|_| 0),
        Some("routes") => cmd_routes(&args[1..]).map(|_| 0),
        Some("connect") => cmd_connect(&args[1..]).map(|_| 0),
        Some("test-tun") => cmd_test_tun(&args[1..]).map(|_| 0),
        Some("test-rc4") => Ok(cmd_test_rc4()),
        Some("demo-frame") => {
            cmd_demo_frame();
            Ok(0)
        }
        Some("probe-agent") => cmd_probe_agent(&args[1..]).map(|_| 0),
        Some(_) => {
            println!("{USAGE}");
            Ok(1)
        }
    };
    match code {
        Ok(0) => {}
        Ok(c) => std::process::exit(c),
        Err(e) => {
            eprintln!("❌ {e}");
            std::process::exit(1);
        }
    }
}
