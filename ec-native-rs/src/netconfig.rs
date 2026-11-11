//! 接口/路由配置 —— 原型阶段直接调用系统工具, 与原 svpnservice 行为一致
//! (其字符串表里有 "ifconfig " / "route to %s via %s" / "pfctl -evf")。
//! 稳定后可替换为纯 syscall: ioctl(SIOCSIFADDR) + route(4) socket。

use std::process::Command;

use crate::error::{EcError, Result};

pub fn run(cmd: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(cmd)
        .args(args)
        .output()
        .map_err(|e| EcError::Sys(format!("spawn {cmd}"), e))?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if !out.status.success() {
        return Err(EcError::Protocol(format!(
            "{cmd} {} 失败: {}",
            args.join(" "),
            truncate(&text, 200)
        )));
    }
    Ok(text)
}

/// utun 设为点对点, 本端和对端都是 VIP(线上 utun4 即 `inet 2.0.0.23 --> 2.0.0.23`)
pub fn configure_interface(name: &str, ip: &str, mtu: usize) -> Result<()> {
    run("/sbin/ifconfig", &[name, "inet", ip, ip, "up"])?;
    run("/sbin/ifconfig", &[name, "mtu", &mtu.to_string()])?;
    Ok(())
}

/// `route add` 的“已存在”只表示冲突，调用方必须再核对接口归属。
pub fn is_route_exists_error(text: &str) -> bool {
    let lower = text.to_lowercase();
    lower.contains("file exists") || lower.contains("already exists") || lower.contains("eexist")
}

/// 接口路由: route add -net <cidr> -interface <utun> (点对点设备无需网关;
/// 实测带网关参数报 "invalid mask", RESEARCH.md §2.12)
///
/// 返回 true 表示本次新装(退出时需要删除), false 表示已存在(复用, 退出时不动它,
/// 否则会把官方客户端或上次残留的路由一起删掉)。
pub fn add_route(cidr: &str, iface: &str) -> Result<bool> {
    let out = std::process::Command::new("/sbin/route")
        .args(["add", "-net", cidr, "-interface", iface])
        .output()
        .map_err(|e| EcError::Sys("spawn /sbin/route".to_string(), e))?;
    if out.status.success() {
        return Ok(true);
    }
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if is_route_exists_error(&text) {
        verify_existing_route(cidr, iface)?;
        return Ok(false);
    }
    Err(EcError::Protocol(format!(
        "/sbin/route add -net {cidr} -interface {iface} 失败: {}",
        truncate(&text, 200)
    )))
}

fn verify_route_interface(output: &str, cidr: &str, iface: &str) -> Result<()> {
    let actual = output.lines().find_map(|line| line.trim().strip_prefix("interface:").map(str::trim));
    match actual {
        Some(actual) if actual == iface => Ok(()),
        Some(actual) => Err(EcError::Protocol(format!(
            "路由冲突: {cidr} 已指向 {actual}，当前隧道为 {iface}；请先断开其他 VPN"))),
        None => Err(EcError::Protocol(format!("无法确认既有路由 {cidr} 的接口归属"))),
    }
}

fn verify_existing_route(cidr: &str, iface: &str) -> Result<()> {
    let output = run("/sbin/route", &["-n", "get", "-net", cidr])?;
    verify_route_interface(&output, cidr, iface)
}

pub fn delete_route(cidr: &str, iface: &str) {
    if verify_existing_route(cidr, iface).is_ok() {
        let _ = run("/sbin/route", &["delete", "-net", cidr, "-interface", iface]);
    } else {
        println!("[route] 跳过清理 {cidr}: 路由已变化或无法确认接口 {iface}");
    }
}

// MARK: - 门户 DNS 映射(/etc/hosts 覆盖)

/// 网关会为资源域名指定解析结果(`<Dns data="...">`), 公网 DNS 未必给出同一个地址。
/// 官方客户端用自带的 DNS 模块应答这些名字; 这里改为在本机解析结果与门户不一致时,
/// 写一小段带标记的 hosts 记录, 断开时原样删除, 正常路径下不产生任何改动。
pub const HOSTS_PATH: &str = "/etc/hosts";
pub const HOSTS_BEGIN: &str = "# >>> ECNative VPN (auto) >>>";
pub const HOSTS_END: &str = "# <<< ECNative VPN (auto) <<<";

/// 去掉本客户端曾写入的整段标记内容(其余行原样保留)。
pub fn strip_hosts_block(content: &str) -> String {
    let mut out = String::new();
    let mut inside = false;
    for line in content.lines() {
        if line.trim() == HOSTS_BEGIN {
            inside = true;
            continue;
        }
        if line.trim() == HOSTS_END {
            inside = false;
            continue;
        }
        if !inside {
            out.push_str(line);
            out.push('\n');
        }
    }
    // 去掉因删除而产生的多余空行结尾, 但保留文件本身的最后一个换行
    while out.ends_with("\n\n") {
        out.pop();
    }
    out
}

/// 生成覆盖块; `diverged` 为"本机解析与门户不一致"的域名列表。
pub fn hosts_block(diverged: &[(String, String)]) -> String {
    if diverged.is_empty() {
        return String::new();
    }
    let mut block = String::from(HOSTS_BEGIN);
    block.push('\n');
    for (domain, ip) in diverged {
        block.push_str(&format!("{ip}\t{domain}\n"));
    }
    block.push_str(HOSTS_END);
    block.push('\n');
    block
}

/// 本机解析出的 IPv4 集合。门户映射是唯一权威答案: 只要本机解析不止一个地址
/// 或与门户不同, 浏览器就可能挑到走不通的那个(常见于双线资源), 需要钉住。
fn resolved_ipv4(domain: &str) -> Vec<String> {
    use std::net::ToSocketAddrs;
    match (domain, 0u16).to_socket_addrs() {
        Ok(addrs) => addrs
            .filter_map(|addr| match addr.ip() {
                std::net::IpAddr::V4(v4) => Some(v4.to_string()),
                _ => None,
            })
            .collect(),
        Err(_) => Vec::new(),
    }
}

/// DNS runs concurrently under one deadline. Timed-out lookups conservatively
/// pin the portal's address; detached resolver threads never mutate hosts.
fn divergent_mappings(mappings: &[(String, String)], timeout: std::time::Duration) -> Vec<(String, String)> {
    divergent_mappings_with(mappings, timeout, resolved_ipv4)
}

fn divergent_mappings_with(mappings: &[(String, String)], timeout: std::time::Duration,
    resolve: fn(&str) -> Vec<String>) -> Vec<(String, String)> {
    let (send, recv) = std::sync::mpsc::channel();
    let deadline = std::time::Instant::now() + timeout;
    let mut matched = vec![false; mappings.len()];
    // Limit resolver fanout even for unexpectedly large resource lists.
    let jobs = std::sync::Arc::new(std::sync::Mutex::new(
        mappings.iter().enumerate().map(|(i, (domain, ip))| (i, domain.clone(), ip.clone())).collect::<std::collections::VecDeque<_>>()));
    for _ in 0..mappings.len().min(8) {
        let jobs = jobs.clone();
        let send = send.clone();
        std::thread::spawn(move || loop {
            if std::time::Instant::now() >= deadline { break; }
            let Some((index, domain, ip)) = jobs.lock().unwrap().pop_front() else { break; };
            let ips = resolve(&domain);
            if send.send((index, ips.len() == 1 && ips[0] == ip)).is_err() { break; }
        });
    }
    drop(send);
    while let Ok((index, equal)) = recv.recv_timeout(deadline.saturating_duration_since(std::time::Instant::now())) {
        matched[index] = equal;
    }
    mappings.iter().enumerate().filter(|(i, _)| !matched[*i]).map(|(_, m)| m.clone()).collect()
}

fn write_hosts(content: &str) -> Result<()> {
    let temp = format!("{HOSTS_PATH}.ecnative.tmp");
    std::fs::write(&temp, content.as_bytes())
        .map_err(|e| EcError::Sys(format!("写入 {temp}"), e))?;
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(0o644));
    std::fs::rename(&temp, HOSTS_PATH)
        .map_err(|e| EcError::Sys(format!("替换 {HOSTS_PATH}"), e))?;
    Ok(())
}

fn read_hosts() -> Result<String> {
    std::fs::read_to_string(HOSTS_PATH).map_err(|e| EcError::Sys(format!("读取 {HOSTS_PATH}"), e))
}

/// 清理历史残留(上次异常退出可能留下标记块), 返回是否改动。
pub fn clear_host_overrides() -> Result<bool> {
    let current = read_hosts()?;
    let cleaned = strip_hosts_block(&current);
    if cleaned == current {
        return Ok(false);
    }
    write_hosts(&cleaned)?;
    Ok(true)
}

/// 按门户映射写入必要的 hosts 记录, 返回实际写入的条目数。
pub fn apply_host_overrides(mappings: &[(String, String)]) -> Result<usize> {
    let base = strip_hosts_block(&read_hosts()?);
    let diverged = divergent_mappings(mappings, std::time::Duration::from_millis(800));
    let mut content = base.clone();
    if !diverged.is_empty() {
        if !content.ends_with('\n') {
            content.push('\n');
        }
        content.push_str(&hosts_block(&diverged));
    }
    if content != base {
        write_hosts(&content)?;
    }
    Ok(diverged.len())
}

pub fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let t: String = s.chars().take(n).collect();
        format!("{t}…")
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn route_exists_errors_are_recognized() {
        assert!(super::is_route_exists_error(
            "route: writing to routing socket: File exists"));
        assert!(super::is_route_exists_error("add net 10.0.0.0: gateway utun4: File exists"));
        assert!(!super::is_route_exists_error("route: bad address: 1.2.3"));
        assert!(!super::is_route_exists_error(""));
    }

    #[test]
    fn hosts_block_is_reversible_and_empty_when_not_needed() {
        let base = "127.0.0.1 localhost\n";
        assert_eq!(super::hosts_block(&[]), "");
        let block = super::hosts_block(&[("pmos.example".into(), "10.1.2.3".into())]);
        assert!(block.starts_with(super::HOSTS_BEGIN));
        assert!(block.contains("10.1.2.3\tpmos.example"));
        let merged = format!("{base}{block}");
        assert_eq!(super::strip_hosts_block(&merged), base);
        assert_eq!(super::strip_hosts_block(base), base);
    }

    #[test]
    fn truncate_multibyte() {
        assert_eq!(super::truncate("hello", 10), "hello");
        assert_eq!(super::truncate("0123456789abcdef", 5), "01234…");
        assert_eq!(super::truncate("中文测试字符串", 2), "中文…");
    }
}

/// Darwin route(4), layouts from the local SDK's net/route.h and net/if_dl.h.
/// One socket serves all additions; the sequence-matched kernel ACK decides ownership.
pub struct RouteSocket {
    fd: std::os::fd::OwnedFd,
    seq: i32,
}
extern "C" { fn if_nametoindex(name: *const std::os::raw::c_char) -> u32; }
fn route_message(cidr: &str, index: u16, seq: i32) -> Result<Vec<u8>> {
    let (ip, prefix) = cidr.split_once('/').ok_or_else(|| EcError::Protocol("路由缺少 CIDR 前缀".into()))?;
    let ip: std::net::Ipv4Addr = ip.parse().map_err(|_| EcError::Protocol("路由 IPv4 无效".into()))?;
    let prefix: u32 = prefix.parse().map_err(|_| EcError::Protocol("路由前缀无效".into()))?;
    if prefix > 32 { return Err(EcError::Protocol("路由前缀超出范围".into())); }
    let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
    let mut msg = vec![0u8; 92 + 16 + 20 + 16];
    let len = msg.len() as u16;
    msg[..2].copy_from_slice(&len.to_ne_bytes());
    msg[2] = 5; // RTM_VERSION
    msg[3] = 1; // RTM_ADD
    msg[4..6].copy_from_slice(&index.to_ne_bytes());
    let flags: i32 = 0x1 | 0x800 | if prefix == 32 { 4 } else { 0 }; // UP|STATIC|HOST
    msg[8..12].copy_from_slice(&flags.to_ne_bytes());
    msg[12..16].copy_from_slice(&7i32.to_ne_bytes()); // DST|GATEWAY|NETMASK
    msg[16..20].copy_from_slice(&(std::process::id() as i32).to_ne_bytes());
    msg[20..24].copy_from_slice(&seq.to_ne_bytes());
    msg[92] = 16; msg[93] = 2; // sockaddr_in, AF_INET
    msg[96..100].copy_from_slice(&(u32::from(ip) & mask).to_be_bytes());
    msg[108] = 20; msg[109] = 18; // sockaddr_dl, AF_LINK
    msg[110..112].copy_from_slice(&index.to_ne_bytes());
    msg[128] = 16; msg[129] = 2;
    msg[132..136].copy_from_slice(&mask.to_be_bytes());
    Ok(msg)
}
impl RouteSocket {
    pub fn open() -> Result<Self> {
        use std::os::fd::FromRawFd;
        if std::env::var_os("ECNATIVE_ROUTE_CLI").is_some() {
            return Err(EcError::Protocol("已选择 route CLI".into()));
        }
        let fd = unsafe { crate::sys::socket(17, 3, 0) }; // PF_ROUTE, SOCK_RAW
        if fd < 0 { return Err(std::io::Error::last_os_error().into()); }
        Ok(Self { fd: unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) }, seq: 0 })
    }
    pub fn add(&mut self, cidr: &str, iface: &str) -> Result<bool> {
        use std::os::fd::AsRawFd;
        let name = std::ffi::CString::new(iface).map_err(|_| EcError::Protocol("接口名含 NUL".into()))?;
        let index = unsafe { if_nametoindex(name.as_ptr()) };
        if index == 0 || index > u16::MAX as u32 { return Err(EcError::Protocol("路由接口不存在".into())); }
        self.seq = self.seq.wrapping_add(1);
        let msg = route_message(cidr, index as u16, self.seq)?;
        let fd = self.fd.as_raw_fd();
        let n = unsafe { crate::sys::write(fd, msg.as_ptr().cast(), msg.len()) };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(17) {
                verify_existing_route(cidr, iface)?;
                return Ok(false);
            }
            return Err(e.into());
        }
        if n as usize != msg.len() { return Err(EcError::Protocol("路由消息短写".into())); }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            if std::time::Instant::now() >= deadline { return Err(EcError::Timeout("路由 ACK 超时".into())); }
            if !crate::sys::poll_readable(fd, 100)? { continue; }
            let mut reply = [0; 8192];
            let n = crate::sys::read_fd(fd, &mut reply)?;
            if n < 92 || reply[2] != 5 || reply[3] != 1 || reply[16..24] != msg[16..24] { continue; }
            let errno = i32::from_ne_bytes(reply[24..28].try_into().unwrap());
            return match errno {
                0 => Ok(true),
                17 => { verify_existing_route(cidr, iface)?; Ok(false) },
                code => Err(std::io::Error::from_raw_os_error(code).into()),
            };
        }
    }
}

#[cfg(test)]
mod speed_tests {
    use super::*;
    #[test]
    fn existing_route_on_other_vpn_cannot_be_reported_ready() {
        assert!(verify_route_interface(" interface: utun4\n", "192.0.2.0/24", "utun4").is_ok());
        let error = verify_route_interface(" interface: utun4\n", "192.0.2.0/24", "utun7").unwrap_err();
        assert!(error.to_string().contains("路由冲突"));
        assert!(verify_route_interface("no interface", "192.0.2.0/24", "utun7").is_err());
    }

    #[test]
    fn route_wire_layout_and_network_normalization() {
        let msg = route_message("192.0.2.99/24", 7, 42).unwrap();
        assert_eq!(msg.len(), 144);
        assert_eq!(u16::from_ne_bytes(msg[..2].try_into().unwrap()), 144);
        assert_eq!(&msg[96..100], &[192, 0, 2, 0]);
        assert_eq!(&msg[132..136], &[255, 255, 255, 0]);
        assert_eq!(&msg[110..112], &7u16.to_ne_bytes());
        assert_eq!(&route_message("0.0.0.0/0", 1, 1).unwrap()[132..136], &[0; 4]);
        assert_eq!(&route_message("192.0.2.1/32", 1, 1).unwrap()[132..136], &[255; 4]);
        assert!(route_message("192.0.2.1/33", 1, 1).is_err());
        assert!(route_message("bad/24", 1, 1).is_err());
    }
    #[test]
    fn slow_dns_has_one_shared_budget_and_pins_unresolved_names() {
        fn resolver(domain: &str) -> Vec<String> {
            if domain == "slow" { std::thread::sleep(std::time::Duration::from_millis(300)); }
            vec!["192.0.2.1".into()]
        }
        let mappings = vec![("slow".into(), "192.0.2.1".into()), ("fast".into(), "192.0.2.1".into()), ("different".into(), "192.0.2.2".into())];
        let started = std::time::Instant::now();
        let result = divergent_mappings_with(&mappings, std::time::Duration::from_millis(60), resolver);
        assert!(started.elapsed() < std::time::Duration::from_millis(250));
        assert_eq!(result, vec![mappings[0].clone(), mappings[2].clone()]);
        assert!(divergent_mappings_with(&[], std::time::Duration::from_secs(1), resolver).is_empty());
    }
}
