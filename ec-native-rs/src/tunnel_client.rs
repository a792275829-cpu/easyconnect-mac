//! 隧道客户端引擎 —— 把协议各层组装成可用的 VPN 客户端:
//!   1. t0 建联+握手 → 收 SEND_IP → 解析虚拟 IP
//!   2. t5(上行)/t6(下行) 建联+握手; 携带 SEND_IP 分配的地址(以 40B AABB 确认帧为判据)
//!   3. 创建 utun(root), 配 VIP/MTU/路由; 无 root 时 dry-run(只收发打印)
//!   4. 转发循环: t6→IPCPX 解码→utun; utun→IPCPX→t5; 数据保活 31s/下行接收空闲 61s 局部恢复 + 命令通道空闲心跳 35s / 会话心跳 6s; SIGINT 优雅清理
//!
//! 与 Swift 版的关键差异:
//!   * 无任何后台线程/定时器 —— 所有心跳由 poll 循环按截止期驱动(消除数据竞争)
//!   * t0 命令帧带重组+重同步(TCP 分段不再破坏 40B 对齐)
//!   * SIGINT 经原子标志在循环中检查, Ctrl-C 真正可退出并清理路由

use std::time::{Duration, Instant};

use crate::error::{EcError, Result};
use crate::frame::{self, format_ip, parse_ip, MAGIC};
use crate::hexutil::hex_decode;
use crate::health::{Health, Action as HealthAction};
use crate::ipcpx::{
    self, make_cmd_heartbeat, make_keepalive, parse_command, scan_send_ip, StreamDecoder,
};
use crate::netconfig;
use crate::session::{Kind, Session};
use crate::sys;
use crate::tun::TunnelDevice;

/// dry-run 数据面验证的探测目标(内网 git 服务器, RESEARCH.md 实测)
const PROBE_DST: u32 = 0xAC12_5366; // 172.18.83.102
const COMMAND_IDLE_INTERVAL: Duration = Duration::from_secs(35);
const SESSION_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(6);
const STATS_INTERVAL: Duration = Duration::from_secs(15);
const PROBE_INTERVAL: Duration = Duration::from_secs(5);
const CMD_FRAME_LEN: usize = 40;

pub struct Config {
    pub host: String,
    pub port: u16,
    pub session_hex: String,    // 32 hex 字符(16B 令牌)
    pub session_token: String,  // 16 字符 ASCII 形式(同一数据的文本表示)
    pub routes: Vec<String>,    // CIDR 列表
    pub host_overrides: Vec<(String, String)>, // 门户 DNS 映射(域名, IP)
    pub mtu: usize,
    pub vip_override: Option<String>,
    pub dry_run: bool,
    pub probe_tcp: Option<(u32, u16)>,
}

#[derive(Default)]
struct Stats {
    rx: usize,
    tx: usize,
    rx_bytes: usize,
    tx_bytes: usize,
    max_uplink_ms: u128,
    max_downlink_ms: u128,
}

pub struct TunnelClient {
    cfg: Config,
    session: Session,
    decoder: StreamDecoder,
    tun: Option<TunnelDevice>,
    vip: u32,
    lan_ip: u32,
    negotiated_vip: Option<String>,
    stats: Stats,
    health: Health,
    last_cmd_activity: Instant,
    last_tick: Instant,
    last_probe: Instant,
    probe_count: u32,
    timq4_due: Option<Instant>,
    timq_seq: u32,
    last_timq: Option<Instant>,
    cmd_reasm: Vec<u8>,
    installed_routes: Vec<String>,
    down_pending: crate::pending::Pending,
    queued_io: bool,
    probe_marker: Option<(u64, Duration)>,
    icmp_diagnostics: usize,
    data_recoveries: u8,
    last_data_recovery: Instant,
    session_started: Instant,
}

impl TunnelClient {
    pub fn new(cfg: Config) -> TunnelClient {
        TunnelClient {
            session: Session::new(&cfg.host, cfg.port),
            decoder: StreamDecoder::new(),
            tun: None,
            vip: 0,
            lan_ip: 0,
            negotiated_vip: None,
            stats: Stats::default(),
            health: Health::new(sys::continuous_now()),
            last_cmd_activity: Instant::now(),
            last_tick: Instant::now(),
            last_probe: Instant::now(),
            probe_count: 0,
            timq4_due: None,
            timq_seq: 0x12e159,
            last_timq: None,
            cmd_reasm: Vec::new(),
            installed_routes: Vec::new(),
            down_pending: crate::pending::Pending::default(),
            queued_io: false,
            probe_marker: None,
            icmp_diagnostics: 0,
            data_recoveries: 0,
            last_data_recovery: Instant::now(),
            session_started: Instant::now(),
            cfg,
        }
    }

    #[allow(dead_code)] // 保留为公共读取接口(与 Swift negotiatedVIP 对位)
    pub fn negotiated_vip(&self) -> Option<&str> {
        self.negotiated_vip.as_deref()
    }

    /// 阶段 1+2: 建联、SEND_IP 地址协商、数据通道确认
    pub fn negotiate(&mut self) -> Result<()> {
        let session16 = decode_session16(&self.cfg.session_hex)?;
        // 先保持会话通道和命令通道，得到 SEND_IP 地址后再建立数据通道。
        self.session.handshake_session_channel(&self.cfg.session_token)?;
        self.session.connect_channel(Kind::Command)?;
        self.session.handshake_channel(Kind::Command, &session16, None)?;
        // Official type4 has no explicit delay; retain the diagnostic override.
        let delay = std::env::var("ECNATIVE_TIMQ_DELAY_MS").ok()
            .and_then(|s| s.parse::<u64>().ok()).unwrap_or(0).min(10_000);
        self.timq4_due = Some(Instant::now() + Duration::from_millis(delay));
        let sip = self.wait_for_control_setup(Duration::from_secs(20))?;
        self.session.data_tunnel_tail = sip.vip.swap_bytes();
        self.lan_ip = sip.lan_ip;
        self.vip = match &self.cfg.vip_override {
            Some(vip) => parse_ip(vip).ok_or_else(|| EcError::Protocol(
                format!("--vip 格式非法: {vip} (期望 A.B.C.D)")))?,
            None => sip.vip,
        };
        println!("[up] SEND_IP tapIP={} lanIP={} → 数据隧道地址=0x{:08x}",
            format_ip(sip.vip), format_ip(sip.lan_ip), self.session.data_tunnel_tail);
        self.negotiated_vip = Some(format_ip(self.vip));
        println!("[up] ✅ VIP={}", self.negotiated_vip.as_deref().unwrap_or("?"));

        // t0 心跳(带令牌)
        self.session
            .send_raw(Kind::Command, &make_cmd_heartbeat(&self.cfg.session_token))?;
        self.last_cmd_activity = Instant::now();
        println!("[up] 已发 t0 心跳(带令牌)");

        // 先取得服务器分配的 tapIP，再创建数据隧道；不发送猜测地址或重复隧道。
        for kind in [Kind::Uplink, Kind::Downlink] {
            self.session.connect_channel(kind)?;
            self.session.handshake_channel(kind, &session16, None)?;
        }
        for kind in [Kind::Uplink, Kind::Downlink] {
            self.session.read_tunnel_confirmation(kind)?;
            println!("[up] {} 已确认", kind.label());
        }
        self.verify_data_plane()?;
        Ok(())
    }

    /// Poll both control sockets together. ACKQ is observational; only a complete
    /// SEND_IP authorizes the data channels. Keep fragments until the next read.
    fn wait_for_control_setup(&mut self, timeout: Duration) -> Result<ipcpx::SendIP> {
        let started = Instant::now();
        let deadline = started + timeout;
        let mut command = Vec::new();
        let mut session = Vec::new();
        let mut logged_hello = false;
        let mut logged_ack = false;
        loop {
            if sys::sigint_received() {
                return Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "协商已取消").into());
            }
            self.control_heartbeat_tick()?;
            if command.len() >= crate::fake_tls::SERVER_ACK_LEN {
                if !logged_hello {
                    println!("[up] t0 ServerHello 122B");
                    logged_hello = true;
                }
                if let Some(sip) = scan_send_ip(&command[crate::fake_tls::SERVER_ACK_LEN..]) {
                    println!("[timing] control_setup={}ms", started.elapsed().as_millis());
                    return Ok(sip);
                }
            }
            if Instant::now() >= deadline {
                return Err(EcError::Protocol("未收到完整 SEND_IP，无法建立数据通道".into()));
            }
            let mut fds = [
                sys::PollFd { fd: self.session.channel_fd(Kind::Command)?, events: sys::POLLIN, revents: 0 },
                sys::PollFd { fd: self.session.channel_fd(Kind::Session)?, events: sys::POLLIN, revents: 0 },
            ];
            let wait = self.timq4_due.unwrap_or(deadline).min(deadline)
                .saturating_duration_since(Instant::now()).as_millis().clamp(1, 100) as i32;
            if unsafe { sys::poll(fds.as_mut_ptr(), 2, wait) } < 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() == std::io::ErrorKind::Interrupted { continue; }
                return Err(error.into());
            }
            for (index, fd) in fds.iter().enumerate() {
                if fd.revents == 0 { continue; }
                let mut bytes = [0; 16384];
                let n = sys::read_fd(fd.fd, &mut bytes)?;
                if n == 0 { return Err(EcError::Protocol("协商时控制通道关闭".into())); }
                let buffer = if index == 0 { &mut command } else { &mut session };
                if buffer.len() + n > 256 * 1024 { return Err(EcError::Protocol("控制通道缓冲超限".into())); }
                buffer.extend_from_slice(&bytes[..n]);
                if index == 0 { self.last_cmd_activity = Instant::now(); }
                if index == 1 && !logged_ack && session.len() > crate::fake_tls::SERVER_ACK_LEN {
                    println!("[up] 第4通道应答已收到");
                    logged_ack = true;
                }
            }
        }
    }

    /// 轮询等待 SEND_IP(带截止期; 累积缓冲不截断, 修复 Swift 版可能丢跨界帧的问题)
    #[cfg(test)]
    fn wait_for_send_ip(&mut self, initial: &[u8], timeout: Duration) -> Result<Option<ipcpx::SendIP>> {
        let mut acc = initial.to_vec();
        if let Some(sip) = scan_send_ip(&acc) {
            return Ok(Some(sip));
        }
        let deadline = Instant::now() + timeout;
        let fd = self.session.channel_fd(Kind::Command)?;
        while Instant::now() < deadline {
            if sys::sigint_received() {
                return Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "协商已取消").into());
            }
            let ms = deadline.saturating_duration_since(Instant::now()).as_millis().clamp(1, 100) as i32;
            if !sys::poll_readable(fd, ms)? {
                continue;
            }
            let mut tmp = vec![0u8; 16384];
            match sys::read_fd(fd, &mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    tmp.truncate(n);
                    println!(
                        "[t0] 收到 {n}B: {}",
                        crate::hexutil::hex_prefix(&tmp, 60)
                    );
                    acc.extend_from_slice(&tmp);
                    if let Some(sip) = scan_send_ip(&acc) {
                        return Ok(Some(sip));
                    }
                    if acc.len() > 256 * 1024 {
                        println!("[t0] 缓冲超限仍未发现 SEND_IP, 放弃");
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Ok(None)
    }

    /// 阶段 3: utun + 路由(dry-run 跳过)
    pub fn bring_up_device(&mut self) -> Result<()> {
        if self.cfg.dry_run {
            println!("[up] dry-run 模式: 不创建 utun(需 root), 仅协议层收发");
            return Ok(());
        }
        let vip = self
            .negotiated_vip
            .clone()
            .ok_or_else(|| EcError::Protocol("尚未协商 VIP".into()))?;
        let tun = TunnelDevice::open()?;
        netconfig::configure_interface(&tun.interface_name, &vip, self.cfg.mtu)?;
        println!("[up] ✅ {} = {vip} mtu={} engine_pid={}", tun.interface_name, self.cfg.mtu, std::process::id());
        let iface = tun.interface_name.clone();
        self.tun = Some(tun);
        let started = Instant::now();
        let mut router = netconfig::RouteSocket::open().ok();
        self.add_routes_with(|r| match &mut router {
            Some(router) => router.add(r, &iface),
            None => netconfig::add_route(r, &iface),
        })?;
        println!("[timing] routes={}ms", started.elapsed().as_millis());
        let started = Instant::now();
        // 上次异常退出可能残留 hosts 标记块, 先清理再按本次门户映射写入
        let _ = netconfig::clear_host_overrides();
        match netconfig::apply_host_overrides(&self.cfg.host_overrides) {
            Ok(0) => {}
            Ok(n) => println!("[dns] ✅ {} 个域名在本机解析与门户不一致, 已写入临时 hosts 覆盖", n),
            Err(e) => println!("[dns-warning] hosts 覆盖写入失败(不影响已建路由): {e}"),
        }
        println!("[timing] dns={}ms", started.elapsed().as_millis());
        Ok(())
    }

    fn add_routes_with(&mut self, mut add: impl FnMut(&str) -> Result<bool>) -> Result<()> {
        let mut reused = 0usize;
        for r in &self.cfg.routes {
            if add(r)? {
                self.installed_routes.push(r.clone());
                println!("[up] ✅ 路由 {r}");
            } else {
                // 已存在: 复用现有路由, 退出时不删除(可能是官方客户端装的)
                reused += 1;
            }
        }
        if reused > 0 {
            println!("[up] 复用已存在的路由 {reused} 条(退出时不删除)");
        }
        Ok(())
    }

    /// 阶段 4: 主循环(转发+心跳), 直到 seconds 到期或 Ctrl-C。
    /// `seconds <= 0` 表示永久保持: 不设到期时间, 只由 Ctrl-C / 断开命令结束。
    pub fn run(&mut self, seconds: f64) -> Result<()> {
        self.session.enable_queued_io()?;
        if let Some(tun) = &self.tun { tun.set_nonblocking()?; }
        self.queued_io = true;
        let deadline = if seconds > 0.0 {
            let deadline = Instant::now() + Duration::from_secs_f64(seconds);
            self.session.write_deadline = Some(deadline);
            Some(deadline)
        } else {
            // 运行期队列有独立的 5s 期限；单个拥塞 fd 不阻塞事件循环。
            self.session.write_deadline = None;
            None
        };
        self.last_tick = Instant::now();
        while deadline.is_none_or(|d| Instant::now() < d) {
            if sys::sigint_received() {
                println!("[exit] 收到 Ctrl-C, 退出并清理");
                break;
            }
            let result = self.poll_io(200).and_then(|_| self.keepalive_tick());
            if let Err(error) = result {
                if let EcError::DataChannel(reason) = error {
                    self.recover_data_channels(&reason)?;
                } else { return Err(error); }
            }
            if self.last_tick.elapsed() >= STATS_INTERVAL {
                self.last_tick = Instant::now();
                self.print_alive();
            }
        }
        Ok(())
    }

    /// Monitor all four sockets, including EOF/error events on the write-only
    /// uplink and the session channel. A live command socket is not proof of a
    /// working data tunnel.
    fn poll_io(&mut self, timeout_ms: i32) -> Result<()> {
        self.session.check_writes()?;
        self.down_pending.check_deadline()?;
        let kinds = [Kind::Downlink, Kind::Command, Kind::Session, Kind::Uplink];
        let mut fds = kinds.iter().map(|&kind| Ok(sys::PollFd {
            fd: self.session.channel_fd(kind)?,
            events: (if kind == Kind::Downlink && self.down_pending.bytes >= crate::pending::HIGH_WATER { 0 } else { sys::POLLIN })
                | (if self.session.pending_bytes(kind) > 0 { sys::POLLOUT } else { 0 }), revents: 0,
        })).collect::<Result<Vec<_>>>()?;
        if let Some(tun) = &self.tun {
            fds.push(sys::PollFd { fd: tun.fd(), events:
                (if self.session.pending_bytes(Kind::Uplink) < crate::pending::HIGH_WATER { sys::POLLIN } else { 0 })
                | (if self.down_pending.bytes > 0 { sys::POLLOUT } else { 0 }), revents: 0 });
        }
        if sys::poll_wait(&mut fds, timeout_ms)? == 0 { return Ok(()); }
        for (index, kind) in kinds.into_iter().enumerate() {
            let events = fds[index].revents;
            if events == 0 { continue; }
            self.poll_channel(kind, events).map_err(|e| Session::channel_error(kind, e))?;
        }
        if fds.len() > 4 {
            if fds[4].revents & (sys::POLLERR | sys::POLLHUP | sys::POLLNVAL) != 0 {
                return Err(EcError::Protocol("utun 设备已失效".into()));
            }
            if fds[4].revents & sys::POLLOUT != 0 {
                let fd = self.tun.as_ref().unwrap().fd();
                self.down_pending.flush(true, |b| {
                    let n = unsafe { sys::write(fd, b.as_ptr().cast(), b.len()) };
                    if n < 0 { Err(sys::last_error()) } else { Ok(n as usize) }
                })?;
            }
            if fds[4].revents & sys::POLLIN != 0 {
                if let Some((family, packet)) = self.tun.as_ref().unwrap().read_packet()? {
                    if family == 2 && forwardable_ipv4(&packet) { self.uplink(&packet)?; }
                }
            }
        }
        Ok(())
    }

    fn poll_channel(&mut self, kind: Kind, events: i16) -> Result<()> {
        if events & sys::POLLNVAL != 0 {
            return Err(EcError::Protocol(format!("{} socket 已失效", kind.label())));
        }
        if events & sys::POLLERR != 0 {
            self.session.check_socket_error(kind)?;
            return Err(EcError::Protocol(format!("{} socket 异常", kind.label())));
        }
        if events & sys::POLLOUT != 0 {
            self.session.flush(kind)?;
            if kind == Kind::Uplink { self.complete_health_write(); }
        }
        if events & (sys::POLLIN | sys::POLLHUP) != 0 {
            let bytes = self.session.read_chunk(kind, 65536)?
                .ok_or_else(|| EcError::Protocol(format!("{} 对端关闭", kind.label())))?;
            if kind == Kind::Downlink { self.health.received(sys::continuous_now()); }
            match kind {
                Kind::Downlink => {
                    for packet in self.decoder.feed(&bytes) { self.handle_downlink(&packet)?; }
                }
                Kind::Command => {
                    self.last_cmd_activity = Instant::now();
                    self.handle_cmd_chunk(&bytes)?;
                },
                Kind::Session => println!("[session] t4 收到 {}B 控制应答", bytes.len()),
                Kind::Uplink => println!("[session] t5 收到 {}B 控制应答", bytes.len()),
            }
            if events & sys::POLLHUP != 0 {
                return Err(EcError::Protocol(format!("{} 对端关闭", kind.label())));
            }
        }
        Ok(())
    }

    fn recover_data_channels(&mut self, reason: &str) -> Result<()> {
        if sys::sigint_received() { return Err(EcError::Timeout("数据通道恢复已取消".into())); }
        if self.last_data_recovery.elapsed() >= Duration::from_secs(60) { self.data_recoveries = 0; }
        if self.data_recoveries >= 2 {
            return Err(EcError::Protocol("数据通道局部恢复过于频繁，升级为会话重连".into()));
        }
        self.data_recoveries += 1;
        self.last_data_recovery = Instant::now();
        println!("[data-recovery] 开始第 {} 次局部恢复 reason={} vip={} rx={} tx={}",
            self.data_recoveries, reason, format_ip(self.vip), self.stats.rx_bytes, self.stats.tx_bytes);
        self.send_control_heartbeat()?;
        for kind in [Kind::Command, Kind::Session] {
            self.session.check_socket_error(kind)?;
            self.session.flush(kind)?;
            if self.session.pending_bytes(kind) != 0 {
                return Err(EcError::Protocol("控制通道拥塞，不能安全执行局部恢复".into()));
            }
        }
        self.probe_marker = None;
        self.decoder = StreamDecoder::new();
        self.session.reopen_data_channels(&decode_session16(&self.cfg.session_hex)?)?;
        self.verify_data_plane()?;
        println!("[data-recovery] 成功：现有会话、utun、路由保留 vip={}", format_ip(self.vip));
        Ok(())
    }

    fn send_health_probe(&mut self, now: Duration) -> Result<()> {
        let packet = make_keepalive(&self.cfg.session_token, self.vip, self.lan_ip);
        self.session.send_raw(Kind::Uplink, &packet).map_err(|e| Session::channel_error(Kind::Uplink, e))?;
        if self.queued_io {
            self.health.queued(now);
            self.probe_marker = Some((self.session.write_marker(Kind::Uplink), now));
            println!("[ka] 保活入队 pending_bytes={}", self.session.pending_bytes(Kind::Uplink));
        } else {
            self.health.sent(sys::continuous_now());
            println!("[ka] 保活整帧已写入 socket，开始等待应答");
        }
        Ok(())
    }

    fn complete_health_write(&mut self) {
        if let Some((marker, queued)) = self.probe_marker {
            if self.session.marker_completed(Kind::Uplink, marker) {
                let now = sys::continuous_now();
                self.health.sent(now);
                self.probe_marker = None;
                println!("[ka] 保活整帧已写入 socket queue_ms={}", now.saturating_sub(queued).as_millis());
            }
        }
    }

    fn check_health(&mut self) -> Result<()> {
        let now = sys::continuous_now();
        match self.health.tick(now) {
            HealthAction::Wait => Ok(()),
            HealthAction::Probe => self.send_health_probe(now),
            HealthAction::Recover => Err(EcError::DataChannel("下行持续 61 秒没有接收活动".into())),
            HealthAction::QueueExpired => Err(if self.health.confirmed() {
                EcError::DataChannel("保活排队超过 30 秒".into())
            } else { EcError::Timeout("首次保活排队超过 30 秒".into()) }),
            HealthAction::ReplyExpired => {
                println!("[health-error] 保活确认超时 initial={} rx={} tx={} pending_bytes={}",
                    !self.health.confirmed(), self.stats.rx_bytes, self.stats.tx_bytes, self.session.pending_bytes(Kind::Uplink));
                Err(EcError::Timeout("数据通道保活未收到应答".into()))
            }
            HealthAction::LoopStale => {
                println!("[health-error] 系统休眠或执行暂停后，必须重新建立 VPN 通道");
                Err(EcError::Timeout("系统休眠或长时间暂停后通道需要重建".into()))
            }
        }
    }

    fn verify_data_plane(&mut self) -> Result<()> {
        let now = sys::continuous_now();
        self.health = Health::new(now);
        self.send_health_probe(now)?;
        while !self.health.confirmed() {
            if sys::sigint_received() {
                return Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "数据通道验证已取消").into());
            }
            self.poll_io(100)?;
            self.control_heartbeat_tick()?;
            self.check_health()?;
        }
        println!("[health] 数据通道往返验证通过");
        Ok(())
    }

    /// t0 命令帧重组+重同步:
    /// #[FIX] Swift 版按固定 40B 切块, TCP 分段/粘段时错位解析且丢弃尾部残帧。
    fn handle_cmd_chunk(&mut self, chunk: &[u8]) -> Result<()> {
        self.cmd_reasm.extend_from_slice(chunk);
        loop {
            if self.cmd_reasm.len() < 4 {
                break;
            }
            if self.cmd_reasm[0..4] == MAGIC {
                if self.cmd_reasm.len() < CMD_FRAME_LEN {
                    break; // 残帧, 等待后续分片
                }
                let frame: Vec<u8> = self.cmd_reasm[..CMD_FRAME_LEN].to_vec();
                self.cmd_reasm.drain(..CMD_FRAME_LEN);
                if let Some((ty, sip)) = parse_command(&frame) {
                    if let Some(sip) = sip {
                        if sip.vip.swap_bytes() != self.session.data_tunnel_tail || sip.lan_ip != self.lan_ip {
                            return Err(EcError::Protocol("会话分配地址变化，需要完整重连".into()));
                        }
                    }
                    self.handle_server_command(ty, &frame)?;
                }
            } else {
                match self.cmd_reasm[1..]
                    .iter()
                    .position(|&b| b == MAGIC[0])
                {
                    // position 相对 [1..], 绝对下标 = i+1; 必须跳到该字节,
                    // 否则 i=0 时 drain(..0) 零进度死循环(与 Swift 版同源问题)
                    Some(i) => {
                        self.cmd_reasm.drain(..i + 1);
                    }
                    None => {
                        // 保留末尾 3 字节(可能是跨分段截断的 "AAB")
                        let len = self.cmd_reasm.len();
                        if len > 3 {
                            self.cmd_reasm.drain(..len - 3);
                        }
                        break;
                    }
                }
            }
            // 防御: 缓冲异常增长(大量无完整帧数据)时清空重来
            if self.cmd_reasm.len() > 256 * 1024 {
                println!("[cmd] 命令缓冲超限, 清空");
                self.cmd_reasm.clear();
            }
        }
        Ok(())
    }

    /// 服务器→客户端命令处理(官方跳转表 @0x10011b48c, 证据见
    /// reports/rea-official-protocol-gaps-2026-11-11.md §Q1):
    ///   3=SERVER_RESET/-1 → 重建；8=SHUTDOWN/-1 → 重建；14=IPKICK → 踢出或会话切换；
    ///   5/9/10/11=向用户报错但保持连接(官方 NotifyUser 同款)；4/6/7 仅日志；15=心跳静默。
    fn handle_server_command(&mut self, ty: u32, frame: &[u8]) -> Result<()> {
        match ty {
            frame::HEARTBEAT_CMD => {}
            frame::SEND_IP_CMD => {
                println!("[cmd] SEND_IP 复核帧 {}", crate::hexutil::hex_prefix(frame, 32));
            }
            frame::SERVER_RESET_CMD => {
                println!("[cmd] ⚠️ type=3 SERVER_RESET: 服务器要求重建会话，触发数据通道恢复");
                return Err(EcError::DataChannel("服务器下发 SERVER_RESET，需要重建数据通道".into()));
            }
            frame::SHUTDOWN_CMD => {
                println!("[cmd] ⚠️ type=8 SHUTDOWN: 服务器要求结束当前 VPN 会话并重建");
                return Err(EcError::DataChannel("服务器下发 SHUTDOWN，需要重建数据通道".into()));
            }
            frame::IPKICK_CMD => {
                // 官方规则: 会话注入后 >60s 被踢(kicked 标志停全部收发循环)；
                // ≤60s 为新登录顶掉旧会话的切换通知，官方静默继续，由健康检测自行收拾。
                let elapsed = self.session_started.elapsed();
                if elapsed >= Duration::from_secs(60) {
                    println!("[cmd] ⛔ type=14 IPKICK: 会话已被服务器踢出(已建立 {}s)", elapsed.as_secs());
                    return Err(EcError::Protocol("服务器下发 IPKICK，当前会话已被踢出".into()));
                }
                println!("[cmd] type=14 IPKICK: 建联 {}s 内的会话切换通知，按官方行为静默继续", elapsed.as_secs());
            }
            5 => println!("[cmd] ⚠️ type=5 ERR_L3VPN_RECONNECTLATER_IPISBUSY: 服务器繁忙(IP 被占)，连接继续保持"),
            9 => println!("[cmd] ⚠️ type=9 ERR_L3VPN_RECONNECTLATER_CONFLICT: 会话冲突，连接继续保持"),
            10 => println!("[cmd] ⚠️ type=10 ERR_L3VPN_IPVALID: 服务器确认 IP 有效"),
            11 => println!("[cmd] ⚠️ type=11 ERR_L3VPN_GROUPIDVALID: 服务器确认组 ID 有效"),
            4 => println!("[cmd] type=4 RECOVERED"),
            6 => println!("[cmd] type=6 RECONNECTLATER_MEMORYPOOL"),
            7 => println!("[cmd] type=7 RECONNECTLATER_SYSTEMISBUSY"),
            other => println!(
                "[cmd] type={other} (unknown) {}",
                crate::hexutil::hex_encode(frame)
            ),
        }
        Ok(())
    }

    fn handle_downlink(&mut self, inner: &[u8]) -> Result<()> {
        if ipcpx::is_keepalive_reply(inner, self.vip) && self.health.acknowledge() {
            self.probe_marker = None;
            println!("[ka] 收到网关保活应答 iplen={} rx={} tx={}", inner.len(), self.stats.rx_bytes, self.stats.tx_bytes);
            return Ok(());
        }
        // Bound metadata-only diagnostics. A candidate with no outstanding
        // sent probe remains business traffic and cannot establish readiness.
        if self.health.awaiting_reply() && inner.len() >= 28 && inner[9] == 1 && self.icmp_diagnostics < 12 {
            self.icmp_diagnostics += 1;
            let header = usize::from(inner[0] & 15) * 4;
            let icmp_type = inner.get(header).copied();
            let icmp_code = inner.get(header + 1).copied();
            println!("[ka-candidate] 未接受ICMP bytes={} iplen={} ihl={} type={:?} code={:?} src={} dst={}",
                inner.len(), u16::from_be_bytes([inner[2], inner[3]]), inner[0] & 15,
                icmp_type, icmp_code, format_ip(frame::u32be(inner, 12)), format_ip(frame::u32be(inner, 16)));
        }
        self.stats.rx += 1;
        self.stats.rx_bytes += inner.len();
        match &self.tun {
            Some(_) if self.queued_io => {
                let mut frame = Vec::with_capacity(4 + inner.len());
                frame.extend_from_slice(&2u32.to_be_bytes());
                frame.extend_from_slice(inner);
                self.down_pending.push(frame)?;
            }
            Some(t) => {
                let started = Instant::now();
                let result = t.write_ipv4(inner);
                self.stats.max_downlink_ms = self.stats.max_downlink_ms.max(started.elapsed().as_millis());
                result?;
            },
            None => {
                let proto = if inner.len() > 9 { inner[9] } else { 0 };
                let src = if inner.len() >= 16 {
                    format!("{}.{}.{}.{}", inner[12], inner[13], inner[14], inner[15])
                } else {
                    "0.0.0.0".into()
                };
                let dst = if inner.len() >= 20 {
                    format!("{}.{}.{}.{}", inner[16], inner[17], inner[18], inner[19])
                } else {
                    "0.0.0.0".into()
                };
                let tag = if inner.len() >= 0x2e
                    && &inner[0x1c..0x2e] == b"SANGFORSCSIPCLIEN"
                {
                    " [保活]"
                } else {
                    ""
                };
                println!(
                    "[{}] 📥 rx {}B proto={proto} {src}→{dst}{tag}",
                    sys::local_hms(),
                    inner.len()
                );
            }
        }
        Ok(())
    }

    fn uplink(&mut self, packet: &[u8]) -> Result<()> {
        if self.stats.tx < 12 && packet.len() >= 20 {
            println!("[{}][tx] len={} proto={} {}→{} iplen={} checksum={:04x}",
                sys::local_hms(), packet.len(), packet[9],
                format_ip(frame::u32be(packet, 12)), format_ip(frame::u32be(packet, 16)),
                u16::from_be_bytes([packet[2], packet[3]]),
                checksum16(&packet[..((packet[0] & 15) as usize * 4).min(packet.len())]));
        }
        self.stats.tx += 1;
        self.stats.tx_bytes += packet.len();
        let frame = ipcpx::encode(packet);
        let started = Instant::now();
        let result = self.session.send_raw(Kind::Uplink, &frame).map_err(|e| Session::channel_error(Kind::Uplink, e));
        self.stats.max_uplink_ms = self.stats.max_uplink_ms.max(started.elapsed().as_millis());
        if result.is_err() && packet.len() >= 20 {
            println!("[tx-error] len={} proto={} {}→{} 已接收={} 已发送={}",
                packet.len(), packet[9], format_ip(frame::u32be(packet, 12)),
                format_ip(frame::u32be(packet, 16)), self.stats.rx, self.stats.tx);
        }
        result
    }

    fn print_alive(&self) {
        println!(
            "[{}] 存活 rx={}({}B) tx={}({}B) max_enqueue_or_sync_ms=up:{},down:{} pending_bytes=up:{},down:{} down_peak={}",
            sys::local_hms(),
            self.stats.rx,
            self.stats.rx_bytes,
            self.stats.tx,
            self.stats.tx_bytes,
            self.stats.max_uplink_ms,
            self.stats.max_downlink_ms,
            self.session.pending_bytes(Kind::Uplink), self.down_pending.bytes, self.down_pending.peak
        );
    }

    fn keepalive_tick(&mut self) -> Result<()> {
        let now = Instant::now();
        // dry-run 数据面验证: 每 5s 向内网发 ICMP echo(共 4 次), 回包到达即 rx>0
        if self.cfg.dry_run
            && self.probe_count < 4
            && now.duration_since(self.last_probe) >= PROBE_INTERVAL
        {
            self.last_probe = now;
            self.probe_count += 1;
            if let Some((dst, port)) = self.cfg.probe_tcp {
                let packet = build_tcp_syn(self.vip, dst, port, self.probe_count as u16);
                self.uplink(&packet)?;
                println!("[{}] ⬆️ TCP SYN → {}:{} ({}B, #{})",
                    sys::local_hms(), format_ip(dst), port, packet.len(), self.probe_count);
            } else {
                let icmp = build_ping(self.vip, PROBE_DST, self.probe_count as u16);
                self.uplink(&icmp)?;
                println!("[{}] ⬆️ ICMP echo → 172.18.83.102 ({}B, #{})",
                    sys::local_hms(), icmp.len(), self.probe_count);
            }
        }
        self.control_heartbeat_tick()?;
        self.check_health()?;
        Ok(())
    }

    fn control_heartbeat_tick(&mut self) -> Result<()> {
        self.send_initial_timq()?;
        if self.last_cmd_activity.elapsed() >= COMMAND_IDLE_INTERVAL {
            self.send_command_heartbeat()?;
        }
        if self.last_timq.is_some_and(|last| last.elapsed() >= SESSION_HEARTBEAT_INTERVAL) {
            self.send_session_heartbeat()?;
        }
        Ok(())
    }

    fn send_command_heartbeat(&mut self) -> Result<()> {
        self.session.send_raw(Kind::Command, &make_cmd_heartbeat(&self.cfg.session_token))?;
        self.last_cmd_activity = Instant::now();
        Ok(())
    }

    fn send_session_heartbeat(&mut self) -> Result<()> {
        let seq = self.timq_seq.wrapping_add(5);
        self.session.send_timq(3, seq, &self.cfg.session_token)?;
        self.timq_seq = seq;
        self.last_timq = Some(Instant::now());
        Ok(())
    }

    // Local recovery explicitly probes both controls, independent of periodic timing.
    fn send_control_heartbeat(&mut self) -> Result<()> {
        self.send_command_heartbeat()?;
        self.send_session_heartbeat()
    }

    fn send_initial_timq(&mut self) -> Result<()> {
        if self.timq4_due.is_some_and(|due| Instant::now() >= due) {
            let seq = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as u32)
                .unwrap_or(0);
            self.session.send_timq(4, seq, &self.cfg.session_token)?;
            self.timq4_due = None;
            self.last_timq = Some(Instant::now());
            println!("[up] TIMQ(type4) 已发");
        }
        Ok(())
    }

    /// 退出清理: 删除本客户端添加的路由(utun 接口随进程消失)
    pub fn cleanup(&mut self) {
        println!("[stats] rx={}包/{}B tx={}包/{}B",
            self.stats.rx, self.stats.rx_bytes, self.stats.tx, self.stats.tx_bytes);
        let iface = self.tun.as_ref().map(|t| t.interface_name.clone());
        self.cleanup_with(|route| {
            if let Some(iface) = &iface { netconfig::delete_route(route, iface); }
        });
        println!("[exit] 路由已清理");
    }

    fn cleanup_with(&mut self, mut delete: impl FnMut(&str)) {
        for r in self.installed_routes.drain(..).rev() {
            delete(&r);
        }
        self.tun = None;
        if !self.cfg.dry_run { let _ = netconfig::clear_host_overrides(); }
        self.session.close_all();
    }
}

impl Drop for TunnelClient {
    fn drop(&mut self) {
        // 包括 negotiate/bring_up_device/run 返回 Err 的提前退出路径。
        let iface = self.tun.as_ref().map(|t| t.interface_name.clone());
        self.cleanup_with(|route| {
            if let Some(iface) = &iface { netconfig::delete_route(route, iface); }
        });
    }
}

/// 32 hex 字符 → 16 字节会话材料(严格校验, 不再静默回退全零)
pub fn decode_session16(hex: &str) -> Result<[u8; 16]> {
    let bytes = hex_decode(hex)?;
    if bytes.len() != 16 {
        return Err(EcError::Protocol(format!(
            "--session-hex 需要 32 个 hex 字符(16 字节), 实际解码 {} 字节",
            bytes.len()
        )));
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// 16 字节会话材料 → 16 字符 ASCII 令牌(非 ASCII 即报错, 不再得到空串)
pub fn token_from_session16(s: &[u8; 16]) -> Result<String> {
    let s = std::str::from_utf8(s)
        .map_err(|_| EcError::Protocol("会话材料不是 16 字节 ASCII 令牌".into()))?
        .to_string();
    Ok(s)
}

/// utun also emits local IGMP membership reports when an interface comes up.
/// These do not belong to the routed enterprise unicast tunnel. Forwarding them
/// to the gateway can close t5 while ordinary TCP initially succeeds.
fn forwardable_ipv4(packet: &[u8]) -> bool {
    valid_ipv4(packet)
        && !(224..=239).contains(&packet[16])
        && packet[16..20] != [255, 255, 255, 255]
}

/// Internet 校验和(RFC 1071)
fn valid_ipv4(packet: &[u8]) -> bool {
    if packet.len() < 20 || packet[0] >> 4 != 4 { return false; }
    let ihl = (packet[0] & 15) as usize * 4;
    let total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    ihl >= 20 && ihl <= total && total == packet.len()
}

pub fn checksum16(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// 构建 ICMP echo request(实际网关转发路径): 完整 IP 头+校验和 与 ICMP+校验和
pub fn build_ping(src_vip: u32, dst: u32, id: u16) -> Vec<u8> {
    let mut pkt = vec![0u8; 36];
    pkt[0] = 0x45; // v4, IHL 5
    pkt[2..4].copy_from_slice(&36u16.to_be_bytes()); // total length
    pkt[4..6].copy_from_slice(&id.to_be_bytes());
    pkt[6] = 0x40; // DF
    pkt[8] = 64; // TTL
    pkt[9] = 1; // proto ICMP
    pkt[12..16].copy_from_slice(&src_vip.to_be_bytes());
    pkt[16..20].copy_from_slice(&dst.to_be_bytes());
    pkt[20] = 8; // echo request
    pkt[24] = 0x12;
    pkt[25] = 0x34; // identifier
    pkt[26..28].copy_from_slice(&id.to_be_bytes()); // seq
    let icmp_sum = checksum16(&pkt[20..36]);
    pkt[22..24].copy_from_slice(&icmp_sum.to_be_bytes());
    let ip_sum = checksum16(&pkt[0..20]); // 此时头校验和字段为 0
    pkt[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    pkt
}

/// 无需 utun 的定向 TCP 探测；仅发送 SYN，响应由现有下行路径解码。
pub fn build_tcp_syn(src: u32, dst: u32, port: u16, id: u16) -> Vec<u8> {
    let mut packet = vec![0u8; 40];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&40u16.to_be_bytes());
    packet[4..6].copy_from_slice(&id.to_be_bytes());
    packet[6] = 0x40;
    packet[8] = 64;
    packet[9] = 6;
    packet[12..16].copy_from_slice(&src.to_be_bytes());
    packet[16..20].copy_from_slice(&dst.to_be_bytes());
    packet[20..22].copy_from_slice(&(49000 + id).to_be_bytes());
    packet[22..24].copy_from_slice(&port.to_be_bytes());
    packet[24..28].copy_from_slice(&(0x45430000u32 + id as u32).to_be_bytes());
    packet[32] = 0x50;
    packet[33] = 2; // SYN
    packet[34..36].copy_from_slice(&65535u16.to_be_bytes());
    let mut pseudo = packet[12..20].to_vec();
    pseudo.extend_from_slice(&[0, 6, 0, 20]);
    pseudo.extend_from_slice(&packet[20..]);
    packet[36..38].copy_from_slice(&checksum16(&pseudo).to_be_bytes());
    let checksum = checksum16(&packet[..20]);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    packet
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server_command_frame(ty: u32) -> Vec<u8> {
        let mut f = vec![0u8; CMD_FRAME_LEN];
        f[..4].copy_from_slice(&MAGIC);
        f[4..8].copy_from_slice(&ty.to_le_bytes());
        f
    }

    fn feed_command_frame(
        client: &mut TunnelClient,
        peers: &mut [(Kind, std::net::TcpStream)],
        ty: u32,
    ) -> Result<()> {
        let peer = &mut peers.iter_mut().find(|p| p.0 == Kind::Command).unwrap().1;
        std::io::Write::write_all(peer, &server_command_frame(ty)).unwrap();
        client.poll_io(200)
    }

    #[test]
    fn server_reset_command_requests_data_channel_recovery() {
        let mut client = client(&[]);
        let mut peers = connected_channels(&mut client);
        let error = feed_command_frame(&mut client, &mut peers, frame::SERVER_RESET_CMD).unwrap_err();
        assert!(matches!(error, EcError::DataChannel(_)), "{error}");
        assert!(error.to_string().contains("SERVER_RESET"), "{error}");
    }

    #[test]
    fn shutdown_command_requests_rebuild_not_silent_ignore() {
        let mut client = client(&[]);
        let mut peers = connected_channels(&mut client);
        let error = feed_command_frame(&mut client, &mut peers, frame::SHUTDOWN_CMD).unwrap_err();
        assert!(matches!(error, EcError::DataChannel(_)), "{error}");
        assert!(error.to_string().contains("SHUTDOWN"), "{error}");
    }

    #[test]
    fn ipkick_after_60s_is_a_kick_and_within_60s_is_session_switch() {
        {
            let mut client = client(&[]);
            let mut peers = connected_channels(&mut client);
            client.session_started = Instant::now() - Duration::from_secs(61);
            let error = feed_command_frame(&mut client, &mut peers, frame::IPKICK_CMD).unwrap_err();
            assert!(matches!(error, EcError::Protocol(_)), "{error}");
            assert!(error.to_string().contains("IPKICK"), "{error}");
        }

        {
            let mut client = client(&[]);
            let mut peers = connected_channels(&mut client);
            feed_command_frame(&mut client, &mut peers, frame::IPKICK_CMD).unwrap();
        }
    }

    #[test]
    fn informational_server_commands_keep_running() {
        for ty in [4u32, 5, 6, 7, 9, 10, 11] {
            let mut target = client(&[]);
            let mut peers = connected_channels(&mut target);
            feed_command_frame(&mut target, &mut peers, ty).unwrap();
        }
    }

    fn client(routes: &[&str]) -> TunnelClient {
        TunnelClient::new(Config {
            host: "127.0.0.1".into(), port: 0,
            session_hex: crate::hexutil::hex_encode(b"0123456789abcdef"),
            session_token: "0123456789abcdef".into(),
            routes: routes.iter().map(|r| r.to_string()).collect(),
            mtu: 1400, vip_override: None, dry_run: true, probe_tcp: None, host_overrides: Vec::new(),
        })
    }

    #[test]
    fn dry_run_never_deletes_requested_routes() {
        let mut client = client(&["192.0.2.0/24"]);
        client.bring_up_device().unwrap();
        let mut deleted = Vec::new();
        client.cleanup_with(|r| deleted.push(r.to_string()));
        assert!(deleted.is_empty());
    }

    #[test]
    fn partial_route_failure_only_cleans_successful_additions_once() {
        let mut client = client(&["192.0.2.0/24", "198.51.100.0/24"]);
        let mut attempts = 0;
        let result = client.add_routes_with(|_| {
            attempts += 1;
            if attempts == 2 {
                Err(EcError::Protocol("route add 失败".into()))
            } else {
                Ok(true)
            }
        });
        let mut deleted = Vec::new();
        client.cleanup_with(|r| deleted.push(r.to_string()));
        client.cleanup_with(|r| deleted.push(r.to_string()));
        assert!(result.is_err());
        assert_eq!(deleted, ["192.0.2.0/24"]);
    }

    #[test]
    fn preexisting_routes_are_reused_and_never_deleted() {
        let mut client = client(&["192.0.2.0/24", "198.51.100.0/24"]);
        // 已存在(false)与新建(true)混合: 只记录本次新建的, 退出时只删它
        let mut calls = 0;
        let result = client.add_routes_with(|_| {
            calls += 1;
            Ok(calls == 1)
        });
        assert!(result.is_ok());
        let mut deleted = Vec::new();
        client.cleanup_with(|r| deleted.push(r.to_string()));
        assert_eq!(deleted, ["192.0.2.0/24"]);
    }

    #[test]
    fn send_ip_reassembles_across_handshake_boundary() {
        use std::io::Write;
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = client(&[]);
        client.session.port = listener.local_addr().unwrap().port();
        client.session.connect_channel(Kind::Command).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        let mut sip = [0; 40];
        sip[..4].copy_from_slice(&MAGIC);
        sip[11] = 5;
        sip[12..16].copy_from_slice(&1u32.to_le_bytes());
        sip[16..20].copy_from_slice(&0xAC1E_01FCu32.to_be_bytes());
        peer.write_all(&sip[10..]).unwrap();
        let result = client.wait_for_send_ip(&sip[..10], Duration::from_millis(200))
            .unwrap().unwrap();
        assert_eq!(result.vip, 5);
        assert_eq!(result.lan_ip, 0xAC1E_01FC);
        assert_eq!(result.raw, sip);
    }

    #[test]
    fn control_setup_does_not_wait_for_session_ack_or_idle_window() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = client(&[]);
        client.session.port = listener.local_addr().unwrap().port();
        client.session.connect_channel(Kind::Session).unwrap();
        let (mut session_peer, _) = listener.accept().unwrap();
        client.session.connect_channel(Kind::Command).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        let mut sip = [0; 40];
        sip[..4].copy_from_slice(&MAGIC);
        sip[8..12].copy_from_slice(&5u32.to_be_bytes());
        sip[12..16].copy_from_slice(&1u32.to_le_bytes());
        sip[16..20].copy_from_slice(&0xAC1E_01FCu32.to_be_bytes());
        let sender = std::thread::spawn(move || {
            // Deliberately fragment both the ServerHello and SEND_IP. t4 never
            // replies; it only verifies that the registration was sent.
            let mut timq = [0; 16];
            session_peer.read_exact(&mut timq).unwrap();
            peer.write_all(&[0; 60]).unwrap();
            peer.write_all(&[0; 62]).unwrap();
            peer.write_all(&sip[..9]).unwrap();
            std::thread::sleep(Duration::from_millis(10));
            peer.write_all(&sip[9..]).unwrap();
            (peer, session_peer)
        });
        client.timq4_due = Some(Instant::now());
        let started = Instant::now();
        let result = client.wait_for_control_setup(Duration::from_millis(400)).unwrap();
        assert_eq!(result.vip, 5);
        assert!(started.elapsed() < Duration::from_millis(300));
        assert!(client.timq4_due.is_none());
        sender.join().unwrap();
    }

    fn connected_channels(client: &mut TunnelClient) -> Vec<(Kind, std::net::TcpStream)> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        client.session.port = listener.local_addr().unwrap().port();
        Kind::ALL.into_iter().map(|kind| {
            client.session.connect_channel(kind).unwrap();
            let (stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            (kind, stream)
        }).collect()
    }

    #[test]
    fn session_heartbeat_is_independent_of_command_idle_and_follows_registration() {
        use std::io::Read;
        use std::os::unix::io::AsRawFd;
        let mut client = client(&[]);
        let mut peers = connected_channels(&mut client);
        let session = &mut peers.iter_mut().find(|p| p.0 == Kind::Session).unwrap().1;
        // No type3 before type4, even when the command timer is active.
        client.control_heartbeat_tick().unwrap();
        assert!(!sys::poll_readable(session.as_raw_fd(), 0).unwrap());
        client.timq4_due = Some(Instant::now());
        client.control_heartbeat_tick().unwrap();
        let mut wire = [0; 28];
        session.read_exact(&mut wire).unwrap();
        assert_eq!(&wire[..8], b"TIMQ\x00\x00\x00\x04");
        client.last_timq = Some(Instant::now() - Duration::from_secs(5));
        client.control_heartbeat_tick().unwrap();
        assert!(!sys::poll_readable(session.as_raw_fd(), 0).unwrap());
        client.last_timq = Some(Instant::now() - SESSION_HEARTBEAT_INTERVAL);
        let seq = client.timq_seq.wrapping_add(5);
        client.control_heartbeat_tick().unwrap();
        session.read_exact(&mut wire).unwrap();
        assert_eq!(wire.as_slice(), crate::fake_tls::make_timq(3, seq, &client.cfg.session_token));
        // An immediate second tick must not enqueue a duplicate.
        client.control_heartbeat_tick().unwrap();
        assert!(!sys::poll_readable(session.as_raw_fd(), 0).unwrap());
        let command = &peers.iter().find(|p| p.0 == Kind::Command).unwrap().1;
        assert!(!sys::poll_readable(command.as_raw_fd(), 0).unwrap());
    }

    #[test]
    fn command_heartbeat_waits_for_receive_idle_without_sending_timq() {
        use std::io::{Read, Write};
        use std::os::unix::io::AsRawFd;
        let mut client = client(&[]);
        let mut peers = connected_channels(&mut client);
        let command = &mut peers.iter_mut().find(|p| p.0 == Kind::Command).unwrap().1;
        client.last_cmd_activity = Instant::now() - Duration::from_secs(34);
        client.control_heartbeat_tick().unwrap();
        assert!(!sys::poll_readable(command.as_raw_fd(), 0).unwrap());
        client.last_cmd_activity = Instant::now() - COMMAND_IDLE_INTERVAL;
        // Even an incomplete command read resets official-style idle counting.
        command.write_all(b"AA").unwrap();
        client.poll_channel(Kind::Command, sys::POLLIN).unwrap();
        client.control_heartbeat_tick().unwrap();
        assert!(!sys::poll_readable(command.as_raw_fd(), 0).unwrap());
        client.last_cmd_activity = Instant::now() - COMMAND_IDLE_INTERVAL;
        client.control_heartbeat_tick().unwrap();
        let mut wire = [0; 68];
        command.read_exact(&mut wire).unwrap();
        assert_eq!(wire.as_slice(), make_cmd_heartbeat(&client.cfg.session_token));
        client.control_heartbeat_tick().unwrap();
        assert!(!sys::poll_readable(command.as_raw_fd(), 0).unwrap());
        let session = &peers.iter().find(|p| p.0 == Kind::Session).unwrap().1;
        assert!(!sys::poll_readable(session.as_raw_fd(), 0).unwrap());
    }

    #[test]
    fn congested_uplink_does_not_block_downlink_or_disconnect_detection() {
        use std::io::Write;
        let mut client = client(&[]);
        let mut peers = connected_channels(&mut client);
        client.session.enable_queued_io().unwrap();
        let size: i32 = 4096;
        unsafe { sys::setsockopt(client.session.channel_fd(Kind::Uplink).unwrap(), sys::SOL_SOCKET,
            0x1001, (&size as *const i32).cast(), 4); }
        client.session.send_raw(Kind::Uplink, &vec![7; 3 * 1024 * 1024]).unwrap();
        for _ in 0..20 { client.poll_io(0).unwrap(); }
        assert!(client.session.pending_bytes(Kind::Uplink) > 0);
        client.queued_io = true;
        let now = sys::continuous_now();
        client.send_health_probe(now).unwrap();
        client.complete_health_write();
        assert!(client.probe_marker.is_some());
        assert_eq!(client.health.tick(now + Duration::from_secs(8)), HealthAction::Wait);
        let data = build_ping(client.vip, PROBE_DST, 1);
        peers.iter_mut().find(|p| p.0 == Kind::Downlink).unwrap().1
            .write_all(&ipcpx::encode(&data)).unwrap();
        let start = Instant::now();
        while client.stats.rx == 0 && start.elapsed() < Duration::from_millis(500) {
            client.poll_io(20).unwrap();
        }
        assert_eq!(client.stats.rx, 1);
        assert!(start.elapsed() < Duration::from_millis(500));
        peers.iter().find(|p| p.0 == Kind::Session).unwrap().1
            .shutdown(std::net::Shutdown::Write).unwrap();
        loop {
            if let Err(error) = client.poll_io(20) {
                assert!(error.to_string().contains("sess(t4)")); break;
            }
            assert!(start.elapsed() < Duration::from_secs(1));
        }
    }

    #[test]
    fn idle_close_on_any_channel_is_detected_without_business_writes() {
        for kind in Kind::ALL {
            let mut client = client(&[]);
            let peers = connected_channels(&mut client);
            peers.iter().find(|(k, _)| *k == kind).unwrap().1
                .shutdown(std::net::Shutdown::Write).unwrap();
            let result = client.poll_io(200).unwrap_err().to_string();
            assert!(result.contains(kind.label()), "{kind:?}: {result}");
            assert!(result.contains("关闭"), "{result}");
        }
    }

    #[test]
    fn session_ack_is_drained_but_cannot_confirm_data_plane() {
        use std::io::Write;
        let mut client = client(&[]);
        let mut peers = connected_channels(&mut client);
        peers.iter_mut().find(|(k, _)| *k == Kind::Session).unwrap().1
            .write_all(b"ACKQ mock session reply").unwrap();
        client.poll_io(200).unwrap();
        assert!(!client.health.confirmed());
        assert!(!sys::poll_readable(client.session.channel_fd(Kind::Session).unwrap(), 0).unwrap());
    }

    #[test]
    fn initial_readiness_requires_a_real_data_channel_echo() {
        use std::io::{Read, Write};
        let mut client = client(&[]);
        client.vip = 0x0200_0006;
        client.lan_ip = 0xAC1E_01FC;
        let mut peers = connected_channels(&mut client);
        let mut up = peers.remove(peers.iter().position(|(k, _)| *k == Kind::Uplink).unwrap()).1;
        let mut down = peers.remove(peers.iter().position(|(k, _)| *k == Kind::Downlink).unwrap()).1;
        let sender = std::thread::spawn(move || {
            let mut wire = [0; 88]; up.read_exact(&mut wire).unwrap();
            let mut inner = crate::transform::xor40(&wire[12..]);
            inner[12..16].copy_from_slice(&0xAC1E_01FCu32.to_be_bytes());
            inner[16..20].copy_from_slice(&0x0200_0006u32.to_be_bytes());
            inner[20] = 0;
            inner[22..24].fill(0);
            let sum = checksum16(&inner[20..]); inner[22..24].copy_from_slice(&sum.to_be_bytes());
            inner[10..12].fill(0);
            let sum = checksum16(&inner[..20]); inner[10..12].copy_from_slice(&sum.to_be_bytes());
            let reply = ipcpx::encode(&inner);
            down.write_all(&reply[..17]).unwrap();
            down.write_all(&reply[17..]).unwrap();
            (up, down)
        });
        client.verify_data_plane().unwrap();
        assert!(client.health.confirmed());
        assert_eq!(client.stats.rx, 0, "health echo must not enter business traffic");
        sender.join().unwrap();
    }

    #[test]
    fn unrelated_business_packet_does_not_cancel_health_deadline() {
        let mut client = client(&[]);
        let now = sys::continuous_now();
        client.health = Health::new(now);
        client.health.sent(now);
        let packet = build_ping(0x0200_0006, PROBE_DST, 1);
        client.handle_downlink(&packet).unwrap();
        assert!(!client.health.confirmed());
        assert_eq!(client.health.tick(now + Duration::from_secs(8)), HealthAction::ReplyExpired);
    }

    #[test]
    fn decode_session16_strict() {
        let hex = crate::hexutil::hex_encode(b"018454e2f7b697fc");
        assert_eq!(decode_session16(&hex).unwrap(), *b"018454e2f7b697fc");
        assert!(decode_session16("0102").is_err());
        assert!(decode_session16("zz..").is_err());
    }

    #[test]
    fn token_ascii_validation() {
        assert_eq!(
            token_from_session16(b"018454e2f7b697fc").unwrap(),
            "018454e2f7b697fc"
        );
        assert!(token_from_session16(&[0u8; 16]).is_ok()); // NUL 也是合法 UTF-8(透传)
        let mut bad = [0u8; 16];
        bad[0] = 0xff;
        assert!(token_from_session16(&bad).is_err());
    }

    #[test]
    fn ping_checksums_self_consistent() {
        let pkt = build_ping(0xAC1E_01FC, PROBE_DST, 3);
        assert_eq!(pkt.len(), 36);
        // IP 头: 校验和字段清零后重算应与存储值一致
        let mut hdr = pkt[0..20].to_vec();
        hdr[10] = 0;
        hdr[11] = 0;
        assert_eq!([pkt[10], pkt[11]], checksum16(&hdr).to_be_bytes());
        // ICMP: 校验和字段清零后重算应与存储值一致
        let mut icmp = pkt[20..36].to_vec();
        icmp[2] = 0;
        icmp[3] = 0;
        assert_eq!([pkt[22], pkt[23]], checksum16(&icmp).to_be_bytes());
    }

    #[test]
    fn tun_accepts_only_complete_ipv4_packets() {
        let packet = build_ping(0x02000099, PROBE_DST, 1);
        assert!(valid_ipv4(&packet));
        assert!(!valid_ipv4(&packet[..19]));
        assert!(!valid_ipv4(&packet[..packet.len()-1]));
        let mut ipv6 = packet.clone();
        ipv6[0] = 0x60;
        assert!(!valid_ipv4(&ipv6));
        let mut bad_ihl = packet;
        bad_ihl[0] = 0x4f;
        assert!(!valid_ipv4(&bad_ihl));
    }

    #[test]
    fn tun_filters_local_multicast_but_keeps_enterprise_unicast() {
        let vip = 0x0200_0023;
        let mut igmp = build_ping(vip, 0xe000_0016, 1);
        igmp[9] = 2;
        assert!(valid_ipv4(&igmp));
        assert!(!forwardable_ipv4(&igmp));
        assert!(!forwardable_ipv4(&build_ping(vip, 0xefff_ffff, 1)));
        assert!(!forwardable_ipv4(&build_ping(vip, 0xffff_ffff, 1)));
        assert!(forwardable_ipv4(&build_tcp_syn(vip, PROBE_DST, 8070, 1)));
        assert!(forwardable_ipv4(&build_ping(vip, 0xac1e_01fc, 1)));
        assert!(!forwardable_ipv4(&igmp[..19]));
    }

    #[test]
    fn heartbeat_reply_is_not_business_traffic() {
        let mut client = client(&[]);
        client.vip = 0x02000099;
        let wire = make_keepalive("0123456789abcdef", client.vip, 0xac1e01fc);
        let mut reply = crate::transform::xor40(&wire[12..]);
        reply[16..20].copy_from_slice(&client.vip.to_be_bytes());
        reply[20] = 0;
        client.health.sent(sys::continuous_now());
        client.handle_downlink(&reply).unwrap();
        assert!(client.health.confirmed());
        assert_eq!(client.stats.rx, 0);
        assert_eq!(client.stats.rx_bytes, 0);
    }

    #[test]
    fn compatible_replies_confirm_only_outstanding_probes() {
        for size in [51, 76, 1360] {
            let mut client = client(&[]); client.vip = 0x02000099;
            let mut reply = vec![0; size]; reply[0] = 0x45; reply[9] = 1;
            reply[2..4].copy_from_slice(&(size as u16).to_be_bytes());
            reply[16..20].copy_from_slice(&client.vip.to_be_bytes());
            client.handle_downlink(&reply).unwrap();
            assert!(!client.health.confirmed()); assert_eq!(client.stats.rx, 1);
            client.health.sent(sys::continuous_now());
            client.handle_downlink(&reply).unwrap();
            assert!(client.health.confirmed()); assert_eq!(client.stats.rx, 1);
        }
    }

    #[test]
    fn changed_assignment_requires_full_reconnect() {
        let mut client = client(&[]);
        client.session.data_tunnel_tail = 0x02000006u32.swap_bytes();
        client.lan_ip = 0xac1e01fc;
        let mut frame = vec![0; 40]; frame[..4].copy_from_slice(&MAGIC);
        frame[8..12].copy_from_slice(&0x02000006u32.to_be_bytes());
        frame[16..20].copy_from_slice(&client.lan_ip.to_be_bytes());
        client.handle_cmd_chunk(&frame).unwrap();
        frame[11] = 7;
        assert!(client.handle_cmd_chunk(&frame).unwrap_err().to_string().contains("地址变化"));
    }

    #[test]
    fn local_recovery_budget_escalates_without_touching_routes() {
        let mut client = client(&["192.0.2.0/24"]);
        client.data_recoveries = 2;
        assert!(client.recover_data_channels("test").unwrap_err().to_string().contains("过于频繁"));
        assert!(client.installed_routes.is_empty());
    }

    #[test]
    fn tcp_probe_has_valid_ip_and_pseudoheader_checksums() {
        let packet = build_tcp_syn(0x0200_0099, 0xAC12_5366, 8070, 3);
        assert_eq!(packet.len(), 40);
        assert_eq!(&packet[20..24], &[0xbf, 0x6b, 0x1f, 0x86]);
        assert_eq!(packet[33], 2);
        assert_eq!(checksum16(&packet[..20]), 0);
        let mut pseudo = packet[12..20].to_vec();
        pseudo.extend_from_slice(&[0, 6, 0, 20]);
        pseudo.extend_from_slice(&packet[20..]);
        assert_eq!(checksum16(&pseudo), 0);
    }

    #[test]
    fn checksum16_known() {
        // 全零 16 位字的校验和 = 0xFFFF
        assert_eq!(checksum16(&[0, 0]), 0xFFFF);
        // 0x0001 → ~1 = 0xFFFE
        assert_eq!(checksum16(&[0, 1]), 0xFFFE);
        // 奇数长度: 末字节按高字节处理
        assert_eq!(checksum16(&[0x01]), 0xFEFF);
    }
}
