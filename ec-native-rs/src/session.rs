//! 三通道会话 —— 对应 svpnservice Socket.cpp:
//!   tunnel 0 = 命令, tunnel 5 = 上行(客户端→服务器), tunnel 6 = 下行(服务器→客户端)
//!   外加第 4 通道(CSClient 会话通道, 无 clientMsg, TIMQ/ACKQ)。
//!
//! 与 Swift 版的关键差异:
//!   * 读侧保持阻塞并用 poll 控制截止期；发送使用单次非阻塞调用并保留短写进度
//!   * 未连接时显式报错, 不再隐式强解包崩溃
//!   * 单线程持有, 无跨队列字典竞争(心跳由引擎循环按截止期驱动, 不用 DispatchSourceTimer)

use std::net::{TcpStream, ToSocketAddrs};
use std::os::unix::io::AsRawFd;
use std::time::{Duration, Instant};

use crate::error::{EcError, Result};
use crate::fake_tls::{self, SERVER_ACK_LEN};
use crate::frame::{make_data_frame, MAGIC};
use crate::sys;
use crate::transform::{inner_keepalive, xor40};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Command,  // t0 命令通道(clientMsg type=0)
    Uplink,   // t5 客户端→服务器数据(clientMsg type=5)
    Downlink, // t6 服务器→客户端数据(clientMsg type=6)
    Session,  // t4 CSClient 会话通道(无 clientMsg, TIMQ/ACKQ)
}

impl Kind {
    pub fn raw(self) -> u32 {
        match self {
            Kind::Command => 0,
            Kind::Uplink => 5,
            Kind::Downlink => 6,
            Kind::Session => 99,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Kind::Command => "cmd(t0)",
            Kind::Uplink => "up(t5)",
            Kind::Downlink => "down(t6)",
            Kind::Session => "sess(t4)",
        }
    }

    fn index(self) -> usize {
        match self {
            Kind::Command => 0,
            Kind::Uplink => 1,
            Kind::Downlink => 2,
            Kind::Session => 3,
        }
    }

    pub const ALL: [Kind; 4] = [Kind::Command, Kind::Uplink, Kind::Downlink, Kind::Session];
}

pub struct Channel {
    #[allow(dead_code)]
    pub kind: Kind,
    pub stream: TcpStream,
}

impl Channel {
    pub fn fd(&self) -> i32 {
        self.stream.as_raw_fd()
    }
}

pub struct Session {
    pub host: String,
    pub port: u16,
    pub data_tunnel_tail: u32,
    channels: [Option<Channel>; 4],
    pub write_deadline: Option<Instant>,
}

impl Session {
    pub fn new(host: &str, port: u16) -> Session {
        Session {
            host: host.to_string(),
            port,
            data_tunnel_tail: 0x0400_0002,
            channels: [None, None, None, None],
            write_deadline: None,
        }
    }

    pub fn channel(&self, kind: Kind) -> Result<&Channel> {
        self.channels[kind.index()]
            .as_ref()
            .ok_or_else(|| EcError::Protocol(format!("隧道 {} 未连接", kind.label())))
    }

    pub fn channel_fd(&self, kind: Kind) -> Result<i32> {
        Ok(self.channel(kind)?.fd())
    }

    #[allow(dead_code)] // 协议层完整 API(与 Swift ECSession 对位), 引擎未走此路径
    pub fn is_connected(&self, kind: Kind) -> bool {
        self.channels[kind.index()].is_some()
    }

    pub fn connect_channel(&mut self, kind: Kind) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut connected = None;
        let mut last_error = std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "网关未解析到地址");
        for address in (self.host.as_str(), self.port).to_socket_addrs()? {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() { break; }
            match TcpStream::connect_timeout(&address, remaining) {
                Ok(stream) => { connected = Some(stream); break; }
                Err(error) => last_error = error,
            }
        }
        let stream = connected.ok_or_else(|| EcError::Sys(
            format!("connect({}:{})", self.host, self.port), last_error))?;
        sys::configure_tcp_socket(stream.as_raw_fd());
        println!("[session] {} 已连接 {}:{}", kind.label(), self.host, self.port);
        self.channels[kind.index()] = Some(Channel { kind, stream });
        Ok(())
    }

    pub fn check_socket_error(&self, kind: Kind) -> Result<()> {
        if let Some(error) = self.channel(kind)?.stream.take_error()? {
            return Err(EcError::Sys(format!("socket({})", kind.label()), error));
        }
        Ok(())
    }

    pub fn close_channel(&mut self, kind: Kind) {
        self.channels[kind.index()] = None; // Drop 关闭 fd
    }

    pub fn close_all(&mut self) {
        for k in Kind::ALL {
            self.channels[k.index()] = None;
        }
    }

    /// 单条隧道完整握手 —— 与真实客户端逐字节对齐(抓包 @22:17:51):
    /// 82B ClientHello → 43B CCS+Finished → 76B clientMsg 三连发(不等待服务器),
    /// 122B 假 ServerHello 异步到达, 随后服务器回 40B AABB 确认帧。
    pub fn handshake_channel(
        &mut self,
        kind: Kind,
        session: &[u8; 16],
        tail_override: Option<u32>,
    ) -> Result<()> {
        let tail = match tail_override {
            Some(t) => t,
            None if kind == Kind::Command => 0xFFFF_FFFF,
            None => self.data_tunnel_tail,
        };
        let msg = fake_tls::make_client_message(kind.raw(), session, tail);
        // TCP_NODELAY 已设, 三次独立 write 即三个独立分段(与真实客户端分段一致)
        self.send_raw(kind, &fake_tls::CLIENT_HELLO)?;
        self.send_raw(kind, &fake_tls::CLIENT_ACK)?;
        self.send_raw(kind, &msg)?;
        println!("[handshake] {} 已流水线发送 82+43+76B", kind.label());
        Ok(())
    }

    /// 第4通道: 改版 hello(byte42=0x33 + 令牌 ASCII) + CCS
    pub fn handshake_session_channel(&mut self, token: &str) -> Result<()> {
        self.connect_channel(Kind::Session)?;
        let hello = fake_tls::make_session_hello(token);
        self.send_raw(Kind::Session, &hello)?;
        self.send_raw(Kind::Session, &fake_tls::CLIENT_ACK)?;
        println!("[session] 第4通道已发 改版hello+CCS (TIMQ由协商事件循环发送)");
        Ok(())
    }

    pub fn send_timq(&mut self, type_: u32, seq: u32, token: &str) -> Result<()> {
        let f = fake_tls::make_timq(type_, seq, token);
        self.send_raw(Kind::Session, &f)
    }

    pub fn send_raw(&mut self, kind: Kind, bytes: &[u8]) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(5);
        let deadline = self.write_deadline.map_or(deadline, |d| d.min(deadline));
        let stream = &self.channel(kind)?.stream;
        // 单线程独占 channel：发送期间启用 O_NONBLOCK，成功后恢复读侧模式。
        // macOS 上仅 MSG_DONTWAIT 不足以保证大块 send 不阻塞。
        let result = stream.set_nonblocking(true)
            .and_then(|_| sys::send_all_deadline(stream.as_raw_fd(), bytes, deadline, sys::sigint_received))
            .and_then(|_| stream.set_nonblocking(false));
        if let Err(e) = result {
            self.close_channel(kind);
            return Err(EcError::Sys(format!("send({})", kind.label()), e));
        }
        Ok(())
    }

    /// 只消费 122B ServerHello 和完整 40B 确认，业务数据留在 socket 中。
    /// 固定边界读取同时兼容确认帧分片和确认后紧跟 IPCPX 的粘包。
    pub fn read_tunnel_confirmation(&self, kind: Kind) -> Result<()> {
        let expected = match kind {
            Kind::Uplink => 2,
            Kind::Downlink => 1,
            _ => return Err(EcError::Protocol("非数据通道不能读取数据隧道确认".into())),
        };
        let fd = self.channel_fd(kind)?;
        let mut hello = [0u8; SERVER_ACK_LEN];
        read_exact_deadline(fd, &mut hello, Instant::now() + Duration::from_secs(10))?;
        let mut confirm = [0u8; 40];
        read_exact_deadline(fd, &mut confirm, Instant::now() + Duration::from_secs(3))?;
        let actual = crate::frame::u32le(&confirm, 4);
        if confirm[..4] != MAGIC || actual != expected {
            return Err(EcError::Protocol(format!(
                "{} 确认失败: 期望 AABB/type={expected}, 收到 {}",
                kind.label(), crate::hexutil::hex_encode(&confirm)
            )));
        }
        Ok(())
    }

    /// 发数据帧: XOR-0x40 + 外层 AABB 头 (发送路径 0x100110453)
    #[allow(dead_code)] // 协议层完整 API(与 Swift ECSession 对位), 引擎直发 IPCPX
    pub fn send_data_frame(&mut self, kind: Kind, packet: &[u8], enc: bool) -> Result<()> {
        let payload = if enc { xor40(packet) } else { packet.to_vec() };
        let frame = make_data_frame(&payload, 0);
        self.send_raw(kind, &frame)
    }

    /// 数据隧道保活(内层 0x45 帧 + SANGFORSCSIPCLIENT 载荷, TcpSendThread::send heartbeat)
    #[allow(dead_code)] // 协议层完整 API(与 Swift ECSession 对位), 引擎用 IPCPX 88B 版
    pub fn send_keepalive_inner(&mut self, session_id: &str) -> Result<()> {
        let inner = inner_keepalive(session_id, 0);
        self.send_data_frame(Kind::Uplink, &inner, true)?;
        println!("[keepalive] 已发送 {}B", inner.len());
        Ok(())
    }

    /// 握手后读取服务器响应: 先收 122B 假 ServerHello, 再在 probe 窗口内收后续帧。
    /// 返回 (serverHello, 后续可用字节)。非阻塞探测改为 poll 截止期,
    /// 修复 Swift 版固定 sleep 3s + 512B 缓冲按 2048B 收的堆溢出。
    pub fn read_handshake_reply(
        &self,
        kind: Kind,
        hello_deadline: Duration,
        probe: Duration,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let fd = self.channel_fd(kind)?;
        let mut sh = vec![0u8; SERVER_ACK_LEN];
        read_exact_deadline(fd, &mut sh, Instant::now() + hello_deadline).map_err(|e| {
            EcError::Protocol(format!("{} ServerHello 读取失败: {e}", kind.label()))
        })?;
        let confirm = read_available(fd, 256 * 1024, Instant::now() + probe)?;
        Ok((sh, confirm))
    }

    /// poll 已报可读后取一段数据; 返回 None = 对端关闭。
    pub fn read_chunk(&self, kind: Kind, max: usize) -> Result<Option<Vec<u8>>> {
        let fd = self.channel_fd(kind)?;
        let mut buf = vec![0u8; max];
        let n = sys::read_fd(fd, &mut buf).map_err(|e| {
            EcError::Sys(format!("recv({})", kind.label()), e)
        })?;
        if n == 0 {
            return Ok(None);
        }
        buf.truncate(n);
        Ok(Some(buf))
    }
}

/// 带 deadline 的 read_exact(poll 轮询 + 阻塞读, EINTR 已在底层重试)
pub fn read_exact_deadline(fd: i32, buf: &mut [u8], deadline: Instant) -> Result<()> {
    let mut off = 0;
    while off < buf.len() {
        if sys::sigint_received() {
            return Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "读取已取消").into());
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(EcError::Timeout(format!(
                "等待数据超时(已收 {off}/{}B)",
                buf.len()
            )));
        }
        let ms = (deadline - now).as_millis().clamp(1, 100) as i32;
        if !sys::poll_readable(fd, ms)? {
            continue; // 到点重查 deadline
        }
        let n = sys::read_fd(fd, &mut buf[off..])?;
        if n == 0 {
            return Err(EcError::Protocol("对端关闭连接".into()));
        }
        off += n;
    }
    Ok(())
}

/// 在 deadline 前把当前可读数据全部收走(最多 cap 字节), 无数据即返回空 Vec
pub fn read_available(fd: i32, cap: usize, deadline: Instant) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let now = Instant::now();
        if now >= deadline || out.len() >= cap {
            break;
        }
        let ms = ((deadline - now).as_millis().min(500)) as i32;
        if !sys::poll_readable(fd, ms)? {
            break;
        }
        let mut tmp = vec![0u8; 16384];
        let n = sys::read_fd(fd, &mut tmp)?;
        if n == 0 {
            break; // 对端关闭, 返回已收数据交由上层判断
        }
        tmp.truncate(n);
        out.extend_from_slice(&tmp);
    }
    Ok(out)
}

/// 从字节流中提取连续 AABB 帧: 返回 (type, 帧) 列表
#[allow(dead_code)] // 调试用工具(与 Swift connect 命令的观察路径对位)
pub fn extract_aabb_frames(data: &[u8], frame_len: usize) -> Vec<(u32, Vec<u8>)> {
    let mut rest = data;
    let mut out = Vec::new();
    while rest.len() >= frame_len {
        if rest[0..4] == MAGIC {
            let f = rest[..frame_len].to_vec();
            let ty = crate::frame::u32le(&f, 4);
            out.push((ty, f));
            rest = &rest[frame_len..];
        } else {
            match rest[1..]
                .iter()
                .position(|&b| b == MAGIC[0])
            {
                Some(i) => rest = &rest[i + 1..],
                None => break,
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;

    fn connected(kind: Kind) -> (Session, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (peer, _) = listener.accept().unwrap();
        sys::configure_tcp_socket(stream.as_raw_fd());
        let mut session = Session::new("127.0.0.1", 0);
        session.channels[kind.index()] = Some(Channel { kind, stream });
        (session, peer)
    }

    fn confirmation(ty: u32) -> Vec<u8> {
        let mut bytes = vec![0; SERVER_ACK_LEN + 40];
        bytes[SERVER_ACK_LEN..SERVER_ACK_LEN + 4].copy_from_slice(&MAGIC);
        bytes[SERVER_ACK_LEN + 4..SERVER_ACK_LEN + 8].copy_from_slice(&ty.to_le_bytes());
        bytes
    }

    #[test]
    fn fragmented_confirmation_preserves_following_data() {
        let (session, mut peer) = connected(Kind::Downlink);
        let payload = vec![0x45; 64];
        let packet = crate::ipcpx::encode(&payload);
        let expected = packet.clone();
        let writer = std::thread::spawn(move || {
            let reply = confirmation(1);
            peer.write_all(&reply[..SERVER_ACK_LEN + 7]).unwrap();
            std::thread::sleep(Duration::from_millis(20));
            let mut tail = reply[SERVER_ACK_LEN + 7..].to_vec();
            tail.extend_from_slice(&packet[..7]);
            peer.write_all(&tail).unwrap();
            std::thread::sleep(Duration::from_millis(20));
            peer.write_all(&packet[7..]).unwrap();
        });
        session.read_tunnel_confirmation(Kind::Downlink).unwrap();
        let mut received = vec![0; expected.len()];
        read_exact_deadline(session.channel_fd(Kind::Downlink).unwrap(), &mut received,
            Instant::now() + Duration::from_secs(2)).unwrap();
        writer.join().unwrap();
        assert_eq!(received, expected);
        assert_eq!(crate::ipcpx::StreamDecoder::new().feed(&received), vec![payload]);
    }

    #[test]
    fn confirmation_rejects_bad_magic_types_and_truncation() {
        for (kind, ty, bad_magic, truncated) in [
            (Kind::Downlink, 8, false, false),
            (Kind::Downlink, 2, false, false),
            (Kind::Uplink, 1, false, false),
            (Kind::Downlink, 1, true, false),
            (Kind::Downlink, 1, false, true),
        ] {
            let (session, mut peer) = connected(kind);
            let mut reply = confirmation(ty);
            if bad_magic { reply[SERVER_ACK_LEN] = b'X'; }
            if truncated { reply.truncate(SERVER_ACK_LEN + 8); }
            peer.write_all(&reply).unwrap();
            drop(peer);
            assert!(session.read_tunnel_confirmation(kind).is_err());
        }
    }

    #[test]
    fn timed_out_partial_send_closes_channel() {
        let (mut session, _nonreading_peer) = connected(Kind::Uplink);
        session.write_deadline = Some(Instant::now() + Duration::from_millis(100));
        let err = session.send_raw(Kind::Uplink, &vec![42; 16 * 1024 * 1024]).unwrap_err();
        assert!(matches!(err, EcError::Sys(_, e) if e.kind() == std::io::ErrorKind::TimedOut));
        assert!(!session.is_connected(Kind::Uplink));
    }
}
