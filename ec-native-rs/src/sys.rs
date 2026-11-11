//! macOS libSystem / libz FFI —— 零第三方依赖(不引 libc crate)。
//!
//! 只声明本工程实际用到的系统调用; errno 统一经
//! `std::io::Error::last_os_error()` 读取, 不直接摸 `errno` 全局。
#![allow(non_camel_case_types)]

use std::os::raw::{c_char, c_int, c_uint, c_ulong, c_void};

// ---- 常量(macOS /usr/include/sys 逐一核对) ----
pub const AF_SYSTEM: c_int = 32;
pub const AF_SYS_CONTROL: c_int = 2;
pub const SOCK_DGRAM: c_int = 2;
pub const SYSPROTO_CONTROL: c_int = 2;
pub const SOL_SOCKET: c_int = 0xffff;
pub const SO_NOSIGPIPE: c_int = 0x0800; // macOS 专有: 写对端已关闭的 socket 不触发 SIGPIPE
pub const POLLIN: i16 = 0x0001;
pub const POLLOUT: i16 = 0x0004;
pub const POLLERR: i16 = 0x0008;
pub const POLLHUP: i16 = 0x0010;
pub const POLLNVAL: i16 = 0x0020;
const MSG_DONTWAIT: c_int = 0x80; // macOS: 单次非阻塞发送，不改变 socket 读侧模式
pub const SIGINT: c_int = 2;
pub const SIGPIPE: c_int = 13;
pub const SIG_IGN: usize = 1;

/// CTLIOCGINFO = _IOWR('N', 3, struct ctl_info); ctl_info = 100 字节
/// = 0x20000000 | (100 << 16) | ('N' << 8) | 3
pub const CTLIOCGINFO: c_ulong = 0xC064_4E03;

/// struct sockaddr_ctl (32 字节, sys/kern_control.h)
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockaddrCtl {
    pub sc_len: u8,
    pub sc_family: u8,
    pub ss_sysaddr: u16,
    pub sc_id: u32,
    pub sc_unit: u32, // 1-based; 连接成功得到 utun(sc_unit - 1)
    pub sc_reserved: [u32; 5],
}

/// struct pollfd
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PollFd {
    pub fd: c_int,
    pub events: i16,
    pub revents: i16,
}

/// struct tm (macOS 布局)
#[repr(C)]
#[derive(Default)]
pub struct Tm {
    pub tm_sec: c_int,
    pub tm_min: c_int,
    pub tm_hour: c_int,
    pub tm_mday: c_int,
    pub tm_mon: c_int,
    pub tm_year: c_int,
    pub tm_wday: c_int,
    pub tm_yday: c_int,
    pub tm_isdst: c_int,
    pub tm_gmtoff: std::os::raw::c_long,
    pub tm_zone: *const c_char,
}

extern "C" {
    fn mach_continuous_time() -> u64;
    fn mach_timebase_info(info: *mut MachTimebase) -> c_int;
    pub fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    pub fn connect(fd: c_int, addr: *const c_void, len: u32) -> c_int;
    pub fn close(fd: c_int) -> c_int;
    pub fn read(fd: c_int, buf: *mut c_void, n: usize) -> isize;
    pub fn write(fd: c_int, buf: *const c_void, n: usize) -> isize;
    fn send(fd: c_int, buf: *const c_void, n: usize, flags: c_int) -> isize;
    pub fn setsockopt(fd: c_int, level: c_int, name: c_int, val: *const c_void, len: u32) -> c_int;
    pub fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    pub fn poll(fds: *mut PollFd, nfds: c_uint, timeout_ms: c_int) -> c_int; // nfds_t = unsigned int
    pub fn signal(sig: c_int, handler: usize) -> usize;
    pub fn geteuid() -> u32;
    pub fn time(t: *mut i64) -> i64;
    pub fn localtime_r(t: *const i64, result: *mut Tm) -> *mut Tm;
}

#[repr(C)]
struct MachTimebase { numer: u32, denom: u32 }

/// Unlike an awake-only timer, this clock advances during macOS system sleep.
pub fn continuous_now() -> std::time::Duration {
    static SCALE: std::sync::OnceLock<(u32, u32)> = std::sync::OnceLock::new();
    let &(numer, denom) = SCALE.get_or_init(|| {
        let mut scale = MachTimebase { numer: 1, denom: 1 };
        let rc = unsafe { mach_timebase_info(&mut scale) };
        assert!(rc == 0 && scale.denom != 0, "mach timebase unavailable");
        (scale.numer, scale.denom)
    });
    let nanos = unsafe { mach_continuous_time() } as u128 * numer as u128 / denom as u128;
    std::time::Duration::from_nanos(nanos.min(u64::MAX as u128) as u64)
}

pub fn last_error() -> std::io::Error {
    std::io::Error::last_os_error()
}

// ---- 信号处理 ----
//
// 修复 Swift 版两个问题:
//  1. SIGPIPE 从未处理 → 服务器断开后任何一次 send 都会直接杀死进程,
//     来不及清理路由, 还给网关留下半开隧道(RESEARCH.md §2.12 的污染来源之一)。
//  2. Ctrl-C 处理器挂在主队列, 而主线程被 run() 阻塞 → 永远不执行。
//     这里改为信号处理器只置一个无锁原子标志, 由 poll 循环每轮检查。

static SIGINT_FLAG: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

extern "C" fn on_sigint(_sig: c_int) {
    SIGINT_FLAG.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// 全程忽略 SIGPIPE(每个 socket 另配 SO_NOSIGPIPE 双保险)
pub fn ignore_sigpipe() {
    unsafe {
        signal(SIGPIPE, SIG_IGN);
    }
}

pub fn install_sigint() {
    unsafe {
        signal(SIGINT, on_sigint as *const () as usize);
    }
}

pub fn sigint_received() -> bool {
    SIGINT_FLAG.load(std::sync::atomic::Ordering::SeqCst)
}

// ---- 封装: EINTR 重试 ----

/// poll 带 EINTR 重试; timeout_ms < 0 表示无限等待
pub fn poll_wait(fds: &mut [PollFd], timeout_ms: i32) -> std::io::Result<i32> {
    loop {
        let r = unsafe { poll(fds.as_mut_ptr(), fds.len() as c_uint, timeout_ms) };
        if r < 0 {
            let e = last_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        return Ok(r);
    }
}

/// 单 fd 可读等待; 返回 true = 有数据
pub fn poll_readable(fd: i32, timeout_ms: i32) -> std::io::Result<bool> {
    let mut pfd = PollFd { fd, events: POLLIN, revents: 0 };
    Ok(poll_wait(std::slice::from_mut(&mut pfd), timeout_ms)? > 0)
}

/// fd 必须设置 O_NONBLOCK；保留短写进度，每 100ms 检查取消和绝对截止期。
/// 失败后调用方必须关闭连接，
/// 不能重新发送整帧，否则已发出的前缀会破坏帧边界。
pub fn send_all_deadline(
    fd: i32,
    mut data: &[u8],
    deadline: std::time::Instant,
    cancelled: impl Fn() -> bool,
) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    use std::time::Instant;
    while !data.is_empty() {
        if cancelled() {
            return Err(Error::new(ErrorKind::Interrupted, "发送已取消"));
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(Error::new(ErrorKind::TimedOut, "发送超时"));
        }
        let n = unsafe { send(fd, data.as_ptr().cast(), data.len(), MSG_DONTWAIT) };
        if n > 0 {
            data = &data[n as usize..];
            continue;
        }
        if n == 0 {
            return Err(Error::new(ErrorKind::WriteZero, "socket 零字节写入"));
        }
        let err = last_error();
        match err.kind() {
            ErrorKind::Interrupted => continue,
            ErrorKind::WouldBlock => {
                let mut pfd = [PollFd { fd, events: POLLOUT, revents: 0 }];
                let ms = deadline.saturating_duration_since(Instant::now())
                    .as_millis().clamp(1, 100) as i32;
                poll_wait(&mut pfd, ms)?;
            }
            _ => return Err(err),
        }
    }
    Ok(())
}

/// 阻塞 fd 上的 write 循环(处理短写 + EINTR)
pub fn write_all_fd(fd: i32, mut data: &[u8]) -> std::io::Result<()> {
    while !data.is_empty() {
        let n = unsafe { write(fd, data.as_ptr() as *const c_void, data.len()) };
        if n < 0 {
            let e = last_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        data = &data[n as usize..];
    }
    Ok(())
}

/// 阻塞 fd 上的单次 read(EINTR 重试)。Ok(0) = 对端关闭。
pub fn read_fd(fd: i32, buf: &mut [u8]) -> std::io::Result<usize> {
    loop {
        let n = unsafe { read(fd, buf.as_mut_ptr() as *mut c_void, buf.len()) };
        if n < 0 {
            let e = last_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        return Ok(n as usize);
    }
}

/// TCP fd 一次性配置: TCP_NODELAY(握手三连发按独立分段出网, 与真实客户端一致)
/// + SO_NOSIGPIPE + 官方相同的 1 MiB 收发缓冲请求。
pub fn configure_tcp_socket(fd: i32) {
    let one: c_int = 1;
    unsafe {
        setsockopt(fd, 6 /*IPPROTO_TCP*/, 1 /*TCP_NODELAY*/,
                   &one as *const c_int as *const c_void, 4);
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE,
                   &one as *const c_int as *const c_void, 4);
        // Best effort: macOS may cap the requested size. Never claim the
        // effective buffer equals this request or fail an otherwise usable VPN.
        let buffer_bytes: c_int = 1024 * 1024;
        for (option, label) in [(0x1001, "SO_SNDBUF"), (0x1002, "SO_RCVBUF")] {
            if setsockopt(fd, SOL_SOCKET, option,
                (&buffer_bytes as *const c_int).cast(), 4) != 0 {
                eprintln!("[socket] {label} 1 MiB 请求失败: {}", last_error());
            }
        }
        // Kernel fallback for idle half-open sockets; application echo deadlines
        // still detect data-plane failures while traffic is outstanding.
        setsockopt(fd, SOL_SOCKET, 0x0008 /* SO_KEEPALIVE */,
                   &one as *const c_int as *const c_void, 4);
        for (option, value) in [(0x10, 10 as c_int), (0x101, 3), (0x102, 3)] {
            setsockopt(fd, 6 /* IPPROTO_TCP */, option,
                       &value as *const c_int as *const c_void, 4);
        }
    }
}

/// 本地时间 HH:MM:SS(日志用)
pub fn local_hms() -> String {
    let mut t: i64 = 0;
    let mut tm = Tm::default();
    unsafe {
        time(&mut t);
        localtime_r(&t, &mut tm);
    }
    format!("{:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec)
}

pub fn is_root() -> bool {
    unsafe { geteuid() == 0 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::{TcpListener, TcpStream};
    use std::os::unix::io::AsRawFd;
    use std::time::{Duration, Instant};

    fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let sender = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (receiver, _) = listener.accept().unwrap();
        configure_tcp_socket(sender.as_raw_fd());
        sender.set_nonblocking(true).unwrap();
        // 小发送缓冲确保测试经过短写/EAGAIN 路径。
        let size: c_int = 4096;
        assert_eq!(unsafe { setsockopt(sender.as_raw_fd(), SOL_SOCKET, 0x1001,
            (&size as *const c_int).cast(), 4) }, 0); // SO_SNDBUF
        (sender, receiver)
    }

    #[test]
    fn send_deadline_preserves_bytes_across_short_writes() {
        let (sender, mut receiver) = pair();
        let payload: Vec<u8> = (0..1024 * 1024).map(|i| (i % 251) as u8).collect();
        let len = payload.len();
        let reader = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(30));
            let mut out = vec![0; len];
            receiver.read_exact(&mut out).unwrap();
            out
        });
        let result = send_all_deadline(sender.as_raw_fd(), &payload,
            Instant::now() + Duration::from_secs(3), || false);
        drop(sender);
        let actual = reader.join().unwrap();
        result.unwrap();
        assert_eq!(actual, payload);
    }

    #[test]
    fn blocked_send_can_be_cancelled_before_deadline() {
        let (sender, _nonreading_receiver) = pair();
        let start = Instant::now();
        let result = send_all_deadline(sender.as_raw_fd(), &vec![7; 1024 * 1024],
            start + Duration::from_secs(3), || start.elapsed() >= Duration::from_millis(30));
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::Interrupted);
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}
