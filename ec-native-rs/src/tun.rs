//! utun 隧道设备 —— 等价原 svpnservice CLinuxTun 的 utun 部分
//! ("com.apple.net.utun_control" 字符串证实)。
//!
//! Apple Silicon 完全原生支持, 无需 kext/NetworkExtension, 仅需 root。
//! 线上格式: 每个包前有 4 字节地址族头(网络字节序), AF_INET=2, AF_INET6=30。
//!
//! #[FIX] Swift 版把 AF 头按主机序 load 成 u32; utun 的族字段是网络字节序,
//! 这里统一按 BE 解析。

use std::os::raw::c_void;

use crate::error::{EcError, Result};
use crate::sys::{self, SockaddrCtl};

const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control";
const CTL_INFO_BUF: usize = 512; // 内核按 ctl_info(100B) 拷贝, 缓冲给足防布局假设(Swift 版踩过堆溢出坑)
const EPERM: i32 = 1;
const EBUSY: i32 = 16;
const EEXIST: i32 = 17;
const EADDRINUSE: i32 = 48;
const SOCKADDR_CTL_LEN: u32 = 32;

pub struct TunnelDevice {
    fd: i32,
    pub interface_name: String,
}

impl TunnelDevice {
    pub fn open() -> Result<TunnelDevice> {
        // 1. CTLIOCGINFO 查询 utun control 的 kext id
        let mut info = [0u8; CTL_INFO_BUF];
        info[4..4 + UTUN_CONTROL_NAME.len()].copy_from_slice(UTUN_CONTROL_NAME); // ctl_name @ +4
        let probe = unsafe { sys::socket(sys::AF_SYSTEM, sys::SOCK_DGRAM, sys::SYSPROTO_CONTROL) };
        if probe < 0 {
            return Err(EcError::Sys("socket(AF_SYSTEM)".to_string(), sys::last_error()));
        }
        let rc = unsafe { sys::ioctl(probe, sys::CTLIOCGINFO, info.as_mut_ptr() as *mut c_void) };
        let ioctl_err = sys::last_error();
        unsafe { sys::close(probe) };
        if rc != 0 {
            return Err(EcError::Sys("CTLIOCGINFO".to_string(), ioctl_err));
        }
        let ctl_id = u32::from_ne_bytes([info[0], info[1], info[2], info[3]]);
        if ctl_id == 0 {
            return Err(EcError::Sys("CTLIOCGINFO(ctl_id=0)".to_string(), ioctl_err));
        }

        // 2. 逐 unit 尝试连接(1-based; 成功即得到 utun(unit-1))
        for unit in 1..=255u32 {
            let s = unsafe { sys::socket(sys::AF_SYSTEM, sys::SOCK_DGRAM, sys::SYSPROTO_CONTROL) };
            if s < 0 {
                return Err(EcError::Sys("socket(AF_SYSTEM)".to_string(), sys::last_error()));
            }
            let sa = SockaddrCtl {
                sc_len: SOCKADDR_CTL_LEN as u8,
                sc_family: sys::AF_SYSTEM as u8,
                ss_sysaddr: sys::AF_SYS_CONTROL as u16,
                sc_id: ctl_id,
                sc_unit: unit,
                sc_reserved: [0; 5],
            };
            let rc = unsafe {
                sys::connect(s, &sa as *const SockaddrCtl as *const c_void, SOCKADDR_CTL_LEN)
            };
            if rc == 0 {
                let name = format!("utun{}", unit - 1);
                println!("✅ 已创建 {name} (fd={s}) —— Apple Silicon 原生, 无 kext");
                return Ok(TunnelDevice { fd: s, interface_name: name });
            }
            let e = sys::last_error();
            unsafe { sys::close(s) };
            let code = e.raw_os_error().unwrap_or(0);
            if code == EPERM {
                return Err(EcError::NeedsRoot); // 非 root 不再空转扫描
            }
            if code == EADDRINUSE || code == EEXIST || code == EBUSY {
                continue; // 该 unit 被占用
            }
            return Err(EcError::Sys(format!("connect(utun unit {unit})"), e));
        }
        Err(EcError::NoFreeUnit)
    }

    pub fn set_nonblocking(&self) -> Result<()> {
        // FIONBIO from the Darwin SDK; preserves the other descriptor flags.
        let enabled: i32 = 1;
        if unsafe { sys::ioctl(self.fd, 0x8004667e, &enabled) } < 0 { return Err(sys::last_error().into()); }
        Ok(())
    }

    pub fn fd(&self) -> i32 {
        self.fd
    }

    /// 读一个 IP 包(自动剥离 4 字节 AF 头, 族字段按网络字节序解析)。
    /// None = 暂无包/已关闭。
    pub fn read_packet(&self) -> Result<Option<(u32, Vec<u8>)>> {
        let mut buf = vec![0u8; 4 + 65535];
        let n = match sys::read_fd(self.fd, &mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(None),
            Err(e) => return Err(EcError::Sys("read(tun)".to_string(), e)),
        };
        if n <= 4 {
            return Ok(None);
        }
        let family = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        Ok(Some((family, buf[4..n].to_vec())))
    }

    pub fn write_ipv4(&self, packet: &[u8]) -> Result<()> {
        let mut frame = Vec::with_capacity(4 + packet.len());
        frame.extend_from_slice(&2u32.to_be_bytes()); // AF_INET, 网络字节序
        frame.extend_from_slice(packet);
        sys::write_all_fd(self.fd, &frame).map_err(|e| EcError::Sys("write(tun)".to_string(), e))
    }
}

impl Drop for TunnelDevice {
    fn drop(&mut self) {
        unsafe {
            sys::close(self.fd);
        }
    }
}
