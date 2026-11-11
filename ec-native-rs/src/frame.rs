//! AABB 帧格式 —— svpnservice 反汇编 + L3VPN.log 双重证实(与 Swift ECFrame.swift 对齐):
//!
//! 命令隧道帧(tunnel type 0): "AABB" + 24B 结构体, 整数字段小端
//!   +0x04 u32 type   (HandCmdMsg @0x100117b30, 0..15 跳转表; 15=HEARTBEAT)
//!   +0x08 u32 tapIP  (网络字节序语义存放)
//!   +0x0C u32 enc    +0x10 u32 lanIP +0x14 u32 udpPort +0x18 u32 zip
//!
//! 数据隧道帧: 12B 头 + payload
//!   +0x04 u32 BE totalLength(含头) +0x08 u32 BE 压缩方式(0=无,3=LZO,5=ZLIB)

pub const MAGIC: [u8; 4] = [0x41, 0x41, 0x42, 0x42]; // "AABB"
pub const DATA_HEADER_LEN: usize = 12;
pub const HEARTBEAT_CMD: u32 = 15;
pub const SEND_IP_CMD: u32 = 0;
/// 服务器→客户端主动命令(rea-official-protocol-gaps-2026-11-11 §Q1, 跳转表 @0x10011b48c)
pub const SERVER_RESET_CMD: u32 = 3;
pub const SHUTDOWN_CMD: u32 = 8;
pub const IPKICK_CMD: u32 = 14;

pub fn u32be(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

pub fn u32le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

pub fn put_u32be(v: u32, out: &mut Vec<u8>) {
    out.extend_from_slice(&v.to_be_bytes());
}

pub fn put_u32le(v: u32, out: &mut Vec<u8>) {
    out.extend_from_slice(&v.to_le_bytes());
}

// MARK: - 命令隧道消息

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmdMessage {
    pub type_: u32,
    pub tap_ip: u32, // 网络字节序语义
    pub enc: u32,
    pub lan_ip: u32,
    pub udp_port: u32,
    pub zip: u32,
}

impl CmdMessage {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        put_u32le(self.type_, &mut out);
        put_u32le(self.tap_ip, &mut out);
        put_u32le(self.enc, &mut out);
        put_u32le(self.lan_ip, &mut out);
        put_u32le(self.udp_port, &mut out);
        put_u32le(self.zip, &mut out);
        out
    }

    pub fn parse(raw: &[u8]) -> Option<CmdMessage> {
        if raw.len() < 28 || raw[0..4] != MAGIC {
            return None;
        }
        Some(CmdMessage {
            type_: u32le(raw, 4),
            tap_ip: u32le(raw, 8),
            enc: u32le(raw, 12),
            lan_ip: u32le(raw, 16),
            udp_port: u32le(raw, 20),
            zip: u32le(raw, 24),
        })
    }

    pub fn ip(a: u8, b: u8, c: u8, d: u8) -> u32 {
        (a as u32) << 24 | (b as u32) << 16 | (c as u32) << 8 | d as u32
    }

    pub fn tap_ip_string(&self) -> String {
        format_ip(self.tap_ip)
    }
}

pub fn format_ip(v: u32) -> String {
    format!("{}.{}.{}.{}", v >> 24 & 0xff, v >> 16 & 0xff, v >> 8 & 0xff, v & 0xff)
}

/// 严格解析 A.B.C.D(Swift 版解析失败静默返回 0, 这里显式报错)
pub fn parse_ip(s: &str) -> Option<u32> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut v: u32 = 0;
    for p in parts {
        let o: u8 = p.parse().ok()?;
        v = v << 8 | o as u32;
    }
    Some(v)
}

// MARK: - 数据隧道帧

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataHeader {
    pub total_length: u32, // 含 12 字节头
    pub flags: u32,        // 压缩方式
}

impl DataHeader {
    pub fn parse(raw: &[u8]) -> Option<DataHeader> {
        if raw.len() < DATA_HEADER_LEN || raw[0..4] != MAGIC {
            return None;
        }
        Some(DataHeader {
            total_length: u32be(raw, 4),
            flags: u32be(raw, 8),
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        put_u32be(self.total_length, &mut out);
        put_u32be(self.flags, &mut out);
        out
    }
}

pub fn make_data_frame(payload: &[u8], flags: u32) -> Vec<u8> {
    let mut out = DataHeader {
        total_length: (DATA_HEADER_LEN + payload.len()) as u32,
        flags,
    }
    .encode();
    out.extend_from_slice(payload);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmd_message_roundtrip() {
        let msg = CmdMessage {
            type_: SEND_IP_CMD,
            tap_ip: CmdMessage::ip(172, 30, 1, 252),
            enc: 1,
            lan_ip: CmdMessage::ip(172, 30, 1, 252),
            udp_port: 0,
            zip: 0,
        };
        let raw = msg.encode();
        assert_eq!(raw.len(), 28);
        assert_eq!(&raw[0..4], &MAGIC);
        assert_eq!(CmdMessage::parse(&raw), Some(msg.clone()));
        assert_eq!(msg.tap_ip_string(), "172.30.1.252");
    }

    #[test]
    fn data_header_roundtrip() {
        let frame = make_data_frame(&[1, 2, 3, 4], 0);
        assert_eq!(frame.len(), 16);
        assert_eq!(
            DataHeader::parse(&frame),
            Some(DataHeader { total_length: 16, flags: 0 })
        );
        // 坏魔数
        assert_eq!(DataHeader::parse(&[0u8; 12]), None);
    }

    #[test]
    fn ip_parsing() {
        assert_eq!(parse_ip("172.30.1.252"), Some(CmdMessage::ip(172, 30, 1, 252)));
        assert_eq!(parse_ip("256.1.1.1"), None);
        assert_eq!(parse_ip("1.2.3"), None);
        assert_eq!(parse_ip("1.2.3.4.5"), None);
    }

    #[test]
    fn endian_helpers() {
        let mut v = Vec::new();
        put_u32be(0x01020304, &mut v);
        put_u32le(0x01020304, &mut v);
        assert_eq!(v, vec![1, 2, 3, 4, 4, 3, 2, 1]);
        assert_eq!(u32be(&v, 0), 0x01020304);
        assert_eq!(u32le(&v, 4), 0x01020304);
    }
}
