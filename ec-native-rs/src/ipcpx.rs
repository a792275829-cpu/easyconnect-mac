//! IPCPX 数据帧编解码 + SEND_IP 解析 —— 第六阶段, 反汇编(0x1001105e0 构造函数)
//! 与 pcap 线上字节双重验证。
//!
//! 数据帧线格式(12B 头 + 载荷):
//!   +0x00 "IPCP"  +0x04 u32 LE totalLength(含头) +0x08 u32 LE 保留
//!   +0x0c XOR-0x40(内层), 内层 = IP 包或 76B 保活伪 IP 包
//!
//! SEND_IP 帧(t0, 服务器→客户端): AABB | u32LE type=0 | 05000002 | u32LE enc | u32BE VIP
//!   tapIP (+8) 是分配的虚拟 IP；lanIP (+16) 是网关局域网地址。

use crate::frame::MAGIC;
use crate::transform::xor40;

pub const MAGIC_IPCP: [u8; 4] = [0x49, 0x50, 0x43, 0x50]; // "IPCP"
pub const HEADER_LEN: usize = 12;

/// 编码数据帧: "IPCP" + u32le(len) + u32le(0) + XOR-0x40(payload)
pub fn encode(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(&MAGIC_IPCP);
    out.extend_from_slice(&((HEADER_LEN + payload.len()) as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&xor40(payload));
    out
}

/// 流式解析器: 喂入任意 chunk, 吐出完整帧的内层(XOR 已解码)。
///
/// #[FIX] Swift 版在缓冲以 0x49('I')开头但魔数不匹配时 firstIndex 命中位置 0,
/// removeFirst(0) 零进度 → 100% CPU 死循环。这里保证每轮至少前进 1 字节。
#[derive(Default)]
pub struct StreamDecoder {
    buf: Vec<u8>,
}

impl StreamDecoder {
    pub fn new() -> Self {
        StreamDecoder { buf: Vec::new() }
    }

    pub fn feed(&mut self, chunk: &[u8]) -> Vec<Vec<u8>> {
        self.buf.extend_from_slice(chunk);
        let mut frames = Vec::new();
        while self.buf.len() >= HEADER_LEN {
            if self.buf[0..4] == MAGIC_IPCP {
                let total = crate::frame::u32le(&self.buf, 4) as usize;
                if !(HEADER_LEN..=65535 + HEADER_LEN).contains(&total) {
                    // 坏长度: 只丢 1 字节, 保留后续可能存在的合法帧
                    self.buf.drain(..1);
                    continue;
                }
                if self.buf.len() < total {
                    break; // 等待更多数据
                }
                // 外层 +0x08 = 压缩方式(0x10010f6e0): 0=无, 3=LZO, 5=ZLIB (线上恒 0)
                let flags = crate::frame::u32be(&self.buf, 8);
                let inner = xor40(&self.buf[12..total]);
                let inner = if flags != 0 {
                    match crate::transform::decompress(flags, &inner) {
                        Some(d) => d,
                        None => {
                            println!("[decoder] 解压方式 {flags} 不支持/失败, 按原始数据透传");
                            inner
                        }
                    }
                } else {
                    inner
                };
                frames.push(inner);
                self.buf.drain(..total);
            } else {
                // 重同步: 跳到下一个 'I'(始终至少前进 1 字节)
                match self.buf[1..].iter().position(|&b| b == 0x49) {
                    Some(i) => {
                        self.buf.drain(..i + 1);
                    }
                    None => self.buf.clear(),
                }
            }
        }
        frames
    }
}

// MARK: - SEND_IP

#[derive(Debug, Clone)]
pub struct SendIP {
    pub vip: u32, // tapIP，BE 语义，例如 02000099 = 2.0.0.153
    pub lan_ip: u32, // 网关 LAN 地址，不能配置为客户端地址
    #[allow(dead_code)] // 协议字段(1=加密), 与 Swift SendIP 对位保留
    pub enc: u32,
    #[cfg(test)]
    pub raw: Vec<u8>,
}

/// 解析 AABB 命令帧; type=0 时返回 SEND_IP
pub fn parse_command(frame: &[u8]) -> Option<(u32, Option<SendIP>)> {
    if frame.len() < 16 || frame[0..4] != MAGIC {
        return None;
    }
    let type_ = crate::frame::u32le(frame, 4);
    if type_ != 0 || frame.len() < 20 {
        return Some((type_, None));
    }
    let enc = crate::frame::u32le(frame, 12);
    let vip = crate::frame::u32be(frame, 8);
    let lan_ip = crate::frame::u32be(frame, 16);
    Some((
        type_,
        Some(SendIP {
            vip,
            lan_ip,
            enc,
            #[cfg(test)]
            raw: frame.to_vec(),
        }),
    ))
}

/// 在任意字节流中逐字节扫描 AABB 命令帧(TCP 残帧/粘帧安全)
pub fn scan_send_ip(chunk: &[u8]) -> Option<SendIP> {
    if chunk.len() < 40 {
        return None;
    }
    for i in 0..=chunk.len().saturating_sub(40) {
        if chunk[i..i + 4] == MAGIC {
            let end = i + 40;
            if let Some((0, Some(sip))) = parse_command(&chunk[i..end]) {
                return Some(sip);
            }
        }
    }
    None
}

// MARK: - 保活(上行 t5, 每 30s)

/// 官方 TcpSendThread::heartbeat @0x1001105e0 / 构包 @0x100111f10。
/// 76B IPv4 + ICMP echo，不能使用旧会话抓包中已损坏的固定模板。
pub fn make_keepalive(session_token: &str, vip: u32, lan_ip: u32) -> Vec<u8> {
    let mut inner = vec![0u8; 76];
    inner[0] = 0x45;
    inner[2..4].copy_from_slice(&76u16.to_be_bytes());
    inner[4..6].copy_from_slice(&[0xbb, 0xaa]);
    inner[8] = 64;
    inner[9] = 1;
    inner[12..16].copy_from_slice(&vip.to_be_bytes());
    inner[16..20].copy_from_slice(&lan_ip.to_be_bytes());
    inner[20] = 8;
    inner[24..28].copy_from_slice(&[0x55, 0x55, 0x44, 0x33]);
    let payload = format!("SANGFORSCSIPCLIENT{session_token}L3VPNABCDEFGHIJKLMNOPQRSTUVWXYZ");
    let count = payload.len().min(47);
    inner[28..28+count].copy_from_slice(&payload.as_bytes()[..count]);
    let ip_checksum = crate::tunnel_client::checksum16(&inner[..20]);
    inner[10..12].copy_from_slice(&ip_checksum.to_be_bytes());
    let icmp_checksum = crate::tunnel_client::checksum16(&inner[20..]);
    inner[22..24].copy_from_slice(&icmp_checksum.to_be_bytes());
    encode(&inner)
}

/// Official FUN_100112150 accepts ICMP echo replies to VIP with IP total
/// lengths 0x33, 0x4c or 0x550, without requiring identifier/payload markers.
/// Validate the complete IPv4 packet and fixed header layout before accessing
/// those fields. Recognition alone must not confirm health without a sent probe.
pub fn is_keepalive_reply(inner: &[u8], vip: u32) -> bool {
    if inner.len() < 28 || inner[0] != 0x45 { return false; }
    let total = u16::from_be_bytes([inner[2], inner[3]]) as usize;
    matches!(total, 51 | 76 | 1360) && total == inner.len()
        && u16::from_be_bytes([inner[6], inner[7]]) & 0x3fff == 0
        && inner[9] == 1 && inner[16..20] == vip.to_be_bytes()
        && inner[20] == 0 && inner[21] == 0
}

/// t0 命令隧道心跳: JJYY + type=3 + 零44B + 令牌@+0x34 (68B, 抓包 63602 证实)
pub fn make_cmd_heartbeat(session_token: &str) -> Vec<u8> {
    let mut f = vec![0u8; 68];
    f[0..4].copy_from_slice(b"JJYY");
    f[4] = 0x03; // type LE
    let tok = session_token.as_bytes();
    if tok.len() == 16 {
        f[0x34..0x44].copy_from_slice(tok);
    }
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_decode_roundtrip() {
        let mut d = StreamDecoder::new();
        let payload = vec![0x45, 0x00, 0x00, 0x14, 0xaa, 0xbb, 0xde, 0xad];
        let frame = encode(&payload);
        assert_eq!(frame.len(), 12 + payload.len());
        assert_eq!(&frame[0..4], b"IPCP");
        assert_eq!(&frame[4..8], &((12 + payload.len()) as u32).to_le_bytes());
        let out = d.feed(&frame);
        assert_eq!(out, vec![payload]);
    }

    #[test]
    fn fragmentation_reassembly() {
        let mut d = StreamDecoder::new();
        let payload = vec![1u8, 2, 3, 4, 5];
        let frame = encode(&payload);
        let mut out = d.feed(&frame[..5]);
        assert!(out.is_empty());
        out = d.feed(&frame[5..10]);
        assert!(out.is_empty());
        out = d.feed(&frame[10..]);
        assert_eq!(out, vec![payload]);
    }

    #[test]
    fn two_frames_one_chunk() {
        let mut d = StreamDecoder::new();
        let mut both = encode(&[1u8, 2, 3]);
        both.extend_from_slice(&encode(&[9u8, 8, 7, 6, 5]));
        let out = d.feed(&both);
        assert_eq!(out, vec![vec![1, 2, 3], vec![9, 8, 7, 6, 5]]);
    }

    /// #[FIX] 回归: Swift 版此处死循环 —— 缓冲以 'I' 开头但非 IPCP 时零进度
    #[test]
    fn resync_never_hangs() {
        let mut d = StreamDecoder::new();
        let mut garbage = vec![0x49u8, 0x49, 0x50, 0x43, 0x51, 0x00]; // 'I' 开头但魔数错
        garbage.extend_from_slice(&encode(&[0xAAu8, 0xBB]));
        let out = d.feed(&garbage);
        assert_eq!(out, vec![vec![0xAA, 0xBB]]);
    }

    #[test]
    fn resync_no_i_at_all() {
        let mut d = StreamDecoder::new();
        let out = d.feed(&[1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13]);
        assert!(out.is_empty());
        // 后续正常帧仍可解出
        let out = d.feed(&encode(&[7u8]));
        assert_eq!(out, vec![vec![7u8]]);
    }

    #[test]
    fn bad_length_recovers() {
        let mut d = StreamDecoder::new();
        let mut bad = b"IPCP".to_vec();
        bad.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // 非法长度
        bad.extend_from_slice(&encode(&[42u8]));
        let out = d.feed(&bad);
        assert_eq!(out, vec![vec![42u8]]);
    }

    #[test]
    fn send_ip_parse_and_scan() {
        // tapIP 与 lanIP 必须独立解码，完整地址参与数据握手。
        let mut frame = Vec::new();
        frame.extend_from_slice(&MAGIC);
        frame.extend_from_slice(&0u32.to_le_bytes()); // type=0
        frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x05]);
        frame.extend_from_slice(&1u32.to_le_bytes()); // enc
        frame.extend_from_slice(&0xAC1E_01FCu32.to_be_bytes()); // lanIP BE = 172.30.1.252
        frame.extend_from_slice(&[0u8; 20]); // 补足 40B
        let (_, sip) = parse_command(&frame).unwrap();
        let sip = sip.unwrap();
        assert_eq!(sip.vip, 0x0200_0005);
        assert_eq!(sip.lan_ip, 0xAC1E_01FC);
        assert_eq!(sip.vip.swap_bytes(), 0x0500_0002);
        assert!(scan_send_ip(&frame[..39]).is_none());
        // 扫描: 前面放垃圾残帧也能找到
        let mut stream = vec![0x41, 0x41, 0x42]; // 残 AABB(3B)
        stream.extend_from_slice(&frame);
        assert_eq!(scan_send_ip(&stream).unwrap().vip, sip.vip);
        assert!(scan_send_ip(&[1, 2, 3]).is_none());
    }

    #[test]
    fn data_tunnel_uses_all_four_tap_ip_bytes_without_decrement() {
        let mut command = vec![0; 40];
        command[..4].copy_from_slice(&MAGIC);
        command[8..12].copy_from_slice(&[2, 7, 13, 165]);
        command[16..20].copy_from_slice(&[172, 30, 1, 252]);
        let sip = scan_send_ip(&command).unwrap();
        let request = crate::fake_tls::make_client_message(
            5, b"0123456789abcdef", sip.vip.swap_bytes());
        assert_eq!(&request[72..76], &[165, 13, 7, 2]);
        assert_eq!(sip.lan_ip, 0xac1e01fc);
    }

    #[test]
    fn keepalive_is_valid_ipv4_icmp_for_current_session() {
        let token = "0123456789abcdef";
        let wire = make_keepalive(token, 0x02000099, 0xac1e01fc);
        let mut inner = xor40(&wire[12..]);
        assert_eq!(wire.len(), 88);
        assert_eq!(&inner[12..20], &[2, 0, 0, 153, 172, 30, 1, 252]);
        assert_eq!(crate::tunnel_client::checksum16(&inner[..20]), 0);
        assert_eq!(crate::tunnel_client::checksum16(&inner[20..]), 0);
        assert_eq!(&inner[46..62], token.as_bytes());
        assert!(!is_keepalive_reply(&inner, 0x02000099));
        inner[16..20].copy_from_slice(&0x02000099u32.to_be_bytes());
        inner[20] = 0;
        assert!(is_keepalive_reply(&inner, 0x02000099));
        inner[24] ^= 1;
        assert!(is_keepalive_reply(&inner, 0x02000099)); // Official does not require a fixed identifier.
    }

    #[test]
    fn official_reply_variants_without_payload_marker_are_accepted() {
        for size in [51, 76, 1360] {
            let mut inner = vec![0; size];
            inner[0] = 0x45; inner[2..4].copy_from_slice(&(size as u16).to_be_bytes());
            inner[9] = 1; inner[16..20].copy_from_slice(&[2, 0, 0, 153]);
            assert!(is_keepalive_reply(&inner, 0x02000099));
            assert!(!is_keepalive_reply(&inner, 0x02000098));
            let mut bad = inner.clone(); bad[20] = 8; assert!(!is_keepalive_reply(&bad, 0x02000099));
            let mut bad = inner.clone(); bad[21] = 1; assert!(!is_keepalive_reply(&bad, 0x02000099));
            let mut bad = inner.clone(); bad[9] = 6; assert!(!is_keepalive_reply(&bad, 0x02000099));
            let mut bad = inner.clone(); bad[6] = 0x20; assert!(!is_keepalive_reply(&bad, 0x02000099));
            let mut bad = inner.clone(); bad[7] = 1; assert!(!is_keepalive_reply(&bad, 0x02000099));
            let mut bad = inner.clone(); bad[0] = 0x46; assert!(!is_keepalive_reply(&bad, 0x02000099));
            inner.pop(); assert!(!is_keepalive_reply(&inner, 0x02000099));
        }
        for len in 0..28 { assert!(!is_keepalive_reply(&vec![0; len], 0)); }
        let mut other = vec![0; 52]; other[0] = 0x45; other[9] = 1;
        other[2..4].copy_from_slice(&52u16.to_be_bytes());
        assert!(!is_keepalive_reply(&other, 0));
    }

    #[test]
    fn cmd_heartbeat_layout() {
        let f = make_cmd_heartbeat("0123456789abcdef");
        assert_eq!(f.len(), 68);
        assert_eq!(&f[0..4], b"JJYY");
        assert_eq!(f[4], 0x03);
        assert_eq!(&f[0x34..0x44], b"0123456789abcdef");
        assert!(f[5..0x34].iter().all(|&b| b == 0));
    }
}
