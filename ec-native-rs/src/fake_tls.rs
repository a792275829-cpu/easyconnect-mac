//! 伪 TLS 握手层 —— 全部来自 svpnservice MakeTunnel 反汇编, 完全确定性, 可逐字节重放。
//!
//! 每条隧道建立序列 (Socket.cpp::MakeTunnel @0x1001154d0):
//!   1. 写 82B 固定 "ClientHello"  (硬编码 @0x100235B60)
//!   2. 收 122B "ServerHello区"    (RecvV ssl ack 0x7a; 原实现不校验内容)
//!   3. 写 43B 固定 "CCS+Finished" (硬编码 @0x100235BC0)
//!   4. 写 76B clientMsg           (BuildClientMsg @0x100115310)
//!   5. 收服务器 AABB 确认帧        (_HandleServerReply)
//!
//! TLS 层是给网关的确定性暗号: ClientHello 的 32B random 与 32B session_id 全部硬编码,
//! 仅提供 1 个密码套件 0x0039, 全程无真 TLS —— 逐字节重放即可。

pub const CLIENT_HELLO: [u8; 82] = [
    0x16, 0x03, 0x01, 0x00, 0x4d, 0x01, 0x00, 0x00, //
    0x49, 0x03, 0x01, 0x46, 0x83, 0x74, 0x24, 0x01, //
    0x43, 0x16, 0x29, 0x1f, 0x95, 0x3e, 0xc9, 0x63, //
    0xb9, 0xfc, 0xb6, 0x16, 0x00, 0xaa, 0x20, 0x15, //
    0xeb, 0x75, 0x07, 0x59, 0x40, 0x8b, 0x8d, 0x0c, //
    0xe1, 0x60, 0x43, 0x20, 0xb1, 0x65, 0xf6, 0x7f, //
    0x5a, 0x6d, 0x2c, 0x54, 0xd2, 0x71, 0x69, 0x97, //
    0x72, 0x58, 0x65, 0xc3, 0x40, 0x9a, 0x8a, 0x0f, //
    0xcd, 0x81, 0xd8, 0x2e, 0xdb, 0x7b, 0x8f, 0xf7, //
    0x1b, 0xc1, 0x80, 0xc6, 0x00, 0x02, 0x00, 0x39, //
    0x01, 0x00, //
];

/// 43B 假握手尾: ChangeCipherSpec(6B) + Finished record(5B+32B)
pub const CLIENT_ACK: [u8; 43] = [
    0x14, 0x03, 0x01, 0x00, 0x01, 0x01, 0x16, 0x03, //
    0x01, 0x00, 0x20, 0x2b, 0xd1, 0xdf, 0x0e, 0xe2, //
    0x4c, 0xda, 0x7a, 0x36, 0x0e, 0xde, 0x24, 0x81, //
    0xb9, 0x79, 0x32, 0x67, 0x8f, 0xf2, 0x88, 0x8c, //
    0xef, 0xa3, 0x7e, 0x50, 0x1c, 0x09, 0x6b, 0x09, //
    0x9c, 0x5a, 0x0d, //
];

/// 服务器回包期望长度 (RecvV ssl ack, 不校验内容)
pub const SERVER_ACK_LEN: usize = 0x7a; // 122

/// 第4通道(CSClient 会话通道)专用 ClientHello:
/// 标准 hello 的 byte[42]=0x33, session_id 前16字节 = 会话令牌 ASCII (抓包 63577 证实)
pub fn make_session_hello(token: &str) -> Vec<u8> {
    let mut h = CLIENT_HELLO.to_vec();
    h[42] = 0x33;
    let tok = token.as_bytes();
    if tok.len() == 16 {
        h[44..60].copy_from_slice(tok);
    }
    h
}

/// TIMQ 会话心跳: "TIMQ" + u32BE type + u32BE seq + 16B令牌 (28B)
/// 首帧 type=4, 后续 type=3; 服务器以 ACKQ(60B) 应答 (抓包 63577 证实)
pub fn make_timq(type_: u32, seq: u32, token: &str) -> Vec<u8> {
    let mut f = Vec::with_capacity(28);
    f.extend_from_slice(b"TIMQ");
    f.extend_from_slice(&type_.to_be_bytes());
    f.extend_from_slice(&seq.to_be_bytes());
    f.extend_from_slice(token.as_bytes());
    f
}

/// clientMsg: 伪 TLS ApplicationData 包裹的隧道请求 (BuildClientMsg @0x100115310, 76B)
///   +0x00 0x17 +0x01..02 03 01 +0x03..04 00 3c (写死 record len)
///   +0x08 "JJYY" +0x0c u32le tunnelType +0x10..0x2f 零
///   +0x30..0x3f 16B 会话材料(16 字符 ASCII 令牌)
///   +0x48 u32 BE: cmd 隧道=0xFFFFFFFF; 数据隧道=tailValue
///
/// 数据隧道尾字段是 SEND_IP tapIP 的原生 uint32 经 htonl 后发送；
/// 在当前 macOS little-endian 实现中，线上的 4B 等于 tapIP 字节反转。
pub fn make_client_message(tunnel_type: u32, session: &[u8; 16], tail_value: u32) -> Vec<u8> {
    let mut b = vec![0u8; 0x4c];
    b[0] = 0x17;
    b[1] = 0x03;
    b[2] = 0x01;
    b[3] = 0x00;
    b[4] = 0x3c;
    b[8..12].copy_from_slice(b"JJYY");
    b[0x0c..0x10].copy_from_slice(&tunnel_type.to_le_bytes());
    b[0x30..0x40].copy_from_slice(session);
    let tail = if tunnel_type < 2 { 0xFFFF_FFFF } else { tail_value };
    b[0x48..0x4c].copy_from_slice(&tail.to_be_bytes());
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_hello_layout() {
        assert_eq!(CLIENT_HELLO.len(), 82);
        assert_eq!(&CLIENT_HELLO[0..3], &[0x16, 0x03, 0x01]);
        // 仅提供密码套件 0x0039
        assert_eq!(&CLIENT_HELLO[78..80], &[0x00, 0x39]);
    }

    #[test]
    fn client_msg_layout() {
        let session = *b"018454e2f7b697fc";
        let m = make_client_message(5, &session, 0x0400_0002);
        assert_eq!(m.len(), 0x4c);
        assert_eq!(m[0], 0x17);
        assert_eq!(&m[8..12], b"JJYY");
        assert_eq!(&m[0x0c..0x10], &5u32.to_le_bytes());
        assert_eq!(&m[0x30..0x40], session.as_slice());
        assert_eq!(&m[0x48..0x4c], &0x0400_0002u32.to_be_bytes());
        // cmd 隧道(type=0)强制 ffffffff
        let cmd = make_client_message(0, &session, 0x1234_5678);
        assert_eq!(&cmd[0x48..0x4c], &0xFFFF_FFFFu32.to_be_bytes());
    }

    #[test]
    fn session_hello_patches_token() {
        let h = make_session_hello("018454e2f7b697fc");
        assert_eq!(h.len(), 82);
        assert_eq!(h[42], 0x33);
        assert_eq!(&h[44..60], b"018454e2f7b697fc");
    }

    #[test]
    fn timq_layout() {
        let f = make_timq(4, 0x1234_5678, "0123456789abcdef");
        assert_eq!(f.len(), 28);
        assert_eq!(&f[0..4], b"TIMQ");
        assert_eq!(&f[4..8], &4u32.to_be_bytes());
        assert_eq!(&f[8..12], &0x1234_5678u32.to_be_bytes());
        assert_eq!(&f[12..28], b"0123456789abcdef");
    }
}
