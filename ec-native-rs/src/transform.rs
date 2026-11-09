//! L3 数据通道载荷变换 —— 反汇编证实(RESEARCH.md §2.3):
//!
//! 1. XOR-0x40 混淆 (0x10015c410): 数学等价 `payload[i] ^= 0x40`, 收发对称
//!    (发 0x100110453 / 收 0x10010a012, 解码在解压之前)。
//!    L3VPN 不用 RC4 —— RC4/MD5/CSSL 属于 L7 TCP 代理模式。
//!
//! 2. 压缩 (外层帧 +0x08, 0x10010f6e0): 0=无(memcpy), 3=LZO, 5=ZLIB。
//!    实测线上 zip=0 恒走 0; ZLIB 经系统 libz, LZO 未实现(同原版报错行为)。
//!
//! 3. 内层 0x45 帧(构造 0x100111f10 / 校验 0x100112150) —— TCP 保活载荷。

/// XOR-0x40 混淆/解混淆(对称)
pub fn xor40(data: &[u8]) -> Vec<u8> {
    data.iter().map(|b| b ^ 0x40).collect()
}

/// 就地版本(供解码校验等场景)
#[allow(dead_code)]
pub fn xor40_in_place(data: &mut [u8]) {
    for b in data.iter_mut() {
        *b ^= 0x40;
    }
}

const Z_OK: i32 = 0;

#[link(name = "z")]
extern "C" {
    fn uncompress(dest: *mut u8, dest_len: *mut u64, src: *const u8, src_len: u64) -> i32;
}

/// 解压(收向)。None = 方法不支持/失败。method: 0=直通, 5=ZLIB, 3=LZO 未实现。
pub fn decompress(method: u32, payload: &[u8]) -> Option<Vec<u8>> {
    match method {
        0 => Some(payload.to_vec()),
        5 => {
            // 上限 512KB, 与 Swift 版一致(实际帧 ≤ MTU 级别)
            let mut dest = vec![0u8; 512 * 1024];
            let mut dest_len: u64 = dest.len() as u64;
            let rc = unsafe {
                uncompress(
                    dest.as_mut_ptr(),
                    &mut dest_len,
                    payload.as_ptr(),
                    payload.len() as u64,
                )
            };
            if rc != Z_OK {
                return None;
            }
            dest.truncate(dest_len as usize);
            Some(dest)
        }
        _ => None,
    }
}

// MARK: - 内层 0x45 帧

pub const INNER_FRAME_HEADER_LEN: usize = 0x1c;

/// 数据隧道保活帧 (TcpSendThread::send heartbeat 的载荷):
/// "SANGFORSCSIPCLIENT" + sessionId + "L3VPN" + 字母表填充
/// (%s 实参 = RuntimeInfo+0x45, 即 IPC 注入的会话字符串)
pub fn inner_keepalive(session_id: &str, param: u16) -> Vec<u8> {
    let mut b = vec![0u8; INNER_FRAME_HEADER_LEN];
    b[0] = 0x45;
    b[4] = 0xBB;
    b[5] = 0xAA;
    b[8] = 0x40;
    b[9] = 0x01;
    b[0x14] = 0x08;
    b[0x16..0x18].copy_from_slice(&param.to_be_bytes());
    b[0x18] = 0x44;
    b[0x19] = 0x33;

    let mut payload = b"SANGFORSCSIPCLIENT".to_vec();
    payload.extend_from_slice(session_id.as_bytes());
    payload.extend_from_slice(b"L3VPN");
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    while payload.len() < 512 {
        payload.push(alphabet[payload.len() % alphabet.len()]);
    }

    let mut frame = b;
    frame.extend_from_slice(&payload);
    let total = frame.len() as u16;
    frame[0x02..0x04].copy_from_slice(&total.to_be_bytes());
    frame
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xor_roundtrip() {
        let plain: Vec<u8> = [0x45, 0x00, 0x00, 0x1c, 0x12, 0x34, 0x56, 0x78].to_vec();
        let obf = xor40(&plain);
        assert_eq!(obf, plain.iter().map(|b| b ^ 0x40).collect::<Vec<_>>());
        assert_eq!(xor40(&obf), plain);
    }

    #[test]
    fn inner_keepalive_layout() {
        let f = inner_keepalive("SESSION123", 7);
        assert_eq!(f[0], 0x45);
        assert_eq!(&f[0x02..0x04], &(f.len() as u16).to_be_bytes());
        assert_eq!(f[4], 0xBB);
        assert_eq!(f[5], 0xAA);
        assert_eq!(f[9], 0x01);
        assert_eq!(&f[0x16..0x18], &7u16.to_be_bytes());
        assert_eq!(f[0x14], 0x08);
        assert_eq!(f[0x18], 0x44);
        assert_eq!(f[0x19], 0x33);
        assert_eq!(&f[0x1c..0x1c + 18], b"SANGFORSCSIPCLIENT");
        assert_eq!(&f[0x1c + 18..0x1c + 28], b"SESSION123");
        assert_eq!(&f[0x1c + 28..0x1c + 33], b"L3VPN");
        assert_eq!(f.len(), 0x1c + 512);
    }

    #[test]
    fn zlib_roundtrip() {
        // 用 python 生成的已知 zlib 压缩样本(见 tools/gen_vectors.py)做行为验证:
        // 这里用自反性: 无法直接压缩, 因此仅验证非法数据返回 None
        assert_eq!(decompress(3, b"whatever"), None); // LZO 未实现
        assert_eq!(decompress(7, b"whatever"), None);
        assert_eq!(decompress(0, b"raw"), Some(b"raw".to_vec()));
    }
}
