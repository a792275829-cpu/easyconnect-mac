//! hex 工具 —— Swift 版多处 hex 解析"跳过非法字符继续"或"失败静默返回 0",
//! 会话材料被静默截断后发给网关必然被拒。这里统一为严格解析, 出错即报。

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// 空格分隔的前 n 字节(日志打印用), 等价 Swift 的 hexPrefix
pub fn hex_prefix(bytes: &[u8], n: usize) -> String {
    bytes
        .iter()
        .take(n)
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// 严格 hex 解码: 忽略空白, 其余必须全部是 hex 且长度为偶数
pub fn hex_decode(s: &str) -> crate::error::Result<Vec<u8>> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if !clean.len().is_multiple_of(2) {
        return Err(crate::error::EcError::Protocol(format!(
            "hex 长度为奇数({}), 无法按字节解析",
            clean.len()
        )));
    }
    let bytes = clean.as_bytes();
    let mut out = Vec::with_capacity(clean.len() / 2);
    for pair in bytes.chunks(2) {
        let hi = hex_val(pair[0]);
        let lo = hex_val(pair[1]);
        match (hi, lo) {
            (Some(h), Some(l)) => out.push(h << 4 | l),
            _ => {
                return Err(crate::error::EcError::Protocol(format!(
                    "hex 含非十六进制字符: {:?}",
                    String::from_utf8_lossy(pair)
                )))
            }
        }
    }
    Ok(out)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let data = vec![0xde, 0xad, 0xbe, 0xef, 0x00, 0x01];
        let hexed = hex_encode(&data);
        assert_eq!(hexed, "deadbeef0001");
        assert_eq!(hex_decode(&hexed).unwrap(), data);
    }

    #[test]
    fn whitespace_tolerant() {
        assert_eq!(hex_decode("de ad\nbeef\t01").unwrap(), vec![0xde, 0xad, 0xbe, 0xef, 0x01]);
    }

    #[test]
    fn rejects_odd_and_bad() {
        assert!(hex_decode("abc").is_err());
        assert!(hex_decode("zz").is_err());
    }

    #[test]
    fn prefix() {
        assert_eq!(hex_prefix(&[0x11, 0x22, 0x33], 2), "11 22");
    }
}
