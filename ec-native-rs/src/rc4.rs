//! RC4 —— L7 TCP 代理模式载荷加密(原实现 src/CRemoteSocketChannel.cpp, 收发各一把
//! 16 字节密钥, "RC4_new failed!..." @0x10012d34b)。也用于保存密码解密
//! (key = MD5("sangfor_cn"))。本体是对称流密码, RFC 6229 向量验证。

pub struct Rc4 {
    s: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4 {
    pub fn new(key: &[u8]) -> Rc4 {
        assert!(!key.is_empty(), "RC4 key must not be empty");
        let mut s = [0u8; 256];
        for (k, v) in s.iter_mut().enumerate() {
            *v = k as u8;
        }
        let mut j: u8 = 0;
        for k in 0..256 {
            j = j.wrapping_add(s[k]).wrapping_add(key[k % key.len()]);
            s.swap(k, j as usize);
        }
        Rc4 { s, i: 0, j: 0 }
    }

    /// 对称加解密(同一函数), 就地等价Swift 的 crypt(_ input) -> [UInt8]
    pub fn apply(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            self.i = self.i.wrapping_add(1);
            self.j = self.j.wrapping_add(self.s[self.i as usize]);
            self.s.swap(self.i as usize, self.j as usize);
            *b ^= self.s[(self.s[self.i as usize].wrapping_add(self.s[self.j as usize])) as usize];
        }
    }

    pub fn crypt(&mut self, input: &[u8]) -> Vec<u8> {
        let mut out = input.to_vec();
        self.apply(&mut out);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6229_classic_vectors() {
        let mut r = Rc4::new(b"Key");
        assert_eq!(
            crate::hexutil::hex_encode(&r.crypt(b"Plaintext")),
            "bbf316e8d940af0ad3"
        );
        let mut r = Rc4::new(b"Wiki");
        assert_eq!(
            crate::hexutil::hex_encode(&r.crypt(b"pedia")),
            "1021bf0420"
        );
    }

    #[test]
    fn symmetric_roundtrip() {
        let key: Vec<u8> = (0..16).collect();
        let mut enc = Rc4::new(&key);
        let mut dec = Rc4::new(&key);
        let plain: Vec<u8> = (0..1000).map(|i| (i * 37 % 251) as u8).collect();
        let cipher = enc.crypt(&plain);
        assert_eq!(dec.crypt(&cipher), plain);
    }

    #[test]
    fn stream_continues_across_calls() {
        // RC4 是流密码: 分段调用必须与一次性调用结果一致
        let key = b"0123456789abcdef";
        let plain: Vec<u8> = (0..128u8).collect();
        let mut whole = Rc4::new(key);
        let expect = whole.crypt(&plain);
        let mut piecewise = Rc4::new(key);
        let mut got = Vec::new();
        for chunk in plain.chunks(5) {
            got.extend_from_slice(&piecewise.crypt(chunk));
        }
        assert_eq!(got, expect);
    }
}
