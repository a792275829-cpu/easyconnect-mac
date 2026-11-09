//! 最小大整数 + RSA PKCS#1 v1.5 加密 —— 登录链用(门户 init.js:
//! `ecTWFID=com.encryptID({id},0)`, svpn_password = RSA_PKCS1(模数, 65537, pw+"_"+csrf))。
//!
//! 只需要公钥侧的模幂运算, 无需引入 num-bigint/rsa 等第三方 crate:
//! u32 肢体的教科书乘法 + 移位减除法的二进制模归约, 1024-bit 模数、17-bit 指数
//! 的模幂在毫秒级完成(每次登录仅一次)。

use std::cmp::Ordering;

use crate::error::{EcError, Result};
use crate::hexutil::hex_decode;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BigUint {
    /// 小端 u32 肢体, 规范化(无高位零肢体; 零 = 空)
    limbs: Vec<u32>,
}

impl BigUint {
    pub fn zero() -> Self {
        BigUint { limbs: Vec::new() }
    }

    pub fn one() -> Self {
        BigUint { limbs: vec![1] }
    }

    pub fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    fn normalize(&mut self) {
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
    }

    pub fn from_bytes_be(bytes: &[u8]) -> Self {
        let mut limbs = Vec::with_capacity(bytes.len() / 4 + 1);
        let mut end = bytes.len();
        while end > 0 {
            let start = end.saturating_sub(4);
            let mut v: u32 = 0;
            for &b in &bytes[start..end] {
                v = (v << 8) | b as u32;
            }
            limbs.push(v);
            end = start;
        }
        let mut n = BigUint { limbs };
        n.normalize();
        n
    }

    /// 大端字节, 左侧补零到 min_len(RSA 密文必须正好 k 字节)
    pub fn to_bytes_be_padded(&self, min_len: usize) -> Vec<u8> {
        if self.is_zero() {
            return vec![0u8; min_len.max(1)];
        }
        let mut bytes = Vec::with_capacity(self.limbs.len() * 4);
        for limb in self.limbs.iter().rev() {
            bytes.extend_from_slice(&limb.to_be_bytes());
        }
        while bytes.first() == Some(&0) {
            bytes.remove(0);
        }
        while bytes.len() < min_len {
            bytes.insert(0, 0);
        }
        bytes
    }

    pub fn bits(&self) -> usize {
        match self.limbs.last() {
            None => 0,
            Some(&top) => (self.limbs.len() - 1) * 32 + 32 - top.leading_zeros() as usize,
        }
    }

    pub fn bit(&self, i: usize) -> bool {
        self.limbs
            .get(i / 32)
            .is_some_and(|&l| (l >> (i % 32)) & 1 == 1)
    }

    fn cmp(&self, other: &Self) -> Ordering {
        if self.limbs.len() != other.limbs.len() {
            return self.limbs.len().cmp(&other.limbs.len());
        }
        for i in (0..self.limbs.len()).rev() {
            if self.limbs[i] != other.limbs[i] {
                return self.limbs[i].cmp(&other.limbs[i]);
            }
        }
        Ordering::Equal
    }

    /// 教科书乘法, u64 累加防进位丢失
    pub fn mul(a: &Self, b: &Self) -> Self {
        if a.is_zero() || b.is_zero() {
            return BigUint::zero();
        }
        let mut prod = vec![0u32; a.limbs.len() + b.limbs.len()];
        for (i, &ai) in a.limbs.iter().enumerate() {
            let mut carry: u64 = 0;
            for (j, &bj) in b.limbs.iter().enumerate() {
                let cur = prod[i + j] as u64 + ai as u64 * bj as u64 + carry;
                prod[i + j] = cur as u32;
                carry = cur >> 32;
            }
            let mut k = i + b.limbs.len();
            while carry > 0 && k < prod.len() {
                let cur = prod[k] as u64 + carry;
                prod[k] = cur as u32;
                carry = cur >> 32;
                k += 1;
            }
        }
        let mut r = BigUint { limbs: prod };
        r.normalize();
        r
    }

    /// 前提: self >= other
    fn sub_assign(&mut self, other: &Self) {
        let mut borrow: i64 = 0;
        for i in 0..self.limbs.len() {
            let bi = if i < other.limbs.len() { other.limbs[i] as i64 } else { 0 };
            let mut cur = self.limbs[i] as i64 - bi - borrow;
            if cur < 0 {
                cur += 1 << 32;
                borrow = 1;
            } else {
                borrow = 0;
            }
            self.limbs[i] = cur as u32;
        }
        self.normalize();
    }

    fn shl1(&mut self) {
        let mut carry = 0u32;
        for limb in self.limbs.iter_mut() {
            let next = *limb >> 31;
            *limb = (*limb << 1) | carry;
            carry = next;
        }
        if carry > 0 {
            self.limbs.push(carry);
        }
    }

    /// 任意大小整数 mod m(逐位移位-比较-减法, 乘积 ≤ 2048 bit 时足够快)
    pub fn mod_reduce(p: &Self, m: &Self) -> Self {
        debug_assert!(!m.is_zero());
        let mut r = BigUint::zero();
        for i in (0..p.bits()).rev() {
            r.shl1();
            if p.bit(i) {
                if r.limbs.is_empty() {
                    r.limbs.push(1);
                } else {
                    r.limbs[0] |= 1;
                }
            }
            if r.cmp(m) != Ordering::Less {
                r.sub_assign(m);
            }
        }
        r
    }

    pub fn mulmod(a: &Self, b: &Self, m: &Self) -> Self {
        BigUint::mod_reduce(&BigUint::mul(a, b), m)
    }

    /// 模幂(二进制法); e 为 u32 足够覆盖 e=65537
    pub fn mod_pow(base: &Self, e: u32, m: &Self) -> Self {
        let base = BigUint::mod_reduce(base, m);
        let mut result = BigUint::one();
        let mut b = base;
        let mut e = e;
        while e > 0 {
            if e & 1 == 1 {
                result = BigUint::mulmod(&result, &b, m);
            }
            e >>= 1;
            if e > 0 {
                b = BigUint::mulmod(&b, &b, m);
            }
        }
        result
    }
}

/// EME-PKCS1-v1.5 编码 + 公钥加密, 返回 k 字节密文
/// EM = 0x00 || 0x02 || PS(非零随机) || 0x00 || M
pub fn rsa_pkcs1v15_encrypt(modulus_hex: &str, e: u32, msg: &[u8]) -> Result<Vec<u8>> {
    let n_bytes = hex_decode(modulus_hex)?;
    let k = n_bytes.len();
    if k < 12 {
        return Err(EcError::Protocol(format!("RSA 模数过小({k}B)")));
    }
    if msg.len() + 11 > k {
        return Err(EcError::Protocol(format!(
            "明文 {}B 超出 RSA 容量 {}B (k={})",
            msg.len(),
            k - 11,
            k
        )));
    }
    let ps_len = k - 3 - msg.len();
    let ps = random_nonzero_bytes(ps_len)?;
    rsa_encrypt_with_ps(&n_bytes, e, msg, &ps)
}

/// 确定性版本(测试用): 由调用方提供 PS 填充
pub fn rsa_encrypt_with_ps(n_bytes: &[u8], e: u32, msg: &[u8], ps: &[u8]) -> Result<Vec<u8>> {
    let k = n_bytes.len();
    let expected_ps = k - 3 - msg.len();
    if ps.len() != expected_ps {
        return Err(EcError::Protocol(format!(
            "PS 长度 {} != 期望 {expected_ps}",
            ps.len()
        )));
    }
    if ps.contains(&0) {
        return Err(EcError::Protocol("PS 填充必须全为非零字节".into()));
    }
    let n = BigUint::from_bytes_be(n_bytes);
    let mut em = Vec::with_capacity(k);
    em.push(0x00);
    em.push(0x02);
    em.extend_from_slice(ps);
    em.push(0x00);
    em.extend_from_slice(msg);
    let m = BigUint::from_bytes_be(&em);
    let c = BigUint::mod_pow(&m, e, &n);
    Ok(c.to_bytes_be_padded(k))
}

fn random_nonzero_bytes(len: usize) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut f = std::fs::File::open("/dev/urandom")
        .map_err(|e| EcError::Sys("open(/dev/urandom)".to_string(), e))?;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        let mut b = [0u8; 1];
        f.read_exact(&mut b)
            .map_err(|e| EcError::Sys("read(/dev/urandom)".to_string(), e))?;
        if b[0] != 0 {
            out.push(b[0]);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hexutil::hex_encode;

    #[test]
    fn bytes_roundtrip() {
        let n = BigUint::from_bytes_be(&[0x01, 0x00, 0x00, 0x00, 0x00]); // 2^32
        assert_eq!(n.limbs, vec![0, 1]);
        assert_eq!(n.to_bytes_be_padded(5), vec![1, 0, 0, 0, 0]);
        assert_eq!(BigUint::from_bytes_be(&[0]).to_bytes_be_padded(4), vec![0, 0, 0, 0]);
    }

    #[test]
    fn mul_and_bits() {
        // 2^32 * 2^32 = 2^64
        let a = BigUint::from_bytes_be(&[0x01, 0, 0, 0, 0]);
        let p = BigUint::mul(&a, &a);
        assert_eq!(p.bits(), 65);
        let mut expect = vec![0u8; 8];
        expect.insert(0, 1);
        assert_eq!(p.to_bytes_be_padded(9), expect);
    }

    #[test]
    fn mod_pow_small() {
        let m = BigUint::from_bytes_be(&1000u32.to_be_bytes());
        let r = BigUint::mod_pow(&BigUint::from_bytes_be(&2u32.to_be_bytes()), 10, &m);
        assert_eq!(r.to_bytes_be_padded(2), vec![0, 24]); // 1024 mod 1000
    }

    #[test]
    fn mod_pow_u32_boundary() {
        // 2^32 mod (2^32 - 5) = 5; 模数跨 4 个肢体
        let m = BigUint::from_bytes_be(&4294967291u32.to_be_bytes());
        let r = BigUint::mod_pow(&BigUint::from_bytes_be(&2u32.to_be_bytes()), 32, &m);
        assert_eq!(r.to_bytes_be_padded(4), vec![0, 0, 0, 5]);
    }

    #[test]
    fn pkcs1_structure_and_known_vector() {
        // 向量由 tools/gen_vectors.py 生成(512-bit 测试密钥 + 固定 PS)
        const TEST_N_HEX: &str = "6d97cd1e001d26f9b929003155f190bf4ab1f16c5739e5ba9f4ab93fe33ce0c04f9683e621d8f859f8670bef9754d3db3960117af16a331b75f1017d6bbaa13b";
        const TEST_E: u32 = 65537;
        const TEST_MSG: &[u8] = b"user01_pwd_0";
        const TEST_PS: [u8; 49] = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c,
            0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a,
            0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30, 0x31,
        ];
        const TEST_CT_HEX: &str = "534ef51bc174f7de2b8f7a3e808e600f1b83029816ac4410ec07269810a6cb615627d1e70ad43bcbdb7152a54c2f5754ad9f36b9aa4a0505d8f69a82567b3855";
        const MODEXP_BASE_HEX: &str = "01a10285a735e9e3428d0cdece0874d54528a6b1fda32a1b151726722e31a389976b2d19ee7b6f74e96137f9f35fbc5755493a375455b03dce1a9da9d6318c8b";
        const MODEXP_RES_HEX: &str = "30a6a7cb2e85ac6f5a422ffb23e24d77f248dc5ebedd2d246f1336fee6e464f44ade87a1945667edd315be7a375fafdb4096381addb4c60c3141f683e07e8d41";

        // 1) 模幂对拍: pow(base, 65537, n)
        let n = BigUint::from_bytes_be(&hex_decode(TEST_N_HEX).unwrap());
        let base = BigUint::from_bytes_be(&hex_decode(MODEXP_BASE_HEX).unwrap());
        let got = BigUint::mod_pow(&base, TEST_E, &n);
        assert_eq!(hex_encode(&got.to_bytes_be_padded(64)), MODEXP_RES_HEX);

        // 2) 完整 PKCS#1 v1.5 加密对拍(固定 PS → 确定性密文)
        let ct = rsa_encrypt_with_ps(
            &hex_decode(TEST_N_HEX).unwrap(),
            TEST_E,
            TEST_MSG,
            &TEST_PS,
        )
        .unwrap();
        assert_eq!(hex_encode(&ct), TEST_CT_HEX);
        assert_eq!(ct.len(), 64);
    }

    #[test]
    fn pkcs1_rejects_bad_inputs() {
        // 模数太小(< 12B)
        assert!(rsa_pkcs1v15_encrypt("FF", 65537, b"x").is_err());
        // 64B 模数, 明文 60B: 60 + 11 > 64
        let n64 = "F".repeat(128);
        assert!(rsa_pkcs1v15_encrypt(&n64, 65537, &[0x41u8; 60]).is_err());
        // PS 含零字节被拒
        assert!(rsa_encrypt_with_ps(&[0xFFu8; 64], 65537, b"m", &[0x00u8; 60]).is_err());
        // PS 长度不匹配被拒
        assert!(rsa_encrypt_with_ps(&[0xFFu8; 64], 65537, b"m", &[0x01u8; 5]).is_err());
    }
}
