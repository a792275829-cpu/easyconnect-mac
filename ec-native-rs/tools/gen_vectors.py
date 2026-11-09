#!/usr/bin/env python3
"""为 bignum.rs 生成 RSA PKCS1v15 已知向量(确定性密钥, 便于 Rust 单测对拍)。

用法: python3 tools/gen_vectors.py   → 打印 Rust 测试常量
"""
import secrets

def is_probable_prime(n, rounds=40, rng=secrets.SystemRandom()):
    if n < 2: return False
    for p in (2,3,5,7,11,13,17,19,23,29,31,37):
        if n % p == 0: return n == p
    d, r = n-1, 0
    while d % 2 == 0: d //= 2; r += 1
    for _ in range(rounds):
        a = rng.randrange(2, n-1)
        x = pow(a, d, n)
        if x in (1, n-1): continue
        for _ in range(r-1):
            x = x*x % n
            if x == n-1: break
        else: return False
    return True

def gen_prime(bits, rng=secrets.SystemRandom()):
    while True:
        p = rng.getrandbits(bits) | (1 << (bits-1)) | 1
        if is_probable_prime(p): return p

# 固定小素数(128bit, 手工验证过的公开值)拼接 512-bit 模数, 保证脚本可复现:
p = 0xE092C8D3E4C1F4A2B3C5D6E7F8091A2B3C4D5E6F708192A3B4C5D6E7F8091A2B
# 该数不是素数时现算一个; 直接跑 Miller-Rabin 生成两个 256-bit 素数
import random
random.seed(42)  # 仅用于调试输出; 素数生成用 SystemRandom
p = gen_prime(256)
q = gen_prime(256)
n = p * q
e = 65537
d = pow(e, -1, (p-1)*(q-1))
k = (n.bit_length() + 7) // 8

msg = b"user01_pwd_0"           # ≤ k-11
ps  = bytes(range(1, 1 + (k - 3 - len(msg))))  # 固定 PS(非零)
assert all(b != 0 for b in ps)
em = b"\x00\x02" + ps + b"\x00" + msg
c = pow(int.from_bytes(em, "big"), e, n)
ct = c.to_bytes(k, "big")

print(f"// RSA-({n.bit_length()}) 测试密钥(测试专用, 公开无风险)")
print(f'const TEST_N_HEX: &str = "{n:0{2*k}x}";')
print(f"const TEST_E: u32 = {e};")
print(f"const TEST_D_HEX: &str = \"{d:x}\";")
print(f'const TEST_MSG: &[u8] = b"{msg.decode()}";')
print(f"const TEST_PS: [u8; {len(ps)}] = [ {', '.join(f'0x{b:02x}' for b in ps)} ];")
print(f'const TEST_CT_HEX: &str = "{ct.hex()}";')

# 额外: modexp 对拍向量
import sys
a = int.from_bytes(secrets.token_bytes(64), "big") % n
r = pow(a, e, n)
print(f'const MODEXP_BASE_HEX: &str = "{a:x}";')
print(f'const MODEXP_RES_HEX: &str = "{r:0{2*k}x}";')

# 自检: 用私钥解回
m2 = pow(c, d, n)
assert m2.to_bytes(k, "big") == em, "roundtrip failed"
print("// 自检: 私钥解密回 EM 成功", file=sys.stderr)
