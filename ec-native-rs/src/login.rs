//! 登录链 —— 第七阶段, 协议来自门户 JS 逆向 + 线上验证(RESEARCH.md §2.9):
//!   1. GET  /por/login_auth.csp?newauth=2   → RSA 模数(512 hex/1024bit) + CSRF_RAND_CODE
//!   2. svpn_password = RSA_PKCS1(公钥, password + "_" + csrf) → hex
//!   3. POST /por/login_psw.csp?anti_replay=1&encrypt=1 → <TwfID>16字符</TwfID>
//!      = 隧道会话令牌(= clientMsg session / 保活令牌)
//!   4. 预热(隧道授权前置): GET /por/conf.csp + /por/rclist.csp (带 TWFID cookie)
//!
//! HTTPS 走系统 libcurl(LibreSSL, 证书链正常校验 —— 网关为 DigiCert 签发),
//! 保持零 crate 依赖。
//!
//! #[FIX] Swift 版两个问题:
//!   * 表单体不做 URL 编码 —— 密码含 &/= 等字符时表单被破坏
//!   * ICU 正则 `[^]]*` 非法, 错误信息回退成整页 HTML —— 改为手工提取

use std::time::Instant;
use crate::http::HttpClient;
use crate::bignum::rsa_pkcs1v15_encrypt;
use crate::error::{EcError, Result};
use crate::hexutil::hex_encode;
use crate::netconfig::truncate;

fn get(url: &str, cookie: Option<&str>, timeout: f64) -> Result<String> {
    HttpClient::new()?.request(url, None, cookie, timeout)
}

/// RFC 3986 unreserved 之外的字符全部百分号编码
pub fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn extract_between(s: &str, open: &str, close: &str) -> Option<String> {
    let start = s.find(open)? + open.len();
    let end = s[start..].find(close)? + start;
    Some(s[start..end].to_string())
}

/// 仅拥有本次账号登录创建的会话；隧道先 Drop，随后通知网关登出。
/// 外部 --session-hex 令牌不归本进程所有，不自动登出。
pub struct LoginLease {
    base: String,
    token: String,
}

impl LoginLease {
    pub fn new(host: &str, port: u16, token: &str) -> Self {
        Self { base: format!("https://{host}:{port}"), token: token.into() }
    }
}

impl Drop for LoginLease {
    fn drop(&mut self) {
        let path = format!("{}/por/logout.csp?twfid={}&language=en_US",
            self.base, percent_encode(&self.token));
        // A broken network must not hold recovery in logout for another 5s.
        if get(&path, Some(&format!("TWFID={}", self.token)), 1.0).is_ok() {
            println!("[logout] 已发送本次会话登出请求");
        } else {
            eprintln!("[logout-warning] 本次会话登出请求失败");
        }
    }
}

// MARK: - 登录主流程

/// 登录结果: 会话令牌 + 门户资源列表原文(用于推导隧道路由)。
pub struct LoginResult {
    pub token: String,
    pub resources: Option<String>,
}

pub fn login(host: &str, port: u16, user: &str, password: &str, timeout: f64) -> Result<LoginResult> {
    let started = Instant::now();
    let mut http = HttpClient::new()?;
    let base = format!("https://{host}:{port}");
    // 1. 模数 + csrf
    let auth_xml = http.request(&format!("{base}/por/login_auth.csp?newauth=2"), None, None, timeout)?;
    println!("[timing] auth_challenge={}ms", started.elapsed().as_millis());
    let modulus = extract_between(&auth_xml, "<RSA_ENCRYPT_KEY>", "</RSA_ENCRYPT_KEY>")
        .ok_or_else(|| EcError::Protocol("登录页无 RSA_ENCRYPT_KEY".into()))?;
    let csrf = extract_between(&auth_xml, "<CSRF_RAND_CODE>", "</CSRF_RAND_CODE>")
        .unwrap_or_else(|| "0".to_string());
    // 2. RSA PKCS1v15(password + "_" + csrf)
    let plain = format!("{password}_{csrf}");
    let enc = rsa_pkcs1v15_encrypt(&modulus, 65537, plain.as_bytes())?;
    let svpn_password = hex_encode(&enc);
    // 3. POST(表单体百分号编码)
    let body = format!(
        "svpn_name={}&svpn_password={}&svpn_req_randcode={}&svpn_rand_code=&mitm_result=",
        percent_encode(user),
        svpn_password,
        percent_encode(&csrf)
    );
    let resp = http.request(
        &format!("{base}/por/login_psw.csp?anti_replay=1&encrypt=1"),
        Some(&body),
        None,
        timeout,
    )?;
    let twf = match extract_between(&resp, "<TwfID>", "</TwfID>") {
        Some(t) if t.len() == 16 => t,
        _ => {
            let msg = extract_between(&resp, "<![CDATA[", "]]>")
                .unwrap_or_else(|| truncate(&resp, 200));
            return Err(EcError::Protocol(format!("登录失败: {msg}")));
        }
    };
    println!("[timing] authenticated={}ms", started.elapsed().as_millis());
    // 4. 会话提升 + 官方完整序列(netlog @官方重连实录, 逐一对齐)
    let cookie = format!("TWFID={twf}");
    let warmup = [
        format!("/por/update_session.csp?twfid={twf}&apiversion=1"),
        "/por/perinfo.csp?apiversion=1".to_string(),
        "/por/svpnSetting.csp?apiversion=1".to_string(),
        "/por/conf.csp".to_string(),
        "/por/rclist.csp".to_string(),
    ];
    let mut resources = None;
    for path in &warmup {
        let step = Instant::now();
        match http.request(&format!("{base}{path}"), None, Some(&cookie), timeout) {
            Ok(response) => {
                if path == "/por/rclist.csp" {
                    println!("[portal] {}", crate::portal::resource_snapshot(&response));
                }
                // 诊断用: ECNATIVE_DUMP=<目录> 时保存门户返回, 便于分析网关下发的
                // 路由/网络配置(不含密码, 但含会话信息, 仅本机排障使用)。
                if let Ok(dir) = std::env::var("ECNATIVE_DUMP") {
                    let name = path.trim_start_matches("/por/").replace(".csp", "");
                    let _ = std::fs::write(
                        std::path::Path::new(&dir).join(format!("{name}.xml")),
                        response.as_bytes(),
                    );
                }
                if path == "/por/rclist.csp" {
                    resources = Some(response);
                }
            }
            Err(_) if path == "/por/rclist.csp" => {
                println!("[portal-warning] 认证后资源列表加载失败，可重新登录刷新");
            }
            _ => {}
        }
        println!("[timing] portal_{}={}ms", path.split('?').next().unwrap_or(path), step.elapsed().as_millis());
    }
    println!("[timing] login_total={}ms", started.elapsed().as_millis());
    Ok(LoginResult { token: twf, resources })
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn percent_encode_cases() {
        assert_eq!(percent_encode("abc123"), "abc123");
        assert_eq!(percent_encode("a&b=c d"), "a%26b%3Dc%20d");
        assert_eq!(percent_encode("中文"), "%E4%B8%AD%E6%96%87");
        assert_eq!(percent_encode("p@ss~w.rd"), "p%40ss~w.rd");
    }

    #[test]
    fn extract_between_works() {
        let s = "x<TwfID>0123456789abcdef</TwfID>y";
        assert_eq!(extract_between(s, "<TwfID>", "</TwfID>"), Some("0123456789abcdef".into()));
        assert_eq!(extract_between(s, "<Nope>", "</Nope>"), None);
        // 实际网关 XML: <Message><![CDATA[...]]></Message>
        assert_eq!(
            extract_between("e<![CDATA[用户名或密码错误]]>z", "<![CDATA[", "]]>"),
            Some("用户名或密码错误".into())
        );
    }


}
