//! System libcurl: one easy handle retains DNS, TLS sessions and live connections.
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_long, c_void};
use std::sync::OnceLock;
use crate::error::{EcError, Result};

#[link(name = "curl")]
extern "C" {
    fn curl_global_init(flags: c_long) -> c_int;
    fn curl_easy_init() -> *mut c_void;
    fn curl_easy_reset(handle: *mut c_void);
    fn curl_easy_setopt(handle: *mut c_void, option: c_int, ...) -> c_int;
    fn curl_easy_perform(handle: *mut c_void) -> c_int;
    fn curl_easy_cleanup(handle: *mut c_void);
    fn curl_easy_strerror(code: c_int) -> *const c_char;
}

pub struct HttpClient(*mut c_void);
unsafe extern "C" fn receive(data: *mut c_char, size: usize, count: usize, user: *mut c_void) -> usize {
    let Some(n) = size.checked_mul(count) else { return 0 };
    let output = &mut *(user as *mut Vec<u8>);
    if output.len().saturating_add(n) > 8 * 1024 * 1024 || output.try_reserve(n).is_err() { return 0; }
    if n > 0 { output.extend_from_slice(std::slice::from_raw_parts(data as *const u8, n)); }
    n
}
fn checked(code: c_int) -> Result<()> {
    if code == 0 { return Ok(()); }
    let message = unsafe { CStr::from_ptr(curl_easy_strerror(code)) }.to_string_lossy();
    Err(EcError::Protocol(format!("HTTPS 请求失败: {message}")))
}
impl HttpClient {
    pub fn new() -> Result<Self> {
        static INIT: OnceLock<c_int> = OnceLock::new();
        checked(*INIT.get_or_init(|| unsafe { curl_global_init(3) }))?;
        let handle = unsafe { curl_easy_init() };
        if handle.is_null() { return Err(EcError::Protocol("无法初始化 libcurl".into())); }
        Ok(Self(handle))
    }
    pub fn request(&mut self, url: &str, body: Option<&str>, cookie: Option<&str>, timeout: f64) -> Result<String> {
        let string = |s: &str| CString::new(s).map_err(|_| EcError::Protocol("HTTP 参数含 NUL".into()));
        let url = string(url)?;
        let body = body.map(string).transpose()?;
        let cookie = cookie.map(string).transpose()?;
        let mut output = Vec::<u8>::new();
        unsafe {
            // Reset per-request options, retaining connection and TLS caches. Certificate
            // and hostname verification stay at libcurl's secure defaults.
            curl_easy_reset(self.0);
            checked(curl_easy_setopt(self.0, 10002, url.as_ptr()))?;
            checked(curl_easy_setopt(self.0, 99, 1 as c_long))?;
            checked(curl_easy_setopt(self.0, 155, (timeout * 1000.0).max(1.0) as c_long))?;
            checked(curl_easy_setopt(self.0, 20011, receive as unsafe extern "C" fn(*mut c_char, usize, usize, *mut c_void) -> usize))?;
            checked(curl_easy_setopt(self.0, 10001, &mut output as *mut Vec<u8> as *mut c_void))?;
            if let Some(cookie) = &cookie { checked(curl_easy_setopt(self.0, 10022, cookie.as_ptr()))?; }
            if let Some(body) = &body {
                checked(curl_easy_setopt(self.0, 60, body.as_bytes().len() as c_long))?;
                checked(curl_easy_setopt(self.0, 10015, body.as_ptr()))?;
            }
            checked(curl_easy_perform(self.0))?;
        }
        Ok(String::from_utf8_lossy(&output).into_owned())
    }
}
impl Drop for HttpClient { fn drop(&mut self) { unsafe { curl_easy_cleanup(self.0) }; } }

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    #[test]
    fn reuses_connection_and_resets_post_and_cookie() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let peer = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
            let mut io = BufReader::new(stream);
            for index in 0..3 {
                let mut request = String::new();
                let mut length = 0;
                loop {
                    let mut line = String::new();
                    assert!(io.read_line(&mut line).unwrap() > 0);
                    if line == "\r\n" { break; }
                    if let Some(value) = line.to_lowercase().strip_prefix("content-length:") { length = value.trim().parse().unwrap(); }
                    request.push_str(&line);
                }
                let mut body = vec![0; length]; io.read_exact(&mut body).unwrap();
                assert!(request.starts_with(if index == 1 { "POST " } else { "GET " }));
                assert_eq!(request.contains("Cookie: TWFID=test"), index == 1);
                assert_eq!(body, if index == 1 { b"a=b".to_vec() } else { vec![] });
                io.get_mut().write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").unwrap();
            }
        });
        let mut client = HttpClient::new().unwrap();
        assert_eq!(client.request(&url, None, None, 2.0).unwrap(), "ok");
        assert_eq!(client.request(&url, Some("a=b"), Some("TWFID=test"), 2.0).unwrap(), "ok");
        assert_eq!(client.request(&url, None, None, 2.0).unwrap(), "ok");
        peer.join().unwrap();
    }
}
