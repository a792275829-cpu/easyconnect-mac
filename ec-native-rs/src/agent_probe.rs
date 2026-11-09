//! 本地 ECAgent 控制面探测器 —— 官方客户端 root 守护进程的 HTTP 接口:
//!   GET http://127.0.0.1:<port>/ECAgent?op=<Op>&arg1=<..>&token=<..>&Guid=&type=EC
//! (app.asar src/service/util/ec_util.js requetECAgent 证实)
//!
//! 用途: 联调期对照官方客户端状态(资源列表/会话参数), 不在数据路径上。
//! 明文 HTTP, 直接用 std TcpStream 完成, 无需 curl。

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use crate::error::{EcError, Result};
use crate::login::percent_encode;

pub fn get(
    port: u16,
    op: &str,
    args: &[String],
    token: &str,
    timeout_secs: u64,
) -> Result<String> {
    let mut path = format!("/ECAgent?op={}", percent_encode(op));
    for (i, a) in args.iter().enumerate() {
        path.push_str(&format!("&arg{}={}", i + 1, percent_encode(a)));
    }
    path.push_str(&format!(
        "&token={}&Guid=&type=EC",
        percent_encode(token)
    ));

    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .map_err(|e| EcError::Sys(format!("connect(127.0.0.1:{port})"), e))?;
    stream.set_read_timeout(Some(Duration::from_secs(timeout_secs)))?;
    let req = format!("GET {path} HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| EcError::Sys("send(ECAgent)".to_string(), e))?;

    let mut resp = Vec::new();
    stream
        .read_to_end(&mut resp)
        .map_err(|e| EcError::Sys("recv(ECAgent)".to_string(), e))?;
    let text = String::from_utf8_lossy(&resp);
    // 跳过响应头
    Ok(match text.find("\r\n\r\n") {
        Some(i) => text[i + 4..].to_string(),
        None => text.into_owned(),
    })
}
