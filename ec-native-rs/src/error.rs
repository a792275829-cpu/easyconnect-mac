//! 错误类型 —— 取代 Swift 版的 TunnelError + 大量隐式解包。
//!
//! Swift 版多处 `sockets[kind]!` / `session.tunnelFD!` 强解包, 未连接即崩溃;
//! 这里统一为显式错误, CLI 层打印后以非零码退出并走清理路径。

use std::fmt;

#[derive(Debug)]
pub enum EcError {
    Io(std::io::Error),
    /// 系统调用失败(带上下文名字)
    Sys(String, std::io::Error),
    /// 协议层错误(坏魔数/坏长度/对端行为异常)
    Protocol(String),
    DataChannel(String),
    NeedsRoot,
    NoFreeUnit,
    Timeout(String),
}

impl fmt::Display for EcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EcError::Io(e) => write!(f, "io error: {e}"),
            EcError::Sys(name, e) => write!(f, "syscall {name} failed: {e}"),
            EcError::Protocol(msg) => write!(f, "protocol: {msg}"),
            EcError::DataChannel(msg) => write!(f, "data channel: {msg}"),
            EcError::NeedsRoot => write!(
                f,
                "utun 创建需要 root —— 请用 sudo 运行 (与原版 svpnservice 一致)"
            ),
            EcError::NoFreeUnit => write!(f, "connect(utun_control): 没有空闲 unit"),
            EcError::Timeout(what) => write!(f, "timeout: {what}"),
        }
    }
}

impl std::error::Error for EcError {}

impl From<std::io::Error> for EcError {
    fn from(e: std::io::Error) -> Self {
        EcError::Io(e)
    }
}

pub type Result<T> = std::result::Result<T, EcError>;
