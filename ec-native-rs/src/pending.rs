//! Bounded, ordered writes. A blocked fd never owns the event loop.
use std::{collections::VecDeque, io::{self, ErrorKind}, time::{Duration, Instant}};

pub const LIMIT: usize = 4 * 1024 * 1024;
pub const HIGH_WATER: usize = 2 * 1024 * 1024;
#[derive(Default)]
pub struct Pending {
    frames: VecDeque<(Vec<u8>, usize)>,
    pub bytes: usize,
    pub peak: usize,
    pub written: u64,
    last_progress: Option<Instant>,
}
impl Pending {
    pub fn push(&mut self, data: Vec<u8>) -> io::Result<()> {
        if self.bytes + data.len() > LIMIT {
            return Err(io::Error::new(ErrorKind::OutOfMemory, "转发队列达到上限"));
        }
        if data.is_empty() { return Ok(()); }
        if self.bytes == 0 { self.last_progress = Some(Instant::now()); }
        self.bytes += data.len();
        self.peak = self.peak.max(self.bytes);
        self.frames.push_back((data, 0));
        Ok(())
    }
    pub fn check_deadline(&self) -> io::Result<()> {
        if self.bytes > 0 && self.last_progress.is_some_and(|t| t.elapsed() >= Duration::from_secs(5)) {
            return Err(io::Error::new(ErrorKind::TimedOut, "转发队列连续 5 秒无写入进展"));
        }
        Ok(())
    }
    pub fn flush(&mut self, atomic: bool, mut write: impl FnMut(&[u8]) -> io::Result<usize>) -> io::Result<()> {
        self.check_deadline()?;
        let mut budget: usize = 256 * 1024;
        while budget > 0 {
            let Some((frame, offset)) = self.frames.front_mut() else { break; };
            let remaining = &frame[*offset..];
            let offered = if atomic { remaining } else { &remaining[..remaining.len().min(budget)] };
            match write(offered) {
                Ok(0) => return Err(io::Error::new(ErrorKind::WriteZero, "零字节写入")),
                Ok(n) if n > offered.len() || (atomic && n != remaining.len()) => {
                    return Err(io::Error::new(ErrorKind::InvalidData, "无效的包写入长度"));
                }
                Ok(n) => {
                    *offset += n;
                    self.bytes -= n;
                    self.written += n as u64;
                    self.last_progress = Some(Instant::now());
                    budget = budget.saturating_sub(n);
                    if *offset == frame.len() { self.frames.pop_front(); }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => break,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn short_writes_and_backpressure_preserve_order() {
        let mut q = Pending::default();
        q.push(b"abcdef".to_vec()).unwrap(); q.push(b"ghi".to_vec()).unwrap();
        let mut out = Vec::new();
        out.clear();
        let mut calls = 0;
        q.flush(false, |b| { calls += 1; if calls == 2 { return Err(ErrorKind::WouldBlock.into()); }
            let n = b.len().min(2); out.extend_from_slice(&b[..n]); Ok(n) }).unwrap();
        assert_eq!(q.bytes, 7); assert_eq!(q.written, 2);
        q.flush(false, |b| { out.extend_from_slice(b); Ok(b.len()) }).unwrap();
        assert_eq!(out, b"abcdefghi"); assert_eq!(q.bytes, 0); assert_eq!(q.written, 9);
    }
    #[test]
    fn real_nonblocking_socket_delivers_exact_bytes() {
        use std::io::{Read, Write};
        let (mut writer, mut reader) = std::os::unix::net::UnixStream::pair().unwrap();
        writer.set_nonblocking(true).unwrap();
        reader.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let payload: Vec<u8> = (0..1024 * 1024).map(|i| (i % 251) as u8).collect();
        let expected = payload.clone();
        let mut q = Pending::default(); q.push(payload).unwrap();
        q.flush(false, |b| writer.write(b)).unwrap();
        assert!(q.bytes > 0); // The budget prevents monopolizing the event loop.
        let peer = std::thread::spawn(move || {
            let mut received = vec![0; expected.len()]; reader.read_exact(&mut received).unwrap();
            assert_eq!(received, expected);
        });
        while q.bytes > 0 { q.flush(false, |b| writer.write(b)).unwrap(); std::thread::yield_now(); }
        peer.join().unwrap();
    }

    #[test]
    fn bounded_atomic_and_expiring() {
        let mut q = Pending::default(); q.push(vec![0; LIMIT]).unwrap();
        assert!(q.push(vec![1]).is_err());
        assert!(q.flush(true, |_| Ok(1)).is_err());
        q.last_progress = Some(Instant::now() - Duration::from_secs(6));
        assert_eq!(q.check_deadline().unwrap_err().kind(), ErrorKind::TimedOut);
    }
}
