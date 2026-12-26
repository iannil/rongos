//! 连接资源界限：请求读取总时限与并发连接上限。HTTP 门户与 UDS 接入循环共用。

use std::io::{self, Read};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// 同时在途的 HTTP 连接上限。满额时新连接直接关闭，不起线程。
pub const MAX_HTTP_CONNECTIONS: usize = 64;
/// 同时在途的 UDS 连接上限。满额时新连接直接关闭，不起线程。
pub const MAX_UDS_CONNECTIONS: usize = 64;
/// 读取一个请求（头与正文）的总时限，HTTP 与 UDS 相同。
pub const REQUEST_READ_BUDGET: Duration = Duration::from_secs(5);
/// 写回一个响应的时限，HTTP 与 UDS 相同。
pub const RESPONSE_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// 可以设置读超时的套接字。`TcpStream` 与 `UnixStream` 都有这个方法，但 std 没有对应的 trait。
pub trait ReadTimeout {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()>;
}

impl ReadTimeout for TcpStream {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        TcpStream::set_read_timeout(self, timeout)
    }
}

impl ReadTimeout for UnixStream {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        UnixStream::set_read_timeout(self, timeout)
    }
}

/// 带总时限的读取器：每次 `read` 前把剩余时间设为底层套接字的读超时。
/// 单靠每次读超时挡不住每几秒发一个字节的慢速连接，所以按总时限收口；到点返回 `TimedOut`。
pub struct DeadlineReader<'a, S> {
    stream: &'a mut S,
    deadline: Instant,
}

impl<'a, S> DeadlineReader<'a, S> {
    pub fn new(stream: &'a mut S, budget: Duration) -> Self {
        Self { stream, deadline: Instant::now() + budget }
    }
}

impl<S: Read + ReadTimeout> Read for DeadlineReader<'_, S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "读取请求超时"));
        }
        // 不足 1 毫秒按 1 毫秒算：零时长会被内核拒绝。
        self.stream.set_read_timeout(Some(remaining.max(Duration::from_millis(1))))?;
        self.stream.read(buf)
    }
}

/// 一个监听器的并发连接名额。只在监听线程里调用 `acquire`；连接线程只归还名额。
#[derive(Clone)]
pub struct ConnSlots {
    active: Arc<AtomicUsize>,
    max: usize,
}

impl ConnSlots {
    pub fn new(max: usize) -> Self {
        Self { active: Arc::new(AtomicUsize::new(0)), max }
    }

    /// 占用一个名额；已满则返回 `None`。名额随返回的 `ConnSlot` 走，丢弃即归还。
    pub fn acquire(&self) -> Option<ConnSlot> {
        if self.active.load(Ordering::SeqCst) >= self.max {
            return None;
        }
        self.active.fetch_add(1, Ordering::SeqCst);
        Some(ConnSlot { active: self.active.clone() })
    }
}

/// 在途连接的名额。`Drop` 时归还：线程正常结束、panic，或闭包根本没被起出来，名额都不会泄漏。
pub struct ConnSlot {
    active: Arc<AtomicUsize>,
}

impl Drop for ConnSlot {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::net::UnixStream;

    #[test]
    fn a_silent_peer_times_out_at_the_deadline() {
        let (mut a, _b) = UnixStream::pair().unwrap();
        let start = Instant::now();
        let mut buf = [0u8; 16];
        let err = DeadlineReader::new(&mut a, Duration::from_millis(200)).read(&mut buf).unwrap_err();
        assert!(matches!(err.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut), "{err:?}");
        assert!(start.elapsed() < Duration::from_secs(2), "{:?}", start.elapsed());
    }

    #[test]
    fn data_within_the_deadline_is_read() {
        let (mut a, mut b) = UnixStream::pair().unwrap();
        b.write_all(b"abc").unwrap();
        let mut buf = [0u8; 16];
        let n = DeadlineReader::new(&mut a, Duration::from_secs(5)).read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"abc");
    }

    #[test]
    fn a_dripping_peer_still_hits_the_deadline() {
        let (mut a, mut b) = UnixStream::pair().unwrap();
        let drip = std::thread::spawn(move || {
            for _ in 0..40 {
                std::thread::sleep(Duration::from_millis(50));
                if b.write_all(b"x").is_err() {
                    return;
                }
            }
        });
        let start = Instant::now();
        let mut buf = [0u8; 16];
        let mut reader = DeadlineReader::new(&mut a, Duration::from_millis(300));
        let err = loop {
            match reader.read(&mut buf) {
                Ok(0) => panic!("peer closed before the deadline"),
                Ok(n) => assert!(buf[..n].iter().all(|&byte| byte == b'x')),
                Err(e) => break e,
            }
        };
        assert!(matches!(err.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut), "{err:?}");
        assert!(start.elapsed() < Duration::from_secs(2), "{:?}", start.elapsed());
        drop(reader);
        drop(a);
        let _ = drip.join();
    }

    #[test]
    fn slots_run_out_and_come_back() {
        let slots = ConnSlots::new(2);
        let a = slots.acquire().expect("第 1 个名额");
        let b = slots.acquire().expect("第 2 个名额");
        assert!(slots.acquire().is_none(), "满额后不得再发名额");
        drop(a);
        let c = slots.acquire().expect("归还后可以再占");
        drop(b);
        drop(c);
        assert!(slots.acquire().is_some());
    }
}
