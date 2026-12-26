//! Only a bounded, single-line representation of business output is retained.
#[derive(Default)]
pub(super) struct BusinessLog {
    bytes: Vec<u8>,
    truncated: bool,
}

impl BusinessLog {
    pub(super) fn push(&mut self, bytes: &[u8]) {
        let kept = bytes.len().min(1536 - self.bytes.len());
        self.bytes.extend_from_slice(&bytes[..kept]);
        self.truncated |= kept < bytes.len();
    }
    pub(super) fn line(&self) -> String {
        let mut escaped = format!("{:?}", String::from_utf8_lossy(&self.bytes));
        let truncated = self.truncated || escaped.len() > 2048;
        if escaped.len() > 2048 {
            let mut n = 2048;
            while !escaped.is_char_boundary(n) {
                n -= 1
            }
            escaped.truncate(n);
        }
        format!("business_output truncated={truncated} {escaped}")
    }
}

#[cfg(target_os = "linux")]
pub(super) fn supervise(
    command: &mut std::process::Command,
) -> std::io::Result<(std::process::ExitStatus, BusinessLog)> {
    use std::{
        io::{Error, ErrorKind, Read},
        os::fd::AsRawFd,
    };
    let mut child = command.spawn()?;
    let mut data = child.stderr.take().ok_or(ErrorKind::BrokenPipe)?;
    let fd = data.as_raw_fd();
    if unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
        return Err(Error::last_os_error());
    }
    let mut log = BusinessLog::default();
    let mut buffer = [0; 16384];
    loop {
        let status = child.try_wait()?;
        // A background child may retain stderr. Never wait on its EOF after the
        // script exits. The namespace is torn down when this supervisor exits.
        for _ in 0..64 {
            match data.read(&mut buffer) {
                Ok(0) => return Ok((child.wait()?, log)),
                Ok(n) => log.push(&buffer[..n]),
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        if let Some(status) = status {
            return Ok((status, log));
        }
        let mut poll = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        if unsafe { libc::poll(&mut poll, 1, 10) } < 0 {
            let e = Error::last_os_error();
            if e.kind() != ErrorKind::Interrupted {
                return Err(e);
            }
        }
    }
}
