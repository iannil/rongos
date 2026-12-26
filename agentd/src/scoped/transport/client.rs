//! Linux read-only scoped client. The launcher controls the endpoint directory
//! and assigns a dedicated primary group. Only agentd authenticates the caller.
use super::{check_time, denied, listener::capacity, peer_cred, process, recv_packet, send_packet};
use crate::scoped::{
    config::trusted_directory,
    wire::{decode_response, encode_request, valid_id, Request, Response, TaskRef},
};
use std::{
    fs::File,
    io::{self, ErrorKind},
    mem::{size_of, zeroed},
    os::{
        fd::{AsFd, AsRawFd, FromRawFd, OwnedFd},
        unix::fs::{FileTypeExt, MetadataExt},
    },
    path::Path,
    ptr,
    time::{Duration, Instant},
};

fn checked(raw: i32) -> io::Result<i32> {
    if raw < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(raw)
    }
}

/// Deliberately no management operations, spawn or bare aid lookups.
pub enum ReadQuery {
    List,
    Info(TaskRef),
    Logs(TaskRef, u32),
}

/// Pins a single published socket across reads. A new listener requires a new
/// client. No request is retried, including after an ambiguous disconnect.
pub struct ReadClient {
    endpoint: File,
    deadline: Instant,
}

impl ReadClient {
    pub fn open(dir: &Path, principal: &str, deadline: Instant) -> io::Result<Self> {
        check_time(deadline)?;
        if !valid_id(principal) || unsafe { libc::geteuid() == 0 || libc::getegid() == 0 } {
            return Err(denied());
        }
        let dir = trusted_directory(dir).map_err(|_| denied())?;
        let name = std::ffi::CString::new(format!("{principal}.sock"))?;
        // The launcher cannot issue a process-bound grant until after exec.
        // Wait only for initial publication, under the same absolute budget.
        loop {
            check_time(deadline)?;
            // SAFETY: single NUL-terminated leaf, live parent, no creation.
            let raw = unsafe {
                libc::openat(
                    dir.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            match checked(raw) {
                Ok(fd) => {
                    // SAFETY: openat returned a fresh descriptor.
                    let endpoint = unsafe { File::from_raw_fd(fd) };
                    let client = Self { endpoint, deadline };
                    client.verify()?;
                    return Ok(client);
                }
                Err(e) if e.kind() == ErrorKind::NotFound => std::thread::sleep(
                    Duration::from_millis(20)
                        .min(deadline.saturating_duration_since(Instant::now())),
                ),
                Err(e) => return Err(e),
            }
        }
    }

    fn verify(&self) -> io::Result<()> {
        let m = self.endpoint.metadata()?;
        if !m.file_type().is_socket()
            || m.uid() != 0
            || m.gid() != unsafe { libc::getegid() }
            || m.mode() & 0o7777 != 0o020
            || m.nlink() != 1
        {
            return Err(denied());
        }
        check_time(self.deadline)
    }

    fn exchange(&self, request: Request) -> io::Result<Response> {
        let packet = encode_request(&request).map_err(|_| ErrorKind::InvalidInput)?;
        self.verify()?;
        let path = format!("/proc/self/fd/{}", self.endpoint.as_raw_fd());
        let kind = libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
        // SAFETY: own the fresh fd immediately. The short proc path refers to
        // the verified inode. The zero-filled address supplies a trailing NUL.
        let socket = unsafe {
            let raw = checked(libc::socket(libc::AF_UNIX, kind, 0))?;
            let socket = OwnedFd::from_raw_fd(raw);
            let enabled = 1i32;
            checked(libc::setsockopt(
                raw,
                libc::SOL_SOCKET,
                libc::SO_PASSCRED,
                ptr::addr_of!(enabled).cast(),
                size_of::<i32>() as _,
            ))?;
            capacity(socket.as_fd())?;
            let mut addr: libc::sockaddr_un = zeroed();
            addr.sun_family = libc::AF_UNIX as _;
            if path.len() >= addr.sun_path.len() {
                return Err(denied());
            }
            ptr::copy_nonoverlapping(path.as_ptr(), addr.sun_path.as_mut_ptr().cast(), path.len());
            checked(libc::connect(
                raw,
                ptr::addr_of!(addr).cast(),
                size_of::<libc::sockaddr_un>() as _,
            ))?;
            socket
        };
        let fd = socket.as_fd();
        let server = process::peer_pidfd(fd)?;
        let peer = peer_cred(fd)?;
        if peer.uid != 0 {
            return Err(denied());
        }
        process::alive(server.as_fd())?;
        self.verify()?;
        send_packet(fd, &packet, self.deadline)?;
        // recv_packet validates the actual sender as well as the connection,
        // rejecting descriptor transfers, truncation and missing credentials.
        let (reply, sender) = recv_packet(fd, self.deadline)?;
        if sender != peer {
            return Err(denied());
        }
        process::alive(server.as_fd())?;
        self.verify()?;
        decode_response(&reply).map_err(|_| ErrorKind::InvalidData.into())
    }

    /// Returns a correlated v1 response, including explicit server errors. A
    /// logs response has no task field, so it relies on a fresh connection per
    /// query and the exact request id. Do not reuse ids between calls.
    pub fn query(&self, id: &str, op: ReadQuery) -> io::Result<Response> {
        let request_id = id.to_owned();
        let request = match &op {
            ReadQuery::List => Request::List {
                version: 1,
                request_id,
            },
            ReadQuery::Info(task) => Request::Info {
                version: 1,
                request_id,
                aid: task.aid,
                instance_id: task.instance_id.clone(),
            },
            ReadQuery::Logs(task, lines) => Request::Logs {
                version: 1,
                request_id,
                aid: task.aid,
                instance_id: task.instance_id.clone(),
                tail_lines: *lines,
            },
        };
        let response = self.exchange(request)?;
        let correlated = match (op, &response) {
            (ReadQuery::List, Response::List { request_id, .. })
            | (ReadQuery::Logs(..), Response::Logs { request_id, .. })
            | (_, Response::Error { request_id, .. }) => request_id == id,
            (
                ReadQuery::Info(expected),
                Response::Info {
                    request_id, task, ..
                },
            ) => request_id == id && task == &expected,
            _ => false,
        };
        if !correlated {
            return Err(ErrorKind::InvalidData.into());
        }
        check_time(self.deadline)?;
        Ok(response)
    }
}
