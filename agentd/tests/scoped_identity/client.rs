//! Child side of the private fixture protocol. No access to the grant store.
use agentd::scoped::wire::{decode_response, Response, MAX_PACKET_BYTES};
use std::{
    fs,
    io::{self, BufRead, BufReader, Write},
    mem::{size_of, zeroed},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            fs::{FileTypeExt, MetadataExt},
            net::{UnixDatagram, UnixStream},
        },
    },
    path::Path,
    ptr,
};

fn connect(path: &Path) -> io::Result<UnixDatagram> {
    // SAFETY: bounded path in a zero-terminated address, ownership transferred once.
    unsafe {
        let mut addr: libc::sockaddr_un = zeroed();
        addr.sun_family = libc::AF_UNIX as _;
        let bytes = path.as_os_str().as_encoded_bytes();
        assert!(bytes.len() < addr.sun_path.len());
        ptr::copy_nonoverlapping(
            bytes.as_ptr(),
            addr.sun_path.as_mut_ptr().cast(),
            bytes.len(),
        );
        let kind = libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
        let fd = libc::socket(libc::AF_UNIX, kind, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let socket = UnixDatagram::from(OwnedFd::from_raw_fd(fd));
        if libc::connect(
            fd,
            ptr::addr_of!(addr).cast(),
            size_of::<libc::sockaddr_un>() as _,
        ) < 0
        {
            return Err(io::Error::last_os_error());
        }
        socket.set_nonblocking(false)?;
        socket.set_read_timeout(Some(super::WAIT))?;
        socket.set_write_timeout(Some(super::WAIT))?;
        Ok(socket)
    }
}

fn checked(path: &Path, pid: i32) -> UnixDatagram {
    for dir in path.ancestors().skip(1) {
        let m = fs::symlink_metadata(dir).unwrap();
        assert!(m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0);
    }
    let identity = || {
        let m = fs::symlink_metadata(path).unwrap();
        assert!(m.file_type().is_socket() && m.nlink() == 1);
        assert_eq!(
            (m.uid(), m.gid(), m.mode() & 0o7777),
            (0, unsafe { libc::getegid() }, 0o020)
        );
        (m.dev(), m.ino())
    };
    let before = identity();
    let socket = connect(path).unwrap();
    // SAFETY: peer is writable and len describes the whole ucred.
    unsafe {
        let mut peer: libc::ucred = zeroed();
        let mut len = size_of::<libc::ucred>() as libc::socklen_t;
        let rc = libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            ptr::addr_of_mut!(peer).cast(),
            &mut len,
        );
        assert_eq!(rc, 0);
        assert_eq!(len as usize, size_of::<libc::ucred>());
        assert_eq!((peer.uid, peer.pid), (0, pid));
    }
    assert_eq!(identity(), before);
    socket
}

fn packet(op: &str) -> Vec<u8> {
    let extra = match op {
        "info" => r#","aid":7,"instance_id":"target""#,
        "logs" => r#","aid":7,"instance_id":"target","tail_lines":1"#,
        "spawn" => r#","template_id":"worker","workspace_id":"ws","run_ms":1"#,
        _ => "",
    };
    let body = format!(r#"{{"version":1,"request_id":"{op}","op":"{op}"{extra}}}"#);
    let mut bytes = (body.len() as u32).to_le_bytes().to_vec();
    bytes.extend(body.as_bytes());
    bytes
}

fn closed(socket: &UnixDatagram, send: bool) {
    if send {
        if let Err(e) = socket.send(&packet("list")) {
            use io::ErrorKind::{BrokenPipe, ConnectionReset, NotConnected};
            assert!(
                matches!(e.kind(), BrokenPipe | ConnectionReset | NotConnected),
                "{e}"
            );
            return;
        }
    }
    match socket.recv(&mut [0; 1]) {
        Ok(0) => (),
        Err(e) if e.kind() == io::ErrorKind::ConnectionReset => (),
        other => panic!("expected disconnect, got {other:?}"),
    }
}

fn exchange(socket: UnixDatagram, op: &str, control: &mut UnixStream) {
    let queued = op == "queue-busy";
    let op = if queued { "busy" } else { op };
    let id = if matches!(op, "busy" | "no-list") {
        "list"
    } else {
        op
    };
    let bytes = packet(id);
    assert_eq!(socket.send(&bytes).unwrap(), bytes.len());
    if queued {
        control.write_all(&[1]).unwrap();
    }
    if op != "malformed" {
        let mut buf = vec![0; MAX_PACKET_BYTES + 1];
        let n = socket.recv(&mut buf).unwrap();
        let expected = if op == "list" {
            Response::List {
                version: 1,
                request_id: id.into(),
                tasks: vec![],
            }
        } else {
            Response::Error {
                version: 1,
                request_id: id.into(),
                code: if op == "busy" {
                    abi::EAGAIN
                } else {
                    abi::EPERM
                },
            }
        };
        assert_eq!(decode_response(&buf[..n]).unwrap(), expected, "{op}");
    }
    closed(&socket, false);
}

pub fn run(path: &Path) {
    // SAFETY: the parent provided a private duplex control socket as stdin.
    let mut control = unsafe { UnixStream::from_raw_fd(0) };
    let mut held = Vec::new();
    control.write_all(&[1]).unwrap();
    for line in BufReader::new(control.try_clone().unwrap()).lines() {
        let line = line.unwrap();
        let (pid, op) = line.split_once(' ').unwrap();
        let open = || checked(path, pid.parse().unwrap());
        match op {
            "hold" => held.push(open()),
            "queue-list" => {
                let socket = open();
                let bytes = packet("list");
                assert_eq!(socket.send(&bytes).unwrap(), bytes.len());
                held.push(socket);
            }
            "expired" | "revoked" => {
                assert!(!held.is_empty());
                for socket in held.drain(..) {
                    closed(&socket, op == "revoked");
                }
            }
            "gone" => assert_eq!(connect(path).unwrap_err().kind(), io::ErrorKind::NotFound),
            "rejected" => closed(&open(), true),
            "unready" => closed(&open(), false),
            _ => exchange(open(), op, &mut control),
        }
        control.write_all(&[1]).unwrap();
    }
}
