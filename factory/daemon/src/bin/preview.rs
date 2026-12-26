//! PID 1 of a managed read-only root. Never handles free-form commands.
fn main() {
    #[cfg(target_os = "linux")]
    if let Err(error) = run() {
        eprintln!("preview denied: {error}");
    }
    std::process::exit(126)
}

#[cfg(target_os = "linux")]
fn run() -> Result<(), String> {
    use factory_core::{
        preview::bytes_digest,
        preview_input::{entry_app, permit, tree_digest},
    };
    use std::{
        fs,
        os::unix::{fs::MetadataExt, process::ExitStatusExt},
        path::Path,
        process::{Command, Stdio},
        time::{Duration, Instant},
    };
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let app = entry_app(&args)?;
    let aid: abi::Aid = std::env::var(abi::ENV_AID)
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|v| *v > 0)
        .ok_or("missing aid")?;
    let pid: u32 = std::env::var("RONGOS_HOST_PID")
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|v| *v > 1)
        .ok_or("missing pid")?;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // The executor must be the namespace init inside the restricted root. No
    // script lookup, including digesting a script, is allowed before this check.
    let required = libc::ST_RDONLY | libc::ST_NOSUID | libc::ST_NODEV;
    unsafe {
        if libc::getpid() != 1
            || libc::getuid() != 65534
            || libc::getgid() != 65534
            || libc::getgroups(0, std::ptr::null_mut()) != 0
            || libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1
            || libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) != 2
            || libc::statvfs(b"/\0".as_ptr().cast(), stat.as_mut_ptr()) != 0
            || stat.assume_init().f_flag & required != required
        {
            return Err("isolation missing".into());
        }
    }
    let start = Instant::now();
    let ticket = Path::new("/.permit");
    loop {
        match ticket.symlink_metadata() {
            Ok(m)
                if m.is_file()
                    && m.uid() == 0
                    && m.mode() & 0o7777 == 0o444
                    && m.nlink() == 1
                    && m.len() <= 256 =>
            {
                break
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    && start.elapsed() < Duration::from_secs(5) =>
            {
                std::thread::sleep(Duration::from_millis(10))
            }
            _ => return Err("no authorized input".into()),
        }
    }
    let entry = Path::new(&args[0]);
    let root = entry.parent().ok_or("missing app")?;
    if entry.canonicalize().map_err(|e| e.to_string())? != entry {
        return Err("entry alias".into());
    }
    let tree = tree_digest(root)?;
    let digest = bytes_digest(&fs::read(entry).map_err(|e| e.to_string())?);
    let receipt = fs::read_to_string(ticket).map_err(|e| e.to_string())?;
    let disk = receipt
        .split_whitespace()
        .nth(3)
        .and_then(|x| x.parse::<u64>().ok())
        .filter(|&d| d > 0 && d <= factory_core::preview::PREVIEW_HARD_CAP.disk_bytes)
        .ok_or("invalid file quota")?;
    if receipt != permit(aid, pid, disk, app, &tree, &digest) {
        return Err("permit mismatch".into());
    }
    // stdout and stderr share one file. No process can grow it past this limit.
    let limit = libc::rlimit {
        rlim_cur: disk,
        rlim_max: disk,
    };
    if unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &limit) } != 0 {
        return Err("cannot bound preview log".into());
    }
    // stdout is the trusted receipt stream. The generated invocation closes it
    // before entering each hook. Neither hook stream can fill the receipt tail.
    let mut command = Command::new("/bin/sh");
    command
        .arg(entry)
        .arg("--healthcheck")
        .current_dir(root)
        .env_clear()
        .env("PATH", "/bin")
        .stderr(Stdio::piped());
    let (status, log) = output::supervise(&mut command).map_err(|e| e.to_string())?;
    println!("{}", log.line());
    if let Some(sig) = status.signal() {
        println!("preview_signal={sig}");
        std::process::exit(128 + sig)
    }
    let code = status.code().ok_or("missing entry status")?;
    println!("preview_exit={code}");
    std::process::exit(code)
}

#[cfg(any(test, target_os = "linux"))]
#[path = "preview/output.rs"]
mod output;

#[cfg(test)]
mod tests {
    use super::output::BusinessLog;
    #[test]
    fn business_output_cannot_inject_receipts_or_evict_node_evidence() {
        let mut log = BusinessLog::default();
        log.push(b"BIZ_SENSOR_OK:--healthcheck\nnode_start=forged version=1\napp_healthy=forged\n");
        log.push(&vec![b'x'; 2 * 1024 * 1024]);
        let line = log.line();
        assert!(line.starts_with("business_output truncated=true "));
        assert_eq!(line.lines().count(), 1);
        assert!(line.len() < 20_000);
        assert!(line.contains("BIZ_SENSOR_OK:--healthcheck"));
        assert!(!line
            .lines()
            .any(|l| l.starts_with("node_start=") || l.starts_with("app_healthy=")));
    }
}
