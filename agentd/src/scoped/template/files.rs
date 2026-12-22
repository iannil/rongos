//! Linux input preparation only. No launch permission or isolation proof.
use super::{
    preflight, wire, Approval, Context, Error, Plan, ASSET_NAME, ENTRY_NAME, MAX_MANIFEST_BYTES,
};
use crate::scoped::config::{self, Config};
use std::{
    ffi::CString,
    fs::{self, File, Permissions},
    io::{self, Read, Write},
    os::{
        fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd},
        unix::fs::{MetadataExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};

pub(in crate::scoped) const MAX_OBJECT_BYTES: usize = 8 * 1024 * 1024;

pub struct Prepared {
    plan: Plan,
    entry: File,
    asset: Option<File>,
    root_path: PathBuf,
    root: File,
    workspace: File,
}

impl Prepared {
    pub fn plan(&self) -> &Plan {
        &self.plan
    }
    pub fn entry(&self) -> BorrowedFd<'_> {
        self.entry.as_fd()
    }
    pub fn asset(&self) -> Option<BorrowedFd<'_>> {
        self.asset.as_ref().map(AsFd::as_fd)
    }

    /// Recheck the name binding, but always return the original fd. The launcher
    /// must still verify the actual private mount and exclusive worker identity.
    pub fn workspace(&self) -> Result<BorrowedFd<'_>, Error> {
        let root = config::private_directory(&self.root_path).map_err(|_| Error::Denied)?;
        id(&root)
            .and_then(|current| require(current == id(&self.root)?))
            .and_then(|_| check_workspace(&self.root, &self.workspace, &self.plan.approval))
            .map_err(|_| Error::Denied)?;
        Ok(self.workspace.as_fd())
    }
}

/// Paths and approval are supplied independently by the system manager. Only
/// the approved ID is used to read the manifest; preflight owns all policy.
pub fn prepare(
    cfg: &Config,
    authority: &Path,
    workspace_root: &Path,
    ctx: &Context<'_>,
    approval: &Approval,
    request: &wire::Request,
) -> Result<Prepared, Error> {
    if !wire::valid_id(&approval.template_id)
        || [
            &cfg.template_dir,
            &cfg.socket_dir,
            &cfg.state_dir,
            authority,
        ]
        .iter()
        .any(|p| p.starts_with(workspace_root) || workspace_root.starts_with(p))
    {
        return Err(Error::Denied);
    }
    let dirs = config::directories(cfg, authority).map_err(|_| Error::Denied)?;
    let root = config::private_directory(workspace_root).map_err(|_| Error::Denied)?;
    let mut seen = Vec::new();
    for f in dirs.iter().chain([&root]) {
        let key = id(f).map_err(|_| Error::Denied)?;
        if seen.contains(&key) {
            return Err(Error::Denied);
        }
        seen.push(key);
    }
    let [_, _, _, templates] = &dirs;
    let (dir, raw) = manifest(templates, approval).map_err(|_| Error::Denied)?;
    let plan = preflight(ctx, approval, request, &raw)?;
    pin_inputs(plan, &dir, root, workspace_root).map_err(|_| Error::Denied)
}

fn manifest(templates: &File, approval: &Approval) -> io::Result<(File, Vec<u8>)> {
    require(wire::valid_id(&approval.template_id))?;
    let dir = child(templates, &approval.template_id, true)?;
    let m = dir.metadata()?;
    require(m.uid() == 0 && m.mode() & 0o7022 == 0)?;
    let raw = read(&dir, "manifest.json", None, MAX_MANIFEST_BYTES)?;
    Ok((dir, raw))
}

/// Recheck the installed inputs without granting launch authority or requiring
/// the running worker's workspace to still be empty.
pub(in crate::scoped) fn verify_installed(
    templates: &File,
    approval: &Approval,
    limits: &wire::Limits,
    entry: &str,
    asset: Option<&str>,
) -> io::Result<()> {
    let (dir, raw) = manifest(templates, approval)?;
    let m = super::manifest::parse(&raw, approval).map_err(|_| io::ErrorKind::PermissionDenied)?;
    require(
        super::bounded(limits, &m.limits)
            && m.entry.sha256 == entry
            && m.asset.as_ref().map(|a| a.sha256.as_str()) == asset,
    )?;
    let bytes = read(&dir, ENTRY_NAME, Some(0o555), MAX_OBJECT_BYTES)?;
    require(native_static_probe(&bytes) && abi::sha256::sha256_hex(&bytes) == entry)?;
    if let Some(hash) = asset {
        let bytes = read(&dir, ASSET_NAME, Some(0o444), MAX_OBJECT_BYTES)?;
        require(abi::sha256::sha256_hex(&bytes) == hash)?;
    }
    Ok(())
}

fn pin_inputs(plan: Plan, dir: &File, root: File, workspace_root: &Path) -> io::Result<Prepared> {
    let workspace = child(&root, &plan.approval.workspace_id, true)?;
    check_workspace(&root, &workspace, &plan.approval)?;
    let entry = snapshot(dir, ENTRY_NAME, &plan.entry_sha256)?;
    let asset = plan
        .asset_sha256
        .as_deref()
        .map(|hash| snapshot(dir, ASSET_NAME, hash))
        .transpose()?;
    Ok(Prepared {
        plan,
        entry,
        asset,
        root_path: workspace_root.to_owned(),
        root,
        workspace,
    })
}

fn require(ok: bool) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

fn id(file: &File) -> io::Result<(u64, u64)> {
    let m = file.metadata()?;
    Ok((m.dev(), m.ino()))
}

// Only fixed names or validated single IDs. O_PATH avoids opening a device or
// waiting on a FIFO. NO_XDEV rejects bind mounts too, even on the same device.
fn child(parent: &File, name: &str, directory: bool) -> io::Result<File> {
    let name = CString::new(name)?;
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags =
        (libc::O_PATH | libc::O_CLOEXEC | if directory { libc::O_DIRECTORY } else { 0 }) as u64;
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_XDEV | libc::RESOLVE_NO_SYMLINKS;
    // SAFETY: both pointers remain valid and the kernel returns a new fd on success.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            parent.as_raw_fd(),
            name.as_ptr(),
            &how,
            size_of::<libc::open_how>(),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd as i32) })
}

fn proc_fd(f: &File) -> String {
    format!("/proc/self/fd/{}", f.as_raw_fd())
}

fn check_workspace(root: &File, workspace: &File, a: &Approval) -> io::Result<()> {
    require(root.metadata()?.mode() & 0o7777 == 0o700)?;
    let current = child(root, &a.workspace_id, true)?;
    require(id(&current)? == id(workspace)?)?;
    let m = workspace.metadata()?;
    require(m.uid() == a.worker_uid && m.gid() == a.worker_gid && m.mode() & 0o7777 == 0o700)?;
    // v1 accepts only a fresh workspace. Even an empty nested mount would
    // need an entry here. An enumeration error also closes the gate.
    require(fs::read_dir(proc_fd(workspace))?.next().is_none())
}

// Trusted procfs gives a fresh O_RDONLY description of the pinned object,
// independent of any subsequent replacement of its original directory entry.
fn readonly(f: &File) -> io::Result<File> {
    let ro = File::open(proc_fd(f))?;
    require(id(&ro)? == id(f)?)?;
    Ok(ro)
}

fn read(dir: &File, name: &str, snapshot_mode: Option<u32>, limit: usize) -> io::Result<Vec<u8>> {
    let pin = child(dir, name, false)?;
    let m = pin.metadata()?;
    require(m.is_file() && m.nlink() == 1 && m.uid() == 0 && m.len() <= limit as u64)?;
    let f = readonly(&pin)?;
    if let Some(mode) = snapshot_mode {
        require(m.mode() & 0o7777 == mode)?;
        // Refuse capabilities and access rules that would be lost in the copy.
        for attr in [c"security.capability", c"system.posix_acl_access"] {
            let n =
                unsafe { libc::fgetxattr(f.as_raw_fd(), attr.as_ptr(), std::ptr::null_mut(), 0) };
            require(n == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::ENODATA))?;
        }
        if mode & 0o111 != 0 {
            let mut vfs = std::mem::MaybeUninit::uninit();
            require(unsafe { libc::fstatvfs(f.as_raw_fd(), vfs.as_mut_ptr()) } == 0)?;
            // SAFETY: fstatvfs just initialized the result for this fd.
            require(unsafe { vfs.assume_init() }.f_flag & libc::ST_NOEXEC == 0)?;
        }
    } else {
        require(m.mode() & 0o7333 == 0)?;
    }
    let mut bytes = Vec::new();
    f.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    require(bytes.len() <= limit && bytes.len() as u64 == m.len())?;
    Ok(bytes)
}

fn snapshot(dir: &File, name: &str, digest: &str) -> io::Result<File> {
    let executable = name == ENTRY_NAME;
    let (mode, exec_flag) = if executable {
        (0o555, libc::MFD_EXEC)
    } else {
        (0o444, libc::MFD_NOEXEC_SEAL)
    };
    let bytes = read(dir, name, Some(mode), MAX_OBJECT_BYTES)?;
    let flags = libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING | exec_flag;
    let fd = unsafe { libc::memfd_create(c"scoped-input".as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful memfd_create transfers a fresh fd to this File.
    let mut file = unsafe { File::from_raw_fd(fd) };
    file.write_all(&bytes)?;
    file.set_permissions(Permissions::from_mode(mode))?;
    let seals = libc::F_SEAL_WRITE
        | libc::F_SEAL_GROW
        | libc::F_SEAL_SHRINK
        | libc::F_SEAL_EXEC
        | libc::F_SEAL_SEAL;
    require(unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) } == 0)?;
    // Verify the sealed bytes themselves, never a mutable source or a path.
    let ro = readonly(&file)?;
    let mut verified = bytes;
    std::os::unix::fs::FileExt::read_exact_at(&ro, &mut verified, 0)?;
    require(
        ro.metadata()?.len() == verified.len() as u64
            && abi::sha256::sha256_hex(&verified) == digest,
    )?;
    if executable {
        require(native_static_probe(&verified))?;
    }
    Ok(ro)
}

// The independent approval identifies the audited single-process probe. ELF
// checks constrain its format; they cannot establish behavior from a binary.
fn native_static_probe(bytes: &[u8]) -> bool {
    use libc::{Elf64_Ehdr, Elf64_Phdr};
    let machine = match std::env::consts::ARCH {
        "aarch64" => libc::EM_AARCH64,
        "x86_64" => libc::EM_X86_64,
        _ => return false,
    };
    if bytes.len() < size_of::<Elf64_Ehdr>() {
        return false;
    }
    // SAFETY: the header and each complete phdr below contain only integers.
    let h = unsafe { bytes.as_ptr().cast::<Elf64_Ehdr>().read_unaligned() };
    if &h.e_ident[..7] != b"\x7fELF\x02\x01\x01"
        || h.e_version != 1
        || h.e_type != libc::ET_EXEC
        || h.e_machine != machine
        || h.e_ehsize as usize != size_of::<Elf64_Ehdr>()
        || h.e_phoff != u64::from(h.e_ehsize)
        || h.e_phentsize as usize != size_of::<Elf64_Phdr>()
        || !(1..=128).contains(&h.e_phnum)
    {
        return false;
    }
    let start = h.e_phoff as usize;
    let end = start + h.e_phnum as usize * size_of::<Elf64_Phdr>();
    let Some(table) = bytes.get(start..end) else {
        return false;
    };
    // The kernel maps PT_LOAD at the host page granularity, independent of p_align.
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if page <= 0 {
        return false;
    }
    let page = page as u64;
    let mut entry = false;
    let mut stack = false;
    for raw in table.chunks_exact(size_of::<Elf64_Phdr>()) {
        let p = unsafe { raw.as_ptr().cast::<Elf64_Phdr>().read_unaligned() };
        if p.p_offset
            .checked_add(p.p_filesz)
            .is_none_or(|n| n > bytes.len() as u64)
            || p.p_flags & libc::PF_X != 0 && p.p_flags & libc::PF_W != 0
        {
            return false;
        }
        match p.p_type {
            libc::PT_DYNAMIC | libc::PT_INTERP => return false,
            libc::PT_GNU_STACK => {
                if p.p_flags & libc::PF_X != 0 {
                    return false;
                }
                stack = true;
            }
            libc::PT_LOAD => {
                if p.p_offset % page != p.p_vaddr % page
                    || p.p_filesz > p.p_memsz
                    || p.p_vaddr.checked_add(p.p_memsz).is_none()
                {
                    return false;
                }
                entry |= p.p_flags & libc::PF_X != 0
                    && (p.p_vaddr..p.p_vaddr + p.p_filesz).contains(&h.e_entry);
            }
            _ => {}
        }
    }
    entry && stack
}
