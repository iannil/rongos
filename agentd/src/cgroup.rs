//! cgroup v2 配额落地(cpu.max / memory.max / pids.max)。
//! cgroup 根不可用或被禁用时进入降级模式(仅本地测试;镜像内恒可用)。

use abi::{Aid, Quota};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

pub const CGROUP_BASE: &str = "/sys/fs/cgroup";

/// cpu.max 采用 100ms 周期:quota_us = cpu_ms × 100。cpu_ms=50 → "5000 100000"(5% 带宽;cpu_ms=500 才是半数)。
pub fn cpu_max_line(cpu_ms: u32) -> String {
    format!("{} 100000", cpu_ms as u64 * 100)
}

/// pids.max 行格式:0 表示 "max"(不限),正数写十进制上限(M6 防 fork bomb)
pub fn pids_max_line(pids_max: u32) -> String {
    if pids_max == 0 {
        "max".into()
    } else {
        pids_max.to_string()
    }
}

pub fn available() -> bool {
    Path::new(CGROUP_BASE).join("cgroup.controllers").exists()
}

/// 将 pids.max 写入指定 cgroup 目录:
/// 仅当 pids_max > 0 且内核启用了 pids controller(存在 pids.max 文件)时写入,
/// 兼容未开启 CONFIG_CGROUP_PIDS 的极简测试内核。
pub fn apply_pids_max(dir: &Path, pids_max: u32) -> std::io::Result<()> {
    if pids_max == 0 {
        return Ok(());
    }
    let p = dir.join("pids.max");
    if p.exists() {
        std::fs::write(p, pids_max_line(pids_max))?;
    }
    Ok(())
}

/// 确保 /sys/fs/cgroup/agents 父目录存在且启用了 cpu/memory/(可选)pids 子树控制器。
/// 标准 Linux 宿主(无 init.sh 预配置)上必须由 agentd 自主下放控制器,否则子目录缺 cpu.max/memory.max。
pub fn ensure_agents_subtree() -> std::io::Result<PathBuf> {
    let base = Path::new(CGROUP_BASE);
    let agents = base.join("agents");
    std::fs::create_dir_all(&agents)?;
    // 尽量下放 +cpu +memory +pids;若内核未开 pids controller 则退回 +cpu +memory
    for dir in [base, agents.as_path()] {
        let ctrl = dir.join("cgroup.subtree_control");
        if ctrl.exists() {
            let cur = std::fs::read_to_string(&ctrl).unwrap_or_default();
            if !cur.contains("cpu") || !cur.contains("memory") || !cur.contains("pids") {
                if std::fs::write(&ctrl, "+cpu +memory +pids").is_err() {
                    let _ = std::fs::write(&ctrl, "+cpu +memory");
                }
            }
        }
    }
    Ok(agents)
}

#[cfg(test)]
thread_local! {
    pub(crate) static TEST_ROOT: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

// 同一 daemon 内先占名再 mkdir，直到提交或回滚完毕。锁只保护集合操作，
// 不跨文件 I/O、fork 或收尸。只锁目录 inode 无法覆盖 mkdir 到 open 之间的窗口。
static PREPARING: Mutex<BTreeSet<PathBuf>> = Mutex::new(BTreeSet::new());

/// Open only descendants of the pinned directory, without crossing links or mounts.
#[cfg(target_os = "linux")]
pub(crate) fn open_beneath(dir: &File, name: &str, flags: i32) -> std::io::Result<File> {
    use std::{
        ffi::CString,
        io,
        os::fd::{AsRawFd, FromRawFd},
    };
    let name = CString::new(name)?;
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (flags | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_BENEATH | libc::RESOLVE_NO_XDEV;
    // SAFETY: the arguments live through openat2. A successful fd is newly owned.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir.as_raw_fd(),
            name.as_ptr(),
            &how,
            size_of::<libc::open_how>(),
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { File::from_raw_fd(fd as i32) };
    Ok(file)
}

// Startup is single-writer. The accepted ordinary checkpoint and the exclusive
// system-managed agents tree establish ownership together. Never mint an owner
// from a late Resume lookup. A failed proof seals the slot until retirement.
fn idle_group(_root: &Path, _name: &str) -> std::io::Result<Option<File>> {
    use std::io::ErrorKind;
    #[cfg(test)]
    if _root.starts_with(std::env::temp_dir())
        || TEST_ROOT.with_borrow(|r| r.as_deref() == Some(_root))
    {
        let owned = |file: &File| -> std::io::Result<bool> {
            let meta = file.metadata()?;
            Ok(meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o022 == 0)
        };
        let parent = open_dir(_root)?;
        if !owned(&parent)? {
            return Err(ErrorKind::PermissionDenied.into());
        }
        let path = _root.join(_name);
        let dir = match open_dir(&path) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            other => other?,
        };
        if owned(&dir)? && fs::read_dir(path)?.next().is_none() {
            return Ok(Some(dir));
        }
        return Err(ErrorKind::PermissionDenied.into());
    }
    #[cfg(target_os = "linux")]
    {
        use std::{io::Read, os::fd::AsRawFd};
        if _root.as_os_str() != Path::new(CGROUP_BASE).join("agents").as_os_str() {
            return Err(ErrorKind::PermissionDenied.into());
        }
        let base = open_dir(Path::new(CGROUP_BASE))?;
        let mut stat = std::mem::MaybeUninit::uninit();
        // SAFETY: only inspect the output of a successful fstatfs.
        if unsafe { libc::fstatfs(base.as_raw_fd(), stat.as_mut_ptr()) } != 0
            || unsafe { stat.assume_init() }.f_type as u64 != libc::CGROUP2_SUPER_MAGIC as u64
        {
            return Err(ErrorKind::PermissionDenied.into());
        }
        let controlled = |file: &File| -> std::io::Result<()> {
            let meta = file.metadata()?;
            if meta.uid() != 0 || meta.mode() & 0o022 != 0 {
                return Err(ErrorKind::PermissionDenied.into());
            }
            Ok(())
        };
        controlled(&base)?;
        let mut dir = base;
        for child in ["agents", _name] {
            dir = match open_beneath(&dir, child, libc::O_DIRECTORY) {
                Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
                other => other?,
            };
            controlled(&dir)?;
        }
        let read = |name| {
            let mut text = String::new();
            open_beneath(&dir, name, libc::O_RDONLY)?
                .take(4097)
                .read_to_string(&mut text)?;
            if text.len() > 4096 {
                return Err(std::io::Error::from(ErrorKind::InvalidData));
            }
            Ok(text)
        };
        let events = read("cgroup.events")?;
        let stat = read("cgroup.stat")?;
        if read("cgroup.type")? == "domain\n"
            && events.lines().any(|l| l == "populated 0")
            && events.lines().any(|l| l == "frozen 0")
            && stat.lines().any(|l| l == "nr_descendants 0")
            && stat.lines().any(|l| l == "nr_dying_descendants 0")
            && read("cgroup.procs")?.is_empty()
        {
            return Ok(Some(dir));
        }
    }
    Err(ErrorKind::PermissionDenied.into())
}

/// 已有 DEEP 目录由表条目和在途 Resume 共同持有。只有 Wait/代收请求退役，
/// 且最后一个持有者（可能是失败子进程的 reaper）在锁外释放时，才允许删除。
pub(crate) struct DeepGroup {
    path: PathBuf,
    pin: OnceLock<Option<File>>,
    retired: AtomicBool,
}

impl DeepGroup {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self {
            path,
            pin: OnceLock::new(),
            retired: AtomicBool::new(false),
        }
    }

    pub(crate) fn recover(aid: Aid, conflict: bool) -> Option<Self> {
        let root = Path::new(CGROUP_BASE).join("agents");
        #[cfg(test)]
        let root = TEST_ROOT.with_borrow(Clone::clone).unwrap_or(root);
        let name = aid.to_string();
        let path = root.join(&name);
        let file = if conflict {
            None
        } else {
            match idle_group(&root, &name) {
                // Only a missing directory permits a fresh, exclusive mkdir.
                Ok(None) => return None,
                Ok(file) => file,
                Err(_) => None,
            }
        };
        Some(Self {
            path,
            pin: OnceLock::from(file),
            retired: AtomicBool::new(false),
        })
    }

    fn check(&self, path: &Path) -> std::io::Result<()> {
        if path != self.path || self.retired.load(Ordering::Acquire) {
            return Err(std::io::ErrorKind::NotFound.into());
        }
        if self.pin.get().is_none() {
            let _ = self.pin.set(Some(open_dir(path)?));
        }
        let Some(Some(file)) = self.pin.get() else {
            return Err(std::io::ErrorKind::NotFound.into());
        };
        let meta = file.metadata()?;
        if self.retired.load(Ordering::Acquire) || directory_id(path)? != (meta.dev(), meta.ino()) {
            return Err(std::io::ErrorKind::NotFound.into());
        }
        Ok(())
    }
}

impl Drop for DeepGroup {
    fn drop(&mut self) {
        if !*self.retired.get_mut() {
            return;
        }
        let Some(Some(file)) = self.pin.get() else {
            return;
        };
        let Ok(meta) = file.metadata() else { return };
        let id = (meta.dev(), meta.ino());
        destroy_if(&self.path, || directory_id(&self.path).ok() == Some(id));
    }
}

/// Wait 与代收出表后统一调用。已借出的目录禁止降级到按路径删除。
pub(crate) fn retire(path: Option<PathBuf>, owner: Option<Arc<DeepGroup>>) {
    if let Some(owner) = owner {
        owner.retired.store(true, Ordering::Release);
        // 若借用线程尚未 open，出表方先固定原目录。失败也封口，迟到者不能再认领。
        owner.pin.get_or_init(|| open_dir(&owner.path).ok());
    } else if let Some(dir) = path {
        destroy(&dir);
    }
}

fn open_dir(path: &Path) -> std::io::Result<File> {
    File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)
}

/// DEEP 可能借用挂起时留下的目录，失败只回滚本次新建的目录。
pub(crate) struct Prepared {
    path: PathBuf,
    rollback: Option<(u64, u64)>,
    // 持有至锁外释放，防止延迟回滚期间 inode 被复用。
    pin: Option<File>,
    borrowed: Option<Arc<DeepGroup>>,
}

impl Prepared {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    // 入表时只移交路径。固定目录的 fd 在表锁外随 Prepared 释放。
    pub(crate) fn commit(&mut self) -> PathBuf {
        self.rollback = None;
        self.path.clone()
    }
}

fn directory_id(path: &Path) -> std::io::Result<(u64, u64)> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir() {
        return Err(std::io::ErrorKind::NotADirectory.into());
    }
    Ok((meta.dev(), meta.ino()))
}

impl Drop for Prepared {
    fn drop(&mut self) {
        if let Some(id) = self.rollback {
            destroy_if(&self.path, || directory_id(&self.path).ok() == Some(id));
        }
        drop(self.borrowed.take());
        PREPARING.lock().unwrap().remove(&self.path);
    }
}

pub fn create(aid: Aid, q: &Quota) -> std::io::Result<PathBuf> {
    Ok(prepare(aid, q, true)?.commit())
}

pub(crate) fn prepare(aid: Aid, q: &Quota, allow_existing: bool) -> std::io::Result<Prepared> {
    prepare_with_owner(aid, q, allow_existing, None)
}

pub(crate) fn prepare_with_owner(
    aid: Aid,
    q: &Quota,
    allow_existing: bool,
    owner: Option<Arc<DeepGroup>>,
) -> std::io::Result<Prepared> {
    #[cfg(test)]
    if let Some(root) = TEST_ROOT.with_borrow(Clone::clone) {
        return prepare_dir(root.join(aid.to_string()), allow_existing, owner);
    }
    // Borrowers must verify the original object before doing any writes.
    let root = if owner.is_some() {
        Path::new(CGROUP_BASE).join("agents")
    } else {
        ensure_agents_subtree()?
    };
    let group = prepare_dir(root.join(aid.to_string()), allow_existing, owner)?;
    let dir = group.path();
    fs::write(dir.join("cpu.max"), cpu_max_line(q.cpu_ms))?;
    fs::write(dir.join("memory.max"), q.mem_bytes.to_string())?;
    apply_pids_max(dir, q.pids_max)?;
    Ok(group)
}

fn prepare_dir(
    path: PathBuf,
    allow_existing: bool,
    borrowed: Option<Arc<DeepGroup>>,
) -> std::io::Result<Prepared> {
    if !PREPARING.lock().unwrap().insert(path.clone()) {
        return Err(std::io::ErrorKind::WouldBlock.into());
    }
    let mut group = Prepared {
        path,
        rollback: None,
        pin: None,
        borrowed,
    };
    if let Some(owner) = &group.borrowed {
        owner.check(&group.path)?;
        return Ok(group);
    }
    match fs::create_dir(&group.path) {
        Ok(()) => group.rollback = Some(directory_id(&group.path)?),
        Err(e) if allow_existing && e.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e),
    }
    let dir = open_dir(&group.path)?;
    let meta = dir.metadata()?;
    let pinned_id = (meta.dev(), meta.ino());
    if group.rollback.is_some_and(|id| id != pinned_id) {
        return Err(std::io::ErrorKind::NotFound.into());
    }
    group.pin = Some(dir);
    Ok(group)
}

fn ordinary_aid(name: &str) -> Option<Aid> {
    let aid = name.parse::<Aid>().ok()?;
    (aid != 0 && aid.to_string() == name).then_some(aid)
}

// 启动阶段只有一个写者。固定已核实的空叶，重试时也不按同名替换目录删除。
fn destroy_idle(root: &Path, name: &str) -> bool {
    let Ok(Some(dir)) = idle_group(root, name) else {
        return false;
    };
    let Ok(meta) = dir.metadata() else {
        return false;
    };
    let id = (meta.dev(), meta.ino());
    let path = root.join(name);
    destroy_if(&path, || directory_id(&path).ok() == Some(id))
}

/// 普通运行态只允许清理系统管理树下与编号完全匹配的叶目录。
pub fn destroy(dir: &Path) {
    let root = Path::new(CGROUP_BASE).join("agents");
    #[cfg(test)]
    let root = TEST_ROOT.with_borrow(Clone::clone).unwrap_or(root);
    let Some(name) = dir.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    if ordinary_aid(name).is_some() && dir.as_os_str() == root.join(name).as_os_str() {
        destroy_idle(&root, name);
    }
}

fn destroy_if(dir: &Path, current: impl Fn() -> bool) -> bool {
    for _ in 0..5 {
        if !current() {
            return false;
        }
        match fs::remove_dir(dir) {
            Ok(()) => return true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
            Err(_) => std::thread::sleep(std::time::Duration::from_millis(10)),
        }
    }
    false
}

/// 从 memory.events 判断是否发生 oom_kill
pub fn oom_killed(dir: &Path) -> bool {
    std::fs::read_to_string(dir.join("memory.events"))
        .map(|t| {
            t.lines()
                .any(|l| l.starts_with("oom_kill ") && !l.ends_with(" 0"))
        })
        .unwrap_or(false)
}

/// 启动恢复后清扫 agents cgroup 根下不再归属任何活体/接管 agent 的孤儿空目录
/// (例如某 agent 在 Zombie 10s 宽限期内恰好遇到 agentd 重启)。
/// 非规范编号、保留项及无法核实所有权或空闲状态的目录一律保留。
pub fn sweep_orphans_in(agents_root: &Path, keep_aids: &std::collections::HashSet<Aid>) -> usize {
    let Ok(entries) = fs::read_dir(agents_root) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(aid) = ordinary_aid(name) else {
            continue;
        };
        if !keep_aids.contains(&aid) && destroy_idle(agents_root, name) {
            removed += 1;
        }
    }
    removed
}

pub fn sweep_orphans(keep_aids: &std::collections::HashSet<Aid>) -> usize {
    sweep_orphans_in(&Path::new(CGROUP_BASE).join("agents"), keep_aids)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pids_max_format_and_apply() {
        assert_eq!(pids_max_line(0), "max");
        assert_eq!(pids_max_line(64), "64");

        let dir = std::env::temp_dir().join(format!("rongos-cg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // pids.max 不存在时静默跳过(兼容无 CONFIG_CGROUP_PIDS 内核)
        apply_pids_max(&dir, 32).unwrap();
        // 存在时写入上限
        let p = dir.join("pids.max");
        std::fs::write(&p, "max").unwrap();
        apply_pids_max(&dir, 32).unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "32");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sweep_requires_an_owned_root_and_canonical_idle_leaf() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let root = std::env::temp_dir().join(format!("rongos-cg-owned-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let agents = root.join("agents");
        fs::create_dir(&agents).unwrap();
        let alias = root.join("alias");
        symlink(&agents, &alias).unwrap();
        let keep = [9].into();
        fs::create_dir(agents.join("8")).unwrap();
        let via_alias = sweep_orphans_in(&alias, &keep);
        fs::set_permissions(&agents, fs::Permissions::from_mode(0o777)).unwrap();
        let untrusted = sweep_orphans_in(&agents, &keep);
        fs::set_permissions(&agents, fs::Permissions::from_mode(0o755)).unwrap();
        for name in ["0", "+4", "05", "6", "9", "task-cafe", "4294967296"] {
            fs::create_dir(agents.join(name)).unwrap();
        }
        symlink("task-cafe", agents.join("7")).unwrap();
        fs::set_permissions(agents.join("6"), fs::Permissions::from_mode(0o777)).unwrap();
        let removed = sweep_orphans_in(&agents, &keep);
        let remaining = fs::read_dir(&agents).unwrap().count();
        let gone = !agents.join("8").exists();
        fs::remove_dir_all(root).unwrap();
        assert_eq!(
            (via_alias, untrusted, removed, remaining, gone),
            (0, 0, 1, 8, true)
        );
    }

    #[test]
    fn destroy_refuses_untrusted_runtime_directories() {
        let root = std::env::temp_dir().join(format!("rongos-cg-destroy-{}", std::process::id()));
        let leaf = root.join("7");
        fs::create_dir_all(&leaf).unwrap();
        destroy(&leaf);
        let kept = leaf.is_dir();
        fs::remove_dir_all(root).unwrap();
        assert!(kept);
    }

    #[test]
    fn sweep_orphans_removes_only_empty_untracked_aid_dirs() {
        let root = std::env::temp_dir().join(format!("rongos-cg-sweep-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("11")).unwrap();
        std::fs::create_dir_all(root.join("12")).unwrap();
        std::fs::create_dir_all(root.join("13")).unwrap();
        std::fs::write(root.join("13/busy"), b"1").unwrap();
        std::fs::create_dir_all(root.join("not-an-aid")).unwrap();

        let mut keep = std::collections::HashSet::new();
        keep.insert(12);
        let removed = sweep_orphans_in(&root, &keep);
        assert_eq!(removed, 1);
        assert!(!root.join("11").exists());
        assert!(root.join("12").exists());
        assert!(root.join("13").exists());
        assert!(root.join("not-an-aid").exists());

        let _ = std::fs::remove_dir_all(&root);
    }
}
