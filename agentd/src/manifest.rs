//! bundle manifest 解析与配额合并。

use abi::Quota;
use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Deserialize, Debug, Default)]
pub struct Manifest {
    pub name: String,
    pub entry: String,
    pub quota_cpu_ms: Option<u32>,
    pub quota_mem_bytes: Option<u64>,
    pub quota_wall_ms: Option<u64>,
    pub quota_tokens: Option<u64>,
    pub quota_pids_max: Option<u32>,
    pub quota_disk_bytes: Option<u64>,
    /// M7:服务 agent 授权标记(如 health)
    #[serde(default)]
    pub privileged: bool,
    /// M7:可选入口二进制 SHA-256 摘要(小写十六进制),存在时强校验防篡改
    pub entry_sha256: Option<String>,
    /// M7/M10:沙箱覆盖项(缺省继承 RONGOS_SANDBOX 全局策略)
    pub net_isolated: Option<bool>,
    pub mnt_isolated: Option<bool>,
    /// PID 1 with a single read-only input as root; no host filesystem fallback.
    #[serde(default)]
    pub pid_isolated: bool,
    pub seccomp: Option<bool>,
    pub no_new_privs: Option<bool>,
    pub run_uid: Option<u32>,
    pub run_gid: Option<u32>,
}

/// 合并全局 RONGOS_SANDBOX 策略与单 bundle manifest 覆盖项
pub fn resolve_sandbox(m: &Manifest) -> crate::sandbox::SandboxPolicy {
    let mut p = crate::sandbox::SandboxPolicy::from_env();
    if let Some(v) = m.net_isolated { p.isolate_net = v; }
    if let Some(v) = m.mnt_isolated { p.isolate_mnt = v; }
    if m.pid_isolated {
        p.isolate_pid = true;
        p.isolate_uts_ipc = true;
    }
    if let Some(v) = m.seccomp { p.seccomp = v; }
    if let Some(v) = m.no_new_privs { p.no_new_privs = v; }
    if let Some(v) = m.run_uid { p.uid = Some(v); }
    if let Some(v) = m.run_gid { p.gid = Some(v); }
    if p.seccomp {
        p.no_new_privs = true;
    }
    p
}

/// 合并规则:requested 字段 >0 优先;否则 manifest;否则 ABI 默认。
/// 约定:cpu_ms/mem_bytes 为 0 表示"未指定";wall_ms 为 0 表示不限时(未指定同样不限时);
/// tokens/pids_max/disk_bytes 为 0 表示不限。
pub fn resolve_quota(m: &Manifest, requested: &Quota) -> Quota {
    let d = Quota::default();
    Quota {
        cpu_ms: if requested.cpu_ms > 0 { requested.cpu_ms } else { m.quota_cpu_ms.unwrap_or(d.cpu_ms) },
        mem_bytes: if requested.mem_bytes > 0 { requested.mem_bytes } else { m.quota_mem_bytes.unwrap_or(d.mem_bytes) },
        wall_ms: if requested.wall_ms > 0 { requested.wall_ms } else { m.quota_wall_ms.unwrap_or(d.wall_ms) },
        tokens: if requested.tokens > 0 { requested.tokens } else { m.quota_tokens.unwrap_or(0) },
        pids_max: if requested.pids_max > 0 { requested.pids_max } else { m.quota_pids_max.unwrap_or(0) },
        disk_bytes: if requested.disk_bytes > 0 { requested.disk_bytes } else { m.quota_disk_bytes.unwrap_or(0) },
    }
}

/// spawn 配额解析(spec §6 + M6):先按 M1 规则(requested>manifest>默认)得出子声明值;
/// inherit=true 且父存在时,cpu_ms/mem_bytes/pids_max/disk_bytes 做 0 感知 min——
/// 0=该维度不限,不构成上限:任一侧为 0 取另一侧,两侧非 0 取 min,两侧 0 得 0。
/// wall_ms 是各 agent 自己的墙钟预算,不继承;parent=None(挂靠 init)时 inherit 为 no-op。
pub fn resolve_spawn_quota(parent: Option<&Quota>, m: &Manifest, requested: &Quota, inherit: bool) -> Quota {
    let mut q = resolve_quota(m, requested);
    if inherit && parent.is_some() {
        let p = parent.unwrap();
        q.cpu_ms = match (q.cpu_ms, p.cpu_ms) {
            (0, x) | (x, 0) => x,
            (a, b) => a.min(b),
        };
        q.mem_bytes = match (q.mem_bytes, p.mem_bytes) {
            (0, x) | (x, 0) => x,
            (a, b) => a.min(b),
        };
        q.pids_max = match (q.pids_max, p.pids_max) {
            (0, x) | (x, 0) => x,
            (a, b) => a.min(b),
        };
        q.disk_bytes = match (q.disk_bytes, p.disk_bytes) {
            (0, x) | (x, 0) => x,
            (a, b) => a.min(b),
        };
    }
    q
}

/// 兼容原有只检查 bundle 的调用方。管理启动须持有 CheckedEntry 到 fork 返回。
pub fn load_bundle(bundle: &Path) -> Result<(Manifest, PathBuf), String> {
    load_ordinary(bundle, None).map(|(m, entry)| (m, entry.canonical))
}

const DEFAULT_TEMPLATES: &str = "/etc/rongos/scoped/templates";
const PROTECTED: &str = "受限模板不可用于普通任务";

pub(crate) struct CheckedEntry {
    canonical: PathBuf,
    #[cfg(target_os = "linux")]
    pinned: Option<(PathBuf, std::fs::File)>,
}

impl CheckedEntry {
    pub(crate) fn argv0(&self) -> &Path {
        &self.canonical
    }

    pub(crate) fn exec_path(&self) -> &Path {
        #[cfg(target_os = "linux")]
        if let Some((path, _)) = &self.pinned {
            return path;
        }
        &self.canonical
    }
}

// A1 保证模板树由管理方独占、稳定，不向外指向可变构件。只在候选有多个
// 链接时核对树中 inode，避免拒绝与模板无关的普通硬链接。遍历不跟随软链接。
fn contains_file(root: &Path, id: (u64, u64)) -> std::io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    for item in std::fs::read_dir(root)? {
        let item = item?;
        let meta = item.metadata()?;
        if (meta.dev(), meta.ino()) == id || (meta.is_dir() && contains_file(&item.path(), id)?) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn open_ordinary(path: &Path, roots: &[PathBuf]) -> Result<std::fs::File, String> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let file = std::fs::File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| format!("打开 bundle 文件失败: {e}"))?;
    let meta = file.metadata().map_err(|_| PROTECTED)?;
    if !meta.is_file() {
        return Err("bundle 文件类型非法".into());
    }
    if roots.is_empty() {
        return Ok(file);
    }
    // 校验实际打开的对象，不能用先前解析的字符串证明中间目录未被替换。
    #[cfg(target_os = "linux")]
    let actual = fd_path(&file).read_link().map_err(|_| PROTECTED)?;
    #[cfg(not(target_os = "linux"))]
    let actual = path.canonicalize().map_err(|_| PROTECTED)?;
    if actual != path
        || roots.iter().any(|root| {
            actual.starts_with(root)
                || (meta.nlink() > 1
                    && contains_file(root, (meta.dev(), meta.ino())).unwrap_or(true))
        })
    {
        return Err(PROTECTED.into());
    }
    Ok(file)
}

#[cfg(target_os = "linux")]
fn fd_path(file: &std::fs::File) -> PathBuf {
    use std::os::fd::AsRawFd;
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

pub(crate) fn load_excluding(bundle: &Path, template_dir: Option<&Path>, recovered: &[std::path::PathBuf]) -> Result<(Manifest, CheckedEntry), String> {
    if recovered.is_empty() {
        return load_ordinary(bundle, template_dir);
    }
    load_with_roots(bundle, template_dir, Path::new(DEFAULT_TEMPLATES), recovered)
}

pub(crate) fn load_ordinary(
    bundle: &Path,
    template_dir: Option<&Path>,
) -> Result<(Manifest, CheckedEntry), String> {
    load_with_default(bundle, template_dir, Path::new(DEFAULT_TEMPLATES))
}

pub(crate) fn load_with_default(
    bundle: &Path,
    template_dir: Option<&Path>,
    default: &Path,
) -> Result<(Manifest, CheckedEntry), String> {
    load_with_roots(bundle, template_dir, default, &[])
}

fn load_with_roots(
    bundle: &Path, template_dir: Option<&Path>, default: &Path, recovered: &[PathBuf],
) -> Result<(Manifest, CheckedEntry), String> {
    use std::io::Read;
    let mut roots = recovered.to_vec();
    let resolved = default.canonicalize();
    #[cfg(target_os = "linux")]
    let pin_default = !matches!(&resolved, Err(e) if e.kind() == std::io::ErrorKind::NotFound);
    match resolved {
        Ok(path) => roots.push(path),
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) => (),
        // 可选根解析受阻时仍检查保留路径。多链接文件若无法核实 inode 则拒绝。
        // 已预检的自定义根始终独立解析，失败不能降级。
        Err(_) => roots.push(default.to_path_buf()),
    }
    if let Some(dir) = template_dir {
        roots.push(dir.canonicalize().map_err(|_| PROTECTED)?);
    }
    let root = bundle
        .canonicalize()
        .map_err(|e| format!("bundle 根解析失败: {e}"))?;
    if roots.iter().any(|dir| root.starts_with(dir)) {
        return Err(PROTECTED.into());
    }
    let path = root
        .join("manifest.toml")
        .canonicalize()
        .map_err(|e| format!("读取 manifest 失败: {e}"))?;
    let mut text = String::new();
    open_ordinary(&path, &roots)?
        .read_to_string(&mut text)
        .map_err(|e| format!("读取 manifest 失败: {e}"))?;
    let m: Manifest = toml::from_str(&text).map_err(|e| format!("manifest 非法: {e}"))?;
    if Path::new(&m.entry).is_absolute() || m.entry.split('/').any(|c| c == "..") {
        return Err(format!("entry 逃逸 bundle: {}", m.entry));
    }
    let entry = root.join(&m.entry);
    if !entry.is_file() {
        return Err(format!("入口不存在: {}", entry.display()));
    }
    let entry = entry
        .canonicalize()
        .map_err(|e| format!("入口解析失败: {e}"))?;
    if roots.iter().any(|dir| entry.starts_with(dir)) {
        return Err(PROTECTED.into());
    }
    if !entry.starts_with(&root) {
        return Err(format!(
            "entry 解析后越出 bundle: {} -> {}",
            m.entry,
            entry.display()
        ));
    }
    let mut file = open_ordinary(&entry, &roots)?;
    // M7:bundle 完整性校验——manifest 声明 entry_sha256 或开启 RONGOS_REQUIRE_BUNDLE_DIGEST=1 时强制校验
    let require_digest = std::env::var("RONGOS_REQUIRE_BUNDLE_DIGEST")
        .ok()
        .as_deref()
        == Some("1");
    if let Some(expected) = &m.entry_sha256 {
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|e| format!("读取入口计算摘要失败: {e}"))?;
        let actual = sha256_hex(&bytes);
        if !actual.eq_ignore_ascii_case(expected.trim()) {
            return Err(format!(
                "bundle 完整性校验失败: 期望 {expected}, 实际 {actual}"
            ));
        }
    } else if require_digest {
        return Err("策略要求 manifest 必须声明 entry_sha256".into());
    }
    // 有受限根时，Linux spawn 只重新打开已核验的 fd，canonical 仅用于 argv[0]。
    #[cfg(target_os = "linux")]
    let pinned = (m.pid_isolated || pin_default || template_dir.is_some() || !recovered.is_empty()).then(|| (fd_path(&file), file));
    Ok((
        m,
        CheckedEntry {
            canonical: entry,
            #[cfg(target_os = "linux")]
            pinned,
        },
    ))
}

/// 纯 Rust SHA-256(零外部 crate,离线 musl 静态友好)
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        for (slot, val) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(val);
        }
    }
    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{word:08x}"));
    }
    out
}

pub fn sha256_file(path: &Path) -> Result<String, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("读取入口计算摘要失败: {e}"))?;
    Ok(sha256_hex(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::Quota;

    #[test]
    fn pid_isolation_is_explicit_and_rejected_on_unsupported_hosts() {
        let input = "name='test'\nentry='agent'\npid_isolated=true\n";
        let policy = resolve_sandbox(&toml::from_str(input).unwrap());
        assert!(policy.is_active());
        #[cfg(not(target_os = "linux"))]
        assert!(policy.has_linux_only_features());
    }

    #[test]
    fn preview_sandbox_manifest_requires_a_nonprivileged_isolated_root() {
        let m: Manifest = toml::from_str(include_str!("../../agents/preview/manifest.toml")).unwrap();
        let policy = resolve_sandbox(&m);
        assert!(!m.privileged && m.name == "preview" && m.entry == "agent");
        assert!(policy.isolate_pid && policy.isolate_net && policy.isolate_mnt && policy.isolate_uts_ipc);
        assert!(policy.no_new_privs && policy.seccomp);
        assert_eq!((policy.uid, policy.gid), (Some(65534), Some(65534)));
        assert!(!resolve_sandbox(&manifest()).isolate_pid);
    }

    fn manifest() -> Manifest {
        toml::from_str(
            "name = \"demo\"\nentry = \"agent\"\nquota_cpu_ms = 500\nquota_wall_ms = 5000\n",
        )
        .unwrap()
    }

    #[test]
    fn parse_manifest() {
        let m = manifest();
        assert_eq!(m.name, "demo");
        assert_eq!(m.entry, "agent");
        assert_eq!(m.quota_cpu_ms, Some(500));
        assert_eq!(m.quota_mem_bytes, None);
    }

    #[test]
    fn quota_precedence_requested_over_manifest_over_default() {
        let m = manifest();
        // 全未指定 → manifest 有值的用 manifest,否则默认
        let q = resolve_quota(&m, &Quota::unspecified());
        assert_eq!(q.cpu_ms, 500);
        assert_eq!(q.mem_bytes, 256 * 1024 * 1024);
        assert_eq!(q.wall_ms, 5000);
        // requested 覆盖 manifest
        let req = Quota { cpu_ms: 0, mem_bytes: 4096, wall_ms: 999, ..Quota::unspecified() };
        let q = resolve_quota(&m, &req);
        assert_eq!(q.cpu_ms, 500);
        assert_eq!(q.mem_bytes, 4096);
        assert_eq!(q.wall_ms, 999);
    }

    #[test]
    fn load_bundle_missing_entry_fails() {
        let dir = std::env::temp_dir().join(format!("rongos-manifest-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("manifest.toml"), "name = \"x\"\nentry = \"nope\"\n").unwrap();
        assert!(load_bundle(&dir).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn inherited_quota_takes_min_with_parent() {
        let parent = Quota { cpu_ms: 500, mem_bytes: 8 * 1024 * 1024, pids_max: 32, disk_bytes: 4096, ..Quota::unspecified() };
        let m = manifest(); // manifest 声明 cpu_ms=500, wall=5000,mem 未声明
        // inherit=true:cpu=min(500,500)=500;mem=min(8MiB,默认256MiB)=8MiB;wall 不继承;pids/disk 继承父封顶
        let q = resolve_spawn_quota(Some(&parent), &m, &Quota::unspecified(), true);
        assert_eq!(q.cpu_ms, 500);
        assert_eq!(q.mem_bytes, 8 * 1024 * 1024);
        assert_eq!(q.wall_ms, 5000);
        assert_eq!(q.pids_max, 32);
        assert_eq!(q.disk_bytes, 4096);
        // 子声明小于父 → 取子声明(min 生效)
        let req = Quota { cpu_ms: 100, pids_max: 16, disk_bytes: 1024, ..Quota::unspecified() };
        let q = resolve_spawn_quota(Some(&parent), &m, &req, true);
        assert_eq!(q.cpu_ms, 100);
        assert_eq!(q.mem_bytes, 8 * 1024 * 1024);
        assert_eq!(q.pids_max, 16);
        assert_eq!(q.disk_bytes, 1024);
        // inherit=false:完全走 resolve_quota 原语义,不受父约束
        let q = resolve_spawn_quota(Some(&parent), &m, &Quota::unspecified(), false);
        assert_eq!(q.cpu_ms, 500);
        assert_eq!(q.mem_bytes, 256 * 1024 * 1024);
        assert_eq!(q.pids_max, 0);
        assert_eq!(q.disk_bytes, 0);
        // parent=0(挂靠 init):无父配额可继承,inherit 为 no-op
        let q = resolve_spawn_quota(None, &m, &Quota::unspecified(), true);
        assert_eq!(q.cpu_ms, 500);
        assert_eq!(q.mem_bytes, 256 * 1024 * 1024);
    }

    #[test]
    fn manifest_explicit_zero_overrides_default() {
        // 语义钉死(终审 triage deferred 项的文档化):manifest 显式 0 = 覆盖默认为 0
        // (cpu.max "0 100000" = 不限带宽)。requested 0 仍是"未指定"哨兵。
        let m: Manifest = toml::from_str("name = \"z\"\nentry = \"agent\"\nquota_cpu_ms = 0\n").unwrap();
        let q = resolve_spawn_quota(None, &m, &Quota::unspecified(), false);
        assert_eq!(q.cpu_ms, 0);
    }

    #[test]
    fn inherit_zero_parent_quota_is_not_a_cap() {
        // 父 cpu_ms=0 = 该维度不限,不构成上限:子声明 100 应生效,不得被父的 0 钳成 0(fail-closed)
        let parent = Quota { cpu_ms: 0, mem_bytes: 8 * 1024 * 1024, ..Quota::unspecified() };
        let req = Quota { cpu_ms: 100, ..Quota::unspecified() };
        let m = manifest();
        let q = resolve_spawn_quota(Some(&parent), &m, &req, true);
        assert_eq!(q.cpu_ms, 100);
        assert_eq!(q.mem_bytes, 8 * 1024 * 1024);
    }

    #[test]
    fn inherit_child_explicit_zero_capped_by_parent() {
        // 子 manifest 显式 0(不限带宽)在 inherit=true 时不得穿透父封顶(fail-open 阻断)
        let parent = Quota { cpu_ms: 500, mem_bytes: 8 * 1024 * 1024, ..Quota::unspecified() };
        let m: Manifest = toml::from_str("name = \"z\"\nentry = \"agent\"\nquota_cpu_ms = 0\n").unwrap();
        let q = resolve_spawn_quota(Some(&parent), &m, &Quota::unspecified(), true);
        assert_eq!(q.cpu_ms, 500);
        assert_eq!(q.mem_bytes, 8 * 1024 * 1024);
    }

    #[test]
    fn load_bundle_rejects_escaping_entries() {
        // bundle 取 dir 下的子目录:使 `..` 与外链 symlink 解析后落在 dir 下真实存在的文件上,
        // 各反例均为真实逃逸(旧实现会放行),而非被既有 is_file 闸以"入口不存在"误拦。
        let dir = std::env::temp_dir().join(format!("rongos-esc-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let bundle = dir.join("bundle");
        std::fs::create_dir_all(&bundle).unwrap();
        // 绝对路径
        std::fs::write(bundle.join("manifest.toml"), "name = \"a\"\nentry = \"/bin/sleep\"\n").unwrap();
        assert!(load_bundle(&bundle).is_err(), "绝对路径必须拒绝");
        // ".." 组件:逃逸目标在 bundle 外真实存在
        std::fs::write(dir.join("escape"), "#!/bin/sh\n").unwrap();
        std::fs::write(bundle.join("manifest.toml"), "name = \"a\"\nentry = \"../escape\"\n").unwrap();
        assert!(load_bundle(&bundle).is_err(), "\"..\" 组件逃逸到 bundle 外真实文件必须拒绝");
        // ".." 组件折返 bundle 内也必须拒绝(spec:含 ".." 即拒;此例 canonicalize+starts_with
        // 拦不住,是 ".." 字符串闸的专属负向覆盖)
        std::fs::write(bundle.join("real"), "#!/bin/sh\n").unwrap();
        std::fs::write(bundle.join("manifest.toml"), "name = \"a\"\nentry = \"../bundle/real\"\n").unwrap();
        assert!(load_bundle(&bundle).is_err(), "含 \"..\" 组件即使折返 bundle 内也必须拒绝");
        // symlink 指向 bundle 外真实存在的文件(canonicalize+starts_with 闸的专属负向覆盖)
        std::fs::write(dir.join("outside.sh"), "#!/bin/sh\n").unwrap();
        let inner = bundle.join("link");
        let _ = std::fs::remove_file(&inner);
        std::os::unix::fs::symlink("../outside.sh", &inner).unwrap();
        std::fs::write(bundle.join("manifest.toml"), "name = \"a\"\nentry = \"link\"\n").unwrap();
        assert!(load_bundle(&bundle).is_err(), "指向 bundle 外真实文件的 symlink 必须拒绝");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn load_bundle_allows_internal_symlink_and_canonicalizes() {
        let dir = std::env::temp_dir().join(format!("rongos-ok-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::copy("/bin/sleep", dir.join("real-bin")).unwrap();
        std::os::unix::fs::symlink("real-bin", dir.join("agent")).unwrap();
        std::fs::write(dir.join("manifest.toml"), "name = \"a\"\nentry = \"agent\"\n").unwrap();
        let (_, entry) = load_bundle(&dir).expect("bundle 内 symlink 必须放行");
        assert!(entry.starts_with(dir.canonicalize().unwrap()), "返回 canonical 路径: {}", entry.display());
        assert!(entry.ends_with("real-bin"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn bundle_sha256_verifies_and_rejects_tampered_entry() {
        // 标准 SHA-256 测试向量: sha256("abc")
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let dir = std::env::temp_dir().join(format!("rongos-sha-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("agent"), b"abc").unwrap();
        // 摘要匹配 → 放行
        std::fs::write(
            dir.join("manifest.toml"),
            "name = \"s\"\nentry = \"agent\"\nentry_sha256 = \"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\"\n",
        )
        .unwrap();
        assert!(load_bundle(&dir).is_ok());
        // 篡改入口 → 拒绝
        std::fs::write(dir.join("agent"), b"evil").unwrap();
        assert!(load_bundle(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
