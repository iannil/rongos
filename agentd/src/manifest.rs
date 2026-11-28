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

/// 读取并校验 bundle:返回 (manifest, 入口 canonical 路径)。
///
/// containment(v0.1 加固,终审 triage #14):entry 不得逃逸 bundle——
/// ① 拒绝绝对路径与含 ".." 的组件;② symlink 经 canonicalize 解析后仍须落在 bundle 根内。
/// 返回 canonical 路径供 exec,消除路径形态歧义。入口 fd 持至 exec(M2 fork+execveat)
/// 已收 open→exec 窗口;残余为校验→打开之间的 bundle swap 窗口,单用户 v0 接受
/// (m1 计划附录 B)。
pub fn load_bundle(bundle: &Path) -> Result<(Manifest, PathBuf), String> {
    let text = std::fs::read_to_string(bundle.join("manifest.toml"))
        .map_err(|e| format!("读取 manifest 失败: {e}"))?;
    let m: Manifest = toml::from_str(&text).map_err(|e| format!("manifest 非法: {e}"))?;
    if Path::new(&m.entry).is_absolute() || m.entry.split('/').any(|c| c == "..") {
        return Err(format!("entry 逃逸 bundle: {}", m.entry));
    }
    let root = bundle.canonicalize().map_err(|e| format!("bundle 根解析失败: {e}"))?;
    let entry = bundle.join(&m.entry);
    if !entry.is_file() {
        return Err(format!("入口不存在: {}", entry.display()));
    }
    let entry = entry.canonicalize().map_err(|e| format!("入口解析失败: {e}"))?;
    if !entry.starts_with(&root) {
        return Err(format!("entry 解析后越出 bundle: {} -> {}", m.entry, entry.display()));
    }
    Ok((m, entry))
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::Quota;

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
}
