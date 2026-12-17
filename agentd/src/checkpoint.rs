//! 协作式检查点存储(spec §9:状态语义归 agent,持久化归 OS;OS 不解释 payload)。
//! 原子落盘:唯一 tmp 名(.checkpoint.<agentd_pid>.<seq>.tmp;defer-M3a:固定名在
//! 并发下互踩由理论变现实)+ rename,崩溃不留半文件。目录 0o700、文件 0o600。
//! entry.toml 与 checkpoint 同目录同纪律:M3a 最小表持久化(spec §3.3)。

use abi::{Aid, MountSpec, Quota};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// 存储根(spec §5:/var/lib/rongos/agents)。wait 回收不删除此目录(M3 深恢复需要)。
pub const CHECKPOINT_ROOT: &str = "/var/lib/rongos/agents";

pub fn path_for(root: &Path, aid: Aid) -> PathBuf {
    root.join(aid.to_string()).join("checkpoint")
}

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub fn entry_path_for(root: &Path, aid: Aid) -> PathBuf {
    root.join(aid.to_string()).join("entry.toml")
}

/// 离开 SUSPENDED(DEEP) 时删除 entry.toml(不变式收口;文件不存在视为正常)。
/// 非 NotFound 的失败(M-5)打一行 stderr:静默丢错会让不变式破口无迹可查。
pub fn remove_entry(root: &Path, aid: Aid) {
    if let Err(e) = std::fs::remove_file(entry_path_for(root, aid)) {
        if e.kind() != std::io::ErrorKind::NotFound {
            eprintln!("[agentd] remove_entry(aid={aid}) 失败: {e}");
        }
    }
}

/// 表持久化条目(spec §3.3 最小字段)。suspend_deep=false 的 entry 不存在——
/// 轻量挂起不留 entry(状态留内存,M1 语义)。
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub parent: Aid,
    pub quota: Quota,
    pub args: Vec<String>,
    pub bundle_path: String,
    pub suspend_deep: bool,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub ro_mounts: Vec<MountSpec>,
}

/// 唯一 tmp 名:agentd pid + 进程内单调序号(同进程并发 store 也不互踩)
fn atomic_write(dir: &Path, base: &str, final_name: &str, bytes: &[u8]) -> std::io::Result<()> {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".{base}.{}.{}.tmp", std::process::id(), seq));
    if let Err(e) = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut f| f.write_all(bytes))
    {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    match std::fs::rename(&tmp, dir.join(final_name)) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// 计算某 agent 状态目录下非 checkpoint 文件已占用的字节数(用于磁盘配额校验)
pub fn other_files_bytes(root: &Path, aid: Aid) -> u64 {
    let dir = root.join(aid.to_string());
    let Ok(rd) = std::fs::read_dir(&dir) else { return 0 };
    let mut total = 0u64;
    for entry in rd.flatten() {
        let name = entry.file_name();
        if name == "checkpoint" || name.to_string_lossy().ends_with(".tmp") {
            continue;
        }
        if let Ok(meta) = entry.metadata() {
            if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

/// 磁盘配额检查(M6):disk_bytes==0 表示不限;否则校验"其余文件 + 新 checkpoint" <= disk_bytes
pub fn check_disk_quota(root: &Path, aid: Aid, payload_len: usize, disk_bytes: u64) -> Result<(), String> {
    if disk_bytes == 0 {
        return Ok(());
    }
    let projected = other_files_bytes(root, aid).saturating_add(payload_len as u64);
    if projected > disk_bytes {
        return Err(format!("磁盘配额超限: 预计 {projected} 字节 > 上限 {disk_bytes} 字节"));
    }
    Ok(())
}

/// 原子写 checkpoint;返回落盘路径。超上限由调用方(server 帧/负载校验)先行拒绝。
/// 权限收紧(终审 fix-now #1):目录 0o700、文件 0o600——checkpoint 是 agent 私有状态。
pub fn store_under(root: &Path, aid: Aid, payload: &[u8]) -> std::io::Result<PathBuf> {
    let dir = root.join(aid.to_string());
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)?;
    atomic_write(&dir, "checkpoint", "checkpoint", payload)?;
    Ok(path_for(root, aid))
}

pub fn store(aid: Aid, payload: &[u8]) -> std::io::Result<PathBuf> {
    store_under(Path::new(CHECKPOINT_ROOT), aid, payload)
}

/// 原子写 entry.toml(与 checkpoint 同纪律:唯一 tmp + rename、0o600)
pub fn store_entry_under(root: &Path, aid: Aid, e: &Entry) -> std::io::Result<()> {
    let dir = root.join(aid.to_string());
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)?;
    let text = toml::to_string(e).map_err(std::io::Error::other)?;
    atomic_write(&dir, "entry", "entry.toml", text.as_bytes())
}

/// 读取 entry:文件缺失 / TOML 损坏 / suspend_deep 非 true → None(重建时忽略该目录)
pub fn load_entry_under(root: &Path, aid: Aid) -> std::io::Result<Option<Entry>> {
    let text = match std::fs::read_to_string(entry_path_for(root, aid)) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let Ok(e) = toml::from_str::<Entry>(&text) else { return Ok(None) };
    if !e.suspend_deep {
        return Ok(None);
    }
    Ok(Some(e))
}

/// 启动扫描重建(spec §3.3):凡 entry.toml 有效且 suspend_deep=true 的目录收录。
/// 单目录损坏/读不了跳过,不拖垮其余;root 不存在 → 空表。
pub fn scan_suspended(root: &Path) -> std::io::Result<Vec<(Aid, Entry)>> {
    let mut out = Vec::new();
    let rd = match std::fs::read_dir(root) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(e),
    };
    for d in rd.flatten() {
        let Ok(name) = d.file_name().into_string() else { continue };
        let Ok(aid) = name.parse::<Aid>() else { continue };
        // 读不了的目录(名为 aid 的普通文件等 IO 错)同损坏一样跳过,不拖垮其余
        let Ok(Some(e)) = load_entry_under(root, aid) else { continue };
        out.push((aid, e));
    }
    out.sort_by_key(|(aid, _)| *aid);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_is_atomic_and_overwrites() {
        let root = std::env::temp_dir().join(format!("rongos-ckpt-{}", std::process::id()));
        std::fs::remove_dir_all(&root).ok();
        let p1 = store_under(&root, 9, b"tick=1").unwrap();
        assert_eq!(p1, path_for(&root, 9));
        assert_eq!(std::fs::read(&p1).unwrap(), b"tick=1");
        // 权限收紧(终审 fix-now #1):目录 0o700、文件 0o600
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = std::fs::metadata(root.join("9")).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "checkpoint 目录须 0o700");
        let file_mode = std::fs::metadata(&p1).unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600, "checkpoint 文件须 0o600");
        let _ = store_under(&root, 9, b"tick=2").unwrap();
        assert_eq!(std::fs::read(&p1).unwrap(), b"tick=2", "覆盖写");
        let file_mode = std::fs::metadata(&p1).unwrap().permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600, "覆盖写后仍 0o600(rename 保留 tmp 的权限)");
        // 唯一 tmp 名(.checkpoint.<pid>.<seq>.tmp)不残留:目录内无任何 *.tmp
        let tmps: Vec<String> = std::fs::read_dir(root.join("9")).unwrap()
            .flatten()
            .filter_map(|d| d.file_name().into_string().ok())
            .filter(|n| n.ends_with(".tmp"))
            .collect();
        assert!(tmps.is_empty(), "tmp 不得残留: {tmps:?}");
        std::fs::remove_dir_all(&root).ok();
    }

    fn entry() -> Entry {
        Entry {
            name: "counter".into(),
            parent: 0,
            quota: Quota::default(),
            args: vec![],
            bundle_path: "/agents/counter".into(),
            suspend_deep: true,
            labels: BTreeMap::new(),
            ro_mounts: vec![],
        }
    }

    #[test]
    fn entry_roundtrip_load_and_scan() {
        let root = std::env::temp_dir().join(format!("rongos-entry-{}", std::process::id()));
        std::fs::remove_dir_all(&root).ok();
        // 写 + 读对称,权限 0o600
        store_entry_under(&root, 5, &entry()).unwrap();
        assert_eq!(load_entry_under(&root, 5).unwrap().as_ref(), Some(&entry()));
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(entry_path_for(&root, 5)).unwrap().permissions().mode() & 0o777,
            0o600,
            "entry.toml 与 checkpoint 同纪律 0o600"
        );
        // suspend_deep=false → 不重建(轻量挂起不留 entry,M1 语义)
        let mut light = entry();
        light.suspend_deep = false;
        store_entry_under(&root, 6, &light).unwrap();
        assert!(load_entry_under(&root, 6).unwrap().is_none());
        // 损坏 TOML → None(不 panic)
        let dir7 = root.join("7");
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir7).unwrap();
        std::fs::write(dir7.join("entry.toml"), "not [valid toml !!!").unwrap();
        assert!(load_entry_under(&root, 7).unwrap().is_none());
        // 扫描:5(deep 收录)、6(light 忽略)、7(损坏忽略)、8(无 entry 忽略)、
        // 12(名为 aid 的普通文件,读不了跳过且不 Err)、baddir(非 aid 名忽略)
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(root.join("8")).unwrap();
        std::fs::DirBuilder::new().recursive(true).create(root.join("baddir")).unwrap();
        std::fs::write(root.join("12"), "not a dir").unwrap();
        assert_eq!(scan_suspended(&root).unwrap(), vec![(5, entry())]);
        // root 不存在 → 空表(启动首日)
        assert_eq!(
            scan_suspended(&std::env::temp_dir().join("rongos-nonexistent-root")).unwrap(),
            vec![]
        );
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn concurrent_stores_never_tear_the_final_file() {
        // 唯一 tmp 名(defer-M3a #1)+ rename:并发写同 aid 时,最终文件任意时刻
        // 读到的都是某一次完整写入(A 或 B),绝无 A 头 B 尾的混合。
        // 机制级:payload 64KiB(多页),50 轮交替 + 读线程 2000 次采样。
        // 判据必须显式拒绝非完整读:直写(open+truncate)形态会产生空读/前缀读,
        // 而空片对 all() 同源判定判真会漏报——故每样本要求"读满 64KiB 且整块
        // 同源":rename 实现恒满足,直写实现必红。
        let root = std::env::temp_dir().join(format!("rongos-ckconc-{}", std::process::id()));
        std::fs::remove_dir_all(&root).ok();
        let aid = 21;
        let pa = vec![b'a'; 64 * 1024];
        let pb = vec![b'b'; 64 * 1024];
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop2 = stop.clone();
        let root_r = root.clone();
        let reader = std::thread::spawn(move || {
            let final_path = path_for(&root_r, aid);
            let mut torn = 0usize;
            for _ in 0..2000 {
                if let Ok(bytes) = std::fs::read(&final_path) {
                    let all_a = bytes.iter().all(|&b| b == b'a');
                    let all_b = bytes.iter().all(|&b| b == b'b');
                    // 每次成功读必须等于完整 payload 之一:空读/前缀读(直写
                    // truncate 产物)不算完整写入,与内容混合一并计入撕裂
                    if bytes.len() != 64 * 1024 || (!all_a && !all_b) {
                        torn += 1;
                    }
                }
            }
            (stop2, torn)
        });
        let root_w = root.clone();
        // Vec 非 Copy:写线程持有克隆,主线程 join 后仍需 pa/pb 做整块比对
        let (pa_w, pb_w) = (pa.clone(), pb.clone());
        let writer = std::thread::spawn(move || {
            for i in 0..50 {
                let p = if i % 2 == 0 { &pa_w } else { &pb_w };
                store_under(&root_w, aid, p).unwrap();
            }
        });
        writer.join().unwrap();
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let (_, torn) = reader.join().unwrap();
        // 完整性:最终文件必为整块 a 或整块 b
        let bytes = std::fs::read(path_for(&root, aid)).unwrap();
        assert!(bytes == pa || bytes == pb, "最终文件必为完整写入之一");
        assert_eq!(torn, 0, "读线程采样到 {torn} 次撕裂内容——原子性被破坏");
        // tmp 不残留
        let tmps: Vec<String> = std::fs::read_dir(root.join(aid.to_string())).unwrap()
            .flatten()
            .filter_map(|d| d.file_name().into_string().ok())
            .filter(|n| n.ends_with(".tmp"))
            .collect();
        assert!(tmps.is_empty(), "tmp 不得残留: {tmps:?}");
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn check_disk_quota_enforces_limit_and_allows_overwrite() {
        let root = std::env::temp_dir().join(format!("rongos-dq-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        // disk_bytes=0 不限
        assert!(check_disk_quota(&root, 1, 1024, 0).is_ok());
        // 首次写入 100 字节,上限 128 字节 → 允许
        assert!(check_disk_quota(&root, 1, 100, 128).is_ok());
        store_under(&root, 1, &vec![b'x'; 100]).unwrap();
        // 覆盖写 120 字节(不累加旧 checkpoint 大小) → 仍允许
        assert!(check_disk_quota(&root, 1, 120, 128).is_ok());
        // 超出上限 129 字节 → 拒绝
        assert!(check_disk_quota(&root, 1, 129, 128).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }
}
