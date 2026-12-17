//! 生产级崩溃可恢复存储（P1）：
//! 纯 Rust append-only JSONL WAL（O_APPEND + sync_data）+ 原子快照（tmp + sync_all + rename），
//! 容忍崩溃截断尾行，与 `gateway/src/ledger.rs` 保持一致的零外部 C 依赖高可靠纪律。

use crate::assets::{AssetCatalog, AssetRecord};
use crate::space::{Space, SpaceStore};
use crate::tickets::{Ticket, TicketStore};
use crate::workflow::{AgentExit, ArtifactRef, StageEvent, WorkItem, WorkItemStatus, WorkflowStore};
use crate::roles::Stage;
use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct FactoryStateSnapshot {
    pub spaces: SpaceStore,
    pub workflows: WorkflowStore,
    pub assets: AssetCatalog,
    pub tickets: TicketStore,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub enum FactoryWalOp {
    SpaceCreate(Space),
    SpaceArchive { space_id: String },
    WorkflowCreate(WorkItem),
    WorkflowUpdateStatus {
        id: String,
        stage: Stage,
        status: WorkItemStatus,
        event: StageEvent,
    },
    WorkflowRecordArtifact {
        id: String,
        stage: Stage,
        artifact: ArtifactRef,
    },
    /// 记录或清除（`exit: None`）当前阶段 Agent 的退出状态
    WorkflowRecordExit {
        id: String,
        exit: Option<AgentExit>,
    },
    AssetRegister(AssetRecord),
    AssetPromote { id: String },
    TicketOpen(Ticket),
    TicketTriage { id: String, ops_owner: String },
    TicketEscalate { id: String, workflow_id: String },
    TicketResolve { id: String, resolution: String },
    TicketClose { id: String },
}

impl FactoryStateSnapshot {
    /// 重放一条 WAL 记录。被当前校验拒绝的记录返回 `Err`（记录本身不进入状态），
    /// 由调用方决定记日志还是中止；哪些记录被接受、哪些被丢弃由各 store 的校验决定。
    pub fn apply(&mut self, op: &FactoryWalOp) -> Result<(), String> {
        match op {
            FactoryWalOp::SpaceCreate(s) => {
                self.spaces.create(s.clone())?;
            }
            FactoryWalOp::SpaceArchive { space_id } => {
                self.spaces.spaces.remove(space_id);
            }
            FactoryWalOp::WorkflowCreate(w) => {
                self.workflows.create(w.clone())?;
            }
            FactoryWalOp::WorkflowUpdateStatus { id, stage, status, event } => {
                if let Some(w) = self.workflows.get_mut(id) {
                    w.current_stage = *stage;
                    w.status = status.clone();
                    w.history.push(event.clone());
                }
            }
            FactoryWalOp::WorkflowRecordArtifact { id, stage, artifact } => {
                self.workflows.record_artifact(id, *stage, artifact.clone())?;
            }
            FactoryWalOp::WorkflowRecordExit { id, exit } => {
                if let Some(w) = self.workflows.get_mut(id) {
                    w.last_exit = *exit;
                }
            }
            FactoryWalOp::AssetRegister(a) => {
                self.assets.register(a.clone())?;
            }
            FactoryWalOp::AssetPromote { id } => {
                self.assets.promote(id)?;
            }
            FactoryWalOp::TicketOpen(t) => {
                self.tickets.open(t.clone())?;
            }
            FactoryWalOp::TicketTriage { id, ops_owner } => {
                self.tickets.triage(id, ops_owner.clone())?;
            }
            FactoryWalOp::TicketEscalate { id, workflow_id } => {
                self.tickets.escalate(id, workflow_id.clone())?;
            }
            FactoryWalOp::TicketResolve { id, resolution } => {
                self.tickets.resolve(id, resolution.clone())?;
            }
            FactoryWalOp::TicketClose { id } => {
                self.tickets.close(id)?;
            }
        }
        Ok(())
    }
}

/// 加载状态失败的原因。三种情况都拒绝启动：快照读不出、快照解析不了、WAL 读不出。
#[derive(Debug)]
pub enum WalLoadError {
    SnapshotRead { path: PathBuf, source: std::io::Error },
    SnapshotParse { path: PathBuf, source: serde_json::Error },
    WalRead { path: PathBuf, source: std::io::Error },
}

impl std::fmt::Display for WalLoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SnapshotRead { path, source } => {
                write!(f, "读取状态快照 {} 失败: {source}", path.display())
            }
            Self::SnapshotParse { path, source } => {
                write!(f, "解析状态快照 {} 失败: {source}", path.display())
            }
            Self::WalRead { path, source } => write!(f, "读取 WAL {} 失败: {source}", path.display()),
        }
    }
}

pub struct FactoryWal {
    snapshot_path: PathBuf,
    wal_path: PathBuf,
    compact_every: usize,
    pending_ops: usize,
}

impl FactoryWal {
    pub fn new(snapshot_path: PathBuf, compact_every: usize) -> Self {
        let wal_path = snapshot_path.with_extension("wal.jsonl");
        Self {
            snapshot_path,
            wal_path,
            compact_every: compact_every.max(1),
            pending_ops: 0,
        }
    }

    /// 加载快照并重放 WAL。
    /// 快照或 WAL 不存在视为空；存在但读不出 / 解析不了返回 `Err`（调用方拒绝启动）；
    /// WAL 中损坏（含非法 UTF-8）、截断或被当前校验拒绝的单行跳过并打印行号。
    pub fn load(&self) -> Result<FactoryStateSnapshot, WalLoadError> {
        let mut snap = match std::fs::read_to_string(&self.snapshot_path) {
            Ok(text) => serde_json::from_str::<FactoryStateSnapshot>(&text).map_err(|source| {
                WalLoadError::SnapshotParse { path: self.snapshot_path.clone(), source }
            })?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => FactoryStateSnapshot::default(),
            Err(source) => {
                return Err(WalLoadError::SnapshotRead { path: self.snapshot_path.clone(), source })
            }
        };
        // WAL 按字节读、逐行严格解析：某一行不是合法 UTF-8（截断或损坏）只影响这一行，
        // 不会被替换字符带进状态；只有真正的 I/O 错误才算 WalRead。
        let bytes = match std::fs::read(&self.wal_path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(snap),
            Err(source) => return Err(WalLoadError::WalRead { path: self.wal_path.clone(), source }),
        };
        for (idx, line) in bytes.split(|b| *b == b'\n').enumerate() {
            if line.iter().all(|b| b.is_ascii_whitespace()) {
                continue;
            }
            match serde_json::from_slice::<FactoryWalOp>(line) {
                Ok(op) => {
                    if let Err(msg) = snap.apply(&op) {
                        eprintln!("factoryd: WAL 第 {} 行被当前校验拒绝，跳过: {msg}", idx + 1);
                    }
                }
                Err(e) => {
                    eprintln!("factoryd: WAL 第 {} 行损坏或截断({e}), 跳过", idx + 1);
                }
            }
        }
        Ok(snap)
    }

    pub fn append(&mut self, state: &FactoryStateSnapshot, op: &FactoryWalOp) -> std::io::Result<()> {
        if let Some(dir) = self.wal_path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut line = serde_json::to_string(op).map_err(std::io::Error::other)?;
        line.push('\n');
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&self.wal_path)?;
        f.write_all(line.as_bytes())?;
        f.sync_data()?;

        self.pending_ops += 1;
        if self.pending_ops >= self.compact_every {
            self.compact(state)?;
            self.pending_ops = 0;
        }
        Ok(())
    }

    pub fn compact(&self, state: &FactoryStateSnapshot) -> std::io::Result<()> {
        if let Some(dir) = self.snapshot_path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let body = serde_json::to_vec(state).map_err(std::io::Error::other)?;
        let tmp = self
            .snapshot_path
            .with_extension(format!("json.{}.tmp", std::process::id()));
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(&body)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, &self.snapshot_path)?;
        if self.wal_path.exists() {
            let _ = std::fs::write(&self.wal_path, b"");
        }
        Ok(())
    }

    pub fn wal_path(&self) -> &Path {
        &self.wal_path
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::space::SpaceKind;
    use abi::{ExitReason, Quota};
    use crate::workflow::AgentExit;
    use std::collections::BTreeMap;

    #[test]
    fn wal_recovers_uncompacted_ops_and_tolerates_truncated_tail() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-p1-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("factory.state.json");
        let mut wal = FactoryWal::new(snap_path.clone(), 100);
        let mut state = FactoryStateSnapshot::default();

        let sp = Space {
            id: "dept-p1".into(),
            name: "P1 部门".into(),
            parent_id: None,
            kind: SpaceKind::Department,
            quota: Quota { tokens: 50_000, ..Quota::unspecified() },
            shared_assets: vec![],
            allowed_slots: vec![],
        };
        state.spaces.create(sp.clone()).unwrap();
        wal.append(&state, &FactoryWalOp::SpaceCreate(sp)).unwrap();

        // 模拟 kill -9 导致的 WAL 尾行截断
        let mut f = OpenOptions::new().append(true).open(wal.wal_path()).unwrap();
        f.write_all(b"{\"SpaceCreate\":{\"id\":\"broken-half-line").unwrap();

        let recovered = FactoryWal::new(snap_path, 100).load().expect("加载应成功");
        assert!(recovered.spaces.get("dept-p1").is_some(), "已提交 WAL 必须完整恢复");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wal_replays_stage_exit_records_including_clears() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-exit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("factory.state.json");
        let mut wal = FactoryWal::new(snap_path.clone(), 100);
        let mut state = FactoryStateSnapshot::default();

        let item = WorkItem {
            id: "wf-exit".into(),
            space_id: "s".into(),
            title: "t".into(),
            description: "d".into(),
            workspace: "/w".into(),
            line: "main".into(),
            current_stage: Stage::ArchDesign,
            status: WorkItemStatus::Running { aid: 4 },
            created_at_ms: 0,
            completed_at_ms: None,
            artifacts: BTreeMap::new(),
            history: vec![],
            last_exit: None,
        };
        state.workflows.create(item.clone()).unwrap();
        wal.append(&state, &FactoryWalOp::WorkflowCreate(item)).unwrap();

        let exit = AgentExit { aid: 4, code: Some(2), signal: None, reason: ExitReason::Normal };
        wal.append(&state, &FactoryWalOp::WorkflowRecordExit { id: "wf-exit".into(), exit: Some(exit) })
            .unwrap();
        let recovered = FactoryWal::new(snap_path.clone(), 100).load().expect("加载应成功");
        assert_eq!(recovered.workflows.get("wf-exit").unwrap().last_exit, Some(exit));

        wal.append(&state, &FactoryWalOp::WorkflowRecordExit { id: "wf-exit".into(), exit: None })
            .unwrap();
        let cleared = FactoryWal::new(snap_path, 100).load().expect("加载应成功");
        assert_eq!(cleared.workflows.get("wf-exit").unwrap().last_exit, None, "None 用于重试时清除旧记录");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wal_replay_reports_records_rejected_by_current_validation() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-reject-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let snap_path = dir.join("factory.state.json");

        // 旧版本放行过的非法资产 ID：升级后重放必须被当前校验拒绝
        let bad = AssetRecord {
            id: "../evil".into(),
            kind: crate::assets::AssetKind::Component,
            name: "evil".into(),
            version: "1.0.0".into(),
            rel_path: "components/evil".into(),
            source_line: "component".into(),
            shared_verified: true,
            tags: vec![],
        };
        let op = FactoryWalOp::AssetRegister(bad);

        let mut snap = FactoryStateSnapshot::default();
        assert!(snap.apply(&op).is_err(), "被当前校验拒绝的记录必须返回 Err");

        let wal = FactoryWal::new(snap_path.clone(), 100);
        std::fs::write(wal.wal_path(), format!("{}\n", serde_json::to_string(&op).unwrap())).unwrap();

        let recovered = FactoryWal::new(snap_path, 100).load().expect("加载应成功");
        assert!(
            recovered.assets.assets.get("../evil").is_none(),
            "被当前校验拒绝的记录不得进入状态"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_returns_empty_state_when_snapshot_is_missing() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-load-missing-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let recovered = FactoryWal::new(dir.join("factory.state.json"), 100)
            .load()
            .expect("快照不存在应视为空状态");
        assert!(recovered.spaces.list().is_empty());
        assert!(recovered.workflows.list().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_rejects_corrupt_or_unreadable_snapshot() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-load-corrupt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let snap_path = dir.join("factory.state.json");

        std::fs::write(&snap_path, "{\"spaces\":").unwrap();
        let err = FactoryWal::new(snap_path.clone(), 100).load().unwrap_err();
        assert!(matches!(err, WalLoadError::SnapshotParse { .. }), "解析失败必须是 SnapshotParse，得到 {err:?}");

        std::fs::write(&snap_path, "").unwrap();
        let err = FactoryWal::new(snap_path.clone(), 100).load().unwrap_err();
        assert!(matches!(err, WalLoadError::SnapshotParse { .. }), "空文件必须是 SnapshotParse，得到 {err:?}");

        std::fs::remove_file(&snap_path).unwrap();
        std::fs::create_dir(&snap_path).unwrap();
        let err = FactoryWal::new(snap_path, 100).load().unwrap_err();
        assert!(matches!(err, WalLoadError::SnapshotRead { .. }), "读不出必须是 SnapshotRead，得到 {err:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_rejects_unreadable_wal_but_tolerates_corrupt_lines() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-load-wal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let snap_path = dir.join("factory.state.json");

        let wal = FactoryWal::new(snap_path.clone(), 100);
        std::fs::create_dir(wal.wal_path()).unwrap();
        let err = FactoryWal::new(snap_path.clone(), 100).load().unwrap_err();
        assert!(matches!(err, WalLoadError::WalRead { .. }), "WAL 读不出必须是 WalRead，得到 {err:?}");
        std::fs::remove_dir(wal.wal_path()).unwrap();

        let mut state = FactoryStateSnapshot::default();
        let sp = Space {
            id: "dept-load".into(),
            name: "load".into(),
            parent_id: None,
            kind: SpaceKind::Department,
            quota: Quota::unspecified(),
            shared_assets: vec![],
            allowed_slots: vec![],
        };
        state.spaces.create(sp.clone()).unwrap();
        let mut wal = FactoryWal::new(snap_path.clone(), 100);
        wal.append(&state, &FactoryWalOp::SpaceCreate(sp)).unwrap();
        let mut f = OpenOptions::new().append(true).open(wal.wal_path()).unwrap();
        f.write_all(b"{\"SpaceCreate\":{\"id\":\"half").unwrap();
        drop(f);

        let recovered = FactoryWal::new(snap_path, 100).load().expect("单行损坏不拒绝启动");
        assert!(recovered.spaces.get("dept-load").is_some(), "损坏行之前的记录必须恢复");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_tolerates_a_tail_truncated_inside_a_multibyte_character() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-load-utf8-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("factory.state.json");
        let mut wal = FactoryWal::new(snap_path.clone(), 100);
        let mut state = FactoryStateSnapshot::default();

        let sp = Space {
            id: "dept-utf8".into(),
            name: "P1 部门".into(),
            parent_id: None,
            kind: SpaceKind::Department,
            quota: Quota::unspecified(),
            shared_assets: vec![],
            allowed_slots: vec![],
        };
        state.spaces.create(sp.clone()).unwrap();
        wal.append(&state, &FactoryWalOp::SpaceCreate(sp)).unwrap();

        // 模拟 kill -9：尾行在多字节字符中间被截断（"部" 的 UTF-8 是 E9 83 A8，只留前两个字节）
        let mut f = OpenOptions::new().append(true).open(wal.wal_path()).unwrap();
        f.write_all(b"{\"SpaceCreate\":{\"id\":\"dept-x\",\"name\":\"\xe9\x83").unwrap();
        drop(f);

        let recovered = FactoryWal::new(snap_path, 100)
            .load()
            .expect("多字节截断的尾行按单行损坏跳过，不得拒绝启动");
        assert!(recovered.spaces.get("dept-utf8").is_some(), "损坏行之前的记录必须恢复");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_skips_a_line_with_invalid_utf8_inside_a_string() {
        let dir = std::env::temp_dir().join(format!("rongos-fwal-load-badutf8-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let snap_path = dir.join("factory.state.json");
        let mut wal = FactoryWal::new(snap_path.clone(), 100);
        let mut state = FactoryStateSnapshot::default();

        let mk = |id: &str, name: &str| Space {
            id: id.into(),
            name: name.into(),
            parent_id: None,
            kind: SpaceKind::Department,
            quota: Quota::unspecified(),
            shared_assets: vec![],
            allowed_slots: vec![],
        };
        let good = mk("dept-good", "好");
        state.spaces.create(good.clone()).unwrap();
        wal.append(&state, &FactoryWalOp::SpaceCreate(good)).unwrap();

        // 第二行结构完整，但 name 里的 "部"（E9 83 A8）被改坏成 E9 83 FF：
        // 整行不再是合法 UTF-8，必须跳过，不能带替换字符重放。
        let mut line = serde_json::to_string(&FactoryWalOp::SpaceCreate(mk("dept-bad", "部门")))
            .unwrap()
            .into_bytes();
        let pos = line.windows(3).position(|w| w == [0xE9, 0x83, 0xA8]).expect("序列化结果里应有“部”的 UTF-8");
        line[pos + 2] = 0xFF;
        line.push(b'\n');
        let mut f = OpenOptions::new().append(true).open(wal.wal_path()).unwrap();
        f.write_all(&line).unwrap();
        drop(f);

        let recovered = FactoryWal::new(snap_path, 100).load().expect("单行损坏不拒绝启动");
        assert!(recovered.spaces.get("dept-good").is_some(), "损坏行之前的记录必须恢复");
        assert!(recovered.spaces.get("dept-bad").is_none(), "含非法 UTF-8 的行必须跳过");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
