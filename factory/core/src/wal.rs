//! 生产级崩溃可恢复存储（P1）：
//! 纯 Rust append-only JSONL WAL（O_APPEND + sync_data）+ 原子快照（tmp + sync_all + rename），
//! 容忍崩溃截断尾行，与 `gateway/src/ledger.rs` 保持一致的零外部 C 依赖高可靠纪律。

use crate::assets::{AssetCatalog, AssetRecord};
use crate::space::{Space, SpaceStore};
use crate::tickets::{Ticket, TicketStore};
use crate::workflow::{ArtifactRef, StageEvent, WorkItem, WorkItemStatus, WorkflowStore};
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
    AssetRegister(AssetRecord),
    AssetPromote { id: String },
    TicketOpen(Ticket),
    TicketTriage { id: String, ops_owner: String },
    TicketEscalate { id: String, workflow_id: String },
    TicketResolve { id: String, resolution: String },
    TicketClose { id: String },
}

impl FactoryStateSnapshot {
    pub fn apply(&mut self, op: &FactoryWalOp) {
        match op {
            FactoryWalOp::SpaceCreate(s) => {
                let _ = self.spaces.create(s.clone());
            }
            FactoryWalOp::SpaceArchive { space_id } => {
                self.spaces.spaces.remove(space_id);
            }
            FactoryWalOp::WorkflowCreate(w) => {
                let _ = self.workflows.create(w.clone());
            }
            FactoryWalOp::WorkflowUpdateStatus { id, stage, status, event } => {
                if let Some(w) = self.workflows.get_mut(id) {
                    w.current_stage = *stage;
                    w.status = status.clone();
                    w.history.push(event.clone());
                }
            }
            FactoryWalOp::WorkflowRecordArtifact { id, stage, artifact } => {
                let _ = self.workflows.record_artifact(id, *stage, artifact.clone());
            }
            FactoryWalOp::AssetRegister(a) => {
                let _ = self.assets.register(a.clone());
            }
            FactoryWalOp::AssetPromote { id } => {
                let _ = self.assets.promote(id);
            }
            FactoryWalOp::TicketOpen(t) => {
                let _ = self.tickets.open(t.clone());
            }
            FactoryWalOp::TicketTriage { id, ops_owner } => {
                let _ = self.tickets.triage(id, ops_owner.clone());
            }
            FactoryWalOp::TicketEscalate { id, workflow_id } => {
                let _ = self.tickets.escalate(id, workflow_id.clone());
            }
            FactoryWalOp::TicketResolve { id, resolution } => {
                let _ = self.tickets.resolve(id, resolution.clone());
            }
            FactoryWalOp::TicketClose { id } => {
                let _ = self.tickets.close(id);
            }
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

    pub fn load(&self) -> FactoryStateSnapshot {
        let mut snap = std::fs::read_to_string(&self.snapshot_path)
            .ok()
            .and_then(|s| serde_json::from_str::<FactoryStateSnapshot>(&s).ok())
            .unwrap_or_default();
        if let Ok(text) = std::fs::read_to_string(&self.wal_path) {
            for (idx, line) in text.lines().enumerate() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                match serde_json::from_str::<FactoryWalOp>(trimmed) {
                    Ok(op) => snap.apply(&op),
                    Err(e) => {
                        eprintln!("factoryd: WAL 第 {} 行损坏或截断({e}), 跳过", idx + 1);
                    }
                }
            }
        }
        snap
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
    use abi::Quota;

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

        let recovered = FactoryWal::new(snap_path, 100).load();
        assert!(recovered.spaces.get("dept-p1").is_some(), "已提交 WAL 必须完整恢复");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
