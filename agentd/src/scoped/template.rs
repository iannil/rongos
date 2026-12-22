//! v1 单进程探针预检，不授予执行权。系统管理方独立发布审批与清单，
//! 客户端只能选择获批的 ID、运行时长和收窄额度。

use super::{
    identity::{self, Grant, ProcessIdentity},
    wire::{self, Limits},
};
use crate::auth::PeerCred;

pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;
pub const ENTRY_NAME: &str = "scoped-probe";
pub const ASSET_NAME: &str = "asset";

/// 管理方须确认 Worker 身份独占且无特权，禁止从待验清单或请求推导审批。
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Approval {
    pub principal: String,
    pub scope: String,
    pub epoch: u64,
    pub template_id: String,
    pub workspace_id: String,
    pub manifest_sha256: String,
    pub worker_uid: u32,
    pub worker_gid: u32,
}

/// 来自同次系统认证和当前授权快照。now_ms 为可信 Unix 毫秒，boot_ms 和
/// 原授权单调期限使用同一启动时基，调用方负责验证时基与高水位连续性。
pub struct Context<'a> {
    pub grant: &'a Grant,
    pub peer: &'a ProcessIdentity,
    pub cred: PeerCred,
    pub revoked_through: u64,
    pub now_ms: u64,
    pub boot_ms: u64,
    pub grant_boot_deadline_ms: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Denied,
    InvalidRequest,
    InvalidManifest,
    Overflow,
}

/// 仅由 preflight 构造。下游接收 &Plan，不能凭裸 PlanData 放行。
pub struct Plan(PlanData);

impl std::ops::Deref for Plan {
    type Target = PlanData;
    fn deref(&self) -> &PlanData {
        &self.0
    }
}

pub struct PlanData {
    pub approval: Approval,
    pub entry_sha256: String,
    pub asset_sha256: Option<String>,
    pub request_id: String,
    pub limits: wire::Limits,
    pub run_ms: u64,
    pub now_ms: u64,
    pub boot_ms: u64,
    pub wall_deadline_ms: u64,
    pub boot_deadline_ms: u64,
    pub grant_expires_ms: u64,
    pub grant_boot_deadline_ms: u64,
}

mod manifest {
    use super::*;
    use serde::de::{value::MapAccessDeserializer, MapAccess, Visitor};
    use serde::{Deserialize, Deserializer, Serialize};
    use std::fmt;

    wire::object_only! {
        #[serde(deny_unknown_fields)]
        pub struct File {
            name: String,
            pub sha256: String,
        }
    }

    impl File {
        fn valid(&self, name: &str) -> bool {
            self.name == name
                && self.sha256.len() == 64
                && self
                    .sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }
    }

    // 省略表示无资产，显式 null 不属于 v1。
    fn present_asset<'de, D: Deserializer<'de>>(d: D) -> Result<Option<File>, D::Error> {
        File::deserialize(d).map(Some)
    }

    wire::object_only! {
        #[serde(deny_unknown_fields)]
        pub struct Probe {
            version: u8,
            kind: String,
            template_id: String,
            workspace_id: String,
            pub entry: File,
            pub limits: Limits,
            #[serde(default, deserialize_with = "present_asset")]
            pub asset: Option<File>,
        }
    }

    pub fn parse(raw: &[u8], a: &Approval) -> Result<Probe, Error> {
        if raw.len() > MAX_MANIFEST_BYTES {
            return Err(Error::InvalidManifest);
        }
        if abi::sha256::sha256_hex(raw) != a.manifest_sha256 {
            return Err(Error::Denied);
        }
        let m: Probe = serde_json::from_slice(raw).map_err(|_| Error::InvalidManifest)?;
        if m.version != 1
            || m.kind != "probe"
            || m.template_id != a.template_id
            || m.workspace_id != a.workspace_id
            || !m.entry.valid(ENTRY_NAME)
            || m.asset.as_ref().is_some_and(|f| !f.valid(ASSET_NAME))
            || !m.limits.valid()
            || m.limits.pids_max != 1
        {
            return Err(Error::InvalidManifest);
        }
        Ok(m)
    }
}

/// raw 必须是受信根下固定清单 fd 的完整原始字节。后续仅从固定目录解析
/// ENTRY_NAME 和可选 ASSET_NAME，校验只读性和内容后沿用同一对象。
/// 放行前须串行复核当前授权、撤销、双时钟期限、对端存活、审批及实际隔离。
pub fn preflight(
    ctx: &Context<'_>,
    a: &Approval,
    request: &wire::Request,
    raw: &[u8],
) -> Result<Plan, Error> {
    let wire::Request::Spawn {
        version: 1,
        request_id,
        template_id,
        workspace_id,
        run_ms,
        limits,
    } = request
    else {
        return Err(Error::InvalidRequest);
    };
    if !wire::valid_id(request_id) || !wire::valid_id(template_id) || !wire::valid_id(workspace_id)
    {
        return Err(Error::InvalidRequest);
    }
    let g = ctx.grant;
    let cred = ctx.cred;
    if cred.pid != ctx.peer.pid
        || ctx.boot_ms >= ctx.grant_boot_deadline_ms
        || !identity::authorize(g, ctx.peer, cred.uid, ctx.now_ms, ctx.revoked_through)
        || !g.allows("spawn", Some(template_id))
        || a.principal != g.principal
        || a.epoch != g.epoch
        || a.scope != g.scope
        || *template_id != a.template_id
        || *workspace_id != a.workspace_id
        || [0, u32::MAX, cred.uid].contains(&a.worker_uid)
        || [0, u32::MAX, cred.gid].contains(&a.worker_gid)
    {
        return Err(Error::Denied);
    }
    let m = manifest::parse(raw, a)?;
    let cap = Limits {
        cpu_ms: m.limits.cpu_ms.min(g.limits.cpu_ms),
        mem_bytes: m.limits.mem_bytes.min(g.limits.mem_bytes),
        pids_max: m.limits.pids_max.min(g.limits.pids_max),
        wall_ms: m.limits.wall_ms.min(g.limits.wall_ms),
    };
    let limits = limits.as_ref().unwrap_or(&cap);
    if !bounded(limits, &cap) || !(1..=limits.wall_ms).contains(run_ms) {
        return Err(Error::InvalidRequest);
    }
    let deadline = |ms: u64| ms.checked_add(limits.wall_ms).ok_or(Error::Overflow);
    Ok(Plan(PlanData {
        approval: a.clone(),
        entry_sha256: m.entry.sha256,
        asset_sha256: m.asset.map(|f| f.sha256),
        request_id: request_id.clone(),
        limits: limits.clone(),
        run_ms: *run_ms,
        now_ms: ctx.now_ms,
        boot_ms: ctx.boot_ms,
        wall_deadline_ms: deadline(ctx.now_ms)?,
        boot_deadline_ms: deadline(ctx.boot_ms)?,
        grant_expires_ms: g.expires_ms,
        grant_boot_deadline_ms: ctx.grant_boot_deadline_ms,
    }))
}

pub fn bounded(q: &wire::Limits, c: &wire::Limits) -> bool {
    (1..=c.cpu_ms).contains(&q.cpu_ms)
        && (1..=c.mem_bytes).contains(&q.mem_bytes)
        && (1..=c.pids_max).contains(&q.pids_max)
        && (1..=c.wall_ms).contains(&q.wall_ms)
}

#[cfg(target_os = "linux")]
pub mod files;
#[cfg(any(target_os = "linux", test))]
pub mod resources;

#[cfg(test)]
mod tests;
