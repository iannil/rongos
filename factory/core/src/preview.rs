//! 10.3 沙箱预览与发布：受管 Agent 沙箱试跑、故障定位到节点与规则、按预览通过的记录闸门发布、
//! 撤回后的受影响通知（分册 10 产品接入第三步）。
//!
//! 领域：
//! - **沙箱预览**：预览只经 `RuntimeClient`（agentd 沙箱）执行——本模块与 daemon 都不在宿主上
//!   直接跑构件脚本；交给 `spawn` 的 `AgentSpec` 用 `preview_quota` 封顶（每个字段都非零且
//!   ≤ 硬顶，预览永不「不限」），不带 Tool Proxy 槽位（非生产凭据）、只投影本次预览的只读根、不继承父配额。
//! - **故障定位**：run.sh 逐节点打 `node_start=<构件 ID> version=<版本>` 标记，`localize` 按固定
//!   顺序把失败归到具体节点与规则（退出码 / 信号 / OOM / 配额 / 超时 / 标记乱序 / 节点未运行 /
//!   缺健康标记 / 资源未回收），节点取「按蓝图顺序最后一个已开始节点」，无则应用级；标记必须
//!   严格按蓝图顺序出现（乱序 / 重复 / 未知一律 `marker-order`，转录不可信），健康标记只认
//!   整行逐字相等且出现在全部已开始节点标记之后。
//! - **发布闸门**：`check_release` 纯校验——预览必须健康、审批人不得与预览人为同一主体（职责
//!   分离）、蓝图验证戳与两个摘要仍与预览一致、
//!   重新按锁物化成功（撤回 / 授权过期等市场标签原样传播）、物化出的构件序列与预览一致。
//! - **撤回通知**：撤回版本时为每条使用记录派生一条 `RevocationNotice`（与撤回同一条 WAL 事务
//!   落账），消费方空间可查；不投递 07 事件 outbox（语义不匹配，见交付说明）。
//!
//! **资源回收的边界**：本机绑定执行要求 wait 回执、agentd 删除 cgroup 和临时根清理均成功。
//! 离线运行时没有真实挂载和 cgroup，只能验证 Agent 级回收。
//!
//! **回执与日志分流**：预览入口只允许受信节点调度器向 stdout 写控制行。构件的 stdout/stderr
//! 进入单独管道，最多保留一行有界、转义、标注截断的业务输出。回执最多 64 节点和一条健康行，
//! 低于 agentd 读取窗口；独立回执另存 WAL，勿从兼容展示的 log_tail 反推节点状态。
//!
//! 边界：不做异步预览（预览运行期间服务锁被占用）、不做预览目录垃圾回收、不改 10.1 / 10.2 语义。

use crate::assets::AssetCatalog;
use crate::blueprint::BlueprintStore;
use crate::ids::{is_safe_id, is_safe_version};
use crate::market::{
    MarketStore, UsageRecord, MAX_MARKET_DIGEST_BYTES, MAX_MARKET_ID_BYTES,
    MAX_MARKET_SCOPE_BYTES, MAX_MARKET_TEXT_BYTES, MAX_MARKET_VERSION_BYTES,
};
use crate::runtime::{wait_error_is_transient, RuntimeClient};
use crate::space::cap_quota;
use abi::{AgentSpec, AgentState, ExitReason, ExitStatus, Aid, Quota};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// 归档标签（本册）：正常路径的审计 reason 以它开头。
pub const AUDIT_LABEL_PREVIEW: &str = "preview";
/// 拒绝标签：预览未通过健康检查，不得提交发布。
pub const AUDIT_LABEL_PREVIEW_UNHEALTHY: &str = "preview-unhealthy";
/// 拒绝标签：蓝图已变更（验证戳 / 摘要 / 构件序列与预览不一致），须重新预览。
pub const AUDIT_LABEL_PREVIEW_STALE: &str = "preview-stale";
/// 拒绝标签：发布审批人与预览人为同一主体（职责分离），发布须经独立岗位审批。
pub const AUDIT_LABEL_PREVIEW_SELF_APPROVAL: &str = "preview-self-approval";

/// 预览硬顶（全部字段非零）：预览永不「不限」，且永远不超过这里的每一项。
pub const PREVIEW_HARD_CAP: Quota = Quota {
    cpu_ms: 1_000,
    mem_bytes: 256 * 1024 * 1024,
    wall_ms: 60_000,
    tokens: 20_000,
    pids_max: 32,
    disk_bytes: 64 * 1024 * 1024,
};

/// 超时杀树后继续等 Agent 退出（进僵尸态）的宽限。
pub const PREVIEW_REAP_GRACE_MS: u64 = 5_000;
/// 轮询 `info` 的间隔。
pub const PREVIEW_POLL_INTERVAL_MS: u64 = 20;
/// 取日志的尾部行数上限。
pub const PREVIEW_LOG_TAIL_LINES: usize = 4096;
/// 记录里保留的日志尾部字节上限（按字符边界截断）。
pub const PREVIEW_LOG_TAIL_BYTES: usize = 4096;

/// 故障规则（审计与记录里逐字使用 `as_label()`）。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum PreviewRule {
    /// 沙箱拉起失败。
    SpawnFailed,
    /// 超出墙钟预算。
    Timeout,
    /// 内存超限被终止。
    OomKilled,
    /// 配额耗尽。
    QuotaExceeded,
    /// 被信号终止。
    Signaled,
    /// 退出码非零。
    ExitNonzero,
    /// 拿不到退出状态。
    ExitUnknown,
    /// 节点没有开始标记。
    NodeNotRun,
    /// 节点标记乱序、重复或未知（转录不可信）
    MarkerOrder,
    /// 缺应用健康标记。
    HealthMarkerMissing,
    /// 资源未回收。
    ReclaimFailed,
}

impl PreviewRule {
    pub fn as_label(self) -> &'static str {
        match self {
            PreviewRule::SpawnFailed => "spawn-failed",
            PreviewRule::Timeout => "timeout",
            PreviewRule::OomKilled => "oom-killed",
            PreviewRule::QuotaExceeded => "quota-exceeded",
            PreviewRule::Signaled => "signaled",
            PreviewRule::ExitNonzero => "exit-nonzero",
            PreviewRule::ExitUnknown => "exit-unknown",
            PreviewRule::NodeNotRun => "node-not-run",
            PreviewRule::MarkerOrder => "marker-order",
            PreviewRule::HealthMarkerMissing => "health-marker-missing",
            PreviewRule::ReclaimFailed => "reclaim-failed",
        }
    }
}

/// 预览里一个节点的证据（与蓝图物化节点一一对应）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PreviewNodeEvidence {
    pub node_id: String,
    pub component_id: String,
    pub version: String,
    pub artifact_digest: String,
    /// 类型同 `MaterializedNode::grant_id`：属主空间自用为空
    #[serde(default)]
    pub grant_id: Option<String>,
    /// 日志里是否有该节点的开始标记
    pub started: bool,
}

/// 一条故障定位：节点 ID 为空 = 应用级。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PreviewFault {
    pub node_id: String,
    pub component_id: String,
    pub version: String,
    pub rule: PreviewRule,
    pub detail: String,
}

/// 真正交给 `spawn` 的隔离与标签（取自 `AgentSpec`，不是请求）。
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct PreviewIsolation {
    pub inherit: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub receipts: Vec<String>,
    #[serde(default)]
    pub business_truncated: bool,
    pub ro_mounts: usize,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

/// 预览记录（append-only；历史重建证据）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PreviewRecord {
    pub preview_id: String,
    pub organization: String,
    pub space_id: String,
    pub blueprint_id: String,
    pub rev: u64,
    pub normalized_digest: String,
    pub lock_digest: String,
    /// 蓝图节点 ID 的执行顺序（与 `nodes` 一一对应）
    pub order: Vec<String>,
    #[serde(default)]
    pub nodes: Vec<PreviewNodeEvidence>,
    pub run_script_digest: String,
    /// 预览产物目录（`<空间>/preview/<预览 ID>/<应用>`，不在生产 `dist`）
    pub output_dir: String,
    pub quota: Quota,
    #[serde(default)]
    pub isolation: PreviewIsolation,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub exit_reason: String,
    pub timed_out: bool,
    pub healthy: bool,
    #[serde(default)]
    pub fault: Option<PreviewFault>,
    pub reclaimed: bool,
    pub log_digest: String,
    #[serde(default)]
    pub log_tail: String,
    #[serde(default)]
    pub log_error: Option<String>,
    #[serde(default)]
    pub usage_ids: Vec<String>,
    pub by: String,
    pub at_ms: u64,
}

/// 发布记录里的一个构件（构件 ID + 版本 + 摘要）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PreviewReleaseComponent {
    pub component_id: String,
    pub version: String,
    pub artifact_digest: String,
}

/// 预览通过后的发布记录（提交人 = 预览人，审批人 = 独立审批的认证调用方）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PreviewReleaseRecord {
    pub release_id: String,
    pub organization: String,
    pub space_id: String,
    pub blueprint_id: String,
    pub preview_id: String,
    pub rev: u64,
    pub normalized_digest: String,
    pub lock_digest: String,
    #[serde(default)]
    pub components: Vec<PreviewReleaseComponent>,
    pub run_script_digest: String,
    pub log_digest: String,
    pub previewed_by: String,
    pub approved_by: String,
    pub at_ms: u64,
}

/// 撤回通知：撤回版本时为每条使用记录派生一条（与撤回同一条 WAL 事务落账）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RevocationNotice {
    pub notice_id: String,
    pub organization: String,
    pub consumer_space_id: String,
    pub consumer_project_id: String,
    #[serde(default)]
    pub blueprint_id: String,
    #[serde(default)]
    pub release_id: String,
    pub usage_id: String,
    pub component_id: String,
    pub version: String,
    pub artifact_digest: String,
    pub reason: String,
    pub revoked_by: String,
    pub at_ms: u64,
}

/// 一次沙箱执行的原始结果（`localize` 的输入）。
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct PreviewExecution {
    pub aid: Aid,
    /// Only an explicit no-start reply releases the durable spawn reservation.
    #[serde(default)]
    pub spawn_rejected: bool,
    pub spawn_error: Option<String>,
    pub exit: Option<ExitStatus>,
    /// 拉起后等待阶段的终局异常文本（`info` 非暂时性错误 / `kill_tree` 失败 / `wait` 失败）
    pub wait_error: Option<String>,
    pub log: String,
    pub log_error: Option<String>,
    pub timed_out: bool,
    pub killed: bool,
    pub reclaimed: bool,
}

/// 定位用的节点引用。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PreviewNodeRef {
    pub node_id: String,
    pub component_id: String,
    pub version: String,
}

/// 定位结论。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PreviewVerdict {
    pub started: Vec<bool>,
    pub healthy: bool,
    pub fault: Option<PreviewFault>,
}

/// 预览 WAL 内层枚举：镜像 store 写方法；重放与写路径共用 `PreviewStore::apply_op`。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum PreviewWalOp {
    RecordPreview(PreviewRecord),
    RecordRelease(PreviewReleaseRecord),
}

/// 预览 / 发布 / 通知台账。
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct PreviewStore {
    #[serde(default)]
    pub previews: BTreeMap<String, PreviewRecord>,
    #[serde(default)]
    pub releases: BTreeMap<String, PreviewReleaseRecord>,
    #[serde(default)]
    pub notices: BTreeMap<String, RevocationNotice>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// 记录里保留的日志尾部：超过上限时按字符边界从尾部截取。
fn log_tail(text: &str) -> &str {
    if text.len() <= PREVIEW_LOG_TAIL_BYTES {
        return text;
    }
    let mut start = text.len() - PREVIEW_LOG_TAIL_BYTES;
    while !text.is_char_boundary(start) {
        start += 1;
    }
    &text[start..]
}

/// 预览配额 = 空间有效配额与硬顶逐字段取非零最小值（预览永不「不限」）。
pub fn preview_quota(space_quota: &Quota) -> Quota {
    cap_quota(space_quota, &PREVIEW_HARD_CAP)
}

fn check_id(what: &str, value: &str, max: usize) -> Result<(), String> {
    if !is_safe_id(value, max) {
        return Err(format!("{what}非法（须为小写字母数字与 . _ -，≤{max} 字节）: {value:?}"));
    }
    Ok(())
}

fn check_text(what: &str, value: &str, max: usize) -> Result<(), String> {
    if value.trim().is_empty() {
        return Err(format!("{what}不能为空"));
    }
    if value.len() > max {
        return Err(format!("{what}超过 {max} 字节上限"));
    }
    Ok(())
}

fn check_digest(what: &str, value: &str) -> Result<(), String> {
    check_text(what, value, MAX_MARKET_DIGEST_BYTES)
}

impl PreviewRecord {
    /// 记录自身结构校验（落账与 WAL 重放共用；不含任何闸门判定——重放不得因事后撤回而失败）。
    pub fn validate(&self) -> Result<(), String> {
        let who = format!("预览记录 {}", self.preview_id);
        check_id("预览 ID", &self.preview_id, MAX_MARKET_SCOPE_BYTES)?;
        check_id("预览所属组织", &self.organization, MAX_MARKET_SCOPE_BYTES)?;
        check_id("预览所属空间", &self.space_id, MAX_MARKET_SCOPE_BYTES)?;
        check_id("预览的蓝图 ID", &self.blueprint_id, MAX_MARKET_SCOPE_BYTES)?;
        check_digest("预览的规范化摘要", &self.normalized_digest)?;
        check_digest("预览的锁摘要", &self.lock_digest)?;
        check_digest("预览的入口脚本摘要", &self.run_script_digest)?;
        check_digest("预览的日志摘要", &self.log_digest)?;
        check_text("预览产物目录", &self.output_dir, MAX_MARKET_TEXT_BYTES)?;
        check_text("预览人", &self.by, MAX_MARKET_TEXT_BYTES)?;
        if self.order.len() != self.nodes.len() {
            return Err(format!(
                "{who}: 节点顺序 {} 项与节点证据 {} 项不一致",
                self.order.len(),
                self.nodes.len()
            ));
        }
        for (node_id, node) in self.order.iter().zip(&self.nodes) {
            check_id("预览节点 ID", node_id, MAX_MARKET_SCOPE_BYTES)?;
            if *node_id != node.node_id {
                return Err(format!("{who}: 节点顺序 {node_id} 与节点证据 {} 不一致", node.node_id));
            }
            check_id("预览节点的构件 ID", &node.component_id, MAX_MARKET_ID_BYTES)?;
            if !is_safe_version(&node.version, MAX_MARKET_VERSION_BYTES) {
                return Err(format!("{who}: 预览节点的构件版本非法: {:?}", node.version));
            }
            check_digest("预览节点的制品摘要", &node.artifact_digest)?;
            if let Some(grant_id) = &node.grant_id {
                check_id("预览节点的授权 ID", grant_id, MAX_MARKET_SCOPE_BYTES)?;
            }
        }
        for usage_id in &self.usage_ids {
            check_id("预览的使用记录 ID", usage_id, MAX_MARKET_SCOPE_BYTES)?;
        }
        Ok(())
    }
}

impl PreviewReleaseRecord {
    /// 记录自身结构校验（落账与 WAL 重放共用）。
    pub fn validate(&self) -> Result<(), String> {
        let who = format!("发布记录 {}", self.release_id);
        check_id("发布 ID", &self.release_id, MAX_MARKET_SCOPE_BYTES)?;
        check_id("发布所属组织", &self.organization, MAX_MARKET_SCOPE_BYTES)?;
        check_id("发布所属空间", &self.space_id, MAX_MARKET_SCOPE_BYTES)?;
        check_id("发布的蓝图 ID", &self.blueprint_id, MAX_MARKET_SCOPE_BYTES)?;
        check_id("发布引用的预览 ID", &self.preview_id, MAX_MARKET_SCOPE_BYTES)?;
        check_digest("发布的规范化摘要", &self.normalized_digest)?;
        check_digest("发布的锁摘要", &self.lock_digest)?;
        check_digest("发布的入口脚本摘要", &self.run_script_digest)?;
        check_digest("发布的日志摘要", &self.log_digest)?;
        check_text("预览人", &self.previewed_by, MAX_MARKET_TEXT_BYTES)?;
        check_text("审批人", &self.approved_by, MAX_MARKET_TEXT_BYTES)?;
        if self.components.is_empty() {
            return Err(format!("{who}: 发布记录没有任何构件"));
        }
        for component in &self.components {
            check_id("发布构件 ID", &component.component_id, MAX_MARKET_ID_BYTES)?;
            if !is_safe_version(&component.version, MAX_MARKET_VERSION_BYTES) {
                return Err(format!("{who}: 发布构件版本非法: {:?}", component.version));
            }
            check_digest("发布构件的制品摘要", &component.artifact_digest)?;
        }
        Ok(())
    }
}

impl RevocationNotice {
    /// 由一条使用记录派生撤回通知：`notice_id` = `rnotice-` + SHA-256(使用 ID \0 构件 ID \0
    /// 版本 \0 时刻) 的前 32 位小写 hex；字段按 `UsageRecord::validate` 同口径校验。
    pub fn from_usage(
        usage: &UsageRecord,
        organization: &str,
        reason: &str,
        revoked_by: &str,
        at_ms: u64,
    ) -> Result<Self, String> {
        let mut hasher = Sha256::new();
        for field in [&usage.usage_id, &usage.component_id, &usage.version] {
            hasher.update(field.as_bytes());
            hasher.update([0u8]);
        }
        hasher.update(at_ms.to_string().as_bytes());
        let hex: String = hasher.finalize().iter().map(|b| format!("{b:02x}")).collect();
        let notice = RevocationNotice {
            notice_id: format!("rnotice-{}", &hex[..32]),
            organization: organization.into(),
            consumer_space_id: usage.consumer_space_id.clone(),
            consumer_project_id: usage.consumer_project_id.clone(),
            blueprint_id: usage.blueprint_id.clone(),
            release_id: usage.release_id.clone(),
            usage_id: usage.usage_id.clone(),
            component_id: usage.component_id.clone(),
            version: usage.version.clone(),
            artifact_digest: usage.artifact_digest.clone(),
            reason: reason.into(),
            revoked_by: revoked_by.into(),
            at_ms,
        };
        notice.validate()?;
        Ok(notice)
    }

    /// 通知自身结构校验（落账与 WAL 重放共用）。
    pub fn validate(&self) -> Result<(), String> {
        let who = format!("撤回通知 {}", self.notice_id);
        check_id("撤回通知 ID", &self.notice_id, MAX_MARKET_SCOPE_BYTES)?;
        check_id("撤回通知所属组织", &self.organization, MAX_MARKET_SCOPE_BYTES)?;
        check_id("撤回通知消费方空间", &self.consumer_space_id, MAX_MARKET_SCOPE_BYTES)?;
        check_id("撤回通知消费方项目", &self.consumer_project_id, MAX_MARKET_SCOPE_BYTES)?;
        if !self.blueprint_id.is_empty() {
            check_id("撤回通知消费方蓝图 ID", &self.blueprint_id, MAX_MARKET_SCOPE_BYTES)?;
        }
        if !self.release_id.is_empty() {
            check_id("撤回通知消费方发布 ID", &self.release_id, MAX_MARKET_SCOPE_BYTES)?;
        }
        check_id("撤回通知的使用记录 ID", &self.usage_id, MAX_MARKET_SCOPE_BYTES)?;
        check_id("撤回通知的构件 ID", &self.component_id, MAX_MARKET_ID_BYTES)?;
        if !is_safe_version(&self.version, MAX_MARKET_VERSION_BYTES) {
            return Err(format!("{who}: 构件版本非法: {:?}", self.version));
        }
        check_digest("撤回通知的制品摘要", &self.artifact_digest)?;
        check_text("撤回原因", &self.reason, MAX_MARKET_TEXT_BYTES)?;
        check_text("撤回人", &self.revoked_by, MAX_MARKET_TEXT_BYTES)
    }
}

impl PreviewStore {
    /// 预览记录落账：同 ID 同内容幂等（重放），同 ID 异内容拒绝。
    pub fn record_preview(&mut self, record: PreviewRecord) -> Result<(), String> {
        record.validate()?;
        match self.previews.get(&record.preview_id) {
            Some(existing) if *existing == record => Ok(()),
            Some(_) => Err(format!(
                "预览 ID 已存在且内容不同，拒绝覆盖: {}",
                record.preview_id
            )),
            None => {
                self.previews.insert(record.preview_id.clone(), record);
                Ok(())
            }
        }
    }

    /// 发布记录落账：同 ID 同内容幂等（重放），同 ID 异内容拒绝。
    pub fn record_release(&mut self, record: PreviewReleaseRecord) -> Result<(), String> {
        record.validate()?;
        match self.releases.get(&record.release_id) {
            Some(existing) if *existing == record => Ok(()),
            Some(_) => Err(format!(
                "发布 ID 已存在且内容不同，拒绝覆盖: {}",
                record.release_id
            )),
            None => {
                self.releases.insert(record.release_id.clone(), record);
                Ok(())
            }
        }
    }

    pub fn preview(&self, preview_id: &str) -> Option<&PreviewRecord> {
        self.previews.get(preview_id)
    }

    pub fn previews_of(&self, blueprint_id: &str) -> Vec<&PreviewRecord> {
        self.previews
            .values()
            .filter(|record| record.blueprint_id == blueprint_id)
            .collect()
    }

    pub fn releases_of(&self, blueprint_id: &str) -> Vec<&PreviewReleaseRecord> {
        self.releases
            .values()
            .filter(|record| record.blueprint_id == blueprint_id)
            .collect()
    }

    pub fn preview_release(&self, release_id: &str) -> Option<&PreviewReleaseRecord> {
        self.releases.get(release_id)
    }

    /// 消费方空间可见的撤回通知（按组织 + 消费方空间过滤）。
    pub fn notices_of_space(&self, organization: &str, space_id: &str) -> Vec<&RevocationNotice> {
        self.notices
            .values()
            .filter(|notice| notice.organization == organization && notice.consumer_space_id == space_id)
            .collect()
    }

    /// 通知落账：逐条结构校验，按通知 ID 幂等（已存在跳过）。
    pub fn append_notices(&mut self, notices: Vec<RevocationNotice>) -> Result<(), String> {
        for notice in notices {
            notice.validate()?;
            if self.notices.contains_key(&notice.notice_id) {
                continue;
            }
            self.notices.insert(notice.notice_id.clone(), notice);
        }
        Ok(())
    }

    /// 发布闸门（**纯校验、不写**）：预览存在且健康、审批人与预览人不是同一主体（职责分离）、
    /// 蓝图与预览的组织 / 空间一致、验证报告通过且
    /// 两个摘要与预览一致、重新按锁物化成功（撤回 / 授权过期等市场标签原样传播）、物化出的
    /// （构件, 版本, 摘要）序列与预览一致。
    pub fn check_release(
        &self,
        blueprints: &BlueprintStore,
        assets: &AssetCatalog,
        market: &MarketStore,
        preview_id: &str,
        release_id: &str,
        by: &str,
        at_ms: u64,
    ) -> Result<PreviewReleaseRecord, String> {
        let Some(preview) = self.previews.get(preview_id) else {
            return Err(format!("预览记录不存在: {preview_id}"));
        };
        if !is_safe_id(release_id, MAX_MARKET_SCOPE_BYTES) {
            return Err(format!(
                "发布 ID 非法（须为小写字母数字与 . _ -，≤{MAX_MARKET_SCOPE_BYTES} 字节）: {release_id:?}"
            ));
        }
        if self.releases.contains_key(release_id) {
            return Err(format!("发布 ID 已存在，拒绝重复发布: {release_id}"));
        }
        if preview.by == by {
            return Err(format!(
                "{AUDIT_LABEL_PREVIEW_SELF_APPROVAL}: 发布审批人 {by} 与预览人 {} 为同一主体，不得自审自批——发布须经独立岗位审批",
                preview.by
            ));
        }
        if !preview.healthy {
            let fault = match &preview.fault {
                Some(fault) => format!(
                    "规则 {}，节点 {}，构件 {}@{}",
                    fault.rule.as_label(),
                    if fault.node_id.is_empty() { "（应用级）" } else { &fault.node_id },
                    fault.component_id,
                    fault.version
                ),
                None => "无故障记录".to_string(),
            };
            return Err(format!(
                "{AUDIT_LABEL_PREVIEW_UNHEALTHY}: 预览 {preview_id} 未通过健康检查（{fault}），不得提交发布——须修好后重新预览"
            ));
        }
        let Some(blueprint) = blueprints.blueprints.get(&preview.blueprint_id) else {
            return Err(format!("蓝图不存在: {}", preview.blueprint_id));
        };
        if blueprint.organization != preview.organization || blueprint.space_id != preview.space_id {
            return Err(format!(
                "蓝图 {} 的组织 / 空间（{} / {}）与预览 {preview_id} 的组织 / 空间（{} / {}）不一致",
                preview.blueprint_id,
                blueprint.organization,
                blueprint.space_id,
                preview.organization,
                preview.space_id
            ));
        }
        let report = blueprints.validation_report(&preview.blueprint_id)?;
        if !report.ok {
            return Err(format!(
                "{AUDIT_LABEL_PREVIEW_STALE}: 蓝图 {} 的当前草稿未通过拓扑验证（{}），与预览 {preview_id} 时不一致——须重新预览",
                preview.blueprint_id,
                report.label()
            ));
        }
        if report.normalized_digest != preview.normalized_digest
            || report.lock_digest != preview.lock_digest
        {
            return Err(format!(
                "{AUDIT_LABEL_PREVIEW_STALE}: 蓝图 {} 已变更（预览时 {} / {}，当前 {} / {}）——须重新预览",
                preview.blueprint_id,
                preview.normalized_digest,
                preview.lock_digest,
                report.normalized_digest,
                report.lock_digest
            ));
        }
        // 市场闸门（撤回 / 授权过期 / 锁陈旧等）原样传播，不改写标签
        let record = blueprints.materialize(&preview.blueprint_id, assets, market, by, at_ms)?;
        let materialized: Vec<(String, String, String)> = record
            .nodes
            .iter()
            .map(|node| {
                (
                    node.component_id.clone(),
                    node.version.clone(),
                    node.artifact_digest.clone(),
                )
            })
            .collect();
        let previewed: Vec<(String, String, String)> = preview
            .nodes
            .iter()
            .map(|node| {
                (
                    node.component_id.clone(),
                    node.version.clone(),
                    node.artifact_digest.clone(),
                )
            })
            .collect();
        if materialized != previewed {
            return Err(format!(
                "{AUDIT_LABEL_PREVIEW_STALE}: 蓝图 {} 重新物化出的构件序列与预览 {preview_id} 不一致（预览 {:?}，当前 {:?}）——须重新预览",
                preview.blueprint_id, previewed, materialized
            ));
        }
        Ok(PreviewReleaseRecord {
            release_id: release_id.into(),
            organization: preview.organization.clone(),
            space_id: preview.space_id.clone(),
            blueprint_id: preview.blueprint_id.clone(),
            preview_id: preview_id.into(),
            rev: record.rev,
            normalized_digest: record.normalized_digest,
            lock_digest: record.lock_digest,
            components: record
                .nodes
                .iter()
                .map(|node| PreviewReleaseComponent {
                    component_id: node.component_id.clone(),
                    version: node.version.clone(),
                    artifact_digest: node.artifact_digest.clone(),
                })
                .collect(),
            run_script_digest: preview.run_script_digest.clone(),
            log_digest: preview.log_digest.clone(),
            previewed_by: preview.by.clone(),
            approved_by: by.into(),
            at_ms,
        })
    }

    /// WAL 内层枚举的统一入口（重放与写路径同一实现）。
    pub fn apply_op(&mut self, op: &PreviewWalOp) -> Result<(), String> {
        match op {
            PreviewWalOp::RecordPreview(record) => self.record_preview(record.clone()),
            PreviewWalOp::RecordRelease(record) => self.record_release(record.clone()),
        }
    }
}

/// 在受管运行时（agentd 沙箱）里跑一次预览 Agent，并把退出状态、日志与回收判定收齐。
///
/// 顺序即语义：**先取日志、再 `wait`**——真运行时里 `wait` 之后 agent 已从表里移除（`info`
/// 必为无此 agent），僵尸态时日志才保证可读。
///
/// `deadline_ms` 是自拉起起的等待预算（daemon 传 `quota.wall_ms + PREVIEW_REAP_GRACE_MS`）。
pub fn run_preview_agent(
    runtime: &dyn RuntimeClient,
    spec: &AgentSpec,
    deadline_ms: u64,
) -> PreviewExecution {
    if matches!(spec.bundle_path.as_str(), crate::preview_input::BUNDLE | crate::preview_input::HOST_BUNDLE) {
        return PreviewExecution {spawn_rejected:true, spawn_error:Some("preview requires bound input".into()),..Default::default()};
    }
    execute(runtime, spec, None, deadline_ms)
}

pub fn run_bound_preview_agent(
    runtime: &dyn RuntimeClient, spec: &AgentSpec, input:&crate::preview_input::Input, deadline_ms:u64,
)->PreviewExecution {
    let mut exec = execute(runtime,spec,Some(input),deadline_ms);
    if let Err(e)=input.cleanup(){exec.reclaimed=false;exec.wait_error=Some(format!("preview cleanup: {e}"));}
    exec
}

fn execute(runtime:&dyn RuntimeClient,spec:&AgentSpec,input:Option<&crate::preview_input::Input>,deadline_ms:u64)->PreviewExecution {
    let mut exec = PreviewExecution::default();
    use crate::runtime::SpawnFailure;
    let aid = match runtime.spawn_checked(spec) {
        Ok(aid) => aid,
        Err(SpawnFailure::Rejected(msg)) => {
            exec.spawn_rejected = true;
            exec.spawn_error = Some(msg);
            return exec;
        }
        Err(SpawnFailure::Unknown(msg)) => {
            exec.spawn_error = Some(msg);
            return exec;
        }
    };
    exec.aid = aid;
    let bound = input.filter(|_| !spec.ro_mounts.is_empty());
    if let Some(input) = bound {
        let approval = runtime.info(aid).and_then(|info| {
            if info.aid != aid {return Err("wrong agent id".into());}
            input.authorize(&info,spec)
        });
        if let Err(msg)=approval {
            exec.spawn_error=Some(format!("preview authorization denied: {msg}"));
            exec.killed=true;
            exec.wait_error=runtime.kill_tree(aid).err();
        }
    }

    let poll = Duration::from_millis(PREVIEW_POLL_INTERVAL_MS);
    let started = Instant::now();
    let mut exited = false;
    // 阶段一：等到退出（僵尸态）、agent 消失（非暂时性错误）或超出预算
    loop {
        match runtime.info(aid) {
            Ok(info) if info.state == AgentState::Zombie => {
                exited = true;
                break;
            }
            Ok(_) => {}
            Err(msg) if wait_error_is_transient(&msg) => {}
            Err(msg) => {
                exec.wait_error = Some(msg);
                break;
            }
        }
        if started.elapsed() >= Duration::from_millis(deadline_ms) {
            break;
        }
        std::thread::sleep(poll);
    }

    // 阶段二：超时则杀树，并在宽限内继续等它退出
    if !exited {
        exec.timed_out = exec.wait_error.is_none();
        exec.killed = true;
        if let Err(msg) = runtime.kill_tree(aid) {
            exec.wait_error = Some(format!("预览清理 kill_tree 失败: {msg}"));
        }
        let grace_started = Instant::now();
        loop {
            match runtime.info(aid) {
                Ok(info) if info.state == AgentState::Zombie => {
                    exited = true;
                    break;
                }
                Ok(_) => {}
                Err(msg) if wait_error_is_transient(&msg) => {}
                // 已消失：无从再取日志与退出状态
                Err(_) => break,
            }
            if grace_started.elapsed() >= Duration::from_millis(PREVIEW_REAP_GRACE_MS) {
                break;
            }
            std::thread::sleep(poll);
        }
    }

    // 阶段三：僵尸态——先取日志，再 wait 取退出状态
    if exited {
        match runtime.logs(aid, PREVIEW_LOG_TAIL_LINES) {
            Ok(text) => exec.log = text,
            Err(msg) => exec.log_error = Some(msg),
        }
        match runtime.wait(aid) {
            Ok(status) => exec.exit = Some(status),
            Err(msg) => exec.wait_error = Some(msg),
        }
    }

    // 阶段四：先验证 Agent 级回收；本机只核实 cgroup 销毁，不代替 agentd 清理。
    exec.reclaimed = exec.exit.is_some() && exec.wait_error.is_none() && match runtime.info(aid) {
        Err(msg) => !wait_error_is_transient(&msg),
        Ok(info) => matches!(info.state, AgentState::Zombie | AgentState::Dead),
    };
    if bound.is_some() {
        exec.reclaimed &= matches!(std::fs::symlink_metadata(crate::preview_input::cgroup(aid)), Err(e) if e.kind()==std::io::ErrorKind::NotFound);
    }
    if input.is_some() {
        reconcile_terminal(&mut exec, bound.is_some());
    }
    exec
}

/// The namespace supervisor exits normally with 128 + signal for a signalled
/// script. Never infer a signal from that code alone, or replace an outer kill.
fn reconcile_terminal(exec: &mut PreviewExecution, required: bool) {
    let Some(outer) = exec.exit else { return };
    if outer.signal.is_some() || outer.reason != ExitReason::Normal || exec.spawn_error.is_some() {
        return;
    }
    let mut terminals = exec.log.lines().filter(|line| is_terminal(line));
    let terminal = terminals.next();
    // In-memory runtimes have no supervisor. A refused entry has no child.
    if terminal.is_none() && (!required || outer.code == Some(126)) {
        return;
    }
    let valid = terminal.is_some() && terminals.next().is_none() && terminal == exec.log.lines().last();
    if valid {
        let line = terminal.unwrap();
        if let Some(code) = outer.code {
            if line == format!("preview_exit={code}") { return; }
            if let Some(sig) = line.strip_prefix("preview_signal=").and_then(|s| s.parse::<i32>().ok()) {
                if (1..=64).contains(&sig) && line == format!("preview_signal={sig}") && code == 128 + sig {
                    exec.exit = Some(ExitStatus { code: None, signal: Some(sig), reason: outer.reason });
                    return;
                }
            }
        }
    }
    exec.exit = None;
    exec.wait_error = Some(format!("预览终态回执缺失或与监督器退出状态不一致: {outer:?}"));
}

pub fn is_terminal(line: &str) -> bool {
    line.starts_with("preview_exit=") || line.starts_with("preview_signal=")
}

/// 故障归属节点：按蓝图顺序最后一个已开始节点；没有则应用级（节点 ID 为空）。
fn fault_at_last_started(
    order: &[PreviewNodeRef],
    started: &[bool],
    rule: PreviewRule,
    detail: String,
) -> PreviewFault {
    let last = order
        .iter()
        .zip(started.iter())
        .rev()
        .find(|(_, started)| **started)
        .map(|(node, _)| node);
    match last {
        Some(node) => PreviewFault {
            node_id: node.node_id.clone(),
            component_id: node.component_id.clone(),
            version: node.version.clone(),
            rule,
            detail,
        },
        None => PreviewFault {
            node_id: String::new(),
            component_id: String::new(),
            version: String::new(),
            rule,
            detail,
        },
    }
}

fn app_level_fault(rule: PreviewRule, detail: String) -> PreviewFault {
    PreviewFault {
        node_id: String::new(),
        component_id: String::new(),
        version: String::new(),
        rule,
        detail,
    }
}

/// 故障归属到蓝图里的第 `index` 个节点；`None`（未知构件 / 版本）归应用级。
fn fault_at_index(
    order: &[PreviewNodeRef],
    index: Option<usize>,
    rule: PreviewRule,
    detail: String,
) -> PreviewFault {
    match index.and_then(|i| order.get(i)) {
        Some(node) => PreviewFault {
            node_id: node.node_id.clone(),
            component_id: node.component_id.clone(),
            version: node.version.clone(),
            rule,
            detail,
        },
        None => app_level_fault(rule, detail),
    }
}

/// 故障定位：按固定顺序把一次执行归到具体节点与规则。
///
/// **转录解析（严格）**：逐行扫描 `exec.log`，`node_start=<构件 ID> version=<版本>` 是控制行——
/// 必须严格按蓝图 `order` 依次出现；乱序、重复、未知构件 / 版本、行格式不全一律记违规
/// （保留第一条）。健康标记只认**整行逐字等于** `expected_health_line`，且必须出现在全部
/// 已开始节点标记之后。
///
/// 判定顺序：
/// 1. 拉起失败（应用级）→ 2. 超时 / 墙钟超限 → 3. 拿不到退出状态（2–3 归到按序最后已开始的
/// 节点，无则应用级）→ 4. 标记违规（`marker-order`，归到违规行对应的蓝图节点，未知则应用级）
/// → 5. OOM / 配额耗尽 / 被信号终止 / 退出码非零（归到按序最后已开始的节点）
/// → 6. 退出码为 0 时：日志不可用（应用级 `health-marker-missing`）→ 顺序里第一个没有开始
/// 标记的节点（`node-not-run`）→ 缺健康标记（应用级）→ 资源未回收（应用级）。
/// `healthy = fault.is_none()`。
pub fn localize(
    order: &[PreviewNodeRef],
    exec: &PreviewExecution,
    expected_health_line: &str,
) -> PreviewVerdict {
    let mut started = vec![false; order.len()];
    let mut cursor = 0usize;
    // 最后一条按序已开始节点标记所在行的下标
    let mut last_node_idx: Option<usize> = None;
    // 第一条违规控制行：（对应的蓝图下标，未知为 None；原始行）
    let mut violation: Option<(Option<usize>, String)> = None;
    // 逐字等于期望健康行的行下标（取最后一条）
    let mut health_idx: Option<usize> = None;

    for (idx, line) in exec.log.split('\n').enumerate() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("node_start=") {
            if violation.is_some() {
                continue;
            }
            let found = rest.split_once(" version=").and_then(|(component_id, version)| {
                order
                    .iter()
                    .position(|node| node.component_id == component_id && node.version == version)
            });
            match found {
                Some(i) if i == cursor && !started[i] => {
                    started[i] = true;
                    cursor += 1;
                    last_node_idx = Some(idx);
                }
                Some(i) => violation = Some((Some(i), line.to_string())),
                None => violation = Some((None, line.to_string())),
            }
        } else if trimmed == expected_health_line {
            health_idx = Some(idx);
        }
    }

    // 健康标记只认整行逐字相等，且必须出现在**全部**已开始节点标记之后（扫描结束后按最终
    // 标记位置判定：只在标记之前出现过不算；标记之前与之后都有则以之后那条为准）。
    let health_ok = match (health_idx, last_node_idx) {
        (Some(h), Some(n)) => h > n,
        (Some(_), None) => true,
        (None, _) => false,
    };
    let health_misplaced = health_idx.is_some() && !health_ok;

    let fault = if let Some(msg) = &exec.spawn_error {
        Some(app_level_fault(
            PreviewRule::SpawnFailed,
            format!("沙箱拉起失败: {msg}"),
        ))
    } else if exec.timed_out
        || exec
            .exit
            .is_some_and(|status| status.reason == ExitReason::WallClockExceeded)
    {
        Some(fault_at_last_started(
            order,
            &started,
            PreviewRule::Timeout,
            format!(
                "超出墙钟预算（超时杀树={}，退出状态 {:?}）",
                exec.killed, exec.exit
            ),
        ))
    } else {
        match exec.exit {
            None => Some(fault_at_last_started(
                order,
                &started,
                PreviewRule::ExitUnknown,
                format!(
                    "拿不到退出状态（等待异常 {:?}）",
                    exec.wait_error.as_deref().unwrap_or("无")
                ),
            )),
            Some(status) => {
                if let Some((node_index, line)) = &violation {
                    let expected: Vec<String> = order
                        .iter()
                        .map(|node| format!("node_start={} version={}", node.component_id, node.version))
                        .collect();
                    Some(fault_at_index(
                        order,
                        *node_index,
                        PreviewRule::MarkerOrder,
                        format!(
                            "节点标记乱序、重复或未知（转录不可信）: 日志行 {line:?} 不符合蓝图顺序 {expected:?}（注意：日志只取尾部，构件输出超过日志读取上限被截断时靠前的节点标记会丢失并造成此判定，须区分截断与伪造成序）"
                        ),
                    ))
                } else if status.reason == ExitReason::OomKilled {
                    Some(fault_at_last_started(
                        order,
                        &started,
                        PreviewRule::OomKilled,
                        "内存超限被终止（cgroup OOM）".to_string(),
                    ))
                } else if status.reason == ExitReason::QuotaExceeded {
                    Some(fault_at_last_started(
                        order,
                        &started,
                        PreviewRule::QuotaExceeded,
                        "配额耗尽（Agent 自愿退出码 3）".to_string(),
                    ))
                } else if status.signal.is_some() {
                    Some(fault_at_last_started(
                        order,
                        &started,
                        PreviewRule::Signaled,
                        format!("被信号终止: {:?}", status.signal),
                    ))
                } else if status.code != Some(0) {
                    Some(fault_at_last_started(
                        order,
                        &started,
                        PreviewRule::ExitNonzero,
                        format!("退出码非零: {:?}", status.code),
                    ))
                } else if let Some(msg) = &exec.log_error {
                    Some(app_level_fault(
                        PreviewRule::HealthMarkerMissing,
                        format!("日志不可用（{msg}），无法确认健康标记"),
                    ))
                } else if let Some(node) = order
                    .iter()
                    .zip(started.iter())
                    .find(|(_, started)| !**started)
                    .map(|(node, _)| node)
                {
                    Some(PreviewFault {
                        node_id: node.node_id.clone(),
                        component_id: node.component_id.clone(),
                        version: node.version.clone(),
                        rule: PreviewRule::NodeNotRun,
                        detail: format!(
                            "节点没有开始标记 node_start={} version={}",
                            node.component_id, node.version
                        ),
                    })
                } else if !health_ok {
                    let detail = if health_misplaced {
                        format!(
                            "健康标记行 {expected_health_line:?} 出现在节点标记之前（须在全部已开始节点标记之后），不认"
                        )
                    } else {
                        format!("日志里没有整行逐字等于 {expected_health_line:?} 的健康标记")
                    };
                    Some(app_level_fault(PreviewRule::HealthMarkerMissing, detail))
                } else if !exec.reclaimed {
                    Some(app_level_fault(
                        PreviewRule::ReclaimFailed,
                        "预览 Agent 未回收（仍在运行或状态未知）".to_string(),
                    ))
                } else {
                    None
                }
            }
        }
    };

    PreviewVerdict {
        healthy: fault.is_none(),
        started,
        fault,
    }
}

/// 记录的日志尾部与日志摘要（摘要取完整日志，尾部按上限截断）。
pub fn log_digest_and_tail(log: &str) -> (String, String) {
    (
        sha256_hex(log.as_bytes()),
        log_tail(log).to_string(),
    )
}

/// 字节摘要（入口脚本等产物）。
pub fn bytes_digest(bytes: &[u8]) -> String {
    sha256_hex(bytes)
}

#[cfg(test)]
mod tests {
    #![allow(dead_code)]
    // 夹具与 market.rs / blueprint.rs 测试逐字同源：本册只用到其中一部分。
    #![allow(unused_imports)]

    include!("blueprint_fixtures.rs");

    use crate::assets::{AssetCatalog, AssetKind};
    use crate::blueprint::{
        lock_from_market, BlueprintNode, BlueprintSource, BlueprintStore, MaterializationRecord,
    };
    use crate::build::BuildStore;
    use crate::design::DesignStore;
    use crate::dsl::DslInterfaces;
    use crate::market::{
        ComponentCategory, ComponentVersion, ConsumptionInput, GrantRecord, GrantTarget,
        LegacySupplement, LicenseRef, MarketStore, QualityRef, SourceRef, UsageRecord,
        VersionStatus, AUDIT_LABEL_MARKET_REVOKED,
    };
    use crate::provenance::ToolIdentity;
    use crate::requirements::RequirementStore;
    use crate::runtime::MockRuntimeClient;
    use abi::ExitReason;
    use std::sync::Arc;

    const PREVIEW_BUS: &str = "core.bus@1";
    const PREVIEW_UI: &str = "app.ui@1";

    fn node_ref(node_id: &str, component_id: &str, version: &str) -> PreviewNodeRef {
        PreviewNodeRef {
            node_id: node_id.into(),
            component_id: component_id.into(),
            version: version.into(),
        }
    }

    fn order_two() -> Vec<PreviewNodeRef> {
        vec![
            node_ref("a", "comp-a", "1.0.0"),
            node_ref("b", "comp-b", "2.0.0"),
        ]
    }

    /// 期望的应用健康行（与 assembler 生成 run.sh 末尾的 `echo` 同一格式）。
    fn health_line(app_id: &str) -> String {
        format!("app_healthy={app_id} target=EdgeArm64 ab_rollback=true")
    }

    fn healthy_log(app_id: &str) -> String {
        format!(
            "node_start=comp-a version=1.0.0\nA_OK\nnode_start=comp-b version=2.0.0\nB_OK\n{}\n",
            health_line(app_id)
        )
    }

    fn exec_with(log: &str, exit: Option<ExitStatus>) -> PreviewExecution {
        PreviewExecution {
            aid: 1,
            exit,
            log: log.into(),
            reclaimed: true,
            ..PreviewExecution::default()
        }
    }

    fn ok_status() -> ExitStatus {
        ExitStatus {
            code: Some(0),
            signal: None,
            reason: ExitReason::Normal,
        }
    }

    // —— 配额 ——

    #[test]
    fn preview_quota_is_capped_and_never_unlimited() {
        // 空间全不限：取硬顶
        let q = preview_quota(&Quota::unspecified());
        assert_eq!(q, PREVIEW_HARD_CAP);
        // 空间更紧：逐字段取更小的那个
        let tight = Quota { cpu_ms: 200, mem_bytes: 64 * 1024 * 1024, wall_ms: 1_000, tokens: 500, pids_max: 4, disk_bytes: 1024 };
        let q = preview_quota(&tight);
        assert_eq!(q, tight);
        // 空间某字段不限、某字段更紧：混合
        let mixed = Quota { cpu_ms: 0, mem_bytes: 8 * 1024 * 1024, wall_ms: 0, tokens: 0, pids_max: 0, disk_bytes: 0 };
        let q = preview_quota(&mixed);
        assert_eq!(q.mem_bytes, 8 * 1024 * 1024);
        assert_eq!(q.cpu_ms, PREVIEW_HARD_CAP.cpu_ms);
        for (got, cap) in [
            (q.cpu_ms as u64, PREVIEW_HARD_CAP.cpu_ms as u64),
            (q.mem_bytes, PREVIEW_HARD_CAP.mem_bytes),
            (q.wall_ms, PREVIEW_HARD_CAP.wall_ms),
            (q.tokens, PREVIEW_HARD_CAP.tokens),
            (q.pids_max as u64, PREVIEW_HARD_CAP.pids_max as u64),
            (q.disk_bytes, PREVIEW_HARD_CAP.disk_bytes),
        ] {
            assert!(got != 0, "预览配额永不「不限」");
            assert!(got <= cap, "预览配额不超过硬顶: {got} > {cap}");
        }
    }

    // —— 定位：每条规则一条 ——

    #[test]
    fn localize_healthy_run_has_no_fault() {
        let verdict = localize(
            &order_two(),
            &exec_with(&healthy_log("app-1"), Some(ok_status())),
            &health_line("app-1"),
        );
        assert!(verdict.healthy, "{verdict:?}");
        assert_eq!(verdict.started, vec![true, true]);
        assert!(verdict.fault.is_none());
    }

    #[test]
    fn localize_exit_nonzero_points_at_the_last_started_node() {
        let log = "node_start=comp-a version=1.0.0\nA_OK\nnode_start=comp-b version=2.0.0\nB_FAIL\n";
        let exec = exec_with(
            log,
            Some(ExitStatus { code: Some(3), signal: None, reason: ExitReason::Normal }),
        );
        let verdict = localize(&order_two(), &exec, &health_line("app-1"));
        assert!(!verdict.healthy);
        let fault = verdict.fault.expect("应有故障");
        assert_eq!(fault.rule, PreviewRule::ExitNonzero);
        assert_eq!(fault.rule.as_label(), "exit-nonzero");
        assert_eq!(fault.node_id, "b");
        assert_eq!(fault.component_id, "comp-b");
        assert_eq!(fault.version, "2.0.0");
        assert!(fault.detail.contains("3"), "{fault:?}");

        // 没有任何节点开始标记：应用级
        let exec = exec_with(
            "",
            Some(ExitStatus { code: Some(9), signal: None, reason: ExitReason::Normal }),
        );
        let fault = localize(&order_two(), &exec, &health_line("app-1"))
            .fault
            .expect("应有故障");
        assert_eq!(fault.rule, PreviewRule::ExitNonzero);
        assert!(fault.node_id.is_empty(), "{fault:?}");
    }

    #[test]
    fn localize_covers_signaled_oom_quota_timeout_unknown_and_spawn_failure() {
        let expected = health_line("app-1");
        // 被信号终止
        let exec = exec_with(
            &healthy_log("app-1"),
            Some(ExitStatus { code: None, signal: Some(9), reason: ExitReason::Other }),
        );
        let fault = localize(&order_two(), &exec, &expected).fault.unwrap();
        assert_eq!(fault.rule, PreviewRule::Signaled);
        assert_eq!(fault.node_id, "b");

        // OOM
        let exec = exec_with(
            &healthy_log("app-1"),
            Some(ExitStatus { code: None, signal: Some(9), reason: ExitReason::OomKilled }),
        );
        assert_eq!(localize(&order_two(), &exec, &expected).fault.unwrap().rule, PreviewRule::OomKilled);

        // 配额耗尽
        let exec = exec_with(
            &healthy_log("app-1"),
            Some(ExitStatus { code: Some(3), signal: None, reason: ExitReason::QuotaExceeded }),
        );
        assert_eq!(
            localize(&order_two(), &exec, &expected).fault.unwrap().rule,
            PreviewRule::QuotaExceeded
        );

        // 超时（墙钟超限由底座判定）
        let exec = exec_with(
            &healthy_log("app-1"),
            Some(ExitStatus { code: None, signal: Some(9), reason: ExitReason::WallClockExceeded }),
        );
        assert_eq!(localize(&order_two(), &exec, &expected).fault.unwrap().rule, PreviewRule::Timeout);

        // 超时（本模块杀树）
        let mut exec = exec_with("", None);
        exec.timed_out = true;
        exec.killed = true;
        assert_eq!(localize(&order_two(), &exec, &expected).fault.unwrap().rule, PreviewRule::Timeout);

        // 拿不到退出状态
        let exec = exec_with(&healthy_log("app-1"), None);
        assert_eq!(localize(&order_two(), &exec, &expected).fault.unwrap().rule, PreviewRule::ExitUnknown);

        // 拉起失败（应用级）
        let mut exec = PreviewExecution::default();
        exec.spawn_error = Some("沙箱不可用".into());
        let fault = localize(&order_two(), &exec, &expected).fault.unwrap();
        assert_eq!(fault.rule, PreviewRule::SpawnFailed);
        assert!(fault.node_id.is_empty());
        assert!(fault.detail.contains("沙箱不可用"));
    }

    #[test]
    fn localize_node_not_run_health_marker_and_reclaim_rules() {
        let expected = health_line("app-1");
        // 顺序里第一个没有开始标记的节点（已出现的标记严格按序）
        let log = "node_start=comp-a version=1.0.0\nA_OK\napp_healthy=app-1 target=EdgeArm64 ab_rollback=true\n";
        let verdict = localize(&order_two(), &exec_with(log, Some(ok_status())), &expected);
        let fault = verdict.fault.clone().unwrap();
        assert_eq!(fault.rule, PreviewRule::NodeNotRun);
        assert_eq!(fault.node_id, "b");
        assert_eq!(verdict.started, vec![true, false]);

        // 缺应用健康标记（应用级）
        let log = "node_start=comp-a version=1.0.0\nnode_start=comp-b version=2.0.0\n";
        let fault = localize(&order_two(), &exec_with(log, Some(ok_status())), &expected)
            .fault
            .unwrap();
        assert_eq!(fault.rule, PreviewRule::HealthMarkerMissing);
        assert!(fault.node_id.is_empty());

        // 健康标记属于别的应用：同样缺标记
        let log = format!("node_start=comp-a version=1.0.0\nnode_start=comp-b version=2.0.0\n{}\n", health_line("other"));
        let fault = localize(&order_two(), &exec_with(&log, Some(ok_status())), &expected)
            .fault
            .unwrap();
        assert_eq!(fault.rule, PreviewRule::HealthMarkerMissing);

        // 资源未回收（应用级）
        let mut exec = exec_with(&healthy_log("app-1"), Some(ok_status()));
        exec.reclaimed = false;
        let fault = localize(&order_two(), &exec, &expected).fault.unwrap();
        assert_eq!(fault.rule, PreviewRule::ReclaimFailed);
        assert!(fault.node_id.is_empty());

        // 控制行整行才算：带前后空白可以（trim），带后缀是未知控制行（转录不可信）
        let log = "  node_start=comp-a version=1.0.0  \nnode_start=comp-b version=2.0.0 extra\napp_healthy=app-1 x\n";
        let verdict = localize(&order_two(), &exec_with(log, Some(ok_status())), &expected);
        assert_eq!(verdict.started, vec![true, false]);
        let fault = verdict.fault.clone().expect("未知控制行必须报故障");
        assert_eq!(fault.rule, PreviewRule::MarkerOrder);
        assert!(fault.node_id.is_empty(), "{fault:?}");
    }

    /// 10.3 F-3：标记必须严格按蓝图顺序、每个节点至多一次、且都是本蓝图里的（构件, 版本）。
    #[test]
    fn localize_rejects_out_of_order_repeated_and_unknown_markers() {
        let expected = health_line("app-1");

        // 乱序：B 的标记先于 A
        let log = "node_start=comp-b version=2.0.0\nnode_start=comp-a version=1.0.0\napp_healthy=app-1 target=EdgeArm64 ab_rollback=true\n";
        let verdict = localize(&order_two(), &exec_with(log, Some(ok_status())), &expected);
        assert!(!verdict.healthy, "{verdict:?}");
        assert_eq!(verdict.started, vec![false, false]);
        let fault = verdict.fault.clone().expect("乱序必须报故障");
        assert_eq!(fault.rule, PreviewRule::MarkerOrder);
        assert_eq!(fault.rule.as_label(), "marker-order");
        assert_eq!(fault.node_id, "b");
        assert_eq!(fault.component_id, "comp-b");
        assert_eq!(fault.version, "2.0.0");
        assert!(fault.detail.contains("node_start=comp-b version=2.0.0"), "{fault:?}");
        // F-2：诊断提示——尾部被截断也会造成同一判定，detail 须点名「截断」
        assert!(fault.detail.contains("截断"), "{fault:?}");

        // 重复：同一节点标记出现两次
        let log = "node_start=comp-a version=1.0.0\nnode_start=comp-a version=1.0.0\nnode_start=comp-b version=2.0.0\n";
        let verdict = localize(&order_two(), &exec_with(log, Some(ok_status())), &expected);
        assert!(!verdict.healthy, "{verdict:?}");
        assert_eq!(verdict.started, vec![true, false]);
        let fault = verdict.fault.clone().expect("重复标记必须报故障");
        assert_eq!(fault.rule, PreviewRule::MarkerOrder);
        assert_eq!(fault.node_id, "a");

        // 未知构件 / 版本：应用级
        let log = "node_start=comp-a version=1.0.0\nnode_start=x version=1.0.0\n";
        let verdict = localize(&order_two(), &exec_with(log, Some(ok_status())), &expected);
        assert!(!verdict.healthy, "{verdict:?}");
        let fault = verdict.fault.clone().expect("未知标记必须报故障");
        assert_eq!(fault.rule, PreviewRule::MarkerOrder);
        assert!(fault.node_id.is_empty(), "{fault:?}");
        assert!(fault.detail.contains("node_start=x version=1.0.0"), "{fault:?}");

        // 标记违规优先于按退出原因归属：非零退出码也报 marker-order
        let exec = exec_with(
            "node_start=comp-b version=2.0.0\n",
            Some(ExitStatus { code: Some(3), signal: None, reason: ExitReason::Normal }),
        );
        assert_eq!(
            localize(&order_two(), &exec, &expected).fault.unwrap().rule,
            PreviewRule::MarkerOrder
        );
    }

    /// 10.3 F-3：健康标记只认整行逐字相等，且必须出现在全部已开始节点标记之后。
    #[test]
    fn localize_health_marker_must_be_verbatim_and_after_every_node_marker() {
        let expected = health_line("app-1");
        let in_order = "node_start=comp-a version=1.0.0\nnode_start=comp-b version=2.0.0\n";
        // 多一个词 / target 不同 / 只有前缀
        for tail in [
            "app_healthy=app-1 target=EdgeArm64 ab_rollback=true extra",
            "app_healthy=app-1 target=CloudLinux ab_rollback=true",
            "app_healthy=app-1",
            "app_healthy=app-10 target=EdgeArm64 ab_rollback=true",
        ] {
            let log = format!("{in_order}{tail}\n");
            let verdict = localize(&order_two(), &exec_with(&log, Some(ok_status())), &expected);
            assert!(!verdict.healthy, "{tail}: {verdict:?}");
            let fault = verdict.fault.clone().expect("必须报故障");
            assert_eq!(fault.rule, PreviewRule::HealthMarkerMissing, "{tail}");
            assert!(fault.node_id.is_empty(), "{fault:?}");
            assert!(fault.detail.contains(&expected), "{fault:?}");
        }

        // 逐字相等但只出现在节点标记之前：之后没有 → 不认
        let log = format!("{expected}\n{in_order}");
        let verdict = localize(&order_two(), &exec_with(&log, Some(ok_status())), &expected);
        assert!(!verdict.healthy, "{verdict:?}");
        let fault = verdict.fault.clone().expect("必须报故障");
        assert_eq!(fault.rule, PreviewRule::HealthMarkerMissing);
        assert!(fault.detail.contains("之前"), "{fault:?}");
        assert!(fault.detail.contains(&expected), "{fault:?}");

        // 末尾逐字相等 → 健康
        let log = format!("{in_order}{expected}\n");
        let verdict = localize(&order_two(), &exec_with(&log, Some(ok_status())), &expected);
        assert!(verdict.healthy, "{verdict:?}");
    }

    /// 10.3 F-3 / M-3：取不到日志不能误报成「第一个节点没有开始标记」。
    #[test]
    fn localize_reports_unavailable_logs_instead_of_a_node_that_never_started() {
        let mut exec = exec_with("", Some(ok_status()));
        exec.log_error = Some("日志目录未配置".into());
        let verdict = localize(&order_two(), &exec, &health_line("app-1"));
        assert!(!verdict.healthy, "{verdict:?}");
        let fault = verdict.fault.clone().expect("必须报故障");
        assert_eq!(fault.rule, PreviewRule::HealthMarkerMissing);
        assert!(fault.node_id.is_empty(), "{fault:?}");
        assert!(fault.detail.contains("日志不可用"), "{fault:?}");
        assert!(fault.detail.contains("日志目录未配置"), "{fault:?}");
    }

    // —— 执行 ——

    fn spec() -> AgentSpec {
        AgentSpec {
            bundle_path: "/tmp/bundle".into(),
            parent: 0,
            quota: PREVIEW_HARD_CAP,
            inherit: false,
            priority: 0,
            args: vec!["/tmp/run.sh".into(), "--healthcheck".into()],
            labels: BTreeMap::new(),
            ro_mounts: vec![],
        }
    }

    #[test]
    fn run_preview_agent_collects_exit_log_and_reclaim() {
        let rt = Arc::new(MockRuntimeClient::default());
        // 新 Mock 的第一次 spawn 恒为 aid=1；先把它置为运行中，避免「查无此 agent」
        rt.set_state(1, abi::AgentState::Running);
        rt.log_texts.lock().unwrap().insert(1, healthy_log("app-1"));
        let rt2 = rt.clone();
        let exiter = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(60));
            rt2.exit(1, 0);
        });
        let exec = run_preview_agent(rt.as_ref(), &spec(), 5_000);
        exiter.join().unwrap();
        assert!(exec.spawn_error.is_none(), "{exec:?}");
        assert_eq!(exec.aid, 1);
        assert!(!exec.timed_out && !exec.killed, "{exec:?}");
        assert_eq!(exec.exit.map(|s| s.code), Some(Some(0)), "{exec:?}");
        assert!(exec.log.contains("app_healthy=app-1"), "{exec:?}");
        assert!(exec.log_error.is_none());
        assert!(exec.reclaimed, "僵尸态视为已回收: {exec:?}");
        let verdict = localize(&order_two(), &exec, &health_line("app-1"));
        assert!(verdict.healthy, "{verdict:?}");
    }

    #[test]
    fn run_preview_agent_kills_tree_on_timeout_and_reports_missing_logs() {
        let rt = Arc::new(MockRuntimeClient::default());
        rt.set_state(1, abi::AgentState::Running);
        let rt2 = rt.clone();
        let exiter = std::thread::spawn(move || {
            // 等到杀树发生后再退出，日志表故意留空（logs 失败）
            for _ in 0..500 {
                if !rt2.killed_trees.lock().unwrap().is_empty() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            rt2.exit(1, 137);
        });
        let exec = run_preview_agent(rt.as_ref(), &spec(), 100);
        exiter.join().unwrap();
        assert!(exec.timed_out, "{exec:?}");
        assert!(exec.killed, "{exec:?}");
        assert_eq!(*rt.killed_trees.lock().unwrap(), vec![1]);
        assert_eq!(exec.exit.map(|s| s.code), Some(Some(137)), "{exec:?}");
        assert!(exec.log.is_empty());
        assert!(exec.log_error.is_some(), "取不到日志要留错误文本: {exec:?}");
        assert!(exec.reclaimed, "{exec:?}");
    }

    #[test]
    fn run_preview_agent_reports_spawn_failure_without_touching_anything() {
        struct FailingSpawn(bool);
        impl RuntimeClient for FailingSpawn {
            fn spawn_checked(&self,_spec:&AgentSpec)->Result<Aid,crate::runtime::SpawnFailure>{
                use crate::runtime::SpawnFailure;
                if self.0 {Err(SpawnFailure::Rejected("明确拒绝".into()))} else {Err(SpawnFailure::Unknown("沙箱不可用".into()))}
            }
            fn spawn(&self, _spec: &AgentSpec) -> Result<Aid, String> {
                Err("沙箱不可用".into())
            }
            fn suspend(&self, _aid: Aid, _deep: bool) -> Result<(), String> {
                unreachable!()
            }
            fn resume(&self, _aid: Aid) -> Result<(), String> {
                unreachable!()
            }
            fn kill_tree(&self, _aid: Aid) -> Result<(), String> {
                unreachable!()
            }
            fn info(&self, _aid: Aid) -> Result<abi::AgentInfo, String> {
                unreachable!()
            }
            fn list(&self) -> Result<Vec<abi::AgentInfo>, String> {
                unreachable!()
            }
            fn logs(&self, _aid: Aid, _tail: usize) -> Result<String, String> {
                unreachable!()
            }
            fn wait(&self, _aid: Aid) -> Result<ExitStatus, String> {
                unreachable!()
            }
        }
        let rejected=run_preview_agent(&FailingSpawn(true),&spec(),1_000);
        assert!(rejected.spawn_rejected && rejected.aid==0);
        let exec = run_preview_agent(&FailingSpawn(false), &spec(), 1_000);
        assert!(!exec.spawn_rejected);
        assert_eq!(exec.spawn_error.as_deref(), Some("沙箱不可用"));
        assert_eq!(exec.aid, 0);
        assert!(exec.exit.is_none() && exec.log.is_empty() && !exec.reclaimed && !exec.timed_out);
    }

    // —— 预览 / 发布 / 通知台账 ——

    /// 市场 + 资产目录 + 报告闸门前置链（与 blueprint.rs 测试同源夹具）。
    struct World {
        fx: Fixture,
        market: MarketStore,
        assets: AssetCatalog,
    }

    impl World {
        fn new() -> Self {
            World {
                fx: fixture(),
                market: MarketStore::default(),
                assets: AssetCatalog::default(),
            }
        }

        fn covered(&mut self, digest: &str, tag: &str) {
            let build_id = format!("bld-{tag}");
            if self.fx.builds.builds.contains_key(&build_id) {
                return;
            }
            let at = 4_000 + self.fx.builds.builds.len() as u64 * 100;
            covered_build(&mut self.fx.builds, &mut self.fx.designs, &self.fx.reqs, &build_id, digest, at);
        }

        fn controlled(&mut self, id: &str, ver: &str, digest: &str, provides: &[&str], requires: &[&str]) {
            let tag = format!("{id}-{ver}");
            self.covered(digest, &tag);
            if !self.assets.assets.contains_key(id) {
                self.assets
                    .register(AssetRecord {
                        id: id.into(),
                        kind: AssetKind::Component,
                        name: id.into(),
                        version: ver.into(),
                        rel_path: format!("components/{id}"),
                        source_line: "component".into(),
                        shared_verified: false,
                        tags: vec![],
                        space_id: SPACE.into(),
                    })
                    .unwrap();
            }
            self.market
                .register_version(
                    &self.assets,
                    ComponentVersion {
                        component_id: id.into(),
                        version: ver.into(),
                        organization: ORG.into(),
                        space_id: SPACE.into(),
                        category: ComponentCategory::Business,
                        name: format!("{id} 构件"),
                        artifact_digest: digest.into(),
                        interfaces: DslInterfaces {
                            provides: provides.iter().map(|s| s.to_string()).collect(),
                            requires: requires.iter().map(|s| s.to_string()).collect(),
                        },
                        inputs: vec!["sensor.raw@1".into()],
                        outputs: vec!["sensor.out@1".into()],
                        properties: vec!["schema/config.json".into()],
                        entrypoint: Some("hook.sh".into()),
                        dependencies: Vec::new(),
                        license: None,
                        source: None,
                        quality: None,
                        status: VersionStatus::Draft,
                        registered_by: "alice".into(),
                        at_ms: 5_000,
                        history: Vec::new(),
                    },
                )
                .unwrap();
            self.market
                .supplement_version(
                    &self.fx.builds,
                    id,
                    ver,
                    license(),
                    source(),
                    quality_of(&format!("bld-{tag}")),
                    "alice",
                    6_000,
                )
                .unwrap();
            self.market
                .promote_version(&self.fx.builds, &self.fx.designs, &self.fx.reqs, id, ver, "alice", 6_500)
                .unwrap();
        }
    }

    fn node(node_id: &str, component_id: &str, ver: &str) -> BlueprintNode {
        BlueprintNode {
            node_id: node_id.into(),
            component_id: component_id.into(),
            version: ver.into(),
            layout: String::new(),
            lock: None,
        }
    }

    /// core（提供 BUS）+ app（提供 UI，需要 BUS）；蓝图已验证。
    fn validated_world() -> (World, BlueprintStore) {
        let mut world = World::new();
        world.controlled("core", "1.0.0", "sha256:core", &[PREVIEW_BUS], &[]);
        world.controlled("app", "1.0.0", "sha256:app", &[PREVIEW_UI], &[PREVIEW_BUS]);
        let mut store = BlueprintStore::default();
        store
            .create("bp-1", ORG, SPACE, "app-1", LineKind::Component, DeployTarget::EdgeArm64, BlueprintSource::Cli, "alice", 1_000)
            .unwrap();
        for (node_id, component_id) in [("core", "core"), ("app", "app")] {
            store
                .add_node("bp-1", node(node_id, component_id, "1.0.0"), BlueprintSource::Cli, "alice", 2_000)
                .unwrap();
        }
        store
            .connect(
                "bp-1",
                crate::blueprint::BlueprintEdge {
                    from_node_id: "app".into(),
                    to_node_id: "core".into(),
                    interface: PREVIEW_BUS.into(),
                },
                BlueprintSource::Cli,
                "alice",
                2_100,
            )
            .unwrap();
        for (node_id, component_id) in [("core", "core"), ("app", "app")] {
            let lock = lock_from_market(&world.market, component_id, "1.0.0", "alice", 2_200).unwrap();
            store
                .lock_node("bp-1", node_id, lock, BlueprintSource::Cli, "alice", 2_200)
                .unwrap();
        }
        let report = store.validate("bp-1", "alice", 2_300).unwrap();
        assert!(report.ok, "{report:?}");
        (world, store)
    }

    fn preview_from(record: &MaterializationRecord, healthy: bool) -> PreviewRecord {
        PreviewRecord {
            preview_id: "pv-1".into(),
            organization: ORG.into(),
            space_id: SPACE.into(),
            blueprint_id: record.blueprint_id.clone(),
            rev: record.rev,
            normalized_digest: record.normalized_digest.clone(),
            lock_digest: record.lock_digest.clone(),
            order: record.nodes.iter().map(|n| n.node_id.clone()).collect(),
            nodes: record
                .nodes
                .iter()
                .map(|n| PreviewNodeEvidence {
                    node_id: n.node_id.clone(),
                    component_id: n.component_id.clone(),
                    version: n.version.clone(),
                    artifact_digest: n.artifact_digest.clone(),
                    grant_id: n.grant_id.clone(),
                    started: true,
                })
                .collect(),
            run_script_digest: "sha256:run".into(),
            output_dir: "/tmp/preview/pv-1/app-1".into(),
            quota: PREVIEW_HARD_CAP,
            isolation: PreviewIsolation::default(),
            exit_code: Some(0),
            signal: None,
            exit_reason: "Normal".into(),
            timed_out: false,
            healthy,
            fault: None,
            reclaimed: true,
            log_digest: "sha256:log".into(),
            log_tail: "app_healthy=app-1".into(),
            log_error: None,
            usage_ids: vec![],
            by: "alice".into(),
            at_ms: 9_000,
        }
    }

    fn usage(component_id: &str, version: &str, digest: &str) -> UsageRecord {
        UsageRecord {
            usage_id: format!("asm-{component_id}"),
            organization: ORG.into(),
            consumer_space_id: SPACE.into(),
            consumer_project_id: "app-1".into(),
            blueprint_id: "bp-1".into(),
            release_id: String::new(),
            component_id: component_id.into(),
            version: version.into(),
            artifact_digest: digest.into(),
            grant_id: None,
            executable: true,
            locked_by: "alice".into(),
            at_ms: 8_000,
        }
    }

    #[test]
    fn check_release_passes_and_rejects_unhealthy_stale_revoked_and_duplicate_ids() {
        let (world, store) = validated_world();
        let record = store
            .materialize("bp-1", &world.assets, &world.market, "alice", 9_000)
            .unwrap();
        let mut previews = PreviewStore::default();
        previews.record_preview(preview_from(&record, true)).unwrap();

        // 自审自批：预览人 alice 自己审批被拒（职责分离），换一个独立审批人才通过
        let selfish = previews.check_release(&store, &world.assets, &world.market, "pv-1", "rel-self", "alice", 9_400);
        let err = selfish.as_ref().unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_PREVIEW_SELF_APPROVAL), "{err}");
        assert!(err.contains("alice"), "{err}");
        assert!(previews.releases.is_empty(), "纯校验不写");

        // 通过：预览人 = alice，审批人 = bob
        let release = previews
            .check_release(&store, &world.assets, &world.market, "pv-1", "rel-1", "bob", 9_500)
            .unwrap();
        assert_eq!(release.previewed_by, "alice");
        assert_eq!(release.approved_by, "bob");
        assert_eq!(release.preview_id, "pv-1");
        assert_eq!(release.components.len(), 2);
        assert_eq!(release.normalized_digest, record.normalized_digest);
        // 纯校验：不写
        assert!(previews.releases.is_empty());

        // 另一个独立审批人（ops）同样通过
        let by_ops = previews
            .check_release(&store, &world.assets, &world.market, "pv-1", "rel-ops", "ops", 9_550)
            .unwrap();
        assert_eq!(by_ops.previewed_by, "alice");
        assert_eq!(by_ops.approved_by, "ops");

        // 发布 ID 重复
        previews.record_release(release.clone()).unwrap();
        let dup = previews.check_release(&store, &world.assets, &world.market, "pv-1", "rel-1", "bob", 9_600);
        assert!(dup.as_ref().unwrap_err().contains("已存在"), "{dup:?}");
        // 非法发布 ID
        let bad = previews.check_release(&store, &world.assets, &world.market, "pv-1", "Rel Bad", "bob", 9_600);
        assert!(bad.is_err(), "{bad:?}");
        // 预览不存在
        let missing = previews.check_release(&store, &world.assets, &world.market, "pv-ghost", "rel-2", "bob", 9_600);
        assert!(missing.as_ref().unwrap_err().contains("不存在"), "{missing:?}");

        // 未健康
        let mut unhealthy = PreviewStore::default();
        let mut record_unhealthy = preview_from(&record, false);
        record_unhealthy.fault = Some(PreviewFault {
            node_id: "app".into(),
            component_id: "app".into(),
            version: "1.0.0".into(),
            rule: PreviewRule::ExitNonzero,
            detail: "退出码非零: Some(3)".into(),
        });
        unhealthy.record_preview(record_unhealthy).unwrap();
        let err = unhealthy
            .check_release(&store, &world.assets, &world.market, "pv-1", "rel-1", "bob", 9_500)
            .unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_PREVIEW_UNHEALTHY), "{err}");
        assert!(err.contains("exit-nonzero"), "{err}");

        // 蓝图变更（验证戳与当前草稿不一致）
        let mut changed = store.clone();
        changed
            .move_node("bp-1", "app", "9,9", BlueprintSource::Canvas, "alice", 9_700)
            .unwrap();
        changed.add_node("bp-1", node("extra", "core", "1.0.0"), BlueprintSource::Cli, "alice", 9_710).unwrap();
        let err = previews
            .check_release(&changed, &world.assets, &world.market, "pv-1", "rel-3", "bob", 9_800)
            .unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_PREVIEW_STALE), "{err}");

        // 版本撤回：市场标签原样传播
        let mut market = world.market.clone();
        market.revoke_version("core", "1.0.0", "缺陷", "alice", 9_900).unwrap();
        let err = previews
            .check_release(&store, &world.assets, &market, "pv-1", "rel-4", "bob", 10_000)
            .unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_MARKET_REVOKED), "{err}");
        assert!(err.contains("core@1.0.0"), "{err}");
    }

    #[test]
    fn record_preview_and_append_notices_are_idempotent_and_reject_conflicts() {
        let (world, store) = validated_world();
        let record = store
            .materialize("bp-1", &world.assets, &world.market, "alice", 9_000)
            .unwrap();
        let mut previews = PreviewStore::default();
        let pv = preview_from(&record, true);
        previews.record_preview(pv.clone()).unwrap();
        // 同 ID 同内容：幂等
        previews.record_preview(pv.clone()).unwrap();
        assert_eq!(previews.previews.len(), 1);
        // 同 ID 异内容：拒绝
        let mut other = pv.clone();
        other.healthy = false;
        assert!(previews.record_preview(other).is_err());
        // 结构非法：拒绝
        let mut broken = pv.clone();
        broken.preview_id = "PV Bad".into();
        assert!(previews.record_preview(broken).is_err());
        assert_eq!(previews.preview("pv-1"), Some(&pv));
        assert_eq!(previews.previews_of("bp-1").len(), 1);
        assert!(previews.previews_of("bp-ghost").is_empty());

        // 通知：按通知 ID 幂等；非法通知拒绝
        let notice = RevocationNotice::from_usage(&usage("core", "1.0.0", "sha256:core"), ORG, "缺陷", "alice", 11_000)
            .unwrap();
        assert!(notice.notice_id.starts_with("rnotice-"));
        assert_eq!(notice.notice_id.len(), "rnotice-".len() + 32);
        assert_eq!(notice.consumer_space_id, SPACE);
        assert_eq!(notice.blueprint_id, "bp-1");
        previews.append_notices(vec![notice.clone(), notice.clone()]).unwrap();
        assert_eq!(previews.notices.len(), 1);
        assert_eq!(previews.notices_of_space(ORG, SPACE).len(), 1);
        assert!(previews.notices_of_space(ORG, OTHER).is_empty());
        assert!(previews.notices_of_space("beta", SPACE).is_empty());
        // 同一条使用记录、不同时刻：不同通知 ID
        let later = RevocationNotice::from_usage(&usage("core", "1.0.0", "sha256:core"), ORG, "缺陷", "alice", 12_000)
            .unwrap();
        assert_ne!(later.notice_id, notice.notice_id);
        // 空原因 / 非法标识：拒绝
        assert!(RevocationNotice::from_usage(&usage("core", "1.0.0", "sha256:core"), ORG, " ", "alice", 11_000).is_err());
        let mut bad = usage("core", "1.0.0", "sha256:core");
        bad.usage_id = "../x".into();
        assert!(RevocationNotice::from_usage(&bad, ORG, "缺陷", "alice", 11_000).is_err());
        assert!(previews.append_notices(vec![notice.clone()]).is_ok());
    }

    #[test]
    fn record_release_rejects_conflicting_content_and_apply_op_mirrors_writes() {
        let (world, store) = validated_world();
        let record = store
            .materialize("bp-1", &world.assets, &world.market, "alice", 9_000)
            .unwrap();
        let mut previews = PreviewStore::default();
        previews
            .apply_op(&PreviewWalOp::RecordPreview(preview_from(&record, true)))
            .unwrap();
        let release = previews
            .check_release(&store, &world.assets, &world.market, "pv-1", "rel-1", "bob", 9_500)
            .unwrap();
        previews
            .apply_op(&PreviewWalOp::RecordRelease(release.clone()))
            .unwrap();
        // 重放同一条：幂等
        previews
            .apply_op(&PreviewWalOp::RecordRelease(release.clone()))
            .unwrap();
        assert_eq!(previews.releases.len(), 1);
        // 异内容：拒绝
        let mut other = release.clone();
        other.approved_by = "carol".into();
        assert!(previews.record_release(other).is_err());
        assert_eq!(previews.preview_release("rel-1"), Some(&release));
        assert_eq!(previews.releases_of("bp-1").len(), 1);
    }

    #[test]
    fn log_tail_is_truncated_on_a_char_boundary() {
        let short = "abc";
        assert_eq!(log_digest_and_tail(short).1, "abc");
        let long = "汉".repeat(PREVIEW_LOG_TAIL_BYTES);
        let (digest, tail) = log_digest_and_tail(&long);
        assert_eq!(digest.len(), 64);
        assert!(tail.len() <= PREVIEW_LOG_TAIL_BYTES);
        assert!(tail.chars().all(|c| c == '汉'));
        assert_eq!(tail.len() % 3, 0, "按字符边界截断");
        assert_eq!(bytes_digest(b"").len(), 64);
    }

    // —— assembler：逐节点标记与既有行共存 ——

    #[test]
    fn run_script_carries_node_markers_next_to_the_existing_lines() {
        use crate::assembler::assemble;
        let dir = std::env::temp_dir().join(format!("rongos-preview-runsh-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let shared = dir.join("shared");
        let dist = dir.join("dist");
        std::fs::create_dir_all(shared.join("components/with-hook")).unwrap();
        std::fs::create_dir_all(shared.join("components/plain")).unwrap();
        std::fs::create_dir_all(&dist).unwrap();
        std::fs::write(shared.join("components/with-hook/hook.sh"), "#!/bin/sh\necho hi\n").unwrap();
        std::fs::write(shared.join("components/plain/readme.txt"), "no entrypoint\n").unwrap();
        let mut catalog = AssetCatalog::default();
        for (id, version) in [("with-hook", "1.0.0"), ("plain", "2.0.0")] {
            catalog
                .register(AssetRecord {
                    id: id.into(),
                    kind: AssetKind::Component,
                    name: id.into(),
                    version: version.into(),
                    rel_path: format!("components/{id}"),
                    source_line: "component".into(),
                    shared_verified: false,
                    tags: vec![],
                    space_id: String::new(),
                })
                .unwrap();
            // 正式组装只接受已晋升资产：走目录自身的晋升入口，不手写标志位
            catalog.promote(id).unwrap();
        }
        let plan = AssemblyPlan {
            app_id: "app-1".into(),
            space_id: SPACE.into(),
            line: LineKind::Component,
            component_asset_ids: vec!["with-hook".into(), "plain".into()],
            target: DeployTarget::EdgeArm64,
        };
        let res = assemble(&plan, &catalog, &shared, &dist).unwrap();
        let run = std::fs::read_to_string(std::path::Path::new(&res.output_dir).join("run.sh")).unwrap();
        // 新标记
        assert!(run.contains("echo \"node_start=with-hook version=1.0.0\""), "{run}");
        assert!(run.contains("echo \"node_start=plain version=2.0.0\""), "{run}");
        // 既有行一个字符都不改
        assert!(run.contains("sh \"$DIR/components/with-hook/hook.sh\" \"$MODE\""), "{run}");
        assert!(run.contains("echo \"component_loaded=plain version=2.0.0\""), "{run}");
        assert!(run.contains("app_healthy=app-1 target=EdgeArm64 ab_rollback=true"), "{run}");
        // 标记在各自构件行之前
        let marker = run.find("node_start=with-hook").unwrap();
        let hook = run.find("sh \"$DIR/components/with-hook/hook.sh\"").unwrap();
        assert!(marker < hook, "{run}");
        let marker = run.find("node_start=plain").unwrap();
        let loaded = run.find("component_loaded=plain").unwrap();
        assert!(marker < loaded, "{run}");
        // 标记行经 `sh run.sh` 输出后就是定位规则认的那一行（整行相等）
        let refs = vec![
            node_ref("with-hook", "with-hook", "1.0.0"),
            node_ref("plain", "plain", "2.0.0"),
        ];
        let emitted = "node_start=with-hook version=1.0.0\nnode_start=plain version=2.0.0\napp_healthy=app-1 target=EdgeArm64 ab_rollback=true\n";
        let exec = exec_with(emitted, Some(ok_status()));
        let verdict = localize(&refs, &exec, &health_line("app-1"));
        assert!(verdict.healthy, "{verdict:?}");
        assert_eq!(verdict.started, vec![true, true]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
