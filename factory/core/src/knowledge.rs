//! 受控知识版本。WAL 只存受限词表、来源标识和摘要，不保存工单文本或未验证的 Bundle 内容。
use crate::{
    governance::Action,
    ids::{is_safe_id, is_safe_version},
    roles::RoleKind,
    tickets::TicketStatus,
    wal::FactoryStateSnapshot,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub organization: String,
    pub space_id: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Owner {
    pub organization: String,
    pub space_id: String,
    pub project: String,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Skill,
    Rule,
}
impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Skill => "skill",
            Self::Rule => "rule",
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
    Edit {
        app_id: String,
        resource: String,
        ticket: Option<String>,
    },
    Test,
    Approve,
    Enable,
    Disable,
    Rollback,
}
impl Operation {
    pub fn action(&self) -> Action {
        match self {
            Self::Edit { .. } | Self::Test => Action::KnowledgeEdit,
            Self::Approve => Action::KnowledgeApprove,
            _ => Action::KnowledgePublish,
        }
    }
    pub fn label(&self) -> &'static str {
        match self {
            Self::Edit { .. } => "edit",
            Self::Test => "test",
            Self::Approve => "approve",
            Self::Enable => "enable",
            Self::Disable => "disable",
            Self::Rollback => "rollback",
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub organization: String,
    pub space_id: String,
    pub kind: Kind,
    pub id: String,
    pub version: u64,
    pub op: Operation,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Binding {
    pub app_id: String,
    pub app_version: String,
    pub bundle_digest: String,
    pub resource: String,
    pub digest: String,
    pub ticket: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    CheckScope,
    VerifyEvidence,
    Retest,
    ReviewChanges,
    CheckRollback,
}
impl Step {
    fn text(&self) -> &'static str {
        match self {
            Self::CheckScope => "核对需求范围",
            Self::VerifyEvidence => "核实原始证据",
            Self::Retest => "复测并记录结果",
            Self::ReviewChanges => "复查变更",
            Self::CheckRollback => "确认回退点",
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Skill {
    pub role: RoleKind,
    pub steps: Vec<Step>,
}
impl Skill {
    pub fn render(&self) -> String {
        self.steps
            .iter()
            .map(Step::text)
            .collect::<Vec<_>>()
            .join("，")
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub slot: String,
    pub method: String,
    pub clause: String,
}
impl Rule {
    pub fn denies(&self, slot: &str, method: &str) -> bool {
        self.slot == slot && self.method == method
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Body {
    Skill(Skill),
    Rule(Rule),
}
impl Body {
    pub fn test(kind: Kind, bytes: &[u8]) -> Result<Self, String> {
        let invalid = "技能或规则测试失败";
        match kind {
            Kind::Skill => {
                let s: Skill = serde_json::from_slice(bytes).map_err(|_| invalid)?;
                if !(1..=8).contains(&s.steps.len())
                    || s.render().trim().is_empty()
                    || s.render().len() > 512
                {
                    return Err(invalid.into());
                }
                Ok(Self::Skill(s))
            }
            Kind::Rule => {
                let r: Rule = serde_json::from_slice(bytes).map_err(|_| invalid)?;
                if !is_safe_id(&r.slot, 96)
                    || !is_safe_version(&r.method, 96)
                    || !is_safe_version(&r.clause, 64)
                    || !r.denies(&r.slot, &r.method)
                    || r.denies(&r.slot, "")
                    || r.denies("", &r.method)
                {
                    return Err(invalid.into());
                }
                Ok(Self::Rule(r))
            }
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Resolved,
    Closed,
    RolledBack,
    Retested,
}
impl Outcome {
    // 只投影状态和明确的解决记录前缀，后面的业务信息不进入技能、提示和审计。
    fn from_status(status: &TicketStatus) -> Option<Self> {
        match status {
            TicketStatus::Closed => Some(Self::Closed),
            TicketStatus::Resolved { resolution } => {
                Some(match resolution.split_whitespace().next() {
                    Some("已回退") => Self::RolledBack,
                    Some("复测通过") => Self::Retested,
                    _ => Self::Resolved,
                })
            }
            _ => None,
        }
    }
    pub fn label(&self) -> &'static str {
        match self {
            Self::Closed => "已关闭",
            Self::Resolved => "已解决",
            Self::RolledBack => "已回退",
            Self::Retested => "复测通过",
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Version {
    pub outcome: Option<Outcome>,
    pub owner: Owner,
    pub kind: Kind,
    pub id: String,
    pub version: u64,
    pub binding: Binding,
    pub edited_by: String,
    pub tested: Option<Body>,
    pub approved_by: Option<String>,
    pub enabled_by: Option<String>,
    pub active: bool,
    /// 停用不清除最近生效版。旧快照缺该标记时以活动版或曾启用的最高版为基准。
    #[serde(default)]
    pub last_enabled: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Ledger {
    pub versions: Vec<Version>,
    // 与具体版本分开存储，防止版本丢失后默认为没有强制规则。
    pub mandatory: Vec<(Owner, Pin)>,
    pub contexts: Vec<TaskContext>,
    pub live: BTreeMap<abi::Aid, usize>,
    pub sources: BTreeMap<String, Owner>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Event {
    pub input: Change,
    pub owner: Owner,
    pub actor: String,
    pub binding: Binding,
    pub tested: Option<Body>,
}
impl Ledger {
    pub fn find(&self, owner: &Owner, c: &Change) -> Option<&Version> {
        self.versions.iter().find(|v| {
            &v.owner == owner && v.kind == c.kind && v.id == c.id && v.version == c.version
        })
    }
}
impl FactoryStateSnapshot {
    pub fn apply_knowledge(&mut self, e: &Event) -> Result<bool, String> {
        if e.binding.ticket.as_ref().is_some_and(|id| self.tickets.retired(id)) {
            return Err("来源工单不可用".into());
        }
        self.replay_knowledge(e)
    }

    // 升级前的归档后同名空间可能已登记版本；允许历史日志按原顺序恢复，
    // 但不能把恢复出的旧来源再用于登记、列举或派发。
    pub(crate) fn replay_knowledge(&mut self, e: &Event) -> Result<bool, String> {
        let Event {
            input: c,
            owner,
            actor,
            binding,
            tested,
        } = e;
        if !is_safe_id(&c.id, 64)
            || c.version == 0
            || actor.trim().is_empty()
            || actor.len() > 128
            || owner.organization != c.organization
            || owner.space_id != c.space_id
            || self.spaces.project_of(&c.space_id) != Some(&owner.project)
        {
            return Err("知识版本或作用域无效".into());
        }
        let outcome = match (&binding.ticket, c.kind) {
            (Some(id), Kind::Skill)
                if is_safe_version(id, 64) && self.knowledge.sources.get(id) == Some(owner) =>
            {
                let t = self
                    .tickets
                    .get(id)
                    .filter(|t| t.space_id == c.space_id)
                    .ok_or("来源工单不可用")?;
                // 停用只撤销既有版本，后面仍须校验版本、归属和完整绑定。
                if c.op == Operation::Disable {
                    None
                } else {
                    Some(Outcome::from_status(&t.status).ok_or("来源工单未解决")?)
                }
            }
            (None, Kind::Rule) => None,
            _ => return Err("来源工单不可用".into()),
        };
        let versions = &mut self.knowledge.versions;
        let same = |v: &Version| &v.owner == owner && v.kind == c.kind && v.id == c.id;
        let current = versions.iter().position(|v| same(v) && v.active);
        let index = versions
            .iter()
            .position(|v| same(v) && v.version == c.version);
        if let Operation::Edit {
            app_id,
            resource,
            ticket,
        } = &c.op
        {
            if !is_safe_version(app_id, 128)
                || !is_safe_id(resource, 96)
                || app_id != &binding.app_id
                || resource != &binding.resource
                || ticket != &binding.ticket
            {
                return Err("来源声明无效".into());
            }
            if let Some(i) = index {
                return if versions[i].binding == *binding && versions[i].edited_by == *actor {
                    Ok(false)
                } else {
                    Err("版本已冻结".into())
                };
            }
            if versions.iter().any(|v| same(v) && v.version >= c.version)
                || versions.iter().filter(|v| &v.owner == owner).count() >= 256
            {
                return Err("版本冲突或超限".into());
            }
            versions.push(Version {
                outcome,
                owner: owner.clone(),
                kind: c.kind,
                id: c.id.clone(),
                version: c.version,
                binding: binding.clone(),
                edited_by: actor.clone(),
                tested: None,
                approved_by: None,
                enabled_by: None,
                active: false,
                last_enabled: false,
            });
            return Ok(true);
        }
        let i = index.ok_or("未知版本")?;
        let v = &versions[i];
        if binding != &v.binding {
            return Err("来源版本已变更".into());
        }
        match c.op {
            Operation::Edit { .. } => unreachable!(),
            Operation::Test => {
                let body = tested.as_ref().ok_or("缺少测试结果")?;
                if let Some(old) = &v.tested {
                    return if old == body {
                        Ok(false)
                    } else {
                        Err("结果冲突".into())
                    };
                }
                versions[i].tested = Some(body.clone());
            }
            Operation::Approve => {
                if v.tested.is_none() || v.edited_by == *actor {
                    return Err("须先测试并由独立审批人批准".into());
                }
                if let Some(old) = &v.approved_by {
                    return if old == actor {
                        Ok(false)
                    } else {
                        Err("已经审批".into())
                    };
                }
                versions[i].approved_by = Some(actor.clone());
            }
            Operation::Disable => {
                if !v.active {
                    return if v.enabled_by.is_some() {
                        Ok(false)
                    } else {
                        Err("版本未启用".into())
                    };
                }
                versions[i].last_enabled = true;
                versions[i].active = false;
            }
            Operation::Enable | Operation::Rollback => {
                if v.approved_by.is_none() || v.tested.is_none() {
                    return Err("版本尚未批准".into());
                }
                if v.active {
                    return Ok(false);
                }
                let baseline = current
                    .or_else(|| versions.iter().position(|v| same(v) && v.last_enabled))
                    .or_else(|| {
                        versions
                            .iter()
                            .rposition(|v| same(v) && v.enabled_by.is_some())
                    });
                let downgrade = baseline.is_some_and(|j| versions[j].version > c.version);
                if c.op == Operation::Rollback {
                    if v.enabled_by.is_none() || !downgrade {
                        return Err("只能回滚到曾启用的旧版".into());
                    }
                } else if downgrade {
                    return Err("降版须显式回滚".into());
                }
                if let Some(j) = baseline {
                    versions[j].active = false;
                    versions[j].last_enabled = false;
                }
                versions[i].last_enabled = true;
                versions[i].active = true;
                versions[i].enabled_by = Some(actor.clone());
            }
        }
        if c.kind == Kind::Rule
            && matches!(
                c.op,
                Operation::Enable | Operation::Rollback | Operation::Disable
            )
        {
            self.knowledge
                .mandatory
                .retain(|(o, p)| o != owner || p.id != c.id);
            if versions[i].active {
                self.knowledge
                    .mandatory
                    .push((owner.clone(), versions[i].pin()));
            }
        }
        Ok(true)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct History {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<usize>,
    pub organization: String,
    pub space_id: String,
    pub workflow_id: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Pin {
    pub id: String,
    pub version: u64,
    pub digest: String,
}
impl Version {
    pub fn pin(&self) -> Pin {
        Pin {
            id: self.id.clone(),
            version: self.version,
            digest: self.binding.digest.clone(),
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolPin {
    pub id: String,
    pub version: String,
    pub digest: String,
}
// 反序列化实际 MCP 结果时仅投影溯源和计量字段，丢弃 query、snippet、path 等。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SearchRecord {
    pub index_revision: String,
    pub hits: Vec<Citation>,
    pub retrieval: Retrieval,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Citation {
    pub id: String,
    pub version: u64,
    pub kind: String,
    pub sha256: String,
    pub fragment_id: String,
    pub location: BTreeMap<String, u64>,
    pub extractor_version: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Retrieval {
    pub mode: String,
    pub reason: Option<String>,
    pub candidates: usize,
    pub model: Option<String>,
    pub model_version: Option<String>,
    pub dimensions: Option<u32>,
    pub usage: Usage,
    pub receipt: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Usage {
    NotRequested,
    Settled { input_tokens: u64 },
    Unknown { reconciliation_id: Option<u64> },
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Discarded {
    pub receipt: String,
    pub usage: Usage,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaskContext {
    /// 仅用于对账，不保留检索元数据，也不计入命中。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub discarded: Vec<Discarded>,
    #[serde(default)]
    pub controlled: bool,
    #[serde(default)]
    pub searches: Vec<SearchRecord>,
    /// 派发实例标识，随系统已有的 Agent labels 一同导出，避免 AID 重用串单。
    pub dispatch_id: String,
    pub aid: abi::Aid,
    pub actor: String,
    pub space_id: String,
    pub owner: Option<Owner>,
    pub workflow_id: Option<String>,
    pub role: RoleKind,
    pub stage: crate::roles::Stage,
    pub skills: Vec<Pin>,
    pub rules: Vec<Pin>,
    pub files: Option<crate::snapshot::SnapshotManifest>,
    pub tools: BTreeMap<String, ToolPin>,
}
impl Ledger {
    pub fn task(&self, aid: abi::Aid) -> Option<&TaskContext> {
        self.contexts
            .get(*self.live.get(&aid)?)
            .filter(|c| c.aid == aid)
    }
    pub fn record_discard(&mut self, dispatch: &str, item: &Discarded) -> Result<(), String> {
        // 终审时 AID 可能已经撤销或复用，只按原派发实例归账。
        let invalid = "丢弃回执无效";
        if item.receipt.len() != 32
            || !item
                .receipt
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            || matches!(item.usage, Usage::NotRequested)
        {
            return Err(invalid.into());
        }
        let ctx = self
            .contexts
            .iter_mut()
            .find(|c| {
                c.controlled
                    && c.workflow_id.is_some()
                    && !dispatch.is_empty()
                    && c.dispatch_id == dispatch
            })
            .ok_or(invalid)?;
        if let Some(old) = ctx.discarded.iter().find(|r| r.receipt == item.receipt) {
            return if old == item {
                Ok(())
            } else {
                Err(invalid.into())
            };
        }
        if ctx
            .searches
            .iter()
            .any(|s| s.retrieval.receipt.as_ref() == Some(&item.receipt))
        {
            return Err(invalid.into());
        }
        ctx.discarded.push(item.clone());
        Ok(())
    }
    pub fn record_search(
        &mut self,
        aid: abi::Aid,
        dispatch: &str,
        record: &SearchRecord,
    ) -> Result<(), String> {
        let error = "知识检索回执与派发不符或超限";
        let ctx = self
            .live
            .get(&aid)
            .and_then(|&i| self.contexts.get_mut(i))
            .ok_or(error)?;
        if !ctx.controlled
            || ctx.aid != aid
            || ctx.dispatch_id != dispatch
            || dispatch.is_empty()
            || ctx.owner.is_none()
            || ctx.workflow_id.is_none()
            || !ctx.tools.contains_key("kb.docs")
        {
            return Err(error.into());
        }
        if let Some(receipt) = &record.retrieval.receipt {
            if ctx.discarded.iter().any(|r| &r.receipt == receipt) {
                return Err(error.into());
            }
            if let Some(old) = ctx
                .searches
                .iter()
                .find(|s| s.retrieval.receipt.as_ref() == Some(receipt))
            {
                return if old == record {
                    Ok(())
                } else {
                    Err(error.into())
                };
            }
        }
        if ctx.searches.len() >= 256
            || serde_json::to_vec(&(&ctx.searches, record))
                .map_err(|_| error)?
                .len()
                > 1024 * 1024
        {
            return Err(error.into());
        }
        ctx.searches.push(record.clone());
        Ok(())
    }
    pub fn bind(&mut self, c: &TaskContext, aid: abi::Aid, slots: &[String]) -> Result<(), String> {
        if !c.discarded.is_empty()
            || !c.searches.is_empty()
            || c.aid != aid
            || slots.len() != c.tools.len()
            || slots.iter().any(|s| !c.tools.contains_key(s))
            || (c.owner.is_some() && (c.actor.is_empty() || c.dispatch_id.len() != 64))
            || c.actor.len() > 128
            || c.stage != crate::roles::profile_for(c.role).stage
            || c.owner.as_ref().is_some_and(|o| o.space_id != c.space_id)
        {
            return Err("派发上下文与授权不一致".into());
        }
        self.live.insert(aid, self.contexts.len());
        self.contexts.push(c.clone());
        Ok(())
    }
}
