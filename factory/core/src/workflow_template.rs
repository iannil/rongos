//! 版本化流程模板（07.1）：固定五态仍是默认模板路径（未指定模板的工单不变），
//! 本模块提供显式流程模板的定义、入库校验与实例执行语义。
//!
//! - 模板按（模板 ID, 版本）注册，同 ID 多版本共存；注册/更新落盘前校验，
//!   WAL 重放路径走同一校验。
//! - 入库拒绝悬空边（边 / 必需前驱 / 补偿步骤指向不存在的节点）与无上限回环
//!   （环上任一节点未设最大尝试次数即拒绝；有界的重试环允许）。
//! - 实例执行：必需前驱全部完成的节点就绪、可并行推进；汇合节点等齐全部必需
//!   前驱才就绪。每节点记录尝试号（重试/补偿触发递增）。审批节点完成工作后
//!   进入 `AwaitingApproval` 人工等待（对应五态 `WorkItemStatus::AwaitingApproval`，
//!   门禁与 `may_sign` 独立签署由 daemon 侧同一门禁路径强制）。节点超时只记录
//!   超时事件并触发补偿步骤（或标记待补偿），不自动推进审批。
//! - 分支汇合、超时、重试、重复完成回调（同节点重复回调完成）与补偿各有
//!   `GovernanceAudit` 记录（reason 前缀归档标签，9.05）。

use crate::governance::{Action, GovernanceAudit};
use crate::ids::{is_safe_id, is_safe_version};
use crate::roles::RoleKind;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// 07.1 归档标签：模板执行审计的检索类别，逐字写在 `GovernanceAudit.reason` 开头。
pub const AUDIT_LABEL_TEMPLATE_JOIN: &str = "template-join";
pub const AUDIT_LABEL_TEMPLATE_TIMEOUT: &str = "template-timeout";
pub const AUDIT_LABEL_TEMPLATE_RETRY: &str = "template-retry";
pub const AUDIT_LABEL_TEMPLATE_DUPLICATE: &str = "template-duplicate-callback";
pub const AUDIT_LABEL_TEMPLATE_COMPENSATION: &str = "template-compensation";
/// 07.3 归档标签：观测步骤单独触发（不随链自动推进）
pub const AUDIT_LABEL_TEMPLATE_OBSERVE: &str = "template-observe";
/// 07.3 归档标签：需求变更重开与下游失效（2.04）
pub const AUDIT_LABEL_REQUIREMENT_CHANGE: &str = "requirement-change";

/// 一条有向边：from → to（两端都必须是已声明的步骤节点）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TemplateEdge {
    pub from: String,
    pub to: String,
}

/// 模板步骤节点。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TemplateNodeDef {
    /// 步骤 ID（模板内唯一）
    pub step_id: String,
    /// 步骤名称
    pub name: String,
    /// 必需前驱集合（汇合判据）：全部完成后本节点才就绪；必须逐条声明为入边
    pub required_predecessors: Vec<String>,
    /// 是否人工审批节点：完成工作后进入 AwaitingApproval 人工等待
    #[serde(default)]
    pub requires_approval: bool,
    /// 超时毫秒（可空 = 不设超时；为 Some 时必须大于 0）
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// 超时补偿步骤 ID（可空 = 超时后仅标记待补偿）
    #[serde(default)]
    pub compensation_step: Option<String>,
    /// 最大尝试次数（可空 = 不允许重试；设上限是回环有界的前提）
    #[serde(default)]
    pub max_attempts: Option<u32>,
    /// 执行该步骤的 AI 助手角色（07.3 六助手：可空 = 不绑定助手）。观测类
    /// （`AiObserve`）步骤不随链自动激活，由显式请求单独触发；内部事件的业务
    /// 输入按此字段携带角色标签与预算（1.19 六助手审计还原）。
    #[serde(default)]
    pub role: Option<RoleKind>,
}

/// 版本化流程模板：同 ID 多版本共存，注册/更新落盘前校验。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct WorkflowTemplate {
    pub id: String,
    pub version: String,
    /// 所属组织（可空 = 未挂组织，隔离仍按空间成员关系收口）
    #[serde(default)]
    pub organization: String,
    pub space_id: String,
    pub nodes: Vec<TemplateNodeDef>,
    pub edges: Vec<TemplateEdge>,
}

impl WorkflowTemplate {
    /// 入库校验（注册/更新落盘前与 WAL 重放共用）：
    /// - 标识与字段形状（模板 ID / 版本 / 空间 / 组织 / 步骤 ID / 名称 / 超时 / 尝试上限）；
    /// - 拒绝悬空边：有向边、必需前驱、补偿步骤指向不存在的节点；
    /// - 汇合判据必须落在有向边上（必需前驱需逐条声明为入边），否则图与汇合语义脱节；
    /// - 拒绝无上限回环：环上任一节点未设最大尝试次数即拒绝；环上全部设上限的有界
    ///   重试环允许。
    /// 错误显式携带模板标识与违规边/节点标识。
    pub fn validate(&self) -> Result<(), String> {
        let tag = format!("{}@{}", self.id, self.version);
        if !is_safe_id(&self.id, 64) {
            return Err(format!("非法模板 ID: {:?}", self.id));
        }
        if !is_safe_version(&self.version, 32) {
            return Err(format!("非法模板版本: {:?}", self.version));
        }
        if !is_safe_id(&self.space_id, 48) {
            return Err(format!("模板 {tag} 的空间 ID 非法: {:?}", self.space_id));
        }
        if !self.organization.is_empty() && !is_safe_id(&self.organization, 48) {
            return Err(format!("模板 {tag} 的组织 ID 非法: {:?}", self.organization));
        }
        if self.nodes.is_empty() {
            return Err(format!("模板 {tag} 没有步骤节点"));
        }
        let mut steps = BTreeSet::new();
        for n in &self.nodes {
            if !is_safe_id(&n.step_id, 64) {
                return Err(format!("模板 {tag} 的步骤 ID 非法: {:?}", n.step_id));
            }
            if !steps.insert(n.step_id.as_str()) {
                return Err(format!("模板 {tag} 的步骤 ID 重复: {}", n.step_id));
            }
            if n.name.trim().is_empty() || n.name.len() > 128 {
                return Err(format!("模板 {tag} 步骤 {} 的名称非法: {:?}", n.step_id, n.name));
            }
            if n.timeout_ms == Some(0) {
                return Err(format!("模板 {tag} 步骤 {} 的超时毫秒必须大于 0", n.step_id));
            }
            if n.max_attempts == Some(0) {
                return Err(format!(
                    "模板 {tag} 步骤 {} 的最大尝试次数必须不小于 1（可空 = 不允许重试）",
                    n.step_id
                ));
            }
        }
        let mut edges = BTreeSet::new();
        for e in &self.edges {
            if !steps.contains(e.from.as_str()) {
                return Err(format!("模板 {tag} 拒绝悬空边: {} → {}（起点节点不存在）", e.from, e.to));
            }
            if !steps.contains(e.to.as_str()) {
                return Err(format!("模板 {tag} 拒绝悬空边: {} → {}（终点节点不存在）", e.from, e.to));
            }
            if !edges.insert((e.from.as_str(), e.to.as_str())) {
                return Err(format!("模板 {tag} 的有向边重复: {} → {}", e.from, e.to));
            }
        }
        for n in &self.nodes {
            let mut preds = BTreeSet::new();
            for p in &n.required_predecessors {
                if !steps.contains(p.as_str()) {
                    return Err(format!("模板 {tag} 步骤 {} 的必需前驱不存在: {p}", n.step_id));
                }
                if p == &n.step_id {
                    return Err(format!("模板 {tag} 步骤 {} 以自己为必需前驱", n.step_id));
                }
                if !preds.insert(p.as_str()) {
                    return Err(format!("模板 {tag} 步骤 {} 的必需前驱重复: {p}", n.step_id));
                }
                if !self.edges.iter().any(|e| e.from == *p && e.to == n.step_id) {
                    return Err(format!(
                        "模板 {tag} 步骤 {} 的必需前驱 {p} 未声明为入边（汇合判据必须落在有向边上）",
                        n.step_id
                    ));
                }
            }
        }
        for n in &self.nodes {
            if let Some(c) = &n.compensation_step {
                if !steps.contains(c.as_str()) {
                    return Err(format!("模板 {tag} 步骤 {} 的补偿步骤不存在: {c}", n.step_id));
                }
                if c == &n.step_id {
                    return Err(format!("模板 {tag} 步骤 {} 的补偿步骤不能是自身", n.step_id));
                }
            }
        }
        for cycle in self.cyclic_components() {
            if let Some(bare) = cycle.iter().find(|s| self.node_def(s).is_some_and(|n| n.max_attempts.is_none())) {
                return Err(format!(
                    "模板 {tag} 拒绝无上限回环: 环 {:?} 中节点 {bare} 未设最大尝试次数（有界重试环需环上全部节点设上限）",
                    cycle
                ));
            }
        }
        Ok(())
    }

    /// 按步骤 ID 取节点定义（审计还原/事件构造按角色归属用）。
    pub fn node_def(&self, step: &str) -> Option<&TemplateNodeDef> {
        self.nodes.iter().find(|n| n.step_id == step)
    }

    /// 被任何节点引用为补偿步骤的步骤集合：这些节点不参与就绪激活
    /// （入口激活与汇合激活都不触发它们），只在超时补偿时被触发执行。
    fn compensation_targets(&self) -> BTreeSet<String> {
        self.nodes
            .iter()
            .filter_map(|n| n.compensation_step.clone())
            .collect()
    }

    /// 边邻接表（BTreeMap/BTreeSet 保证遍历顺序确定）
    fn adjacency(&self) -> BTreeMap<&str, BTreeSet<&str>> {
        let mut adj: BTreeMap<&str, BTreeSet<&str>> =
            self.nodes.iter().map(|n| (n.step_id.as_str(), BTreeSet::new())).collect();
        for e in &self.edges {
            if let Some(set) = adj.get_mut(e.from.as_str()) {
                set.insert(e.to.as_str());
            }
        }
        adj
    }

    /// Tarjan 强连通分量（迭代式，防深图栈溢出）：返回所有“真环”分量
    /// （大小 > 1，或带自环的单点），每个分量内按步骤 ID 排序。
    fn cyclic_components(&self) -> Vec<Vec<String>> {
        let adj = self.adjacency();
        let mut index: BTreeMap<&str, usize> = BTreeMap::new();
        let mut low: BTreeMap<&str, usize> = BTreeMap::new();
        let mut tarjan_stack: Vec<&str> = Vec::new();
        let mut on_stack: BTreeSet<&str> = BTreeSet::new();
        let mut next_index = 0usize;
        let mut out = Vec::new();
        for root in adj.keys().copied().collect::<Vec<_>>() {
            if index.contains_key(root) {
                continue;
            }
            let root_nbrs: Vec<&str> = adj[&root].iter().copied().collect();
            index.insert(root, next_index);
            low.insert(root, next_index);
            next_index += 1;
            tarjan_stack.push(root);
            on_stack.insert(root);
            // 帧：(节点, 邻居表, 已处理的邻居数)
            let mut frames: Vec<(&str, Vec<&str>, usize)> = vec![(root, root_nbrs, 0)];
            while let Some(frame) = frames.last_mut() {
                if frame.2 < frame.1.len() {
                    let w = frame.1[frame.2];
                    frame.2 += 1;
                    if !index.contains_key(w) {
                        index.insert(w, next_index);
                        low.insert(w, next_index);
                        next_index += 1;
                        tarjan_stack.push(w);
                        on_stack.insert(w);
                        let w_nbrs: Vec<&str> = adj[&w].iter().copied().collect();
                        frames.push((w, w_nbrs, 0));
                    } else if on_stack.contains(w) {
                        let iw = index[&w];
                        if iw < low[frame.0] {
                            low.insert(frame.0, iw);
                        }
                    }
                    continue;
                }
                let v = frame.0;
                frames.pop();
                if let Some(parent) = frames.last_mut() {
                    let lv = low[&v];
                    let lp = low[&parent.0];
                    if lv < lp {
                        low.insert(parent.0, lv);
                    }
                }
                if low[&v] == index[&v] {
                    let mut component: Vec<String> = Vec::new();
                    while let Some(w) = tarjan_stack.pop() {
                        on_stack.remove(w);
                        component.push(w.to_string());
                        if w == v {
                            break;
                        }
                    }
                    let cyclic = component.len() > 1 || adj[&v].contains(&v);
                    if cyclic {
                        component.sort();
                        out.push(component);
                    }
                }
            }
        }
        out
    }
}

/// 模板注册表：按 "模板ID@版本" 复合键保存（ID 与版本字符集都不含 `@`，无歧义）。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateStore {
    templates: BTreeMap<String, WorkflowTemplate>,
}

impl TemplateStore {
    /// 注册（或更新）一个模板：先过完整入库校验，通过才落进注册表。
    /// 同（模板 ID, 版本）再次注册按最新定义替换（发布有版本的流程）。
    pub fn register(&mut self, template: WorkflowTemplate) -> Result<WorkflowTemplate, String> {
        template.validate()?;
        let key = format!("{}@{}", template.id, template.version);
        self.templates.insert(key, template.clone());
        Ok(template)
    }

    pub fn get(&self, id: &str, version: &str) -> Option<&WorkflowTemplate> {
        self.templates.get(&format!("{id}@{version}"))
    }

    /// 按 "模板ID@版本" 复合键解析（审计目标 `template:<id>@<version>` 反查空间用）
    pub fn resolve(&self, id_at_version: &str) -> Option<&WorkflowTemplate> {
        self.templates.get(id_at_version)
    }

    /// 同一模板 ID 的全部版本（按复合键顺序）
    pub fn versions_of(&self, id: &str) -> Vec<&WorkflowTemplate> {
        let prefix = format!("{id}@");
        self.templates
            .iter()
            .filter(|(key, _)| key.strip_prefix(&prefix).is_some())
            .map(|(_, t)| t)
            .collect()
    }

    pub fn list(&self) -> Vec<&WorkflowTemplate> {
        self.templates.values().collect()
    }
}

/// 实例中一个步骤的执行状态。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TemplateNodeStatus {
    /// 等待必需前驱完成（补偿步骤则等待被触发）
    Pending,
    /// 当前尝试在执行
    Running,
    /// 人工等待：审批节点完成工作后等待放行（对应五态 `WorkItemStatus::AwaitingApproval`）
    AwaitingApproval,
    /// 当前尝试已超时（等待补偿或重试）
    TimedOut,
    /// 07.3 已失效：上游需求变更（2.04）令本步骤已执行/在途的成果不再有效，
    /// 等必需前驱重新等齐后按递增尝试号重跑；失效即作废待审的审批门禁
    /// （重新工作后须重新 may_sign 审批）
    Stale,
    Completed,
}

impl TemplateNodeStatus {
    /// 错误与审计消息里的中文状态名
    pub fn label(&self) -> &'static str {
        match self {
            TemplateNodeStatus::Pending => "等待必需前驱",
            TemplateNodeStatus::Running => "执行中",
            TemplateNodeStatus::AwaitingApproval => "人工等待",
            TemplateNodeStatus::TimedOut => "已超时",
            TemplateNodeStatus::Stale => "已失效（上游变更）",
            TemplateNodeStatus::Completed => "已完成",
        }
    }
}

/// 实例中一个步骤的执行记录。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct NodeInstance {
    pub step_id: String,
    /// 尝试号：入口/汇合激活为 1；重试与补偿触发（再次执行）递增
    pub attempt: u32,
    pub status: TemplateNodeStatus,
    /// 当前尝试开始时刻（超时判定基准；Pending 为 0）
    pub started_at_ms: u64,
    /// 超时且未触发补偿步骤（无补偿步骤，或补偿步骤无法再次执行）→ 待补偿标记
    pub needs_compensation: bool,
}

/// 模板实例内的过程事件（汇合/超时/重试/补偿/审批等）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TemplateEvent {
    pub step_id: String,
    pub action: String,
    pub detail: String,
    pub ts_ms: u64,
}

/// 模板实例：创建时把模板定义钉进实例（之后同版本模板更新不影响已建实例），
/// 并记录提交人（author，创建实例的认证主体；审批节点独立签署 `may_sign` 的
/// 比对对象，空串按无作者处理——may_sign 恒假）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TemplateInstance {
    pub instance_id: String,
    #[serde(default)]
    pub author: String,
    pub template: WorkflowTemplate,
    pub nodes: BTreeMap<String, NodeInstance>,
    pub events: Vec<TemplateEvent>,
    pub audits: Vec<GovernanceAudit>,
    pub created_at_ms: u64,
    pub completed_at_ms: Option<u64>,
}

impl TemplateInstance {
    /// 实例持久化校验（daemon live 路径与 WAL 快照重放共用同一函数）：
    /// 实例 ID / 提交人形状、内嵌模板过入库校验、节点表与模板步骤一一对应、
    /// 尝试号与状态/时间字段自洽、收口时间与完成度不矛盾。
    pub fn validate(&self) -> Result<(), String> {
        if !is_safe_id(&self.instance_id, 64) {
            return Err(format!("非法模板实例 ID: {:?}", self.instance_id));
        }
        if self.author.len() > 64 {
            return Err(format!("模板实例 {} 的提交人名非法: {:?}", self.instance_id, self.author));
        }
        self.template.validate()?;
        if self.nodes.len() != self.template.nodes.len() {
            return Err(format!(
                "模板实例 {} 的节点数与模板 {}@{} 不一致: {} ≠ {}",
                self.instance_id,
                self.template.id,
                self.template.version,
                self.nodes.len(),
                self.template.nodes.len()
            ));
        }
        for def in &self.template.nodes {
            let Some(ni) = self.nodes.get(&def.step_id) else {
                return Err(format!("模板实例 {} 缺步骤节点: {}", self.instance_id, def.step_id));
            };
            if ni.step_id != def.step_id {
                return Err(format!(
                    "模板实例 {} 步骤 {} 的节点标识不一致: {}",
                    self.instance_id, def.step_id, ni.step_id
                ));
            }
            match ni.status {
                TemplateNodeStatus::Pending => {
                    if ni.attempt != 0 || ni.started_at_ms != 0 || ni.needs_compensation {
                        return Err(format!(
                            "模板实例 {} 步骤 {} 处于等待必需前驱态却带执行痕迹（尝试 {}，开始 {}，待补偿 {}）",
                            self.instance_id, ni.step_id, ni.attempt, ni.started_at_ms, ni.needs_compensation
                        ));
                    }
                }
                TemplateNodeStatus::Running
                | TemplateNodeStatus::AwaitingApproval
                | TemplateNodeStatus::TimedOut
                | TemplateNodeStatus::Stale
                | TemplateNodeStatus::Completed => {
                    if ni.attempt == 0 {
                        return Err(format!(
                            "模板实例 {} 步骤 {} 已{}却无尝试号",
                            self.instance_id, ni.step_id, ni.status.label()
                        ));
                    }
                    if ni.needs_compensation && ni.status != TemplateNodeStatus::TimedOut {
                        return Err(format!(
                            "模板实例 {} 步骤 {} 只有超时态才能带待补偿标记（当前{}）",
                            self.instance_id, ni.step_id, ni.status.label()
                        ));
                    }
                }
            }
        }
        if self.completed_at_ms.is_some() && !self.instance_complete() {
            return Err(format!("模板实例 {} 标了收口时间但仍有未完成步骤", self.instance_id));
        }
        Ok(())
    }

    /// 按模板建实例：先过模板校验，必需前驱为空且不是补偿目标的节点就地绪激活
    /// （尝试号 1）。返回的实例已内嵌模板定义（版本钉死）。
    pub fn start(template: WorkflowTemplate, instance_id: &str, author: &str, now_ms: u64) -> Result<Self, String> {
        template.validate()?;
        if !is_safe_id(instance_id, 64) {
            return Err(format!("非法模板实例 ID: {instance_id:?}"));
        }
        if author.len() > 64 {
            return Err(format!("模板实例 {instance_id} 的提交人名非法: {author:?}"));
        }
        let nodes: BTreeMap<String, NodeInstance> = template
            .nodes
            .iter()
            .map(|def| {
                (
                    def.step_id.clone(),
                    NodeInstance {
                        step_id: def.step_id.clone(),
                        attempt: 0,
                        status: TemplateNodeStatus::Pending,
                        started_at_ms: 0,
                        needs_compensation: false,
                    },
                )
            })
            .collect();
        let mut inst = Self {
            instance_id: instance_id.to_string(),
            author: author.to_string(),
            template,
            nodes,
            events: Vec::new(),
            audits: Vec::new(),
            created_at_ms: now_ms,
            completed_at_ms: None,
        };
        // 入口激活不产生汇合审计（此时没有任何必需前驱完成）；actor 留空
        inst.activate_ready(now_ms, "");
        Ok(inst)
    }

    /// 完成回调：Running 节点完成当前尝试；审批节点转人工等待。
    /// 已完成节点的重复回调被拒并留审计（9.05 重复回调）。返回本次激活的就绪步骤。
    pub fn complete_node(&mut self, step_id: &str, now_ms: u64, actor: &str) -> Result<Vec<String>, String> {
        let Some((status, attempt)) = self.nodes.get(step_id).map(|ni| (ni.status.clone(), ni.attempt)) else {
            return Err(format!("实例 {} 没有步骤 {step_id}", self.instance_id));
        };
        let tag = format!("{}@{}", self.template.id, self.template.version);
        match status {
            TemplateNodeStatus::Completed => {
                self.audit(
                    actor,
                    false,
                    AUDIT_LABEL_TEMPLATE_DUPLICATE,
                    step_id,
                    format!("重复完成回调: 步骤 {step_id} 已完成（第 {attempt} 次尝试），本次回调被拒"),
                );
                return Err(format!("拒绝重复完成回调: 步骤 {step_id} 已完成（实例 {}，模板 {tag}）", self.instance_id));
            }
            TemplateNodeStatus::AwaitingApproval => {
                return Err(format!(
                    "步骤 {step_id} 正在{}，完成回调需先经审批放行（实例 {}）",
                    status.label(),
                    self.instance_id
                ));
            }
            TemplateNodeStatus::Pending => {
                return Err(format!(
                    "步骤 {step_id} 尚未{}，完成回调被拒（实例 {}）",
                    status.label(),
                    self.instance_id
                ));
            }
            TemplateNodeStatus::TimedOut => {
                return Err(format!(
                    "步骤 {step_id} 当前尝试{}，需完成补偿并重试后再回调完成（实例 {}）",
                    status.label(),
                    self.instance_id
                ));
            }
            TemplateNodeStatus::Stale => {
                return Err(format!(
                    "步骤 {step_id} 已{}，需等必需前驱重新等齐后按依赖序重跑（实例 {}）",
                    status.label(),
                    self.instance_id
                ));
            }
            TemplateNodeStatus::Running => {}
        }
        let Some(def) = self.template.node_def(step_id) else {
            return Err(format!("实例 {} 的步骤 {step_id} 缺模板定义（内部不一致）", self.instance_id));
        };
        if def.requires_approval {
            if let Some(ni) = self.nodes.get_mut(step_id) {
                ni.status = TemplateNodeStatus::AwaitingApproval;
            }
            self.event(
                step_id,
                "await_approval",
                format!("第 {attempt} 次尝试工作完成，进入人工等待（AwaitingApproval）"),
                now_ms,
            );
            return Ok(Vec::new());
        }
        self.finish_node(step_id, now_ms, actor, "complete", format!("第 {attempt} 次尝试完成"))
    }

    /// 人工审批放行：仅 AwaitingApproval 节点可放行，放行即完成并按必需前驱汇合。
    /// 独立签署（`may_sign`）由 daemon 侧同一门禁路径强制，这里只管实例状态。
    pub fn approve_node(&mut self, step_id: &str, now_ms: u64, actor: &str) -> Result<Vec<String>, String> {
        match self.nodes.get(step_id).map(|ni| ni.status.clone()) {
            None => Err(format!("实例 {} 没有步骤 {step_id}", self.instance_id)),
            Some(TemplateNodeStatus::AwaitingApproval) => {
                self.finish_node(step_id, now_ms, actor, "approve", format!("人工审批放行（审批人 {actor}）"))
            }
            Some(other) => Err(format!(
                "仅人工等待（AwaitingApproval）的步骤可审批放行，{step_id} 当前{}（实例 {}）",
                other.label(),
                self.instance_id
            )),
        }
    }

    /// 重试：Running / TimedOut 节点按 max_attempts 上限再执行一次（尝试号递增）。
    pub fn retry_node(&mut self, step_id: &str, now_ms: u64, actor: &str) -> Result<(), String> {
        let Some((status, attempt)) = self.nodes.get(step_id).map(|ni| (ni.status.clone(), ni.attempt)) else {
            return Err(format!("实例 {} 没有步骤 {step_id}", self.instance_id));
        };
        match status {
            TemplateNodeStatus::Running | TemplateNodeStatus::TimedOut => {}
            other => {
                return Err(format!(
                    "仅执行中或已超时的步骤可重试，{step_id} 当前{}（实例 {}）",
                    other.label(),
                    self.instance_id
                ));
            }
        }
        let Some(def) = self.template.node_def(step_id) else {
            return Err(format!("实例 {} 的步骤 {step_id} 缺模板定义（内部不一致）", self.instance_id));
        };
        let Some(max) = def.max_attempts else {
            return Err(format!("步骤 {step_id} 未设最大尝试次数，不允许重试（实例 {}）", self.instance_id));
        };
        if attempt >= max {
            return Err(format!(
                "步骤 {step_id} 已达最大尝试次数 {max}，拒绝重试（实例 {}）",
                self.instance_id
            ));
        }
        if let Some(ni) = self.nodes.get_mut(step_id) {
            ni.attempt = attempt + 1;
            ni.status = TemplateNodeStatus::Running;
            ni.started_at_ms = now_ms;
            ni.needs_compensation = false;
        }
        self.event(step_id, "retry", format!("重试：第 {attempt} → {} 次尝试", attempt + 1), now_ms);
        self.audit(
            actor,
            true,
            AUDIT_LABEL_TEMPLATE_RETRY,
            step_id,
            format!("重试步骤 {step_id}：第 {attempt} → {} 次尝试", attempt + 1),
        );
        Ok(())
    }

    /// 07.3 观测步骤单独触发：观测类（`role = AiObserve`）步骤不随链自动激活
    /// （`activate_ready` 跳过它们），只能由此显式触发——Pending（首次）或
    /// Stale（上游变更失效后）就地转 Running，尝试号递增。非观测步骤、不存在的
    /// 步骤或已推进（Running/等待审批/超时/已完成）的步骤拒绝。
    pub fn observe_node(&mut self, step_id: &str, now_ms: u64, actor: &str) -> Result<(), String> {
        let Some(def) = self.template.node_def(step_id) else {
            return Err(format!("实例 {} 没有步骤 {step_id}", self.instance_id));
        };
        if def.role != Some(RoleKind::AiObserve) {
            return Err(format!(
                "步骤 {step_id} 不是观测类（ai-observe）步骤，不得单独触发（实例 {}）",
                self.instance_id
            ));
        }
        let Some((status, attempt)) = self.nodes.get(step_id).map(|ni| (ni.status.clone(), ni.attempt)) else {
            return Err(format!("实例 {} 没有步骤 {step_id}", self.instance_id));
        };
        match status {
            TemplateNodeStatus::Pending | TemplateNodeStatus::Stale => {
                if let Some(ni) = self.nodes.get_mut(step_id) {
                    ni.attempt = attempt + 1;
                    ni.status = TemplateNodeStatus::Running;
                    ni.started_at_ms = now_ms;
                    ni.needs_compensation = false;
                }
                self.event(
                    step_id,
                    "observe",
                    format!("观测步骤单独触发（第 {} 次尝试）", attempt + 1),
                    now_ms,
                );
                self.audit(
                    actor,
                    true,
                    AUDIT_LABEL_TEMPLATE_OBSERVE,
                    step_id,
                    format!("单独触发观测步骤 {step_id}（第 {} 次尝试，不随链自动推进）", attempt + 1),
                );
                Ok(())
            }
            other => Err(format!(
                "仅等待前驱或已失效的观测步骤可单独触发，{step_id} 当前{}（实例 {}）",
                other.label(),
                self.instance_id
            )),
        }
    }

    /// 07.3 需求变更重开（2.04）：重开本步骤（尝试号递增、就地转 Running），
    /// 并沿模板依赖边把全部可达下游标记失效（Stale）——已执行或在途的成果对
    /// 变更后的上游输入不再有效：等待中的审批门禁作废（作废后重新工作完成须
    /// 重新 may_sign 审批），已完成的按依赖序重跑（必需前驱重新等齐后以递增
    /// 尝试号再激活，与首跑不同幂等键、派生不同事件 ID）。Pending 下游（从未
    /// 执行）无需失效。返回被标记失效的下游步骤（按步骤 ID 序）。
    pub fn change_node(&mut self, step_id: &str, now_ms: u64, actor: &str) -> Result<Vec<String>, String> {
        let Some((status, attempt)) =
            self.nodes.get(step_id).map(|ni| (ni.status.clone(), ni.attempt))
        else {
            return Err(format!("实例 {} 没有步骤 {step_id}", self.instance_id));
        };
        if matches!(status, TemplateNodeStatus::Pending) {
            return Err(format!(
                "步骤 {step_id} 尚未执行过，无需变更重开（实例 {}）",
                self.instance_id
            ));
        }
        // 沿有向边收集全部可达下游（邻接表按 BTreeMap/BTreeSet 确定序遍历）
        let adjacency = self.template.adjacency();
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        let mut queue: Vec<&str> = vec![step_id];
        while let Some(current) = queue.pop() {
            if let Some(nexts) = adjacency.get(current) {
                for next in nexts {
                    if seen.insert(next) {
                        queue.push(next);
                    }
                }
            }
        }
        seen.remove(step_id);
        // 只读筛选需失效的下游（从未执行的 Pending 无需失效），再统一改状态
        let stale: Vec<String> = seen
            .into_iter()
            .filter(|step| {
                self.nodes.get(*step).is_some_and(|ni| ni.status != TemplateNodeStatus::Pending)
            })
            .map(str::to_string)
            .collect();
        if let Some(ni) = self.nodes.get_mut(step_id) {
            ni.attempt = attempt + 1;
            ni.status = TemplateNodeStatus::Running;
            ni.started_at_ms = now_ms;
            ni.needs_compensation = false;
        }
        self.event(
            step_id,
            "change",
            format!("变更重开：第 {attempt} → {} 次尝试，下游 {stale:?} 标记失效", attempt + 1),
            now_ms,
        );
        self.audit(
            actor,
            true,
            AUDIT_LABEL_REQUIREMENT_CHANGE,
            step_id,
            format!(
                "变更重开步骤 {step_id}（第 {attempt} → {} 次尝试），按依赖边标记 {} 个下游失效",
                attempt + 1,
                stale.len()
            ),
        );
        for step in &stale {
            let finished_attempt = self.nodes.get(step).map(|ni| ni.attempt).unwrap_or(0);
            if let Some(ni) = self.nodes.get_mut(step) {
                ni.status = TemplateNodeStatus::Stale;
                ni.started_at_ms = 0;
                ni.needs_compensation = false;
            }
            self.event(
                step,
                "stale",
                format!("上游 {step_id} 变更，第 {finished_attempt} 次尝试的成果失效（等待按依赖序重跑）"),
                now_ms,
            );
            self.audit(
                actor,
                true,
                AUDIT_LABEL_REQUIREMENT_CHANGE,
                step,
                format!(
                    "上游 {step_id} 变更，步骤 {step} 失效（第 {finished_attempt} 次尝试的成果与待审门禁不再有效，需按依赖序重跑并重新审批）"
                ),
            );
        }
        // 重开打破完成态：实例收口时间随之作废（重跑全部完成后重新收口）
        if self.completed_at_ms.is_some() && !self.instance_complete() {
            self.completed_at_ms = None;
        }
        Ok(stale)
    }

    /// 超时巡检：Running / AwaitingApproval 且超过 timeout_ms 的节点记超时事件与审计，
    /// 触发其补偿步骤（或标记待补偿）。超时不自动推进审批：等待审批的节点超时后
    /// 同样只进入 TimedOut，不视为放行。返回本轮判定超时的步骤 ID。
    pub fn check_timeouts(&mut self, now_ms: u64, actor: &str) -> Vec<String> {
        // 只读筛选后统一改状态：超时判定只认当前尝试（started_at_ms 起算）
        let due: Vec<(String, u32, u64, u64, Option<String>)> = self
            .template
            .nodes
            .iter()
            .filter_map(|def| {
                let timeout = def.timeout_ms?;
                let ni = self.nodes.get(&def.step_id)?;
                if !matches!(ni.status, TemplateNodeStatus::Running | TemplateNodeStatus::AwaitingApproval) {
                    return None;
                }
                let elapsed = now_ms.saturating_sub(ni.started_at_ms);
                (elapsed >= timeout)
                    .then(|| (def.step_id.clone(), ni.attempt, elapsed, timeout, def.compensation_step.clone()))
            })
            .collect();
        let mut timed_out = Vec::new();
        for (step, attempt, elapsed, timeout, compensation) in due {
            timed_out.push(step.clone());
            if let Some(ni) = self.nodes.get_mut(&step) {
                ni.status = TemplateNodeStatus::TimedOut;
            }
            self.event(
                &step,
                "timeout",
                format!("第 {attempt} 次尝试超时（{elapsed}ms ≥ {timeout}ms）"),
                now_ms,
            );
            match compensation {
                Some(comp) => {
                    self.audit(
                        actor,
                        true,
                        AUDIT_LABEL_TEMPLATE_TIMEOUT,
                        &step,
                        format!("步骤 {step} 第 {attempt} 次尝试超时（{elapsed}ms ≥ {timeout}ms），触发补偿步骤 {comp}"),
                    );
                    self.trigger_compensation(&step, &comp, now_ms, actor);
                }
                None => {
                    if let Some(ni) = self.nodes.get_mut(&step) {
                        ni.needs_compensation = true;
                    }
                    self.audit(
                        actor,
                        true,
                        AUDIT_LABEL_TEMPLATE_TIMEOUT,
                        &step,
                        format!("步骤 {step} 第 {attempt} 次尝试超时（{elapsed}ms ≥ {timeout}ms），无补偿步骤，标记待补偿"),
                    );
                }
            }
        }
        timed_out
    }

    /// 触发补偿步骤：Pending 直接执行（第 1 次尝试）；已完成/已超时的补偿步骤按其
    /// max_attempts 上限再次执行（尝试号递增）；正在执行的不重复触发。
    /// 无法再次执行时把被补偿步骤标记待补偿。
    fn trigger_compensation(&mut self, for_step: &str, comp: &str, now_ms: u64, actor: &str) {
        let Some((status, current_attempt)) = self.nodes.get(comp).map(|ni| (ni.status.clone(), ni.attempt)) else {
            return; // 模板校验保证补偿步骤存在；这里防御性直接返回
        };
        match status {
            TemplateNodeStatus::Pending => {
                if let Some(ni) = self.nodes.get_mut(comp) {
                    ni.attempt = 1;
                    ni.status = TemplateNodeStatus::Running;
                    ni.started_at_ms = now_ms;
                }
                self.event(comp, "compensate", format!("为步骤 {for_step} 的超时触发补偿（第 1 次尝试）"), now_ms);
                self.audit(
                    actor,
                    true,
                    AUDIT_LABEL_TEMPLATE_COMPENSATION,
                    comp,
                    format!("步骤 {for_step} 超时，触发补偿步骤 {comp}（第 1 次尝试）"),
                );
            }
            TemplateNodeStatus::Completed | TemplateNodeStatus::TimedOut => {
                let current = current_attempt;
                let max = self.template.node_def(comp).and_then(|def| def.max_attempts);
                if max.is_some_and(|m| current < m) {
                    if let Some(ni) = self.nodes.get_mut(comp) {
                        ni.attempt = current + 1;
                        ni.status = TemplateNodeStatus::Running;
                        ni.started_at_ms = now_ms;
                    }
                    self.event(
                        comp,
                        "compensate",
                        format!("为步骤 {for_step} 的超时再次触发补偿（第 {} 次尝试）", current + 1),
                        now_ms,
                    );
                    self.audit(
                        actor,
                        true,
                        AUDIT_LABEL_TEMPLATE_COMPENSATION,
                        comp,
                        format!("步骤 {for_step} 超时，补偿步骤 {comp} 再次执行（第 {} 次尝试）", current + 1),
                    );
                } else {
                    if let Some(ni) = self.nodes.get_mut(for_step) {
                        ni.needs_compensation = true;
                    }
                    self.audit(
                        actor,
                        false,
                        AUDIT_LABEL_TEMPLATE_COMPENSATION,
                        comp,
                        format!(
                            "步骤 {for_step} 超时，补偿步骤 {comp} 无法再次执行（未设最大尝试次数或已达上限），{for_step} 标记待补偿"
                        ),
                    );
                }
            }
            TemplateNodeStatus::Running | TemplateNodeStatus::AwaitingApproval => {
                self.audit(
                    actor,
                    true,
                    AUDIT_LABEL_TEMPLATE_COMPENSATION,
                    comp,
                    format!("步骤 {for_step} 超时，补偿步骤 {comp} 正在执行，不重复触发"),
                );
            }
            // 已失效（上游变更）的补偿步骤等待按依赖序重跑，不在超时路径重复触发
            TemplateNodeStatus::Stale => {
                self.audit(
                    actor,
                    true,
                    AUDIT_LABEL_TEMPLATE_COMPENSATION,
                    comp,
                    format!("步骤 {for_step} 超时，补偿步骤 {comp} 已失效（上游变更），等待按依赖序重跑"),
                );
            }
        }
    }

    /// 完成一个节点并传播就绪：记录事件、尝试收口、激活等齐必需前驱的节点。
    fn finish_node(&mut self, step_id: &str, now_ms: u64, actor: &str, action: &str, detail: String) -> Result<Vec<String>, String> {
        if let Some(ni) = self.nodes.get_mut(step_id) {
            ni.status = TemplateNodeStatus::Completed;
        }
        self.event(step_id, action, detail, now_ms);
        if self.instance_complete() {
            self.completed_at_ms = Some(now_ms);
        }
        Ok(self.activate_ready(now_ms, actor))
    }

    /// 激活就绪的 Pending/Stale 节点（补偿目标与观测类步骤不参与自动激活）：
    /// 必需前驱全部完成的节点就地绪，尝试号 = 已用尝试号 + 1（首次激活 0 → 1；
    /// Stale 重跑 k → k+1，重跑与首跑不同幂等键、派生不同事件 ID）。多必需前驱
    /// （≥2）的激活是分支汇合点，记汇合审计。返回激活的步骤（声明顺序）。
    /// 观测类（`AiObserve`）步骤即使前驱等齐也不自动激活——由 `observe_node`
    /// 显式单独触发（07.3：观测不随链自动推进）。
    fn activate_ready(&mut self, now_ms: u64, actor: &str) -> Vec<String> {
        let compensation_targets = self.template.compensation_targets();
        // 先做只读筛选，再统一改状态，避免边遍历边改
        let ready: Vec<(String, Vec<String>, u32)> = self
            .template
            .nodes
            .iter()
            .filter(|def| !compensation_targets.contains(&def.step_id))
            .filter(|def| def.role != Some(RoleKind::AiObserve))
            .filter(|def| {
                self.nodes.get(&def.step_id).is_some_and(|ni| {
                    matches!(ni.status, TemplateNodeStatus::Pending | TemplateNodeStatus::Stale)
                })
            })
            .filter(|def| {
                def.required_predecessors
                    .iter()
                    .all(|p| self.nodes.get(p).is_some_and(|n| n.status == TemplateNodeStatus::Completed))
            })
            .map(|def| {
                let attempt = self.nodes.get(&def.step_id).map(|ni| ni.attempt).unwrap_or(0);
                (def.step_id.clone(), def.required_predecessors.clone(), attempt)
            })
            .collect();
        let mut activated = Vec::new();
        for (step, preds, attempt) in ready {
            if let Some(ni) = self.nodes.get_mut(&step) {
                ni.attempt = attempt + 1;
                ni.status = TemplateNodeStatus::Running;
                ni.started_at_ms = now_ms;
            }
            match preds.len() {
                0 => {
                    self.event(&step, "start", "就绪启动（无必需前驱）".into(), now_ms);
                }
                1 => {
                    let pred = preds[0].clone();
                    self.event(&step, "ready", format!("必需前驱 {pred} 已完成，就绪"), now_ms);
                }
                _ => {
                    self.event(&step, "join", format!("必需前驱 {preds:?} 已全部完成，汇合就绪"), now_ms);
                    self.audit(
                        actor,
                        true,
                        AUDIT_LABEL_TEMPLATE_JOIN,
                        &step,
                        format!("分支汇合: 步骤 {step} 等齐全部必需前驱 {preds:?}，进入执行"),
                    );
                }
            }
            activated.push(step);
        }
        activated
    }

    /// 实例收口判定：全部节点完成即收口；从未被触发的补偿步骤（仍 Pending）不阻塞，
    /// 已被触发的补偿步骤必须执行完。
    fn instance_complete(&self) -> bool {
        let compensation_targets = self.template.compensation_targets();
        self.nodes.values().all(|ni| match ni.status {
            TemplateNodeStatus::Completed => true,
            TemplateNodeStatus::Pending => compensation_targets.contains(&ni.step_id),
            _ => false,
        })
    }

    fn event(&mut self, step_id: &str, action: &str, detail: String, ts_ms: u64) {
        self.events.push(TemplateEvent {
            step_id: step_id.to_string(),
            action: action.to_string(),
            detail,
            ts_ms,
        });
    }

    /// 模板执行审计：target 形如 `template:<模板ID>@<版本>#<步骤ID>`，reason 以归档标签开头
    fn audit(&mut self, actor: &str, allowed: bool, label: &str, step: &str, reason: String) {
        self.audits.push(GovernanceAudit {
            actor: actor.to_string(),
            actor_role: None,
            action: Action::WorkflowAdvance,
            target: format!("template:{}@{}#{step}", self.template.id, self.template.version),
            allowed,
            reason: format!("{label}: {reason}"),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACTOR: &str = "driver";
    const AUTHOR: &str = "author";

    fn node(step: &str, preds: &[&str]) -> TemplateNodeDef {
        TemplateNodeDef {
            step_id: step.into(),
            name: format!("步骤 {step}"),
            required_predecessors: preds.iter().map(|s| (*s).to_string()).collect(),
            requires_approval: false,
            timeout_ms: None,
            compensation_step: None,
            max_attempts: None,
            role: None,
        }
    }

    fn edge(from: &str, to: &str) -> TemplateEdge {
        TemplateEdge { from: from.into(), to: to.into() }
    }

    fn template(id: &str, version: &str, nodes: Vec<TemplateNodeDef>, edges: Vec<TemplateEdge>) -> WorkflowTemplate {
        WorkflowTemplate {
            id: id.into(),
            version: version.into(),
            organization: "alpha".into(),
            space_id: "proj-a".into(),
            nodes,
            edges,
        }
    }

    /// 菱形并行模板：start → (left|right 并行) → join(必需前驱 left+right) → final
    fn diamond() -> WorkflowTemplate {
        template(
            "tpl",
            "1.0.0",
            vec![
                node("start", &[]),
                node("left", &["start"]),
                node("right", &["start"]),
                node("join", &["left", "right"]),
                node("final", &["join"]),
            ],
            vec![
                edge("start", "left"),
                edge("start", "right"),
                edge("left", "join"),
                edge("right", "join"),
                edge("join", "final"),
            ],
        )
    }

    fn status_of<'a>(inst: &'a TemplateInstance, step: &str) -> &'a TemplateNodeStatus {
        &inst.nodes.get(step).unwrap_or_else(|| panic!("实例缺步骤 {step}")).status
    }

    fn attempt_of(inst: &TemplateInstance, step: &str) -> u32 {
        inst.nodes.get(step).unwrap_or_else(|| panic!("实例缺步骤 {step}")).attempt
    }

    fn audit_reasons<'a>(inst: &'a TemplateInstance, label: &str) -> Vec<&'a str> {
        inst.audits
            .iter()
            .filter(|a| a.reason.starts_with(label))
            .map(|a| a.reason.as_str())
            .collect()
    }

    #[test]
    fn dangling_edges_and_references_are_rejected_with_identifiers() {
        let dangling = template(
            "tpl",
            "1.0.0",
            vec![node("a", &[]), node("b", &["a"])],
            vec![edge("a", "b"), edge("b", "ghost")],
        );
        let err = dangling.validate().unwrap_err();
        assert!(err.contains("悬空") && err.contains("ghost") && err.contains("tpl@1.0.0"), "{err}");

        let missing_pred = template(
            "tpl",
            "1.0.0",
            vec![node("a", &[]), node("b", &["ghost"])],
            vec![edge("a", "b")],
        );
        let err = missing_pred.validate().unwrap_err();
        assert!(err.contains("必需前驱不存在") && err.contains("ghost"), "{err}");

        let dangling_compensation = template(
            "tpl",
            "1.0.0",
            vec![TemplateNodeDef { compensation_step: Some("ghost".into()), ..node("a", &[]) }],
            vec![],
        );
        let err = dangling_compensation.validate().unwrap_err();
        assert!(err.contains("补偿步骤不存在") && err.contains("ghost"), "{err}");

        let pred_without_edge = template(
            "tpl",
            "1.0.0",
            vec![node("a", &[]), node("b", &["a"])],
            vec![],
        );
        let err = pred_without_edge.validate().unwrap_err();
        assert!(err.contains("未声明为入边") && err.contains('a'), "{err}");
    }

    #[test]
    fn unbounded_cycles_are_rejected_and_bounded_retry_loops_pass() {
        let ring = |caps: [Option<u32>; 2]| {
            template(
                "ring",
                "1.0.0",
                vec![
                    TemplateNodeDef { max_attempts: caps[0], ..node("a", &[]) },
                    TemplateNodeDef { max_attempts: caps[1], ..node("b", &["a"]) },
                ],
                vec![edge("a", "b"), edge("b", "a")],
            )
        };
        let err = ring([None, Some(3)]).validate().unwrap_err();
        assert!(err.contains("无上限回环") && err.contains('a') && err.contains("ring@1.0.0"), "{err}");
        ring([Some(2), Some(3)]).validate().expect("环上全部节点设上限的有界重试环必须接受");

        let self_loop = |cap: Option<u32>| {
            template("loop", "1.0.0", vec![TemplateNodeDef { max_attempts: cap, ..node("r", &[]) }], vec![edge("r", "r")])
        };
        let err = self_loop(None).validate().unwrap_err();
        assert!(err.contains("无上限回环") && err.contains('r'), "{err}");
        self_loop(Some(2)).validate().expect("有上限的自环必须接受");
    }

    #[test]
    fn parallel_branches_join_only_after_all_required_predecessors() {
        let mut inst = TemplateInstance::start(diamond(), "inst-1", AUTHOR, 1_000).unwrap();
        assert_eq!(status_of(&inst, "start"), &TemplateNodeStatus::Running);
        assert_eq!(attempt_of(&inst, "start"), 1);
        assert_eq!(status_of(&inst, "left"), &TemplateNodeStatus::Pending);
        assert_eq!(status_of(&inst, "join"), &TemplateNodeStatus::Pending);

        // start 完成：left 与 right 同时就绪（并行推进）
        let activated = inst.complete_node("start", 1_100, ACTOR).unwrap();
        assert_eq!(activated, vec!["left", "right"]);
        assert_eq!(status_of(&inst, "left"), &TemplateNodeStatus::Running);
        assert_eq!(status_of(&inst, "right"), &TemplateNodeStatus::Running);

        // 只完成 left：汇合节点继续等 right
        assert!(inst.complete_node("left", 1_200, ACTOR).unwrap().is_empty());
        assert_eq!(status_of(&inst, "join"), &TemplateNodeStatus::Pending);
        assert!(audit_reasons(&inst, AUDIT_LABEL_TEMPLATE_JOIN).is_empty());

        // right 也完成：join 等齐全部必需前驱才就绪，并留分支汇合审计
        let activated = inst.complete_node("right", 1_300, ACTOR).unwrap();
        assert_eq!(activated, vec!["join"]);
        assert_eq!(status_of(&inst, "join"), &TemplateNodeStatus::Running);
        let joins = audit_reasons(&inst, AUDIT_LABEL_TEMPLATE_JOIN);
        assert_eq!(joins.len(), 1, "{:?}", inst.audits);
        assert!(joins[0].contains("join") && joins[0].contains("left") && joins[0].contains("right"), "{}", joins[0]);

        // join 完成 → final 就绪 → 全部完成后实例收口
        assert_eq!(inst.complete_node("join", 1_400, ACTOR).unwrap(), vec!["final"]);
        assert!(inst.complete_node("final", 1_500, ACTOR).unwrap().is_empty());
        assert_eq!(status_of(&inst, "final"), &TemplateNodeStatus::Completed);
        assert_eq!(inst.completed_at_ms, Some(1_500));
    }

    #[test]
    fn optional_incoming_edges_do_not_gate_the_join() {
        // right → merge 有边但不在 merge 的必需前驱里：merge 只等 left
        let tpl = template(
            "tpl",
            "1.0.0",
            vec![
                node("start", &[]),
                node("left", &["start"]),
                node("right", &["start"]),
                node("merge", &["left"]),
            ],
            vec![
                edge("start", "left"),
                edge("start", "right"),
                edge("left", "merge"),
                edge("right", "merge"),
            ],
        );
        let mut inst = TemplateInstance::start(tpl, "inst-opt", AUTHOR, 1_000).unwrap();
        inst.complete_node("start", 1_100, ACTOR).unwrap();
        assert_eq!(inst.complete_node("left", 1_200, ACTOR).unwrap(), vec!["merge"]);
        assert_eq!(status_of(&inst, "merge"), &TemplateNodeStatus::Running);
        assert_eq!(status_of(&inst, "right"), &TemplateNodeStatus::Running);
    }

    #[test]
    fn attempt_numbers_increment_on_retry_and_cap_is_enforced() {
        let capped = template(
            "tpl",
            "1.0.0",
            vec![TemplateNodeDef { max_attempts: Some(2), ..node("work", &[]) }],
            vec![],
        );
        let mut inst = TemplateInstance::start(capped, "inst-retry", AUTHOR, 1_000).unwrap();
        assert_eq!(attempt_of(&inst, "work"), 1);
        inst.retry_node("work", 1_100, ACTOR).unwrap();
        assert_eq!(attempt_of(&inst, "work"), 2);
        assert_eq!(status_of(&inst, "work"), &TemplateNodeStatus::Running);
        assert_eq!(audit_reasons(&inst, AUDIT_LABEL_TEMPLATE_RETRY).len(), 1);

        let err = inst.retry_node("work", 1_200, ACTOR).unwrap_err();
        assert!(err.contains("最大尝试次数") && err.contains("work"), "{err}");
        assert_eq!(attempt_of(&inst, "work"), 2, "被拒的重试不得递增尝试号");

        let capped_out = template(
            "tpl",
            "1.0.0",
            vec![node("work", &[])],
            vec![],
        );
        let mut inst = TemplateInstance::start(capped_out, "inst-noretry", AUTHOR, 1_000).unwrap();
        let err = inst.retry_node("work", 1_100, ACTOR).unwrap_err();
        assert!(err.contains("不允许重试"), "{err}");
    }

    #[test]
    fn timeout_triggers_compensation_and_never_advances_approval() {
        let tpl = template(
            "gate",
            "1.0.0",
            vec![
                node("start", &[]),
                // 审批节点：100ms 超时，补偿步骤 rollback，允许重试 2 次
                TemplateNodeDef {
                    requires_approval: true,
                    timeout_ms: Some(100),
                    compensation_step: Some("rollback".into()),
                    max_attempts: Some(2),
                    ..node("review", &["start"])
                },
                // solo：无补偿步骤的超时节点（入口即执行）
                TemplateNodeDef { timeout_ms: Some(50), ..node("solo", &[]) },
                // 补偿步骤：空必需前驱，但作为补偿目标不参与就绪激活
                node("rollback", &[]),
                node("final", &["review"]),
            ],
            vec![edge("start", "review"), edge("review", "final")],
        );
        let mut inst = TemplateInstance::start(tpl, "inst-to", AUTHOR, 1_000).unwrap();
        assert_eq!(
            status_of(&inst, "rollback"),
            &TemplateNodeStatus::Pending,
            "补偿步骤不得在入口被激活"
        );

        inst.complete_node("start", 1_010, ACTOR).unwrap();
        assert_eq!(status_of(&inst, "review"), &TemplateNodeStatus::Running);

        // 审批节点完成工作后进入人工等待（等待期间同一尝试的超时时钟继续走）
        inst.complete_node("review", 1_050, ACTOR).unwrap();
        assert_eq!(status_of(&inst, "review"), &TemplateNodeStatus::AwaitingApproval);

        // 未到超时：不动作（solo 49ms < 50ms，review 39ms < 100ms）
        assert!(inst.check_timeouts(1_049, ACTOR).is_empty());

        // review 超时（1010 + 100 ≤ 1200）、solo 超时（1000 + 50 ≤ 1200）
        let timed_out = inst.check_timeouts(1_200, ACTOR);
        assert_eq!(timed_out, vec!["review", "solo"]);
        assert_eq!(status_of(&inst, "review"), &TemplateNodeStatus::TimedOut);
        assert_eq!(status_of(&inst, "solo"), &TemplateNodeStatus::TimedOut);
        assert!(inst.nodes.get("solo").unwrap().needs_compensation, "无补偿步骤的超时必须标记待补偿");
        assert!(!inst.nodes.get("review").unwrap().needs_compensation, "已触发补偿的不重复标记待补偿");

        // 补偿步骤被触发执行（尝试号 1），补偿本身有审计
        assert_eq!(status_of(&inst, "rollback"), &TemplateNodeStatus::Running);
        assert_eq!(attempt_of(&inst, "rollback"), 1);
        assert_eq!(audit_reasons(&inst, AUDIT_LABEL_TEMPLATE_COMPENSATION).len(), 1);
        assert_eq!(audit_reasons(&inst, AUDIT_LABEL_TEMPLATE_TIMEOUT).len(), 2);

        // 超时不自动推进审批：review 未完成，final 不就绪，审批放行被拒
        assert_eq!(status_of(&inst, "review"), &TemplateNodeStatus::TimedOut);
        assert_eq!(status_of(&inst, "final"), &TemplateNodeStatus::Pending);
        assert!(inst.completed_at_ms.is_none());
        let err = inst.approve_node("review", 1_210, ACTOR).unwrap_err();
        assert!(err.contains("超时"), "{err}");

        // 完成回调来自已超时的尝试：显式拒绝
        let err = inst.complete_node("review", 1_210, ACTOR).unwrap_err();
        assert!(err.contains("超时"), "{err}");

        // 补偿完成后人工重试：尝试号递增到 2
        inst.complete_node("rollback", 1_300, ACTOR).unwrap();
        inst.retry_node("review", 1_310, ACTOR).unwrap();
        assert_eq!(attempt_of(&inst, "review"), 2);
        assert_eq!(status_of(&inst, "review"), &TemplateNodeStatus::Running);
    }

    #[test]
    fn duplicate_completion_callback_is_audited_and_rejected() {
        let mut inst = TemplateInstance::start(diamond(), "inst-dup", AUTHOR, 1_000).unwrap();
        inst.complete_node("start", 1_100, ACTOR).unwrap();
        inst.complete_node("left", 1_200, ACTOR).unwrap();

        let err = inst.complete_node("left", 1_300, ACTOR).unwrap_err();
        assert!(err.contains("重复") && err.contains("left"), "{err}");
        let dups = audit_reasons(&inst, AUDIT_LABEL_TEMPLATE_DUPLICATE);
        assert_eq!(dups.len(), 1, "{:?}", inst.audits);
        assert!(inst.audits.last().unwrap().target.ends_with("#left"));
        assert!(!inst.audits.last().unwrap().allowed, "重复回调审计必须是拒绝条目");

        // 状态不被重复回调改变：left 仍 Completed，join 仍 Pending
        assert_eq!(status_of(&inst, "left"), &TemplateNodeStatus::Completed);
        assert_eq!(status_of(&inst, "join"), &TemplateNodeStatus::Pending);
    }

    #[test]
    fn approval_nodes_wait_for_humans_before_completing() {
        let tpl = template(
            "gate",
            "1.0.0",
            vec![
                node("start", &[]),
                TemplateNodeDef { requires_approval: true, ..node("review", &["start"]) },
                node("final", &["review"]),
            ],
            vec![edge("start", "review"), edge("review", "final")],
        );
        let mut inst = TemplateInstance::start(tpl, "inst-approve", AUTHOR, 1_000).unwrap();
        inst.complete_node("start", 1_100, ACTOR).unwrap();

        // 审批节点完成工作后进入人工等待，不直接完成，也不放行下游
        inst.complete_node("review", 1_200, ACTOR).unwrap();
        assert_eq!(status_of(&inst, "review"), &TemplateNodeStatus::AwaitingApproval);
        assert_eq!(status_of(&inst, "final"), &TemplateNodeStatus::Pending);
        assert!(inst.completed_at_ms.is_none());

        // 人工放行后才完成并汇合
        assert_eq!(inst.approve_node("review", 1_300, "qa-carol").unwrap(), vec!["final"]);
        assert_eq!(status_of(&inst, "review"), &TemplateNodeStatus::Completed);
    }

    /// 07.3：观测类步骤不随链自动推进（前驱等齐也不激活），由 `observe_node`
    /// 显式单独触发；观测失败（超时）不推进审批门禁（复用 07.1 超时语义）。
    #[test]
    fn observe_steps_trigger_separately_and_failures_never_advance_approval() {
        let tpl = template(
            "obs-line",
            "1.0.0",
            vec![
                node("start", &[]),
                TemplateNodeDef { requires_approval: true, ..node("review", &["start"]) },
                node("final", &["review"]),
                // 观测步骤：挂在 start 下游，但角色为 AiObserve——不随链自动激活
                TemplateNodeDef {
                    role: Some(RoleKind::AiObserve),
                    timeout_ms: Some(100),
                    max_attempts: Some(2),
                    ..node("watch", &["start"])
                },
            ],
            vec![edge("start", "review"), edge("review", "final"), edge("start", "watch")],
        );
        let mut inst = TemplateInstance::start(tpl, "inst-obs", AUTHOR, 1_000).unwrap();

        // start 完成：review 就绪，watch（观测）即使前驱等齐也不激活
        assert_eq!(inst.complete_node("start", 1_100, ACTOR).unwrap(), vec!["review"]);
        assert_eq!(status_of(&inst, "watch"), &TemplateNodeStatus::Pending, "观测步骤不随链自动推进");

        // 非观测步骤不得用单独触发
        let err = inst.observe_node("review", 1_150, ACTOR).unwrap_err();
        assert!(err.contains("观测类") && err.contains("review"), "{err}");

        // 审批节点进入人工等待
        inst.complete_node("review", 1_200, ACTOR).unwrap();
        assert_eq!(status_of(&inst, "review"), &TemplateNodeStatus::AwaitingApproval);

        // 显式触发观测：Running（第 1 次尝试），留 template-observe 审计
        inst.observe_node("watch", 1_300, ACTOR).unwrap();
        assert_eq!(status_of(&inst, "watch"), &TemplateNodeStatus::Running);
        assert_eq!(attempt_of(&inst, "watch"), 1);
        assert_eq!(audit_reasons(&inst, AUDIT_LABEL_TEMPLATE_OBSERVE).len(), 1);

        // 观测失败（超时）：watch 进入 TimedOut，审批门禁不受牵连——review 仍在
        // 人工等待、未放行、final 不就绪（复用 07.1"超时补偿不推进审批"语义）
        assert_eq!(inst.check_timeouts(1_500, ACTOR), vec!["watch"]);
        assert_eq!(status_of(&inst, "watch"), &TemplateNodeStatus::TimedOut);
        assert_eq!(status_of(&inst, "review"), &TemplateNodeStatus::AwaitingApproval);
        assert_eq!(status_of(&inst, "final"), &TemplateNodeStatus::Pending);
        assert!(inst.completed_at_ms.is_none());

        // 已推进（TimedOut）的观测步骤不得重复触发；完成后也不能再触发
        let err = inst.observe_node("watch", 1_550, ACTOR).unwrap_err();
        assert!(err.contains("单独触发"), "{err}");
        inst.retry_node("watch", 1_600, ACTOR).unwrap();
        inst.complete_node("watch", 1_700, ACTOR).unwrap();
        assert_eq!(status_of(&inst, "watch"), &TemplateNodeStatus::Completed);
        let err = inst.observe_node("watch", 1_750, ACTOR).unwrap_err();
        assert!(err.contains("单独触发"), "{err}");

        // 观测就位后人工放行照常：审批仍由 may_sign 路径强制（这里只管实例状态）
        assert_eq!(inst.approve_node("review", 1_800, "qa-carol").unwrap(), vec!["final"]);
    }

    /// 07.3（2.04）：需求变更重开上游 → 按依赖边标记下游失效（stale）→
    /// 下游按依赖序重跑 → 受影响的审批门禁重新生效（旧签署作废，须重新审批）。
    #[test]
    fn requirement_change_stales_downstream_and_re_arms_approvals() {
        let tpl = template(
            "plan-line",
            "1.0.0",
            vec![
                TemplateNodeDef { role: Some(RoleKind::AiReq), ..node("req", &[]) },
                TemplateNodeDef {
                    role: Some(RoleKind::AiDesign),
                    requires_approval: true,
                    ..node("design", &["req"])
                },
                TemplateNodeDef { role: Some(RoleKind::AiCode), ..node("build", &["design"]) },
                TemplateNodeDef {
                    role: Some(RoleKind::AiOps),
                    requires_approval: true,
                    ..node("release", &["build"])
                },
            ],
            vec![
                edge("req", "design"),
                edge("design", "build"),
                edge("build", "release"),
            ],
        );
        let mut inst = TemplateInstance::start(tpl, "inst-204", AUTHOR, 1_000).unwrap();

        // 首轮：req → design（审批放行）→ build → release（工作完成待审）
        inst.complete_node("req", 1_100, ACTOR).unwrap();
        inst.complete_node("design", 1_200, ACTOR).unwrap();
        assert_eq!(status_of(&inst, "design"), &TemplateNodeStatus::AwaitingApproval);
        inst.approve_node("design", 1_300, "qa-carol").unwrap();
        inst.complete_node("build", 1_400, ACTOR).unwrap();
        inst.complete_node("release", 1_500, ACTOR).unwrap();
        assert_eq!(status_of(&inst, "release"), &TemplateNodeStatus::AwaitingApproval);

        // 需求变更：重开 req（第 2 次尝试），三类下游（design/build/release）全部失效
        let stale = inst.change_node("req", 2_000, ACTOR).unwrap();
        assert_eq!(stale, vec!["build", "design", "release"], "按步骤 ID 序返回失效下游");
        assert_eq!(status_of(&inst, "req"), &TemplateNodeStatus::Running);
        assert_eq!(attempt_of(&inst, "req"), 2, "变更重开递增尝试号（新幂等键）");
        for step in ["design", "build", "release"] {
            assert_eq!(status_of(&inst, step), &TemplateNodeStatus::Stale, "{step} 须失效");
        }
        // 失效即作废待审门禁：release 不再是 AwaitingApproval，放行被拒
        let err = inst.approve_node("release", 2_050, "qa-carol").unwrap_err();
        assert!(err.contains("人工等待") && err.contains("失效"), "{err}");
        // 失效下游不得回调完成（须先按依赖序重跑）
        let err = inst.complete_node("build", 2_060, ACTOR).unwrap_err();
        assert!(err.contains("失效"), "{err}");
        // 全程审计：变更 1 条 + 失效 3 条，均为 requirement-change 标签
        assert_eq!(audit_reasons(&inst, AUDIT_LABEL_REQUIREMENT_CHANGE).len(), 4);
        assert!(inst.completed_at_ms.is_none());

        // 下游按依赖序重跑：req 完成 → 只有 design 再激活（build/release 仍失效等待）
        inst.complete_node("req", 2_100, ACTOR).unwrap();
        assert_eq!(status_of(&inst, "design"), &TemplateNodeStatus::Running);
        assert_eq!(attempt_of(&inst, "design"), 2, "重跑递增尝试号");
        assert_eq!(status_of(&inst, "build"), &TemplateNodeStatus::Stale);
        assert_eq!(status_of(&inst, "release"), &TemplateNodeStatus::Stale);

        // 审批门禁重新生效：design 重新完成后再次进入人工等待，须重新审批放行
        inst.complete_node("design", 2_200, ACTOR).unwrap();
        assert_eq!(status_of(&inst, "design"), &TemplateNodeStatus::AwaitingApproval);
        inst.approve_node("design", 2_300, "qa-carol").unwrap();
        assert_eq!(status_of(&inst, "design"), &TemplateNodeStatus::Completed);
        inst.complete_node("build", 2_400, ACTOR).unwrap();
        assert_eq!(status_of(&inst, "release"), &TemplateNodeStatus::Running);
        assert_eq!(attempt_of(&inst, "release"), 2);
        inst.complete_node("release", 2_500, ACTOR).unwrap();
        assert_eq!(status_of(&inst, "release"), &TemplateNodeStatus::AwaitingApproval);
        inst.approve_node("release", 2_600, "qa-carol").unwrap();
        assert_eq!(inst.completed_at_ms, Some(2_600), "重跑全部完成后实例收口");

        // Pending 步骤（从未执行）不得变更重开；不存在的步骤显式拒绝
        let mut fresh = TemplateInstance::start(diamond(), "inst-204b", AUTHOR, 1_000).unwrap();
        let err = fresh.change_node("join", 3_000, ACTOR).unwrap_err();
        assert!(err.contains("join") && err.contains("执行"), "{err}");
        let err = fresh.change_node("ghost", 3_000, ACTOR).unwrap_err();
        assert!(err.contains("ghost"), "{err}");
    }

    /// 07.3（2.04）：失效状态在持久化校验下自洽（Stale 带尝试号；重跑后可再校验）。
    #[test]
    fn stale_states_survive_persistence_validation() {
        let tpl = template(
            "plan-line",
            "1.0.0",
            vec![
                node("req", &[]),
                TemplateNodeDef { requires_approval: true, ..node("design", &["req"]) },
            ],
            vec![edge("req", "design")],
        );
        let mut inst = TemplateInstance::start(tpl, "inst-v-stale", AUTHOR, 1_000).unwrap();
        inst.complete_node("req", 1_100, ACTOR).unwrap();
        inst.complete_node("design", 1_200, ACTOR).unwrap();
        inst.change_node("req", 2_000, ACTOR).unwrap();
        inst.validate().unwrap();

        // Stale 无尝试号 = 结构不自洽（WAL 篡改/损坏重放必须被拒）
        let mut broken = inst.clone();
        broken.nodes.get_mut("design").unwrap().attempt = 0;
        let err = broken.validate().unwrap_err();
        assert!(err.contains("design") && err.contains("尝试号"), "{err}");

        // 重跑后的实例可再校验
        inst.complete_node("req", 2_100, ACTOR).unwrap();
        inst.validate().unwrap();
    }

    #[test]
    fn template_versions_coexist_and_instances_pin_their_version() {
        let mut store = TemplateStore::default();
        let v1 = template("line", "1.0.0", vec![node("a", &[]), node("b", &["a"])], vec![edge("a", "b")]);
        let v2 = template("line", "2.0.0", vec![node("x", &[]), node("y", &["x"]), node("z", &["y"])], vec![edge("x", "y"), edge("y", "z")]);
        store.register(v1.clone()).unwrap();
        store.register(v2.clone()).unwrap();
        assert_eq!(store.get("line", "1.0.0"), Some(&v1));
        assert_eq!(store.get("line", "2.0.0"), Some(&v2));
        assert_eq!(store.versions_of("line").len(), 2, "同 ID 多版本共存");
        assert_eq!(store.list().len(), 2);

        // 实例钉死创建时的版本定义：之后同版本模板更新不影响已建实例
        let inst = TemplateInstance::start(v1.clone(), "inst-v1", AUTHOR, 1_000).unwrap();
        let redefined = template("line", "1.0.0", vec![node("a", &[])], vec![]);
        store.register(redefined).unwrap();
        assert_eq!(inst.template, v1, "已建实例的内嵌定义不得被同版本更新改写");
        assert_eq!(store.get("line", "1.0.0").unwrap().nodes.len(), 1, "注册表按最新定义更新");
    }

    #[test]
    fn two_independent_lines_on_one_base_do_not_interfere() {
        // 2.01：同一底座（同一注册表、同一空间）上的两条独立产线互不影响
        let mut store = TemplateStore::default();
        let alpha = diamond(); // tpl: start→(left|right)→join→final
        let beta = template(
            "beta-line",
            "1.0.0",
            vec![
                node("boot", &[]),
                TemplateNodeDef {
                    requires_approval: true,
                    timeout_ms: Some(10),
                    compensation_step: Some("rollback".into()),
                    max_attempts: Some(2),
                    ..node("review", &["boot"])
                },
                node("rollback", &[]),
            ],
            vec![edge("boot", "review")],
        );
        store.register(alpha.clone()).unwrap();
        store.register(beta.clone()).unwrap();

        let mut inst_a = TemplateInstance::start(alpha.clone(), "inst-a", AUTHOR, 1_000).unwrap();
        let mut inst_b = TemplateInstance::start(beta.clone(), "inst-b", AUTHOR, 1_000).unwrap();

        // a 产线推进不影响 b 产线的节点状态
        inst_a.complete_node("start", 1_100, ACTOR).unwrap();
        assert_eq!(status_of(&inst_a, "left"), &TemplateNodeStatus::Running);
        assert_eq!(status_of(&inst_b, "boot"), &TemplateNodeStatus::Running);
        assert_eq!(status_of(&inst_b, "review"), &TemplateNodeStatus::Pending);

        // b 产线超时补偿不影响 a 产线：各自的审计与事件隔离
        inst_b.complete_node("boot", 1_100, ACTOR).unwrap();
        assert_eq!(inst_b.check_timeouts(1_200, ACTOR), vec!["review"]);
        assert_eq!(status_of(&inst_b, "review"), &TemplateNodeStatus::TimedOut);
        assert_eq!(status_of(&inst_b, "rollback"), &TemplateNodeStatus::Running);
        assert!(inst_a.audits.iter().all(|a| !a.reason.starts_with(AUDIT_LABEL_TEMPLATE_TIMEOUT)));
        assert!(inst_a.events.iter().all(|e| e.step_id != "review"));

        // a 产线的非法更新被拒：注册表里 a、b 两条产线的既有定义都原样保留
        let broken = WorkflowTemplate { edges: vec![edge("start", "ghost")], ..alpha.clone() };
        assert!(store.register(broken).is_err());
        assert_eq!(store.get("tpl", "1.0.0"), Some(&alpha));
        assert_eq!(store.get("beta-line", "1.0.0"), Some(&beta));
    }

    /// 实例持久化校验：结构不自洽的状态（WAL 篡改、损坏重放）必须被拒，
    /// 正常推进后的实例必须可再校验通过（daemon live 路径与重放共用）。
    #[test]
    fn instance_persistence_validation_rejects_inconsistent_state() {
        let mut inst = TemplateInstance::start(diamond(), "inst-v", AUTHOR, 1_000).unwrap();
        inst.validate().unwrap();
        inst.complete_node("start", 1_100, ACTOR).unwrap();
        inst.complete_node("left", 1_200, ACTOR).unwrap();
        inst.validate().unwrap();

        // 节点表与模板步骤不一致（缺步骤）
        let mut broken = inst.clone();
        broken.nodes.remove("final");
        let err = broken.validate().unwrap_err();
        assert!(err.contains("inst-v") && (err.contains("不一致") || err.contains("缺步骤")), "{err}");

        // 等待态带执行痕迹（尝试号不为 0）：join 仍 Pending
        let mut broken = inst.clone();
        broken.nodes.get_mut("join").unwrap().attempt = 2;
        let err = broken.validate().unwrap_err();
        assert!(err.contains("join") && err.contains("等待"), "{err}");

        // 已开始却无尝试号
        let mut broken = inst.clone();
        broken.nodes.get_mut("left").unwrap().attempt = 0;
        let err = broken.validate().unwrap_err();
        assert!(err.contains("left") && err.contains("尝试号"), "{err}");

        // 待补偿标记只允许出现在超时态
        let mut broken = inst.clone();
        broken.nodes.get_mut("left").unwrap().needs_compensation = true;
        let err = broken.validate().unwrap_err();
        assert!(err.contains("left") && err.contains("待补偿"), "{err}");

        // 收口时间与未完成矛盾
        let mut broken = inst.clone();
        broken.completed_at_ms = Some(1_234);
        let err = broken.validate().unwrap_err();
        assert!(err.contains("收口"), "{err}");

        // 补偿步骤不能是自身（模板层）
        let self_comp = template(
            "tpl",
            "1.0.0",
            vec![TemplateNodeDef { compensation_step: Some("a".into()), ..node("a", &[]) }],
            vec![],
        );
        let err = self_comp.validate().unwrap_err();
        assert!(err.contains("补偿步骤不能是自身") && err.contains('a'), "{err}");

        // 提交人超长
        let long_author = "x".repeat(65);
        let err = TemplateInstance::start(diamond(), "inst-x", &long_author, 1_000).unwrap_err();
        assert!(err.contains("提交人"), "{err}");
    }
}
