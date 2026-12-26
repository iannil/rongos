//! 06.1/06.2 需求工作台核心域：需求集导入（确定性拆分）、条目确认与三专家独立报告槽，
//! 以及人工裁决与基线冻结。
//!
//! - 拆分规则（3.01）：一段含多约束的原文按显式边界拆为独立编号条目——行边界、
//!   分号（`;`/`；`）与行首编号前缀（`1.`、`1、`、`(3)`、`（4）` 等）都是边界。
//!   拆分是 core 层纯函数，每条保留其在原文中的字节区间（锚点），
//!   `&source_text[span] == text`，可逐条回指原文片段（对照原文逐条确认）。
//! - 条目：导入后待确认（draft）→ 用户逐条确认（confirmed，记录确认人）；条目 ID 由
//!   （需求集 ID + 序号）确定，同版本内不随重投漂移。
//! - 重复导入幂等：同一（组织+需求集+来源 ID+来源版本 rev）重复导入不重建需求——
//!   沿 `event_receipt::apply_once` 三态：同摘要回放原结果、异文冲突拒绝；同来源
//!   新版本（rev 递增）新建一代记录，旧版本留存（两代可追溯），版本不得回退。
//! - 三专家报告槽（3.06）：每个需求集版本挂 Governance/Doc/Planner 三份独立槽
//!   （固定顺序，配 `baseline::freezable` 的三报告位），各有独立 aid、配额
//!   （`req_specialist_profile` 的 default_quota，记录面）、尝试号与状态
//!   （Pending / Failed{reason} / Submitted）。提交按（专家 × 尝试号）单槽幂等，
//!   同摘要回放原结果、异文冲突拒绝；失败状态显式记录，不静默丢弃。驳回某专家
//!   报告只递增该槽尝试号重做，另两份报告与已确认条目不动；驳回记录裁决人与
//!   原因，被驳回报告进历史（审计 + 持久化状态可追溯，不依赖内存态）。
//! - 治理检测（3.02）：`detect_findings` 对已拆条目集做确定性检测——完全相同验收
//!   条目 / 同锚点重叠 → 重复；互斥验收条目（“必须/禁止”对立词、其余文字相同）
//!   → 冲突；置信度 = 规则命中强度（数值）。置信不足或规则外情形标“待人工判定”，
//!   不自动裁决。
//! - 人工裁决（06.2）：治理列出的重复/冲突对由人裁定——结果枚举钉死（保留甲方/
//!   保留乙方/合并/双方作废重立），裁决记录内嵌双方原文片段与锚点（原文差异不因
//!   裁决丢失）；裁决后该对从未决计数中扣除，`detect_findings` 输出与裁决台账可
//!   对账（同一对不重复裁决，非发现对不予裁决）。
//! - 基线冻结（06.2）：全部条目确认 + 三份同版报告 + 未裁决冲突清零（`baseline::freezable` 纯谓词
//!   接线，不重复实现）才允许冻结；冻结产生需求基线（基线版本号、冻结人、三份
//!   报告快照引用），此后该 rev 的条目与报告只读（确认/提交/驳回/裁决一律拒绝，
//!   变更走新版本——06.3 数据入口）。

use crate::baseline;
use crate::compliance::{req_specialist_profile, ReqSpecialist};
use crate::event_receipt::apply_once;
use crate::ids::is_safe_id;
use abi::{Aid, Quota};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// 06.1 归档标签：专家报告驳回重做（3.06）的检索类别，逐字写在 `GovernanceAudit.reason`
/// 开头。`replayed` / `digest-conflict` 沿用 07.2 的归档标签（同一审计口径）。
pub const AUDIT_LABEL_REQ_REPORT_REJECTED: &str = "requirement-report-rejected";

/// 06.2 归档标签：三份同版报告通过后批准冻结（计划册「归档」的 `three-reports`）。
pub const AUDIT_LABEL_REQ_FROZEN: &str = "three-reports";

/// 06.2 归档标签：未裁决冲突（或报告缺份/异版）拒绝冻结（计划册「归档」的
/// `open-conflict`）。
pub const AUDIT_LABEL_REQ_OPEN_CONFLICT: &str = "open-conflict";

/// 三专家固定顺序（Governance、Doc、Planner）——与 `baseline::freezable` 的三报告位对齐。
pub const SPECIALIST_ORDER: [ReqSpecialist; 3] =
    [ReqSpecialist::Governance, ReqSpecialist::Doc, ReqSpecialist::Planner];

/// 待人工判定的置信门槛：低于它的发现标“待人工判定”，不自动裁决。
pub const MANUAL_REVIEW_CONFIDENCE: u8 = 80;

/// 导入原文的字节上限
pub const MAX_REQUIREMENT_TEXT_BYTES: usize = 64 * 1024;
/// 单条条目文本的字节上限
pub const MAX_ITEM_TEXT_BYTES: usize = 8 * 1024;
/// 来源锚点（页段/时间码）的字节上限
pub const MAX_SOURCE_ANCHOR_BYTES: usize = 128;
/// 单个需求集的条目数上限
pub const MAX_ITEMS_PER_SET: usize = 512;
/// 单条条目的验收条目数上限
pub const MAX_ACCEPTANCE_PER_ITEM: usize = 32;
/// 报告摘要的字节上限（同 07.2 `MAX_EVENT_PAYLOAD_BYTES` 的量级）
pub const MAX_REPORT_SUMMARY_BYTES: usize = 2048;
/// 摘要串（digest）的字节上限——防呆护栏：本模块摘要恒为 SHA-256 小写十六进制
/// （64 字节），任何合法输入都到不了上限；上限只拦“摘要不是 `digest_hex` 产物”的
/// 内部错误，不得再承担“编码超长输入”的职责（那是输入上限自己的事）。
pub const MAX_DIGEST_BYTES: usize = 8 * 1024;

/// 条目在导入原文中的字节区间（锚点）：`&source_text[start..end]` 即条目原文片段。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct TextSpan {
    pub start: usize,
    pub end: usize,
}

impl TextSpan {
    /// 与另一区间是否重叠（半开区间比较）。
    pub fn overlaps(self, other: TextSpan) -> bool {
        self.start < other.end && other.start < self.end
    }
}

/// 拆分出的一个片段：条目文本 + 原文锚点。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SplitSegment {
    pub text: String,
    pub span: TextSpan,
}

/// 条目确认记录：确认人 + 时刻（3.01/6.05 由用户逐条确认）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ItemConfirmation {
    pub by: String,
    pub at_ms: u64,
}

/// 需求条目：独立编号、原文片段定位、验收条目、负责人与迭代容量。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RequirementItem {
    /// 条目 ID（`{需求集 ID}-{序号:04}`，同版本内稳定不漂移）
    pub item_id: String,
    /// 独立编号（1 起）
    pub ordinal: u32,
    pub text: String,
    /// 原文锚点：`&source_text[span] == text`
    pub span: TextSpan,
    #[serde(default)]
    pub acceptance: Vec<String>,
    #[serde(default)]
    pub owner: String,
    /// 迭代名
    #[serde(default)]
    pub iteration: String,
    /// 容量数值
    #[serde(default)]
    pub capacity: u64,
    /// None = 待确认（draft）；Some = 已确认（confirmed）
    #[serde(default)]
    pub confirmed: Option<ItemConfirmation>,
}

/// 导入时随原文一并提交的条目元数据（按拆分序号对齐；空 = 全部默认）。
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct ItemPlan {
    #[serde(default)]
    pub acceptance: Vec<String>,
    #[serde(default)]
    pub owner: String,
    #[serde(default)]
    pub iteration: String,
    #[serde(default)]
    pub capacity: u64,
}

/// 治理检测发现（3.02）：重复对或冲突对。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct GovernanceFinding {
    pub kind: FindingKind,
    /// 条目 ID 对（按序号升序）
    pub left: String,
    pub right: String,
    pub reason: String,
    /// 置信度 = 规则命中强度（0..=100）
    pub confidence: u8,
    /// 待人工判定（置信不足或规则外情形；不自动裁决）
    pub needs_manual: bool,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    Duplicate,
    Conflict,
}

/// 一次专家报告提交的在档记录：成功摘要或显式失败。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ReportRecord {
    pub attempt: u32,
    /// 规范化结果摘要的摘要（`apply_once` 的 saved；接收端计算，发送端不得自带）
    pub digest: String,
    /// 该专家本次运行的独立 aid
    pub aid: Aid,
    /// 结果摘要（调用方提交的确定性摘要）
    pub summary: String,
    /// Some(reason) = 显式失败记录（不静默丢弃）
    #[serde(default)]
    pub failure: Option<String>,
    /// 治理专家：对已拆条目集的确定性检测结果（其余专家为空）
    #[serde(default)]
    pub findings: Vec<GovernanceFinding>,
}

/// 报告槽状态：Pending（待提交/驳回后重做中）或 Recorded（已提交在档）。
/// 展示口径：Recorded 且 failure=None = Submitted；Recorded 且 failure=Some = Failed{reason}。
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReportState {
    #[default]
    Pending,
    Recorded(ReportRecord),
}

/// 被驳回的报告（进历史，可追溯）：报告全文 + 裁决人 + 原因 + 时刻。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RejectedReport {
    pub report: ReportRecord,
    pub adjudicator: String,
    pub reason: String,
    pub at_ms: u64,
}

/// 人工裁决结果（06.2，枚举钉死）：保留甲方 / 保留乙方 / 合并 / 双方作废重立。
/// 结果本身只入台账不改条目——条目级变更走新版本（06.3 数据入口），原文差异由
/// `AdjudicationRecord` 内嵌保留。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AdjudicationOutcome {
    /// 保留甲方（left，序号较小一方）
    KeepLeft,
    /// 保留乙方（right，序号较大一方）
    KeepRight,
    /// 合并（双方合并为一条，合并动作走新版本）
    Merge,
    /// 双方作废重立（重立动作走新版本）
    VoidBoth,
}

/// 人工裁决记录（06.2）：条目对 + 双方原文片段与锚点（原文差异保留，不因裁决丢失）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AdjudicationRecord {
    /// 甲方条目 ID（按序号升序的规范序）
    pub left: String,
    /// 乙方条目 ID
    pub right: String,
    /// 该对在裁决时的治理发现类别（重复/冲突，可各一）
    pub kinds: Vec<FindingKind>,
    /// 甲方原文片段（裁决时刻的条目文本，锚点回指原文）
    pub left_text: String,
    pub left_span: TextSpan,
    /// 乙方原文片段
    pub right_text: String,
    pub right_span: TextSpan,
    pub outcome: AdjudicationOutcome,
    pub adjudicator: String,
    pub reason: String,
    pub at_ms: u64,
}

/// 冻结时的三份报告快照引用（固定顺序 Governance/Doc/Planner）。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ReportSnapshot {
    pub specialist: ReqSpecialist,
    /// 冻结时在档的尝试号
    pub attempt: u32,
    /// 冻结时在档的报告摘要
    pub digest: String,
    /// 冻结时在档的提交 aid
    pub aid: Aid,
}

/// 需求基线（06.2 冻结产物）：基线版本号 + 冻结人 + 三份报告快照引用。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FrozenBaseline {
    /// 基线版本号：`{需求集 ID}-b{rev:04}`（同一需求集版本只能冻结一次，编号唯一）
    pub baseline_id: String,
    pub frozen_by: String,
    pub at_ms: u64,
    /// 三份报告快照（固定顺序 Governance/Doc/Planner）
    pub reports: [ReportSnapshot; 3],
    /// 冻结时实际批准的条目（沿原文顺序）。旧版全量签发未记录此集合，只作历史追溯。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_item_ids: Option<Vec<String>>,
    /// 06.3 变更确认后的批准失效留痕：Some = 该基线的批准已显式失效（撤批准标记，
    /// 不删除、可追溯；失效后的排期/草案/签发/版本计划一律拒绝，重新评审走新版本）。
    /// 旧快照没有这个字段。
    #[serde(default)]
    pub invalidated: Option<crate::change::Invalidation>
}

/// 三专家之一的独立报告槽。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ReportSlot {
    pub specialist: ReqSpecialist,
    /// 配额（记录面）：取 `req_specialist_profile` 的 default_quota
    pub quota: Quota,
    /// 下一次全新提交必须携带的尝试号（驳回或失败后递增）
    pub next_attempt: u32,
    #[serde(default)]
    pub state: ReportState,
    /// 驳回历史（按驳回序）
    #[serde(default)]
    pub rejected: Vec<RejectedReport>,
}

/// 需求集记录：一个（组织, 需求集, 版本 rev）一代。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RequirementSetRecord {
    pub organization: String,
    pub space_id: String,
    pub set_id: String,
    pub rev: u64,
    /// 来源 ID（重复导入幂等键的一部分）
    pub source_id: String,
    /// 原文锚点：页段或时间码（如 "p3#7"、"00:12:34"）
    pub source_anchor: String,
    pub source_text: String,
    pub items: Vec<RequirementItem>,
    /// 三份独立报告槽（固定顺序 Governance/Doc/Planner）
    pub reports: [ReportSlot; 3],
    /// 导入幂等回执（`apply_once` 的 saved；规范化业务输入，排除导入时间与导入人）
    #[serde(default)]
    pub import_digest: String,
    pub importer: String,
    pub imported_at_ms: u64,
    /// 人工裁决台账（06.2；按裁决序）。旧快照没有这个字段。
    #[serde(default)]
    pub adjudications: Vec<AdjudicationRecord>,
    /// 需求基线（06.2 冻结产物；None = 未冻结）。旧快照没有这个字段。
    #[serde(default)]
    pub frozen: Option<FrozenBaseline>,
}

/// 导入判定结果（沿 07.2 `Admission` 口径的导入侧三态）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImportAdmission {
    /// 新版本：可写入
    Fresh,
    /// 同键同摘要：回放原结果（不重建需求）
    Replayed,
    /// 同键异文：冲突拒绝
    Conflict { saved_digest: String },
}

/// 报告提交判定结果（沿 07.2 `Admission` 口径的报告侧三态）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReportAdmission {
    /// 新（专家 × 尝试号）：可写入
    Fresh,
    /// 同槽同摘要：回放原结果（原报告在档记录）
    Replay { report: ReportRecord },
    /// 同槽异文：冲突拒绝
    Conflict { saved_digest: String },
}

/// 需求集存储：按 `组织@需求集:版本` 键保存（三个字段的字符集都不含 `@` 与 `:`，
/// 编码无歧义——与 07.2 `EventKey` 同一惯例）。
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct RequirementStore {
    pub sets: BTreeMap<String, RequirementSetRecord>,
}

fn slot_index(specialist: ReqSpecialist) -> usize {
    SPECIALIST_ORDER.iter().position(|&s| s == specialist).expect("三专家顺序表覆盖全部专家")
}

/// 把 `[start..end)` 的原文片段去首尾空白后收进结果（空白段丢弃）；
/// 锚点 = 去空白后内容在原文中的字节区间。
fn push_segment(out: &mut Vec<SplitSegment>, text: &str, start: usize, end: usize) {
    if start >= end {
        return;
    }
    let slice = &text[start..end];
    let content = slice.trim();
    if content.is_empty() {
        return;
    }
    let fs = start + (slice.len() - slice.trim_start().len());
    let fe = end - (slice.len() - slice.trim_end().len());
    out.push(SplitSegment { text: content.to_string(), span: TextSpan { start: fs, end: fe } });
}

/// 拆分一段含多约束的原文（3.01 确定性规则，core 层纯函数）：
/// - 行是边界：每行结束当前条目；
/// - 行首编号前缀（`1.`、`12、`、`(3)`、`（4）`，数字 1..=3 位）开启新条目，
///   前缀本身不计入条目文本；
/// - 分号（半角 `;` 或全角 `；`）是边界：其后同行的文字属于下一条目；
/// - 空白段丢弃；条目文本 = 段内容去首尾空白，锚点 = 该内容在原文中的字节区间
///   （`&source_text[span] == text`）。
pub fn split_requirements(text: &str) -> Vec<SplitSegment> {
    let mut out = Vec::new();
    let mut start = 0usize;
    for line in text.split('\n') {
        let line_start = start;
        // 行首编号前缀：在前缀前切边界，前缀不计入条目文本
        let trimmed = line.trim_start();
        let base = match numbered_prefix_len(trimmed) {
            Some(marker) => line_start + (line.len() - trimmed.len()) + marker,
            None => line_start,
        };
        let mut seg_start = base;
        let mut cursor = base;
        loop {
            let remaining = &line[cursor - line_start..];
            let Some(rel) = remaining.find([';', '；']) else {
                push_segment(&mut out, text, seg_start, line_start + line.len());
                break;
            };
            let semi = cursor + rel;
            let delim = remaining[rel..].chars().next().expect("分号边界处必有字符").len_utf8();
            push_segment(&mut out, text, seg_start, semi);
            cursor = semi + delim;
            // 分号之后同行的文字属于下一条目
            seg_start = cursor;
        }
        start = line_start + line.len() + 1;
    }
    out
}

/// 行首编号前缀的字节长度（`1.` / `1、` / `(1)` / `（12）` 等；无前缀返回 `None`）。
/// 数字限 1..=3 位——四位数字（年份等）不是条目编号。
fn numbered_prefix_len(line: &str) -> Option<usize> {
    let digit_run = |s: &str| s.bytes().take_while(|b| b.is_ascii_digit()).count();
    let n = digit_run(line);
    if (1..=3).contains(&n) {
        let rest = &line[n..];
        for delim in ['.', ')', '、'] {
            if rest.starts_with(delim) {
                return Some(n + delim.len_utf8());
            }
        }
    }
    for (open, close) in [('(', ')'), ('（', '）')] {
        if let Some(after) = line.strip_prefix(open) {
            let n = digit_run(after);
            if (1..=3).contains(&n) && after[n..].starts_with(close) {
                return Some(open.len_utf8() + n + close.len_utf8());
            }
        }
    }
    None
}

/// “必须”类对立词（须/应 等短词在长词之后替换，避免吃半个词）
const MUST_WORDS: [&str; 5] = ["必须", "应当", "应该", "须", "应"];
/// “禁止”类对立词
const FORBID_WORDS: [&str; 4] = ["禁止", "不得", "严禁", "不准"];

fn has_word(text: &str, words: &[&str]) -> bool {
    words.iter().any(|w| text.contains(w))
}

/// 把对立词统一替换为占位符后比较：其余文字相同才算互斥对立（确定性）。
fn normalize_opposed(text: &str) -> String {
    let mut words: Vec<&str> = MUST_WORDS.iter().copied().chain(FORBID_WORDS.iter().copied()).collect();
    words.sort_by_key(|w| std::cmp::Reverse(w.len()));
    let mut out = text.to_string();
    for w in words {
        out = out.replace(w, "◇");
    }
    out
}

/// 两条验收条目是否互斥对立：一方含“必须”类词、另一方含“禁止”类词，且对立词
/// 之外的文字完全相同。
fn opposed(a: &str, b: &str) -> bool {
    let must_a = has_word(a, &MUST_WORDS);
    let forbid_a = has_word(a, &FORBID_WORDS);
    let must_b = has_word(b, &MUST_WORDS);
    let forbid_b = has_word(b, &FORBID_WORDS);
    ((must_a && forbid_b) || (forbid_a && must_b)) && normalize_opposed(a) == normalize_opposed(b)
}

/// 治理检测（3.02，确定性）：对已拆条目集输出重复对与冲突对。
/// - 重复：完全相同验收条目（集合语义，置信 100）；同锚点重叠（置信 60）；
///   验收条目部分相同（置信 40）。
/// - 冲突：互斥验收条目——对立词（必须/禁止类）互换而其余文字相同（置信 100）；
///   锚点重叠且双方验收条目各含对立词（置信 60）。
/// 置信低于 `MANUAL_REVIEW_CONFIDENCE` 的发现标“待人工判定”，不自动裁决。
pub fn detect_findings(items: &[RequirementItem]) -> Vec<GovernanceFinding> {
    let mut out = Vec::new();
    for i in 0..items.len() {
        for j in (i + 1)..items.len() {
            let (a, b) = (&items[i], &items[j]);
            let mut sa = a.acceptance.clone();
            let mut sb = b.acceptance.clone();
            sa.sort();
            sb.sort();
            // —— 重复规则 ——
            let duplicate = if !a.acceptance.is_empty() && sa == sb {
                Some((100u8, "验收条目完全相同"))
            } else if a.span.overlaps(b.span) {
                Some((60, "原文锚点重叠"))
            } else if !a.acceptance.is_empty() && !b.acceptance.is_empty() {
                let common = sa.iter().filter(|x| sb.contains(x)).count();
                if common > 0 && common < sa.len().max(sb.len()) {
                    Some((40, "验收条目部分相同"))
                } else {
                    None
                }
            } else {
                None
            };
            if let Some((confidence, why)) = duplicate {
                out.push(GovernanceFinding {
                    kind: FindingKind::Duplicate,
                    left: a.item_id.clone(),
                    right: b.item_id.clone(),
                    reason: format!("{why}（条目 {}/{}）", a.ordinal, b.ordinal),
                    confidence,
                    needs_manual: confidence < MANUAL_REVIEW_CONFIDENCE,
                });
            }
            // —— 冲突规则 ——
            let conflict = if let Some((x, y)) = a
                .acceptance
                .iter()
                .flat_map(|x| b.acceptance.iter().map(move |y| (x, y)))
                .find(|(x, y)| opposed(x, y))
            {
                Some((100u8, format!("互斥验收条目（“{x}” 对 “{y}”）")))
            } else if a.span.overlaps(b.span)
                && ((has_must(&a.acceptance) && has_forbid(&b.acceptance))
                    || (has_forbid(&a.acceptance) && has_must(&b.acceptance)))
            {
                Some((60, "锚点重叠且验收条目含必须/禁止对立词".to_string()))
            } else {
                None
            };
            if let Some((confidence, why)) = conflict {
                out.push(GovernanceFinding {
                    kind: FindingKind::Conflict,
                    left: a.item_id.clone(),
                    right: b.item_id.clone(),
                    reason: format!("{why}（条目 {}/{}）", a.ordinal, b.ordinal),
                    confidence,
                    needs_manual: confidence < MANUAL_REVIEW_CONFIDENCE,
                });
            }
        }
    }
    out
}

fn has_must(acceptance: &[String]) -> bool {
    acceptance.iter().any(|a| has_word(a, &MUST_WORDS))
}

fn has_forbid(acceptance: &[String]) -> bool {
    acceptance.iter().any(|a| has_word(a, &FORBID_WORDS))
}

/// 摘要编码：规范化输入的规范 JSON 再取 SHA-256 小写十六进制（64 字节定长，
/// 编码口径同 `rongos-model::sha256_bytes`）。定长是关键——导入原文上限 64KB、
/// 验收条目文本无逐条字节上限、治理发现按条目对数增长，任何把这些内容原样嵌进
/// 摘要的编码都会让 `MAX_DIGEST_BYTES` 与输入上限互相矛盾（要么贴上限的合法
/// 输入被“摘要超长”拒绝，要么重复密集集的治理报告永远无法提交）。哈希后摘要
/// 恒为 64 字节，与所有输入上限自洽；`apply_once` 只做逐字节相等比较，语义不变。
fn digest_hex(normalized: &str) -> String {
    use sha2::{Digest as _, Sha256};
    let mut h = Sha256::new();
    h.update(normalized.as_bytes());
    format!("{:x}", h.finalize())
}

/// 规范化导入业务输入并编码为摘要（排除导入时间与导入人——重投回放的成立前提；
/// 原文与条目元数据经 SHA-256 定长编码，摘要长度与输入规模无关）。序列化失败
/// （纯字符串与整数字段，理论上不可达）得到空摘要，由导入校验拒绝。
pub fn import_digest(
    organization: &str,
    space_id: &str,
    set_id: &str,
    rev: u64,
    source_id: &str,
    source_anchor: &str,
    source_text: &str,
    items: &[ItemPlan],
) -> String {
    #[derive(Serialize)]
    struct Normalized<'a> {
        organization: &'a str,
        space_id: &'a str,
        set_id: &'a str,
        rev: u64,
        source_id: &'a str,
        source_anchor: &'a str,
        source_text: &'a str,
        items: &'a [ItemPlan],
    }
    digest_hex(&serde_json::to_string(&Normalized {
        organization,
        space_id,
        set_id,
        rev,
        source_id,
        source_anchor,
        source_text,
        items,
    })
    .unwrap_or_default())
}

/// 规范化报告业务输入并编码为摘要（排除传输重试时间与运行 aid——同槽重投携带相同
/// 输入得到相同摘要，回放才成立）。**不含治理发现**：发现是服务端对条目集的确定性
/// 推导，而（组织 + 需求集 + rev）已在摘要里钉死条目集，发现随输入集确定，进摘要
/// 只会重复身份并把摘要顶过上限（重复密集集恰好是 3.02 要检出的场景）。发现本身
/// 随 `ReportRecord.findings` 持久化，可追溯不依赖摘要。
pub fn report_digest(
    specialist: ReqSpecialist,
    organization: &str,
    set_id: &str,
    rev: u64,
    attempt: u32,
    summary: &str,
    failure: Option<&str>,
) -> String {
    #[derive(Serialize)]
    struct Normalized<'a> {
        specialist: ReqSpecialist,
        organization: &'a str,
        set_id: &'a str,
        rev: u64,
        attempt: u32,
        summary: &'a str,
        failure: Option<&'a str>,
    }
    digest_hex(&serde_json::to_string(&Normalized {
        specialist,
        organization,
        set_id,
        rev,
        attempt,
        summary,
        failure,
    })
    .unwrap_or_default())
}

/// 从原始输入构造需求集记录：确定性拆分 + 元数据对齐 + 三报告槽初始化 + 全量校验。
pub fn build_requirement_set(
    organization: &str,
    space_id: &str,
    set_id: &str,
    rev: u64,
    source_id: &str,
    source_anchor: &str,
    source_text: &str,
    items: &[ItemPlan],
    importer: &str,
    at_ms: u64,
) -> Result<RequirementSetRecord, String> {
    if importer.trim().is_empty() {
        return Err("导入人不能为空".into());
    }
    let segments = split_requirements(source_text);
    if segments.is_empty() {
        return Err(format!("需求集 {set_id}@{rev} 的原文拆分后没有有效条目"));
    }
    if segments.len() > MAX_ITEMS_PER_SET {
        return Err(format!("需求集 {set_id}@{rev} 拆分出 {} 条条目，超过上限 {MAX_ITEMS_PER_SET}", segments.len()));
    }
    if !items.is_empty() && items.len() != segments.len() {
        return Err(format!(
            "需求集 {set_id}@{rev} 的条目元数据数量 {} 与拆分条目数 {} 不一致",
            items.len(),
            segments.len()
        ));
    }
    let req_items = segments
        .iter()
        .enumerate()
        .map(|(idx, seg)| {
            let plan = items.get(idx).cloned().unwrap_or_default();
            RequirementItem {
                item_id: format!("{set_id}-{:04}", idx + 1),
                ordinal: idx as u32 + 1,
                text: seg.text.clone(),
                span: seg.span,
                acceptance: plan.acceptance,
                owner: plan.owner,
                iteration: plan.iteration,
                capacity: plan.capacity,
                confirmed: None,
            }
        })
        .collect();
    let reports = SPECIALIST_ORDER.map(|sp| ReportSlot {
        specialist: sp,
        quota: req_specialist_profile(sp).default_quota,
        next_attempt: 1,
        state: ReportState::Pending,
        rejected: Vec::new(),
    });
    let record = RequirementSetRecord {
        organization: organization.to_string(),
        space_id: space_id.to_string(),
        set_id: set_id.to_string(),
        rev,
        source_id: source_id.to_string(),
        source_anchor: source_anchor.to_string(),
        source_text: source_text.to_string(),
        items: req_items,
        reports,
        import_digest: import_digest(
            organization, space_id, set_id, rev, source_id, source_anchor, source_text, items,
        ),
        importer: importer.to_string(),
        imported_at_ms: at_ms,
        adjudications: Vec::new(),
        frozen: None,
    };
    record.validate()?;
    Ok(record)
}

impl RequirementSetRecord {
    /// 结构自洽校验（导入与 WAL 重放共用）：标识、上限、锚点回指、条目编号与
    /// 报告槽形状。错误显式携带需求集标识与违规字段。
    pub fn validate(&self) -> Result<(), String> {
        let who = format!("需求集 {}@{}:{}", self.organization, self.set_id, self.rev);
        if !self.organization.is_empty() && !is_safe_id(&self.organization, 48) {
            return Err(format!("{who} 的组织 ID 非法: {:?}", self.organization));
        }
        if !is_safe_id(&self.space_id, 48) {
            return Err(format!("{who} 的空间 ID 非法: {:?}", self.space_id));
        }
        if !is_safe_id(&self.set_id, 48) {
            return Err(format!("{who} 的需求集 ID 非法: {:?}", self.set_id));
        }
        if !is_safe_id(&self.source_id, 64) {
            return Err(format!("{who} 的来源 ID 非法: {:?}", self.source_id));
        }
        if self.rev == 0 {
            return Err(format!("{who} 的版本必须不小于 1"));
        }
        if self.source_anchor.trim().is_empty() || self.source_anchor.len() > MAX_SOURCE_ANCHOR_BYTES {
            return Err(format!("{who} 的来源锚点为空或超过 {MAX_SOURCE_ANCHOR_BYTES} 字节"));
        }
        if self.source_text.trim().is_empty() || self.source_text.len() > MAX_REQUIREMENT_TEXT_BYTES {
            return Err(format!("{who} 的原文为空或超过 {MAX_REQUIREMENT_TEXT_BYTES} 字节"));
        }
        if self.items.is_empty() || self.items.len() > MAX_ITEMS_PER_SET {
            return Err(format!("{who} 的条目数为 0 或超过 {MAX_ITEMS_PER_SET}"));
        }
        if self.import_digest.is_empty() || self.import_digest.len() > MAX_DIGEST_BYTES {
            return Err(format!("{who} 缺少导入回执摘要或摘要超长"));
        }
        if self.importer.trim().is_empty() {
            return Err(format!("{who} 的导入人为空"));
        }
        for (idx, item) in self.items.iter().enumerate() {
            let ordinal = idx as u32 + 1;
            if item.ordinal != ordinal {
                return Err(format!("{who} 第 {idx} 条条目的编号须为 {ordinal}，实际 {}", item.ordinal));
            }
            if item.item_id != format!("{}-{ordinal:04}", self.set_id) {
                return Err(format!("{who} 条目 {ordinal} 的 ID 须为 {{需求集}}-{{序号:04}}，实际 {:?}", item.item_id));
            }
            if item.text.trim().is_empty() || item.text.len() > MAX_ITEM_TEXT_BYTES {
                return Err(format!("{who} 条目 {} 的文本为空或超过 {MAX_ITEM_TEXT_BYTES} 字节", item.item_id));
            }
            // 锚点回指：区间落在原文内且与条目文本逐字节一致
            if item.span.start >= item.span.end || item.span.end > self.source_text.len() {
                return Err(format!("{} 条目 {} 的锚点区间越界", who, item.item_id));
            }
            if &self.source_text[item.span.start..item.span.end] != item.text {
                return Err(format!("{} 条目 {} 的锚点不能逐字节回指原文", who, item.item_id));
            }
            if item.acceptance.len() > MAX_ACCEPTANCE_PER_ITEM {
                return Err(format!("{} 条目 {} 的验收条目超过 {MAX_ACCEPTANCE_PER_ITEM} 条", who, item.item_id));
            }
            if item.acceptance.iter().any(|a| a.trim().is_empty()) {
                return Err(format!("{} 条目 {} 含空验收条目", who, item.item_id));
            }
            if let Some(c) = &item.confirmed {
                if c.by.trim().is_empty() {
                    return Err(format!("{} 条目 {} 的确认人为空", who, item.item_id));
                }
            }
        }
        // 报告槽：恰好三份、顺序固定、配额取 profile 默认值
        for (slot, expect) in self.reports.iter().zip(SPECIALIST_ORDER) {
            let label = slot.specialist.as_label();
            if slot.specialist != expect {
                return Err(format!("{who} 的报告槽顺序须为固定三专家序，{label} 落位错误"));
            }
            if slot.quota != req_specialist_profile(expect).default_quota {
                return Err(format!("{who} 专家 {label} 的槽配额须取 req_specialist_profile 默认值"));
            }
            if slot.next_attempt == 0 {
                return Err(format!("{who} 专家 {label} 的槽尝试号必须不小于 1"));
            }
            if let ReportState::Recorded(rec) = &slot.state {
                if rec.attempt == 0 || rec.attempt > slot.next_attempt {
                    return Err(format!("{who} 专家 {label} 的在档尝试号与槽尝试号水位不一致"));
                }
                if rec.aid == 0 {
                    return Err(format!("{who} 专家 {label} 的报告提交 aid 不能为 0"));
                }
                if rec.digest.is_empty() || rec.digest.len() > MAX_DIGEST_BYTES {
                    return Err(format!("{who} 专家 {label} 的报告摘要为空或超长"));
                }
                if rec.summary.len() > MAX_REPORT_SUMMARY_BYTES {
                    return Err(format!("{who} 专家 {label} 的结果摘要超过 {MAX_REPORT_SUMMARY_BYTES} 字节"));
                }
                if rec.failure.as_ref().is_some_and(|f| f.trim().is_empty()) {
                    return Err(format!("{who} 专家 {label} 的失败原因为空"));
                }
            }
            for rej in &slot.rejected {
                if rej.adjudicator.trim().is_empty() || rej.reason.trim().is_empty() {
                    return Err(format!("{who} 专家 {label} 的驳回历史缺裁决人或原因"));
                }
            }
        }
        // 人工裁决台账（06.2）：裁决人/原因在档、对内嵌原文与条目逐字节一致（原文差异保留）
        for adj in &self.adjudications {
            let pair = format!("{}/{}", adj.left, adj.right);
            if adj.adjudicator.trim().is_empty() || adj.reason.trim().is_empty() {
                return Err(format!("{who} 条目对 {pair} 的裁决缺裁决人或原因"));
            }
            if adj.kinds.is_empty() {
                return Err(format!("{who} 条目对 {pair} 的裁决未记录治理发现类别"));
            }
            if adj.left == adj.right {
                return Err(format!("{who} 条目对 {pair} 不得指向同一条目"));
            }
            for (id, text, span) in [
                (&adj.left, &adj.left_text, adj.left_span),
                (&adj.right, &adj.right_text, adj.right_span),
            ] {
                let item = self
                    .items
                    .iter()
                    .find(|i| &i.item_id == id)
                    .ok_or_else(|| format!("{who} 条目对 {pair} 引用了不存在的条目 {id}"))?;
                if item.text != *text || item.span != span {
                    return Err(format!(
                        "{who} 条目对 {pair} 的裁决内嵌原文与条目 {id} 不一致（原文差异保留被破坏）"
                    ));
                }
            }
        }
        // 需求基线（06.2）：编号、快照与三报告闸门自洽（重放面防篡改）
        if let Some(b) = &self.frozen {
            if b.baseline_id != format!("{}-b{:04}", self.set_id, self.rev) {
                return Err(format!("{who} 的基线版本号须为 {{需求集}}-b{{版本:04}}，实际 {:?}", b.baseline_id));
            }
            if b.frozen_by.trim().is_empty() {
                return Err(format!("{who} 的基线缺冻结人"));
            }
            for (idx, (snap, expect)) in b.reports.iter().zip(SPECIALIST_ORDER).enumerate() {
                let label = snap.specialist.as_label();
                if snap.specialist != expect {
                    return Err(format!("{who} 的报告快照顺序须为固定三专家序，{label} 落位错误"));
                }
                if snap.attempt == 0 || snap.aid == 0 {
                    return Err(format!("{who} 专家 {label} 的快照尝试号与 aid 不能为 0"));
                }
                if snap.digest.is_empty() || snap.digest.len() > MAX_DIGEST_BYTES {
                    return Err(format!("{who} 专家 {label} 的快照摘要为空或超长"));
                }
                match &self.reports[idx].state {
                    ReportState::Recorded(rec)
                        if rec.attempt == snap.attempt && rec.digest == snap.digest && rec.aid == snap.aid => {}
                    _ => {
                        return Err(format!("{who} 专家 {label} 的快照与在档报告不一致（冻结后报告被改动）"));
                    }
                }
            }
            // 旧快照保留冻结历史，不补签。新冻结和签发另验逐条确认。
            if !self.reports_ready() {
                return Err(format!("{who} 的冻结态与三报告闸门不自洽: {}", self.freeze_blockers()));
            }
            // 06.3 批准失效留痕的形状校验（重放面防篡改）
            if let Some(inv) = &b.invalidated {
                if inv.by.trim().is_empty() {
                    return Err(format!("{who} 的基线失效留痕缺失效操作人"));
                }
                if inv.change_key.trim().is_empty() || inv.reason.trim().is_empty() {
                    return Err(format!("{who} 的基线失效留痕缺变更键或原因"));
                }
            }
        }
        Ok(())
    }

    /// 未裁决的治理发现（06.2）：`detect_findings` 输出中减去已裁决对——
    /// 未裁决对数即 `baseline::freezable` 的 `open` 计数来源。
    pub fn open_findings(&self) -> Vec<GovernanceFinding> {
        detect_findings(&self.items)
            .into_iter()
            .filter(|f| {
                !self
                    .adjudications
                    .iter()
                    .any(|a| a.left == f.left && a.right == f.right)
            })
            .collect()
    }

    /// 三份报告的版本位（06.2）：按固定顺序，在档且非失败的报告贡献 `Some(rev)`，
    /// 其余（待提交/显式失败）贡献 `None`——`baseline::freezable` 的三报告位。
    pub fn report_versions(&self) -> [Option<u64>; 3] {
        let mut out = [None; 3];
        for (idx, slot) in self.reports.iter().enumerate() {
            if let ReportState::Recorded(rec) = &slot.state {
                if rec.failure.is_none() {
                    out[idx] = Some(self.rev);
                }
            }
        }
        out
    }

    fn reports_ready(&self) -> bool {
        baseline::freezable(
            self.rev,
            &self.source_anchor,
            self.open_findings().len(),
            self.report_versions(),
        )
    }

    /// 确认绑定本次导入的不可变版本，不能从同名的上一版继承。
    fn unconfirmed_count(&self) -> usize {
        self.items.iter().filter(|item| {
            item.confirmed.as_ref().is_none_or(|c| c.by.trim().is_empty())
        }).count()
    }

    pub(crate) fn all_confirmed(&self) -> bool {
        !self.items.is_empty() && self.unconfirmed_count() == 0
    }

    /// 原条目全部保留并逐一确认。裁决只改变本版可批准的集合，合并与作废需另立新版。
    fn retained_items(&self) -> Result<Vec<&RequirementItem>, String> {
        let mut removed = BTreeSet::new();
        for decision in &self.adjudications {
            removed.insert(match decision.outcome {
                AdjudicationOutcome::KeepLeft => decision.right.as_str(),
                AdjudicationOutcome::KeepRight => decision.left.as_str(),
                AdjudicationOutcome::Merge | AdjudicationOutcome::VoidBoth => {
                    return Err("合并或作废重立须在新版本落实".into());
                }
            });
        }
        let retained: Vec<_> = self.items.iter()
            .filter(|item| !removed.contains(item.item_id.as_str())).collect();
        if retained.is_empty() {
            return Err("裁决后没有可批准条目，请在新版本重新评审".into());
        }
        Ok(retained)
    }

    pub(crate) fn approved_items(&self) -> Result<Vec<&RequirementItem>, String> {
        if !self.all_confirmed() {
            return Err("基线有未确认条目，仅保留历史，请在新版本逐条确认并重新冻结".into());
        }
        let retained = self.retained_items()?;
        if let Some(frozen) = &self.frozen {
            let ids = frozen.approved_item_ids.as_ref()
                .ok_or("历史基线缺少批准条目快照，仅保留历史，请在新版本重新冻结")?;
            if !retained.iter().map(|i| &i.item_id).eq(ids) {
                return Err("基线批准条目与裁决结果不一致，拒绝重新使用".into());
            }
        }
        Ok(retained)
    }

    pub fn freezable(&self) -> bool {
        self.approved_items().is_ok() && self.reports_ready()
    }

    /// 冻结阻断项的人读描述（06.2）：条目、裁决及专家报告分别列出。
    pub fn freeze_blockers(&self) -> String {
        let open = self.open_findings().len();
        let missing: Vec<String> = self
            .reports
            .iter()
            .zip(SPECIALIST_ORDER)
            .filter_map(|(slot, sp)| match &slot.state {
                ReportState::Recorded(rec) if rec.failure.is_none() => None,
                ReportState::Recorded(rec) => {
                    Some(format!("{}（尝试号 {} 显式失败）", sp.as_label(), rec.attempt))
                }
                ReportState::Pending => {
                    Some(format!("{}（未提交，期望尝试号 {}）", sp.as_label(), slot.next_attempt))
                }
            })
            .collect();
        format!(
            "未确认 {} 条；未裁决冲突 {open} 对；裁决后条目: {}；报告缺份/异版: {}",
            self.unconfirmed_count(),
            self.retained_items().err().unwrap_or_else(|| "可用".into()),
            if missing.is_empty() { "无".to_string() } else { missing.join("、") }
        )
    }

    /// 该版本是否已冻结（条目与报告只读）。
    pub fn is_frozen(&self) -> bool {
        self.frozen.is_some()
    }
}

impl RequirementStore {
    pub fn key(organization: &str, set_id: &str, rev: u64) -> String {
        format!("{organization}@{set_id}:{rev}")
    }

    pub fn get(&self, organization: &str, set_id: &str, rev: u64) -> Option<&RequirementSetRecord> {
        self.sets.get(&Self::key(organization, set_id, rev))
    }

    pub fn list(&self) -> Vec<&RequirementSetRecord> {
        self.sets.values().collect()
    }

    /// 该专家槽的克隆（提交/驳回后的返回面）。
    pub fn report_slot(
        &self,
        organization: &str,
        set_id: &str,
        rev: u64,
        specialist: ReqSpecialist,
    ) -> Option<ReportSlot> {
        self.get(organization, set_id, rev).map(|r| r.reports[slot_index(specialist)].clone())
    }

    /// 需求集修订谱系的空间绑定：已有任一版本属于其他空间时，返回冲突版本
    /// （最小 rev）与其空间 ID；同一谱系的所有版本必须落在同一空间（F-1）。
    pub fn lineage_conflict<'a>(
        &'a self,
        organization: &str,
        set_id: &str,
        space_id: &str,
    ) -> Option<(u64, &'a str)> {
        let conflict = self
            .sets
            .values()
            .filter(|r| r.organization == organization && r.set_id == set_id && r.space_id != space_id)
            .min_by_key(|r| r.rev)?;
        Some((conflict.rev, conflict.space_id.as_str()))
    }

    /// 跨空间修订谱系校验（导入/外部更新/WAL 重放共用）：拒绝把新版本落到
    /// 与既有修订不同的空间。
    pub(crate) fn check_lineage_space(
        &self,
        organization: &str,
        set_id: &str,
        rev: u64,
        space_id: &str,
    ) -> Result<(), String> {
        match self.lineage_conflict(organization, set_id, space_id) {
            Some((conflict_rev, conflict_space)) => Err(format!(
                "需求集 {organization}@{set_id} 的修订谱系绑定空间 {conflict_space}（版本 {conflict_rev}），拒绝跨空间修订 {rev}（空间 {space_id}）"
            )),
            None => Ok(()),
        }
    }

    /// 导入判定（只读，不落状态）：同键同摘要回放、异文冲突、换源拒绝、
    /// 跨空间拒绝、版本回退拒绝；全新版本 Fresh。
    pub fn admit_import(
        &self,
        organization: &str,
        set_id: &str,
        space_id: &str,
        source_id: &str,
        rev: u64,
        digest: &str,
    ) -> Result<ImportAdmission, String> {
        if digest.is_empty() {
            return Err(format!("需求集 {set_id}@{rev} 缺少导入摘要"));
        }
        self.check_lineage_space(organization, set_id, rev, space_id)?;
        if let Some(existing) = self.get(organization, set_id, rev) {
            if existing.source_id != source_id {
                return Err(format!(
                    "需求集 {organization}@{set_id}:{rev} 已由来源 {} 导入，拒绝换源重建",
                    existing.source_id
                ));
            }
            return match apply_once(Some(existing.import_digest.as_str()), digest) {
                Ok(false) => Ok(ImportAdmission::Replayed),
                Err("conflict") => Ok(ImportAdmission::Conflict { saved_digest: existing.import_digest.clone() }),
                Err(other) => Err(format!("需求集 {organization}@{set_id}:{rev} 的导入摘要判定失败: {other}")),
                Ok(true) => Ok(ImportAdmission::Fresh),
            };
        }
        // 新版本：rev 必须大于该需求集已有的一切版本（旧版本留存、不回退）
        if self
            .sets
            .values()
            .any(|r| r.organization == organization && r.set_id == set_id && r.rev >= rev)
        {
            return Err(format!(
                "需求集 {organization}@{set_id} 已有不低于 {rev} 的版本，拒绝回退导入"
            ));
        }
        Ok(ImportAdmission::Fresh)
    }

    /// 全新导入（导入与 WAL 重放共用同一校验；键已存在拒绝——daemon 不写重放记录）。
    pub fn import(&mut self, record: RequirementSetRecord) -> Result<(), String> {
        // 历史快照直接加载。新增导入和 WAL 导入都不能自带确认或冻结回执。
        if record.is_frozen() || record.items.iter().any(|item| item.confirmed.is_some()) {
            return Err("需求集导入必须从待确认条目开始".into());
        }
        record.validate()?;
        self.check_lineage_space(&record.organization, &record.set_id, record.rev, &record.space_id)?;
        let key = Self::key(&record.organization, &record.set_id, record.rev);
        if self.sets.contains_key(&key) {
            return Err(format!("需求集版本已存在，拒绝重复导入: {key}"));
        }
        self.sets.insert(key, record);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn confirm_fixture_items(&mut self, set_id: &str, rev: u64, at_ms: u64) {
        let items = self.get("alpha", set_id, rev).unwrap().items.clone();
        for item in items {
            self.confirm_item("alpha", set_id, rev, &item.item_id, "gina", at_ms).unwrap();
        }
    }

    /// 条目确认（draft → confirmed，记录确认人；已确认拒绝重复确认）。
    /// 06.2：已冻结的版本条目只读——确认拒绝，变更走新版本。
    pub fn confirm_item(
        &mut self,
        organization: &str,
        set_id: &str,
        rev: u64,
        item_id: &str,
        by: &str,
        at_ms: u64,
    ) -> Result<RequirementItem, String> {
        if by.trim().is_empty() {
            return Err(format!("条目 {item_id} 的确认人不能为空"));
        }
        let key = Self::key(organization, set_id, rev);
        let record = self
            .sets
            .get_mut(&key)
            .ok_or_else(|| format!("需求集版本不存在: {key}"))?;
        if let Some(b) = &record.frozen {
            return Err(format!(
                "需求集 {key} 已冻结为基线 {}，条目只读；变更走新版本",
                b.baseline_id
            ));
        }
        let item = record
            .items
            .iter_mut()
            .find(|i| i.item_id == item_id)
            .ok_or_else(|| format!("需求集 {key} 没有条目 {item_id}"))?;
        if let Some(done) = &item.confirmed {
            return Err(format!(
                "条目 {item_id} 已确认（确认人 {}），不得重复确认",
                done.by
            ));
        }
        item.confirmed = Some(ItemConfirmation { by: by.to_string(), at_ms });
        let out = item.clone();
        record.validate()?;
        Ok(out)
    }

    /// 报告提交判定（只读，不落状态）：按（专家 × 尝试号）单槽过 `apply_once`——
    /// 在档同尝试号同摘要回放、异文冲突；Pending 或失败在档时期望下一次尝试号。
    /// 06.2：已冻结的版本报告只读——提交一律拒绝（含回放），变更走新版本。
    pub fn admit_report(
        &self,
        organization: &str,
        set_id: &str,
        rev: u64,
        specialist: ReqSpecialist,
        attempt: u32,
        digest: &str,
    ) -> Result<ReportAdmission, String> {
        if digest.is_empty() {
            return Err(format!("专家 {} 的报告提交缺少摘要", specialist.as_label()));
        }
        let key = Self::key(organization, set_id, rev);
        let record = self.sets.get(&key).ok_or_else(|| format!("需求集版本不存在: {key}"))?;
        if let Some(b) = &record.frozen {
            return Err(format!(
                "需求集 {key} 已冻结为基线 {}，报告只读；变更走新版本",
                b.baseline_id
            ));
        }
        let slot = &record.reports[slot_index(specialist)];
        let label = specialist.as_label();
        match &slot.state {
            ReportState::Recorded(rec) if rec.attempt == attempt => {
                match apply_once(Some(rec.digest.as_str()), digest) {
                    Ok(false) => Ok(ReportAdmission::Replay { report: rec.clone() }),
                    Err("conflict") => Ok(ReportAdmission::Conflict { saved_digest: rec.digest.clone() }),
                    Err(other) => Err(format!("专家 {label} 的报告摘要判定失败: {other}")),
                    Ok(true) => Ok(ReportAdmission::Fresh),
                }
            }
            // 失败记录不占重做位：失败后的更高尝试号直接是新键
            ReportState::Recorded(rec) if rec.failure.is_some() && attempt == slot.next_attempt => {
                Ok(ReportAdmission::Fresh)
            }
            ReportState::Recorded(rec) => Err(format!(
                "专家 {label} 的报告已提交（尝试号 {}），须先驳回（reject）或以失败后的更高尝试号重做，收到 {attempt}",
                rec.attempt
            )),
            ReportState::Pending if attempt == slot.next_attempt => Ok(ReportAdmission::Fresh),
            ReportState::Pending => Err(format!(
                "专家 {label} 的尝试号不匹配：须为 {}，收到 {attempt}",
                slot.next_attempt
            )),
        }
    }

    /// 全新报告落槽（提交与 WAL 重放共用同一校验；非新键拒绝——重放记录不落盘）。
    pub fn record_report(
        &mut self,
        organization: &str,
        set_id: &str,
        rev: u64,
        specialist: ReqSpecialist,
        record: ReportRecord,
    ) -> Result<(), String> {
        match self.admit_report(organization, set_id, rev, specialist, record.attempt, &record.digest)? {
            ReportAdmission::Fresh => {}
            ReportAdmission::Replay { .. } => {
                return Err(format!(
                    "专家 {} 的报告槽已有同摘要在档（重放记录拒绝落盘），daemon 不写重放记录",
                    specialist.as_label()
                ));
            }
            ReportAdmission::Conflict { saved_digest } => {
                return Err(format!(
                    "专家 {} 的报告与同槽已提交摘要冲突（digest-conflict）: 已提交 {saved_digest} ≠ 本次 {}",
                    specialist.as_label(),
                    record.digest
                ));
            }
        }
        let key = Self::key(organization, set_id, rev);
        let set = self.sets.get_mut(&key).expect("admit_report 已校验需求集版本存在");
        let slot = &mut set.reports[slot_index(specialist)];
        if record.failure.is_some() {
            // 失败占用了本次尝试号：下一次重做必须用更高的尝试号
            slot.next_attempt = record.attempt + 1;
        }
        slot.state = ReportState::Recorded(record);
        set.validate()?;
        Ok(())
    }

    /// 驳回报告（3.06）：在档成功报告进历史、槽回 Pending、仅该槽尝试号递增。
    /// 06.2：已冻结的版本报告只读——驳回拒绝，变更走新版本。
    pub fn reject_report(
        &mut self,
        organization: &str,
        set_id: &str,
        rev: u64,
        specialist: ReqSpecialist,
        adjudicator: &str,
        reason: &str,
        at_ms: u64,
    ) -> Result<RejectedReport, String> {
        if adjudicator.trim().is_empty() {
            return Err(format!("专家 {} 的报告驳回缺裁决人", specialist.as_label()));
        }
        if reason.trim().is_empty() {
            return Err(format!("专家 {} 的报告驳回缺原因", specialist.as_label()));
        }
        let key = Self::key(organization, set_id, rev);
        let set = self
            .sets
            .get_mut(&key)
            .ok_or_else(|| format!("需求集版本不存在: {key}"))?;
        if let Some(b) = &set.frozen {
            return Err(format!(
                "需求集 {key} 已冻结为基线 {}，报告只读；变更走新版本",
                b.baseline_id
            ));
        }
        let slot = &mut set.reports[slot_index(specialist)];
        let label = specialist.as_label();
        let ReportState::Recorded(rec) = &slot.state else {
            return Err(format!("专家 {label} 没有在档报告可驳回（当前待提交）"));
        };
        if rec.failure.is_some() {
            return Err(format!(
                "专家 {label} 的尝试号 {} 是失败记录，无需驳回（直接以更高尝试号重做）",
                rec.attempt
            ));
        }
        let report = rec.clone();
        let rejected = RejectedReport {
            report,
            adjudicator: adjudicator.to_string(),
            reason: reason.to_string(),
            at_ms,
        };
        slot.rejected.push(rejected.clone());
        slot.next_attempt = rejected.report.attempt + 1;
        slot.state = ReportState::Pending;
        set.validate()?;
        Ok(rejected)
    }

    /// 人工裁决（06.2）：治理列出的重复/冲突对由人裁定。只入台账不改条目——
    /// 条目级变更走新版本（06.3 数据入口）；原文差异由记录内嵌的双方原文片段与
    /// 锚点保留。对账规则：只受理 `detect_findings` 当前输出的对（同一对不重复
    /// 裁决，非发现对不予裁决）；已冻结的版本只读。
    #[allow(clippy::too_many_arguments)]
    pub fn adjudicate(
        &mut self,
        organization: &str,
        set_id: &str,
        rev: u64,
        left: &str,
        right: &str,
        outcome: AdjudicationOutcome,
        adjudicator: &str,
        reason: &str,
        at_ms: u64,
    ) -> Result<AdjudicationRecord, String> {
        if adjudicator.trim().is_empty() {
            return Err(format!("条目对 {left}/{right} 的裁决缺裁决人"));
        }
        if reason.trim().is_empty() {
            return Err(format!("条目对 {left}/{right} 的裁决缺原因"));
        }
        let key = Self::key(organization, set_id, rev);
        let record = self
            .sets
            .get_mut(&key)
            .ok_or_else(|| format!("需求集版本不存在: {key}"))?;
        if let Some(b) = &record.frozen {
            return Err(format!(
                "需求集 {key} 已冻结为基线 {}，裁决在冻结前完成；变更走新版本",
                b.baseline_id
            ));
        }
        let li = record
            .items
            .iter()
            .position(|i| i.item_id == left)
            .ok_or_else(|| format!("需求集 {key} 没有条目 {left}"))?;
        let ri = record
            .items
            .iter()
            .position(|i| i.item_id == right)
            .ok_or_else(|| format!("需求集 {key} 没有条目 {right}"))?;
        if li == ri {
            return Err(format!("条目 {left} 不能与自身组成裁决对"));
        }
        // 规范序：left/right 按条目序号升序（与 detect_findings 的输出对齐）
        let (a, b) = if li < ri {
            (&record.items[li], &record.items[ri])
        } else {
            (&record.items[ri], &record.items[li])
        };
        let kinds: Vec<FindingKind> = detect_findings(&record.items)
            .iter()
            .filter(|f| f.left == a.item_id && f.right == b.item_id)
            .map(|f| f.kind)
            .collect();
        if kinds.is_empty() {
            return Err(format!(
                "条目对 {}/{} 不在治理发现（detect_findings）内，无需裁决",
                a.item_id, b.item_id
            ));
        }
        if record
            .adjudications
            .iter()
            .any(|r| r.left == a.item_id && r.right == b.item_id)
        {
            return Err(format!(
                "条目对 {}/{} 已裁决（同一对不重复裁决）；复核走新版本",
                a.item_id, b.item_id
            ));
        }
        let decided = AdjudicationRecord {
            left: a.item_id.clone(),
            right: b.item_id.clone(),
            kinds,
            left_text: a.text.clone(),
            left_span: a.span,
            right_text: b.text.clone(),
            right_span: b.span,
            outcome,
            adjudicator: adjudicator.to_string(),
            reason: reason.to_string(),
            at_ms,
        };
        record.adjudications.push(decided.clone());
        record.validate()?;
        Ok(decided)
    }

    /// 基线冻结（06.2）：`baseline::freezable` 纯谓词接线——当前 rev、来源锚点、
    /// 未裁决冲突数与三份报告版本位通过且逐条确认后才允许冻结；冻结产生需求基线（基线版本号、
    /// 冻结人、三份报告快照引用）。同一版本只能冻结一次；阻断时错误含未决数与
    /// 缺失项标识（daemon 侧落 `open-conflict` 审计）。
    #[allow(clippy::too_many_arguments)]
    pub fn freeze_baseline(
        &mut self,
        organization: &str,
        set_id: &str,
        rev: u64,
        frozen_by: &str,
        at_ms: u64,
    ) -> Result<FrozenBaseline, String> {
        self.record_freeze(organization, set_id, rev, frozen_by, at_ms, None)
    }

    pub(crate) fn record_freeze(
        &mut self,
        organization: &str,
        set_id: &str,
        rev: u64,
        frozen_by: &str,
        at_ms: u64,
        history: Option<crate::wal::LegacyRequirement>,
    ) -> Result<FrozenBaseline, String> {
        if frozen_by.trim().is_empty() {
            return Err(format!("需求集 {set_id}@{rev} 的冻结人不能为空"));
        }
        let key = Self::key(organization, set_id, rev);
        let record = self
            .sets
            .get_mut(&key)
            .ok_or_else(|| format!("需求集版本不存在: {key}"))?;
        if let Some(b) = &record.frozen {
            return Err(format!(
                "需求集 {key} 已冻结为基线 {}（冻结人 {}），不得重复冻结",
                b.baseline_id, b.frozen_by
            ));
        }
        if !record.reports_ready() || (history.is_none() && record.approved_items().is_err()) {
            return Err(format!(
                "{AUDIT_LABEL_REQ_OPEN_CONFLICT}: 条件未满足，禁止冻结（{key}）: {}",
                record.freeze_blockers()
            ));
        }
        let reports = record
            .reports
            .iter()
            .zip(SPECIALIST_ORDER)
            .map(|(slot, sp)| {
                let ReportState::Recorded(rec) = &slot.state else {
                    unreachable!("freezable 为真时三份报告都在档且非失败");
                };
                ReportSnapshot {
                    specialist: sp,
                    attempt: rec.attempt,
                    digest: rec.digest.clone(),
                    aid: rec.aid,
                }
            })
            .collect::<Vec<_>>()
            .try_into()
            .expect("三槽定长");
        let approved_item_ids = if history.is_some() {
            None
        } else {
            Some(record.approved_items()?.into_iter().map(|item| item.item_id.clone()).collect())
        };
        let baseline = FrozenBaseline {
            approved_item_ids,
            baseline_id: format!("{}-b{:04}", record.set_id, record.rev),
            frozen_by: frozen_by.to_string(),
            at_ms,
            reports,
            invalidated: None,
        };
        record.frozen = Some(baseline.clone());
        record.validate()?;
        Ok(baseline)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &str = "系统总体要求：\n1. 支持离线推理；断网冷启成功率不低于 95%\n2. 审计日志留存 180 天\n（3）密钥文件权限 0600\n(4) 禁止明文回显密钥";

    fn texts_of(segs: &[SplitSegment]) -> Vec<&str> {
        segs.iter().map(|s| s.text.as_str()).collect()
    }

    #[test]
    fn split_numbers_lines_and_semicolons_with_anchors_back_to_source() {
        let segs = split_requirements(TEXT);
        assert_eq!(
            texts_of(&segs),
            vec![
                "系统总体要求：",
                "支持离线推理",
                "断网冷启成功率不低于 95%",
                "审计日志留存 180 天",
                "密钥文件权限 0600",
                "禁止明文回显密钥",
            ]
        );
        // 锚点回指：每条文本都能从原文区间逐字节取回（对照原文逐条确认的数据面）
        for seg in &segs {
            assert_eq!(&TEXT[seg.span.start..seg.span.end], seg.text, "锚点必须逐字节回指");
        }
        // 编号前缀不计入条目文本，但锚点定位在原文之中
        assert!(TEXT[..segs[1].span.start].trim_end().ends_with("1."));
        assert!(TEXT[..segs[4].span.start].ends_with("（3）"));
    }

    #[test]
    fn split_drops_blank_segments_and_accepts_halfwidth_prefixes() {
        let segs = split_requirements("\n\n  \n1、首条\n\n2)次条\n正文一行\n");
        assert_eq!(texts_of(&segs), vec!["首条", "次条", "正文一行"]);
        for seg in &segs {
            assert_eq!(&"\n\n  \n1、首条\n\n2)次条\n正文一行\n"[seg.span.start..seg.span.end], seg.text);
        }
        // 全空白与空文本：无条目
        assert!(split_requirements(" \n\t\n").is_empty());
        assert!(split_requirements("").is_empty());
        // 四位数字不是编号前缀（年份等），按普通行处理
        assert_eq!(texts_of(&split_requirements("2026. 年度规划")), vec!["2026. 年度规划"]);
    }

    fn item(ordinal: u32, acceptance: &[&str], span: (usize, usize)) -> RequirementItem {
        RequirementItem {
            item_id: format!("set-a-{ordinal:04}"),
            ordinal,
            text: format!("条目 {ordinal}"),
            span: TextSpan { start: span.0, end: span.1 },
            acceptance: acceptance.iter().map(|s| s.to_string()).collect(),
            owner: "erin".into(),
            iteration: "iter-1".into(),
            capacity: 3,
            confirmed: None,
        }
    }

    #[test]
    fn governance_detection_flags_duplicates_conflicts_and_manual_review() {
        // 完全相同验收条目（集合语义，顺序无关）→ 重复，置信 100，不待人工
        let items = vec![
            item(1, &["断网冷启成功率不低于 95%", "审计留存 180 天"], (0, 10)),
            item(2, &["审计留存 180 天", "断网冷启成功率不低于 95%"], (20, 30)),
        ];
        let f = detect_findings(&items);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].kind, FindingKind::Duplicate);
        assert_eq!(f[0].confidence, 100);
        assert!(!f[0].needs_manual, "强规则命中不标待人工");
        assert_eq!((f[0].left.as_str(), f[0].right.as_str()), ("set-a-0001", "set-a-0002"));

        // 同锚点重叠（验收互不相同）→ 重复，置信 60，待人工判定
        let f = detect_findings(&[item(1, &["甲"], (0, 10)), item(2, &["乙"], (5, 15))]);
        assert_eq!(f.len(), 1);
        assert_eq!((f[0].kind, f[0].confidence, f[0].needs_manual), (FindingKind::Duplicate, 60, true));

        // 必须/禁止对立（其余文字相同）→ 冲突，置信 100，不待人工
        let f = detect_findings(&[
            item(1, &["网关必须记录审计日志"], (0, 10)),
            item(2, &["网关禁止记录审计日志"], (20, 30)),
        ]);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!(f[0].kind, FindingKind::Conflict);
        assert_eq!(f[0].confidence, 100);
        assert!(!f[0].needs_manual);

        // 验收条目部分相同 → 重复，置信 40，待人工判定（不自动裁决）
        let f = detect_findings(&[
            item(1, &["鉴权", "加密"], (0, 10)),
            item(2, &["鉴权", "备份"], (20, 30)),
        ]);
        assert_eq!(f.len(), 1);
        assert_eq!((f[0].kind, f[0].confidence, f[0].needs_manual), (FindingKind::Duplicate, 40, true));

        // 锚点重叠 + 双方各含对立词（其余文字不同）→ 冲突（60，待人工）与重复（60）各一条
        let f = detect_findings(&[
            item(1, &["接口必须鉴权"], (0, 10)),
            item(2, &["调试通道禁止鉴权"], (5, 15)),
        ]);
        assert_eq!(f.len(), 2, "{f:?}");
        assert!(f.iter().any(|x| x.kind == FindingKind::Duplicate && x.needs_manual));
        assert!(f.iter().any(|x| x.kind == FindingKind::Conflict && x.needs_manual));

        // 规则外（无验收条目、锚点不重叠、无对立词）→ 无发现，不自动裁决
        assert!(detect_findings(&[item(1, &[], (0, 10)), item(2, &[], (20, 30))]).is_empty());
        assert!(
            detect_findings(&[item(1, &["甲"], (0, 10)), item(2, &["乙"], (20, 30))]).is_empty(),
            "规则外情形不产生发现"
        );
    }

    fn record(set: &str, rev: u64, text: &str, source: &str, at_ms: u64, importer: &str) -> RequirementSetRecord {
        build_requirement_set(
            "alpha",
            "proj-a",
            set,
            rev,
            source,
            "p3#7",
            text,
            &[
                ItemPlan { acceptance: vec!["验收一".into()], owner: "erin".into(), iteration: "iter-1".into(), capacity: 2 },
                ItemPlan { acceptance: vec!["验收二".into()], owner: "dave".into(), iteration: "iter-1".into(), capacity: 3 },
            ],
            importer,
            at_ms,
        )
        .unwrap()
    }

    #[test]
    fn import_replays_conflicts_and_keeps_generations() {
        let mut store = RequirementStore::default();
        let first = record("set-a", 1, "1. 甲\n2. 乙", "src-1", 1000, "alice");
        store.import(first.clone()).unwrap();
        assert_eq!(store.get("alpha", "set-a", 1), Some(&first));

        // 同键同摘要（导入时间与导入人不参与摘要）：回放，不重建
        let same = record("set-a", 1, "1. 甲\n2. 乙", "src-1", 2000, "bob");
        assert_eq!(same.import_digest, first.import_digest, "摘要排除导入时间与导入人");
        assert_eq!(
            store.admit_import("alpha", "set-a", "proj-a", "src-1", 1, &same.import_digest).unwrap(),
            ImportAdmission::Replayed
        );

        // 同键异文：冲突
        let tampered = record("set-a", 1, "1. 甲改\n2. 乙", "src-1", 3000, "alice");
        assert_eq!(
            store.admit_import("alpha", "set-a", "proj-a", "src-1", 1, &tampered.import_digest).unwrap(),
            ImportAdmission::Conflict { saved_digest: first.import_digest.clone() }
        );

        // 换源同键：拒绝（不重建需求）
        assert!(store.admit_import("alpha", "set-a", "proj-a", "src-2", 1, &first.import_digest).is_err());

        // 重复导入落盘：防御性拒绝
        assert!(store.import(first.clone()).is_err(), "daemon 不写重放记录，重放导入不得再落键");

        // 新版本：Fresh，旧版本留存（两代可追溯）
        // 元数据对齐：3 条拆分但只有 2 条元数据 → 构造期拒绝
        assert!(build_requirement_set(
            "alpha", "proj-a", "set-a", 2, "src-1", "p3#7", "1. 甲\n2. 乙\n3. 丙",
            &[ItemPlan::default(), ItemPlan::default()], "alice", 1,
        )
        .is_err());
        let v2 = record("set-a", 2, "1. 甲改\n2. 乙改", "src-1", 4000, "alice");
        assert_eq!(store.admit_import("alpha", "set-a", "proj-a", "src-1", 2, &v2.import_digest).unwrap(), ImportAdmission::Fresh);
        store.import(v2.clone()).unwrap();
        assert!(store.get("alpha", "set-a", 1).is_some(), "旧版本留存");
        assert_eq!(store.get("alpha", "set-a", 2), Some(&v2));
        assert_eq!(store.list().len(), 2);

        // 版本回退：拒绝
        let low = record("set-b", 2, "1. 甲\n2. 乙", "src-9", 5000, "alice");
        store.import(low).unwrap();
        assert!(store.admit_import("alpha", "set-b", "proj-a", "src-9", 1, &record("set-b", 1, "1. 甲\n2. 乙", "src-9", 5100, "alice").import_digest).is_err());
    }

    #[test]
    fn revision_lineage_is_bound_to_its_space() {
        let mut store = RequirementStore::default();
        let first = record("set-l", 1, "1. 甲\n2. 乙", "src-1", 1000, "alice");
        store.import(first.clone()).unwrap();

        // 新版本换到另一个空间：修订谱系绑定首次导入的空间（F-1），拒绝且状态不变
        let cross_v2 = build_requirement_set(
            "alpha", "proj-b", "set-l", 2, "src-1", "p3#7", "1. 甲改\n2. 乙",
            &[
                ItemPlan { acceptance: vec!["验收一改".into()], owner: "erin".into(), iteration: "iter-1".into(), capacity: 2 },
                ItemPlan { acceptance: vec!["验收二".into()], owner: "dave".into(), iteration: "iter-1".into(), capacity: 3 },
            ],
            "bob", 2000,
        )
        .unwrap();
        assert!(
            store.admit_import("alpha", "set-l", "proj-b", "src-1", 2, &cross_v2.import_digest).is_err(),
            "跨空间新版本导入判定拒绝"
        );
        assert!(store.import(cross_v2.clone()).is_err(), "跨空间新版本不得落库");
        assert_eq!(store.list().len(), 1, "拒绝后状态不变");
        assert!(store.get("alpha", "set-l", 2).is_none());
        // 同版本跨空间重投也拒绝（谱系唯一空间）
        assert!(
            store.admit_import("alpha", "set-l", "proj-b", "src-1", 1, &first.import_digest).is_err(),
            "同版本跨空间重投拒绝"
        );

        // 同空间后续版本仍 Fresh 可落库（拒绝不得误伤正常谱系）
        let v2 = record("set-l", 2, "1. 甲改\n2. 乙", "src-1", 3000, "alice");
        assert_eq!(
            store.admit_import("alpha", "set-l", "proj-a", "src-1", 2, &v2.import_digest).unwrap(),
            ImportAdmission::Fresh
        );
        store.import(v2.clone()).unwrap();
        assert_eq!(store.get("alpha", "set-l", 2), Some(&v2));
        assert!(store.get("alpha", "set-l", 1).is_some(), "旧版本留存");
    }

    #[test]
    fn build_validates_shapes_and_metadata_alignment() {
        // 空文本 / 拆分后无条目 / 非法标识 / 版本 0 / 空锚点：构造期拒绝
        assert!(build_requirement_set("alpha", "proj-a", "set-a", 1, "src-1", "p3#7", " \n", &[], "alice", 1).is_err());
        assert!(build_requirement_set("alpha", "proj-a", "Bad-ID", 1, "src-1", "p3#7", "1. 甲", &[], "alice", 1).is_err());
        assert!(build_requirement_set("alpha", "proj-a", "set-a", 0, "src-1", "p3#7", "1. 甲", &[], "alice", 1).is_err());
        assert!(build_requirement_set("alpha", "no-such", "set-a", 1, "src-1", " ", "1. 甲", &[], "alice", 1).is_err());
        // 元数据数量不对齐：拒绝
        assert!(build_requirement_set("alpha", "proj-a", "set-a", 1, "src-1", "p3#7", "1. 甲\n2. 乙",
            &[ItemPlan::default()], "alice", 1).is_err());
        // 合法构造：条目编号、锚点回指与三报告槽
        let r = record("set-c", 1, "1. 甲\n2. 乙", "src-1", 1, "alice");
        assert_eq!(r.items.iter().map(|i| (i.item_id.as_str(), i.ordinal)).collect::<Vec<_>>(),
            vec![("set-c-0001", 1), ("set-c-0002", 2)]);
        for (idx, it) in r.items.iter().enumerate() {
            assert_eq!(&r.source_text[it.span.start..it.span.end], it.text);
            assert!(it.confirmed.is_none(), "导入后待确认");
            assert_eq!(it.owner, ["erin", "dave"][idx]);
            assert_eq!((it.iteration.as_str(), it.capacity), ("iter-1", [2, 3][idx]));
            assert_eq!(it.acceptance, vec![["验收一", "验收二"][idx].to_string()]);
        }
        for (slot, sp) in r.reports.iter().zip(SPECIALIST_ORDER) {
            assert_eq!((slot.specialist, slot.next_attempt), (sp, 1));
            assert_eq!(slot.quota, req_specialist_profile(sp).default_quota);
            assert_eq!(slot.state, ReportState::Pending);
            assert!(slot.rejected.is_empty());
        }
        assert!(!r.import_digest.is_empty());
    }

    #[test]
    fn confirm_records_confirmer_and_rejects_reconfirmation() {
        let mut store = RequirementStore::default();
        store.import(record("set-a", 1, "1. 甲\n2. 乙", "src-1", 1, "alice")).unwrap();
        let confirmed = store.confirm_item("alpha", "set-a", 1, "set-a-0001", "alice", 1234).unwrap();
        assert_eq!(confirmed.confirmed, Some(ItemConfirmation { by: "alice".into(), at_ms: 1234 }));
        // 重复确认：拒绝
        assert!(store.confirm_item("alpha", "set-a", 1, "set-a-0001", "alice", 1300).is_err());
        // 确认人不能为空；条目/需求集不存在：显式失败
        assert!(store.confirm_item("alpha", "set-a", 1, "set-a-0002", " ", 1400).is_err());
        assert!(store.confirm_item("alpha", "set-a", 1, "set-a-9999", "alice", 1500).is_err());
        assert!(store.confirm_item("alpha", "nope", 1, "set-a-0001", "alice", 1600).is_err());
        // 确认状态随记录校验通过（WAL 重放面）
        store.get("alpha", "set-a", 1).unwrap().validate().unwrap();
    }

    #[test]
    fn report_slots_are_idempotent_per_specialist_and_attempt() {
        let mut store = RequirementStore::default();
        store.import(record("set-a", 1, "1. 甲\n2. 乙", "src-1", 1, "alice")).unwrap();
        // 新键：写入
        let d1 = report_digest(ReqSpecialist::Governance, "alpha", "set-a", 1, 1, "治理通过", None);
        assert_eq!(store.admit_report("alpha", "set-a", 1, ReqSpecialist::Governance, 1, &d1).unwrap(), ReportAdmission::Fresh);
        let rec1 = ReportRecord { attempt: 1, digest: d1.clone(), aid: 11, summary: "治理通过".into(), failure: None, findings: Vec::new() };
        store.record_report("alpha", "set-a", 1, ReqSpecialist::Governance, rec1.clone()).unwrap();
        // 同槽同摘要：回放原结果
        assert_eq!(store.admit_report("alpha", "set-a", 1, ReqSpecialist::Governance, 1, &d1).unwrap(),
            ReportAdmission::Replay { report: rec1.clone() });
        // 同槽异文：冲突
        let d2 = report_digest(ReqSpecialist::Governance, "alpha", "set-a", 1, 1, "治理改口", None);
        assert_eq!(store.admit_report("alpha", "set-a", 1, ReqSpecialist::Governance, 1, &d2).unwrap(),
            ReportAdmission::Conflict { saved_digest: d1.clone() });
        // 已提交后不经驳回换尝试号：拒绝
        assert!(store.admit_report("alpha", "set-a", 1, ReqSpecialist::Governance, 2, &d2).is_err());
        // 重放记录不得再落槽（daemon 不写重放记录，防御性拒绝）
        assert!(store.record_report("alpha", "set-a", 1, ReqSpecialist::Governance, rec1).is_err());
        // 另一专家互不影响：Doc 的尝试号 1 仍是新键
        let dd = report_digest(ReqSpecialist::Doc, "alpha", "set-a", 1, 1, "文档就绪", None);
        assert_eq!(store.admit_report("alpha", "set-a", 1, ReqSpecialist::Doc, 1, &dd).unwrap(), ReportAdmission::Fresh);
        // 需求集不存在 / 尝试号不匹配：显式失败
        assert!(store.admit_report("alpha", "nope", 1, ReqSpecialist::Doc, 1, &dd).is_err());
        assert!(store.admit_report("alpha", "set-a", 1, ReqSpecialist::Planner, 2, &dd).is_err());
    }

    #[test]
    fn failure_states_are_recorded_and_redone_with_a_higher_attempt() {
        let mut store = RequirementStore::default();
        store.import(record("set-a", 1, "1. 甲\n2. 乙", "src-1", 1, "alice")).unwrap();
        let df = report_digest(ReqSpecialist::Doc, "alpha", "set-a", 1, 1, "上游超时", Some("模型供给超时"));
        assert_eq!(store.admit_report("alpha", "set-a", 1, ReqSpecialist::Doc, 1, &df).unwrap(), ReportAdmission::Fresh);
        store.record_report("alpha", "set-a", 1, ReqSpecialist::Doc, ReportRecord {
            attempt: 1, digest: df.clone(), aid: 12, summary: "上游超时".into(),
            failure: Some("模型供给超时".into()), findings: Vec::new(),
        }).unwrap();
        // 失败状态显式在档，不静默丢弃；同摘要重投回放，异文冲突
        let slot = store.report_slot("alpha", "set-a", 1, ReqSpecialist::Doc).unwrap();
        assert!(matches!(&slot.state, ReportState::Recorded(r) if r.failure.as_deref() == Some("模型供给超时")));
        assert_eq!(slot.next_attempt, 2, "失败后下一次尝试号递增");
        assert_eq!(store.admit_report("alpha", "set-a", 1, ReqSpecialist::Doc, 1, &df).unwrap(),
            ReportAdmission::Replay { report: ReportRecord { attempt: 1, digest: df.clone(), aid: 12, summary: "上游超时".into(), failure: Some("模型供给超时".into()), findings: Vec::new() } });
        let other = report_digest(ReqSpecialist::Doc, "alpha", "set-a", 1, 1, "换了摘要", None);
        assert!(matches!(store.admit_report("alpha", "set-a", 1, ReqSpecialist::Doc, 1, &other).unwrap(),
            ReportAdmission::Conflict { .. }));
        // 失败记录不可驳回（直接以更高尝试号重做）
        assert!(store.reject_report("alpha", "set-a", 1, ReqSpecialist::Doc, "carol", "驳回失败记录", 1).is_err());
        // 更高尝试号重做：无需驳回，直接新键
        let d2 = report_digest(ReqSpecialist::Doc, "alpha", "set-a", 1, 2, "文档就绪", None);
        assert_eq!(store.admit_report("alpha", "set-a", 1, ReqSpecialist::Doc, 2, &d2).unwrap(), ReportAdmission::Fresh);
        store.record_report("alpha", "set-a", 1, ReqSpecialist::Doc, ReportRecord {
            attempt: 2, digest: d2, aid: 14, summary: "文档就绪".into(), failure: None, findings: Vec::new(),
        }).unwrap();
        assert!(matches!(&store.report_slot("alpha", "set-a", 1, ReqSpecialist::Doc).unwrap().state,
            ReportState::Recorded(r) if r.attempt == 2 && r.failure.is_none()));
    }

    #[test]
    fn rejection_redoes_only_the_rejected_specialist() {
        let mut store = RequirementStore::default();
        store.import(record("set-a", 1, "1. 甲\n2. 乙", "src-1", 1, "alice")).unwrap();
        store.confirm_item("alpha", "set-a", 1, "set-a-0001", "alice", 100).unwrap();
        for (idx, sp) in SPECIALIST_ORDER.iter().enumerate() {
            let d = report_digest(*sp, "alpha", "set-a", 1, 1, &format!("报告-{idx}"), None);
            store.record_report("alpha", "set-a", 1, *sp, ReportRecord {
                attempt: 1, digest: d, aid: 10 + idx as Aid, summary: format!("报告-{idx}"),
                failure: None, findings: Vec::new(),
            }).unwrap();
        }
        // 驳回 Doc（裁决人 carol）：仅 Doc 槽重做
        let rejected = store.reject_report("alpha", "set-a", 1, ReqSpecialist::Doc, "carol", "遗漏锚点", 999).unwrap();
        assert_eq!((rejected.adjudicator.as_str(), rejected.reason.as_str(), rejected.report.attempt), ("carol", "遗漏锚点", 1));
        let record = store.get("alpha", "set-a", 1).unwrap().clone();
        let doc = &record.reports[1];
        assert_eq!((doc.next_attempt, doc.rejected.len()), (2, 1));
        assert_eq!(doc.state, ReportState::Pending);
        assert_eq!(doc.rejected[0].adjudicator, "carol");
        // 另两份报告与已确认条目不动
        assert!(matches!(&record.reports[0].state, ReportState::Recorded(r) if r.attempt == 1));
        assert!(matches!(&record.reports[2].state, ReportState::Recorded(r) if r.attempt == 1));
        assert_eq!(record.reports[0].rejected.len() + record.reports[2].rejected.len(), 0);
        assert!(record.items[0].confirmed.is_some(), "已确认条目不动");
        // 重复驳回（槽已 Pending）：拒绝
        assert!(store.reject_report("alpha", "set-a", 1, ReqSpecialist::Doc, "carol", "再驳", 1000).is_err());
        // Doc 以尝试号 2 重做成功
        let d2 = report_digest(ReqSpecialist::Doc, "alpha", "set-a", 1, 2, "文档复审", None);
        store.record_report("alpha", "set-a", 1, ReqSpecialist::Doc, ReportRecord {
            attempt: 2, digest: d2, aid: 20, summary: "文档复审".into(), failure: None, findings: Vec::new(),
        }).unwrap();
        assert!(matches!(&store.get("alpha", "set-a", 1).unwrap().reports[1].state,
            ReportState::Recorded(r) if r.attempt == 2));
        // 裁决人/原因为空：拒绝
        assert!(store.reject_report("alpha", "set-a", 1, ReqSpecialist::Planner, " ", "r", 1).is_err());
        assert!(store.reject_report("alpha", "set-a", 1, ReqSpecialist::Planner, "carol", " ", 1).is_err());
        record.validate().unwrap();
    }

    #[test]
    fn digests_are_deterministic_and_scope_their_inputs() {
        let a = import_digest("alpha", "proj-a", "set-a", 1, "src-1", "p3#7", "1. 甲", &[]);
        let b = import_digest("alpha", "proj-a", "set-a", 1, "src-1", "p3#7", "1. 甲", &[]);
        assert_eq!(a, b);
        // 任一业务输入不同 → 摘要不同
        assert_ne!(a, import_digest("beta", "proj-a", "set-a", 1, "src-1", "p3#7", "1. 甲", &[]));
        assert_ne!(a, import_digest("alpha", "proj-a", "set-a", 2, "src-1", "p3#7", "1. 甲", &[]));
        assert_ne!(a, import_digest("alpha", "proj-a", "set-a", 1, "src-2", "p3#7", "1. 甲", &[]));
        assert_ne!(a, import_digest("alpha", "proj-a", "set-a", 1, "src-1", "p4#1", "1. 甲", &[]));
        assert_ne!(a, import_digest("alpha", "proj-a", "set-a", 1, "src-1", "p3#7", "1. 乙", &[]));
        assert_ne!(a, import_digest("alpha", "proj-a", "set-a", 1, "src-1", "p3#7", "1. 甲",
            &[ItemPlan { owner: "erin".into(), ..Default::default() }]));
        // 报告摘要：专家/尝试号/摘要/失败参与，运行 aid 不参与（重放成立前提）
        let r1 = report_digest(ReqSpecialist::Doc, "alpha", "set-a", 1, 1, "s", None);
        assert_eq!(r1, report_digest(ReqSpecialist::Doc, "alpha", "set-a", 1, 1, "s", None));
        assert_ne!(r1, report_digest(ReqSpecialist::Planner, "alpha", "set-a", 1, 1, "s", None));
        assert_ne!(r1, report_digest(ReqSpecialist::Doc, "alpha", "set-a", 1, 2, "s", None));
        assert_ne!(r1, report_digest(ReqSpecialist::Doc, "alpha", "set-a", 1, 1, "t", None));
        assert_ne!(r1, report_digest(ReqSpecialist::Doc, "alpha", "set-a", 1, 1, "s", Some("f")));
    }

    /// I-1 回归 A：贴近公告上限的原文（~61KB < 64KB，每条 < 8KB）必须能导入——
    /// 摘要长度不得让 64KB 的原文上限变成实际 ~8KB。
    #[test]
    fn full_size_source_text_imports_within_the_advertised_caps() {
        let unit = "离线推理成功率不低于 95% 的约束与验收"; // 53 字节
        let mut text = String::new();
        for n in 1..=8u32 {
            text.push_str(&format!("{n}. {} \n", unit.repeat(145)));
        }
        assert!(text.len() > 60 * 1024 && text.len() < MAX_REQUIREMENT_TEXT_BYTES, "{}", text.len());
        let record = build_requirement_set(
            "alpha", "proj-a", "set-big", 1, "src-1", "p1#1", &text,
            &vec![ItemPlan::default(); 8], "alice", 1,
        )
        .expect("贴近公告上限的原文必须可导入");
        assert_eq!(record.items.len(), 8);
        assert!(!record.import_digest.is_empty());
        assert!(
            record.import_digest.len() <= MAX_DIGEST_BYTES,
            "导入摘要必须与输入上限自洽: {}",
            record.import_digest.len()
        );
        RequirementStore::default().import(record).unwrap();
    }

    /// I-1 回归 B：重复密集条目集（3.02 的目标场景）的治理报告必须可提交——
    /// 服务端推导的发现列表不得把报告摘要顶过上限，堵死 06.2 的三报告闸门。
    #[test]
    fn duplicate_heavy_findings_do_not_block_the_governance_report() {
        let mut text = String::new();
        let mut items = Vec::new();
        for n in 1..=12u32 {
            text.push_str(&format!("{n}. 第 {n} 条原始约束\n"));
            items.push(ItemPlan {
                acceptance: vec!["断网冷启成功率不低于 95%".into()],
                ..Default::default()
            });
        }
        let record = build_requirement_set(
            "alpha", "proj-a", "set-dup", 1, "src-1", "p1#1", &text, &items, "alice", 1,
        )
        .unwrap();
        let findings = detect_findings(&record.items);
        assert!(findings.len() >= 66, "12 条同验收至少 66 对重复: {}", findings.len());
        assert!(findings.iter().all(|f| f.confidence == 100 && !f.needs_manual));
        let digest = report_digest(ReqSpecialist::Governance, "alpha", "set-dup", 1, 1, "重复集治理报告", None);
        assert!(digest.len() <= MAX_DIGEST_BYTES, "报告摘要必须受上限保护: {}", digest.len());
        let mut store = RequirementStore::default();
        store.import(record).unwrap();
        store
            .record_report("alpha", "set-dup", 1, ReqSpecialist::Governance, ReportRecord {
                attempt: 1,
                digest,
                aid: 7,
                summary: "重复集治理报告".into(),
                failure: None,
                findings,
            })
            .expect("重复密集集的治理报告必须可提交（含显式失败记录的路径）");
        assert!(matches!(&store.get("alpha", "set-dup", 1).unwrap().reports[0].state,
            ReportState::Recorded(r) if r.findings.len() >= 66));
    }

    /// 06.2 裁决测试环境：两条互斥验收条目（必须/禁止对立 → 冲突对，置信 100）。
    fn conflicted_set() -> RequirementSetRecord {
        build_requirement_set(
            "alpha",
            "proj-a",
            "set-c",
            1,
            "src-1",
            "p3#7",
            "1. 网关审计策略甲\n2. 网关审计策略乙",
            &[
                ItemPlan {
                    acceptance: vec!["网关必须记录审计日志".into()],
                    owner: "erin".into(),
                    iteration: "iter-1".into(),
                    capacity: 2,
                },
                ItemPlan {
                    acceptance: vec!["网关禁止记录审计日志".into()],
                    owner: "dave".into(),
                    iteration: "iter-2".into(),
                    capacity: 3,
                },
            ],
            "alice",
            1_000,
        )
        .unwrap()
    }

    fn record_reports(store: &mut RequirementStore, org: &str, set: &str, rev: u64) {
        for (idx, sp) in SPECIALIST_ORDER.iter().enumerate() {
            let d = report_digest(*sp, org, set, rev, 1, &format!("报告-{idx}"), None);
            store
                .record_report(org, set, rev, *sp, ReportRecord {
                    attempt: 1,
                    digest: d,
                    aid: 10 + idx as Aid,
                    summary: format!("报告-{idx}"),
                    failure: None,
                    findings: Vec::new(),
                })
                .unwrap();
        }
    }

    /// 06.2 人工裁决：裁决扣减未决计数、内嵌双方原文差异（片段 + 锚点回指原文）、
    /// 同一对不重复裁决、非发现对不予裁决（detect_findings 输出与台账可对账）。
    #[test]
    fn adjudication_deducts_open_count_and_preserves_source_differences() {
        let mut store = RequirementStore::default();
        let record = conflicted_set();
        store.import(record.clone()).unwrap();
        // 一对互斥冲突（置信 100）
        assert_eq!(store.get("alpha", "set-c", 1).unwrap().open_findings().len(), 1);

        // 传反序也能规范化（按序号升序对齐 detect_findings 的输出对）
        let decided =
            store.adjudicate("alpha", "set-c", 1, "set-c-0002", "set-c-0001", AdjudicationOutcome::KeepLeft, "carol", "保留第一条", 2_000).unwrap();
        assert_eq!((decided.left.as_str(), decided.right.as_str()), ("set-c-0001", "set-c-0002"));
        assert_eq!(decided.kinds, vec![FindingKind::Conflict]);
        // 原文差异保留：裁决记录内嵌双方原文片段与锚点，且锚点逐字节回指导入原文
        assert_ne!(decided.left_text, decided.right_text, "双方原文差异不得丢失");
        for (text, span) in [(&decided.left_text, decided.left_span), (&decided.right_text, decided.right_span)] {
            assert_eq!(&record.source_text[span.start..span.end], text, "锚点逐字节回指原文");
        }
        assert_eq!((decided.adjudicator.as_str(), decided.reason.as_str(), decided.outcome), ("carol", "保留第一条", AdjudicationOutcome::KeepLeft));

        // 裁决后从未决计数中扣除
        let after = store.get("alpha", "set-c", 1).unwrap();
        assert_eq!(after.open_findings().len(), 0, "裁决扣减未决冲突计数");
        assert_eq!(after.adjudications.len(), 1);
        after.validate().unwrap();

        // 同一对不重复裁决（无论传参次序）
        assert!(store
            .adjudicate("alpha", "set-c", 1, "set-c-0001", "set-c-0002", AdjudicationOutcome::Merge, "carol", "再裁", 3_000)
            .is_err());
        // 非发现对（两条不同且无对立的条目不存在；用不存在的条目/自身对验证对账）
        assert!(store
            .adjudicate("alpha", "set-c", 1, "set-c-0001", "set-c-0001", AdjudicationOutcome::Merge, "carol", "自身", 3_000)
            .is_err());
        assert!(store
            .adjudicate("alpha", "set-c", 1, "set-c-0001", "set-c-9999", AdjudicationOutcome::Merge, "carol", "不存在", 3_000)
            .is_err());
        assert!(store
            .adjudicate("alpha", "nope", 1, "a", "b", AdjudicationOutcome::Merge, "carol", "r", 3_000)
            .is_err());
        // 裁决人/原因为空：拒绝
        assert!(store
            .adjudicate("alpha", "set-c", 1, "x", "y", AdjudicationOutcome::Merge, " ", "r", 3_000)
            .is_err());
    }

    #[test]
    fn trace_old_full_issue_retains_both_edges_after_compaction() {
        use crate::wal::{FactoryStateSnapshot, FactoryWal, FactoryWalOp};
        use std::io::Write;
        let mut state = FactoryStateSnapshot::default();
        let store = &mut state.requirements;
        store.import(conflicted_set()).unwrap();
        record_reports(store, "alpha", "set-c", 1);
        store.adjudicate("alpha", "set-c", 1, "set-c-0001", "set-c-0002", AdjudicationOutcome::KeepLeft, "carol", "保留第一项", 3).unwrap();
        // 老版即使确认齐全也签发全部原条目，不能拿今天的裁决算法反推历史。
        store.confirm_fixture_items("set-c", 1, 4);
        let dir = std::env::temp_dir().join(format!("trace-old-issue-{}", std::process::id()));
        let path = dir.join("state.json");
        let wal = FactoryWal::new(path.clone(), 100);
        wal.compact(&state).unwrap();
        let append = |op| {
            let mut file = std::fs::OpenOptions::new().append(true).open(path.with_extension("wal.jsonl")).unwrap();
            writeln!(file, "{}", serde_json::to_string(&op).unwrap()).unwrap();
        };
        append(FactoryWalOp::RequirementFreeze {
            organization: "alpha".into(), set_id: "set-c".into(), rev: 1, frozen_by: "carol".into(), at_ms: 5,
        });
        append(FactoryWalOp::RequirementDraftGenerate { organization: "alpha".into(), set_id: "set-c".into(), rev: 1, at_ms: 6 });
        let generated = wal.load().unwrap();
        let sections = generated.plans.drafts.values().next().unwrap().sections.clone();
        assert_eq!(sections.len(), 2);
        append(FactoryWalOp::RequirementDraftIssue {
            organization: "alpha".into(), set_id: "set-c".into(), rev: 1, sections, by: "carol".into(), at_ms: 7,
        });
        let issued = wal.load().unwrap();
        wal.compact(&issued).unwrap();
        for state in [issued, wal.load().unwrap()] {
            assert!(state.plans.drafts.values().next().unwrap().issued.is_some());
            assert!(state.requirements.get("alpha", "set-c", 1).unwrap().approved_items().is_err(),
                "历史批准范围仅可读，不能重新产生签署权");
            let graph = crate::change::build_set_graph(&state.requirements, &state.plans, "alpha", "set-c", 1, None).unwrap();
            for id in ["set-c-0001", "set-c-0002"] {
                assert_eq!(graph.impact_closure(id, 8), ["set-c-draft-0001", "set-c-b0001"]);
            }
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn trace_approved_and_documented_edges_follow_the_actual_frozen_selection() {
        use crate::change::{build_set_graph, ChangeStore};
        use crate::planning::PlanStore;
        let mut store = RequirementStore::default();
        store.import(conflicted_set()).unwrap();
        record_reports(&mut store, "alpha", "set-c", 1);
        store.adjudicate("alpha", "set-c", 1, "set-c-0001", "set-c-0002", AdjudicationOutcome::KeepLeft, "carol", "保留第一项", 3).unwrap();
        store.confirm_fixture_items("set-c", 1, 4);
        store.freeze_baseline("alpha", "set-c", 1, "carol", 5).unwrap();
        let mut plans = PlanStore::default();
        let draft = plans.generate_draft(&store, "alpha", "set-c", 1, 6).unwrap();
        plans.issue_draft(&store, "alpha", "set-c", 1, &draft.sections, "carol", 8).unwrap();
        let record = store.get("alpha", "set-c", 1).unwrap();
        let items: Vec<_> = record.items.iter().map(|item| ItemPlan {
            acceptance: item.acceptance.clone(), owner: item.owner.clone(), iteration: item.iteration.clone(), capacity: item.capacity,
        }).collect();
        let next = build_requirement_set("alpha", "proj-a", "set-c", 2, "src-1", "p4#1",
            "1. 网关审计策略甲\n2. 网关审计策略丙", &items, "alice", 9).unwrap();
        store.import(next).unwrap();
        let change = ChangeStore::default().compute_analysis(&store, &plans, "alpha", "set-c", 2, None, 8, "alice", 10).unwrap();
        assert_eq!(change.changes.len(), 1);
        assert_eq!(change.changes[0].item_id, "set-c-0002");
        assert!(change.impact.by_group["document"].is_empty(), "{:?}", change.impact);
        assert!(change.impact.by_group["release"].is_empty());
        let graph = build_set_graph(&store, &plans, "alpha", "set-c", 1, None).unwrap();
        assert_eq!(graph.impact_closure("set-c-0001", 8).len(), 2);
        assert!(graph.impact_closure("set-c-0002", 8).is_empty());
    }

    #[test]
    fn adjudicated_documents_use_only_retained_items_and_require_revisions_for_merges() {
        use crate::planning::PlanStore;
        for (outcome, keep) in [(AdjudicationOutcome::KeepLeft, Some(0)), (AdjudicationOutcome::KeepRight, Some(1)),
            (AdjudicationOutcome::Merge, None), (AdjudicationOutcome::VoidBoth, None)] {
            let mut store = RequirementStore::default();
            store.import(conflicted_set()).unwrap();
            record_reports(&mut store, "alpha", "set-c", 1);
            store.adjudicate("alpha", "set-c", 1, "set-c-0001", "set-c-0002", outcome, "carol", "裁决", 3).unwrap();
            store.confirm_fixture_items("set-c", 1, 4);
            let freeze = store.freeze_baseline("alpha", "set-c", 1, "carol", 5);
            let Some(index) = keep else {
                assert!(freeze.unwrap_err().contains("新版本"));
                continue;
            };
            freeze.unwrap();
            let record = store.get("alpha", "set-c", 1).unwrap();
            assert_eq!(record.items.len(), 2);
            let mut plans = PlanStore::default();
            let draft = plans.generate_draft(&store, "alpha", "set-c", 1, 6).unwrap();
            assert_eq!(draft.sections.len(), 1);
            assert_eq!(draft.sections[0].item_id, record.items[index].item_id);
            assert!(!draft.body.contains(&record.items[1-index].text));
            let mut extra = draft.sections.clone();
            let mut rejected = extra[0].clone();
            rejected.item_id = record.items[1-index].item_id.clone();
            rejected.text = record.items[1-index].text.clone();
            rejected.acceptance = record.items[1-index].acceptance.clone();
            extra.push(rejected);
            assert!(plans.issue_draft(&store, "alpha", "set-c", 1, &extra, "carol", 7).is_err());
            plans.issue_draft(&store, "alpha", "set-c", 1, &draft.sections, "carol", 8).unwrap();
            let (ms, _) = plans.schedule_milestone(&store, "alpha", "set-c", 1, "ms", "i", "r", 10, "erin", 9).unwrap();
            assert_eq!(ms.item_ids, vec![record.items[index].item_id.clone()]);
        }
    }

    /// 06.2 冻结闸门三态：真冻结（freezable 接线）→ 产生基线与三报告快照；
    /// 未裁决 / 报告缺份 → 拒绝且错误含未决数与缺失项标识；冻结后只读。
    #[test]
    fn freeze_gate_wires_freezable_and_freeze_makes_the_rev_read_only() {
        let mut store = RequirementStore::default();
        store.import(conflicted_set()).unwrap();
        record_reports(&mut store, "alpha", "set-c", 1);

        // 三报告同版但未裁决冲突 1 对 → 拒绝（open-conflict），错误含未决数
        let err = store.freeze_baseline("alpha", "set-c", 1, "carol", 5_000).unwrap_err();
        assert!(err.starts_with(AUDIT_LABEL_REQ_OPEN_CONFLICT), "{err}");
        assert!(err.contains("未裁决冲突 1 对"), "{err}");
        assert!(store.get("alpha", "set-c", 1).unwrap().frozen.is_none(), "拒绝不得落冻结态");

        // 裁决后冻结成功：基线版本号、冻结人、三份报告快照引用
        store
            .adjudicate("alpha", "set-c", 1, "set-c-0001", "set-c-0002", AdjudicationOutcome::KeepLeft, "carol", "保留第一条", 5_100)
            .unwrap();
        // 三份报告和裁决不能代替逐条确认。零确认和部分确认均不得冻结。
        for (index, id) in ["set-c-0001", "set-c-0002"].iter().enumerate() {
            let err = store.freeze_baseline("alpha", "set-c", 1, "carol", 5_110).unwrap_err();
            assert!(err.contains(&format!("未确认 {} 条", 2 - index)), "{err}");
            assert!(!store.get("alpha", "set-c", 1).unwrap().is_frozen());
            store.confirm_item("alpha", "set-c", 1, id, "gina", 5_120).unwrap();
        }
        let baseline = store.freeze_baseline("alpha", "set-c", 1, "carol", 5_200).unwrap();
        assert_eq!(baseline.baseline_id, "set-c-b0001");
        assert_eq!(baseline.frozen_by, "carol");
        for (idx, (snap, sp)) in baseline.reports.iter().zip(SPECIALIST_ORDER).enumerate() {
            assert_eq!(snap.specialist, sp);
            assert_eq!(snap.attempt, 1);
            assert_eq!(snap.aid, 10 + idx as Aid);
            assert!(!snap.digest.is_empty());
        }
        let frozen = store.get("alpha", "set-c", 1).unwrap();
        assert_eq!(frozen.frozen.as_ref().unwrap(), &baseline);
        frozen.validate().unwrap();
        let before_rejections = frozen.clone();

        // 重复冻结：拒绝
        assert!(store.freeze_baseline("alpha", "set-c", 1, "carol", 5_300).is_err());

        // 冻结后只读：确认 / 报告提交（含回放）/ 驳回 / 裁决对该 rev 一律拒绝
        assert!(store.confirm_item("alpha", "set-c", 1, "set-c-0001", "alice", 5_400).is_err());
        let d1 = report_digest(ReqSpecialist::Doc, "alpha", "set-c", 1, 1, "报告-1", None);
        assert!(store.admit_report("alpha", "set-c", 1, ReqSpecialist::Doc, 1, &d1).is_err());
        assert!(store.record_report("alpha", "set-c", 1, ReqSpecialist::Doc, ReportRecord {
            attempt: 2,
            digest: report_digest(ReqSpecialist::Doc, "alpha", "set-c", 1, 2, "重做", None),
            aid: 99,
            summary: "重做".into(),
            failure: None,
            findings: Vec::new(),
        })
        .is_err());
        assert!(store.reject_report("alpha", "set-c", 1, ReqSpecialist::Doc, "carol", "冻结后驳回", 5_500).is_err());
        assert!(store
            .adjudicate("alpha", "set-c", 1, "set-c-0001", "set-c-0002", AdjudicationOutcome::Merge, "carol", "冻结后裁决", 5_600)
            .is_err());
        // 新基线的只读拒绝不得改动任何字段，包括合法确认人和时刻。
        assert_eq!(store.get("alpha", "set-c", 1).unwrap(), &before_rejections);
        // 已冻结但全未确认的历史快照也必须只读，不能事后补签。
        for item in &mut store.sets.get_mut("alpha@set-c:1").unwrap().items {
            item.confirmed = None;
        }
        assert!(store.confirm_item("alpha", "set-c", 1, "set-c-0001", "alice", 5_700).is_err());
        assert!(store.get("alpha", "set-c", 1).unwrap().items.iter().all(|i| i.confirmed.is_none()));
    }

    /// 06.2 报告缺份/异版同样拒绝冻结：未提交与显式失败的槽都算缺份，错误列出标识。
    #[test]
    fn freeze_is_blocked_when_reports_are_missing_or_failed() {
        let mut store = RequirementStore::default();
        store.import(conflicted_set()).unwrap();
        store
            .adjudicate("alpha", "set-c", 1, "set-c-0001", "set-c-0002", AdjudicationOutcome::KeepLeft, "carol", "保留第一条", 1)
            .unwrap();

        // 一份都没交：拒绝，错误列出三份缺项
        let err = store.freeze_baseline("alpha", "set-c", 1, "carol", 2).unwrap_err();
        assert!(err.contains("未裁决冲突 0 对"), "{err}");
        assert!(err.contains("req-governance（未提交"), "{err}");
        assert!(store.get("alpha", "set-c", 1).unwrap().frozen.is_none());

        // 交两份、第三份显式失败：仍拒绝（失败占位不算同版报告）
        for (idx, sp) in [ReqSpecialist::Governance, ReqSpecialist::Doc].into_iter().enumerate() {
            let d = report_digest(sp, "alpha", "set-c", 1, 1, &format!("报告-{idx}"), None);
            store
                .record_report("alpha", "set-c", 1, sp, ReportRecord {
                    attempt: 1,
                    digest: d,
                    aid: 10 + idx as Aid,
                    summary: format!("报告-{idx}"),
                    failure: None,
                    findings: Vec::new(),
                })
                .unwrap();
        }
        let df = report_digest(ReqSpecialist::Planner, "alpha", "set-c", 1, 1, "上游超时", Some("模型供给超时"));
        store
            .record_report("alpha", "set-c", 1, ReqSpecialist::Planner, ReportRecord {
                attempt: 1,
                digest: df,
                aid: 13,
                summary: "上游超时".into(),
                failure: Some("模型供给超时".into()),
                findings: Vec::new(),
            })
            .unwrap();
        let err = store.freeze_baseline("alpha", "set-c", 1, "carol", 3).unwrap_err();
        assert!(err.contains("req-planner（尝试号 1 显式失败）"), "{err}");

        // 规划专家以更高尝试号重做成功后：冻结通过（三份同版）
        let d2 = report_digest(ReqSpecialist::Planner, "alpha", "set-c", 1, 2, "规划完成", None);
        store
            .record_report("alpha", "set-c", 1, ReqSpecialist::Planner, ReportRecord {
                attempt: 2,
                digest: d2,
                aid: 14,
                summary: "规划完成".into(),
                failure: None,
                findings: Vec::new(),
            })
            .unwrap();
        store.confirm_fixture_items("set-c", 1, 3);
        let baseline = store.freeze_baseline("alpha", "set-c", 1, "carol", 4).unwrap();
        assert_eq!(baseline.reports[2].attempt, 2, "快照引用冻结时在档的尝试号");
        assert_eq!(baseline.reports[2].aid, 14);
    }
}
