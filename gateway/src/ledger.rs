//! token 账本(M3b + M6):内存 HashMap + 纯 Rust append-only JSONL journal + 原子快照。
//! M6 升级:
//! 1. 预扣(reserve)/结算(settle)/释放(release),在并发 LlmCall 下防止多请求同时通过余额检查导致超刷;
//! 2. 写前日志(ledger.jsonl, O_APPEND + sync_data) + 原子快照(ledger.json, tmp+sync_all+rename),
//!    崩溃窗口内已提交账目在重启 load() 时经 journal 重放完整恢复;
//! 3. 上游 HTTP I/O 期间不持账本锁,彻底消除单线程阻塞。
//!
//! ## 15.2 Embedding 网关协议摘要
//! - 请求:`Embedding { aid, model?, inputs, dimensions?, max_tokens }`。inputs 1..=64 条,每条非空且
//!   UTF-8 字节长 <=8192;dimensions 若给必须 1..=8192;max_tokens 1..=1_000_000;model 显式给出
//!   必须非空且 <=128 字节,省略时用 `Config.embedding_model`;`Config.embedding_url` 必须配置。
//! - 预扣与调用:SO_PEERCRED(aid 与对端 pid 相符)→ 输入/配置校验(失败 EINVAL,不预扣)→ reserve
//!   → 锁外调用上游恰好一次(失败不降级/不重试/不换边)→ 向量维度/条数/有限性校验。
//! - 用量与失败分类:
//!   * 用量已知(响应带 usage,`total_tokens` 缺则 `prompt_tokens`):无论成功还是维度校验失败,
//!     都按实际 usage 结算(`settle_from(aid, held, tokens, "embedding")`)并写 `JournalOp::Debit`。
//!   * 已确认未消费(`Unconsumed`:未外发或上游 4xx 拒绝):全额 `release`,不扣账、不写 journal。
//!   * 用量未知(`Unknown`:上游 5xx/网络/响应解析失败,或成功响应缺 usage):不释放预扣,
//!     登记 `Reconciliation` + `JournalOp::EmbeddingUnknown`,响应携带编号;成功向量仍返回
//!     `EmbeddingResult { input_tokens: 0, reconciliation_id: Some(id) }`,否则 `Err` 消息含
//!     「已登记对账 #<id>」。运维对账用 `resolve_embedding_reconciliation`(写 `ReconcileResolved`)。
//! - 权限边界:网关只做 SO_PEERCRED、预算/配额与计账;不解释任何知识库权限(`labels` 不参与判定)。

use crate::route::{self, CallMeta, Failure, Route, Sides, Upstream};
use crate::upstream::{CircuitBreaker, StreamChunk, StreamOutcome};
use abi::{Aid, GatewayRequest, GatewayResponse};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// M11:在途流式请求取消注册表(key = (aid, request_id))
#[derive(Default)]
pub struct StreamRegistry {
    active: Mutex<HashMap<(Aid, u64), Arc<AtomicBool>>>,
}

pub struct StreamGuard {
    registry: Arc<StreamRegistry>,
    key: (Aid, u64),
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        self.registry.active.lock().unwrap().remove(&self.key);
    }
}

impl StreamRegistry {
    pub fn register(self: &Arc<Self>, aid: Aid, request_id: u64) -> (Arc<AtomicBool>, StreamGuard) {
        let flag = Arc::new(AtomicBool::new(false));
        self.active.lock().unwrap().insert((aid, request_id), flag.clone());
        (flag, StreamGuard { registry: self.clone(), key: (aid, request_id) })
    }

    pub fn cancel(&self, aid: Aid, request_id: u64) -> bool {
        if let Some(flag) = self.active.lock().unwrap().get(&(aid, request_id)) {
            flag.store(true, Ordering::Relaxed);
            true
        } else {
            false
        }
    }
}

pub const LEDGER_PATH: &str = "/var/lib/rongos/gateway/ledger.json";

/// 15.2:Embedding 计账上游名(写入上游字段、journal 与 reconciliation)
pub const EMBEDDING_UPSTREAM_STR: &str = "embedding";
/// 15.2:单次 Embedding 请求允许的输入条数上界
pub const EMBEDDING_MAX_INPUTS: usize = 64;
/// 15.2:单条输入 UTF-8 字节长上界
pub const EMBEDDING_MAX_INPUT_BYTES: usize = 8192;
/// 15.2:向量维度上界(请求 dimensions 与响应向量长度同界)
pub const EMBEDDING_MAX_DIMENSIONS: u32 = 8192;
/// 15.2:max_tokens 预扣上限上界
pub const EMBEDDING_MAX_TOKENS: u32 = 1_000_000;
/// 15.2:显式 model 的字节长上界
const EMBEDDING_MAX_MODEL_BYTES: usize = 128;

/// 15.2:未知用量待对账记录(预扣 held 未释放,等待运维/账务解决)
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Reconciliation {
    pub id: u64,
    pub aid: Aid,
    pub held: u64,
    pub upstream: String,
    pub model: String,
    pub reason: String,
}

/// remaining:None = 不限(declared 0);Some(i64) = 余额,末笔透支可为负
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Account {
    pub parent: Aid,
    pub remaining: Option<i64>,
    /// A1:透传的应用层元数据标签(如 rongos.space / rongos.stage / rongos.role)
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    /// A1:本账户累计消耗 token 数
    #[serde(default)]
    pub used_tokens: u64,
    /// 线 2:最近一次成功调用打到的上游(remote / local);从没成功过就是 None
    #[serde(default)]
    pub upstream: Option<String>,
}

/// 写前日志单条操作(JSONL)
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub enum JournalOp {
    Register {
        aid: Aid,
        parent: Aid,
        declared: u64,
        #[serde(default)]
        labels: BTreeMap<String, String>,
    },
    Unregister { aid: Aid },
    Debit {
        aid: Aid,
        tokens: u64,
        /// 线 2:这笔消耗记在哪个上游(remote / local);线 2 之前写的 journal 行没有这个字段,按 remote 记
        #[serde(default = "default_upstream")]
        upstream: String,
    },
    /// 15.2:用量未知的 Embedding 请求登记对账(预扣保留)
    EmbeddingUnknown {
        id: u64,
        aid: Aid,
        held: u64,
        upstream: String,
        model: String,
        reason: String,
    },
    /// 15.2:对账解决(移除记录、释放预扣、按实际 token 扣账)
    ReconcileResolved {
        id: u64,
        aid: Aid,
        held: u64,
        tokens: u64,
        upstream: String,
    },
}

/// 线 2:旧 journal 行缺 upstream 时的缺省值
fn default_upstream() -> String {
    "remote".into()
}

#[derive(Default, Serialize, Deserialize)]
pub struct Ledger {
    pub accounts: HashMap<Aid, Account>,
    /// A1:按 rongos.space 标签归集的累计 token 消耗(即使 agent unregister 后仍保留历史归集)
    #[serde(default)]
    pub space_tokens: BTreeMap<String, u64>,
    /// 并发在途预扣(仅内存,崩溃后在途请求已终止故不持久化)
    #[serde(skip)]
    pub(crate) reserved: HashMap<Aid, i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) usage: Option<crate::usage::State>,
    /// 自上次快照以来的 journal 追加次数
    #[serde(skip)]
    journal_ops: usize,
    /// 15.2:未知用量的 Embedding 请求待对账记录(预扣保留)
    #[serde(default)]
    pub reconciliations: Vec<Reconciliation>,
    /// IDs through this watermark are pending or retired; never recycle after resolution.
    #[serde(default)]
    reconciliation_high_water: u64,
    // A legacy ID may have named multiple calls. Only an ordered WAL posting,
    // not a later ID-only request, can disambiguate an outstanding reuse.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    reused_tickets: BTreeSet<u64>,
    // Preserve conflicting records for offline inspection even after compaction.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    reconciliation_conflicts: Vec<JournalOp>,
}

impl Ledger {
    fn registration_result(&self) -> GatewayResponse {
        if self.usage.as_ref().is_some_and(|s| s.enabled() && !s.ready()) {
            GatewayResponse::Err { code: abi::EAGAIN, message: "usage commit unavailable".into() }
        } else {
            GatewayResponse::Ok
        }
    }

    /// Register 开户(spec §3.3):min(父余额, declared);declared 0=不限。
    /// 幂等:已有户头不覆盖——重启恢复语义(DEEP resume 后 agentd adopt 再 Register,
    /// 盘上余额必须原样保留)。
    pub fn register(&mut self, aid: Aid, parent: Aid, declared: u64) -> String {
        self.register_with_labels(aid, parent, declared, BTreeMap::new())
    }

    pub fn register_with_labels(
        &mut self,
        aid: Aid,
        parent: Aid,
        declared: u64,
        labels: BTreeMap<String, String>,
    ) -> String {
        if self.accounts.contains_key(&aid) {
            return format!("register aid={aid} 已有户头,幂等忽略(保护恢复余额)");
        }
        let remaining = match self.accounts.get(&parent).map(|a| a.remaining) {
            None if parent == 0 => opt_min(None, declared),
            None => {
                eprintln!("gateway: 父 {parent} 无户头,子 {aid} 按 declared 开户(fail-open)");
                opt_min(None, declared)
            }
            Some(p) => opt_min(p, declared),
        };
        self.accounts.insert(
            aid,
            Account {
                parent,
                remaining,
                labels,
                used_tokens: 0,
                upstream: None,
            },
        );
        format!("register aid={aid} remaining={}", fmt_rem(remaining))
    }

    /// A1:按 rongos.space 标签查询累计 token 消耗
    pub fn space_used_tokens(&self, space_id: &str) -> u64 {
        self.space_tokens.get(space_id).copied().unwrap_or(0)
    }

    pub fn unregister(&mut self, aid: Aid) -> String {
        if crate::usage::meter::defer_close(self, aid) {
            return format!("unregister aid={aid} 等待在途结算");
        }
        self.reserved.remove(&aid);
        match self.accounts.remove(&aid) {
            Some(_) => format!("unregister aid={aid}"),
            None => format!("unregister aid={aid} 无户头(忽略)"),
        }
    }

    /// None = 无户头(拒绝,EPERM 语义);Some(None) = 不限;Some(Some(b)) = 余额
    pub fn balance(&self, aid: Aid) -> Option<Option<i64>> {
        self.accounts.get(&aid).map(|a| a.remaining)
    }

    /// 当前可用余额(余额 - 并发在途预扣)
    pub fn available(&self, aid: Aid) -> Option<Option<i64>> {
        let cur_res = *self.reserved.get(&aid).unwrap_or(&0);
        self.accounts
            .get(&aid)
            .map(|a| a.remaining.map(|r| r.saturating_sub(cur_res)))
    }

    /// 预扣(M6):并发请求发起上游调用前先扣住可用额度。
    /// - 无户头 → Err(EPERM)
    /// - 不限账户 → Ok(0)
    /// - 有限账户:可用余额 <= 0 → Err(EAGAIN);否则预扣 min(requested, avail).max(1),
    ///   保留"末笔允许透支"单请求语义的同时阻止第二笔并发请求穿透。
    pub fn reserve(&mut self, aid: Aid, requested: u64) -> Result<u64, u16> {
        if self.recovery_blocked(aid) { return Err(abi::EAGAIN); }
        if self.usage.as_ref().is_some_and(|s| s.enabled() && s.closing(aid)) {
            return Err(abi::EPERM);
        }
        let held = self.reserve_balance(aid, requested)?;
        if !crate::usage::meter::hold(self, aid) {
            self.release_balance(aid, held);
            return Err(abi::EAGAIN);
        }
        Ok(held)
    }

    fn reserve_balance(&mut self, aid: Aid, requested: u64) -> Result<u64, u16> {
        match self.accounts.get(&aid).map(|a| a.remaining) {
            None => Err(abi::EPERM),
            Some(None) => Ok(0),
            Some(Some(rem)) => {
                let cur_res = *self.reserved.get(&aid).unwrap_or(&0);
                let avail = rem.saturating_sub(cur_res);
                if avail <= 0 {
                    return Err(abi::EAGAIN);
                }
                let hold = (requested as i64).min(avail).max(1);
                *self.reserved.entry(aid).or_insert(0) += hold;
                Ok(hold as u64)
            }
        }
    }

    /// 释放预扣(上游失败、未实际消费时调用)
    pub fn release(&mut self, aid: Aid, held: u64) {
        self.release_balance(aid, held);
        crate::usage::meter::release(self, aid);
    }

    fn release_balance(&mut self, aid: Aid, held: u64) {
        if held == 0 {
            return;
        }
        if let Some(v) = self.reserved.get_mut(&aid) {
            *v = (*v - held as i64).max(0);
            if *v == 0 {
                self.reserved.remove(&aid);
            }
        }
    }

    /// 结算(上游成功时调用):释放预扣并按实际 usage 扣账
    pub fn settle(&mut self, aid: Aid, held: u64, actual_tokens: u64) -> String {
        self.settle_from(aid, held, actual_tokens, "remote")
    }

    /// 线 2:带「上游」的结算(规格 §6.4)
    pub fn settle_from(&mut self, aid: Aid, held: u64, actual_tokens: u64, upstream: &str) -> String {
        self.release_balance(aid, held);
        self.debit_from(aid, actual_tokens, upstream)
    }

    /// 扣账(响应成功后);不限账户不减余额但照常计入 used_tokens 与 space_tokens
    pub fn debit(&mut self, aid: Aid, tokens: u64) -> String {
        self.debit_from(aid, tokens, "remote")
    }

    /// 线 2:带「上游」的扣账(规格 §6.4)
    pub fn debit_from(&mut self, aid: Aid, tokens: u64, upstream: &str) -> String {
        let mut space_to_add: Option<String> = None;
        let msg = match self.accounts.get_mut(&aid) {
            Some(a) => {
                a.used_tokens = a.used_tokens.saturating_add(tokens);
                a.upstream = Some(upstream.to_string());
                if let Some(sp) = a.labels.get("rongos.space") {
                    space_to_add = Some(sp.clone());
                }
                if let Some(rem) = a.remaining {
                    // A large unsigned debit must not turn into a credit or panic.
                    let r = (i128::from(rem) - i128::from(tokens)).max(i128::from(i64::MIN)) as i64;
                    a.remaining = Some(r);
                    format!("debit aid={aid} remaining={r}")
                } else {
                    format!("debit aid={aid} 不限,不扣")
                }
            }
            None => format!("debit aid={aid} 无户头(忽略)"),
        };
        if let Some(sp) = space_to_add {
            let entry = self.space_tokens.entry(sp).or_insert(0);
            *entry = entry.saturating_add(tokens);
        }
        msg
    }

    fn recovery_blocked(&self, aid: Aid) -> bool {
        self.reconciliation_conflicts.iter().any(|op| match op {
            JournalOp::EmbeddingUnknown { id, aid: other, .. }
            | JournalOp::ReconcileResolved { id, aid: other, .. } => {
                *other == aid || self.reconciliations.iter().any(|r| r.aid == aid && r.id == *id)
            }
            _ => false,
        })
    }

    fn quarantine(&mut self, op: &JournalOp) {
        eprintln!("gateway: 旧对账流水冲突，相关账户停用，须人工核账");
        self.reconciliation_conflicts.push(op.clone());
    }

    fn apply_op(&mut self, op: &JournalOp) {
        match op {
            JournalOp::Register { aid, parent, declared, labels } => {
                let _ = self.register_with_labels(*aid, *parent, *declared, labels.clone());
            }
            JournalOp::Unregister { aid } => {
                let _ = self.unregister(*aid);
            }
            JournalOp::Debit { aid, tokens, upstream } => {
                let _ = self.debit_from(*aid, *tokens, upstream);
            }
            JournalOp::EmbeddingUnknown { id, aid, held, upstream, model, reason } => {
                // The previous writer chose max(pending)+1. Reuse after a
                // matching close is valid history, even below the high water
                // mark used for allocating *new* tickets.
                if self.recovery_blocked(*aid) || self.reconciliations.iter().any(|r| r.id == *id) {
                    self.quarantine(op);
                    return;
                }
                if *id <= self.reconciliation_high_water {
                    self.reused_tickets.insert(*id);
                }
                self.reconciliation_high_water = self.reconciliation_high_water.max(*id);
                self.reconciliations.push(Reconciliation {
                    id: *id, aid: *aid, held: *held, upstream: upstream.clone(),
                    model: model.clone(), reason: reason.clone(),
                });
            }
            JournalOp::ReconcileResolved { id, aid, held, tokens, upstream } => {
                let index = self.reconciliations.iter().position(|r| {
                    r.id == *id && r.aid == *aid && r.held == *held && r.upstream == *upstream
                });
                let Some(index) = index.filter(|_| !self.recovery_blocked(*aid)) else {
                    self.quarantine(op);
                    return;
                };
                self.reused_tickets.remove(id);
                self.reconciliations.remove(index);
                self.release(*aid, *held);
                let _ = self.debit_from(*aid, *tokens, upstream);
            }
        }
    }
}

fn opt_min(parent: Option<i64>, declared: u64) -> Option<i64> {
    match (parent, declared) {
        (None, 0) => None,
        (None, d) => Some(d as i64),
        (Some(p), 0) => Some(p),
        (Some(p), d) => Some(p.min(d as i64)),
    }
}

fn fmt_rem(r: Option<i64>) -> String {
    match r {
        None => "unlimited".into(),
        Some(v) => v.to_string(),
    }
}

/// 对应快照路径的写前日志路径(ledger.json → ledger.jsonl)
pub fn journal_path(snapshot_path: &Path) -> PathBuf {
    snapshot_path.with_extension("jsonl")
}

/// 追加一条写前日志并 sync_data
pub fn append_journal(snapshot_path: &Path, op: &JournalOp) -> std::io::Result<()> {
    let jp = journal_path(snapshot_path);
    if let Some(dir) = jp.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut line = serde_json::to_string(op).map_err(std::io::Error::other)?;
    line.push('\n');
    let mut f = OpenOptions::new().create(true).append(true).open(&jp)?;
    f.write_all(line.as_bytes())?;
    f.sync_data()
}

/// 读账本:先读快照 ledger.json,再重放 ledger.jsonl(容忍崩溃截断尾行)
pub fn load(path: &Path) -> Ledger {
    let mut ledger = match std::fs::read_to_string(path) {
        Ok(text) => match serde_json::from_str(&text) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("gateway: 账本快照损坏({e}),按空账本启动");
                Ledger::default()
            }
        },
        Err(_) => Ledger::default(),
    };
    for r in &ledger.reconciliations {
        ledger.reconciliation_high_water = ledger.reconciliation_high_water.max(r.id);
    }
    let jp = journal_path(path);
    if let Ok(text) = std::fs::read_to_string(&jp) {
        for (idx, line) in text.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            match serde_json::from_str::<JournalOp>(trimmed) {
                Ok(op) => ledger.apply_op(&op),
                Err(e) => {
                    eprintln!("gateway: journal 第 {} 行损坏({e}),跳过", idx + 1);
                }
            }
        }
    }
    // 对账未决记录在重启后仍占用预扣：按 records 重建 reserved，
    // 不持久化 reserved 本身（避免崩溃的在途请求预扣泄漏）。
    for r in &ledger.reconciliations {
        if r.held > 0 {
            *ledger.reserved.entry(r.aid).or_insert(0) += r.held as i64;
        }
    }
    ledger
}

/// 原子写快照(tmp + sync_all + rename),成功后截断已合入的 journal
pub fn store(path: &Path, ledger: &Ledger) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let body = serde_json::to_vec(ledger).map_err(std::io::Error::other)?;
    let tmp = path.with_extension("json.tmp");
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&body)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    // 快照原子落盘后清空已覆盖的 journal(失败不影响正确性,下次 load 幂等重放)
    let jp = journal_path(path);
    if jp.exists() {
        let _ = std::fs::write(&jp, b"");
    }
    Ok(())
}

/// 持久化一条账本变更:先写 WAL(journal),达到 compact_every 时写原子快照并截断 WAL。
/// compact_every=1 时每次变更均同步更新 ledger.json(兼容外部直接检查 ledger.json 的场景)。
pub fn persist_op(path: &Path, ledger: &mut Ledger, op: &JournalOp, compact_every: usize) {
    persist_checked(path, ledger, op, compact_every);
}

fn persist_checked(path: &Path, ledger: &mut Ledger, op: &JournalOp, compact_every: usize) -> bool {
    // A configured writer always compacts before acknowledging a new proof.
    // Off-mode writes cannot preserve an old metering authorization.
    if ledger.usage.as_ref().is_some_and(crate::usage::State::enabled) {
        // Never retry via the legacy append path: a later snapshot/sync may
        // have failed after the journal entry was already durable.
        return crate::usage::meter::persist(ledger, op);
    }
    ledger.usage = None;
    let mut committed = true;
    if let Err(e) = append_journal(path, op) {
        committed = false;
        eprintln!("gateway: journal 追加失败: {e}");
    }
    ledger.journal_ops += 1;
    if ledger.journal_ops >= compact_every.max(1) {
        if let Err(e) = store(path, ledger) {
            committed = false;
            eprintln!("gateway: 账本快照落盘失败: {e}");
        } else {
            ledger.journal_ops = 0;
        }
    }
    committed
}

/// 线 2:换边日志(规格 §6.6)
fn log_fallback(aid: Aid, from: Upstream, to: Upstream, reason: &str) {
    eprintln!("gateway: fallback {}->{} aid={aid} reason={reason}", from.as_str(), to.as_str());
}

/// 线 2:不换边的日志(规格 §6.6 + 裁定 P-2)。
/// `*-only` 路由下的可回落失败也打「无…回落目标」那一行:按路由,那边本来就不是目标。
fn log_no_fallback(aid: Aid, side: Upstream, failure: Failure, reason: &str) {
    let (side_cn, other_cn) = match side {
        Upstream::Remote => ("远端", "本地"),
        Upstream::Local => ("本地", "远端"),
    };
    match failure {
        Failure::Auth => eprintln!("gateway: {side_cn}鉴权失败,不回落 aid={aid}"),
        Failure::Request => eprintln!("gateway: {side_cn}请求错误,不回落 aid={aid} reason={reason}"),
        Failure::Eligible => eprintln!("gateway: {side_cn}失败,无{other_cn}回落目标 aid={aid} reason={reason}"),
    }
}

/// 线 2:路由点名的那一边没配置、*-first 直接退到另一边时打一行(裁定 P-2)
fn log_skipped(aid: Aid, route: Route, first: Upstream) {
    match (route, first) {
        (Route::RemoteFirst, Upstream::Local) => eprintln!("gateway: 远端未配置,直接走本地 aid={aid}"),
        (Route::LocalFirst, Upstream::Remote) => eprintln!("gateway: 本地未配置,直接走远端 aid={aid}"),
        _ => {}
    }
}

/// 线 2:成功收尾行(规格 §6.6);取消的请求不打
fn log_done(aid: Aid, upstream: Upstream, route: Route) {
    eprintln!("gateway: llm done aid={aid} upstream={} route={}", upstream.as_str(), route.as_str());
}

/// M10:完整并发请求处理本体(支持多轮 messages / tools / model 透传与 tool_calls 返回)
#[allow(clippy::too_many_arguments)]
/// 判断本地上游当前是否可用:
/// - 未配置 local_url -> false
/// - 设置了 RONGOS_MODEL_TASK_READY 时,仅在就绪文件存在且(若配置了 local_model)内容匹配时为 true,
///   避免 rongos-model 换档 loading 窗口期把请求打到未就绪的 8902。
/// - 未设置 RONGOS_MODEL_TASK_READY 时保持兼容,返回 true。
fn local_available_with_ready_file(cfg: &crate::Config, ready_file: Option<&Path>) -> bool {
    if cfg.local_url.is_none() {
        return false;
    }
    let Some(path) = ready_file else {
        return true;
    };
    let Ok(content) = std::fs::read_to_string(path) else {
        return false;
    };
    match cfg.local_model.as_deref() {
        Some(want) if !want.is_empty() => content.trim() == want.trim(),
        _ => true,
    }
}

fn local_available(cfg: &crate::Config) -> bool {
    let ready = std::env::var_os("RONGOS_MODEL_TASK_READY")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from);
    local_available_with_ready_file(cfg, ready.as_deref())
}

pub fn handle_concurrent_ext(
    ledger: &Arc<Mutex<Ledger>>,
    proc_dir: &Path,
    peer_pid: Option<u32>,
    ledger_path: &Path,
    cfg: &crate::Config,
    breaker: &Arc<CircuitBreaker>,
    upstream: &dyn Fn(&crate::Config, &str, &str, &[abi::LlmMessage], &[serde_json::Value], Option<&str>, u32) -> Result<(String, u64, u64, Vec<serde_json::Value>), String>,
    local: &dyn Fn(&crate::Config, &str, &str, &[abi::LlmMessage], &[serde_json::Value], Option<&str>, u32) -> Result<(String, u64, u64, Vec<serde_json::Value>), String>,
    req: GatewayRequest,
    compact_every: usize,
    meta: &mut CallMeta,
) -> GatewayResponse {
    match req {
        GatewayRequest::Register { aid, parent, declared, labels } => {
            if let Some(pid) = peer_pid {
                if crate::cred::aid_for_pid(proc_dir, pid).is_some() {
                    return GatewayResponse::Err {
                        code: abi::EPERM,
                        message: format!("越权 Register: 托管 agent(pid={pid}) 不得操作账本"),
                    };
                }
            }
            let mut l = ledger.lock().unwrap();
            eprintln!("{}", l.register_with_labels(aid, parent, declared, labels.clone()));
            persist_op(
                ledger_path,
                &mut l,
                &JournalOp::Register { aid, parent, declared, labels },
                compact_every,
            );
            l.registration_result()
        }
        GatewayRequest::Unregister { aid } | GatewayRequest::AgentExited { aid } => {
            if let Some(pid) = peer_pid {
                if crate::cred::aid_for_pid(proc_dir, pid).is_some() {
                    return GatewayResponse::Err {
                        code: abi::EPERM,
                        message: format!("越权 Unregister: 托管 agent(pid={pid}) 不得操作账本"),
                    };
                }
            }
            let mut l = ledger.lock().unwrap();
            // Old deployments retain the last account balance for post-exit queries.
            if matches!(req, GatewayRequest::AgentExited { .. })
                && !l.usage.as_ref().is_some_and(crate::usage::State::enabled)
            {
                return GatewayResponse::Ok;
            }
            if let Some(state) = l.usage.as_ref().filter(|s|s.enabled()) {
                if !l.accounts.contains_key(&aid) {
                    return if state.confirmed_exit(aid) {
                        GatewayResponse::Ok
                    } else {
                        GatewayResponse::Err { code: abi::EAGAIN, message: "unconfirmed account".into() }
                    };
                }
            }
            eprintln!("{}", l.unregister(aid));
            persist_op(ledger_path, &mut l, &JournalOp::Unregister { aid }, compact_every);
            l.registration_result()
        }
        GatewayRequest::LlmCall { aid, system, prompt, max_tokens, messages, tools, model } => {
            // ① 身份:锁外反查 procexport(带 50ms 启动竞态退避重试)
            let verified = peer_pid
                .is_some_and(|p| crate::cred::aid_for_pid_retry(proc_dir, p, aid));
            if !verified {
                return GatewayResponse::Err {
                    code: abi::EPERM,
                    message: format!("SO_PEERCRED 校验失败: aid={aid} 与对端进程不符"),
                };
            }
            // ② 预扣:短持锁,防止并发超刷
            let (held, metered) = {
                let mut l = ledger.lock().unwrap();
                match l.reserve(aid, max_tokens as u64) {
                    Ok(h) => (h, l.usage.as_ref().is_some_and(crate::usage::State::enabled)),
                    Err(abi::EPERM) => {
                        return GatewayResponse::Err {
                            code: abi::EPERM,
                            message: format!("aid={aid} 无户头(记账缺席)"),
                        };
                    }
                    Err(code) => {
                        return GatewayResponse::Err {
                            code,
                            message: "quota exceeded".into(),
                        };
                    }
                }
            };
            // ③ 上游调用(完全不持账本锁!)
            // ③ 选边(线 2):外网未配置等同远端不可用(L2-9);若配了 RONGOS_MODEL_TASK_READY,loading 期间本地视为不可用
            let sides = Sides { remote: cfg.remote_configured, local: local_available(&cfg) };
            let first = match route::first_attempt(cfg.route, sides) {
                Ok(u) => u,
                Err(reason) => {
                    ledger.lock().unwrap().release(aid, held);
                    return GatewayResponse::Err { code: 0, message: format!("无可用上游: {reason}") };
                }
            };
            log_skipped(aid, cfg.route, first);
            // ④ 上游调用(完全不持账本锁!);熔断器只管远端
            let call_side = |side: Upstream| -> Result<(String, u64, u64, Vec<serde_json::Value>), String> {
                match side {
                    Upstream::Remote => {
                        if !breaker.allow() {
                            return Err("circuit open".into());
                        }
                        let res = upstream(cfg, &system, &prompt, &messages, &tools, model.as_deref(), max_tokens);
                        match &res {
                            Ok(_) => breaker.record_success(),
                            Err(e) if crate::upstream::is_transient_error(e) => breaker.record_failure(),
                            Err(_) => {}
                        }
                        res
                    }
                    Upstream::Local => local(cfg, &system, &prompt, &messages, &tools, model.as_deref(), max_tokens),
                }
            };
            let final_res = match call_side(first) {
                Ok(v) => {
                    meta.upstream = Some(first);
                    Ok(v)
                }
                Err(e) if metered && may_have_billed(&e) => {
                    return pending_llm(&mut ledger.lock().unwrap(), ledger_path, aid, held, first, "推理用量未知", compact_every);
                }
                Err(e) => {
                    let failure = route::classify(&e);
                    match route::second_attempt(cfg.route, sides, first, failure, true) {
                        Some(second) => {
                            meta.fell_back = true;
                            log_fallback(aid, first, second, &e);
                            match call_side(second) {
                                Ok(v) => {
                                    meta.upstream = Some(second);
                                    Ok(v)
                                }
                                Err(e2) if metered && may_have_billed(&e2) => {
                                    return pending_llm(&mut ledger.lock().unwrap(), ledger_path, aid, held, second, "推理用量未知", compact_every);
                                }
                                Err(e2) => {
                                    log_no_fallback(aid, second, route::classify(&e2), &e2);
                                    Err(format!("{}: {e} / {}: {e2}", first.as_str(), second.as_str()))
                                }
                            }
                        }
                        None => {
                            log_no_fallback(aid, first, failure, &e);
                            Err(format!("{}: {e}", first.as_str()))
                        }
                    }
                }
            };
            // ④ 结算或释放预扣
            let mut l = ledger.lock().unwrap();
            match final_res {
                Ok((text, it, ot, tool_calls)) => {
                    let Some(tokens) = it.checked_add(ot) else {
                        return pending_llm(&mut l, ledger_path, aid, held, meta.upstream.unwrap_or(first), OVERFLOW, compact_every);
                    };
                    let up = meta.upstream.map(|u| u.as_str()).unwrap_or("remote");
                    let _ = l.settle_from(aid, held, tokens, up);
                    if !persist_checked(ledger_path, &mut l, &JournalOp::Debit { aid, tokens, upstream: up.to_string() }, compact_every) && metered {
                        return unconfirmed();
                    }
                    if let Some(u) = meta.upstream {
                        log_done(aid, u, cfg.route);
                    }
                    GatewayResponse::LlmResult { ok: true, text, input_tokens: it, output_tokens: ot, tool_calls }
                }
                Err(message) => {
                    l.release(aid, held);
                    GatewayResponse::Err { code: 0, message }
                }
            }
        }
        GatewayRequest::LlmStream { .. } | GatewayRequest::Cancel { .. } => GatewayResponse::Err {
            code: abi::EINVAL,
            message: "流式与取消请求须经流式分发通道处理".into(),
        },
        GatewayRequest::Embedding { .. } => GatewayResponse::Err {
            code: abi::EINVAL,
            message: "Embedding 请求须经 handle_embedding 处理".into(),
        },
        GatewayRequest::RouteStatus => GatewayResponse::Err {
            code: abi::EINVAL,
            message: "RouteStatus 请求须经网关入口处理".into(),
        },
    }
}

/// M11:处理 Cancel 请求(SO_PEERCRED 鉴权:托管 agent 仅可取消自身 aid;非托管调用方须 root 或与 gateway 同 UID)
pub fn handle_cancel(
    streams: &StreamRegistry,
    proc_dir: &Path,
    peer_cred: Option<(u32, u32)>,
    daemon_uid: u32,
    aid: Aid,
    request_id: u64,
) -> GatewayResponse {
    if let Some((pid, uid)) = peer_cred {
        if let Some(caller_aid) = crate::cred::aid_for_pid(proc_dir, pid) {
            if caller_aid != aid {
                return GatewayResponse::Err {
                    code: abi::EPERM,
                    message: format!("越权 Cancel: aid={caller_aid}(pid={pid}) 不得取消 aid={aid} 的请求"),
                };
            }
        } else if uid != 0 && uid != daemon_uid {
            return GatewayResponse::Err {
                code: abi::EPERM,
                message: format!("越权 Cancel: uid={uid} 无权取消 aid={aid} 的请求"),
            };
        }
    }
    let _ = streams.cancel(aid, request_id);
    GatewayResponse::Ok
}

/// M11:流式请求处理本体(SO_PEERCRED → reserve → 注册取消句柄 → 逐 chunk 透传 → settle/release)
/// 线 2:按 cfg.route 选上游,实际用到的上游写进 `meta`。
#[allow(clippy::too_many_arguments)]
pub fn handle_stream<U, L, Emit>(
    ledger: &Arc<Mutex<Ledger>>,
    streams: &Arc<StreamRegistry>,
    proc_dir: &Path,
    peer_pid: Option<u32>,
    ledger_path: &Path,
    cfg: &crate::Config,
    breaker: &Arc<CircuitBreaker>,
    upstream: U,
    local: L,
    mut emit_chunk: Emit,
    aid: Aid,
    request_id: u64,
    system: &str,
    prompt: &str,
    messages: &[abi::LlmMessage],
    tools: &[serde_json::Value],
    model: Option<&str>,
    max_tokens: u32,
    compact_every: usize,
    meta: &mut CallMeta,
) -> GatewayResponse
where
    U: Fn(&crate::Config, &str, &str, &[abi::LlmMessage], &[serde_json::Value], Option<&str>, u32, &AtomicBool, &mut dyn FnMut(StreamChunk) -> bool) -> Result<StreamOutcome, String>,
    L: Fn(&crate::Config, &str, &str, &[abi::LlmMessage], &[serde_json::Value], Option<&str>, u32, &AtomicBool, &mut dyn FnMut(StreamChunk) -> bool) -> Result<StreamOutcome, String>,
    Emit: FnMut(StreamChunk) -> bool,
{
    // ① SO_PEERCRED 验身
    let verified = peer_pid.is_some_and(|p| crate::cred::aid_for_pid_retry(proc_dir, p, aid));
    if !verified {
        return GatewayResponse::Err {
            code: abi::EPERM,
            message: format!("SO_PEERCRED 校验失败: aid={aid} 与对端进程不符"),
        };
    }
    // ② 预扣防并发超刷
    let (held, metered) = {
        let mut l = ledger.lock().unwrap();
        match l.reserve(aid, max_tokens as u64) {
            Ok(h) => (h, l.usage.as_ref().is_some_and(crate::usage::State::enabled)),
            Err(abi::EPERM) => {
                return GatewayResponse::Err {
                    code: abi::EPERM,
                    message: format!("aid={aid} 无户头(记账缺席)"),
                };
            }
            Err(code) => {
                return GatewayResponse::Err {
                    code,
                    message: "quota exceeded".into(),
                };
            }
        }
    };

    // ③ 注册在途取消句柄(RAII 自动清理)
    let (cancel_flag, _guard) = streams.register(aid, request_id);
    // 回调闭包在 call_side 内部创建,调用结束后还要读这个标志,所以用 Cell
    let any_chunk_sent = std::cell::Cell::new(false);

    // ④ 选边(线 2):外网未配置等同远端不可用(L2-9);若配了 RONGOS_MODEL_TASK_READY,loading 期间本地视为不可用
    let sides = Sides { remote: cfg.remote_configured, local: local_available(&cfg) };
    let first = match route::first_attempt(cfg.route, sides) {
        Ok(u) => u,
        Err(reason) => {
            ledger.lock().unwrap().release(aid, held);
            return GatewayResponse::Err { code: 0, message: format!("无可用上游: {reason}") };
        }
    };
    log_skipped(aid, cfg.route, first);

    // ⑤ 锁外流式调用上游;熔断器只管远端
    let call_side = |side: Upstream, cb: &mut dyn FnMut(StreamChunk) -> bool| -> Result<StreamOutcome, String> {
        let mut wrapped = |chunk: StreamChunk| -> bool {
            if cancel_flag.load(Ordering::Relaxed) {
                return false;
            }
            if !cb(chunk) {
                cancel_flag.store(true, Ordering::Relaxed);
                return false;
            }
            any_chunk_sent.set(true);
            true
        };
        match side {
            Upstream::Remote => {
                if !breaker.allow() {
                    return Err("circuit open".into());
                }
                let res = upstream(cfg, system, prompt, messages, tools, model, max_tokens, &cancel_flag, &mut wrapped);
                match &res {
                    Ok(_) => breaker.record_success(),
                    Err(e) if crate::upstream::is_transient_error(e) && !cancel_flag.load(Ordering::Relaxed) => {
                        breaker.record_failure();
                    }
                    Err(_) => {}
                }
                res
            }
            Upstream::Local => local(cfg, system, prompt, messages, tools, model, max_tokens, &cancel_flag, &mut wrapped),
        }
    };
    let first_res = call_side(first, &mut emit_chunk);
    let final_res = match first_res {
        Ok(v) => {
            meta.upstream = Some(first);
            Ok(v)
        }
        Err(e) if metered && may_have_billed(&e) => {
            return pending_llm(&mut ledger.lock().unwrap(), ledger_path, aid, held, first, "推理用量未知", compact_every);
        }
        Err(e) => {
            let cancelled = cancel_flag.load(Ordering::Relaxed);
            let failure = route::classify(&e);
            // 仅在尚未向客户端发送任何 chunk 且未取消时允许换边(绝不拼接两段不同模型的半截输出)
            match route::second_attempt(cfg.route, sides, first, failure, !any_chunk_sent.get() && !cancelled) {
                Some(second) => {
                    meta.fell_back = true;
                    log_fallback(aid, first, second, &e);
                    match call_side(second, &mut emit_chunk) {
                        Ok(v) => {
                            meta.upstream = Some(second);
                            Ok(v)
                        }
                        Err(e2) if metered && may_have_billed(&e2) => {
                            return pending_llm(&mut ledger.lock().unwrap(), ledger_path, aid, held, second, "推理用量未知", compact_every);
                        }
                        Err(e2) => {
                            log_no_fallback(aid, second, route::classify(&e2), &e2);
                            Err(format!("{}: {e} / {}: {e2}", first.as_str(), second.as_str()))
                        }
                    }
                }
                None => {
                    if !cancelled {
                        log_no_fallback(aid, first, failure, &e);
                    }
                    Err(format!("{}: {e}", first.as_str()))
                }
            }
        }
    };

    // ⑥ 结算或释放预扣
    let mut l = ledger.lock().unwrap();
    let resp = match final_res {
        Ok(mut out) => {
            if cancel_flag.load(Ordering::Relaxed) {
                out.cancelled = true;
            }
            let Some(tokens) = out.input_tokens.checked_add(out.output_tokens) else {
                return pending_llm(&mut l, ledger_path, aid, held, meta.upstream.unwrap_or(first), OVERFLOW, compact_every);
            };
            let up = meta.upstream.map(|u| u.as_str()).unwrap_or("remote");
            if out.cancelled && tokens == 0 {
                l.release(aid, held);
            } else {
                let _ = l.settle_from(aid, held, tokens, up);
                if !persist_checked(ledger_path, &mut l, &JournalOp::Debit { aid, tokens, upstream: up.to_string() }, compact_every) && metered {
                return unconfirmed();
            }
            }
            GatewayResponse::LlmDone {
                text: out.text,
                input_tokens: out.input_tokens,
                output_tokens: out.output_tokens,
                tool_calls: out.tool_calls,
                cancelled: out.cancelled,
            }
        }
        Err(message) => {
            l.release(aid, held);
            GatewayResponse::Err { code: 0, message }
        }
    };
    drop(l);
    if let (GatewayResponse::LlmDone { cancelled: false, .. }, Some(u)) = (&resp, meta.upstream) {
        log_done(aid, u, cfg.route);
    }
    resp
}

/// 15.2:校验 Embedding 请求输入(预扣前;失败 EINVAL 且不预扣)
fn validate_embedding_inputs(inputs: &[String], dimensions: Option<u32>, max_tokens: u32) -> Result<(), String> {
    if inputs.is_empty() {
        return Err("embedding 输入为空".into());
    }
    if inputs.len() > EMBEDDING_MAX_INPUTS {
        return Err(format!("embedding 输入条数超限: {} > {EMBEDDING_MAX_INPUTS}", inputs.len()));
    }
    for (i, input) in inputs.iter().enumerate() {
        if input.is_empty() {
            return Err(format!("embedding 第 {} 条输入为空串", i + 1));
        }
        if input.len() > EMBEDDING_MAX_INPUT_BYTES {
            return Err(format!(
                "embedding 第 {} 条输入超长: {} > {EMBEDDING_MAX_INPUT_BYTES} 字节",
                i + 1,
                input.len()
            ));
        }
    }
    if let Some(d) = dimensions {
        if d == 0 || d > EMBEDDING_MAX_DIMENSIONS {
            return Err(format!("embedding dimensions 超出范围 1..={EMBEDDING_MAX_DIMENSIONS}: {d}"));
        }
    }
    if max_tokens == 0 || max_tokens > EMBEDDING_MAX_TOKENS {
        return Err(format!("embedding max_tokens 超出范围 1..={EMBEDDING_MAX_TOKENS}: {max_tokens}"));
    }
    Ok(())
}

/// 15.2:校验上游返回的向量(条数、非空、有限性、等长、请求 dimensions、1..=8192)。
/// 成功返回向量维度;失败消息含「维度」或「条数」。
fn validate_embedding_vectors(
    vectors: &[Vec<f32>],
    expected_count: usize,
    requested_dimensions: Option<u32>,
) -> Result<u32, String> {
    if vectors.len() != expected_count {
        return Err(format!(
            "embedding 向量条数不符: 期望 {expected_count} 条, 收到 {} 条",
            vectors.len()
        ));
    }
    let mut len: Option<usize> = None;
    for (i, v) in vectors.iter().enumerate() {
        if v.is_empty() {
            return Err(format!("embedding 第 {} 条向量维度为空", i + 1));
        }
        if let Some(pos) = v.iter().position(|x| !x.is_finite()) {
            return Err(format!("embedding 第 {} 条向量维度非法: 第 {} 个分量非有限", i + 1, pos + 1));
        }
        match len {
            None => len = Some(v.len()),
            Some(prev) if prev != v.len() => {
                return Err(format!("embedding 向量维度不一致: 第 1 条 {prev} 维, 第 {} 条 {} 维", i + 1, v.len()));
            }
            Some(_) => {}
        }
    }
    let len = len.unwrap_or(0);
    if len == 0 || len > EMBEDDING_MAX_DIMENSIONS as usize {
        return Err(format!("embedding 响应维度超出范围 1..={EMBEDDING_MAX_DIMENSIONS}: {len}"));
    }
    if let Some(want) = requested_dimensions {
        if len != want as usize {
            return Err(format!("embedding 响应维度不符: 期望 {want} 维, 实际 {len} 维"));
        }
    }
    Ok(len as u32)
}

const UNCONFIRMED: &str = "计量提交失败，结果待核实";
pub(crate) const OVERFLOW: &str = "用量合计溢出";

fn unconfirmed() -> GatewayResponse {
    GatewayResponse::Err { code: abi::EAGAIN, message: UNCONFIRMED.into() }
}

// Reuse the legacy EmbeddingUnknown WAL tag for all unknown calls. The
// upstream field identifies the source; no new public wire variant is needed.
#[allow(clippy::too_many_arguments)]
fn register_reconciliation(
    l: &mut Ledger, path: &Path, aid: Aid, held: u64, upstream: &str,
    model: &str, reason: String, compact_every: usize,
) -> Result<(u64, String), GatewayResponse> {
    let Some(id) = l.reconciliation_high_water.checked_add(1) else {
        if let Some(s) = l.usage.as_mut() { s.invalidate(); }
        return Err(unconfirmed());
    };
    l.reconciliation_high_water = id;
    l.reconciliations.push(Reconciliation {
        id, aid, held, upstream: upstream.into(), model: model.into(), reason: reason.clone(),
    });
    let op = JournalOp::EmbeddingUnknown {
        id, aid, held, upstream: upstream.into(), model: model.into(), reason: reason.clone(),
    };
    if !persist_checked(path, l, &op, compact_every) { return Err(unconfirmed()); }
    Ok((id, format!("{reason}; 已登记对账 #{id}")))
}

fn pending_llm(l: &mut Ledger, path: &Path, aid: Aid, held: u64, side: Upstream,
               reason: &str, compact_every: usize) -> GatewayResponse {
    match register_reconciliation(l, path, aid, held, side.as_str(), "llm", reason.into(), compact_every) {
        Ok((_, message)) => GatewayResponse::Err { code: abi::EAGAIN, message },
        Err(error) => error,
    }
}

fn may_have_billed(error: &str) -> bool {
    error != "circuit open" && !error.strip_prefix("http ")
        .and_then(|s| s.parse::<u16>().ok()).is_some_and(|code| (400..500).contains(&code))
}

/// 15.2:Embedding 请求处理本体(SO_PEERCRED → 输入/配置校验 → reserve → 锁外调用一次
/// → 维度/条数校验 → 按协议结算/释放/登记对账)。
#[allow(clippy::too_many_arguments)]
pub fn handle_embedding(
    ledger: &Arc<Mutex<Ledger>>,
    proc_dir: &Path,
    peer_pid: Option<u32>,
    ledger_path: &Path,
    cfg: &crate::Config,
    call: &dyn Fn(
        &crate::Config,
        &str,
        &[String],
        Option<u32>,
    ) -> Result<crate::upstream::EmbeddingReply, crate::upstream::EmbeddingFailure>,
    aid: Aid,
    model: Option<&str>,
    inputs: &[String],
    dimensions: Option<u32>,
    max_tokens: u32,
    compact_every: usize,
) -> GatewayResponse {
    // ① SO_PEERCRED 验身
    let verified = peer_pid.is_some_and(|p| crate::cred::aid_for_pid_retry(proc_dir, p, aid));
    if !verified {
        return GatewayResponse::Err {
            code: abi::EPERM,
            message: format!("SO_PEERCRED 校验失败: aid={aid} 与对端进程不符"),
        };
    }
    // ② 输入参数校验(预扣前,失败 EINVAL 不预扣)
    if let Err(message) = validate_embedding_inputs(inputs, dimensions, max_tokens) {
        return GatewayResponse::Err { code: abi::EINVAL, message };
    }
    // ③ 解析 model / 校验上游配置(预扣前)
    let model = match model {
        Some(m) => {
            if m.is_empty() || m.len() > EMBEDDING_MAX_MODEL_BYTES {
                return GatewayResponse::Err {
                    code: abi::EINVAL,
                    message: format!("embedding model 非法: 必须非空且 <= {EMBEDDING_MAX_MODEL_BYTES} 字节"),
                };
            }
            m.to_string()
        }
        None => match cfg.embedding_model.as_deref() {
            Some(m) if !m.is_empty() => m.to_string(),
            _ => {
                return GatewayResponse::Err { code: abi::EINVAL, message: "embedding 模型未配置".into() };
            }
        },
    };
    if cfg.embedding_url.as_deref().is_none_or(|u| u.is_empty()) {
        return GatewayResponse::Err { code: abi::EINVAL, message: "embedding 上游未配置".into() };
    }
    // ④ 预扣(短持锁)
    let held = {
        let mut l = ledger.lock().unwrap();
        match l.reserve(aid, max_tokens as u64) {
            Ok(h) => h,
            Err(abi::EPERM) => {
                return GatewayResponse::Err {
                    code: abi::EPERM,
                    message: format!("aid={aid} 无户头(记账缺席)"),
                };
            }
            Err(code) => {
                return GatewayResponse::Err { code, message: "quota exceeded".into() };
            }
        }
    };
    // ⑤ 上游调用:完全不持账本锁,恰好一次(不重试、不换边)
    let called = call(cfg, &model, inputs, dimensions);
    // ⑥ 校验响应并按协议结算/释放/登记对账(持锁)
    let mut l = ledger.lock().unwrap();
    let unknown = |l: &mut Ledger, reason: String| {
        register_reconciliation(l, ledger_path, aid, held, EMBEDDING_UPSTREAM_STR, &model, reason, compact_every)
    };
    let resp = match called {
        Ok(crate::upstream::EmbeddingReply { vectors, usage_tokens }) => {
            let validation = validate_embedding_vectors(&vectors, inputs.len(), dimensions);
            let (input_tokens, reconciliation_id) = match usage_tokens {
                Some(tokens) => {
                    // A known charge survives even if output validation fails.
                    l.settle_from(aid, held, tokens, EMBEDDING_UPSTREAM_STR);
                    let op = JournalOp::Debit { aid, tokens, upstream: EMBEDDING_UPSTREAM_STR.into() };
                    if !persist_checked(ledger_path, &mut l, &op, compact_every) { return unconfirmed(); }
                    (tokens, None)
                }
                None => {
                    let reason = match &validation {
                        Ok(_) => "响应缺 usage".to_owned(),
                        Err(e) => format!("{e}; 响应缺 usage"),
                    };
                    match unknown(&mut l, reason) {
                        Ok((id, _)) if validation.is_ok() => (0, Some(id)),
                        Ok((_, message)) => return GatewayResponse::Err { code: abi::EINVAL, message },
                        Err(error) => return error,
                    }
                }
            };
            match validation {
                Ok(dimensions) => GatewayResponse::EmbeddingResult { ok: true, vectors, dimensions, input_tokens, reconciliation_id },
                Err(message) => GatewayResponse::Err { code: abi::EINVAL, message },
            }
        }
        Err(crate::upstream::EmbeddingFailure::Unconsumed(reason)) => {
            l.release(aid, held);
            GatewayResponse::Err { code: abi::EINVAL, message: reason }
        }
        Err(crate::upstream::EmbeddingFailure::Unknown(reason)) => match unknown(&mut l, reason) {
            Ok((_, message)) => GatewayResponse::Err { code: abi::EINVAL, message },
            Err(error) => error,
        },
    };
    drop(l);
    resp
}

/// 15.2:解决一条未知用量对账记录:移除记录、释放预扣、按实际 token 扣账并写 journal。
/// 找不到编号返回 Err(不修改账本)。
pub fn resolve_embedding_reconciliation(
    ledger: &Arc<Mutex<Ledger>>,
    ledger_path: &Path,
    id: u64,
    actual_tokens: u64,
    compact_every: usize,
) -> Result<(), String> {
    let mut l = ledger.lock().unwrap();
    let Some(idx) = l.reconciliations.iter().position(|r| r.id == id) else {
        return Err(format!("对账记录 #{id} 不存在"));
    };
    let rec = &l.reconciliations[idx];
    if l.reused_tickets.contains(&id) || l.recovery_blocked(rec.aid) {
        return Err("旧对账编号存在歧义，须人工核账".into());
    }
    if !l.accounts.contains_key(&rec.aid) || l.usage.as_ref().is_some_and(|s| !s.can_resolve(id, rec.aid)) {
        return Err(UNCONFIRMED.into());
    }
    let rec = l.reconciliations.remove(idx);
    l.release_balance(rec.aid, rec.held);
    let _ = l.debit_from(rec.aid, actual_tokens, &rec.upstream);
    if !persist_checked(
        ledger_path,
        &mut l,
        &JournalOp::ReconcileResolved {
            id: rec.id,
            aid: rec.aid,
            held: rec.held,
            tokens: actual_tokens,
            upstream: rec.upstream.clone(),
        },
        compact_every,
    ) { return Err(UNCONFIRMED.into()); }
    Ok(())
}

/// 兼容 M6 测试签名的薄委托
pub fn handle_concurrent(
    ledger: &Arc<Mutex<Ledger>>,
    proc_dir: &Path,
    peer_pid: Option<u32>,
    ledger_path: &Path,
    cfg: &crate::Config,
    breaker: &Arc<CircuitBreaker>,
    upstream: &dyn Fn(&crate::Config, &str, &str, u32) -> Result<(String, u64, u64), String>,
    local: &dyn Fn(&crate::Config, &str, &str, u32) -> Result<(String, u64, u64), String>,
    req: GatewayRequest,
    compact_every: usize,
) -> GatewayResponse {
    let up = |c: &crate::Config, s: &str, p: &str, _m: &[abi::LlmMessage], _t: &[serde_json::Value], _mo: Option<&str>, mt: u32| {
        upstream(c, s, p, mt).map(|(text, it, ot)| (text, it, ot, Vec::new()))
    };
    let loc = |c: &crate::Config, s: &str, p: &str, _m: &[abi::LlmMessage], _t: &[serde_json::Value], _mo: Option<&str>, mt: u32| {
        local(c, s, p, mt).map(|(text, it, ot)| (text, it, ot, Vec::new()))
    };
    handle_concurrent_ext(ledger, proc_dir, peer_pid, ledger_path, cfg, breaker, &up, &loc, req, compact_every, &mut CallMeta::default())
}

/// 兼容 M3b/M5 测试签名的单线程薄委托
pub fn handle(
    ledger: &mut Ledger,
    proc_dir: &Path,
    peer_pid: Option<u32>,
    ledger_path: &Path,
    cfg: &crate::Config,
    upstream: &dyn Fn(&crate::Config, &str, &str, u32) -> Result<(String, u64, u64), String>,
    req: GatewayRequest,
) -> GatewayResponse {
    handle_with_fallback(ledger, proc_dir, peer_pid, ledger_path, cfg, upstream, upstream, req)
}

pub fn handle_with_fallback(
    ledger: &mut Ledger,
    proc_dir: &Path,
    peer_pid: Option<u32>,
    ledger_path: &Path,
    cfg: &crate::Config,
    upstream: &dyn Fn(&crate::Config, &str, &str, u32) -> Result<(String, u64, u64), String>,
    local: &dyn Fn(&crate::Config, &str, &str, u32) -> Result<(String, u64, u64), String>,
    req: GatewayRequest,
) -> GatewayResponse {
    let shared = Arc::new(Mutex::new(std::mem::take(ledger)));
    let breaker = Arc::new(CircuitBreaker::default_production());
    let resp = handle_concurrent(&shared, proc_dir, peer_pid, ledger_path, cfg, &breaker, upstream, local, req, 1);
    *ledger = Arc::try_unwrap(shared).ok().unwrap().into_inner().unwrap();
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::route::{CallMeta, Route, Upstream};
    use crate::Config;
    use std::sync::Barrier;
    use std::time::Duration;

    fn cfg() -> Config {
        Config {
            provider: crate::Provider::Anthropic,
            upstream_url: "http://x".into(),
            api_key: None,
            model: "m".into(),
            probe: false,
            local_url: None,
            local_model: None,
            route: Route::RemoteFirst,
            remote_configured: true,
            embedding_url: None,
            embedding_model: None,
            model_aliased: false,
        }
    }
    /// 每次调用一个独立的临时目录:同名目录会被后面的调用 remove_dir_all 掉,
    /// 两个测试并行时表现为随机红(F-4 那类竞态)。
    static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    fn tmp_dir(tag: &str) -> std::path::PathBuf {
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("gw-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn tmp_dir_is_unique_per_call() {
        let a = tmp_dir("x");
        let b = tmp_dir("x");
        assert_ne!(a, b, "同一 tag 连续两次调用应得到不同目录");
        assert!(a.is_dir() && b.is_dir(), "两个目录都应存在:{} / {}", a.display(), b.display());
        std::fs::remove_dir_all(&a).ok();
        std::fs::remove_dir_all(&b).ok();
    }

    #[test]
    fn ledger_register_min_debit_and_persist() {
        let mut l = Ledger::default();
        assert!(l.register(1, 0, 0).contains("unlimited"));
        assert!(l.register(2, 0, 130).contains("130"));
        assert!(l.register(3, 2, 0).contains("130"));
        assert!(l.register(4, 2, 50).contains("50"));
        l.debit(2, 120);
        assert_eq!(l.balance(2), Some(Some(10)));
        assert!(l.register(2, 0, 999).contains("已有户头"));
        assert_eq!(l.balance(2), Some(Some(10)), "幂等必须保护余额");
        l.debit(2, 120);
        assert_eq!(l.balance(2), Some(Some(-110)));
        l.unregister(2);
        assert_eq!(l.balance(2), None);
        let d = tmp_dir("ledger");
        let p = d.join("ledger.json");
        store(&p, &l).unwrap();
        let back = load(&p);
        assert_eq!(
            back.accounts.get(&1),
            Some(&Account { parent: 0, remaining: None, labels: BTreeMap::new(), used_tokens: 0, upstream: None })
        );
        std::fs::write(&p, "not-json").unwrap();
        assert_eq!(load(&p).accounts.len(), 0, "损坏按空账本");
        std::fs::remove_dir_all(&d).ok();
    }

    fn llm_req(aid: Aid, max_tokens: u32) -> GatewayRequest {
        GatewayRequest::LlmCall {
            aid,
            system: "s".into(),
            prompt: "p".into(),
            max_tokens,
            messages: vec![],
            tools: vec![],
            model: None,
        }
    }

    #[test]
    fn handle_rejects_depleted_and_spoofed_aid() {
        let d = tmp_dir("handle");
        let agents = d.join("agents");
        std::fs::create_dir_all(&agents).unwrap();
        std::fs::write(agents.join("5"), "aid=5\nparent=0\nname=x\nstate=Running\npid=4242\n").unwrap();
        std::fs::write(agents.join("6"), "aid=6\nparent=0\nname=y\nstate=Running\npid=4243\n").unwrap();
        let led = d.join("ledger.json");
        let mut l = Ledger::default();
        l.register(5, 0, 130);
        l.debit(5, 250);
        let noop = |_c: &Config, _s: &str, _p: &str, _m: u32| -> Result<(String, u64, u64), String> {
            Err("上游不应被调用".into())
        };
        let resp = handle(&mut l, &agents, Some(4242), &led, &cfg(), &noop, llm_req(5, 8));
        assert!(matches!(resp, GatewayResponse::Err { code, .. } if code == abi::EAGAIN));
        assert_eq!(l.balance(5), Some(Some(-120)));
        let resp = handle(&mut l, &agents, Some(4242), &led, &cfg(), &noop, llm_req(7, 8));
        assert!(matches!(resp, GatewayResponse::Err { code, .. } if code == abi::EPERM));
        let mut l2 = Ledger::default();
        l2.register(6, 0, 130);
        let fake = |_c: &Config, _s: &str, _p: &str, _m: u32| -> Result<(String, u64, u64), String> {
            Ok(("ok".into(), 100, 20))
        };
        let resp = handle(&mut l2, &agents, Some(4243), &led, &cfg(), &fake, llm_req(6, 8));
        assert!(matches!(resp, GatewayResponse::LlmResult { ok: true, ref text, input_tokens: 100, output_tokens: 20, .. } if text == "ok"));
        assert_eq!(l2.balance(6), Some(Some(10)));
        assert!(std::fs::read_to_string(&led).unwrap().contains(r#""remaining":10"#), "成功后落盘");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn handle_falls_back_to_local_only_when_enabled() {
        let d = tmp_dir("fallback");
        let agents = d.join("agents");
        std::fs::create_dir_all(&agents).unwrap();
        std::fs::write(agents.join("5"), "aid=5\nparent=0\nname=x\nstate=Running\npid=4242\n").unwrap();
        let led = d.join("ledger.json");
        let mut l = Ledger::default();
        l.register(5, 0, 130);
        let fail = |_c: &Config, _s: &str, _p: &str, _m: u32| -> Result<(String, u64, u64), String> {
            Err("http 500".into())
        };
        let ok = |_c: &Config, _s: &str, _p: &str, _m: u32| -> Result<(String, u64, u64), String> {
            Ok(("local-ok".into(), 10, 5))
        };
        let cfg_off = Config { local_url: None, ..cfg() };
        let resp = handle_with_fallback(&mut l, &agents, Some(4242), &led, &cfg_off, &fail, &ok, llm_req(5, 8));
        assert!(matches!(resp, GatewayResponse::Err { code: 0, .. }));
        assert_eq!(l.balance(5), Some(Some(130)), "未启用回落不扣账");
        let cfg_on = Config { local_url: Some("http://127.0.0.1:8901".into()), ..cfg() };
        let resp = handle_with_fallback(&mut l, &agents, Some(4242), &led, &cfg_on, &fail, &ok, llm_req(5, 8));
        assert!(matches!(resp, GatewayResponse::LlmResult { ok: true, ref text, input_tokens: 10, output_tokens: 5, .. } if text == "local-ok"));
        assert_eq!(l.balance(5), Some(Some(115)), "回落成功同样扣账");
        let resp = handle_with_fallback(&mut l, &agents, Some(4242), &led, &cfg_on, &fail, &fail, llm_req(5, 8));
        assert!(matches!(resp, GatewayResponse::Err { code: 0, ref message } if message.contains("local")));
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn journal_wal_recovers_uncompacted_ops_and_tolerates_truncated_tail() {
        let d = tmp_dir("wal");
        let snap = d.join("ledger.json");
        let mut l = Ledger::default();
        l.register(1, 0, 500);
        // compact_every=10:仅写 journal,尚未写快照
        persist_op(
            &snap,
            &mut l,
            &JournalOp::Register { aid: 1, parent: 0, declared: 500, labels: BTreeMap::new() },
            10,
        );
        l.debit(1, 120);
        persist_op(&snap, &mut l, &JournalOp::Debit { aid: 1, tokens: 120, upstream: "remote".into() }, 10);
        assert!(!snap.exists(), "未达压缩阈值时仅靠 WAL 持久化");
        // 模拟崩溃写出的截断尾行
        let mut f = OpenOptions::new().append(true).open(journal_path(&snap)).unwrap();
        f.write_all(b"{\"Debit\":{\"aid\":1,\"tok").unwrap();
        drop(f);
        let recovered = load(&snap);
        assert_eq!(recovered.balance(1), Some(Some(380)), "重启重放 WAL 必须恢复全部已提交账目");
        // 压缩后快照落盘、journal 清空
        store(&snap, &recovered).unwrap();
        assert_eq!(std::fs::read_to_string(journal_path(&snap)).unwrap(), "");
        assert_eq!(load(&snap).balance(1), Some(Some(380)));
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn concurrent_reserve_blocks_overdraft_and_releases_lock_during_upstream() {
        let d = tmp_dir("conc");
        let agents = d.join("agents");
        std::fs::create_dir_all(&agents).unwrap();
        std::fs::write(agents.join("1"), "aid=1\nparent=0\nname=a\nstate=Running\npid=1001\n").unwrap();
        std::fs::write(agents.join("2"), "aid=2\nparent=0\nname=b\nstate=Running\npid=1002\n").unwrap();
        let led_path = d.join("ledger.json");

        let mut init = Ledger::default();
        init.register(1, 0, 100); // 仅够 1 笔 max_tokens=100 并发
        init.register(2, 0, 500);
        let shared = Arc::new(Mutex::new(init));
        let breaker = Arc::new(CircuitBreaker::default_production());
        let entered = Arc::new(Barrier::new(2));

        // 线程 1:aid=1 占满 100 额度并停留在上游调用中
        let s1 = shared.clone();
        let b1 = breaker.clone();
        let ag1 = agents.clone();
        let lp1 = led_path.clone();
        let e1 = entered.clone();
        let t1 = std::thread::spawn(move || {
            let slow = |_c: &Config, _s: &str, _p: &str, _m: u32| -> Result<(String, u64, u64), String> {
                e1.wait();
                std::thread::sleep(Duration::from_millis(60));
                Ok(("r1".into(), 40, 20))
            };
            handle_concurrent(&s1, &ag1, Some(1001), &lp1, &cfg(), &b1, &slow, &slow, llm_req(1, 100), 1)
        });

        // 等线程 1 进入上游调用(证明不持锁)
        entered.wait();

        // 此时主线程对 aid=1 再发一笔并发请求:应立即被 reserve 拒绝(EAGAIN),不阻塞也不穿透
        let never = |_c: &Config, _s: &str, _p: &str, _m: u32| -> Result<(String, u64, u64), String> {
            Err("不应穿透到上游".into())
        };
        let r_dup = handle_concurrent(&shared, &agents, Some(1001), &led_path, &cfg(), &breaker, &never, &never, llm_req(1, 100), 1);
        assert!(matches!(r_dup, GatewayResponse::Err { code, .. } if code == abi::EAGAIN));

        // 同时对 aid=2 发起请求:必须立刻通过(证明线程 1 慢上游没有锁住账本!)
        let fast = |_c: &Config, _s: &str, _p: &str, _m: u32| -> Result<(String, u64, u64), String> {
            Ok(("r2".into(), 10, 5))
        };
        let r2 = handle_concurrent(&shared, &agents, Some(1002), &led_path, &cfg(), &breaker, &fast, &fast, llm_req(2, 50), 1);
        assert!(matches!(r2, GatewayResponse::LlmResult { ok: true, .. }));

        let r1 = t1.join().unwrap();
        assert!(matches!(r1, GatewayResponse::LlmResult { ok: true, .. }));
        let l = shared.lock().unwrap();
        assert_eq!(l.balance(1), Some(Some(40)), "100 - 60 = 40");
        assert_eq!(l.available(1), Some(Some(40)), "预扣已全部结算释放");
        assert_eq!(l.balance(2), Some(Some(485)), "500 - 15 = 485");
        // M7:托管 agent(pid=1001)企图调用 Register/Unregister 篡改账本必须被 EPERM 拒绝
        let r_reg = handle_concurrent(&shared, &agents, Some(1001), &led_path, &cfg(), &breaker, &never, &never,
            GatewayRequest::Register { aid: 1, parent: 0, declared: 999999, labels: BTreeMap::new() }, 1);
        assert!(matches!(r_reg, GatewayResponse::Err { code, .. } if code == abi::EPERM));
        let r_unreg = handle_concurrent(&shared, &agents, Some(1001), &led_path, &cfg(), &breaker, &never, &never,
            GatewayRequest::Unregister { aid: 2 }, 1);
        assert!(matches!(r_unreg, GatewayResponse::Err { code, .. } if code == abi::EPERM));
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn m11_stream_cancel_settles_and_enforces_peercred() {
        let d = tmp_dir("m11-stream");
        let agents = d.join("agents");
        std::fs::create_dir_all(&agents).unwrap();
        std::fs::write(agents.join("1"), "aid=1\npid=2001\n").unwrap();
        std::fs::write(agents.join("2"), "aid=2\npid=2002\n").unwrap();
        let led_path = d.join("ledger.json");

        let mut l = Ledger::default();
        l.register(1, 0, 200);
        l.register(2, 0, 200);
        let shared = Arc::new(Mutex::new(l));
        let streams = Arc::new(StreamRegistry::default());
        let breaker = Arc::new(CircuitBreaker::default_production());

        // 1. 越权 Cancel: aid=2(pid=2002) 企图取消 aid=1 的流必须被 EPERM 拒绝
        let denied = handle_cancel(&streams, &agents, Some((2002, 0)), 0, 1, 99);
        assert!(matches!(denied, GatewayResponse::Err { code, .. } if code == abi::EPERM));

        // 2. 并发外部取消在途流:线程 1 进入流后由主线程(aid=1 自己)调 handle_cancel
        let entered = Arc::new(std::sync::Barrier::new(2));
        let entered_c = entered.clone();
        let s1 = shared.clone();
        let st1 = streams.clone();
        let ag1 = agents.clone();
        let lp1 = led_path.clone();
        let b1 = breaker.clone();
        let t1 = std::thread::spawn(move || {
            let up = |_c: &Config, _s: &str, _p: &str, _m: &[abi::LlmMessage], _t: &[serde_json::Value], _mo: Option<&str>, _mt: u32, cancel: &AtomicBool, cb: &mut dyn FnMut(StreamChunk) -> bool| {
                let _ = cb(StreamChunk { text_delta: "part-1".into(), tool_calls_delta: vec![] });
                entered_c.wait();
                for _ in 0..100 {
                    if cancel.load(Ordering::Relaxed) {
                        return Ok(StreamOutcome {
                            text: "part-1".into(),
                            input_tokens: 15,
                            output_tokens: 5,
                            tool_calls: vec![],
                            cancelled: true,
                        });
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Ok(StreamOutcome { text: "timeout".into(), input_tokens: 0, output_tokens: 0, tool_calls: vec![], cancelled: false })
            };
            let mut chunks = Vec::new();
            let resp = handle_stream(
                &s1, &st1, &ag1, Some(2001), &lp1, &cfg(), &b1, up, up,
                |c| { chunks.push(c.text_delta); true },
                1, 77, "sys", "hi", &[], &[], None, 100, 1, &mut CallMeta::default(),
            );
            (resp, chunks)
        });

        entered.wait();
        // aid=1 取消自己的 request_id=77 → Ok
        let ok = handle_cancel(&streams, &agents, Some((2001, 0)), 0, 1, 77);
        assert!(matches!(ok, GatewayResponse::Ok));

        let (resp, chunks) = t1.join().unwrap();
        assert_eq!(chunks, vec!["part-1"]);
        assert!(matches!(resp, GatewayResponse::LlmDone { cancelled: true, input_tokens: 15, output_tokens: 5, .. }));
        // 余额精准结算: 200 - (15 + 5) = 180, 且预扣全部释放(available == 180)
        let lg = shared.lock().unwrap();
        assert_eq!(lg.balance(1), Some(Some(180)));
        assert_eq!(lg.available(1), Some(Some(180)));
        drop(lg);

        // 3. 回调返回 false(客户端断连)且上游未报 usage → 全额释放预扣,余额不变
        let up_zero = |_c: &Config, _s: &str, _p: &str, _m: &[abi::LlmMessage], _t: &[serde_json::Value], _mo: Option<&str>, _mt: u32, _cancel: &AtomicBool, cb: &mut dyn FnMut(StreamChunk) -> bool| {
            let keep = cb(StreamChunk { text_delta: "drop-me".into(), tool_calls_delta: vec![] });
            Ok(StreamOutcome { text: "drop-me".into(), input_tokens: 0, output_tokens: 0, tool_calls: vec![], cancelled: !keep })
        };
        let resp2 = handle_stream(
            &shared, &streams, &agents, Some(2001), &led_path, &cfg(), &breaker, up_zero, up_zero,
            |_| false,
            1, 78, "sys", "hi", &[], &[], None, 80, 1, &mut CallMeta::default(),
        );
        assert!(matches!(resp2, GatewayResponse::LlmDone { cancelled: true, .. }));
        let lg = shared.lock().unwrap();
        assert_eq!(lg.balance(1), Some(Some(180)));
        assert_eq!(lg.available(1), Some(Some(180)));
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn a1_space_label_token_accounting_and_wal_recovery() {
        let d = tmp_dir("a1-space-ledger");
        let led_path = d.join("ledger.json");

        let mut l = Ledger::default();
        let mut la = BTreeMap::new();
        la.insert("rongos.space".into(), "rel-a".into());
        la.insert("rongos.role".into(), "ai-code".into());
        let mut lb = BTreeMap::new();
        lb.insert("rongos.space".into(), "rel-b".into());

        l.register_with_labels(1, 0, 1000, la.clone());
        persist_op(&led_path, &mut l, &JournalOp::Register { aid: 1, parent: 0, declared: 1000, labels: la }, 10);
        l.register_with_labels(2, 0, 0, lb.clone()); // 不限账户也应计入空间消耗
        persist_op(&led_path, &mut l, &JournalOp::Register { aid: 2, parent: 0, declared: 0, labels: lb }, 10);

        l.debit(1, 120);
        persist_op(&led_path, &mut l, &JournalOp::Debit { aid: 1, tokens: 120, upstream: "remote".into() }, 10);
        l.debit(2, 350);
        persist_op(&led_path, &mut l, &JournalOp::Debit { aid: 2, tokens: 350, upstream: "remote".into() }, 10);
        l.unregister(1);
        persist_op(&led_path, &mut l, &JournalOp::Unregister { aid: 1 }, 10);

        // 重放 WAL 恢复后,即使 aid=1 已 unregister,空间累计消耗仍应保留
        let replayed = load(&led_path);
        assert_eq!(replayed.space_used_tokens("rel-a"), 120);
        assert_eq!(replayed.space_used_tokens("rel-b"), 350);
        assert_eq!(replayed.space_used_tokens("unknown"), 0);
        assert_eq!(replayed.accounts.get(&2).unwrap().used_tokens, 350);

        std::fs::remove_dir_all(&d).ok();
    }

    type ExtFn = dyn Fn(&Config, &str, &str, &[abi::LlmMessage], &[serde_json::Value], Option<&str>, u32) -> Result<(String, u64, u64, Vec<serde_json::Value>), String>;

    /// 跑一笔 aid=1 的 LlmCall(余额 1000),返回 (响应, meta, 账本里记下的上游)。
    fn run_route(cfg: &Config, remote: &ExtFn, local: &ExtFn) -> (GatewayResponse, CallMeta, Option<String>) {
        // 每次调用一个独立的临时目录(tmp_dir 自带每调用序号):两个测试并行时共用同一个目录会互相
        // 删掉对方的 agents/1,身份反查失败返回 EPERM,表现为随机红。
        let d = tmp_dir("route");
        let agents = d.join("agents");
        std::fs::create_dir_all(&agents).unwrap();
        std::fs::write(agents.join("1"), "aid=1\nparent=0\nname=x\nstate=Running\npid=3001\n").unwrap();
        let led_path = d.join("ledger.json");
        let mut l = Ledger::default();
        l.register(1, 0, 1000);
        let shared = Arc::new(Mutex::new(l));
        let breaker = Arc::new(CircuitBreaker::default_production());
        let mut meta = CallMeta::default();
        let resp = handle_concurrent_ext(&shared, &agents, Some(3001), &led_path, cfg, &breaker, remote, local, llm_req(1, 100), 1, &mut meta);
        let recorded = shared.lock().unwrap().accounts.get(&1).and_then(|a| a.upstream.clone());
        std::fs::remove_dir_all(&d).ok();
        (resp, meta, recorded)
    }

    #[test]
    fn local_available_honors_optional_task_ready_file() {
        let d = tmp_dir("task-ready");
        let ready = d.join("task.ready");
        let mut c = Config {
            provider: crate::Provider::OpenAi,
            upstream_url: "http://remote/v1/chat/completions".into(),
            api_key: None,
            model: "m".into(),
            probe: false,
            local_url: Some("http://127.0.0.1:8902/v1/chat/completions".into()),
            local_model: Some("8b".into()),
            route: Route::LocalFirst,
            remote_configured: true,
            embedding_url: None,
            embedding_model: None,
            model_aliased: false,
        };
        // 未指定就绪文件:保持兼容
        assert!(local_available_with_ready_file(&c, None));
        // 文件不存在(loading 中):不可用
        assert!(!local_available_with_ready_file(&c, Some(&ready)));
        // 文件仍是旧模型 id(换档瞬间):不可用
        std::fs::write(&ready, "test\n").unwrap();
        assert!(!local_available_with_ready_file(&c, Some(&ready)));
        // 文件与当前激活档一致:可用
        std::fs::write(&ready, "8b\n").unwrap();
        assert!(local_available_with_ready_file(&c, Some(&ready)));
        // 未配置 local_url:始终不可用
        c.local_url = None;
        assert!(!local_available_with_ready_file(&c, Some(&ready)));
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn route_matrix_picks_the_right_side_and_falls_back_only_when_allowed() {
        let ok_remote = |_c: &Config, _s: &str, _p: &str, _m: &[abi::LlmMessage], _t: &[serde_json::Value], _mo: Option<&str>, _mt: u32| -> Result<(String, u64, u64, Vec<serde_json::Value>), String> {
            Ok(("remote".into(), 10, 5, vec![]))
        };
        let ok_local = |_c: &Config, _s: &str, _p: &str, _m: &[abi::LlmMessage], _t: &[serde_json::Value], _mo: Option<&str>, _mt: u32| -> Result<(String, u64, u64, Vec<serde_json::Value>), String> {
            Ok(("local".into(), 1, 2, vec![]))
        };
        let down = |_c: &Config, _s: &str, _p: &str, _m: &[abi::LlmMessage], _t: &[serde_json::Value], _mo: Option<&str>, _mt: u32| -> Result<(String, u64, u64, Vec<serde_json::Value>), String> {
            Err("connection refused".into())
        };
        let deny = |_c: &Config, _s: &str, _p: &str, _m: &[abi::LlmMessage], _t: &[serde_json::Value], _mo: Option<&str>, _mt: u32| -> Result<(String, u64, u64, Vec<serde_json::Value>), String> {
            Err("http 401".into())
        };
        let bad = |_c: &Config, _s: &str, _p: &str, _m: &[abi::LlmMessage], _t: &[serde_json::Value], _mo: Option<&str>, _mt: u32| -> Result<(String, u64, u64, Vec<serde_json::Value>), String> {
            Err("http 400".into())
        };
        let never = |_c: &Config, _s: &str, _p: &str, _m: &[abi::LlmMessage], _t: &[serde_json::Value], _mo: Option<&str>, _mt: u32| -> Result<(String, u64, u64, Vec<serde_json::Value>), String> {
            panic!("不该被调用")
        };
        let c = |route: Route, remote: bool, local: bool| Config {
            route,
            local_url: local.then(|| "http://127.0.0.1:8902/v1/chat/completions".into()),
            remote_configured: remote,
            ..cfg()
        };
        let text = |r: &GatewayResponse| -> String {
            match r {
                GatewayResponse::LlmResult { text, .. } => text.clone(),
                _ => panic!("期望 LlmResult"),
            }
        };
        let failed = |r: &GatewayResponse| matches!(r, GatewayResponse::Err { code: 0, .. });

        // remote-only:只打远端,失败也不换
        let (r, m, _) = run_route(&c(Route::RemoteOnly, true, true), &ok_remote, &never);
        assert_eq!(text(&r), "remote");
        assert_eq!(m, CallMeta { upstream: Some(Upstream::Remote), fell_back: false });
        let (r, m, _) = run_route(&c(Route::RemoteOnly, true, true), &down, &ok_local);
        assert!(failed(&r));
        assert_eq!(m.upstream, None);
        assert!(!m.fell_back);
        // remote-first:远端连不上 → 本地;401 与 400 不换;没配本地不换
        let (r, m, _) = run_route(&c(Route::RemoteFirst, true, true), &down, &ok_local);
        assert_eq!(text(&r), "local");
        assert_eq!(m, CallMeta { upstream: Some(Upstream::Local), fell_back: true });
        let deny_ref: &ExtFn = &deny;
        let bad_ref: &ExtFn = &bad;
        for e in [deny_ref, bad_ref] {
            let (r, m, _) = run_route(&c(Route::RemoteFirst, true, true), e, &ok_local);
            assert!(failed(&r), "401/400 不应回落");
            assert!(!m.fell_back);
        }
        let (r, _, _) = run_route(&c(Route::RemoteFirst, true, false), &down, &never);
        assert!(failed(&r));
        // remote-first + 远端未配置:直接本地,远端一次都不打
        let (r, m, _) = run_route(&c(Route::RemoteFirst, false, true), &never, &ok_local);
        assert_eq!(text(&r), "local");
        assert!(!m.fell_back);
        // local-first:本地连不上 → 远端;本地 400 不换;没配本地直接远端
        let (r, m, _) = run_route(&c(Route::LocalFirst, true, true), &ok_remote, &down);
        assert_eq!(text(&r), "remote");
        assert_eq!(m, CallMeta { upstream: Some(Upstream::Remote), fell_back: true });
        let (r, m, _) = run_route(&c(Route::LocalFirst, true, true), &ok_remote, &bad);
        assert!(failed(&r));
        assert!(!m.fell_back);
        let (r, m, _) = run_route(&c(Route::LocalFirst, true, false), &ok_remote, &never);
        assert_eq!(text(&r), "remote");
        assert!(!m.fell_back);
        // local-only:只打本地
        let (r, m, _) = run_route(&c(Route::LocalOnly, true, true), &never, &ok_local);
        assert_eq!(text(&r), "local");
        assert_eq!(m, CallMeta { upstream: Some(Upstream::Local), fell_back: false });
        // 两边都没有:直接失败,谁都不打
        let (r, _, _) = run_route(&c(Route::RemoteFirst, false, false), &never, &never);
        assert!(failed(&r));
        let (r, _, _) = run_route(&c(Route::LocalOnly, false, false), &never, &never);
        assert!(failed(&r));
    }

    #[test]
    fn ledger_records_which_upstream_served_the_call() {
        let ok_remote = |_c: &Config, _s: &str, _p: &str, _m: &[abi::LlmMessage], _t: &[serde_json::Value], _mo: Option<&str>, _mt: u32| -> Result<(String, u64, u64, Vec<serde_json::Value>), String> {
            Ok(("remote".into(), 10, 5, vec![]))
        };
        let ok_local = |_c: &Config, _s: &str, _p: &str, _m: &[abi::LlmMessage], _t: &[serde_json::Value], _mo: Option<&str>, _mt: u32| -> Result<(String, u64, u64, Vec<serde_json::Value>), String> {
            Ok(("local".into(), 1, 2, vec![]))
        };
        let down = |_c: &Config, _s: &str, _p: &str, _m: &[abi::LlmMessage], _t: &[serde_json::Value], _mo: Option<&str>, _mt: u32| -> Result<(String, u64, u64, Vec<serde_json::Value>), String> {
            Err("connection refused".into())
        };
        let both = |route: Route| Config {
            route,
            local_url: Some("http://127.0.0.1:8902/v1/chat/completions".into()),
            remote_configured: true,
            ..cfg()
        };

        let (r, _, recorded) = run_route(&both(Route::RemoteOnly), &ok_remote, &ok_local);
        assert!(matches!(r, GatewayResponse::LlmResult { ok: true, .. }));
        assert_eq!(recorded.as_deref(), Some("remote"));
        let (r, _, recorded) = run_route(&both(Route::RemoteFirst), &down, &ok_local);
        assert!(matches!(r, GatewayResponse::LlmResult { ok: true, .. }));
        assert_eq!(recorded.as_deref(), Some("local"));
        let (r, _, recorded) = run_route(&both(Route::LocalOnly), &ok_remote, &ok_local);
        assert!(matches!(r, GatewayResponse::LlmResult { ok: true, .. }));
        assert_eq!(recorded.as_deref(), Some("local"));
        // 失败的调用不记账
        let (r, _, recorded) = run_route(&both(Route::RemoteOnly), &down, &ok_local);
        assert!(matches!(r, GatewayResponse::Err { code: 0, .. }));
        assert_eq!(recorded, None);

        // 线 2 之前写的 journal 行(没有 upstream 字段)仍能重放,按 remote 记
        let d = tmp_dir("old-journal");
        let snap = d.join("ledger.json");
        std::fs::write(
            journal_path(&snap),
            "{\"Register\":{\"aid\":1,\"parent\":0,\"declared\":100}}\n{\"Debit\":{\"aid\":1,\"tokens\":5}}\n",
        )
        .unwrap();
        let l = load(&snap);
        assert_eq!(l.balance(1), Some(Some(95)));
        assert_eq!(l.accounts.get(&1).unwrap().upstream.as_deref(), Some("remote"));
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn stream_follows_the_route_and_never_mixes_two_sides() {
        fn emit_ok(tag: &'static str) -> impl Fn(&Config, &str, &str, &[abi::LlmMessage], &[serde_json::Value], Option<&str>, u32, &AtomicBool, &mut dyn FnMut(StreamChunk) -> bool) -> Result<StreamOutcome, String> {
            move |_c: &Config, _s: &str, _p: &str, _m: &[abi::LlmMessage], _t: &[serde_json::Value], _mo: Option<&str>, _mt: u32, _cancel: &AtomicBool, cb: &mut dyn FnMut(StreamChunk) -> bool| -> Result<StreamOutcome, String> {
                let _ = cb(StreamChunk { text_delta: tag.into(), tool_calls_delta: vec![] });
                Ok(StreamOutcome { text: tag.into(), input_tokens: 1, output_tokens: 2, tool_calls: vec![], cancelled: false })
            }
        }

        fn emit_err(msg: &'static str) -> impl Fn(&Config, &str, &str, &[abi::LlmMessage], &[serde_json::Value], Option<&str>, u32, &AtomicBool, &mut dyn FnMut(StreamChunk) -> bool) -> Result<StreamOutcome, String> {
            move |_c: &Config, _s: &str, _p: &str, _m: &[abi::LlmMessage], _t: &[serde_json::Value], _mo: Option<&str>, _mt: u32, _cancel: &AtomicBool, _cb: &mut dyn FnMut(StreamChunk) -> bool| -> Result<StreamOutcome, String> {
                Err(msg.into())
            }
        }

        fn emit_half() -> impl Fn(&Config, &str, &str, &[abi::LlmMessage], &[serde_json::Value], Option<&str>, u32, &AtomicBool, &mut dyn FnMut(StreamChunk) -> bool) -> Result<StreamOutcome, String> {
            |_c: &Config, _s: &str, _p: &str, _m: &[abi::LlmMessage], _t: &[serde_json::Value], _mo: Option<&str>, _mt: u32, _cancel: &AtomicBool, cb: &mut dyn FnMut(StreamChunk) -> bool| -> Result<StreamOutcome, String> {
                let _ = cb(StreamChunk { text_delta: "half".into(), tool_calls_delta: vec![] });
                Err("connection reset".into())
            }
        }

        fn never() -> impl Fn(&Config, &str, &str, &[abi::LlmMessage], &[serde_json::Value], Option<&str>, u32, &AtomicBool, &mut dyn FnMut(StreamChunk) -> bool) -> Result<StreamOutcome, String> {
            |_c: &Config, _s: &str, _p: &str, _m: &[abi::LlmMessage], _t: &[serde_json::Value], _mo: Option<&str>, _mt: u32, _cancel: &AtomicBool, _cb: &mut dyn FnMut(StreamChunk) -> bool| -> Result<StreamOutcome, String> {
                panic!("不该被调用")
            }
        }

        let d = tmp_dir("stream-route");
        let agents = d.join("agents");
        std::fs::create_dir_all(&agents).unwrap();
        std::fs::write(agents.join("1"), "aid=1\npid=3001\n").unwrap();
        let led_path = d.join("ledger.json");
        let mut l = Ledger::default();
        l.register(1, 0, 1000);
        let shared = Arc::new(Mutex::new(l));
        let streams = Arc::new(StreamRegistry::default());
        let breaker = Arc::new(CircuitBreaker::default_production());
        let both = |route: Route| Config {
            route,
            local_url: Some("http://l/v1".into()),
            remote_configured: true,
            ..cfg()
        };

        // local-only:只打本地
        let mut chunks: Vec<String> = Vec::new();
        let mut meta = CallMeta::default();
        let resp = handle_stream(
            &shared, &streams, &agents, Some(3001), &led_path, &both(Route::LocalOnly), &breaker,
            never(), emit_ok("local"),
            |c| { chunks.push(c.text_delta); true },
            1, 1, "sys", "hi", &[], &[], None, 50, 1, &mut meta,
        );
        assert!(matches!(resp, GatewayResponse::LlmDone { cancelled: false, .. }));
        assert_eq!(chunks, ["local"]);
        assert_eq!(meta.upstream, Some(Upstream::Local));

        // remote-first:远端一个 chunk 都没发就断 → 换本地
        chunks.clear();
        let mut meta = CallMeta::default();
        let resp = handle_stream(
            &shared, &streams, &agents, Some(3001), &led_path, &both(Route::RemoteFirst), &breaker,
            emit_err("connection refused"), emit_ok("local"),
            |c| { chunks.push(c.text_delta); true },
            1, 2, "sys", "hi", &[], &[], None, 50, 1, &mut meta,
        );
        assert!(matches!(resp, GatewayResponse::LlmDone { cancelled: false, .. }));
        assert_eq!(chunks, ["local"]);
        assert!(meta.fell_back);
        assert_eq!(meta.upstream, Some(Upstream::Local));

        // remote-first:远端已经发了一个 chunk 再断 → 不换(不拼两段)
        chunks.clear();
        let mut meta = CallMeta::default();
        let resp = handle_stream(
            &shared, &streams, &agents, Some(3001), &led_path, &both(Route::RemoteFirst), &breaker,
            emit_half(), emit_ok("local"),
            |c| { chunks.push(c.text_delta); true },
            1, 3, "sys", "hi", &[], &[], None, 50, 1, &mut meta,
        );
        assert!(matches!(resp, GatewayResponse::Err { code: 0, .. }));
        assert_eq!(chunks, ["half"]);
        assert!(!meta.fell_back);

        // remote-first:远端 401 → 不换,本地一个 chunk 都没收到
        chunks.clear();
        let mut meta = CallMeta::default();
        let resp = handle_stream(
            &shared, &streams, &agents, Some(3001), &led_path, &both(Route::RemoteFirst), &breaker,
            emit_err("http 401"), emit_ok("local"),
            |c| { chunks.push(c.text_delta); true },
            1, 4, "sys", "hi", &[], &[], None, 50, 1, &mut meta,
        );
        assert!(matches!(resp, GatewayResponse::Err { code: 0, .. }));
        assert!(chunks.is_empty());
        assert!(!meta.fell_back);
        std::fs::remove_dir_all(&d).ok();
    }

    // ---- 15.2 Embedding 网关协议 ----

    type EmbResult = Result<crate::upstream::EmbeddingReply, crate::upstream::EmbeddingFailure>;
    type EmbFn<'a> = dyn Fn(&Config, &str, &[String], Option<u32>) -> EmbResult + 'a;

    fn embedding_cfg() -> Config {
        Config {
            embedding_url: Some("http://127.0.0.1:9/v1/embeddings".into()),
            embedding_model: Some("emb-model".into()),
            ..cfg()
        }
    }

    /// aid=1(pid=5001) 的临时环境:agents/1 与 ledger.json 都在返回目录里。
    fn emb_fixture(tag: &str, balance: u64, labels: BTreeMap<String, String>) -> (std::path::PathBuf, Arc<Mutex<Ledger>>) {
        let d = tmp_dir(tag);
        let agents = d.join("agents");
        std::fs::create_dir_all(&agents).unwrap();
        std::fs::write(agents.join("1"), "aid=1\nparent=0\nname=x\nstate=Running\npid=5001\n").unwrap();
        let mut l = Ledger::default();
        l.register_with_labels(1, 0, balance, labels);
        (d, Arc::new(Mutex::new(l)))
    }

    fn emb_handle(
        d: &std::path::Path,
        shared: &Arc<Mutex<Ledger>>,
        cfg: &Config,
        call: &EmbFn<'_>,
        aid: Aid,
        model: Option<&str>,
        inputs: &[String],
        dimensions: Option<u32>,
        max_tokens: u32,
    ) -> GatewayResponse {
        handle_embedding(
            shared,
            &d.join("agents"),
            Some(5001),
            &d.join("ledger.json"),
            cfg,
            call,
            aid,
            model,
            inputs,
            dimensions,
            max_tokens,
            1,
        )
    }

    #[test]
    fn embedding_success_settles_usage_and_persists() {
        let mut labels = BTreeMap::new();
        labels.insert("rongos.space".into(), "rel-emb".into());
        let (d, shared) = emb_fixture("emb-ok", 100, labels);
        let call = |_c: &Config, model: &str, inputs: &[String], dims: Option<u32>| -> EmbResult {
            assert_eq!(model, "emb-model", "省略 model 时用 Config.embedding_model");
            assert_eq!(inputs.len(), 1);
            assert_eq!(inputs[0], "hello");
            assert_eq!(dims, Some(2));
            Ok(crate::upstream::EmbeddingReply { vectors: vec![vec![0.5, 0.25]], usage_tokens: Some(5) })
        };
        let resp = emb_handle(&d, &shared, &embedding_cfg(), &call, 1, None, &["hello".into()], Some(2), 20);
        match resp {
            GatewayResponse::EmbeddingResult { ok, vectors, dimensions, input_tokens, reconciliation_id } => {
                assert!(ok);
                assert_eq!(vectors, vec![vec![0.5, 0.25]]);
                assert_eq!(dimensions, 2);
                assert_eq!(input_tokens, 5);
                assert_eq!(reconciliation_id, None);
            }
            other => panic!("期望 EmbeddingResult, 得到 {other:?}"),
        }
        {
            let l = shared.lock().unwrap();
            assert_eq!(l.balance(1), Some(Some(95)));
            assert_eq!(l.available(1), Some(Some(95)), "预扣已释放");
            assert_eq!(l.space_used_tokens("rel-emb"), 5);
            assert_eq!(l.accounts.get(&1).unwrap().upstream.as_deref(), Some("embedding"));
            assert_eq!(l.accounts.get(&1).unwrap().used_tokens, 5);
            assert!(l.reconciliations.is_empty());
        }
        let back = load(&d.join("ledger.json"));
        assert_eq!(back.balance(1), Some(Some(95)));
        assert_eq!(back.space_used_tokens("rel-emb"), 5);
        assert_eq!(back.accounts.get(&1).unwrap().upstream.as_deref(), Some("embedding"));
        assert_eq!(back.accounts.get(&1).unwrap().used_tokens, 5);
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn embedding_dimension_mismatch_with_known_usage_still_settles() {
        let mut labels = BTreeMap::new();
        labels.insert("rongos.space".into(), "rel-dim".into());
        let (d, shared) = emb_fixture("emb-dimfail", 100, labels);
        let call = |_c: &Config, _m: &str, _i: &[String], _d: Option<u32>| -> EmbResult {
            Ok(crate::upstream::EmbeddingReply { vectors: vec![vec![0.1, 0.2]], usage_tokens: Some(5) })
        };
        // 请求 3 维,上游只返回 2 维;上游已计费,仍按 usage 结算
        let resp = emb_handle(&d, &shared, &embedding_cfg(), &call, 1, None, &["hello".into()], Some(3), 20);
        match resp {
            GatewayResponse::Err { code, message } => {
                assert_eq!(code, abi::EINVAL);
                assert!(message.contains("维度") || message.contains("条数"), "{message}");
            }
            other => panic!("期望 EINVAL, 得到 {other:?}"),
        }
        {
            let l = shared.lock().unwrap();
            assert_eq!(l.balance(1), Some(Some(95)));
            assert_eq!(l.available(1), Some(Some(95)));
            assert_eq!(l.space_used_tokens("rel-dim"), 5);
            assert_eq!(l.accounts.get(&1).unwrap().upstream.as_deref(), Some("embedding"));
            assert_eq!(l.accounts.get(&1).unwrap().used_tokens, 5);
            assert!(l.reconciliations.is_empty());
        }
        let back = load(&d.join("ledger.json"));
        assert_eq!(back.balance(1), Some(Some(95)));
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn embedding_unknown_usage_registers_and_resolves_reconciliation() {
        let (d, shared) = emb_fixture("emb-unknown-usage", 100, BTreeMap::new());
        let call = |_c: &Config, _m: &str, _i: &[String], _d: Option<u32>| -> EmbResult {
            Ok(crate::upstream::EmbeddingReply { vectors: vec![vec![0.5, 0.5]], usage_tokens: None })
        };
        let resp = emb_handle(&d, &shared, &embedding_cfg(), &call, 1, None, &["hi".into()], Some(2), 20);
        match resp {
            GatewayResponse::EmbeddingResult { ok, vectors, dimensions, input_tokens, reconciliation_id } => {
                assert!(ok);
                assert_eq!(vectors, vec![vec![0.5, 0.5]]);
                assert_eq!(dimensions, 2);
                assert_eq!(input_tokens, 0, "未知用量时 input_tokens=0");
                assert_eq!(reconciliation_id, Some(1));
            }
            other => panic!("期望 EmbeddingResult, 得到 {other:?}"),
        }
        {
            let l = shared.lock().unwrap();
            assert_eq!(l.balance(1), Some(Some(100)), "未知用量不结算,余额不动");
            assert_eq!(l.available(1), Some(Some(80)), "预扣 20 未释放");
            assert_eq!(l.reconciliations.len(), 1);
            let r = &l.reconciliations[0];
            assert_eq!(r.id, 1);
            assert_eq!(r.aid, 1);
            assert_eq!(r.held, 20);
            assert_eq!(r.upstream, "embedding");
            assert_eq!(r.model, "emb-model");
            assert!(!r.reason.is_empty());
        }
        let back = load(&d.join("ledger.json"));
        assert_eq!(back.reconciliations.len(), 1, "落盘 load 后 reconciliation 仍在");
        assert_eq!(back.reconciliations[0].id, 1);
        assert_eq!(back.balance(1), Some(Some(100)));

        assert_eq!(resolve_embedding_reconciliation(&shared, &d.join("ledger.json"), 1, 7, 1), Ok(()));
        {
            let l = shared.lock().unwrap();
            assert_eq!(l.balance(1), Some(Some(93)));
            assert_eq!(l.available(1), Some(Some(93)));
            assert!(l.reconciliations.is_empty());
            assert_eq!(l.accounts.get(&1).unwrap().used_tokens, 7);
            assert_eq!(l.accounts.get(&1).unwrap().upstream.as_deref(), Some("embedding"));
        }
        let back = load(&d.join("ledger.json"));
        assert_eq!(back.balance(1), Some(Some(93)));
        assert!(back.reconciliations.is_empty());
        assert_eq!(back.accounts.get(&1).unwrap().used_tokens, 7);
        assert!(resolve_embedding_reconciliation(&shared, &d.join("ledger.json"), 99, 1, 1).is_err());
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn embedding_unconsumed_failure_releases_hold_without_debit() {
        let (d, shared) = emb_fixture("emb-unconsumed", 100, BTreeMap::new());
        let call = |_c: &Config, _m: &str, _i: &[String], _d: Option<u32>| -> EmbResult {
            Err(crate::upstream::EmbeddingFailure::Unconsumed("http 400".into()))
        };
        let resp = emb_handle(&d, &shared, &embedding_cfg(), &call, 1, None, &["x".into()], None, 20);
        match resp {
            GatewayResponse::Err { code, message } => {
                assert_eq!(code, abi::EINVAL);
                assert!(message.contains("http 400"), "{message}");
            }
            other => panic!("期望 EINVAL, 得到 {other:?}"),
        }
        {
            let l = shared.lock().unwrap();
            assert_eq!(l.balance(1), Some(Some(100)));
            assert_eq!(l.available(1), Some(Some(100)));
            assert_eq!(l.accounts.get(&1).unwrap().used_tokens, 0);
            assert!(l.reconciliations.is_empty());
        }
        assert!(!journal_path(&d.join("ledger.json")).exists(), "Unconsumed 不写 journal");
        assert!(!d.join("ledger.json").exists(), "未调用 persist_op,不落盘快照");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn embedding_unknown_failure_keeps_hold_and_numbers_reconciliations() {
        let (d, shared) = emb_fixture("emb-unknown-fail", 100, BTreeMap::new());
        let call = |_c: &Config, _m: &str, _i: &[String], _d: Option<u32>| -> EmbResult {
            Err(crate::upstream::EmbeddingFailure::Unknown("connection reset".into()))
        };
        let resp = emb_handle(&d, &shared, &embedding_cfg(), &call, 1, None, &["x".into()], None, 20);
        match resp {
            GatewayResponse::Err { code, message } => {
                assert_eq!(code, abi::EINVAL);
                assert!(message.contains("已登记对账 #1"), "{message}");
            }
            other => panic!("期望 EINVAL, 得到 {other:?}"),
        }
        {
            let l = shared.lock().unwrap();
            assert_eq!(l.balance(1), Some(Some(100)));
            assert_eq!(l.available(1), Some(Some(80)), "未知用量保留预扣");
            assert_eq!(l.reconciliations.len(), 1);
            let r = &l.reconciliations[0];
            assert_eq!((r.id, r.aid, r.held), (1, 1, 20));
            assert_eq!(r.upstream, "embedding");
            assert_eq!(r.model, "emb-model");
            assert!(r.reason.contains("connection reset"), "{}", r.reason);
        }
        // 第二次未知 → id=2
        let resp2 = emb_handle(&d, &shared, &embedding_cfg(), &call, 1, None, &["x".into()], None, 20);
        assert!(matches!(
            resp2,
            GatewayResponse::Err { code, ref message, .. }
                if code == abi::EINVAL && message.contains("已登记对账 #2")
        ), "{resp2:?}");
        {
            let l = shared.lock().unwrap();
            assert_eq!(l.reconciliations.len(), 2);
            assert_eq!(l.reconciliations[0].id, 1);
            assert_eq!(l.reconciliations[1].id, 2);
            assert_eq!(l.available(1), Some(Some(60)));
        }
        let back = load(&d.join("ledger.json"));
        assert_eq!(back.reconciliations.len(), 2);
        assert_eq!(back.reconciliations[1].id, 2);
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn embedding_enforces_quota_and_identity() {
        let (d, shared) = emb_fixture("emb-quota", 10, BTreeMap::new());
        let agents = d.join("agents");
        std::fs::write(agents.join("2"), "aid=2\npid=5002\n").unwrap();
        let led_path = d.join("ledger.json");
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let unknown = |_c: &Config, _m: &str, _i: &[String], _d: Option<u32>| -> EmbResult {
            calls.fetch_add(1, Ordering::Relaxed);
            Err(crate::upstream::EmbeddingFailure::Unknown("timeout".into()))
        };
        // 第一笔 Unknown 占住全部 10
        let r1 = handle_embedding(&shared, &agents, Some(5001), &led_path, &embedding_cfg(), &unknown, 1, None, &["x".into()], None, 10, 1);
        assert!(matches!(r1, GatewayResponse::Err { code, .. } if code == abi::EINVAL));
        // 第二笔 max_tokens=5:可用 0 → EAGAIN,不调上游
        let r2 = handle_embedding(&shared, &agents, Some(5001), &led_path, &embedding_cfg(), &unknown, 1, None, &["x".into()], None, 5, 1);
        assert!(matches!(r2, GatewayResponse::Err { code, .. } if code == abi::EAGAIN));
        assert_eq!(calls.load(Ordering::Relaxed), 1, "超额应在预扣阶段拒绝");

        let never = |_c: &Config, _m: &str, _i: &[String], _d: Option<u32>| -> EmbResult {
            panic!("不该调用上游")
        };
        // 无户头(aid=2 有可信 pid 但账本无户头)→ EPERM
        let r_unreg = handle_embedding(&shared, &agents, Some(5002), &led_path, &embedding_cfg(), &never, 2, None, &["x".into()], None, 5, 1);
        assert!(matches!(r_unreg, GatewayResponse::Err { code, .. } if code == abi::EPERM));
        // peer pid 不匹配 → EPERM
        let r_peer = handle_embedding(&shared, &agents, Some(9999), &led_path, &embedding_cfg(), &never, 1, None, &["x".into()], None, 5, 1);
        assert!(matches!(r_peer, GatewayResponse::Err { code, .. } if code == abi::EPERM));
        // 取不到 peer pid → EPERM
        let r_none = handle_embedding(&shared, &agents, None, &led_path, &embedding_cfg(), &never, 1, None, &["x".into()], None, 5, 1);
        assert!(matches!(r_none, GatewayResponse::Err { code, .. } if code == abi::EPERM));
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn embedding_validates_inputs_before_reserving() {
        let (d, shared) = emb_fixture("emb-validate", 100, BTreeMap::new());
        let never = |_c: &Config, _m: &str, _i: &[String], _d: Option<u32>| -> EmbResult {
            panic!("校验失败应在预扣前返回,不得调用上游")
        };
        let ok = vec!["hello".to_string()];
        let cfg = embedding_cfg();
        let check = |cfg: &Config, model: Option<&str>, inputs: &[String], dims: Option<u32>, max_tokens: u32, expect: &str| {
            let resp = emb_handle(&d, &shared, cfg, &never, 1, model, inputs, dims, max_tokens);
            match resp {
                GatewayResponse::Err { code, message } => {
                    assert_eq!(code, abi::EINVAL, "{expect}: {message}");
                    if !expect.is_empty() {
                        assert!(message.contains(expect), "消息应含「{expect}」: {message}");
                    }
                }
                other => panic!("{expect}: 期望 EINVAL, 得到 {other:?}"),
            }
            let l = shared.lock().unwrap();
            assert_eq!(l.available(1), Some(Some(100)), "{expect}: 校验失败不得预扣");
            assert_eq!(l.balance(1), Some(Some(100)), "{expect}: 校验失败不得扣账");
            assert!(l.reconciliations.is_empty());
        };
        check(&cfg, None, &[], None, 10, "输入为空");
        let many: Vec<String> = (0..65).map(|i| format!("i{i}")).collect();
        check(&cfg, None, &many, None, 10, "条数");
        check(&cfg, None, &["".to_string()], None, 10, "空串");
        let huge = "a".repeat(8193);
        check(&cfg, None, std::slice::from_ref(&huge), None, 10, "8192");
        check(&cfg, None, &ok, Some(0), 10, "dimensions");
        check(&cfg, None, &ok, Some(8193), 10, "dimensions");
        check(&cfg, None, &ok, None, 0, "max_tokens");
        check(&cfg, None, &ok, None, 1_000_001, "max_tokens");
        let no_url = Config { embedding_url: None, ..embedding_cfg() };
        check(&no_url, None, &ok, None, 10, "embedding 上游未配置");
        let no_model = Config { embedding_model: None, ..embedding_cfg() };
        check(&no_model, None, &ok, None, 10, "embedding 模型未配置");
        // 显式给出的空 model / 超长 model 同样在预扣前 EINVAL
        check(&cfg, Some(""), &ok, None, 10, "model");
        let long_model = "m".repeat(129);
        check(&cfg, Some(&long_model), &ok, None, 10, "model");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn embedding_accepts_boundary_inputs_and_dimensions() {
        let (d, shared) = emb_fixture("emb-boundary", 100, BTreeMap::new());
        let big = "a".repeat(8192);
        let call = |_c: &Config, _m: &str, inputs: &[String], dims: Option<u32>| -> EmbResult {
            assert_eq!(inputs.len(), 1);
            assert_eq!(inputs[0].len(), 8192);
            assert_eq!(dims, Some(8192));
            Ok(crate::upstream::EmbeddingReply { vectors: vec![vec![0.0f32; 8192]], usage_tokens: Some(1) })
        };
        // max_tokens=1_000_000、dimensions=8192、输入 8192 字节都是闭区间上界
        let resp = emb_handle(&d, &shared, &embedding_cfg(), &call, 1, None, &[big], Some(8192), 1_000_000);
        match resp {
            GatewayResponse::EmbeddingResult { ok, dimensions, input_tokens, reconciliation_id, .. } => {
                assert!(ok);
                assert_eq!(dimensions, 8192);
                assert_eq!(input_tokens, 1);
                assert_eq!(reconciliation_id, None);
            }
            other => panic!("期望 EmbeddingResult, 得到 {other:?}"),
        }
        {
            let l = shared.lock().unwrap();
            assert_eq!(l.balance(1), Some(Some(99)));
            assert_eq!(l.available(1), Some(Some(99)));
        }
        std::fs::remove_dir_all(&d).ok();

        // 64 条输入上界
        let (d, shared) = emb_fixture("emb-boundary64", 100, BTreeMap::new());
        let call64 = |_c: &Config, _m: &str, inputs: &[String], _d: Option<u32>| -> EmbResult {
            assert_eq!(inputs.len(), 64);
            Ok(crate::upstream::EmbeddingReply { vectors: vec![vec![1.0]; 64], usage_tokens: Some(2) })
        };
        let inputs: Vec<String> = (0..64).map(|i| format!("i{i}")).collect();
        let resp = emb_handle(&d, &shared, &embedding_cfg(), &call64, 1, None, &inputs, Some(1), 10);
        assert!(matches!(resp, GatewayResponse::EmbeddingResult { ok: true, dimensions: 1, input_tokens: 2, .. }));
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn embedding_ignores_kb_labels_and_never_retries() {
        let mut labels = BTreeMap::new();
        labels.insert("kb.allow".into(), "deny".into());
        labels.insert("rongos.role".into(), "rag".into());
        let (d, shared) = emb_fixture("emb-labels", 100, labels);
        let ok = |_c: &Config, _m: &str, _i: &[String], _d: Option<u32>| -> EmbResult {
            Ok(crate::upstream::EmbeddingReply { vectors: vec![vec![1.0]], usage_tokens: Some(1) })
        };
        let resp = emb_handle(&d, &shared, &embedding_cfg(), &ok, 1, None, &["x".into()], None, 10);
        assert!(
            matches!(resp, GatewayResponse::EmbeddingResult { ok: true, dimensions: 1, input_tokens: 1, .. }),
            "网关不解释知识库权限标签: {resp:?}"
        );
        std::fs::remove_dir_all(&d).ok();

        for (tag, mode) in [("emb-once-unconsumed", 0u8), ("emb-once-unknown", 1), ("emb-once-dimfail", 2)] {
            let (d, shared) = emb_fixture(tag, 100, BTreeMap::new());
            let calls = std::sync::atomic::AtomicUsize::new(0);
            let call = |_c: &Config, _m: &str, _i: &[String], _d: Option<u32>| -> EmbResult {
                calls.fetch_add(1, Ordering::Relaxed);
                match mode {
                    0 => Err(crate::upstream::EmbeddingFailure::Unconsumed("http 400".into())),
                    1 => Err(crate::upstream::EmbeddingFailure::Unknown("http 500".into())),
                    _ => Ok(crate::upstream::EmbeddingReply { vectors: vec![vec![1.0, 2.0]], usage_tokens: Some(3) }),
                }
            };
            // mode 2:请求 1 维,上游给 2 维 → 维度失败
            let _ = emb_handle(&d, &shared, &embedding_cfg(), &call, 1, None, &["x".into()], Some(1), 10);
            assert_eq!(calls.load(Ordering::Relaxed), 1, "{tag}: 不得重试或换边");
            std::fs::remove_dir_all(&d).ok();
        }
    }

    #[test]
    fn embedding_rejects_wrong_count_and_non_finite_vectors() {
        let (d, shared) = emb_fixture("emb-count", 100, BTreeMap::new());
        let one_vec = |_c: &Config, _m: &str, _i: &[String], _d: Option<u32>| -> EmbResult {
            Ok(crate::upstream::EmbeddingReply { vectors: vec![vec![0.5]], usage_tokens: Some(2) })
        };
        let inputs = ["a".to_string(), "b".to_string()];
        let resp = emb_handle(&d, &shared, &embedding_cfg(), &one_vec, 1, None, &inputs, Some(1), 20);
        match resp {
            GatewayResponse::Err { code, message } => {
                assert_eq!(code, abi::EINVAL);
                assert!(message.contains("条数"), "{message}");
            }
            other => panic!("期望 EINVAL, 得到 {other:?}"),
        }
        {
            let l = shared.lock().unwrap();
            assert_eq!(l.balance(1), Some(Some(98)), "条数不符但用量已知仍结算");
            assert_eq!(l.available(1), Some(Some(98)));
        }
        std::fs::remove_dir_all(&d).ok();

        // 非有限分量 → 维度失败(用量已知,照常结算)
        let (d, shared) = emb_fixture("emb-nan", 100, BTreeMap::new());
        let nan = |_c: &Config, _m: &str, _i: &[String], _d: Option<u32>| -> EmbResult {
            Ok(crate::upstream::EmbeddingReply { vectors: vec![vec![f32::NAN, 1.0]], usage_tokens: Some(2) })
        };
        let resp = emb_handle(&d, &shared, &embedding_cfg(), &nan, 1, None, &["x".into()], Some(2), 20);
        match resp {
            GatewayResponse::Err { code, message } => {
                assert_eq!(code, abi::EINVAL);
                assert!(message.contains("维度"), "{message}");
            }
            other => panic!("期望 EINVAL, 得到 {other:?}"),
        }
        {
            let l = shared.lock().unwrap();
            assert_eq!(l.balance(1), Some(Some(98)));
            assert_eq!(l.available(1), Some(Some(98)));
        }
        std::fs::remove_dir_all(&d).ok();

        // 空向量 → 维度失败
        let (d, shared) = emb_fixture("emb-emptyvec", 100, BTreeMap::new());
        let empty = |_c: &Config, _m: &str, _i: &[String], _d: Option<u32>| -> EmbResult {
            Ok(crate::upstream::EmbeddingReply { vectors: vec![vec![]], usage_tokens: Some(0) })
        };
        let resp = emb_handle(&d, &shared, &embedding_cfg(), &empty, 1, None, &["x".into()], None, 20);
        assert!(matches!(resp, GatewayResponse::Err { code, ref message, .. } if code == abi::EINVAL && message.contains("维度")));
        {
            let l = shared.lock().unwrap();
            assert_eq!(l.balance(1), Some(Some(100)));
            assert_eq!(l.available(1), Some(Some(100)));
        }
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn embedding_reconciliation_hold_is_restored_after_restart() {
        let (d, shared) = emb_fixture("emb-restart-hold", 100, BTreeMap::new());
        let unknown = |_c: &Config, _m: &str, _i: &[String], _d: Option<u32>| -> EmbResult {
            Err(crate::upstream::EmbeddingFailure::Unknown("connection reset".into()))
        };
        let ledger_path = d.join("ledger.json");
        // 限额 100、max_tokens=80、usage 未知 → 预扣 80 保留待对账
        let resp = emb_handle(&d, &shared, &embedding_cfg(), &unknown, 1, None, &["hi".into()], None, 80);
        assert!(
            matches!(resp, GatewayResponse::Err { code: abi::EINVAL, ref message, .. }
                if message.contains("已登记对账 #1")),
            "{resp:?}"
        );
        assert_eq!(shared.lock().unwrap().reserved.get(&1).copied(), Some(80));

        // 重启（重新 load）后对账未决仍占用预扣，available 不得恢复满额
        let back = load(&ledger_path);
        assert_eq!(back.balance(1), Some(Some(100)));
        assert_eq!(back.available(1), Some(Some(20)), "held=80 重启后仍占用预扣");
        assert_eq!(back.reserved.get(&1).copied(), Some(80));
        assert_eq!(back.reconciliations.len(), 1);

        // 用重建后的账本执行对账：释放 80、按实际 7 token 扣账
        let restarted = Arc::new(Mutex::new(back));
        resolve_embedding_reconciliation(&restarted, &ledger_path, 1, 7, 1).unwrap();
        let after = load(&ledger_path);
        assert_eq!(after.balance(1), Some(Some(93)));
        assert_eq!(after.available(1), Some(Some(93)));
        assert!(after.reconciliations.is_empty());
        assert_eq!(after.reserved.get(&1).copied(), None, "reserved 无残留");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn embedding_reconciliation_holds_sum_across_restarts_and_clear_one_by_one() {
        let (d, shared) = emb_fixture("emb-restart-two-holds", 100, BTreeMap::new());
        let unknown = |_c: &Config, _m: &str, _i: &[String], _d: Option<u32>| -> EmbResult {
            Err(crate::upstream::EmbeddingFailure::Unknown("timeout".into()))
        };
        let ledger_path = d.join("ledger.json");
        // 两次未知调用：max_tokens=30 与 20 → 预扣 30+20=50
        let r1 = emb_handle(&d, &shared, &embedding_cfg(), &unknown, 1, None, &["a".into()], None, 30);
        assert!(matches!(r1, GatewayResponse::Err { ref message, .. } if message.contains("已登记对账 #1")), "{r1:?}");
        let r2 = emb_handle(&d, &shared, &embedding_cfg(), &unknown, 1, None, &["b".into()], None, 20);
        assert!(matches!(r2, GatewayResponse::Err { ref message, .. } if message.contains("已登记对账 #2")), "{r2:?}");

        let back = load(&ledger_path);
        assert_eq!(back.reconciliations.len(), 2);
        assert_eq!(back.reserved.get(&1).copied(), Some(50), "多条对账 hold 相加");
        assert_eq!(back.available(1), Some(Some(50)));

        // 逐条对账（每次都从重新 load 的账本继续，模拟每步重启）
        let restarted = Arc::new(Mutex::new(back));
        resolve_embedding_reconciliation(&restarted, &ledger_path, 1, 3, 1).unwrap();
        let back = load(&ledger_path);
        assert_eq!(back.balance(1), Some(Some(97)));
        assert_eq!(back.reserved.get(&1).copied(), Some(20));
        assert_eq!(back.available(1), Some(Some(77)));
        assert_eq!(back.reconciliations.len(), 1);

        let restarted = Arc::new(Mutex::new(back));
        resolve_embedding_reconciliation(&restarted, &ledger_path, 2, 4, 1).unwrap();
        let after = load(&ledger_path);
        assert_eq!(after.balance(1), Some(Some(93)));
        assert_eq!(after.available(1), Some(Some(93)));
        assert!(after.reconciliations.is_empty());
        assert_eq!(after.reserved.get(&1).copied(), None);
        std::fs::remove_dir_all(&d).ok();
    }

    fn old_ticket(aid: Aid, held: u64) -> JournalOp {
        JournalOp::EmbeddingUnknown { id: 1, aid, held, upstream: "embedding".into(), model: "m".into(), reason: "missing".into() }
    }
    fn old_settlement(aid: Aid, held: u64, tokens: u64) -> JournalOp {
        JournalOp::ReconcileResolved { id: 1, aid, held, tokens, upstream: "embedding".into() }
    }
    fn legacy_accounts(path: &Path) {
        let mut l = Ledger::default();
        l.register(1, 0, 100);
        l.register(2, 0, 100);
        let mut snapshot = serde_json::to_value(&l).unwrap();
        snapshot.as_object_mut().unwrap().remove("reconciliation_high_water");
        std::fs::write(path, serde_json::to_vec(&snapshot).unwrap()).unwrap();
    }
    #[test]
    fn legacy_reused_ticket_rebuilds_the_second_hold() {
        let d = tmp_dir("reuse-hold");
        let path = d.join("ledger.json");
        legacy_accounts(&path);
        for op in [old_ticket(1,20),old_settlement(1,20,7),old_ticket(2,30)] {
            append_journal(&path,&op).unwrap();
        }
        let l = load(&path);
        assert_eq!(l.balance(1), Some(Some(93)));
        assert_eq!(l.available(2), Some(Some(70)));
        assert_eq!(l.reconciliations.len(), 1);
        assert_eq!(l.reconciliations[0].aid,2);
        store(&path,&l).unwrap();
        let restored = Arc::new(Mutex::new(load(&path)));
        assert!(resolve_embedding_reconciliation(&restored,&path,1,7,1).is_err(), "ID alone no longer uniquely identifies the old charge");
        assert_eq!(restored.lock().unwrap().available(2),Some(Some(70)));
        std::fs::remove_dir_all(d).unwrap();
    }
    #[test]
    fn legacy_reused_ticket_replays_both_charges_once() {
        let d = tmp_dir("reuse-paid");
        let path = d.join("ledger.json");
        legacy_accounts(&path);
        for op in [old_ticket(1,20),old_settlement(1,20,7),old_ticket(2,30),old_settlement(2,30,11)] {
            append_journal(&path,&op).unwrap();
        }
        let mut l = load(&path);
        assert_eq!(l.balance(1), Some(Some(93)));
        assert_eq!(l.balance(2), Some(Some(89)));
        assert_eq!(l.reconciliation_high_water, 1);
        assert!(l.reconciliations.is_empty());
        assert_eq!(l.reserve(2,10),Ok(10));
        std::fs::remove_dir_all(d).unwrap();
    }
    #[test]
    fn legacy_conflicting_live_ticket_blocks_unsafe_recovery() {
        let d = tmp_dir("reuse-conflict");
        let path = d.join("ledger.json");
        legacy_accounts(&path);
        for op in [old_ticket(1,20),old_ticket(2,30),old_settlement(1,20,7)] {
            append_journal(&path,&op).unwrap();
        }
        let mut l = load(&path);
        assert_eq!(l.reserve(2,1),Err(abi::EAGAIN));
        assert_eq!(l.reserve(1,1),Err(abi::EAGAIN));
        store(&path,&l).unwrap();
        assert_eq!(load(&path).reserve(2,1),Err(abi::EAGAIN));
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn embedding_reconciliation_holds_are_restored_from_journal_without_snapshot() {
        let d = tmp_dir("emb-restart-journal");
        let ledger_path = d.join("ledger.json");
        // 无快照，仅有 journal：开户 + 两条对账记录
        append_journal(
            &ledger_path,
            &JournalOp::Register { aid: 1, parent: 0, declared: 100, labels: BTreeMap::new() },
        )
        .unwrap();
        append_journal(
            &ledger_path,
            &JournalOp::EmbeddingUnknown {
                id: 1,
                aid: 1,
                held: 30,
                upstream: EMBEDDING_UPSTREAM_STR.into(),
                model: "emb-model".into(),
                reason: "x".into(),
            },
        )
        .unwrap();
        append_journal(
            &ledger_path,
            &JournalOp::EmbeddingUnknown {
                id: 2,
                aid: 1,
                held: 25,
                upstream: EMBEDDING_UPSTREAM_STR.into(),
                model: "emb-model".into(),
                reason: "y".into(),
            },
        )
        .unwrap();
        assert!(!ledger_path.exists(), "仅有 journal 无快照");
        let back = load(&ledger_path);
        assert_eq!(back.balance(1), Some(Some(100)));
        assert_eq!(back.reserved.get(&1).copied(), Some(55));
        assert_eq!(back.available(1), Some(Some(45)));

        // 解决一条后剩余预扣仍由另一条 hold 重建
        let restarted = Arc::new(Mutex::new(back));
        resolve_embedding_reconciliation(&restarted, &ledger_path, 1, 5, 1).unwrap();
        let after = load(&ledger_path);
        assert_eq!(after.balance(1), Some(Some(95)));
        assert_eq!(after.reserved.get(&1).copied(), Some(25));
        assert_eq!(after.available(1), Some(Some(70)));
        std::fs::remove_dir_all(&d).ok();
    }
}
