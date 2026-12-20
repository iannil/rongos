//! token 账本(M3b + M6):内存 HashMap + 纯 Rust append-only JSONL journal + 原子快照。
//! M6 升级:
//! 1. 预扣(reserve)/结算(settle)/释放(release),在并发 LlmCall 下防止多请求同时通过余额检查导致超刷;
//! 2. 写前日志(ledger.jsonl, O_APPEND + sync_data) + 原子快照(ledger.json, tmp+sync_all+rename),
//!    崩溃窗口内已提交账目在重启 load() 时经 journal 重放完整恢复;
//! 3. 上游 HTTP I/O 期间不持账本锁,彻底消除单线程阻塞。

use crate::route::{self, CallMeta, Failure, Route, Sides, Upstream};
use crate::upstream::{CircuitBreaker, StreamChunk, StreamOutcome};
use abi::{Aid, GatewayRequest, GatewayResponse};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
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
    reserved: HashMap<Aid, i64>,
    /// 自上次快照以来的 journal 追加次数
    #[serde(skip)]
    journal_ops: usize,
}

impl Ledger {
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
            .map(|a| a.remaining.map(|r| r - cur_res))
    }

    /// 预扣(M6):并发请求发起上游调用前先扣住可用额度。
    /// - 无户头 → Err(EPERM)
    /// - 不限账户 → Ok(0)
    /// - 有限账户:可用余额 <= 0 → Err(EAGAIN);否则预扣 min(requested, avail).max(1),
    ///   保留"末笔允许透支"单请求语义的同时阻止第二笔并发请求穿透。
    pub fn reserve(&mut self, aid: Aid, requested: u64) -> Result<u64, u16> {
        match self.accounts.get(&aid).map(|a| a.remaining) {
            None => Err(abi::EPERM),
            Some(None) => Ok(0),
            Some(Some(rem)) => {
                let cur_res = *self.reserved.get(&aid).unwrap_or(&0);
                let avail = rem - cur_res;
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
        self.release(aid, held);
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
                    let r = rem - tokens as i64;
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
    if let Err(e) = append_journal(path, op) {
        eprintln!("gateway: journal 追加失败: {e}");
    }
    ledger.journal_ops += 1;
    if ledger.journal_ops >= compact_every.max(1) {
        if let Err(e) = store(path, ledger) {
            eprintln!("gateway: 账本快照落盘失败: {e}");
        } else {
            ledger.journal_ops = 0;
        }
    }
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
            GatewayResponse::Ok
        }
        GatewayRequest::Unregister { aid } => {
            if let Some(pid) = peer_pid {
                if crate::cred::aid_for_pid(proc_dir, pid).is_some() {
                    return GatewayResponse::Err {
                        code: abi::EPERM,
                        message: format!("越权 Unregister: 托管 agent(pid={pid}) 不得操作账本"),
                    };
                }
            }
            let mut l = ledger.lock().unwrap();
            eprintln!("{}", l.unregister(aid));
            persist_op(ledger_path, &mut l, &JournalOp::Unregister { aid }, compact_every);
            GatewayResponse::Ok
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
                    let tokens = it + ot;
                    let up = meta.upstream.map(|u| u.as_str()).unwrap_or("remote");
                    let _ = l.settle_from(aid, held, tokens, up);
                    persist_op(ledger_path, &mut l, &JournalOp::Debit { aid, tokens, upstream: up.to_string() }, compact_every);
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
            let tokens = out.input_tokens + out.output_tokens;
            let up = meta.upstream.map(|u| u.as_str()).unwrap_or("remote");
            if out.cancelled && tokens == 0 {
                l.release(aid, held);
            } else {
                let _ = l.settle_from(aid, held, tokens, up);
                persist_op(ledger_path, &mut l, &JournalOp::Debit { aid, tokens, upstream: up.to_string() }, compact_every);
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
}
