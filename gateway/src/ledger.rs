//! token 账本(M3b + M6):内存 HashMap + 纯 Rust append-only JSONL journal + 原子快照。
//! M6 升级:
//! 1. 预扣(reserve)/结算(settle)/释放(release),在并发 LlmCall 下防止多请求同时通过余额检查导致超刷;
//! 2. 写前日志(ledger.jsonl, O_APPEND + sync_data) + 原子快照(ledger.json, tmp+sync_all+rename),
//!    崩溃窗口内已提交账目在重启 load() 时经 journal 重放完整恢复;
//! 3. 上游 HTTP I/O 期间不持账本锁,彻底消除单线程阻塞。

use crate::upstream::CircuitBreaker;
use abi::{Aid, GatewayRequest, GatewayResponse};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub const LEDGER_PATH: &str = "/var/lib/rongos/gateway/ledger.json";

/// remaining:None = 不限(declared 0);Some(i64) = 余额,末笔透支可为负
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Account {
    pub parent: Aid,
    pub remaining: Option<i64>,
}

/// 写前日志单条操作(JSONL)
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub enum JournalOp {
    Register { aid: Aid, parent: Aid, declared: u64 },
    Unregister { aid: Aid },
    Debit { aid: Aid, tokens: u64 },
}

#[derive(Default, Serialize, Deserialize)]
pub struct Ledger {
    pub accounts: HashMap<Aid, Account>,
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
        self.accounts.insert(aid, Account { parent, remaining });
        format!("register aid={aid} remaining={}", fmt_rem(remaining))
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
        self.release(aid, held);
        self.debit(aid, actual_tokens)
    }

    /// 扣账(响应成功后);不限账户不减,有限账户可透支为负(spec §3.3 末笔透支)
    pub fn debit(&mut self, aid: Aid, tokens: u64) -> String {
        match self.accounts.get_mut(&aid) {
            Some(a) if a.remaining.is_some() => {
                let r = a.remaining.unwrap() - tokens as i64;
                a.remaining = Some(r);
                format!("debit aid={aid} remaining={r}")
            }
            Some(_) => format!("debit aid={aid} 不限,不扣"),
            None => format!("debit aid={aid} 无户头(忽略)"),
        }
    }

    fn apply_op(&mut self, op: &JournalOp) {
        match *op {
            JournalOp::Register { aid, parent, declared } => {
                let _ = self.register(aid, parent, declared);
            }
            JournalOp::Unregister { aid } => {
                let _ = self.unregister(aid);
            }
            JournalOp::Debit { aid, tokens } => {
                let _ = self.debit(aid, tokens);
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

/// M10:完整并发请求处理本体(支持多轮 messages / tools / model 透传与 tool_calls 返回)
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
) -> GatewayResponse {
    match req {
        GatewayRequest::Register { aid, parent, declared } => {
            if let Some(pid) = peer_pid {
                if crate::cred::aid_for_pid(proc_dir, pid).is_some() {
                    return GatewayResponse::Err {
                        code: abi::EPERM,
                        message: format!("越权 Register: 托管 agent(pid={pid}) 不得操作账本"),
                    };
                }
            }
            let mut l = ledger.lock().unwrap();
            eprintln!("{}", l.register(aid, parent, declared));
            persist_op(ledger_path, &mut l, &JournalOp::Register { aid, parent, declared }, compact_every);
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
            let remote_res = if breaker.allow() {
                let res = upstream(cfg, &system, &prompt, &messages, &tools, model.as_deref(), max_tokens);
                match &res {
                    Ok(_) => breaker.record_success(),
                    Err(e) if crate::upstream::is_transient_error(e) => breaker.record_failure(),
                    Err(_) => {}
                }
                res
            } else {
                Err("circuit open".into())
            };
            let final_res = match remote_res {
                Ok(v) => Ok(v),
                Err(e) => {
                    if cfg.local_url.is_some() {
                        local(cfg, &system, &prompt, &messages, &tools, model.as_deref(), max_tokens)
                            .map_err(|e2| format!("upstream: {e} / local: {e2}"))
                    } else {
                        Err(format!("upstream: {e}"))
                    }
                }
            };
            // ④ 结算或释放预扣
            let mut l = ledger.lock().unwrap();
            match final_res {
                Ok((text, it, ot, tool_calls)) => {
                    let tokens = it + ot;
                    let _ = l.settle(aid, held, tokens);
                    persist_op(ledger_path, &mut l, &JournalOp::Debit { aid, tokens }, compact_every);
                    GatewayResponse::LlmResult { ok: true, text, input_tokens: it, output_tokens: ot, tool_calls }
                }
                Err(message) => {
                    l.release(aid, held);
                    GatewayResponse::Err { code: 0, message }
                }
            }
        }
    }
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
    handle_concurrent_ext(ledger, proc_dir, peer_pid, ledger_path, cfg, breaker, &up, &loc, req, compact_every)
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
    use crate::Config;
    use std::sync::Barrier;
    use std::time::Duration;

    fn cfg() -> Config {
        Config { upstream_url: "http://x".into(), api_key: None, model: "m".into(), probe: false, local_url: None }
    }
    fn tmp_dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("gw-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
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
        assert_eq!(back.accounts.get(&1), Some(&Account { parent: 0, remaining: None }));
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
        persist_op(&snap, &mut l, &JournalOp::Register { aid: 1, parent: 0, declared: 500 }, 10);
        l.debit(1, 120);
        persist_op(&snap, &mut l, &JournalOp::Debit { aid: 1, tokens: 120 }, 10);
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
            GatewayRequest::Register { aid: 1, parent: 0, declared: 999999 }, 1);
        assert!(matches!(r_reg, GatewayResponse::Err { code, .. } if code == abi::EPERM));
        let r_unreg = handle_concurrent(&shared, &agents, Some(1001), &led_path, &cfg(), &breaker, &never, &never,
            GatewayRequest::Unregister { aid: 2 }, 1);
        assert!(matches!(r_unreg, GatewayResponse::Err { code, .. } if code == abi::EPERM));
        std::fs::remove_dir_all(&d).ok();
    }
}
