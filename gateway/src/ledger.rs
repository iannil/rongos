//! token 账本(spec M3b §3.3):内存 HashMap + ledger.json 原子持久化(tmp+rename)。
//! gateway 单线程处理,无锁;"OS 记的账 OS 存"——账本自治持久化,与 agentd
//! scan_suspended 同哲学;崩溃窗口丢最近一笔记账,与 fsync 观察项同档(内核化裁定)。

use abi::{Aid, GatewayRequest, GatewayResponse};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Write;
use std::path::Path;

pub const LEDGER_PATH: &str = "/var/lib/rongos/gateway/ledger.json";

/// remaining:None = 不限(declared 0);Some(i64) = 余额,末笔透支可为负
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Account {
    pub parent: Aid,
    pub remaining: Option<i64>,
}

#[derive(Default, Serialize, Deserialize)]
pub struct Ledger {
    pub accounts: HashMap<Aid, Account>,
}

impl Ledger {
    /// Register 开户(spec §3.3):min(父余额, declared);declared 0=不限。
    /// 幂等:已有户头不覆盖——重启恢复语义(DEEP resume 后 agentd adopt 再 Register,
    /// 盘上余额必须原样保留)。消耗只扣子账户,父账户不动。
    /// 父无户头按不限处理 + 警告(fail-open 裁定:父缺席是 gateway 账本丢失等
    /// 异常态,fail-closed 会把阻断连锁到全部子代;残户危害有限且 aid 单调)。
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
        match self.accounts.remove(&aid) {
            Some(_) => format!("unregister aid={aid}"),
            None => format!("unregister aid={aid} 无户头(忽略)"),
        }
    }

    /// None = 无户头(拒绝,EPERM 语义);Some(None) = 不限;Some(Some(b)) = 余额
    pub fn balance(&self, aid: Aid) -> Option<Option<i64>> {
        self.accounts.get(&aid).map(|a| a.remaining)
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
}

fn opt_min(parent: Option<i64>, declared: u64) -> Option<i64> {
    match (parent, declared) {
        (None, 0) => None,                     // 父不限 + 子不限 = 不限
        (None, d) => Some(d as i64),           // 父不限 → 子声明
        (Some(p), 0) => Some(p),               // 子不限 → 被父封顶
        (Some(p), d) => Some(p.min(d as i64)), // 双限取 min
    }
}

fn fmt_rem(r: Option<i64>) -> String {
    match r {
        None => "unlimited".into(),
        Some(v) => v.to_string(),
    }
}

/// 读账本:缺失/损坏 → 空账本 + 警告(诚实降级;Register 幂等重建由 agentd 侧补偿)
pub fn load(path: &Path) -> Ledger {
    match std::fs::read_to_string(path) {
        Ok(text) => match serde_json::from_str(&text) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("gateway: 账本损坏({e}),按空账本启动");
                Ledger::default()
            }
        },
        Err(_) => Ledger::default(),
    }
}

/// 原子写(tmp+rename;唯一 tmp 名,单线程下防御性保留 M3a 惯用法)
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
    std::fs::rename(&tmp, path)
}

/// 单连接处理(纯逻辑入口,SO_PEERCRED 的 pid 由 accept 循环传入)。
/// LlmCall 流程:① 身份(消息 aid 不可谎报,spec §3.4)→ ② 预算(无户头 EPERM、
/// 余额≤0 EAGAIN)→ ③ 上游调用 → ④ 扣账+落盘。Register/Unregister 是 agentd
/// 信任通道,不做 cred 校验。
///
/// M5:`handle_with_fallback` 是本体(remote/local 双上游注入,便于测试);
/// `handle` 是薄委托,local=upstream(不回落——cfg.local_url 为 None 时等价)。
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
    match req {
        GatewayRequest::Register { aid, parent, declared } => {
            eprintln!("{}", ledger.register(aid, parent, declared));
            if let Err(e) = store(ledger_path, ledger) {
                eprintln!("gateway: 账本落盘失败: {e}");
            }
            GatewayResponse::Ok
        }
        GatewayRequest::Unregister { aid } => {
            eprintln!("{}", ledger.unregister(aid));
            if let Err(e) = store(ledger_path, ledger) {
                eprintln!("gateway: 账本落盘失败: {e}");
            }
            GatewayResponse::Ok
        }
        GatewayRequest::LlmCall { aid, system, prompt, max_tokens } => {
            // ① 身份:对端 pid 经 procexport 反查 aid,与消息 aid 比对
            let verified = peer_pid
                .and_then(|p| crate::cred::aid_for_pid(proc_dir, p))
                .is_some_and(|a| a == aid);
            if !verified {
                return GatewayResponse::Err {
                    code: abi::EPERM,
                    message: format!("SO_PEERCRED 校验失败: aid={aid} 与对端进程不符"),
                };
            }
            // ② 预算:无户头 EPERM;余额≤0 EAGAIN(ABI 既有语义"配额拒绝")
            match ledger.balance(aid) {
                None => GatewayResponse::Err { code: abi::EPERM, message: format!("aid={aid} 无户头(记账缺席)") },
                Some(Some(b)) if b <= 0 => {
                    GatewayResponse::Err { code: abi::EAGAIN, message: "quota exceeded".into() }
                }
                _ => match upstream(cfg, &system, &prompt, max_tokens) {
                    Err(e) => {
                        // M5:远端失败 opt-in 回落 local(spec §3.2)——cfg.local_url
                        // 为 None 时不回落(诚实降级:失败就是失败);回落成功同样扣账
                        if let Some(_) = &cfg.local_url {
                            match local(cfg, &system, &prompt, max_tokens) {
                                Err(e2) => GatewayResponse::Err { code: 0, message: format!("upstream: {e} / local: {e2}") },
                                Ok((text, it, ot)) => {
                                    ledger.debit(aid, it + ot);
                                    if let Err(e) = store(ledger_path, ledger) {
                                        eprintln!("gateway: 账本落盘失败: {e}");
                                    }
                                    GatewayResponse::LlmResult { ok: true, text, input_tokens: it, output_tokens: ot }
                                }
                            }
                        } else {
                            GatewayResponse::Err { code: 0, message: format!("upstream: {e}") }
                        }
                    }
                    Ok((text, it, ot)) => {
                        ledger.debit(aid, it + ot);
                        if let Err(e) = store(ledger_path, ledger) {
                            eprintln!("gateway: 账本落盘失败: {e}");
                        }
                        GatewayResponse::LlmResult { ok: true, text, input_tokens: it, output_tokens: ot }
                    }
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Config;

    fn cfg() -> Config {
        Config { upstream_url: "http://x".into(), api_key: None, model: "m".into(), probe: false, local_url: None }
    }
    fn tmp_dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("gw-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn ledger_register_min_debit_and_persist() {
        let mut l = Ledger::default();
        // min 四象限(spec §3.3 继承):父不限/父有限/子不限/双限
        assert!(l.register(1, 0, 0).contains("unlimited"));   // 父不限+子不限
        assert!(l.register(2, 0, 130).contains("130"));       // 父不限 → 子声明
        assert!(l.register(3, 2, 0).contains("130"));         // 子不限 → 被父封顶
        assert!(l.register(4, 2, 50).contains("50"));         // 双限取 min(130,50)
        // 幂等:已有户头不覆盖(重启恢复语义)
        l.debit(2, 120);
        assert_eq!(l.balance(2), Some(Some(10)));
        assert!(l.register(2, 0, 999).contains("已有户头"));
        assert_eq!(l.balance(2), Some(Some(10)), "幂等必须保护余额");
        // 末笔透支为负(spec §3.3);拒绝判定在 handle(见下一测试)
        l.debit(2, 120);
        assert_eq!(l.balance(2), Some(Some(-110)));
        l.unregister(2);
        assert_eq!(l.balance(2), None);
        // persist round-trip + 损坏容忍
        let d = tmp_dir("ledger");
        let p = d.join("ledger.json");
        store(&p, &l).unwrap();
        let back = load(&p);
        assert_eq!(back.accounts.get(&1), Some(&Account { parent: 0, remaining: None }));
        std::fs::write(&p, "not-json").unwrap();
        assert_eq!(load(&p).accounts.len(), 0, "损坏按空账本");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn handle_rejects_depleted_and_spoofed_aid() {
        let d = tmp_dir("handle");
        let agents = d.join("agents");
        // procexport 形态 fixture:aid5↔pid4242,aid6↔pid4243
        // procexport 形态 fixture:<aid> 是文件不是目录(procexport::sync 同布局)
        std::fs::create_dir_all(&agents).unwrap();
        std::fs::write(agents.join("5"), "aid=5\nparent=0\nname=x\nstate=Running\npid=4242\n").unwrap();
        std::fs::write(agents.join("6"), "aid=6\nparent=0\nname=y\nstate=Running\npid=4243\n").unwrap();
        let led = d.join("ledger.json");
        // 余额耗尽:余额 -120 ≤0 → EAGAIN,且上游不被调用、不再扣账
        let mut l = Ledger::default();
        l.register(5, 0, 130);
        l.debit(5, 250);
        let noop = |_c: &Config, _s: &str, _p: &str, _m: u32| -> Result<(String, u64, u64), String> {
            Err("上游不应被调用".into())
        };
        let resp = handle(&mut l, &agents, Some(4242), &led, &cfg(), &noop,
            GatewayRequest::LlmCall { aid: 5, system: "s".into(), prompt: "p".into(), max_tokens: 8 });
        assert!(matches!(resp, GatewayResponse::Err { code, .. } if code == abi::EAGAIN));
        assert_eq!(l.balance(5), Some(Some(-120)));
        // 谎报:pid=4242 属 aid5,消息却称 aid7 → EPERM
        let resp = handle(&mut l, &agents, Some(4242), &led, &cfg(), &noop,
            GatewayRequest::LlmCall { aid: 7, system: "s".into(), prompt: "p".into(), max_tokens: 8 });
        assert!(matches!(resp, GatewayResponse::Err { code, .. } if code == abi::EPERM));
        // 正常路径:身份匹配+余额充足 → fake 上游成功 → 扣 120
        let mut l2 = Ledger::default();
        l2.register(6, 0, 130);
        let fake = |_c: &Config, _s: &str, _p: &str, _m: u32| -> Result<(String, u64, u64), String> {
            Ok(("ok".into(), 100, 20))
        };
        let resp = handle(&mut l2, &agents, Some(4243), &led, &cfg(), &fake,
            GatewayRequest::LlmCall { aid: 6, system: "s".into(), prompt: "p".into(), max_tokens: 8 });
        assert!(matches!(resp, GatewayResponse::LlmResult { ok: true, ref text, input_tokens: 100, output_tokens: 20 } if text == "ok"));
        assert_eq!(l2.balance(6), Some(Some(10)));
        assert!(std::fs::read_to_string(&led).unwrap().contains(r#""remaining":10"#), "成功后落盘");
        std::fs::remove_dir_all(&d).ok();
    }

    // M5:local 第三上游——远端 Err 时 opt-in 回落(spec M5 §3.2 硬分层)。
    // handle_with_fallback 双上游注入:remote/local 各一,断言"两上游独立"。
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
        // 未启用回落(local_url=None):remote 失败 → Err 原样向上(诚实降级,spec 裁定)
        let cfg_off = Config { local_url: None, ..cfg() };
        let resp = handle_with_fallback(&mut l, &agents, Some(4242), &led, &cfg_off, &fail, &ok,
            GatewayRequest::LlmCall { aid: 5, system: "s".into(), prompt: "p".into(), max_tokens: 8 });
        assert!(matches!(resp, GatewayResponse::Err { code: 0, .. }));
        assert_eq!(l.balance(5), Some(Some(130)), "未启用回落不扣账");
        // 启用回落(local_url=Some):remote 失败 → local 兜住 → LlmResult + 扣账 15
        let cfg_on = Config { local_url: Some("http://127.0.0.1:8901".into()), ..cfg() };
        let resp = handle_with_fallback(&mut l, &agents, Some(4242), &led, &cfg_on, &fail, &ok,
            GatewayRequest::LlmCall { aid: 5, system: "s".into(), prompt: "p".into(), max_tokens: 8 });
        assert!(matches!(resp, GatewayResponse::LlmResult { ok: true, ref text, input_tokens: 10, output_tokens: 5 } if text == "local-ok"));
        assert_eq!(l.balance(5), Some(Some(115)), "回落成功同样扣账");
        // 启用回落但 local 也失败:双错误拼合向上(不静默吞)
        let resp = handle_with_fallback(&mut l, &agents, Some(4242), &led, &cfg_on, &fail, &fail,
            GatewayRequest::LlmCall { aid: 5, system: "s".into(), prompt: "p".into(), max_tokens: 8 });
        assert!(matches!(resp, GatewayResponse::Err { code: 0, ref message } if message.contains("local")));
        std::fs::remove_dir_all(&d).ok();
    }
}
