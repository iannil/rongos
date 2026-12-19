//! agsh —— agent shell:rongos 的第一个用户界面。

use abi::{AgentSpec, AgentInfo, ExitStatus, Quota};

// M5:NL 入口路由(spec M5 §3.3)。三档缺省 mock——测试确定性双轨;
// on 档 ureq 直连 llama-server(系统行为零记账);off 档显式关闭。
pub(crate) const NL_UNAVAILABLE: &str = "智能功能不可用,确定性命令仍可用";

/// 三档(缺省 mock);init 经 cmdline 解析注入环境变量 RONGOS_NL,agsh 读 env
pub(crate) const NL_ON: &str = "on";
pub(crate) const NL_MOCK: &str = "mock";
pub(crate) const NL_OFF: &str = "off";

// derive:测试用 assert_eq! 直接比 NlOutcome(brief 判据形态;声明段未给 derive,补齐)
#[derive(Debug, PartialEq)]
pub(crate) enum NlOutcome {
    /// 保留字(agent/exit/help 开头):零改动走原路径
    Bypass,
    /// mock/off 档的固定输出(命中映射表 = 真命令;未命中 = 降级提示)
    MockReply(String),
    /// on 档真实解析出的命令文本(单轮 system prompt;执行语义与手敲一致)
    Real(String),
}

fn nl_mode() -> &'static str {
    static MODE: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();
    MODE.get_or_init(|| {
        match std::env::var("RONGOS_NL").ok().as_deref() {
            Some(NL_ON) => NL_ON,
            Some(NL_OFF) => NL_OFF,
            _ => NL_MOCK, // 缺省 mock(未设/非法值一并归 mock——诚实缺省)
        }
    })
}

/// 固定映射表(mock 档;测试确定性双轨——样例覆盖"可执行且判据可断言"的命令面)
fn nl_mock_lookup(line: &str) -> Option<&'static str> {
    match line {
        "起一个计数器" | "跑一个计数器" | "启动计数器" => Some("agent spawn /agents/counter"),
        "列出所有 agent" | "看看有哪些 agent" | "列出 agent" => Some("agent ls"),
        "退出" => Some("exit"),
        _ => None,
    }
}

/// NL 路由(spec M5 §3.3 + M12 do 任务保留字):保留字 bypass;mock/off 固定表;on 真实直连
fn nl_route(line: &str, mode: &str) -> NlOutcome {
    let t = line.trim();
    if t.starts_with("agent") || t == "do" || t.starts_with("do ") || t == "exit" || t == "help" || t.is_empty() {
        return NlOutcome::Bypass;
    }
    match mode {
        NL_ON => match nl_local_infer(t) {
            Ok(cmd) => NlOutcome::Real(cmd),
            // 裸提示(与 mock 未命中同形;打印侧统一加 nl: 前缀)
            Err(_) => NlOutcome::MockReply(NL_UNAVAILABLE.to_string()),
        },
        // mock 档:命中映射表返回裸命令,未命中返回裸降级提示——
        // "nl: " 回显前缀由 run_line 统一加(单测 assert_eq! 直比裸值;brief 两段
        // 代码互斥:测试断言裸值与 route 臂带前缀不能同真,以测试为判据)
        NL_MOCK => match nl_mock_lookup(t) {
            Some(cmd) => NlOutcome::MockReply(cmd.to_string()),
            None => NlOutcome::MockReply(NL_UNAVAILABLE.to_string()),
        },
        // off 档(显式关闭):一律固定提示,零模型交互、零映射表查询(测试判据:
        // off 档"起一个计数器"也只给提示——显式关闭压倒一切固定输出)
        _ => NlOutcome::MockReply(NL_UNAVAILABLE.to_string()),
    }
}

/// on 档真实解析:ureq 直连 llama-server /v1/chat/completions(OpenAI 兼容)。
/// 依赖就绪文件协议——文件不存在时直接 Err(不发起 TCP)。线 2(L2-16):路径取环境变量
/// RONGOS_MODEL_SYSTEM_READY,缺省 /run/rongos/models/system.ready。
/// 单轮 system prompt 要求"只输出一条 agent 命令";模型输出非命令内容(为空或
/// 含换行截断后的空体)→ Err(调用方降级提示,不执行)。
/// [on 冒烟实测修正] Qwen3 是 thinking 模型:缺省 think 会把 64 token 吃在推理里
/// (content 为空/截断),必须显式关闭——两保险:请求体 chat_template_kwargs
/// enable_thinking=false + user 尾 /no_think 软开关;system prompt 收窄为闭集
/// (spawn 只认 /agents/counter|/agents/echo,翻译不了回 agent ls 诚实兜底)。
/// [on 冒烟实测] 请求体构造(独立纯函数供单测):no-think 双保险在此落位。
fn nl_request_body(line: &str) -> serde_json::Value {
    let system = "你是 rongos 操作系统的命令解析器。把用户的自然语言翻译成一条 agent 命令,\
从下列命令中选择最合适的一条原样输出。可用命令:\
agent spawn /agents/counter | agent spawn /agents/echo | agent ls。\
翻译不了就输出 agent ls。不要解释。";
    serde_json::json!({
        "model": "local",
        "messages": [
            { "role": "system", "content": system },
            { "role": "user", "content": format!("{line}\n/no_think") }
        ],
        "chat_template_kwargs": { "enable_thinking": false },
        "max_tokens": 64
    })
}

/// 线 2(L2-16):就绪文件路径来自环境变量 RONGOS_MODEL_SYSTEM_READY,缺省 /run/rongos/models/system.ready。
fn nl_ready_path_from(env: Option<&str>) -> String {
    match env {
        Some(p) if !p.is_empty() => p.to_string(),
        _ => "/run/rongos/models/system.ready".to_string(),
    }
}

fn nl_local_infer(line: &str) -> Result<String, String> {
    let ready = nl_ready_path_from(std::env::var("RONGOS_MODEL_SYSTEM_READY").ok().as_deref());
    if !std::path::Path::new(&ready).exists() {
        return Err("llama-server 未就绪".into());
    }
    let body = nl_request_body(line).to_string();
    let agent = ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            .timeout_per_call(Some(std::time::Duration::from_secs(60)))
            .build(),
    );
    // 环回明文(环回安全面=本机进程,spec M5 §3.3 已裁定;与 gateway mock 同型)
    let mut resp = agent
        .post("http://127.0.0.1:8901/v1/chat/completions")
        .header("content-type", "application/json")
        .send(&body)
        .map_err(|e| e.to_string())?;
    let text = resp.body_mut().read_to_string().map_err(|e| e.to_string())?;
    let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let cmd = v["choices"][0]["message"]["content"]
        .as_str()
        .unwrap_or("")
        .trim()
        .to_string();
    // 模型可能输出 markdown 代码块或解释——只接受以 agent/exit 开头的纯命令形态
    if cmd.starts_with("agent") || cmd == "exit" {
        Ok(cmd)
    } else {
        Err(format!("模型输出非命令: {cmd}"))
    }
}

/// -c/REPL 行执行流:Exit=用户要求退出;Failed=命令出错(-c 模式以此定退出码 1)
enum Flow {
    Continue,
    Exit,
    Failed,
}

pub fn run() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if matches!(args.first().map(|s| s.as_str()), Some("--version" | "-V")) {
        println!("agsh {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if args.first().map(|s| s == "-c").unwrap_or(false) {
        let script = args.get(1).cloned().unwrap_or_default();
        // 三态(M1 遗留修复):exit → 0;命令错误 → 1;成功 → 0
        if let Flow::Failed = run_line(&script, true) {
            std::process::exit(1);
        }
        return;
    }
    println!("rongos agsh —— 输入 help 查看命令");
    let mut line = String::new();
    loop {
        print!("rongos> ");
        use std::io::Write;
        std::io::stdout().flush().unwrap();
        line.clear();
        if std::io::stdin().read_line(&mut line).unwrap_or(0) == 0 {
            break; // EOF(Ctrl-D)
        }
        if let Flow::Exit = run_line(&line, false) {
            break;
        }
    }
}

/// 分号顺序执行;Exit 仅由 exit 命令触发
fn run_line(line: &str, abort_on_error: bool) -> Flow {
    // M5:NL 入口路由(spec M5 §3.3)——非保留字输入走 NL 分支,输出真实命令后
    // 同行执行;mock 档命中映射表的回显与执行同型(判据:nl: <cmd> 行 + 执行效果)。
    // "nl: " 前缀在打印侧统一加(Real 臂无前缀直接执行;MockReply 带前缀回显)
    if let NlOutcome::MockReply(msg) | NlOutcome::Real(msg) = nl_route(line, nl_mode()) {
        println!("nl: {msg}");
        let cmd = msg
            .strip_prefix("nl: ")
            .map(|s| s.to_string())
            .unwrap_or(msg.clone());
        if cmd == NL_UNAVAILABLE {
            return if abort_on_error { Flow::Failed } else { Flow::Continue }; // 降级提示,不执行
        }
        for c in cmd.split(';') {
            let c = c.trim();
            if c.is_empty() {
                continue;
            }
            match run_cmd(c) {
                Ok(false) => return Flow::Exit,
                Ok(true) => {}
                Err(e) => {
                    eprintln!("error: {e}");
                    if abort_on_error {
                        return Flow::Failed;
                    }
                }
            }
        }
        return Flow::Continue;
    }
    // M12(F1):`do ...` 后接自然语言任务描述(可能含分号 ;),整行直交 run_cmd,不按分号拆分为多条顶层命令
    let trimmed = line.trim();
    if trimmed == "do" || trimmed.starts_with("do ") {
        return match run_cmd(trimmed) {
            Ok(false) => Flow::Exit,
            Ok(true) => Flow::Continue,
            Err(e) => {
                eprintln!("error: {e}");
                if abort_on_error { Flow::Failed } else { Flow::Continue }
            }
        };
    }
    for cmd in line.split(';') {
        let cmd = cmd.trim();
        if cmd.is_empty() {
            continue;
        }
        match run_cmd(cmd) {
            Ok(false) => return Flow::Exit,
            Ok(true) => {}
            Err(e) => {
                eprintln!("error: {e}");
                if abort_on_error {
                    return Flow::Failed;
                }
            }
        }
    }
    Flow::Continue
}

fn run_cmd(cmd: &str) -> Result<bool, String> {
    let toks: Vec<&str> = cmd.split_whitespace().collect();
    match toks.as_slice() {
        ["help"] => {
            print_help();
            Ok(true)
        }
        ["exit"] => Ok(false),
        ["agent", "self"] => {
            println!("aid={}", librongos::self_aid().unwrap_or(0));
            Ok(true)
        }
        ["agent", "ls"] => {
            for i in librongos::list().map_err(fmt_err)? {
                println!("{}", fmt_info(&i));
            }
            Ok(true)
        }
        ["agent", "info", a] => {
            let aid = parse_aid(a)?;
            let i = librongos::info(aid).map_err(fmt_err)?;
            println!("{}", fmt_info(&i));
            Ok(true)
        }
        ["agent", "spawn", path, rest @ ..] => {
            let o = parse_spawn_rest(rest)?;
            let spec = AgentSpec {
                bundle_path: path.to_string(),
                parent: o.parent.unwrap_or(0),
                quota: o.quota,
                inherit: o.inherit,
                priority: 0,
                args: o.args,
                labels: std::collections::BTreeMap::new(),
                ro_mounts: vec![],
            };
            let aid = librongos::spawn(&spec).map_err(fmt_err)?;
            println!("spawned aid={aid}");
            Ok(true)
        }
        ["agent", "kill", a] => {
            let aid = parse_aid(a)?;
            librongos::kill(aid).map_err(fmt_err)?;
            println!("ok aid={aid}");
            Ok(true)
        }
        ["agent", "kill", a, "tree"] => {
            let aid = parse_aid(a)?;
            librongos::kill_tree(aid).map_err(fmt_err)?;
            println!("ok aid={aid} tree");
            Ok(true)
        }
        ["agent", "suspend", rest @ ..] => {
            let (aid, deep) = parse_suspend_args(rest)?;
            librongos::suspend(aid, deep).map_err(fmt_err)?;
            println!("ok aid={aid}{}", if deep { " deep" } else { "" });
            Ok(true)
        }
        ["agent", "resume", a] => {
            let aid = parse_aid(a)?;
            librongos::resume(aid).map_err(fmt_err)?;
            println!("ok aid={aid}");
            Ok(true)
        }
        ["agent", "wait", a] => {
            let aid = parse_aid(a)?;
            let st = librongos::wait(aid).map_err(fmt_err)?;
            println!("exit aid={aid} {}", fmt_exit(&st));
            Ok(true)
        }
        ["agent", "logs", a] => {
            let aid = parse_aid(a)?;
            let text = librongos::logs(aid, 100).map_err(fmt_err)?;
            print!("{text}");
            Ok(true)
        }
        ["agent", "logs", a, "-f" | "follow"] => {
            let aid = parse_aid(a)?;
            follow_existing_logs(aid)?;
            Ok(true)
        }
        ["agent", "logs", a, n] => {
            let aid = parse_aid(a)?;
            let lines: usize = n.parse().map_err(|_| format!("行数非法: {n}"))?;
            let text = librongos::logs(aid, lines).map_err(fmt_err)?;
            print!("{text}");
            Ok(true)
        }
        ["do", rest @ ..] => {
            let opts = parse_do_rest(rest)?;
            let bundle_path = opts.bundle.unwrap_or_else(default_worker_bundle);
            let mut worker_args = Vec::new();
            if let Some(ws) = opts.workspace {
                worker_args.push("--workspace".into());
                worker_args.push(ws);
            }
            if let Some(ms) = opts.max_steps {
                worker_args.push("--max-steps".into());
                worker_args.push(ms.to_string());
            }
            if let Some(m) = opts.model {
                worker_args.push("--model".into());
                worker_args.push(m);
            }
            if opts.allow_exec {
                worker_args.push("--allow-exec".into());
            }
            worker_args.push("--".into());
            worker_args.extend(opts.task_words);
            let mut quota = Quota::unspecified();
            quota.tokens = opts.tokens;
            quota.wall_ms = opts.wall_ms;
            let spec = AgentSpec {
                bundle_path,
                parent: 0,
                quota,
                inherit: false,
                priority: 0,
                args: worker_args,
                labels: std::collections::BTreeMap::new(),
                ro_mounts: vec![],
            };
            let aid = librongos::spawn(&spec).map_err(fmt_err)?;
            println!("task aid={aid}");
            // M12(F2):并行 wait + 实时增量跟随日志,流式推理与工具调用进度立即可见
            let st = wait_and_follow_logs(aid)?;
            println!("exit aid={aid} {}", fmt_exit(&st));
            if st.code == Some(0) {
                Ok(true)
            } else {
                Err(format!("task aid={aid} 失败: {}", fmt_exit(&st)))
            }
        }
        _ => Err(format!("未知命令: {cmd}(help 查看用法)")),
    }
}

fn flush_log_delta(text: &str, printed_len: &mut usize) {
    use std::io::Write;
    if text.len() > *printed_len && text.is_char_boundary(*printed_len) {
        print!("{}", &text[*printed_len..]);
        let _ = std::io::stdout().flush();
        *printed_len = text.len();
    }
}

/// M12(F2):后台 wait(aid) 的同时每 150ms 增量打印最新日志,退出后补打尾块
fn wait_and_follow_logs(aid: u32) -> Result<ExitStatus, String> {
    use std::sync::mpsc;
    use std::time::Duration;

    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(librongos::wait(aid));
    });

    let mut printed_len = 0usize;
    let mut logs_enabled = true;
    let st = loop {
        match rx.try_recv() {
            Ok(res) => break res.map_err(fmt_err)?,
            Err(mpsc::TryRecvError::Disconnected) => return Err("wait 线程异常中断".into()),
            Err(mpsc::TryRecvError::Empty) => {
                if logs_enabled {
                    match librongos::logs(aid, 10_000) {
                        Ok(text) => flush_log_delta(&text, &mut printed_len),
                        Err(librongos::AbiError::Invalid) => {
                            // 未启用 RONGOS_AGENT_LOG_DIR(如 QEMU 控制台直出)→ 停止轮询直接阻塞等待
                            logs_enabled = false;
                        }
                        Err(_) => {}
                    }
                }
                if !logs_enabled {
                    break rx.recv().map_err(|_| "wait 线程异常中断".to_string())?.map_err(fmt_err)?;
                }
                std::thread::sleep(Duration::from_millis(150));
            }
        }
    };
    if logs_enabled {
        if let Ok(text) = librongos::logs(aid, 10_000) {
            flush_log_delta(&text, &mut printed_len);
        }
    }
    Ok(st)
}

/// M12(F2):`agent logs <aid> -f` 实时跟随已有 agent 日志直至非 Running 状态
fn follow_existing_logs(aid: u32) -> Result<(), String> {
    use std::time::Duration;

    let mut printed_len = 0usize;
    loop {
        match librongos::logs(aid, 10_000) {
            Ok(text) => flush_log_delta(&text, &mut printed_len),
            Err(e) => {
                if printed_len == 0 {
                    return Err(fmt_err(e));
                }
                break;
            }
        }
        match librongos::info(aid) {
            Ok(i) if matches!(i.state, abi::AgentState::Running | abi::AgentState::New) => {
                std::thread::sleep(Duration::from_millis(150));
            }
            _ => {
                if let Ok(text) = librongos::logs(aid, 10_000) {
                    flush_log_delta(&text, &mut printed_len);
                }
                break;
            }
        }
    }
    Ok(())
}

fn default_worker_bundle() -> String {
    if let Ok(p) = std::env::var("RONGOS_WORKER_BUNDLE") {
        if !p.is_empty() {
            return p;
        }
    }
    if std::path::Path::new("/opt/rongos/agents/worker/manifest.toml").exists() {
        "/opt/rongos/agents/worker".into()
    } else {
        "/agents/worker".into()
    }
}

#[derive(Debug, PartialEq)]
pub(crate) struct DoOpts {
    pub bundle: Option<String>,
    pub workspace: Option<String>,
    pub tokens: u64,
    pub wall_ms: u64,
    pub max_steps: Option<usize>,
    pub model: Option<String>,
    pub allow_exec: bool,
    pub task_words: Vec<String>,
}

/// 解析 `do [key=val ...] [--] <任务描述...>`(遇到首个非选项词自动进入任务正文)
fn parse_do_rest(rest: &[&str]) -> Result<DoOpts, String> {
    let mut bundle = None;
    let mut workspace = None;
    let mut tokens = 0u64;
    let mut wall_ms = 0u64;
    let mut max_steps = None;
    let mut model = None;
    let mut allow_exec = false;
    let mut task_words = Vec::new();
    let mut in_task = false;
    for t in rest {
        if in_task {
            task_words.push((*t).to_string());
            continue;
        }
        if *t == "--" {
            in_task = true;
            continue;
        }
        if let Some((k, v)) = t.split_once('=') {
            match k {
                "bundle" => { bundle = Some(v.to_string()); continue; }
                "workspace" => { workspace = Some(v.to_string()); continue; }
                "tokens" | "quota_tokens" => {
                    tokens = v.parse().map_err(|_| format!("tokens 非法: {v}"))?;
                    continue;
                }
                "wall_ms" | "quota_wall_ms" => {
                    wall_ms = v.parse().map_err(|_| format!("wall_ms 非法: {v}"))?;
                    continue;
                }
                "max_steps" => {
                    max_steps = Some(v.parse().map_err(|_| format!("max_steps 非法: {v}"))?);
                    continue;
                }
                "model" => { model = Some(v.to_string()); continue; }
                "allow_exec" => {
                    allow_exec = v.parse().map_err(|_| format!("allow_exec 非法(true|false): {v}"))?;
                    continue;
                }
                _ => {}
            }
        }
        in_task = true;
        task_words.push((*t).to_string());
    }
    if task_words.is_empty() {
        return Err("用法: do [workspace=<dir>] [tokens=<N>] [wall_ms=<N>] [max_steps=<N>] [model=<m>] [allow_exec=true] <任务描述>".into());
    }
    Ok(DoOpts { bundle, workspace, tokens, wall_ms, max_steps, model, allow_exec, task_words })
}

fn print_help() {
    println!("do [workspace=<dir>] [tokens=<N>] [wall_ms=<N>] [max_steps=<N>] [model=<m>] [allow_exec=true] <任务描述>");
    println!("  以 OS-as-Agent 任务模式启动内置 worker 执行受控多步工具任务");
    println!("agent spawn <bundle> [key=val ...] [-- <agent 参数...>]");
    println!("  支持的配额键:quota_cpu_ms quota_mem_bytes quota_wall_ms quota_tokens quota_pids_max quota_disk_bytes");
    println!("  spawn 父子键:parent=<aid> inherit=true|false");
    println!("agent kill <aid> [tree]      # tree=级联终止全部活体后代");
    println!("agent suspend <aid> [deep]   # deep=协作深挂起:checkpoint 落盘后终止进程,跨重启可 resume(未协作 agent 会被请求本身终止——SIGUSR1 默认处置)");
    println!("agent ls | info <aid> | logs <aid> [lines|-f] | resume <aid> | wait <aid> | self");
    println!("exit | help");
}

fn parse_aid(s: &str) -> Result<u32, String> {
    s.parse::<u32>().map_err(|_| format!("aid 非法: {s}"))
}

/// state 显示口径(spec §3.5):经 abi Display 单一事实源(M3b polish 收口)
fn state_label(s: &abi::AgentState) -> String {
    s.to_string()
}

/// suspend 参数:(aid, deep);"deep" 是唯一开关,多余 token 拒绝
fn parse_suspend_args(rest: &[&str]) -> Result<(u32, bool), String> {
    match rest {
        [a] => Ok((parse_aid(a)?, false)),
        [a, "deep"] => Ok((parse_aid(a)?, true)),
        _ => Err("用法: agent suspend <aid> [deep]".into()),
    }
}

pub(crate) struct SpawnOpts {
    pub quota: Quota,
    pub parent: Option<u32>,
    pub inherit: bool,
    pub args: Vec<String>,
}

/// 解析 spawn 剩余 token:key=value 配额与父子键(写入未指定哨兵),`--` 之后是 agent 参数
fn parse_spawn_rest(rest: &[&str]) -> Result<SpawnOpts, String> {
    let mut quota = Quota::unspecified();
    let mut parent = None;
    let mut inherit = false;
    let mut args = Vec::new();
    let mut in_args = false;
    for t in rest {
        if *t == "--" {
            in_args = true;
            continue;
        }
        if in_args {
            args.push(t.to_string());
            continue;
        }
        let (k, v) = t
            .split_once('=')
            .ok_or_else(|| format!("非法参数: {t}(配额/父子应为 key=value,agent 参数用 -- 分隔)"))?;
        match k {
            "quota_cpu_ms" => quota.cpu_ms = v.parse().map_err(|_| format!("quota_cpu_ms 非法: {v}"))?,
            "quota_mem_bytes" => quota.mem_bytes = v.parse().map_err(|_| format!("quota_mem_bytes 非法: {v}"))?,
            "quota_wall_ms" => quota.wall_ms = v.parse().map_err(|_| format!("quota_wall_ms 非法: {v}"))?,
            "quota_tokens" => quota.tokens = v.parse().map_err(|_| format!("quota_tokens 非法: {v}"))?,
            "quota_pids_max" => quota.pids_max = v.parse().map_err(|_| format!("quota_pids_max 非法: {v}"))?,
            "quota_disk_bytes" => quota.disk_bytes = v.parse().map_err(|_| format!("quota_disk_bytes 非法: {v}"))?,
            "parent" => parent = Some(v.parse().map_err(|_| format!("parent 非法: {v}"))?),
            "inherit" => inherit = v.parse().map_err(|_| format!("inherit 非法(应为 true|false): {v}"))?,
            _ => return Err(format!("未知配额键: {k}")),
        }
    }
    Ok(SpawnOpts { quota, parent, inherit, args })
}

fn fmt_err(e: librongos::AbiError) -> String {
    format!("{e:?}")
}

fn fmt_exit(e: &ExitStatus) -> String {
    format!(
        "code={} signal={} reason={:?}",
        e.code.map(|c| c.to_string()).unwrap_or_else(|| "none".into()),
        e.signal.map(|s| s.to_string()).unwrap_or_else(|| "none".into()),
        e.reason
    )
}

fn fmt_info(i: &AgentInfo) -> String {
    let pid = i.pid.map(|p| p.to_string()).unwrap_or_else(|| "none".into());
    let exit = i.exit.map(|e| fmt_exit(&e)).unwrap_or_else(|| "none".into());
    format!(
        "aid={} parent={} name={} state={} pid={} quota=(cpu_ms={},mem_bytes={},wall_ms={},tokens={}) exit={}",
        i.aid, i.parent, i.name, state_label(&i.state), pid, i.quota.cpu_ms, i.quota.mem_bytes, i.quota.wall_ms, i.quota.tokens, exit
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_quota_overrides_and_args() {
        let o = parse_spawn_rest(&["quota_wall_ms=3000", "quota_cpu_ms=50", "quota_pids_max=32", "quota_disk_bytes=4096", "--", "hello", "world"]).unwrap();
        assert_eq!((o.quota.cpu_ms, o.quota.mem_bytes, o.quota.wall_ms, o.quota.pids_max, o.quota.disk_bytes), (50, 0, 3000, 32, 4096));
        assert_eq!(o.args, vec!["hello".to_string(), "world".to_string()]);
    }

    #[test]
    fn parse_quota_no_args() {
        let o = parse_spawn_rest(&[]).unwrap();
        assert_eq!(o.quota, abi::Quota::unspecified());
        assert_eq!(o.parent, None);
        assert!(!o.inherit);
        assert!(o.args.is_empty());
    }

    #[test]
    fn parse_quota_unknown_key_rejected() {
        assert!(parse_spawn_rest(&["bogus=1"]).is_err());
    }

    #[test]
    fn parse_aid() {
        // 注:测试函数与被测函数同名,模块内定义遮蔽 glob 导入,须显式 super:: 限定
        assert_eq!(super::parse_aid("12").unwrap(), 12);
        assert!(super::parse_aid("x").is_err());
    }

    #[test]
    fn parse_parent_and_inherit_keys() {
        let o = parse_spawn_rest(&["parent=7", "inherit=true", "--", "x"]).unwrap();
        assert_eq!(o.parent, Some(7));
        assert!(o.inherit);
        assert_eq!(o.args, vec!["x".to_string()]);
        let o = parse_spawn_rest(&["inherit=false"]).unwrap();
        assert_eq!(o.parent, None);
        assert!(!o.inherit);
        assert!(parse_spawn_rest(&["parent=x"]).is_err());
        assert!(parse_spawn_rest(&["inherit=maybe"]).is_err());
    }

    #[test]
    fn flow_tri_state_for_c_mode() {
        assert!(matches!(run_line("exit", true), Flow::Exit));
        assert!(matches!(run_line(" bogus ", true), Flow::Failed));
        assert!(matches!(run_line("agent self", true), Flow::Continue));
    }

    #[test]
    fn suspend_args_parse_deep_flag() {
        assert_eq!(super::parse_suspend_args(&["1"]).unwrap(), (1, false));
        assert_eq!(super::parse_suspend_args(&["12", "deep"]).unwrap(), (12, true));
        assert!(super::parse_suspend_args(&["x"]).is_err());
        assert!(super::parse_suspend_args(&["1", "deep", "extra"]).is_err());
        assert!(super::parse_suspend_args(&[]).is_err());
    }

    #[test]
    fn state_label_suspended_deep_marker() {
        // 显示口径 spec §3.5:SUSPENDED deep=1 / SUSPENDED;其余状态沿用 Debug 拼写
        assert_eq!(state_label(&abi::AgentState::Suspended { deep: true }), "SUSPENDED deep=1");
        assert_eq!(state_label(&abi::AgentState::Suspended { deep: false }), "SUSPENDED");
        assert_eq!(state_label(&abi::AgentState::Running), "Running");
        assert_eq!(state_label(&abi::AgentState::Zombie), "Zombie");
    }

    #[test]
    fn parse_spawn_rest_quota_tokens_key() {
        let opts = parse_spawn_rest(&["quota_tokens=130", "--", "hi"]).unwrap();
        assert_eq!(opts.quota.tokens, 130);
    }

    #[test]
    fn fmt_info_includes_tokens_in_quota_tuple() {
        let info = abi::AgentInfo {
            aid: 1, parent: 0, name: "x".into(), state: abi::AgentState::Running,
            quota: abi::Quota { cpu_ms: 1, mem_bytes: 2, wall_ms: 3, tokens: 130, ..abi::Quota::unspecified() }, pid: None, exit: None,
            labels: std::collections::BTreeMap::new(),
        };
        assert!(fmt_info(&info).contains("tokens=130"));
    }

    // M5:NL 入口三档路由。mock 档是缺省——测试确定性双轨(spec M5 §3.6)。
    // nl_route 纯函数测路由,不触网(ureq 调用在 Real 臂,单独集成)。
    #[test]
    fn nl_route_bypasses_agent_exit_help() {
        assert!(matches!(nl_route("agent spawn /agents/echo", NL_MOCK), NlOutcome::Bypass));
        assert!(matches!(nl_route("exit", NL_MOCK), NlOutcome::Bypass));
        assert!(matches!(nl_route("help", NL_MOCK), NlOutcome::Bypass));
        assert!(matches!(nl_route("  agent ls  ", NL_ON), NlOutcome::Bypass));
    }

    #[test]
    fn nl_route_mock_hits_fixed_table() {
        // 固定映射表:NL → agent 命令(可执行、受 agentd 全部机制约束)
        assert_eq!(
            nl_route("起一个计数器", NL_MOCK),
            NlOutcome::MockReply("agent spawn /agents/counter".into())
        );
        assert_eq!(
            nl_route("列出所有 agent", NL_MOCK),
            NlOutcome::MockReply("agent ls".into())
        );
    }

    #[test]
    fn nl_route_mock_miss_falls_to_hint() {
        // 未命中映射表:mock 档诚实输出固定提示(不是假推理),系统其余照常
        assert_eq!(
            nl_route("帮我写一首诗", NL_MOCK),
            NlOutcome::MockReply(NL_UNAVAILABLE.into())
        );
    }

    #[test]
    fn nl_route_off_is_deterministic_hint() {
        // off 档(显式关闭):任何非保留字输入都输出固定提示,零模型交互
        assert_eq!(
            nl_route("起一个计数器", NL_OFF),
            NlOutcome::MockReply(NL_UNAVAILABLE.into())
        );
    }

    // [on 冒烟实测] Qwen3 thinking 防回归:请求体必须带 no-think 双保险
    // (chat_template_kwargs enable_thinking=false + user 尾 /no_think)——
    // 缺任一即 content 被推理吃空/截断,on 档假降级(2026-11-21 冒烟失败根因)。
    // 纯函数抽面:请求体构造独立成 fn,断言 JSON 两个键在位。
    #[test]
    fn nl_request_body_carries_no_think_guards() {
        let body = nl_request_body("起一个计数器");
        assert_eq!(
            body["chat_template_kwargs"]["enable_thinking"],
            serde_json::json!(false)
        );
        let user = body["messages"][1]["content"].as_str().unwrap();
        assert!(user.starts_with("起一个计数器"));
        assert!(user.ends_with("/no_think"));
        // system prompt 闭集兜底(模型翻译不了回 agent ls,不产生自由发挥)
        assert!(body["messages"][0]["content"]
            .as_str()
            .unwrap()
            .contains("翻译不了就输出 agent ls"));
    }

    #[test]
    fn parse_do_rest_and_bypass_nl() {
        assert!(matches!(nl_route("do summarize notes.md", NL_MOCK), NlOutcome::Bypass));
        let opts = parse_do_rest(&[
            "workspace=/tmp/w", "tokens=5000", "wall_ms=30000", "max_steps=6",
            "model=deepseek-chat", "allow_exec=true", "inspect", "logs",
        ])
        .unwrap();
        assert_eq!(opts.workspace.as_deref(), Some("/tmp/w"));
        assert_eq!((opts.tokens, opts.wall_ms, opts.max_steps), (5000, 30000, Some(6)));
        assert_eq!(opts.model.as_deref(), Some("deepseek-chat"));
        assert!(opts.allow_exec);
        assert_eq!(opts.task_words, vec!["inspect", "logs"]);
        assert!(parse_do_rest(&["tokens=100"]).is_err(), "缺少任务正文必须报错");

        // F1 回归:do 任务描述内含分号 ; 时不得拆成第二条顶层命令
        let opts_semi = parse_do_rest(&["run", "a;", "then", "b"]).unwrap();
        assert_eq!(opts_semi.task_words, vec!["run", "a;", "then", "b"]);
        // 无可用 agentd 时 run_line("do a; bogus_cmd", true) 应作为整条 do 失败(不会报未知命令 bogus_cmd)
        assert!(matches!(run_line("do tokens=100", true), Flow::Failed));
    }

    // 线 2(L2-16):就绪路径取环境变量;未设与空串都回缺省。
    #[test]
    fn nl_ready_path_prefers_the_env_value() {
        assert_eq!(nl_ready_path_from(None), "/run/rongos/models/system.ready");
        assert_eq!(nl_ready_path_from(Some("")), "/run/rongos/models/system.ready");
        assert_eq!(nl_ready_path_from(Some("/tmp/x/system.ready")), "/tmp/x/system.ready");
    }
}
