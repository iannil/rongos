//! agsh —— agent shell:rongos 的第一个用户界面。

use abi::{AgentSpec, AgentInfo, ExitStatus, Quota};

/// -c/REPL 行执行流:Exit=用户要求退出;Failed=命令出错(-c 模式以此定退出码 1)
enum Flow {
    Continue,
    Exit,
    Failed,
}

pub fn run() {
    let args: Vec<String> = std::env::args().skip(1).collect();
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
        _ => Err(format!("未知命令: {cmd}(help 查看用法)")),
    }
}

fn print_help() {
    println!("agent spawn <bundle> [key=val ...] [-- <agent 参数...>]");
    println!("  支持的配额键:quota_cpu_ms quota_mem_bytes quota_wall_ms quota_tokens");
    println!("  spawn 父子键:parent=<aid> inherit=true|false");
    println!("agent kill <aid> [tree]      # tree=级联终止全部活体后代");
    println!("agent suspend <aid> [deep]   # deep=协作深挂起:checkpoint 落盘后终止进程,跨重启可 resume");
    println!("agent ls | info <aid> | resume <aid> | wait <aid> | self");
    println!("exit | help");
}

fn parse_aid(s: &str) -> Result<u32, String> {
    s.parse::<u32>().map_err(|_| format!("aid 非法: {s}"))
}

/// state 显示口径(spec §3.5):SUSPENDED 档带 deep 标记,其余沿用 Debug 拼写
fn state_label(s: &abi::AgentState) -> String {
    match s {
        abi::AgentState::Suspended { deep: true } => "SUSPENDED deep=1".into(),
        abi::AgentState::Suspended { deep: false } => "SUSPENDED".into(),
        other => format!("{other:?}"),
    }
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
        let o = parse_spawn_rest(&["quota_wall_ms=3000", "quota_cpu_ms=50", "--", "hello", "world"]).unwrap();
        assert_eq!((o.quota.cpu_ms, o.quota.mem_bytes, o.quota.wall_ms), (50, 0, 3000));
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
            quota: abi::Quota { cpu_ms: 1, mem_bytes: 2, wall_ms: 3, tokens: 130 }, pid: None, exit: None,
        };
        assert!(fmt_info(&info).contains("tokens=130"));
    }
}
