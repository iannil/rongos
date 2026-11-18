//! agsh —— agent shell:rongos 的第一个用户界面。

use abi::{AgentSpec, AgentInfo, ExitStatus, Quota};

pub fn run() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(|s| s == "-c").unwrap_or(false) {
        let script = args.get(1).cloned().unwrap_or_default();
        if !run_line(&script, true) {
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
        if !run_line(&line, false) {
            break;
        }
    }
}

/// 分号顺序执行;返回 false 表示应退出 shell(exit 命令或 -c 模式遇错)
fn run_line(line: &str, abort_on_error: bool) -> bool {
    for cmd in line.split(';') {
        let cmd = cmd.trim();
        if cmd.is_empty() {
            continue;
        }
        match run_cmd(cmd) {
            Ok(false) => return false,
            Ok(true) => {}
            Err(e) => {
                eprintln!("error: {e}");
                if abort_on_error {
                    return false;
                }
            }
        }
    }
    true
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
            let (quota, args) = parse_spawn_rest(rest)?;
            let spec = AgentSpec {
                bundle_path: path.to_string(),
                parent: 0,
                quota,
                inherit: false,
                priority: 0,
                args,
            };
            let aid = librongos::spawn(&spec).map_err(fmt_err)?;
            println!("spawned aid={aid}");
            Ok(true)
        }
        ["agent", op @ ("suspend" | "resume" | "kill"), a] => {
            let aid = parse_aid(a)?;
            let r = match *op {
                "suspend" => librongos::suspend(aid),
                "resume" => librongos::resume(aid),
                _ => librongos::kill(aid),
            };
            r.map_err(fmt_err)?;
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
    println!("  支持的配额键:quota_cpu_ms quota_mem_bytes quota_wall_ms");
    println!("agent ls | info <aid> | suspend <aid> | resume <aid> | kill <aid> | wait <aid> | self");
    println!("exit | help");
}

fn parse_aid(s: &str) -> Result<u32, String> {
    s.parse::<u32>().map_err(|_| format!("aid 非法: {s}"))
}

/// 解析 spawn 的剩余 token:key=value 配额(写入 unspecified 哨兵),`--` 之后是 agent 参数
fn parse_spawn_rest(rest: &[&str]) -> Result<(Quota, Vec<String>), String> {
    let mut quota = Quota::unspecified();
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
            .ok_or_else(|| format!("非法参数: {t}(配额应为 key=value,agent 参数用 -- 分隔)"))?;
        match k {
            "quota_cpu_ms" => quota.cpu_ms = v.parse().map_err(|_| format!("quota_cpu_ms 非法: {v}"))?,
            "quota_mem_bytes" => quota.mem_bytes = v.parse().map_err(|_| format!("quota_mem_bytes 非法: {v}"))?,
            "quota_wall_ms" => quota.wall_ms = v.parse().map_err(|_| format!("quota_wall_ms 非法: {v}"))?,
            _ => return Err(format!("未知配额键: {k}")),
        }
    }
    Ok((quota, args))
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
        "aid={} parent={} name={} state={:?} pid={} quota=(cpu_ms={},mem_bytes={},wall_ms={}) exit={}",
        i.aid, i.parent, i.name, i.state, pid, i.quota.cpu_ms, i.quota.mem_bytes, i.quota.wall_ms, exit
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_quota_overrides_and_args() {
        let (q, args) = parse_spawn_rest(&["quota_wall_ms=3000", "quota_cpu_ms=50", "--", "hello", "world"]).unwrap();
        assert_eq!((q.cpu_ms, q.mem_bytes, q.wall_ms), (50, 0, 3000));
        assert_eq!(args, vec!["hello".to_string(), "world".to_string()]);
    }

    #[test]
    fn parse_quota_no_args() {
        let (q, args) = parse_spawn_rest(&[]).unwrap();
        assert_eq!(q, abi::Quota::unspecified());
        assert!(args.is_empty());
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
}
