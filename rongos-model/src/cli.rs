//! rongos-model 的命令行:全局选项、子命令分派、只读命令(list / status)。

use crate::gatewayenv::{self, EnvFile};
use crate::hardware;
use crate::manifest::Manifest;
use crate::paths::{Paths, SYSTEM_PORT, TASK_PORT};
use crate::store;
use std::io::Write;
use std::path::{Path, PathBuf};

pub const USAGE: &str = "\
用法: rongos-model [--root <目录>] [--gateway-env <文件>] [--no-signal] <命令>

  list                              列出清单里的档位与本机状态
  status                            打印槽位、路由、上游与资源五行情形
  install <id> [--from-file <路径>] [--force] [--mirror <url>] [--no-activate]
                                    下载(或拷入)并校验落盘,任务档随后激活
  use <id>|--none [--force]         切换任务槽的模型
  route <remote-first|remote-only|local-first|local-only>
  upstream show | set --provider <openai|anthropic> --url <url> --model <名> [--key-file <路径>] | clear
  serve                             守护系统槽与任务槽(由 init 或 systemd 拉起)

退出码: 0 成功;1 运行期失败;2 用法错误;3 硬件门槛;4 SHA-256 不符;5 配置已写但网关没在运行
";

#[derive(Debug, PartialEq, Eq)]
pub enum CliError {
    /// 退出码 2
    Usage(String),
    /// 退出码 1
    Runtime(String),
    /// 退出码 3
    Threshold(String),
    /// 退出码 4
    Sha(String),
    /// 退出码 5
    NoGateway(String),
}

impl CliError {
    pub fn exit_code(&self) -> i32 {
        match self {
            CliError::Usage(_) => 2,
            CliError::Runtime(_) => 1,
            CliError::Threshold(_) => 3,
            CliError::Sha(_) => 4,
            CliError::NoGateway(_) => 5,
        }
    }
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CliError::Usage(m) => write!(f, "用法错误: {m}"),
            CliError::Runtime(m) => write!(f, "{m}"),
            CliError::Threshold(m) => write!(f, "硬件门槛: {m}"),
            CliError::Sha(m) => write!(f, "{m}"),
            CliError::NoGateway(m) => write!(f, "配置已写入,但网关没在运行: {m}"),
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Globals {
    pub root: Option<PathBuf>,
    pub gateway_env: Option<PathBuf>,
    pub no_signal: bool,
}

/// 全局选项可以出现在任何位置;其余参数原样留下。
pub fn parse_globals(args: &[String]) -> Result<(Globals, Vec<String>), CliError> {
    let mut g = Globals::default();
    let mut rest = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--root" | "--gateway-env" => {
                let v = args.get(i + 1).ok_or_else(|| CliError::Usage(format!("{} 后面缺路径", args[i])))?;
                let v = PathBuf::from(v);
                if args[i] == "--root" {
                    g.root = Some(v);
                } else {
                    g.gateway_env = Some(v);
                }
                i += 2;
            }
            "--no-signal" => {
                g.no_signal = true;
                i += 1;
            }
            other => {
                rest.push(other.to_string());
                i += 1;
            }
        }
    }
    Ok((g, rest))
}

/// 生产入口:路径取自环境变量,再套上全局选项。
pub fn run(args: &[String]) -> Result<(), CliError> {
    let (g, rest) = parse_globals(args)?;
    let mut paths = Paths::from_env();
    if let Some(root) = g.root {
        let explicit_bin = std::env::var("RONGOS_LLAMA_BIN").ok().filter(|s| !s.is_empty()).is_some();
        if explicit_bin {
            paths.root = root;
        } else {
            paths = paths.with_root(root);
        }
    }
    if let Some(env) = g.gateway_env {
        paths = paths.with_gateway_env(env);
    }
    let mut out = std::io::stdout().lock();
    run_with(paths, &rest, g.no_signal, &mut out)
}

/// 可测入口:路径、是否发信号、输出去向都由调用方给。
pub fn run_with(paths: Paths, args: &[String], no_signal: bool, out: &mut dyn Write) -> Result<(), CliError> {
    let manifest = Manifest::load().map_err(CliError::Runtime)?;
    let mut ctx = Ctx { paths, manifest, no_signal, out };
    match args.first().map(|s| s.as_str()) {
        Some("list") => {
            expect_no_extra(&args[1..])?;
            ctx.list()
        }
        Some("status") => {
            expect_no_extra(&args[1..])?;
            ctx.status()
        }
        Some(other) => Err(CliError::Usage(format!("未知命令: {other}"))),
        None => Err(CliError::Usage("缺少命令".into())),
    }
}

fn expect_no_extra(args: &[String]) -> Result<(), CliError> {
    match args.first() {
        Some(a) => Err(CliError::Usage(format!("多余的参数: {a}"))),
        None => Ok(()),
    }
}

fn say(out: &mut dyn Write, line: &str) {
    let _ = writeln!(out, "{line}");
}

fn yn(b: bool) -> &'static str {
    if b {
        "yes"
    } else {
        "no"
    }
}

fn key_present(path: &Path) -> bool {
    std::fs::read_to_string(path).map(|s| !s.trim().is_empty()).unwrap_or(false)
}

struct Ctx<'a> {
    paths: Paths,
    manifest: Manifest,
    /// 写命令(install / use / route)才读它;只读命令不碰。
    #[allow(dead_code)]
    no_signal: bool,
    out: &'a mut dyn Write,
}

impl Ctx<'_> {
    fn list(&mut self) -> Result<(), CliError> {
        let mem = hardware::mem_total_mib();
        let disk = hardware::disk_free_mib(&self.paths.root);
        let active = store::active_task(&self.paths);
        let system_ready = self.paths.system_ready().exists();
        for m in &self.manifest.model {
            let installed = store::installed(&self.paths, m);
            let is_active = if m.slot == "system" {
                system_ready
            } else {
                active.as_deref() == Some(m.id.as_str())
            };
            let line = format!(
                "rongos-model: {} slot={} installed={} active={} ram={} disk={}",
                m.id,
                m.slot,
                yn(installed),
                yn(is_active),
                hardware::need_field(m.min_ram_gib, mem),
                hardware::need_field(m.min_disk_gib, disk),
            );
            say(&mut *self.out, &line);
        }
        Ok(())
    }

    fn status(&mut self) -> Result<(), CliError> {
        let p = self.paths.clone();
        let system = if p.system_ready().exists() {
            "ready"
        } else if p.model_file("system", "small").exists() {
            "down"
        } else {
            "absent"
        };
        say(&mut *self.out, &format!("rongos-model: system slot={system} port={SYSTEM_PORT}"));

        let active = store::active_task(&p);
        let task = match &active {
            None => "absent",
            Some(id) => {
                let ready = std::fs::read_to_string(p.task_ready()).map(|s| s.trim().to_string()).unwrap_or_default();
                if ready == *id {
                    "ready"
                } else if p.task_pid().exists() {
                    "loading"
                } else {
                    "down"
                }
            }
        };
        say(
            &mut *self.out,
            &format!("rongos-model: task slot={task} port={TASK_PORT} model={}", active.as_deref().unwrap_or("none")),
        );

        let env = EnvFile::load(&p.gateway_env)
            .map_err(|e| CliError::Runtime(format!("读 {} 失败: {e}", p.gateway_env.display())))?;
        let local = env.get(gatewayenv::K_LOCAL_UPSTREAM);
        let route = match env.get(gatewayenv::K_ROUTE) {
            Some(r) => r,
            None if local.is_some() => "remote-first".to_string(),
            None => "remote-only".to_string(),
        };
        let fallback = if route == "remote-first" && local.is_some() { "local" } else { "none" };
        say(&mut *self.out, &format!("rongos-model: route={route} fallback={fallback}"));

        let upstream = env.get(gatewayenv::K_UPSTREAM).unwrap_or_else(|| "none".into());
        let provider = env.get(gatewayenv::K_PROVIDER).unwrap_or_else(|| "none".into());
        let key = match env.get(gatewayenv::K_KEY_FILE) {
            Some(f) if key_present(Path::new(&f)) => "present",
            _ => "missing",
        };
        say(&mut *self.out, &format!("rongos-model: upstream={upstream} provider={provider} key={key}"));

        say(
            &mut *self.out,
            &format!(
                "rongos-model: ram={}MiB disk_free={}MiB",
                hardware::mem_total_mib(),
                hardware::disk_free_mib(&p.root)
            ),
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rongos-model-cli-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn paths(root: &Path) -> Paths {
        Paths::new(
            root.join("models"),
            root.join("run"),
            root.join("log"),
            root.join("gateway.env"),
            root.join("gateway.pid"),
            root.join("models/bin/llama-server"),
        )
    }

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn globals_are_stripped_from_anywhere() {
        let (g, rest) = parse_globals(&args(&["--root", "/r", "list"])).unwrap();
        assert_eq!(g.root, Some(PathBuf::from("/r")));
        assert!(!g.no_signal);
        assert_eq!(rest, ["list"]);
        let (g, rest) = parse_globals(&args(&["route", "local-only", "--no-signal", "--gateway-env", "/g"])).unwrap();
        assert_eq!(g.gateway_env, Some(PathBuf::from("/g")));
        assert!(g.no_signal);
        assert_eq!(rest, ["route", "local-only"]);
        assert_eq!(parse_globals(&args(&["--root"])), Err(CliError::Usage("--root 后面缺路径".into())));
    }

    #[test]
    fn exit_codes_are_fixed() {
        assert_eq!(CliError::Usage(String::new()).exit_code(), 2);
        assert_eq!(CliError::Runtime(String::new()).exit_code(), 1);
        assert_eq!(CliError::Threshold(String::new()).exit_code(), 3);
        assert_eq!(CliError::Sha(String::new()).exit_code(), 4);
        assert_eq!(CliError::NoGateway(String::new()).exit_code(), 5);
    }

    #[test]
    fn list_prints_one_fixed_line_per_tier() {
        let d = tmp("list");
        let mut out = Vec::new();
        run_with(paths(&d), &args(&["list"]), true, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 4);
        assert!(lines[0].starts_with("rongos-model: small slot=system installed=no active=no ram=ok disk=ok"));
        assert!(lines[1].starts_with("rongos-model: 8b slot=task installed=no active=no ram="));
        assert!(lines[2].starts_with("rongos-model: 30b slot=task installed=no active=no ram="));
        assert!(lines[3].starts_with("rongos-model: test slot=task installed=no active=no ram=ok disk=ok"));
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn status_prints_five_fixed_lines() {
        let d = tmp("status");
        let mut out = Vec::new();
        run_with(paths(&d), &args(&["status"]), true, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 5);
        assert_eq!(lines[0], "rongos-model: system slot=absent port=8901");
        assert_eq!(lines[1], "rongos-model: task slot=absent port=8902 model=none");
        assert_eq!(lines[2], "rongos-model: route=remote-only fallback=none");
        assert_eq!(lines[3], "rongos-model: upstream=none provider=none key=missing");
        assert!(lines[4].starts_with("rongos-model: ram="));
        assert!(lines[4].contains("MiB disk_free=") && lines[4].ends_with("MiB"));

        std::fs::create_dir_all(d.join("run")).unwrap();
        std::fs::write(d.join("run/system.ready"), "ready\n").unwrap();
        std::fs::create_dir_all(d.join("models/test")).unwrap();
        std::fs::write(d.join("models/active-task"), "test\n").unwrap();
        std::fs::write(d.join("run/task.pid"), "123\n").unwrap();
        std::fs::write(
            d.join("gateway.env"),
            "# c\nRONGOS_LLM_ROUTE=remote-first\nRONGOS_LLM_LOCAL_UPSTREAM=http://127.0.0.1:8902/v1/chat/completions\nRONGOS_LLM_UPSTREAM=https://x/v1/chat/completions\nRONGOS_LLM_PROVIDER=openai\n",
        )
        .unwrap();
        let mut out = Vec::new();
        run_with(paths(&d), &args(&["status"]), true, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "rongos-model: system slot=ready port=8901");
        assert_eq!(lines[1], "rongos-model: task slot=loading port=8902 model=test");
        assert_eq!(lines[2], "rongos-model: route=remote-first fallback=local");
        assert_eq!(lines[3], "rongos-model: upstream=https://x/v1/chat/completions provider=openai key=missing");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn unknown_and_extra_arguments_are_usage_errors() {
        let d = tmp("usage");
        let mut out = Vec::new();
        assert!(matches!(run_with(paths(&d), &args(&["frobnicate"]), true, &mut out), Err(CliError::Usage(_))));
        assert!(matches!(run_with(paths(&d), &[], true, &mut out), Err(CliError::Usage(_))));
        assert!(matches!(run_with(paths(&d), &args(&["list", "x"]), true, &mut out), Err(CliError::Usage(_))));
        std::fs::remove_dir_all(&d).ok();
    }
}
