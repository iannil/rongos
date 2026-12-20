//! rongos-model 的命令行:全局选项、子命令分派、只读命令(list / status)。

use crate::gatewayenv::{self, EnvFile};
use crate::hardware;
use crate::oplog;
use crate::manifest::{Manifest, Model};
use crate::paths::{Paths, SYSTEM_PORT, TASK_PORT};
use crate::download::{Downloader, StdoutSink};
use crate::store::{self, FinishError};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

pub const USAGE: &str = "\
用法: rongos-model [--root <目录>] [--gateway-env <文件>] [--no-signal] <命令>

  list                              列出清单里的档位与本机状态
  tiers                             机器可读:每行 id<TAB>slot<TAB>内存门槛 MiB<TAB>磁盘门槛 MiB
  status                            打印槽位、路由、上游与资源五行情形
  install <id> [--from-file <路径>] [--force] [--mirror <url>] [--no-activate]
                                    下载(或拷入)并校验落盘,任务档随后激活
  use <id>|--none [--force]         切换任务槽的模型
  route <remote-first|remote-only|local-first|local-only>
  upstream show | set --provider <openai|anthropic> --url <url> --model <名> [--key-file <路径>] | clear
  serve                             守护系统槽与任务槽(由 init 或 systemd 拉起)

退出码: 0 成功;1 运行期失败;2 用法错误;3 硬件门槛;4 校验不符(SHA-256 不符或没下完);5 配置已写但网关没在运行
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
        Some("tiers") => {
            expect_no_extra(&args[1..])?;
            ctx.tiers()
        }
        Some("status") => {
            expect_no_extra(&args[1..])?;
            ctx.status()
        }
        Some("install") => ctx.install(&args[1..]),
        Some("use") => ctx.use_model(&args[1..]),
        Some("route") => ctx.route(&args[1..]),
        Some("upstream") => ctx.upstream(&args[1..]),
        Some("serve") => {
            expect_no_extra(&args[1..])?;
            crate::serve::run(ctx.paths)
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

    /// 机器可读:按清单顺序每档一行 `id<TAB>slot<TAB>内存门槛 MiB<TAB>磁盘门槛 MiB`。
    /// 门槛在清单里是 GiB,这里换算成 MiB(0 = 无门槛,原样输出 0)。
    /// 不读 env 文件、不探测硬件、不需要 root。
    fn tiers(&mut self) -> Result<(), CliError> {
        for m in &self.manifest.model {
            say(
                &mut *self.out,
                &format!("{}\t{}\t{}\t{}", m.id, m.slot, m.min_ram_gib * 1024, m.min_disk_gib * 1024),
            );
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
        // 与网关一致:非法路由按未设置处理(多打一行提示),空值同未设置(不打提示)。
        let unset_route = if local.is_some() { "remote-first" } else { "remote-only" };
        let route = match env.get(gatewayenv::K_ROUTE).filter(|v| !v.is_empty()) {
            Some(r) if ROUTES.contains(&r.as_str()) => r,
            Some(r) => {
                say(
                    &mut *self.out,
                    &format!("rongos-model: RONGOS_LLM_ROUTE={r} 不是合法路由,按未设置处理"),
                );
                unset_route.to_string()
            }
            None => unset_route.to_string(),
        };
        // fallback 报路由的另一侧。
        let fallback = match route.as_str() {
            "remote-first" if local.is_some() => "local",
            "local-first" => "remote",
            _ => "none",
        };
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

const ROUTES: [&str; 4] = ["remote-first", "remote-only", "local-first", "local-only"];

fn value<'a>(args: &'a [String], i: usize) -> Result<&'a str, CliError> {
    args.get(i + 1).map(|s| s.as_str()).ok_or_else(|| CliError::Usage(format!("{} 后面缺值", args[i])))
}

fn load_env(path: &Path) -> Result<EnvFile, CliError> {
    EnvFile::load(path).map_err(|e| CliError::Runtime(format!("读 {} 失败: {e}", path.display())))
}

fn save_env(env: &EnvFile, path: &Path) -> Result<(), CliError> {
    env.write_atomic(path).map_err(|e| CliError::Runtime(format!("写 {} 失败: {e}", path.display())))
}

fn mirror_base(u: &str) -> Result<String, CliError> {
    if !(u.starts_with("http://") || u.starts_with("https://")) {
        return Err(CliError::Usage(format!("镜像站要以 http:// 或 https:// 开头: {u}")));
    }
    Ok(u.trim_end_matches('/').to_string())
}

fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|e| format!("设 {} 的权限 {mode:o} 失败: {e}", path.display()))
}

/// 全局约束:模型文件 0644、档位目录 0755 —— 显式设,不靠调用者的 umask
/// (用户态 `sudo rongos-model install` 可能是收紧的 umask,降权跑的 llama-server 要读得到)。
/// 模型根目录是这次调用建出来的时,同样设成 0755。
fn pin_install_modes(p: &Paths, m: &Model, root_created: bool) -> Result<(), String> {
    let file = p.model_file(&m.slot, &m.id);
    if let Some(dir) = file.parent() {
        set_mode(dir, 0o755)?;
    }
    if root_created {
        set_mode(&p.root, 0o755)?;
    }
    set_mode(&file, 0o644)
}

impl Ctx<'_> {
    fn find(&self, id: &str) -> Result<&Model, CliError> {
        self.manifest.find(id).ok_or_else(|| {
            let ids: Vec<&str> = self.manifest.model.iter().map(|m| m.id.as_str()).collect();
            CliError::Usage(format!("清单里没有档位 {id};可用: {}", ids.join(" ")))
        })
    }

    /// `--mirror` > 环境变量 `RONGOS_MODEL_MIRROR` > 清单里的镜像站。
    fn mirror_urls(&self, m: &Model, mirror: Option<&str>) -> Result<Vec<String>, CliError> {
        let bases: Vec<String> = match mirror {
            Some(u) => vec![mirror_base(u)?],
            None => match std::env::var("RONGOS_MODEL_MIRROR").ok().filter(|s| !s.is_empty()) {
                Some(u) => vec![mirror_base(&u)?],
                None => self.manifest.mirrors.iter().map(|u| mirror_base(u)).collect::<Result<_, _>>()?,
            },
        };
        if bases.is_empty() {
            return Err(CliError::Runtime("清单里没有镜像站".into()));
        }
        Ok(bases.iter().map(|b| format!("{b}/{}", m.path)).collect())
    }

    /// 配置写完后通知网关重载;`--no-signal` 时什么都不做。
    fn signal(&mut self) -> Result<(), CliError> {
        if self.no_signal {
            return Ok(());
        }
        gatewayenv::signal_gateway(&self.paths.gateway_pid_file).map_err(CliError::NoGateway)
    }

    /// 写完 gateway.env 之后、发 SIGHUP 之前:网关读的不是同一个文件时打一行警告。
    /// `--no-signal` 时本工具本来就不通知网关,这时不打这条警告。
    fn warn_env_mismatch(&mut self) {
        if self.no_signal {
            return;
        }
        gatewayenv::warn_if_gateway_reads_another_file(
            &self.paths.gateway_env,
            &self.paths.gateway_pid_file,
            &mut *self.out,
        );
    }

    fn install(&mut self, args: &[String]) -> Result<(), CliError> {
        let mut id: Option<String> = None;
        let mut from_file: Option<PathBuf> = None;
        let mut mirror: Option<String> = None;
        let mut force = false;
        let mut no_activate = false;
        let mut i = 0;
        while i < args.len() {
            match args[i].as_str() {
                "--from-file" => {
                    from_file = Some(PathBuf::from(value(args, i)?));
                    i += 2;
                }
                "--mirror" => {
                    mirror = Some(value(args, i)?.to_string());
                    i += 2;
                }
                "--force" => {
                    force = true;
                    i += 1;
                }
                "--no-activate" => {
                    no_activate = true;
                    i += 1;
                }
                other if other.starts_with('-') => return Err(CliError::Usage(format!("install 不认选项 {other}"))),
                other => {
                    if id.is_some() {
                        return Err(CliError::Usage("install 只收一个档位".into()));
                    }
                    id = Some(other.to_string());
                    i += 1;
                }
            }
        }
        let id = id.ok_or_else(|| CliError::Usage("install 缺档位".into()))?;
        let model = self.find(&id)?.clone();
        let p = self.paths.clone();
        let log = p.model_log();

        // 1. 门槛:不过就退出码 3,什么都不动。
        let mem = hardware::mem_total_mib();
        let disk = hardware::disk_free_mib(&p.root);
        if let Some(reason) = hardware::threshold_reason(model.min_ram_gib, model.min_disk_gib, mem, disk) {
            if !force {
                oplog::append(&log, "install", &id, false, &reason);
                return Err(CliError::Threshold(reason));
            }
            say(&mut *self.out, &format!("rongos-model: --force 跳过门槛检查({reason})"));
        }

        // 2. 已装(大小与 sidecar 都对)且没 --force:不重下,直接走到激活。
        if store::installed(&p, &model) && !force {
            say(&mut *self.out, &format!("rongos-model: already installed {id} sha256={}", model.sha256));
            oplog::append(&log, "install", &id, true, "already installed");
            if model.slot == "task" && !no_activate {
                self.activate(Some(&id), force)?;
            }
            return Ok(());
        }

        // 3. 取件:拷入或下载,都先落到 .part。
        let part = p.part_file(&model.slot, &id);
        let root_created = !p.root.exists();
        if let Some(dir) = part.parent() {
            std::fs::create_dir_all(dir).map_err(|e| CliError::Runtime(format!("建 {} 失败: {e}", dir.display())))?;
        }
        match from_file {
            Some(src) => {
                say(&mut *self.out, &format!("rongos-model: copy {} -> {}", src.display(), part.display()));
                if let Err(e) = store::copy_from_file(&src, &part) {
                    let reason = format!("拷入失败: {e}");
                    oplog::append(&log, "install", &id, false, &reason);
                    return Err(CliError::Runtime(format!("拷 {} 失败: {e}", src.display())));
                }
            }
            None => {
                let urls = self.mirror_urls(&model, mirror.as_deref())?;
                let mut sink = StdoutSink;
                if let Err(reasons) = Downloader::new().fetch(&urls, &part, &id, model.size, &mut sink) {
                    let reason = reasons.join("; ");
                    oplog::append(&log, "install", &id, false, &format!("下载失败: {reason}"));
                    return Err(CliError::Runtime(format!("下载失败: {reason}")));
                }
            }
        }

        // 4. 校验转正:SHA-256 不符时 .part 已被 store 删掉;没下完时 .part 留着续传。
        match store::verify_and_finish(&p, &model, &part) {
            Ok(()) => {
                if let Err(reason) = pin_install_modes(&p, &model, root_created) {
                    oplog::append(&log, "install", &id, false, &reason);
                    return Err(CliError::Runtime(reason));
                }
            }
            Err(FinishError::Short { have, want }) => {
                let reason = format!("没下完: .part 只有 {have} 字节,清单要 {want} 字节");
                oplog::append(&log, "install", &id, false, &reason);
                return Err(CliError::Sha(format!("{id}: {reason}(.part 已保留,重跑会续传)")));
            }
            Err(FinishError::Sha { got, want }) => {
                let reason = format!("sha256 不符: 实际 {got} 清单 {want}");
                oplog::append(&log, "install", &id, false, &reason);
                return Err(CliError::Sha(format!("{id}: {reason}(.part 已删除)")));
            }
            Err(FinishError::Io(m)) => {
                oplog::append(&log, "install", &id, false, &m);
                return Err(CliError::Runtime(m));
            }
        }
        say(&mut *self.out, &format!("rongos-model: installed {id} sha256={}", model.sha256));
        oplog::append(&log, "install", &id, true, "ok");

        // 5. 激活:只有任务档有 active-task;系统档常驻系统槽。
        if model.slot == "task" && !no_activate {
            self.activate(Some(&id), force)?;
        }
        Ok(())
    }

    /// 写 active-task、同步两个本地键、写日志、发 SIGHUP。
    fn activate(&mut self, id: Option<&str>, force: bool) -> Result<(), CliError> {
        let p = self.paths.clone();
        if let Some(id) = id {
            let m = self.find(id)?;
            if m.slot != "task" {
                return Err(CliError::Usage(format!("{id} 是系统档,常驻系统槽,不能激活成任务档")));
            }
            if !force && !store::installed(&p, m) {
                return Err(CliError::Runtime(format!("{id} 还没装好;先 install")));
            }
        }
        store::set_active(&p, id)
            .map_err(|e| CliError::Runtime(format!("写 {} 失败: {e}", p.active_task().display())))?;
        let mut env = load_env(&p.gateway_env)?;
        gatewayenv::sync_task_keys(&mut env, id);
        save_env(&env, &p.gateway_env)?;
        oplog::append(&p.model_log(), "use", id.unwrap_or("none"), true, "ok");
        say(&mut *self.out, &format!("rongos-model: active task model={}", id.unwrap_or("none")));
        self.warn_env_mismatch();
        self.signal()
    }

    fn use_model(&mut self, args: &[String]) -> Result<(), CliError> {
        let mut target: Option<Option<String>> = None;
        let mut force = false;
        for a in args {
            match a.as_str() {
                "--none" => {
                    if target.is_some() {
                        return Err(CliError::Usage("use 只收一个目标".into()));
                    }
                    target = Some(None);
                }
                "--force" => force = true,
                other if other.starts_with('-') => return Err(CliError::Usage(format!("use 不认选项 {other}"))),
                other => {
                    if target.is_some() {
                        return Err(CliError::Usage("use 只收一个目标".into()));
                    }
                    target = Some(Some(other.to_string()));
                }
            }
        }
        match target.ok_or_else(|| CliError::Usage("use 缺 <id> 或 --none".into()))? {
            Some(id) => self.activate(Some(&id), force),
            None => self.activate(None, force),
        }
    }

    fn route(&mut self, args: &[String]) -> Result<(), CliError> {
        let r = match args {
            [r] => r.as_str(),
            _ => {
                return Err(CliError::Usage(format!(
                    "route 收且只收一个值: {}",
                    ROUTES.join(" | ")
                )))
            }
        };
        if !ROUTES.contains(&r) {
            return Err(CliError::Usage(format!("不认识的路由 {r};可用: {}", ROUTES.join(" "))));
        }
        let p = self.paths.clone();
        let mut env = load_env(&p.gateway_env)?;
        env.set(gatewayenv::K_ROUTE, Some(r));
        save_env(&env, &p.gateway_env)?;
        oplog::append(&p.model_log(), "route", r, true, "ok");
        say(&mut *self.out, &format!("rongos-model: route={r}"));
        self.warn_env_mismatch();
        self.signal()
    }

    fn upstream(&mut self, args: &[String]) -> Result<(), CliError> {
        let p = self.paths.clone();
        let mut env = load_env(&p.gateway_env)?;
        match args.first().map(|s| s.as_str()) {
            Some("show") => {
                expect_no_extra(&args[1..])?;
                for k in [
                    gatewayenv::K_PROVIDER,
                    gatewayenv::K_UPSTREAM,
                    gatewayenv::K_MODEL,
                    gatewayenv::K_KEY_FILE,
                    gatewayenv::K_ROUTE,
                    gatewayenv::K_LOCAL_UPSTREAM,
                    gatewayenv::K_LOCAL_MODEL,
                ] {
                    say(&mut *self.out, &format!("rongos-model: {k}={}", env.get(k).unwrap_or_else(|| "none".into())));
                }
                Ok(())
            }
            Some("set") => {
                let mut provider = None;
                let mut url = None;
                let mut model = None;
                let mut key_file = None;
                let mut i = 1;
                while i < args.len() {
                    match args[i].as_str() {
                        "--provider" => provider = Some(value(args, i)?.to_string()),
                        "--url" => url = Some(value(args, i)?.to_string()),
                        "--model" => model = Some(value(args, i)?.to_string()),
                        "--key-file" => key_file = Some(value(args, i)?.to_string()),
                        other => return Err(CliError::Usage(format!("upstream set 不认参数 {other}"))),
                    }
                    i += 2;
                }
                let provider = provider.ok_or_else(|| CliError::Usage("upstream set 缺 --provider".into()))?;
                if provider != "openai" && provider != "anthropic" {
                    return Err(CliError::Usage(format!("--provider 只收 openai 或 anthropic,收到 {provider}")));
                }
                let url = url.ok_or_else(|| CliError::Usage("upstream set 缺 --url".into()))?;
                if !(url.starts_with("http://") || url.starts_with("https://")) {
                    return Err(CliError::Usage(format!("--url 要以 http:// 或 https:// 开头: {url}")));
                }
                let model = model.ok_or_else(|| CliError::Usage("upstream set 缺 --model".into()))?;
                env.set(gatewayenv::K_PROVIDER, Some(&provider));
                env.set(gatewayenv::K_UPSTREAM, Some(&url));
                env.set(gatewayenv::K_MODEL, Some(&model));
                if let Some(kf) = key_file.as_deref() {
                    env.set(gatewayenv::K_KEY_FILE, Some(kf));
                }
                save_env(&env, &p.gateway_env)?;
                oplog::append(&p.model_log(), "upstream", "set", true, &format!("provider={provider}"));
                say(
                    &mut *self.out,
                    &format!("rongos-model: upstream set provider={provider} url={url} model={model}"),
                );
                self.warn_env_mismatch();
                self.signal()
            }
            Some("clear") => {
                expect_no_extra(&args[1..])?;
                for k in [
                    gatewayenv::K_PROVIDER,
                    gatewayenv::K_UPSTREAM,
                    gatewayenv::K_MODEL,
                    gatewayenv::K_KEY_FILE,
                ] {
                    env.set(k, None);
                }
                save_env(&env, &p.gateway_env)?;
                oplog::append(&p.model_log(), "upstream", "clear", true, "ok");
                say(&mut *self.out, "rongos-model: upstream cleared");
                self.warn_env_mismatch();
                self.signal()
            }
            Some(other) => Err(CliError::Usage(format!("upstream 只收 show / set / clear,收到 {other}"))),
            None => Err(CliError::Usage("upstream 缺 show / set / clear".into())),
        }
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

    fn status_lines(d: &Path, env: &str) -> Vec<String> {
        std::fs::write(d.join("gateway.env"), env).unwrap();
        let mut out = Vec::new();
        run_with(paths(d), &args(&["status"]), true, &mut out).unwrap();
        String::from_utf8(out).unwrap().lines().map(|l| l.to_string()).collect()
    }

    #[test]
    fn status_route_matches_the_gateway_and_fallback_is_the_other_side() {
        let d = tmp("status-route");
        let local = "RONGOS_LLM_LOCAL_UPSTREAM=http://127.0.0.1:8902/v1/chat/completions\n";

        // 非法路由:先打一行提示,再按未设置处理。
        let l = status_lines(&d, "RONGOS_LLM_ROUTE=sideways\n");
        assert_eq!(l.len(), 6);
        assert_eq!(l[2], "rongos-model: RONGOS_LLM_ROUTE=sideways 不是合法路由,按未设置处理");
        assert_eq!(l[3], "rongos-model: route=remote-only fallback=none");

        let l = status_lines(&d, &format!("RONGOS_LLM_ROUTE=sideways\n{local}"));
        assert_eq!(l.len(), 6);
        assert_eq!(l[2], "rongos-model: RONGOS_LLM_ROUTE=sideways 不是合法路由,按未设置处理");
        assert_eq!(l[3], "rongos-model: route=remote-first fallback=local");

        // 空值:按未设置处理,不打提示行。
        let l = status_lines(&d, &format!("RONGOS_LLM_ROUTE=\n{local}"));
        assert_eq!(l.len(), 5);
        assert_eq!(l[2], "rongos-model: route=remote-first fallback=local");

        // fallback 报路由的另一侧。
        let l = status_lines(&d, &format!("RONGOS_LLM_ROUTE=remote-first\n{local}"));
        assert_eq!(l[2], "rongos-model: route=remote-first fallback=local");
        let l = status_lines(&d, "RONGOS_LLM_ROUTE=local-first\n");
        assert_eq!(l[2], "rongos-model: route=local-first fallback=remote");
        let l = status_lines(&d, &format!("RONGOS_LLM_ROUTE=remote-only\n{local}"));
        assert_eq!(l[2], "rongos-model: route=remote-only fallback=none");
        let l = status_lines(&d, "RONGOS_LLM_ROUTE=local-only\n");
        assert_eq!(l[2], "rongos-model: route=local-only fallback=none");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn tiers_prints_one_machine_readable_line_per_tier() {
        let d = tmp("tiers");
        let mut out = Vec::new();
        let mut c = ctx(&d, manifest(vec![model("8b", "task", 5, &sha(b"hello"), 16, 8)]), &mut out);
        c.tiers().unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "8b\ttask\t16384\t8192\n");

        let mut out = Vec::new();
        let mut c = ctx(&d, Manifest::embedded(), &mut out);
        c.tiers().unwrap();
        let text = String::from_utf8(out).unwrap();
        let cols: Vec<Vec<&str>> = text.lines().map(|l| l.split('\t').collect()).collect();
        assert_eq!(cols.len(), 4);
        assert_eq!(cols[0], ["small", "system", "0", "0"]);
        assert_eq!(cols[1], ["8b", "task", "16384", "8192"]);
        assert_eq!(cols[2], ["30b", "task", "32768", "20480"]);
        assert_eq!(cols[3], ["test", "task", "0", "0"]);
        assert_eq!(text, "small\tsystem\t0\t0\n8b\ttask\t16384\t8192\n30b\ttask\t32768\t20480\ntest\ttask\t0\t0\n");

        let mut out = Vec::new();
        let err = run_with(paths(&d), &args(&["tiers", "x"]), true, &mut out).unwrap_err();
        assert!(matches!(err, CliError::Usage(_)));
        assert_eq!(err.exit_code(), 2);
        std::fs::remove_dir_all(&d).ok();
    }

    fn model(id: &str, slot: &str, size: u64, sha: &str, ram: u64, disk: u64) -> Model {
        Model {
            id: id.into(),
            slot: slot.into(),
            path: "x/model.gguf".into(),
            size: Some(size),
            sha256: sha.into(),
            min_ram_gib: ram,
            min_disk_gib: disk,
            source: String::new(),
        }
    }

    fn manifest(models: Vec<Model>) -> Manifest {
        Manifest { mirrors: vec!["http://127.0.0.1:1".into()], model: models }
    }

    fn ctx<'a>(root: &Path, manifest: Manifest, out: &'a mut Vec<u8>) -> Ctx<'a> {
        Ctx { paths: paths(root), manifest, no_signal: true, out }
    }

    fn sha(data: &[u8]) -> String {
        crate::sha256::sha256_bytes(data)
    }

    fn install_from_file(root: &Path, m: Manifest, id: &str, data: &[u8], extra: &[&str]) {
        let src = root.join(format!("{id}.gguf"));
        std::fs::write(&src, data).unwrap();
        let mut out = Vec::new();
        let mut c = ctx(root, m, &mut out);
        let mut a = vec![id, "--from-file", src.to_str().unwrap()];
        a.extend_from_slice(extra);
        c.install(&args(&a)).unwrap();
    }

    #[test]
    fn install_from_file_verifies_promotes_and_activates() {
        let d = tmp("install");
        let src = d.join("src.gguf");
        std::fs::write(&src, b"hello").unwrap();
        let want = sha(b"hello");
        let m = manifest(vec![model("t", "task", 5, &want, 0, 0)]);
        std::fs::write(d.join("gateway.env"), "RONGOS_LLM_ROUTE=remote-first\n# keep\n").unwrap();
        let mut out = Vec::new();
        let mut c = ctx(&d, m, &mut out);
        c.install(&args(&["t", "--from-file", src.to_str().unwrap()])).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains(&format!("rongos-model: installed t sha256={want}")), "{text}");
        assert!(text.contains("rongos-model: active task model=t"), "{text}");
        assert_eq!(std::fs::read(d.join("models/t/model.gguf")).unwrap(), b"hello");
        assert_eq!(std::fs::read_to_string(d.join("models/t/model.sha256")).unwrap(), format!("{want} 5\n"));
        assert!(!d.join("models/t/model.gguf.part").exists());
        assert_eq!(std::fs::read_to_string(d.join("models/active-task")).unwrap(), "t\n");
        let env = std::fs::read_to_string(d.join("gateway.env")).unwrap();
        assert!(env.contains("RONGOS_LLM_ROUTE=remote-first\n") && env.contains("# keep\n"), "{env}");
        assert!(env.contains("RONGOS_LLM_LOCAL_UPSTREAM=http://127.0.0.1:8902/v1/chat/completions\n"), "{env}");
        assert!(env.contains("RONGOS_LLM_LOCAL_MODEL=t\n"), "{env}");
        let log = std::fs::read_to_string(d.join("log/model.log")).unwrap();
        assert!(log.contains(" install t ok ok\n") && log.contains(" use t ok ok\n"), "{log}");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn install_with_wrong_bytes_is_exit_4_and_removes_part() {
        let d = tmp("badsha");
        let src = d.join("src.gguf");
        std::fs::write(&src, b"hello").unwrap();
        let m = manifest(vec![model("t", "task", 5, &"0".repeat(64), 0, 0)]);
        let mut out = Vec::new();
        let mut c = ctx(&d, m, &mut out);
        let err = c.install(&args(&["t", "--from-file", src.to_str().unwrap()])).unwrap_err();
        assert!(matches!(err, CliError::Sha(_)));
        assert_eq!(err.exit_code(), 4);
        assert!(!d.join("models/t/model.gguf.part").exists());
        assert!(!d.join("models/t/model.gguf").exists());
        assert!(!d.join("models/active-task").exists());
        assert!(!d.join("gateway.env").exists(), "校验失败不该碰网关配置");
        assert!(std::fs::read_to_string(d.join("log/model.log")).unwrap().contains(" install t fail sha256 不符"));
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn install_with_short_file_is_exit_4_and_keeps_part() {
        let d = tmp("short");
        let src = d.join("src.gguf");
        std::fs::write(&src, b"hel").unwrap();
        let m = manifest(vec![model("t", "task", 5, &sha(b"hello"), 0, 0)]);
        let mut out = Vec::new();
        let mut c = ctx(&d, m, &mut out);
        let err = c.install(&args(&["t", "--from-file", src.to_str().unwrap()])).unwrap_err();
        assert!(matches!(err, CliError::Sha(_)));
        assert_eq!(err.exit_code(), 4);
        let msg = err.to_string();
        assert!(msg.contains("没下完"), "{msg}");
        assert!(msg.contains(".part 已保留"), "{msg}");
        assert_eq!(std::fs::read(d.join("models/t/model.gguf.part")).unwrap(), b"hel", ".part 要留着续传");
        assert!(!d.join("models/t/model.gguf").exists());
        assert!(!d.join("models/active-task").exists());
        assert!(!d.join("gateway.env").exists(), "校验失败不该碰网关配置");
        let log = std::fs::read_to_string(d.join("log/model.log")).unwrap();
        assert!(log.contains(" install t fail 没下完"), "{log}");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn install_threshold_is_exit_3_unless_forced() {
        let d = tmp("threshold");
        let src = d.join("src.gguf");
        std::fs::write(&src, b"hello").unwrap();
        let m = manifest(vec![model("t", "task", 5, &sha(b"hello"), 1_000_000, 0)]);
        let mut out = Vec::new();
        let mut c = ctx(&d, m, &mut out);
        let err = c.install(&args(&["t", "--from-file", src.to_str().unwrap()])).unwrap_err();
        assert!(matches!(err, CliError::Threshold(_)));
        assert_eq!(err.exit_code(), 3);
        assert!(!d.join("models/t/model.gguf.part").exists(), "门槛不过不许先拷再校验");
        c.install(&args(&["t", "--from-file", src.to_str().unwrap(), "--force", "--no-activate"])).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("--force 跳过门槛检查"), "{text}");
        assert!(d.join("models/t/model.gguf").exists());
        assert!(!d.join("models/active-task").exists());
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn install_shortcuts_when_already_installed() {
        let d = tmp("already");
        let want = sha(b"hello");
        let m = manifest(vec![model("t", "task", 5, &want, 0, 0)]);
        install_from_file(&d, m.clone(), "t", b"hello", &["--no-activate"]);
        let src = d.join("t.gguf");
        std::fs::write(&src, b"world").unwrap();
        let mut out = Vec::new();
        let mut c = ctx(&d, m, &mut out);
        c.install(&args(&["t", "--from-file", src.to_str().unwrap()])).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with(&format!("rongos-model: already installed t sha256={want}\n")), "{text}");
        assert!(text.contains("rongos-model: active task model=t"), "已装也要走到激活");
        assert_eq!(std::fs::read(d.join("models/t/model.gguf")).unwrap(), b"hello", "不能再拷一遍");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn use_route_and_upstream_edit_only_their_keys() {
        let d = tmp("config");
        let (st, su) = (sha(b"ttttt"), sha(b"uuuuu"));
        let m = manifest(vec![
            model("t", "task", 5, &st, 0, 0),
            model("u", "task", 5, &su, 0, 0),
            model("w", "task", 5, &st, 0, 0),
            model("s", "system", 5, &st, 0, 0),
        ]);
        std::fs::write(d.join("gateway.env"), "# top\nRONGOS_GATEWAY_SOCK=/run/x.sock\n").unwrap();
        install_from_file(&d, m.clone(), "t", b"ttttt", &["--no-activate"]);
        install_from_file(&d, m.clone(), "u", b"uuuuu", &["--no-activate"]);

        let mut out = Vec::new();
        let mut c = ctx(&d, m.clone(), &mut out);
        c.use_model(&args(&["u"])).unwrap();
        assert!(String::from_utf8(out).unwrap().contains("rongos-model: active task model=u"));
        assert_eq!(std::fs::read_to_string(d.join("models/active-task")).unwrap(), "u\n");

        let mut out = Vec::new();
        let mut c = ctx(&d, m.clone(), &mut out);
        c.use_model(&args(&["--none"])).unwrap();
        assert!(!d.join("models/active-task").exists());
        let env = std::fs::read_to_string(d.join("gateway.env")).unwrap();
        assert!(!env.contains("RONGOS_LLM_LOCAL_"), "{env}");
        assert!(env.contains("# top\n") && env.contains("RONGOS_GATEWAY_SOCK=/run/x.sock\n"), "{env}");

        let mut out = Vec::new();
        let mut c = ctx(&d, m.clone(), &mut out);
        c.route(&args(&["local-only"])).unwrap();
        assert!(std::fs::read_to_string(d.join("gateway.env")).unwrap().contains("RONGOS_LLM_ROUTE=local-only\n"));
        assert!(matches!(c.route(&args(&["sideways"])), Err(CliError::Usage(_))));
        assert!(matches!(c.route(&args(&["local-only", "extra"])), Err(CliError::Usage(_))));
        drop(c);
        assert!(String::from_utf8(out).unwrap().contains("rongos-model: route=local-only"));

        let mut out = Vec::new();
        let mut c = ctx(&d, m.clone(), &mut out);
        c.upstream(&args(&[
            "set", "--provider", "openai", "--url", "https://x/v1/chat/completions", "--model", "m", "--key-file", "/k",
        ]))
        .unwrap();
        assert!(String::from_utf8(out).unwrap().contains(
            "rongos-model: upstream set provider=openai url=https://x/v1/chat/completions model=m"
        ));
        let env = std::fs::read_to_string(d.join("gateway.env")).unwrap();
        for line in [
            "RONGOS_LLM_PROVIDER=openai\n",
            "RONGOS_LLM_UPSTREAM=https://x/v1/chat/completions\n",
            "RONGOS_LLM_MODEL=m\n",
            "RONGOS_LLM_KEY_FILE=/k\n",
            "RONGOS_LLM_ROUTE=local-only\n",
        ] {
            assert!(env.contains(line), "{env}");
        }

        let mut out = Vec::new();
        let mut c = ctx(&d, m.clone(), &mut out);
        c.upstream(&args(&["show"])).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text.lines().count(), 7);
        assert!(text.contains("rongos-model: RONGOS_LLM_PROVIDER=openai\n"));
        assert!(text.contains("rongos-model: RONGOS_LLM_LOCAL_MODEL=none\n"));

        let mut out = Vec::new();
        let mut c = ctx(&d, m.clone(), &mut out);
        c.upstream(&args(&["clear"])).unwrap();
        assert!(String::from_utf8(out).unwrap().contains("rongos-model: upstream cleared"));
        let env = std::fs::read_to_string(d.join("gateway.env")).unwrap();
        for k in ["PROVIDER", "UPSTREAM=", "MODEL", "KEY_FILE"] {
            assert!(!env.contains(k), "{env}");
        }
        assert!(env.contains("RONGOS_LLM_ROUTE=local-only\n") && env.contains("# top\n"), "{env}");

        let mut out = Vec::new();
        let mut c = ctx(&d, m, &mut out);
        assert!(matches!(c.use_model(&args(&["s"])), Err(CliError::Usage(_))), "系统档不能 use");
        assert!(matches!(c.use_model(&args(&["w"])), Err(CliError::Runtime(_))), "没装不能 use");
        assert!(matches!(
            c.upstream(&args(&["set", "--provider", "gemini", "--url", "https://x", "--model", "m"])),
            Err(CliError::Usage(_))
        ));
        assert!(matches!(
            c.upstream(&args(&["set", "--provider", "openai", "--model", "m"])),
            Err(CliError::Usage(_))
        ));
        assert!(matches!(c.install(&args(&["t", "--bogus"])), Err(CliError::Usage(_))));
        assert!(matches!(c.install(&args(&[])), Err(CliError::Usage(_))));
        assert!(matches!(c.install(&args(&["nope"])), Err(CliError::Usage(_))));
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn missing_gateway_pid_is_exit_5_after_the_config_is_written() {
        let d = tmp("signal");
        let mut out = Vec::new();
        let mut c = Ctx { paths: paths(&d), manifest: manifest(vec![]), no_signal: false, out: &mut out };
        let err = c.route(&args(&["local-only"])).unwrap_err();
        assert!(matches!(err, CliError::NoGateway(_)));
        assert_eq!(err.exit_code(), 5);
        assert!(std::fs::read_to_string(d.join("gateway.env")).unwrap().contains("RONGOS_LLM_ROUTE=local-only"));
        let mut c = Ctx { paths: paths(&d), manifest: manifest(vec![]), no_signal: true, out: &mut out };
        c.route(&args(&["local-only"])).unwrap();
        std::fs::remove_dir_all(&d).ok();
    }

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn install_pins_model_file_0644_and_directories_0755() {
        // 模型根是这次 install 建出来的:根与档位目录都要 0755,模型文件 0644。
        let d = tmp("modes");
        let src = d.join("src.gguf");
        std::fs::write(&src, b"hello").unwrap();
        let m = manifest(vec![model("t", "task", 5, &sha(b"hello"), 0, 0)]);
        let mut out = Vec::new();
        let mut c = ctx(&d, m, &mut out);
        c.install(&args(&["t", "--from-file", src.to_str().unwrap(), "--no-activate"])).unwrap();
        assert_eq!(mode(&d.join("models")), 0o755, "模型根");
        assert_eq!(mode(&d.join("models/t")), 0o755, "档位目录");
        assert_eq!(mode(&d.join("models/t/model.gguf")), 0o644, "模型文件");

        // 收紧的 .part 与档位目录(收紧的 umask 下跑出来的样子)也必须落到 0644 / 0755。
        let e = tmp("modes-tight");
        std::fs::create_dir_all(e.join("models/u")).unwrap();
        std::fs::set_permissions(e.join("models/u"), std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(e.join("models/u/model.gguf.part"), b"partial").unwrap();
        std::fs::set_permissions(e.join("models/u/model.gguf.part"), std::fs::Permissions::from_mode(0o600)).unwrap();
        let src = e.join("src.gguf");
        std::fs::write(&src, b"world").unwrap();
        let m = manifest(vec![model("u", "task", 5, &sha(b"world"), 0, 0)]);
        let mut out = Vec::new();
        let mut c = ctx(&e, m, &mut out);
        c.install(&args(&["u", "--from-file", src.to_str().unwrap(), "--no-activate"])).unwrap();
        assert_eq!(mode(&e.join("models/u/model.gguf")), 0o644, "收紧的 .part 转正后必须 0644");
        assert_eq!(mode(&e.join("models/u")), 0o755, "收紧的档位目录必须 0755");

        std::fs::remove_dir_all(&d).ok();
        std::fs::remove_dir_all(&e).ok();
    }

    // 下面两个用例要读 /proc/<pid>/environ,宿主是 macOS 时没有 /proc,所以只在 Linux 上跑。
    /// 起一个 environ 里带 `RONGOS_LLM_ENV_FILE=<other>` 的 `sleep 30`,把它的 pid 写进
    /// `pid_file`,并等 /proc/<pid>/environ 换成 exec 之后的样子(否则读到的还是父进程的)。
    #[cfg(target_os = "linux")]
    fn gateway_reading_other_env_file(other: &str, pid_file: &Path) -> std::process::Child {
        use std::process::{Command, Stdio};
        let mut cmd = Command::new("sleep");
        cmd.arg("30").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        cmd.env("RONGOS_LLM_ENV_FILE", other);
        let child = cmd.spawn().expect("起 sleep 30");
        std::fs::write(pid_file, format!("{}\n", child.id())).unwrap();
        let needle = format!("RONGOS_LLM_ENV_FILE={other}");
        for _ in 0..300 {
            if let Ok(bytes) = std::fs::read(format!("/proc/{}/environ", child.id())) {
                if bytes.windows(needle.len()).any(|w| w == needle.as_bytes()) {
                    return child;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("子进程 {} 的 environ 里一直没出现 {needle}", child.id());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn no_signal_never_warns_about_the_gateway_env_file() {
        let d = tmp("nosignal");
        let other = d.join("other.env");
        std::fs::write(&other, "A=1\n").unwrap();
        let mut child = gateway_reading_other_env_file(other.to_str().unwrap(), &d.join("gateway.pid"));

        // --no-signal:本工具本来就不通知网关,不该打「网关读的是别的文件」。
        let mut out = Vec::new();
        let mut c = ctx(&d, manifest(vec![]), &mut out);
        c.route(&args(&["local-only"])).unwrap();
        drop(c);
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("rongos-model: route=local-only"), "{text}");
        assert!(!text.contains("警告:网关读的是"), "{text}");

        let _ = child.kill();
        let _ = child.wait();
        std::fs::remove_dir_all(&d).ok();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn without_no_signal_the_warning_precedes_the_sighup() {
        let d = tmp("nosignal-off");
        let other = d.join("other.env");
        std::fs::write(&other, "A=1\n").unwrap();
        let mut child = gateway_reading_other_env_file(other.to_str().unwrap(), &d.join("gateway.pid"));

        // 对照:不带 --no-signal 时警告在发 SIGHUP 之前打,所以即使信号发不出去也已经在输出里。
        let mut out = Vec::new();
        let mut c = Ctx { paths: paths(&d), manifest: manifest(vec![]), no_signal: false, out: &mut out };
        let err = c.route(&args(&["local-only"])).unwrap_err();
        assert!(matches!(err, CliError::NoGateway(_)), "sleep 不是网关,发信号会失败");
        assert_eq!(err.exit_code(), 5);
        drop(c);
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("警告:网关读的是"), "{text}");
        assert!(text.contains(other.to_str().unwrap()), "{text}");
        assert!(text.contains(d.join("gateway.env").to_str().unwrap()), "{text}");

        let _ = child.kill();
        let _ = child.wait();
        std::fs::remove_dir_all(&d).ok();
    }
}
