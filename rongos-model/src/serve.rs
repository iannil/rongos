//! serve:守护两个推理槽位——系统槽(8901,命令翻译)与任务槽(8902,大模型)。

use crate::paths::{Paths, SYSTEM_PORT, TASK_PORT};
use crate::store;
use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const SYSTEM_RESTART_DELAY: Duration = Duration::from_secs(1);
const TASK_FAIL_LIMIT: u32 = 3;
const TASK_PAUSE: Duration = Duration::from_secs(300);
/// 终止 llama-server:SIGTERM 后等 TERM_GRACE,还不退就 SIGKILL,再等 KILL_GRACE。
const TERM_GRACE: Duration = Duration::from_secs(2);
const KILL_GRACE: Duration = Duration::from_secs(1);
const TERM_POLL: Duration = Duration::from_millis(50);

/// 拉起、探活、回收 llama-server 的能力;测试里换成假的。
pub trait Spawner {
    /// 拉起 bin,参数 args,标准输出与标准错误追加到 log;返回 pid。
    fn spawn(&mut self, bin: &Path, args: &[String], log: &Path) -> std::io::Result<u32>;
    /// 子进程还在跑返回 None,已退出返回退出码。
    fn try_wait(&mut self, pid: u32) -> Option<i32>;
    fn kill(&mut self, pid: u32);
}

/// 槽位是否已经能对外服务。
pub trait Health {
    /// `GET http://127.0.0.1:<port>/health` 返回 200。
    fn ok(&self, port: u16) -> bool;
}

#[derive(Default)]
pub struct ProcSpawner {
    children: HashMap<u32, std::process::Child>,
}

impl Spawner for ProcSpawner {
    fn spawn(&mut self, bin: &Path, args: &[String], log: &Path) -> std::io::Result<u32> {
        if let Some(dir) = log.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let out = std::fs::OpenOptions::new().create(true).append(true).open(log)?;
        let err = out.try_clone()?;
        let child = std::process::Command::new(bin)
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::from(out))
            .stderr(std::process::Stdio::from(err))
            .spawn()?;
        let pid = child.id();
        self.children.insert(pid, child);
        Ok(pid)
    }

    fn try_wait(&mut self, pid: u32) -> Option<i32> {
        match self.children.get_mut(&pid)?.try_wait() {
            Ok(Some(status)) => {
                self.children.remove(&pid);
                Some(status.code().unwrap_or(-1))
            }
            _ => None,
        }
    }

    fn kill(&mut self, pid: u32) {
        if let Some(mut child) = self.children.remove(&pid) {
            terminate(child.id() as i32);
            let _ = child.wait();
        }
    }
}

pub struct HttpHealth {
    agent: ureq::Agent,
}

impl Default for HttpHealth {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpHealth {
    pub fn new() -> Self {
        Self {
            agent: ureq::Agent::new_with_config(
                ureq::Agent::config_builder()
                    .http_status_as_error(false)
                    .timeout_connect(Some(Duration::from_secs(1)))
                    .timeout_recv_response(Some(Duration::from_secs(2)))
                    .timeout_per_call(Some(Duration::from_secs(2)))
                    .build(),
            ),
        }
    }
}

impl Health for HttpHealth {
    fn ok(&self, port: u16) -> bool {
        match self.agent.get(&format!("http://127.0.0.1:{port}/health")).call() {
            Ok(r) => r.status().as_u16() == 200,
            Err(_) => false,
        }
    }
}

fn write_atomic(path: &Path, text: &str) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let tmp = path.with_file_name(format!("{name}.tmp"));
    std::fs::write(&tmp, format!("{text}\n"))?;
    std::fs::rename(&tmp, path)
}

fn write_failed(path: &Path, e: &std::io::Error) -> String {
    format!("rongos-model: 写 {} 失败: {e}", path.display())
}

fn cores() -> String {
    std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1).to_string()
}

/// `/proc/<pid>/comm`:进程已退出(没有这个文件)返回 None。
fn comm_of(pid: i32) -> Option<String> {
    std::fs::read_to_string(format!("/proc/{pid}/comm")).ok().map(|c| c.trim().to_string())
}

/// pid 还活着吗:`kill(pid, 0)` 成功且不是僵尸(僵尸已放掉端口,按已退出算)。
fn process_alive(pid: i32) -> bool {
    if unsafe { libc::kill(pid, 0) } != 0 {
        return false;
    }
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => !stat.rsplit_once(')').is_some_and(|(_, rest)| rest.trim_start().starts_with('Z')),
        Err(_) => true,
    }
}

/// 等 pid 退出;等到就返回 true,超时返回 false。
fn wait_gone(pid: i32, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if !process_alive(pid) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(TERM_POLL);
    }
}

/// 先 SIGTERM,宽限期内还不退就 SIGKILL。上一轮留下的孤儿进程与自己的子进程走同一条路。
fn terminate(pid: i32) {
    if unsafe { libc::kill(pid, libc::SIGTERM) } != 0 {
        return;
    }
    if wait_gone(pid, TERM_GRACE) {
        return;
    }
    unsafe { libc::kill(pid, libc::SIGKILL) };
    wait_gone(pid, KILL_GRACE);
}

/// 上一轮留下的 pid 文件:进程还活着、名字是 llama-server 才终止;之后文件一律删掉。
/// pid ≤ 1、进程已死、进程名不是 llama-server 的,只删文件,一个信号都不发。
fn reap_stale_slot(pid_file: &Path) {
    let pid = std::fs::read_to_string(pid_file).ok().and_then(|t| t.trim().parse::<i32>().ok());
    if let Some(pid) = pid {
        if pid > 1 && comm_of(pid).as_deref() == Some("llama-server") {
            terminate(pid);
        }
    }
    let _ = std::fs::remove_file(pid_file);
}

/// 两个槽位的状态机。每秒 tick 一次;不自己睡,方便测试控制时间。
pub struct Supervisor<S: Spawner, H: Health> {
    paths: Paths,
    spawner: S,
    health: H,
    system_pid: Option<u32>,
    system_ready: bool,
    system_retry_at: Option<Instant>,
    system_spawn_logged: bool,
    task_pid: Option<u32>,
    task_id: Option<String>,
    task_ready: bool,
    task_failures: u32,
    task_paused_until: Option<Instant>,
    task_missing_logged: Option<String>,
}

impl<S: Spawner, H: Health> Supervisor<S, H> {
    /// 启动时先终止上一轮没退干净的 llama-server(否则新拉起的进程抢不到端口),
    /// 再清掉就绪与 pid 文件,免得状态比事实新。
    pub fn new(paths: Paths, spawner: S, health: H) -> Self {
        for f in [paths.system_pid(), paths.task_pid()] {
            reap_stale_slot(&f);
        }
        for f in [paths.system_ready(), paths.task_ready()] {
            let _ = std::fs::remove_file(f);
        }
        Self {
            paths,
            spawner,
            health,
            system_pid: None,
            system_ready: false,
            system_retry_at: None,
            system_spawn_logged: false,
            task_pid: None,
            task_id: None,
            task_ready: false,
            task_failures: 0,
            task_paused_until: None,
            task_missing_logged: None,
        }
    }

    /// 推进一步;返回这一步要打到控制台的行。
    pub fn tick(&mut self, now: Instant) -> Vec<String> {
        let mut lines = Vec::new();
        self.tick_system(now, &mut lines);
        self.tick_task(now, &mut lines);
        lines
    }

    fn tick_system(&mut self, now: Instant, lines: &mut Vec<String>) {
        let p = self.paths.clone();
        if let Some(pid) = self.system_pid {
            if self.spawner.try_wait(pid).is_some() {
                self.system_pid = None;
                self.system_ready = false;
                let _ = std::fs::remove_file(p.system_ready());
                let _ = std::fs::remove_file(p.system_pid());
                self.system_retry_at = Some(now + SYSTEM_RESTART_DELAY);
            }
        }
        if self.system_pid.is_none() {
            let model = p.model_file("system", "small");
            if !model.exists() || self.system_retry_at.is_some_and(|t| now < t) {
                return;
            }
            let args = vec![
                "-m".into(),
                model.to_string_lossy().into_owned(),
                "--host".into(),
                "127.0.0.1".into(),
                "--port".into(),
                SYSTEM_PORT.to_string(),
                "-t".into(),
                "4".into(),
            ];
            match self.spawner.spawn(&p.llama_bin, &args, &p.llama_log()) {
                Ok(pid) => {
                    self.system_pid = Some(pid);
                    self.system_retry_at = None;
                    self.system_spawn_logged = false;
                    if let Err(e) = write_atomic(&p.system_pid(), &pid.to_string()) {
                        lines.push(write_failed(&p.system_pid(), &e));
                    }
                }
                Err(e) => {
                    self.system_retry_at = Some(now + SYSTEM_RESTART_DELAY);
                    if !self.system_spawn_logged {
                        self.system_spawn_logged = true;
                        lines.push(format!("rongos-model: llama-server 启动失败: {e}"));
                    }
                }
            }
            return;
        }
        if !self.system_ready && self.health.ok(SYSTEM_PORT) {
            // 就绪文件落盘了才算就绪:写不进去就只报一行,下一圈再试。
            match write_atomic(&p.system_ready(), "ready") {
                Ok(()) => {
                    self.system_ready = true;
                    lines.push("rongos: llama-server ready".into());
                }
                Err(e) => lines.push(write_failed(&p.system_ready(), &e)),
            }
        }
    }

    fn tick_task(&mut self, now: Instant, lines: &mut Vec<String>) {
        let p = self.paths.clone();
        let mut desired = store::active_task(&p);
        if let Some(id) = desired.as_deref() {
            if !p.model_file("task", id).exists() {
                if self.task_missing_logged.as_deref() != Some(id) {
                    self.task_missing_logged = Some(id.to_string());
                    lines.push(format!("rongos-model: 任务档 {id} 的模型文件不在,任务槽不启动"));
                }
                desired = None;
            }
        }
        if desired != self.task_id {
            if let Some(pid) = self.task_pid.take() {
                self.spawner.kill(pid);
            }
            let _ = std::fs::remove_file(p.task_ready());
            let _ = std::fs::remove_file(p.task_pid());
            self.task_id = desired.clone();
            self.task_ready = false;
            self.task_failures = 0;
            self.task_paused_until = None;
        }
        let Some(id) = self.task_id.clone() else { return };

        if let Some(pid) = self.task_pid {
            if self.spawner.try_wait(pid).is_some() {
                self.task_pid = None;
                let _ = std::fs::remove_file(p.task_ready());
                let _ = std::fs::remove_file(p.task_pid());
                if self.task_ready {
                    self.task_ready = false;
                    lines.push(format!("rongos-model: 任务槽退出,重启 (id={id})"));
                } else {
                    self.note_task_failure(now, &id, lines, None);
                }
            }
        }

        if self.task_pid.is_none() {
            if self.task_paused_until.is_some_and(|t| now < t) {
                return;
            }
            let args = vec![
                "-m".into(),
                p.model_file("task", &id).to_string_lossy().into_owned(),
                "--host".into(),
                "127.0.0.1".into(),
                "--port".into(),
                TASK_PORT.to_string(),
                "--alias".into(),
                id.clone(),
                "-t".into(),
                cores(),
                "--ctx-size".into(),
                "32768".into(),
                "--jinja".into(),
                "--reasoning".into(),
                "off".into(),
            ];
            match self.spawner.spawn(&p.llama_bin, &args, &p.llama_task_log()) {
                Ok(pid) => {
                    self.task_pid = Some(pid);
                    if let Err(e) = write_atomic(&p.task_pid(), &pid.to_string()) {
                        lines.push(write_failed(&p.task_pid(), &e));
                    }
                }
                Err(e) => {
                    let e = e.to_string();
                    self.note_task_failure(now, &id, lines, Some(&e));
                }
            }
            return;
        }

        if !self.task_ready && self.health.ok(TASK_PORT) {
            // 就绪文件落盘了才算就绪:写不进去就只报一行,下一圈再试。
            match write_atomic(&p.task_ready(), &id) {
                Ok(()) => {
                    self.task_ready = true;
                    self.task_failures = 0;
                    lines.push(format!("rongos: task model ready (id={id})"));
                }
                Err(e) => lines.push(write_failed(&p.task_ready(), &e)),
            }
        }
    }

    /// 任务槽启动失败记一次:满 TASK_FAIL_LIMIT 就暂停 TASK_PAUSE,否则只报这一次。
    /// cause 是 spawn 给的错误(有就跟在行尾);没拉起来就退出的那一路没有 cause。
    fn note_task_failure(&mut self, now: Instant, id: &str, lines: &mut Vec<String>, cause: Option<&str>) {
        self.task_failures += 1;
        if self.task_failures >= TASK_FAIL_LIMIT {
            self.task_paused_until = Some(now + TASK_PAUSE);
            lines.push(format!(
                "rongos-model: 任务槽连续 {TASK_FAIL_LIMIT} 次启动失败,暂停 5 分钟 (id={id})"
            ));
        } else {
            match cause {
                Some(e) => lines.push(format!("rongos-model: 任务槽启动失败 (id={id},第 {} 次): {e}", self.task_failures)),
                None => lines.push(format!("rongos-model: 任务槽启动失败 (id={id},第 {} 次)", self.task_failures)),
            }
        }
    }

    /// 停机:杀掉两个槽位的 llama-server,删掉自己写的四个运行态文件。
    pub fn shutdown(&mut self) {
        if let Some(pid) = self.system_pid.take() {
            self.spawner.kill(pid);
        }
        if let Some(pid) = self.task_pid.take() {
            self.spawner.kill(pid);
        }
        for f in [self.paths.system_ready(), self.paths.task_ready(), self.paths.system_pid(), self.paths.task_pid()] {
            let _ = std::fs::remove_file(f);
        }
    }
}

/// SIGTERM / SIGINT 只置这个标志;真正的清理在守护循环里做(信号处理函数里不做 I/O)。
static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_stop(_sig: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

fn install_stop_handlers() {
    let handler = on_stop as *const () as libc::sighandler_t;
    unsafe {
        libc::signal(libc::SIGTERM, handler);
        libc::signal(libc::SIGINT, handler);
    }
}

/// 守护循环的一圈:该停就停机并返回 true;否则推进一步、把新行打给 out,返回 false。
fn cycle<S: Spawner, H: Health>(sup: &mut Supervisor<S, H>, out: &mut dyn Write, now: Instant) -> bool {
    if STOP.load(Ordering::Relaxed) {
        sup.shutdown();
        return true;
    }
    for line in sup.tick(now) {
        let _ = writeln!(out, "{line}");
    }
    let _ = out.flush();
    false
}

/// 守护循环:每秒推进一步,把新行打到标准输出(镜像里是串口控制台,用户态是 journal)。
/// SIGTERM / SIGINT 到来后,下一圈开头就停机:杀掉两个 llama-server、删掉四个运行态文件、以 0 退出。
pub fn run(paths: Paths) -> ! {
    let _ = std::fs::create_dir_all(&paths.run_dir);
    let _ = std::fs::create_dir_all(&paths.log_dir);
    install_stop_handlers();
    let mut sup = Supervisor::new(paths, ProcSpawner::default(), HttpHealth::new());
    let mut out = std::io::stdout();
    while !cycle(&mut sup, &mut out, Instant::now()) {
        std::thread::sleep(Duration::from_secs(1));
    }
    std::process::exit(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[derive(Default)]
    struct FakeSpawner {
        next: u32,
        alive: HashMap<u32, bool>,
        calls: Vec<(PathBuf, Vec<String>)>,
        killed: Vec<u32>,
        fail: bool,
    }

    impl Spawner for FakeSpawner {
        fn spawn(&mut self, bin: &Path, args: &[String], _log: &Path) -> std::io::Result<u32> {
            if self.fail {
                return Err(std::io::Error::new(std::io::ErrorKind::Other, "boom"));
            }
            self.calls.push((bin.to_path_buf(), args.to_vec()));
            let pid = 100 + self.next;
            self.next += 1;
            self.alive.insert(pid, true);
            Ok(pid)
        }

        fn try_wait(&mut self, pid: u32) -> Option<i32> {
            if *self.alive.get(&pid).unwrap_or(&false) {
                None
            } else {
                Some(0)
            }
        }

        fn kill(&mut self, pid: u32) {
            self.killed.push(pid);
            self.alive.insert(pid, false);
        }
    }

    #[derive(Default)]
    struct FakeHealth {
        system: bool,
        task: bool,
    }

    impl Health for FakeHealth {
        fn ok(&self, port: u16) -> bool {
            if port == SYSTEM_PORT {
                self.system
            } else {
                self.task
            }
        }
    }

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rongos-model-serve-{tag}-{}", std::process::id()));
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

    fn touch(path: &Path) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, b"gguf").unwrap();
    }

    /// 「写 <路径> 失败」诊断行的开头(后面跟的是 io 错误)。
    fn write_fail_prefix(path: &Path) -> String {
        format!("rongos-model: 写 {} 失败", path.display())
    }

    /// 临时目录里放一份 `sleep` 的拷贝;文件名就是它的 /proc/<pid>/comm。
    fn sleep_copy(dir: &Path, name: &str) -> PathBuf {
        let src = ["/bin/sleep", "/usr/bin/sleep"].into_iter().map(Path::new).find(|p| p.exists()).expect("需要 /bin/sleep");
        let bin = dir.join(name);
        std::fs::copy(src, &bin).unwrap();
        bin
    }

    #[test]
    fn sleep_helper_main() {
        let Ok(name) = std::env::var("RONGOS_SLEEP_COMM") else { return };
        #[cfg(target_os = "linux")]
        std::fs::write(format!("/proc/{}/comm", std::process::id()), &name).unwrap();
        let _ = name;
        std::thread::sleep(Duration::from_secs(300));
    }

    /// 拉起一个跑 300 秒、/proc/<pid>/comm 为 name 的假进程:不依赖 /bin/sleep,
    /// 避免 Ubuntu 等发行版把 multicall coreutils 拷成别的名字后因 argv[0] 未知立即退出。
    fn helper(_dir: &Path, name: &str) -> std::process::Child {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "serve::tests::sleep_helper_main"])
            .env("RONGOS_SLEEP_COMM", name)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while comm_of(child.id() as i32).as_deref() != Some(name) {
            assert!(Instant::now() < deadline, "pid {} 的 comm 没变成 {name}", child.id());
            std::thread::sleep(Duration::from_millis(10));
        }
        child
    }

    #[test]
    fn system_slot_spawns_with_exact_args_and_waits_for_health() {
        let d = tmp("system");
        let t0 = Instant::now();
        let mut sup = Supervisor::new(paths(&d), FakeSpawner::default(), FakeHealth::default());
        assert!(sup.tick(t0).is_empty(), "没有模型文件就不拉起");
        assert!(sup.spawner.calls.is_empty());

        touch(&d.join("models/model.gguf"));
        assert!(sup.tick(t0).is_empty(), "没就绪前不报 ready");
        assert_eq!(sup.spawner.calls.len(), 1);
        let (bin, args) = &sup.spawner.calls[0];
        assert_eq!(bin, &d.join("models/bin/llama-server"));
        assert_eq!(
            args,
            &["-m", d.join("models/model.gguf").to_str().unwrap(), "--host", "127.0.0.1", "--port", "8901", "-t", "4"]
        );
        assert!(d.join("run/system.pid").exists());
        assert!(!d.join("run/system.ready").exists());

        sup.health.system = true;
        assert_eq!(sup.tick(t0), ["rongos: llama-server ready"]);
        assert_eq!(std::fs::read_to_string(d.join("run/system.ready")).unwrap(), "ready\n");
        assert!(sup.tick(t0).is_empty(), "就绪只报一次");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn system_slot_restarts_one_second_after_exit() {
        let d = tmp("restart");
        let t0 = Instant::now();
        touch(&d.join("models/model.gguf"));
        let mut sup = Supervisor::new(paths(&d), FakeSpawner::default(), FakeHealth { system: true, task: false });
        sup.tick(t0);
        let pid = sup.system_pid.unwrap();
        sup.spawner.alive.insert(pid, false);
        assert!(sup.tick(t0).is_empty());
        assert!(!d.join("run/system.ready").exists());
        assert!(!d.join("run/system.pid").exists());
        assert_eq!(sup.spawner.calls.len(), 1, "退出后 1 秒内不重启");
        sup.tick(t0 + Duration::from_secs(1));
        assert_eq!(sup.spawner.calls.len(), 2);
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn system_spawn_failure_is_logged_once_per_streak() {
        let d = tmp("spawnfail");
        let t0 = Instant::now();
        touch(&d.join("models/model.gguf"));
        let mut sup = Supervisor::new(paths(&d), FakeSpawner { fail: true, ..Default::default() }, FakeHealth::default());
        let lines = sup.tick(t0);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("llama-server 启动失败"), "{lines:?}");
        assert!(sup.tick(t0 + Duration::from_secs(1)).is_empty(), "同一串失败只报一次");
        assert!(sup.tick(t0 + Duration::from_secs(2)).is_empty());
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn task_slot_spawns_only_for_active_task_with_exact_args() {
        let d = tmp("task");
        let t0 = Instant::now();
        touch(&d.join("models/8b/model.gguf"));
        let mut sup = Supervisor::new(paths(&d), FakeSpawner::default(), FakeHealth::default());
        assert!(sup.tick(t0).is_empty(), "没有 active-task 就不拉起");
        assert!(sup.spawner.calls.is_empty());

        std::fs::write(d.join("models/active-task"), "8b\n").unwrap();
        assert!(sup.tick(t0).is_empty());
        assert_eq!(sup.spawner.calls.len(), 1);
        let args = &sup.spawner.calls[0].1;
        assert_eq!(args[0], "-m");
        assert_eq!(args[1], d.join("models/8b/model.gguf").to_str().unwrap());
        assert_eq!(&args[2..9], &["--host", "127.0.0.1", "--port", "8902", "--alias", "8b", "-t"]);
        assert!(args[9].parse::<usize>().unwrap() >= 1);
        assert_eq!(&args[10..], &["--ctx-size", "32768", "--jinja", "--reasoning", "off"]);
        assert!(d.join("run/task.pid").exists());
        assert!(!d.join("run/task.ready").exists());

        sup.health.task = true;
        assert_eq!(sup.tick(t0), ["rongos: task model ready (id=8b)"]);
        assert_eq!(std::fs::read_to_string(d.join("run/task.ready")).unwrap(), "8b\n");

        std::fs::write(d.join("models/active-task"), "ghost\n").unwrap();
        let lines = sup.tick(t0);
        assert!(lines.iter().any(|l| l.contains("ghost") && l.contains("模型文件不在")), "{lines:?}");
        assert_eq!(sup.spawner.killed.len(), 1, "换档要杀掉旧进程");
        assert!(!d.join("run/task.ready").exists());
        assert!(!d.join("run/task.pid").exists());
        assert!(sup.tick(t0).is_empty(), "模型文件不在只报一次");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn task_slot_pauses_five_minutes_after_three_start_failures() {
        let d = tmp("pause");
        let t0 = Instant::now();
        touch(&d.join("models/8b/model.gguf"));
        std::fs::write(d.join("models/active-task"), "8b\n").unwrap();
        let mut sup = Supervisor::new(paths(&d), FakeSpawner::default(), FakeHealth::default());
        let mut last = Vec::new();
        for _ in 0..3 {
            sup.tick(t0);
            let pid = sup.task_pid.expect("每轮都该拉起一次");
            sup.spawner.alive.insert(pid, false);
            last = sup.tick(t0);
        }
        assert!(last.iter().any(|l| l.contains("暂停 5 分钟")), "{last:?}");
        assert_eq!(sup.spawner.calls.len(), 3);
        sup.tick(t0 + Duration::from_secs(299));
        assert_eq!(sup.spawner.calls.len(), 3, "暂停期内不重试");
        sup.tick(t0 + Duration::from_secs(301));
        assert_eq!(sup.spawner.calls.len(), 4);
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn exit_after_ready_is_not_a_failure_and_restarts_at_once() {
        let d = tmp("exitready");
        let t0 = Instant::now();
        touch(&d.join("models/8b/model.gguf"));
        std::fs::write(d.join("models/active-task"), "8b\n").unwrap();
        let mut sup = Supervisor::new(paths(&d), FakeSpawner::default(), FakeHealth { system: false, task: true });
        sup.tick(t0); // 拉起
        sup.tick(t0); // 探活 → 就绪
        assert!(d.join("run/task.ready").exists());
        let pid = sup.task_pid.unwrap();
        sup.spawner.alive.insert(pid, false);
        let lines = sup.tick(t0);
        assert!(lines.iter().any(|l| l.contains("任务槽退出,重启")), "{lines:?}");
        assert!(!d.join("run/task.ready").exists());
        assert_eq!(sup.spawner.calls.len(), 2);
        assert_eq!(sup.task_failures, 0);
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn system_ready_write_failure_defers_the_ready_line_until_the_write_lands() {
        let d = tmp("sysreadyfail");
        let t0 = Instant::now();
        touch(&d.join("models/model.gguf"));
        let mut sup = Supervisor::new(paths(&d), FakeSpawner::default(), FakeHealth { system: true, task: false });
        assert!(sup.tick(t0).is_empty(), "先拉起");

        // 原子写的临时路径被一个目录堵住:write_atomic 必然失败,与 uid、umask 无关。
        std::fs::create_dir_all(d.join("run/system.ready.tmp")).unwrap();
        let lines = sup.tick(t0);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].starts_with(&write_fail_prefix(&d.join("run/system.ready"))), "{lines:?}");
        assert!(!sup.system_ready, "没落盘就不算就绪");
        assert!(!d.join("run/system.ready").exists());

        std::fs::remove_dir_all(d.join("run/system.ready.tmp")).unwrap();
        assert_eq!(sup.tick(t0), ["rongos: llama-server ready"], "下一圈重试");
        assert_eq!(std::fs::read_to_string(d.join("run/system.ready")).unwrap(), "ready\n");
        assert!(sup.tick(t0).is_empty(), "就绪只报一次");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn task_ready_write_failure_defers_the_ready_line_until_the_write_lands() {
        let d = tmp("taskreadyfail");
        let t0 = Instant::now();
        touch(&d.join("models/8b/model.gguf"));
        std::fs::write(d.join("models/active-task"), "8b\n").unwrap();
        let mut sup = Supervisor::new(paths(&d), FakeSpawner::default(), FakeHealth { system: false, task: true });
        assert!(sup.tick(t0).is_empty(), "先拉起");

        std::fs::create_dir_all(d.join("run/task.ready.tmp")).unwrap();
        let lines = sup.tick(t0);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].starts_with(&write_fail_prefix(&d.join("run/task.ready"))), "{lines:?}");
        assert!(!sup.task_ready, "没落盘就不算就绪");
        assert!(!d.join("run/task.ready").exists());

        std::fs::remove_dir_all(d.join("run/task.ready.tmp")).unwrap();
        assert_eq!(sup.tick(t0), ["rongos: task model ready (id=8b)"], "下一圈重试");
        assert_eq!(std::fs::read_to_string(d.join("run/task.ready")).unwrap(), "8b\n");
        assert!(sup.tick(t0).is_empty(), "就绪只报一次");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn pid_write_failure_is_reported_and_does_not_block_readiness() {
        let d = tmp("pidfail");
        let t0 = Instant::now();
        touch(&d.join("models/model.gguf"));
        touch(&d.join("models/8b/model.gguf"));
        std::fs::write(d.join("models/active-task"), "8b\n").unwrap();
        std::fs::create_dir_all(d.join("run/system.pid.tmp")).unwrap();
        std::fs::create_dir_all(d.join("run/task.pid.tmp")).unwrap();
        let mut sup = Supervisor::new(paths(&d), FakeSpawner::default(), FakeHealth { system: true, task: true });
        let lines = sup.tick(t0);
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].starts_with(&write_fail_prefix(&d.join("run/system.pid"))), "{lines:?}");
        assert!(lines[1].starts_with(&write_fail_prefix(&d.join("run/task.pid"))), "{lines:?}");
        assert!(sup.system_pid.is_some() && sup.task_pid.is_some(), "两个进程照常拉起");
        assert!(!d.join("run/system.pid").exists() && !d.join("run/task.pid").exists());

        assert_eq!(sup.tick(t0), ["rongos: llama-server ready", "rongos: task model ready (id=8b)"]);
        assert_eq!(std::fs::read_to_string(d.join("run/system.ready")).unwrap(), "ready\n");
        assert_eq!(std::fs::read_to_string(d.join("run/task.ready")).unwrap(), "8b\n");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "requires Linux /proc comm process identity")]
    fn startup_cleanup_terminates_only_a_live_llama_server() {
        let d = tmp("stale");
        let p = paths(&d);
        std::fs::create_dir_all(&p.run_dir).unwrap();
        let mut live = helper(&d, "llama-server");
        let mut other = helper(&d, "not-llama");
        let mut gone = helper(&d, "gone");
        gone.kill().unwrap();
        gone.wait().unwrap();
        std::fs::write(p.system_pid(), format!("{}\n", live.id())).unwrap();
        std::fs::write(p.task_pid(), format!("{}\n", other.id())).unwrap();
        std::fs::write(p.system_ready(), "ready\n").unwrap();
        std::fs::write(p.task_ready(), "8b\n").unwrap();

        let _sup = Supervisor::new(p.clone(), FakeSpawner::default(), FakeHealth::default());
        let deadline = Instant::now() + Duration::from_secs(2);
        let live_status = loop {
            if let Some(status) = live.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < deadline, "活着的 llama-server 必须先被终止");
            std::thread::sleep(Duration::from_millis(10));
        };
        assert!(live_status.code().is_none(), "活着的 llama-server 应被信号终止,实际退出状态: {live_status}");
        assert!(other.try_wait().unwrap().is_none(), "进程名不是 llama-server 的一个信号都不该收到");
        for f in [p.system_ready(), p.task_ready(), p.system_pid(), p.task_pid()] {
            assert!(!f.exists(), "{} 该被清掉", f.display());
        }

        // 进程已死、pid ≤ 1:只删文件,不发信号。
        std::fs::write(p.system_pid(), format!("{}\n", gone.id())).unwrap();
        std::fs::write(p.task_pid(), "1\n").unwrap();
        let _sup = Supervisor::new(p.clone(), FakeSpawner::default(), FakeHealth::default());
        assert!(!p.system_pid().exists() && !p.task_pid().exists());
        assert!(!process_alive(gone.id() as i32));

        other.kill().unwrap();
        other.wait().unwrap();
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn stop_flag_kills_both_children_and_removes_runtime_files() {
        let d = tmp("stop");
        let t0 = Instant::now();
        touch(&d.join("models/model.gguf"));
        touch(&d.join("models/8b/model.gguf"));
        std::fs::write(d.join("models/active-task"), "8b\n").unwrap();
        STOP.store(false, Ordering::Relaxed);
        let mut sup = Supervisor::new(paths(&d), FakeSpawner::default(), FakeHealth { system: true, task: true });
        let mut out = Vec::new();
        assert!(!cycle(&mut sup, &mut out, t0), "没置停机标志就接着跑");
        assert!(!cycle(&mut sup, &mut out, t0));
        assert_eq!(
            String::from_utf8(out).unwrap().lines().collect::<Vec<_>>(),
            ["rongos: llama-server ready", "rongos: task model ready (id=8b)"]
        );
        let (system_pid, task_pid) = (sup.system_pid.unwrap(), sup.task_pid.unwrap());
        assert!(d.join("run/system.ready").exists() && d.join("run/task.ready").exists());

        STOP.store(true, Ordering::Relaxed);
        let mut quiet = Vec::new();
        let stopped = cycle(&mut sup, &mut quiet, t0);
        STOP.store(false, Ordering::Relaxed);
        assert!(stopped, "置了停机标志就停机");
        assert!(quiet.is_empty(), "停机这一圈不打行");
        assert_eq!(sup.spawner.killed, [system_pid, task_pid], "两个槽位的子进程都要杀");
        for f in ["system.ready", "task.ready", "system.pid", "task.pid"] {
            assert!(!d.join("run").join(f).exists(), "{f} 该删掉");
        }
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn task_spawn_error_counts_toward_the_pause() {
        let d = tmp("taskerr");
        let t0 = Instant::now();
        touch(&d.join("models/8b/model.gguf"));
        std::fs::write(d.join("models/active-task"), "8b\n").unwrap();
        let mut sup = Supervisor::new(paths(&d), FakeSpawner { fail: true, ..Default::default() }, FakeHealth::default());
        for n in 1..3 {
            assert_eq!(sup.tick(t0), [format!("rongos-model: 任务槽启动失败 (id=8b,第 {n} 次): boom")]);
            assert_eq!(sup.task_failures, n);
            assert!(sup.task_pid.is_none());
        }
        assert_eq!(sup.tick(t0), ["rongos-model: 任务槽连续 3 次启动失败,暂停 5 分钟 (id=8b)"]);
        assert!(sup.spawner.calls.is_empty(), "拉起失败不记成功调用");
        assert!(sup.tick(t0 + Duration::from_secs(299)).is_empty(), "暂停期内不重试");
        assert_eq!(sup.task_failures, 3);
        assert_eq!(
            sup.tick(t0 + Duration::from_secs(301)),
            ["rongos-model: 任务槽连续 3 次启动失败,暂停 5 分钟 (id=8b)"]
        );
        assert_eq!(sup.task_failures, 4, "暂停期过了再试一次");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn proc_spawner_terminates_and_reaps_a_real_child() {
        let d = tmp("prockill");
        let bin = sleep_copy(&d, "llama-server");
        let mut spawner = ProcSpawner::default();
        let pid = spawner.spawn(&bin, &["300".to_string()], &d.join("llama.log")).unwrap();
        assert!(process_alive(pid as i32), "刚拉起的子进程在跑");
        assert!(spawner.try_wait(pid).is_none());
        spawner.kill(pid);
        assert!(!process_alive(pid as i32), "SIGTERM 之后进程已退出并被回收");
        assert!(spawner.try_wait(pid).is_none(), "kill 过的子进程已从表里摘掉");
        std::fs::remove_dir_all(&d).ok();
    }
}
