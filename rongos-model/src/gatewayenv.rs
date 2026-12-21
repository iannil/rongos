//! gateway.env 的保行读写、原子写,以及给网关发 SIGHUP。

use crate::paths::{DEFAULT_GATEWAY_ENV, FALLBACK_GATEWAY_ENV};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

pub const K_ROUTE: &str = "RONGOS_LLM_ROUTE";
pub const K_LOCAL_UPSTREAM: &str = "RONGOS_LLM_LOCAL_UPSTREAM";
pub const K_LOCAL_MODEL: &str = "RONGOS_LLM_LOCAL_MODEL";
pub const K_PROVIDER: &str = "RONGOS_LLM_PROVIDER";
pub const K_UPSTREAM: &str = "RONGOS_LLM_UPSTREAM";
pub const K_MODEL: &str = "RONGOS_LLM_MODEL";
pub const K_KEY_FILE: &str = "RONGOS_LLM_KEY_FILE";
pub const LOCAL_TASK_URL: &str = "http://127.0.0.1:8902/v1/chat/completions";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnvFile {
    pub lines: Vec<String>,
}

/// 认 `KEY=value`、`export KEY=value`、带单双引号的值;注释与空行返回 None。
fn parse_kv(line: &str) -> Option<(&str, &str)> {
    let t = line.trim();
    if t.is_empty() || t.starts_with('#') {
        return None;
    }
    let t = t.strip_prefix("export ").unwrap_or(t);
    let (k, v) = t.split_once('=')?;
    let k = k.trim();
    if k.is_empty() {
        return None;
    }
    let mut v = v.trim();
    if v.len() >= 2
        && ((v.starts_with('"') && v.ends_with('"')) || (v.starts_with('\'') && v.ends_with('\'')))
    {
        v = &v[1..v.len() - 1];
    }
    Some((k, v))
}

impl EnvFile {
    pub fn parse(text: &str) -> Self {
        Self { lines: text.lines().map(|l| l.trim_end_matches('\r').to_string()).collect() }
    }

    /// 文件不存在当作空;其它读错误照实返回。
    pub fn load(path: &Path) -> std::io::Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(t) => Ok(Self::parse(&t)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e),
        }
    }

    /// 最后一个同名键的值(与 shell `source` 一致)。
    pub fn get(&self, key: &str) -> Option<String> {
        self.lines.iter().rev().find_map(|l| match parse_kv(l) {
            Some((k, v)) if k == key => Some(v.to_string()),
            _ => None,
        })
    }

    /// 第一次出现的位置原地换成 `KEY=value`,其余同名行删掉;没有就追加;None 表示删除该键。
    /// 注释、空行与其它键原样保留。
    pub fn set(&mut self, key: &str, value: Option<&str>) {
        let mut out = Vec::with_capacity(self.lines.len() + 1);
        let mut placed = false;
        for line in self.lines.drain(..) {
            match parse_kv(&line) {
                Some((k, _)) if k == key => {
                    if !placed {
                        if let Some(v) = value {
                            out.push(format!("{key}={v}"));
                            placed = true;
                        }
                    }
                }
                _ => out.push(line),
            }
        }
        if let Some(v) = value {
            if !placed {
                out.push(format!("{key}={v}"));
            }
        }
        self.lines = out;
    }

    /// tmp + fsync + 保留原权限位 + rename。文件不存在时权限取 0600,父目录自动建。
    pub fn write_atomic(&self, path: &Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            if !dir.as_os_str().is_empty() {
                std::fs::create_dir_all(dir)?;
            }
        }
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let tmp = path.with_file_name(format!("{name}.tmp"));
        let mode = std::fs::metadata(path).map(|m| m.permissions().mode() & 0o7777).unwrap_or(0o600);
        {
            let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).open(&tmp)?;
            if self.lines.is_empty() {
                writeln!(f, "# rongos gateway.env(由 rongos-model 维护)")?;
            }
            for l in &self.lines {
                writeln!(f, "{l}")?;
            }
            f.sync_all()?;
        }
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))?;
        std::fs::rename(&tmp, path)
    }
}

/// 任务档激活 / 取消时同步两个本地键;绝不碰 RONGOS_LLM_ROUTE。
pub fn sync_task_keys(env: &mut EnvFile, active: Option<&str>) {
    match active {
        Some(id) => {
            env.set(K_LOCAL_UPSTREAM, Some(LOCAL_TASK_URL));
            env.set(K_LOCAL_MODEL, Some(id));
        }
        None => {
            env.set(K_LOCAL_UPSTREAM, None);
            env.set(K_LOCAL_MODEL, None);
        }
    }
}

fn canonical_or_same(p: &Path) -> PathBuf {
    std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
}

/// 写完 env 文件后提醒:本工具写的文件与正在运行的网关实际读的不是同一个。
/// 读不到网关进程 / 它的 environ 时静默返回(网关没在跑,后续发信号会报退出码 5)。
pub fn warn_if_gateway_reads_another_file(mine: &Path, pid_file: &Path, out: &mut dyn Write) {
    let Ok(text) = std::fs::read_to_string(pid_file) else { return };
    let Ok(pid) = text.trim().parse::<i32>() else { return };
    // 与 signal_gateway 一致:pid ≤ 1 永远不碰(免得读到 PID 1 的 environ)。
    if pid <= 1 {
        return;
    }
    let Ok(environ) = std::fs::read(format!("/proc/{pid}/environ")) else { return };
    // 网关认 RONGOS_LLM_ENV_FILE;没设或空值(网关自己用 nonempty)都按它的缺省规则(data 优先,再 etc)。
    let gw = environ
        .split(|b| *b == 0)
        .filter_map(|e| std::str::from_utf8(e).ok())
        .find_map(|e| e.strip_prefix("RONGOS_LLM_ENV_FILE="))
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            if Path::new(DEFAULT_GATEWAY_ENV).exists() {
                DEFAULT_GATEWAY_ENV.into()
            } else {
                FALLBACK_GATEWAY_ENV.into()
            }
        });
    if canonical_or_same(&gw) == canonical_or_same(mine) {
        return;
    }
    let _ = writeln!(
        out,
        "rongos-model: 警告:网关读的是 {},本工具写的是 {};这次改动不会生效(网关认 RONGOS_LLM_ENV_FILE,本工具认 RONGOS_GATEWAY_ENV)",
        gw.display(),
        mine.display()
    );
}

/// 给网关发 SIGHUP。只认进程名 gateway / rongos-gateway,免得 pid 文件过期时打错人。
pub fn signal_gateway(pid_file: &Path) -> Result<(), String> {
    let text = std::fs::read_to_string(pid_file).map_err(|e| format!("读 {} 失败: {e}", pid_file.display()))?;
    let pid: i32 = text.trim().parse().map_err(|_| format!("{} 的内容不是 pid: {:?}", pid_file.display(), text.trim()))?;
    if pid <= 1 {
        return Err(format!("pid {pid} 不合法"));
    }
    let comm = std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .map_err(|e| format!("网关进程 {pid} 不在运行: {e}"))?;
    let comm = comm.trim();
    if comm != "gateway" && comm != "rongos-gateway" {
        return Err(format!("pid {pid} 的进程名是 {comm:?},不是 gateway"));
    }
    if unsafe { libc::kill(pid, libc::SIGHUP) } != 0 {
        return Err(format!("给 gateway(pid={pid}) 发 SIGHUP 失败: {}", std::io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("rongos-model-env-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn parse_get_and_set_preserve_other_lines() {
        let mut e = EnvFile::parse(
            "# 注释\nRONGOS_GATEWAY_SOCK=/run/x.sock\nexport RONGOS_LLM_ROUTE='remote-only'\n\nRONGOS_LLM_ROUTE=remote-first\n",
        );
        assert_eq!(e.get(K_ROUTE).as_deref(), Some("remote-first"), "同名键后者生效");
        assert_eq!(e.get("RONGOS_GATEWAY_SOCK").as_deref(), Some("/run/x.sock"));
        assert_eq!(e.get("NOPE"), None);
        e.set(K_ROUTE, Some("local-only"));
        assert_eq!(e.get(K_ROUTE).as_deref(), Some("local-only"));
        assert_eq!(e.lines.iter().filter(|l| l.contains("RONGOS_LLM_ROUTE")).count(), 1);
        assert_eq!(e.lines[0], "# 注释");
        assert_eq!(e.lines[1], "RONGOS_GATEWAY_SOCK=/run/x.sock");
        assert_eq!(e.lines[2], "RONGOS_LLM_ROUTE=local-only");
        assert_eq!(e.lines[3], "");
        e.set(K_ROUTE, None);
        assert_eq!(e.get(K_ROUTE), None);
        assert_eq!(e.lines.iter().filter(|l| l.contains("RONGOS_LLM_ROUTE")).count(), 0);
        e.set(K_MODEL, Some("qwen-plus"));
        assert_eq!(e.lines.last().unwrap(), "RONGOS_LLM_MODEL=qwen-plus");
    }

    #[test]
    fn sync_task_keys_writes_and_removes_only_local_keys() {
        let mut e = EnvFile::parse("RONGOS_LLM_ROUTE=local-first\n");
        sync_task_keys(&mut e, Some("8b"));
        assert_eq!(e.get(K_LOCAL_UPSTREAM).as_deref(), Some(LOCAL_TASK_URL));
        assert_eq!(e.get(K_LOCAL_MODEL).as_deref(), Some("8b"));
        assert_eq!(e.get(K_ROUTE).as_deref(), Some("local-first"));
        sync_task_keys(&mut e, None);
        assert_eq!(e.get(K_LOCAL_UPSTREAM), None);
        assert_eq!(e.get(K_LOCAL_MODEL), None);
        assert_eq!(e.get(K_ROUTE).as_deref(), Some("local-first"));
    }

    #[test]
    fn write_atomic_keeps_mode_and_replaces_content() {
        let d = tmp("write");
        let p = d.join("gateway.env");
        std::fs::write(&p, "A=1\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
        let mut e = EnvFile::load(&p).unwrap();
        e.set("B", Some("2"));
        e.write_atomic(&p).unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "A=1\nB=2\n");
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o640);
        assert!(!d.join("gateway.env.tmp").exists());

        let q = d.join("sub/dir/gateway.env");
        EnvFile::default().write_atomic(&q).unwrap();
        assert_eq!(std::fs::read_to_string(&q).unwrap(), "# rongos gateway.env(由 rongos-model 维护)\n");
        assert_eq!(std::fs::metadata(&q).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(EnvFile::load(&d.join("absent")).unwrap(), EnvFile::default());
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "requires Linux /proc gateway process identity")]
    fn signal_refuses_non_gateway_pids() {
        let d = tmp("signal");
        let pid_file = d.join("gateway.pid");
        assert!(signal_gateway(&pid_file).is_err(), "没有 pid 文件必须报错");
        std::fs::write(&pid_file, format!("{}\n", std::process::id())).unwrap();
        let err = signal_gateway(&pid_file).unwrap_err();
        assert!(err.contains("不是 gateway"), "{err}");
        std::fs::write(&pid_file, "not-a-pid\n").unwrap();
        assert!(signal_gateway(&pid_file).is_err());
        std::fs::write(&pid_file, "1\n").unwrap();
        assert!(signal_gateway(&pid_file).is_err(), "pid 1 永远不发");
        std::fs::remove_dir_all(&d).ok();
    }

    // 读 /proc/<pid>/environ,宿主是 macOS 时没有 /proc,所以只在 Linux 上跑。
    #[cfg(target_os = "linux")]
    mod warn {
        use super::*;
        use std::process::{Child, Command, Stdio};

        fn tmp(tag: &str) -> std::path::PathBuf {
            let d = std::env::temp_dir().join(format!("rongos-model-warn-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            d
        }

        /// 起一个 `sleep 30`,environ 里带 RONGOS_LLM_ENV_FILE。
        fn sleeper(env_file: &str) -> Child {
            let mut cmd = Command::new("sleep");
            cmd.arg("30").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
            cmd.env("RONGOS_LLM_ENV_FILE", env_file);
            cmd.spawn().expect("起 sleep 30")
        }

        /// 子进程 exec 之前 /proc/<pid>/environ 还是父进程的;等它换成 exec 后的样子。
        fn wait_for_environ(pid: u32, needle: &str) {
            for _ in 0..300 {
                if let Ok(bytes) = std::fs::read(format!("/proc/{pid}/environ")) {
                    if bytes.windows(needle.len()).any(|w| w == needle.as_bytes()) {
                        return;
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            panic!("子进程 {pid} 的 environ 里一直没出现 {needle}");
        }

        #[test]
        fn warns_when_the_gateway_reads_another_file() {
            let d = tmp("other");
            let mine = d.join("gateway.env");
            let other = d.join("other.env");
            std::fs::write(&mine, "A=1\n").unwrap();
            std::fs::write(&other, "A=1\n").unwrap();
            let mut child = sleeper(other.to_str().unwrap());
            let pid_file = d.join("gateway.pid");
            std::fs::write(&pid_file, format!("{}\n", child.id())).unwrap();
            wait_for_environ(child.id(), &format!("RONGOS_LLM_ENV_FILE={}", other.to_str().unwrap()));

            let mut out = Vec::new();
            warn_if_gateway_reads_another_file(&mine, &pid_file, &mut out);
            let text = String::from_utf8(out).unwrap();
            assert_eq!(text.lines().count(), 1, "{text}");
            assert!(text.starts_with("rongos-model: 警告:网关读的是 "), "{text}");
            assert!(text.contains(other.to_str().unwrap()), "{text}");
            assert!(text.contains(mine.to_str().unwrap()), "{text}");

            let _ = child.kill();
            let _ = child.wait();
            std::fs::remove_dir_all(&d).ok();
        }

        #[test]
        fn silent_when_both_sides_read_the_same_file() {
            let d = tmp("same");
            let mine = d.join("gateway.env");
            std::fs::write(&mine, "A=1\n").unwrap();
            let mut child = sleeper(mine.to_str().unwrap());
            let pid_file = d.join("gateway.pid");
            std::fs::write(&pid_file, format!("{}\n", child.id())).unwrap();
            wait_for_environ(child.id(), &format!("RONGOS_LLM_ENV_FILE={}", mine.to_str().unwrap()));

            let mut out = Vec::new();
            warn_if_gateway_reads_another_file(&mine, &pid_file, &mut out);
            assert!(out.is_empty(), "两边读同一个文件时不该打警告");

            let _ = child.kill();
            let _ = child.wait();
            std::fs::remove_dir_all(&d).ok();
        }

        #[test]
        fn empty_env_file_value_falls_back_to_the_gateway_default() {
            let d = tmp("empty");
            let mine = d.join("gateway.env");
            std::fs::write(&mine, "A=1\n").unwrap();
            // 网关自己用 nonempty():空值等于没设,按它自己的缺省规则取文件。
            let want = if Path::new(DEFAULT_GATEWAY_ENV).exists() {
                DEFAULT_GATEWAY_ENV
            } else {
                FALLBACK_GATEWAY_ENV
            };
            let mut child = sleeper("");
            let pid_file = d.join("gateway.pid");
            std::fs::write(&pid_file, format!("{}\n", child.id())).unwrap();
            // 末尾带 NUL:只认「键 = 空值」这一种形状,不认带值的。
            wait_for_environ(child.id(), "RONGOS_LLM_ENV_FILE=\0");

            let mut out = Vec::new();
            warn_if_gateway_reads_another_file(&mine, &pid_file, &mut out);
            let text = String::from_utf8(out).unwrap();
            assert_eq!(text.lines().count(), 1, "{text}");
            assert!(!text.contains("网关读的是 ,"), "{text}");
            assert!(text.contains(&format!("网关读的是 {want},")), "{text}");

            let _ = child.kill();
            let _ = child.wait();
            std::fs::remove_dir_all(&d).ok();
        }

        #[test]
        fn silent_without_a_pid_file_or_a_live_gateway() {
            let d = tmp("silent");
            let mine = d.join("gateway.env");
            std::fs::write(&mine, "A=1\n").unwrap();
            let pid_file = d.join("gateway.pid");

            let mut out = Vec::new();
            warn_if_gateway_reads_another_file(&mine, &pid_file, &mut out);
            assert!(out.is_empty(), "没有 pid 文件时静默");

            std::fs::write(&pid_file, "not-a-pid\n").unwrap();
            let mut out = Vec::new();
            warn_if_gateway_reads_another_file(&mine, &pid_file, &mut out);
            assert!(out.is_empty(), "pid 解析不出来时静默");

            // pid ≤ 1 永远不碰:与 signal_gateway 一致,pid 文件里写着 1 也不能去读 PID 1 的 environ。
            for bad in ["1", "0", "-1"] {
                std::fs::write(&pid_file, format!("{bad}\n")).unwrap();
                let mut out = Vec::new();
                warn_if_gateway_reads_another_file(&mine, &pid_file, &mut out);
                assert!(out.is_empty(), "pid {bad} 时必须静默");
            }

            // 网关进程已经没了:/proc/<pid>/environ 读不到,静默。
            let other = d.join("other.env");
            std::fs::write(&other, "A=1\n").unwrap();
            let mut child = sleeper(other.to_str().unwrap());
            std::fs::write(&pid_file, format!("{}\n", child.id())).unwrap();
            let _ = child.kill();
            let _ = child.wait();
            let mut out = Vec::new();
            warn_if_gateway_reads_another_file(&mine, &pid_file, &mut out);
            assert!(out.is_empty(), "网关进程没了时静默");

            std::fs::remove_dir_all(&d).ok();
        }
    }
}
