//! 全部落盘路径与端口常量(规格 §4.3)。

use std::path::{Path, PathBuf};

pub const DEFAULT_ROOT: &str = "/var/lib/rongos/models";
pub const DEFAULT_RUN_DIR: &str = "/run/rongos/models";
pub const DEFAULT_LOG_DIR: &str = "/var/log/rongos";
pub const DEFAULT_GATEWAY_ENV: &str = "/var/lib/rongos/gateway.env";
pub const FALLBACK_GATEWAY_ENV: &str = "/etc/rongos/gateway.env";
pub const DEFAULT_GATEWAY_PID: &str = "/run/rongos/gateway.pid";
pub const SYSTEM_PORT: u16 = 8901;
pub const TASK_PORT: u16 = 8902;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    pub root: PathBuf,
    pub run_dir: PathBuf,
    pub log_dir: PathBuf,
    pub gateway_env: PathBuf,
    pub gateway_pid_file: PathBuf,
    pub llama_bin: PathBuf,
}

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var(name).ok().filter(|s| !s.is_empty()).map(PathBuf::from)
}

fn default_gateway_env() -> PathBuf {
    if Path::new(DEFAULT_GATEWAY_ENV).exists() {
        DEFAULT_GATEWAY_ENV.into()
    } else {
        FALLBACK_GATEWAY_ENV.into()
    }
}

impl Paths {
    pub fn new(
        root: PathBuf,
        run_dir: PathBuf,
        log_dir: PathBuf,
        gateway_env: PathBuf,
        gateway_pid_file: PathBuf,
        llama_bin: PathBuf,
    ) -> Self {
        Self { root, run_dir, log_dir, gateway_env, gateway_pid_file, llama_bin }
    }

    pub fn from_env() -> Self {
        let root = env_path("RONGOS_MODEL_ROOT").unwrap_or_else(|| DEFAULT_ROOT.into());
        let run_dir = env_path("RONGOS_MODEL_RUN_DIR").unwrap_or_else(|| DEFAULT_RUN_DIR.into());
        let log_dir = env_path("RONGOS_MODEL_LOG_DIR").unwrap_or_else(|| DEFAULT_LOG_DIR.into());
        let gateway_env = env_path("RONGOS_GATEWAY_ENV").unwrap_or_else(default_gateway_env);
        let gateway_pid_file = env_path("RONGOS_LLM_PID_FILE").unwrap_or_else(|| DEFAULT_GATEWAY_PID.into());
        let llama_bin = env_path("RONGOS_LLAMA_BIN").unwrap_or_else(|| root.join("bin/llama-server"));
        Self::new(root, run_dir, log_dir, gateway_env, gateway_pid_file, llama_bin)
    }

    /// `--root`:换根目录,llama-server 跟着根走。
    pub fn with_root(mut self, root: PathBuf) -> Self {
        self.llama_bin = root.join("bin/llama-server");
        self.root = root;
        self
    }

    pub fn with_gateway_env(mut self, p: PathBuf) -> Self {
        self.gateway_env = p;
        self
    }

    /// 系统档在根上,任务档在 `<root>/<id>/` 下。
    pub fn model_file(&self, slot: &str, id: &str) -> PathBuf {
        if slot == "system" {
            self.root.join("model.gguf")
        } else {
            self.root.join(id).join("model.gguf")
        }
    }

    pub fn part_file(&self, slot: &str, id: &str) -> PathBuf {
        self.model_file(slot, id).with_extension("gguf.part")
    }

    pub fn sha_file(&self, slot: &str, id: &str) -> PathBuf {
        self.model_file(slot, id).with_extension("sha256")
    }

    pub fn active_task(&self) -> PathBuf {
        self.root.join("active-task")
    }

    pub fn system_ready(&self) -> PathBuf {
        self.run_dir.join("system.ready")
    }

    pub fn task_ready(&self) -> PathBuf {
        self.run_dir.join("task.ready")
    }

    pub fn system_pid(&self) -> PathBuf {
        self.run_dir.join("system.pid")
    }

    pub fn task_pid(&self) -> PathBuf {
        self.run_dir.join("task.pid")
    }

    pub fn model_log(&self) -> PathBuf {
        self.log_dir.join("model.log")
    }

    pub fn llama_log(&self) -> PathBuf {
        self.log_dir.join("llama.log")
    }

    pub fn llama_task_log(&self) -> PathBuf {
        self.log_dir.join("llama-task.log")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p() -> Paths {
        Paths::new("/r".into(), "/run".into(), "/log".into(), "/g.env".into(), "/g.pid".into(), "/r/bin/llama-server".into())
    }

    #[test]
    fn system_and_task_layout() {
        let p = p();
        assert_eq!(p.model_file("system", "small"), PathBuf::from("/r/model.gguf"));
        assert_eq!(p.model_file("task", "8b"), PathBuf::from("/r/8b/model.gguf"));
        assert_eq!(p.part_file("system", "small"), PathBuf::from("/r/model.gguf.part"));
        assert_eq!(p.part_file("task", "8b"), PathBuf::from("/r/8b/model.gguf.part"));
        assert_eq!(p.sha_file("task", "8b"), PathBuf::from("/r/8b/model.sha256"));
        assert_eq!(p.active_task(), PathBuf::from("/r/active-task"));
        assert_eq!(p.system_ready(), PathBuf::from("/run/system.ready"));
        assert_eq!(p.task_ready(), PathBuf::from("/run/task.ready"));
        assert_eq!(p.system_pid(), PathBuf::from("/run/system.pid"));
        assert_eq!(p.task_pid(), PathBuf::from("/run/task.pid"));
        assert_eq!(p.model_log(), PathBuf::from("/log/model.log"));
        assert_eq!(p.llama_log(), PathBuf::from("/log/llama.log"));
        assert_eq!(p.llama_task_log(), PathBuf::from("/log/llama-task.log"));
    }

    #[test]
    fn root_override_repoints_llama_bin() {
        let q = p().with_root("/other".into());
        assert_eq!(q.root, PathBuf::from("/other"));
        assert_eq!(q.llama_bin, PathBuf::from("/other/bin/llama-server"));
        assert_eq!(q.model_file("task", "8b"), PathBuf::from("/other/8b/model.gguf"));
        let e = p().with_gateway_env("/x/y.env".into());
        assert_eq!(e.gateway_env, PathBuf::from("/x/y.env"));
        assert_eq!(e.root, PathBuf::from("/r"));
    }
}
