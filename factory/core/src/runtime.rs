//! 面向底座 `librongos` 的抽象边界（便于单测 mock 与未来多节点调度演进）

use abi::{AgentInfo, AgentSpec, AgentState, Aid, ExitReason, ExitStatus};
pub use librongos::{control_deadline, with_control_deadline};
use std::collections::BTreeMap;
use std::sync::{Condvar, Mutex};

/// 只有运行时明确确认没有启动才能撤销预留；连接错误或未知错误一律保留占用。
pub enum SpawnFailure {
    Rejected(String),
    Unknown(String),
}

pub trait RuntimeClient: Send + Sync {
    fn spawn_checked(&self, spec: &AgentSpec) -> Result<Aid, SpawnFailure> {
        self.spawn(spec).map_err(SpawnFailure::Unknown)
    }
    /// Materialize the one local read-only root. Unknown transports cannot run previews.
    fn preview_mounts(&self, _input:&crate::preview_input::Input)->Result<Vec<abi::MountSpec>,String>{
        Err("runtime does not support isolated preview inputs".into())
    }
    fn spawn(&self, spec: &AgentSpec) -> Result<Aid, String>;
    fn suspend(&self, aid: Aid, deep: bool) -> Result<(), String>;
    fn resume(&self, aid: Aid) -> Result<(), String>;
    fn kill_tree(&self, aid: Aid) -> Result<(), String>;
    fn info(&self, aid: Aid) -> Result<AgentInfo, String>;
    fn list(&self) -> Result<Vec<AgentInfo>, String>;
    fn logs(&self, aid: Aid, tail_lines: usize) -> Result<String, String>;
    /// 阻塞到 Agent 退出并返回退出状态。底座的僵尸记录只保留 10 秒且被一次 `wait` 回收，
    /// 调用方必须自己保存结果。
    fn wait(&self, aid: Aid) -> Result<ExitStatus, String>;
}

/// 单节点本地运行时客户端：直连本机 `librongos` ABI
#[derive(Default)]
pub struct LocalLibrongosClient;

/// `librongos::AbiError` 转成 `RuntimeClient` 的错误文本。
/// `wait_error_is_transient` 依赖这里的 `{e:?}` 形状，改格式必须同步改它和它的测试。
fn abi_error_text(e: librongos::AbiError) -> String {
    format!("{e:?}")
}

impl RuntimeClient for LocalLibrongosClient {
    fn spawn_checked(&self, spec: &AgentSpec) -> Result<Aid, SpawnFailure> {
        librongos::spawn(spec).map_err(|e| match e {
            librongos::AbiError::Io(_) => SpawnFailure::Unknown(abi_error_text(e)),
            _ => SpawnFailure::Rejected(abi_error_text(e)),
        })
    }

    fn preview_mounts(&self, input:&crate::preview_input::Input)->Result<Vec<abi::MountSpec>,String>{
        Ok(vec![input.local_mount()?])
    }
    fn spawn(&self, spec: &AgentSpec) -> Result<Aid, String> {
        librongos::spawn(spec).map_err(abi_error_text)
    }

    fn suspend(&self, aid: Aid, deep: bool) -> Result<(), String> {
        librongos::suspend(aid, deep).map_err(abi_error_text)
    }

    fn resume(&self, aid: Aid) -> Result<(), String> {
        librongos::resume(aid).map_err(abi_error_text)
    }

    fn kill_tree(&self, aid: Aid) -> Result<(), String> {
        librongos::kill_tree(aid).map_err(abi_error_text)
    }

    fn info(&self, aid: Aid) -> Result<AgentInfo, String> {
        librongos::info(aid).map_err(abi_error_text)
    }

    fn list(&self) -> Result<Vec<AgentInfo>, String> {
        librongos::list().map_err(abi_error_text)
    }

    fn logs(&self, aid: Aid, tail_lines: usize) -> Result<String, String> {
        librongos::logs(aid, tail_lines).map_err(abi_error_text)
    }

    fn wait(&self, aid: Aid) -> Result<ExitStatus, String> {
        librongos::wait(aid).map_err(abi_error_text)
    }
}

/// `wait` 的错误文本是否属于"底座暂时不可达"（连接失败、读写中断），值得重试。
/// `LocalLibrongosClient` 经 `abi_error_text` 把 `librongos::AbiError` 用 `{e:?}` 转成字符串：
/// `Io("…")` 是暂时性错误；`NoSuchAgent` / `Permission` / `Invalid` / `Again` 是终局错误。
pub fn wait_error_is_transient(msg: &str) -> bool {
    msg.starts_with("Io(")
}

/// 内存 Mock 客户端（用于控制面单测与离线验收）
#[derive(Default)]
pub struct MockRuntimeClient {
    pub spawned: Mutex<Vec<AgentSpec>>,
    pub suspended: Mutex<Vec<(Aid, bool)>>,
    pub resumed: Mutex<Vec<Aid>>,
    pub killed_trees: Mutex<Vec<Aid>>,
    /// `info` 的返回表；`wait` 阻塞到表里出现该 aid 的 Zombie 条目
    pub infos: Mutex<BTreeMap<Aid, AgentInfo>>,
    /// `logs` 的返回表
    pub log_texts: Mutex<BTreeMap<Aid, String>>,
    exit_cv: Condvar,
}

impl MockRuntimeClient {
    fn entry(aid: Aid) -> AgentInfo {
        AgentInfo {
            aid,
            parent: 0,
            name: format!("mock-{aid}"),
            state: AgentState::Running,
            quota: abi::Quota::unspecified(),
            pid: None,
            exit: None,
            labels: BTreeMap::new(),
        }
    }

    /// 标记 Agent 以给定退出码结束，并唤醒阻塞在 `wait` 上的线程。
    pub fn exit(&self, aid: Aid, code: i32) {
        let mut g = self.infos.lock().unwrap();
        let mut info = Self::entry(aid);
        info.state = AgentState::Zombie;
        info.exit = Some(ExitStatus { code: Some(code), signal: None, reason: ExitReason::Normal });
        g.insert(aid, info);
        self.exit_cv.notify_all();
    }

    /// 把 Agent 置为指定状态（不写退出状态）。
    pub fn set_state(&self, aid: Aid, state: AgentState) {
        let mut g = self.infos.lock().unwrap();
        let mut info = Self::entry(aid);
        info.state = state;
        g.insert(aid, info);
        self.exit_cv.notify_all();
    }
}

impl RuntimeClient for MockRuntimeClient {
    // No local filesystem or kernel mount in the in-memory transport.
    fn preview_mounts(&self, _input:&crate::preview_input::Input)->Result<Vec<abi::MountSpec>,String>{Ok(Vec::new())}
    fn spawn(&self, spec: &AgentSpec) -> Result<Aid, String> {
        let mut g = self.spawned.lock().unwrap();
        g.push(spec.clone());
        Ok(g.len() as Aid)
    }

    fn suspend(&self, aid: Aid, deep: bool) -> Result<(), String> {
        self.suspended.lock().unwrap().push((aid, deep));
        Ok(())
    }

    fn resume(&self, aid: Aid) -> Result<(), String> {
        self.resumed.lock().unwrap().push(aid);
        Ok(())
    }

    fn kill_tree(&self, aid: Aid) -> Result<(), String> {
        self.killed_trees.lock().unwrap().push(aid);
        Ok(())
    }

    fn info(&self, aid: Aid) -> Result<AgentInfo, String> {
        self.infos
            .lock()
            .unwrap()
            .get(&aid)
            .cloned()
            .ok_or_else(|| format!("mock info not found: {aid}"))
    }

    fn list(&self) -> Result<Vec<AgentInfo>, String> {
        Ok(vec![])
    }

    fn logs(&self, aid: Aid, _tail_lines: usize) -> Result<String, String> {
        self.log_texts
            .lock()
            .unwrap()
            .get(&aid)
            .cloned()
            .ok_or_else(|| format!("mock logs not found: {aid}"))
    }

    fn wait(&self, aid: Aid) -> Result<ExitStatus, String> {
        let mut g = self.infos.lock().unwrap();
        loop {
            if let Some(info) = g.get(&aid) {
                if info.state == AgentState::Zombie {
                    if let Some(st) = info.exit {
                        return Ok(st);
                    }
                }
            }
            g = self.exit_cv.wait(g).unwrap();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    #[test]
    fn mock_info_is_unknown_until_exit_and_wait_blocks_until_then() {
        let rt = Arc::new(MockRuntimeClient::default());
        assert!(rt.info(1).is_err(), "没有记录的 aid 视为未知");

        let rt2 = rt.clone();
        let waiter = std::thread::spawn(move || rt2.wait(1));
        std::thread::sleep(Duration::from_millis(50));

        rt.set_state(1, AgentState::Suspended { deep: true });
        assert_eq!(rt.info(1).unwrap().state, AgentState::Suspended { deep: true });

        rt.exit(1, 3);
        let st = waiter.join().unwrap().expect("wait 应返回退出状态");
        assert_eq!(st.code, Some(3));
        assert_eq!(rt.info(1).unwrap().state, AgentState::Zombie);

        rt.log_texts.lock().unwrap().insert(1, "日志".into());
        assert_eq!(rt.logs(1, 40).unwrap(), "日志");
        assert!(rt.logs(2, 40).is_err());
    }

    #[test]
    fn wait_errors_are_split_into_transient_and_final() {
        // 走生产路径上的同一个转换函数 `abi_error_text`（`LocalLibrongosClient` 的每个方法都用它）：
        // 五个变体都钉住。改了它的格式，这个测试必须失败。
        let cases = [
            (librongos::AbiError::Io("Connection refused".into()), true),
            (librongos::AbiError::NoSuchAgent, false),
            (librongos::AbiError::Permission, false),
            (librongos::AbiError::Invalid, false),
            (librongos::AbiError::Again, false),
        ];
        for (e, transient) in cases {
            let msg = abi_error_text(e);
            assert_eq!(wait_error_is_transient(&msg), transient, "{msg}");
        }
    }
}
