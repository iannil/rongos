//! 面向底座 `librongos` 的抽象边界（便于单测 mock 与未来多节点调度演进）

use abi::{AgentInfo, AgentSpec, Aid};
use std::sync::Mutex;

pub trait RuntimeClient: Send + Sync {
    fn spawn(&self, spec: &AgentSpec) -> Result<Aid, String>;
    fn suspend(&self, aid: Aid, deep: bool) -> Result<(), String>;
    fn resume(&self, aid: Aid) -> Result<(), String>;
    fn kill_tree(&self, aid: Aid) -> Result<(), String>;
    fn info(&self, aid: Aid) -> Result<AgentInfo, String>;
    fn list(&self) -> Result<Vec<AgentInfo>, String>;
    fn logs(&self, aid: Aid, tail_lines: usize) -> Result<String, String>;
}

/// 单节点本地运行时客户端：直连本机 `librongos` ABI
#[derive(Default)]
pub struct LocalLibrongosClient;

impl RuntimeClient for LocalLibrongosClient {
    fn spawn(&self, spec: &AgentSpec) -> Result<Aid, String> {
        librongos::spawn(spec).map_err(|e| format!("{e:?}"))
    }

    fn suspend(&self, aid: Aid, deep: bool) -> Result<(), String> {
        librongos::suspend(aid, deep).map_err(|e| format!("{e:?}"))
    }

    fn resume(&self, aid: Aid) -> Result<(), String> {
        librongos::resume(aid).map_err(|e| format!("{e:?}"))
    }

    fn kill_tree(&self, aid: Aid) -> Result<(), String> {
        librongos::kill_tree(aid).map_err(|e| format!("{e:?}"))
    }

    fn info(&self, aid: Aid) -> Result<AgentInfo, String> {
        librongos::info(aid).map_err(|e| format!("{e:?}"))
    }

    fn list(&self) -> Result<Vec<AgentInfo>, String> {
        librongos::list().map_err(|e| format!("{e:?}"))
    }

    fn logs(&self, aid: Aid, tail_lines: usize) -> Result<String, String> {
        librongos::logs(aid, tail_lines).map_err(|e| format!("{e:?}"))
    }
}

/// 内存 Mock 客户端（用于控制面单测与离线验收）
#[derive(Default)]
pub struct MockRuntimeClient {
    pub spawned: Mutex<Vec<AgentSpec>>,
    pub suspended: Mutex<Vec<(Aid, bool)>>,
    pub resumed: Mutex<Vec<Aid>>,
    pub killed_trees: Mutex<Vec<Aid>>,
}

impl RuntimeClient for MockRuntimeClient {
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
        Err(format!("mock info not found: {aid}"))
    }

    fn list(&self) -> Result<Vec<AgentInfo>, String> {
        Ok(vec![])
    }

    fn logs(&self, _aid: Aid, _tail_lines: usize) -> Result<String, String> {
        Ok(String::new())
    }
}
