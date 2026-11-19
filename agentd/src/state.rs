//! 生命周期状态机(spec §5)。纯函数,便于穷举测试。

use abi::AgentState;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Start,    // spawn 完成入表
    Freeze,   // 轻量 suspend(SIGSTOP)
    Unfreeze, // resume(SIGCONT)
    Terminate,// 进程退出(被收尸前),无论何种原因
    Reap,     // agent_wait 回收
}

/// 状态转移;非法转移返回 Err(描述)
pub fn transition(cur: AgentState, ev: Event) -> Result<AgentState, String> {
    use AgentState::*;
    let ok = match (cur, ev) {
        (New, Event::Start) => Running,
        (Running, Event::Freeze) => Suspended { deep: false },
        (Suspended { .. }, Event::Unfreeze) => Running,
        (New, Event::Terminate) | (Running, Event::Terminate) | (Suspended { .. }, Event::Terminate) => Zombie,
        // Dead 为终态标记,生产路径 agentd 以移除记录实现(wait 语义),供内核化时对齐 spec §5
        (Zombie, Event::Reap) => Dead,
        _ => return Err(format!("非法转移: {cur:?} --{ev:?}-->")),
    };
    Ok(ok)
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::AgentState::*;

    #[test]
    fn legal_transitions() {
        assert_eq!(transition(New, Event::Start), Ok(Running));
        assert_eq!(transition(Running, Event::Freeze), Ok(Suspended { deep: false }));
        assert_eq!(transition(Suspended { deep: false }, Event::Unfreeze), Ok(Running));
        for s in [New, Running, Suspended { deep: false }, Suspended { deep: true }] {
            assert_eq!(transition(s, Event::Terminate), Ok(Zombie));
        }
        assert_eq!(transition(Zombie, Event::Reap), Ok(Dead));
    }

    #[test]
    fn illegal_transitions() {
        // 表驱动穷举:状态 × 5 事件全组合,逐格断言期望结果
        // (合法 7 格:Start/Freeze/Unfreeze 各 1、Terminate 3、Reap 1;其余非法)
        use Event::{Freeze, Reap, Start, Terminate, Unfreeze};
        for s in [New, Running, Suspended { deep: false }, Suspended { deep: true }, Zombie, Dead] {
            for ev in [Start, Freeze, Unfreeze, Terminate, Reap] {
                let want = match (s, ev) {
                    (New, Start) => Some(Running),
                    (Running, Freeze) => Some(Suspended { deep: false }),
                    (Suspended { .. }, Unfreeze) => Some(Running),
                    (New | Running | Suspended { .. }, Terminate) => Some(Zombie),
                    (Zombie, Reap) => Some(Dead),
                    _ => None,
                };
                match want {
                    Some(next) => assert_eq!(transition(s, ev), Ok(next), "{s:?} --{ev:?}-->"),
                    None => assert!(transition(s, ev).is_err(), "{s:?} --{ev:?}--> 应非法,得到 {:?}", transition(s, ev)),
                }
            }
        }
    }
}
