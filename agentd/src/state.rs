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
        (Running, Event::Freeze) => Suspended,
        (Suspended, Event::Unfreeze) => Running,
        (New, Event::Terminate) | (Running, Event::Terminate) | (Suspended, Event::Terminate) => Zombie,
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
        assert_eq!(transition(Running, Event::Freeze), Ok(Suspended));
        assert_eq!(transition(Suspended, Event::Unfreeze), Ok(Running));
        for s in [New, Running, Suspended] {
            assert_eq!(transition(s, Event::Terminate), Ok(Zombie));
        }
        assert_eq!(transition(Zombie, Event::Reap), Ok(Dead));
    }

    #[test]
    fn illegal_transitions() {
        assert!(transition(Zombie, Event::Freeze).is_err());
        assert!(transition(Suspended, Event::Start).is_err());
        assert!(transition(Running, Event::Unfreeze).is_err());
        assert!(transition(Dead, Event::Terminate).is_err());
        assert!(transition(Running, Event::Reap).is_err());
    }
}
