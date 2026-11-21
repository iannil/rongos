//! health:特权 service agent(spec M5 §3.4)——OS 的智能本身是被治理的 agent。
//! 循环:list 全量 → 采集 RSS/运行时长 → 判定(mock 档固定规则)→ 现有 ABI 处置
//! → sleep。判定规则 v0:RSS 连涨超阈值 → kill_tree;运行久 CPU 低 → suspend deep。
//! 处置与用户敲命令同权同责:自动过 agentd 状态机/配额/SO_PEERCRED,零特权后门。

use abi::AgentInfo;

/// RSS 采集:读 /proc/<pid>/status 的 VmRSS 行(kB)→ 字节;pid 无/读失败 → None
/// (None 不入采样窗,防假单调——短命 agent 的 pid 会在两轮采样间消失)
fn rss_bytes(a: &AgentInfo) -> Option<u64> {
    let pid = a.pid?;
    let text = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("VmRSS:") {
            let kb: u64 = v.split_whitespace().next()?.parse().ok()?;
            return Some(kb * 1024);
        }
    }
    None
}

/// cpu_ms 采集:读 cgroup cpu.stat 的 usage_usec(同 M1 场景 quotas.sh 同源口径)
fn cpu_ms(a: &AgentInfo) -> u64 {
    let dir = format!("/sys/fs/cgroup/agents/{}", a.aid);
    std::fs::read_to_string(format!("{dir}/cpu.stat"))
        .ok()
        .and_then(|s| {
            s.lines().find_map(|l| {
                l.strip_prefix("usage_usec").and_then(|v| v.trim().parse::<u64>().ok())
            })
        })
        .map(|us| us / 1000)
        .unwrap_or(0)
}

fn main() {
    librongos::install_suspend_handler();
    let self_aid = librongos::self_aid().unwrap_or(0);
    println!("[aid={self_aid} health] service agent 启动");
    // 采样窗:aid → 最近 RSS_RISE_N 条 RSS(轮换窗口,VecDeque 语义但 yagni 固定长 Vec)
    let mut windows: std::collections::HashMap<u32, Vec<u64>> = std::collections::HashMap::new();
    // wall 首见轮:aid → 全局轮计数中首次采到该 agent 的轮号。wall_ms 用
    // (当前轮 - 首见轮) × 间隔:agent 从表中消失(None 出窗)时两处一并清除。
    let mut first_seen_round: std::collections::HashMap<u32, u64> = std::collections::HashMap::new();
    let mut round: u64 = 0;
    loop {
        match librongos::list() {
            Ok(agents) => {
                for a in &agents {
                    if a.aid == self_aid {
                        continue; // 自身不判(自 kill 即自杀,规则外)
                    }
                    // RSS 采样入窗(采得到才入窗;None 出窗——短命 agent 清零防假单调)
                    match rss_bytes(a) {
                        Some(rss) => {
                            let w = windows.entry(a.aid).or_default();
                            w.push(rss);
                            let n = w.len();
                            if n > RSS_RISE_N {
                                w.drain(..n - RSS_RISE_N);
                            }
                        }
                        None => {
                            windows.remove(&a.aid);
                            first_seen_round.remove(&a.aid);
                        }
                    }
                    // wall 近似:spawn 时刻无登记,取 quota_wall_ms 不可用;
                    // v0 用"本进程自启动以来见过的轮数 × 间隔"近似不可行(agent 起点不一),
                    // 改取 /proc/<pid>/stat 的 starttime?——YAGNI:v0 以 RSS 规则为主判,
                    // idle 规则只对" RSS 采样窗已满"的 agent 生效(窗满 = 至少 3 轮 ≈ 15s),
                    // wall_ms 用 (当前轮 - 首见轮) × 轮询间隔 估算(首见轮起算的诚实近似,
                    // 晚于 health 启动的 agent 也会随时间增长命中 idle 规则;注释写明)
                    let wall_ms = (round - *first_seen_round.entry(a.aid).or_insert(round)) * 5000; // 轮询间隔 5s
                    let cm = cpu_ms(a);
                    match judge(a, windows.get(&a.aid).map(|w| w.as_slice()).unwrap_or(&[]), cm, wall_ms) {
                        Verdict::Ok(why) => {
                            // 待机判据可见性(health_demo 场景 grep 用)
                            println!("health: aid={} ok({why})", a.aid);
                        }
                        Verdict::Kill { aid, .. } => {
                            println!("health: aid={aid} RSS 连涨超阈值 → kill_tree");
                            let _ = librongos::kill_tree(aid); // 失败随下轮重判(幂等)
                        }
                        Verdict::SuspendDeep { aid, .. } => {
                            println!("health: aid={aid} 低 CPU 长运行 → suspend deep");
                            let _ = librongos::suspend(aid, true);
                        }
                    }
                }
                println!("health: cycle done(全量 {} 个)", agents.len());
            }
            Err(e) => println!("health: list 失败: {e:?}"),
        }
        // SUSPEND_FLAG 置位:checkpoint(轮数)深挂起——health 也受治理(spec M5 §3.4)
        if librongos::suspend_requested() {
            if let Err(e) = librongos::checkpoint_suspend(b"health-v0") {
                eprintln!("health: checkpoint 失败: {e:?}");
            }
            librongos::clear_suspend_requested();
        }
        std::thread::sleep(std::time::Duration::from_secs(5));
        round += 1;
    }
}

/// 连续 N 次采样 RSS 单调上涨且末值超阈值 → kill_tree(spec M5 §3.4 规则①)
pub(crate) const RSS_RISE_N: usize = 3;
pub(crate) const RSS_RISE_BYTES: u64 = 8 * 1024 * 1024; // 8MiB
/// 运行超 wall_seconds 且 CPU 低(暂按 cpu_ms 占 wall 不足 10%)→ suspend deep
pub(crate) const IDLE_WALL_SECS: u64 = 10;
pub(crate) const IDLE_CPU_RATIO_NUM: u64 = 1; // cpu_ms / wall_ms < 1/10
pub(crate) const IDLE_CPU_RATIO_DEN: u64 = 10;

#[derive(Debug, PartialEq)]
pub(crate) enum Verdict {
    /// 无异常;String 是待机理由(判据可见性)
    Ok(String),
    Kill { aid: u32, why: String },
    SuspendDeep { aid: u32, why: String },
}

/// 判定 v0(mock 档固定规则,spec M5 §3.4)——纯函数,单测面。
/// samples:该 agent 最近 RSS_RISE_N 次的 RSS 字节数(外层循环采集注入);
/// cpu_ms/wall_ms:聚合预算消耗(cgroup cpu.stat + spawn 时点的近似 wall)。
pub(crate) fn judge(a: &AgentInfo, rss_samples: &[u64], cpu_ms: u64, wall_ms: u64) -> Verdict {
    // 规则①:RSS 连涨超阈值(仅对 Running 判;DEEP/Suspended 条目进程已冻结,无泄漏面)
    if !matches!(a.state, abi::AgentState::Running) {
        return Verdict::Ok("非 Running,不判".into());
    }
    if rss_samples.len() >= RSS_RISE_N {
        let w = &rss_samples[rss_samples.len() - RSS_RISE_N..];
        let monotonic = w.windows(2).all(|p| p[1] > p[0]);
        if monotonic && w[w.len() - 1] > RSS_RISE_BYTES {
            return Verdict::Kill { aid: a.aid, why: "RSS 连涨超阈值".into() };
        }
    }
    // 规则②:运行超 wall 且 CPU 低(计数器/echo 类短命 agent 不进此规则:
    //   wall_ms 不足 IDLE_WALL_SECS*1000 直接 Ok)。且仅对采样窗已满的 agent 生效——
    //   窗未满(≤2 轮)时 RSS 规则尚未拿到完整证据,泄漏型 agent(memhog 类低占用
    //   慢泄漏,占用 <10%)不得被 idle 规则抢先深挂:规则①证据优先于规则②。
    //   (实测教训 health_demo 首跑:wall=rounds*5000 在 2 轮即 10s 达标,memhog
    //   被深挂而非 kill——判据反证规则①从未执行。)
    if rss_samples.len() >= RSS_RISE_N
        && wall_ms >= IDLE_WALL_SECS * 1000
        && cpu_ms * IDLE_CPU_RATIO_DEN < wall_ms * IDLE_CPU_RATIO_NUM
    {
        return Verdict::SuspendDeep { aid: a.aid, why: "低 CPU 长运行".into() };
    }
    Verdict::Ok("无异常".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::{AgentInfo, AgentState, Quota};

    fn running(aid: u32) -> AgentInfo {
        AgentInfo {
            aid, parent: 0, name: "x".into(), state: AgentState::Running,
            quota: Quota::unspecified(), pid: Some(100), exit: None,
        }
    }

    #[test]
    fn rss_monotonic_rise_beyond_threshold_kills() {
        // 8MiB 阈值:三连涨且末值 > 8MiB → Kill
        let v = judge(&running(7), &[1 << 20, 5 << 20, 9 << 20], 0, 0);
        assert!(matches!(v, Verdict::Kill { aid: 7, .. }));
    }

    #[test]
    fn rss_flat_or_below_threshold_is_ok() {
        // 平稳(有涨有跌)→ Ok
        let v = judge(&running(7), &[1 << 20, 5 << 20, 2 << 20], 0, 0);
        assert!(matches!(v, Verdict::Ok(_)));
        // 连涨但末值不超阈值 → Ok
        let v = judge(&running(7), &[1 << 20, 2 << 20, 3 << 20], 0, 0);
        assert!(matches!(v, Verdict::Ok(_)));
    }

    #[test]
    fn idle_low_cpu_long_run_suspends_deep() {
        // wall 20s,cpu 1s(<10%)→ SuspendDeep
        let v = judge(&running(9), &[1 << 20, 1 << 20, 1 << 20], 1000, 20000);
        assert!(matches!(v, Verdict::SuspendDeep { aid: 9, .. }));
    }

    #[test]
    fn busy_agent_not_idle() {
        // cpu 5s / wall 20s = 25% ≥ 10% → Ok
        let v = judge(&running(9), &[1 << 20, 1 << 20, 1 << 20], 5000, 20000);
        assert!(matches!(v, Verdict::Ok(_)));
    }

    #[test]
    fn suspended_deep_not_judged() {
        let mut a = running(9);
        a.state = AgentState::Suspended { deep: true };
        assert!(matches!(judge(&a, &[9 << 20, 10 << 20, 11 << 20], 0, 0), Verdict::Ok(_)));
    }

    #[test]
    fn idle_rule_gated_on_full_rss_window() {
        // 窗空(短命刚 spawn)+ wall 已超 10s → idle 规则不判(RSS 窗满门)
        let v = judge(&running(9), &[], 0, 15000);
        assert!(matches!(v, Verdict::Ok(_)));
    }
}
