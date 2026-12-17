//! health:特权 service agent(M5 + M8 生产加固)——OS 的智能本身是被治理的 agent。
//! M8 升级:
//! - 精确墙钟时长:优先从 Linux /proc/<pid>/stat(starttime) + /proc/uptime 计算真实运行毫秒数,
//!   不可用时回退首见轮估算;
//! - 防误杀护栏:支持 RONGOS_HEALTH_WHITELIST 名称白名单与单 aid 处置冷却期(COOLDOWN_SECS=30s)。

use abi::AgentInfo;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

/// 单 aid 处置冷却期(防连续轮次重复处置同一目标)
pub(crate) const COOLDOWN_SECS: u64 = 30;

/// RSS 采集:读 /proc/<pid>/status 的 VmRSS 行(kB)→ 字节;pid 无/读失败 → None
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

/// cpu_ms 采集:读 cgroup cpu.stat 的 usage_usec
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

/// M8:解析 /proc/<pid>/stat(字段 22 = starttime,单位 ticks)与 /proc/uptime(系统启动秒数)
/// 计算进程真实运行毫秒数(纯函数,便于单测)。
pub(crate) fn parse_proc_wall_ms(stat_text: &str, uptime_text: &str, clk_tck: u64) -> Option<u64> {
    if clk_tck == 0 {
        return None;
    }
    let rparen = stat_text.rfind(')')?;
    let fields: Vec<&str> = stat_text[rparen + 1..].split_whitespace().collect();
    // fields[0] 是第 3 字段(state),故第 22 字段(starttime)在索引 19
    let start_ticks: u64 = fields.get(19)?.parse().ok()?;
    let uptime_secs: f64 = uptime_text.split_whitespace().next()?.parse().ok()?;
    let uptime_ms = (uptime_secs * 1000.0) as u64;
    let start_ms = start_ticks.saturating_mul(1000) / clk_tck;
    Some(uptime_ms.saturating_sub(start_ms))
}

fn real_wall_ms(a: &AgentInfo) -> Option<u64> {
    let pid = a.pid?;
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let uptime = std::fs::read_to_string("/proc/uptime").ok()?;
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    let clk_tck = if ticks > 0 { ticks as u64 } else { 100 };
    parse_proc_wall_ms(&stat, &uptime, clk_tck)
}

pub(crate) fn parse_whitelist(raw: &str) -> HashSet<String> {
    raw.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

pub(crate) fn in_cooldown(last_action: Option<Instant>, now: Instant) -> bool {
    last_action
        .map(|t| now.saturating_duration_since(t) < Duration::from_secs(COOLDOWN_SECS))
        .unwrap_or(false)
}

fn main() {
    librongos::install_suspend_handler();
    let self_aid = librongos::self_aid().unwrap_or(0);
    let whitelist = parse_whitelist(&std::env::var("RONGOS_HEALTH_WHITELIST").unwrap_or_default());
    println!("[aid={self_aid} health] service agent 启动 (whitelist={})", whitelist.len());

    let mut windows: HashMap<u32, Vec<u64>> = HashMap::new();
    let mut first_seen_round: HashMap<u32, u64> = HashMap::new();
    let mut last_action: HashMap<u32, Instant> = HashMap::new();
    let mut round: u64 = 0;

    loop {
        let now = Instant::now();
        match librongos::list() {
            Ok(agents) => {
                for a in &agents {
                    if a.aid == self_aid || whitelist.contains(&a.name) {
                        continue;
                    }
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
                            last_action.remove(&a.aid);
                        }
                    }
                    let fallback_wall = (round - *first_seen_round.entry(a.aid).or_insert(round)) * 5000;
                    let wall_ms = real_wall_ms(a).unwrap_or(fallback_wall);
                    let cm = cpu_ms(a);
                    match judge(a, windows.get(&a.aid).map(|w| w.as_slice()).unwrap_or(&[]), cm, wall_ms) {
                        Verdict::Ok(why) => {
                            println!("health: aid={} ok({why})", a.aid);
                        }
                        Verdict::Kill { aid, .. } => {
                            if in_cooldown(last_action.get(&aid).copied(), now) {
                                println!("health: aid={aid} 处于冷却期,跳过重复 kill_tree");
                            } else {
                                println!("health: aid={aid} RSS 连涨超阈值 → kill_tree");
                                last_action.insert(aid, now);
                                let _ = librongos::kill_tree(aid);
                            }
                        }
                        Verdict::SuspendDeep { aid, .. } => {
                            if in_cooldown(last_action.get(&aid).copied(), now) {
                                println!("health: aid={aid} 处于冷却期,跳过重复 suspend deep");
                            } else {
                                println!("health: aid={aid} 低 CPU 长运行 → suspend deep");
                                last_action.insert(aid, now);
                                let _ = librongos::suspend(aid, true);
                            }
                        }
                    }
                }
                println!("health: cycle done(全量 {} 个)", agents.len());
            }
            Err(e) => println!("health: list 失败: {e:?}"),
        }
        if librongos::suspend_requested() {
            if let Err(e) = librongos::checkpoint_suspend(b"health-v0") {
                eprintln!("health: checkpoint 失败: {e:?}");
            }
            librongos::clear_suspend_requested();
        }
        std::thread::sleep(Duration::from_secs(5));
        round += 1;
    }
}

/// 连续 N 次采样 RSS 单调上涨且末值超阈值 → kill_tree(spec M5 §3.4 规则①)
pub(crate) const RSS_RISE_N: usize = 3;
pub(crate) const RSS_RISE_BYTES: u64 = 8 * 1024 * 1024; // 8MiB
/// 运行超 wall_seconds 且 CPU 低(暂按 cpu_ms 占 wall 不足 10%)→ suspend deep
pub(crate) const IDLE_WALL_SECS: u64 = 10;
pub(crate) const IDLE_CPU_RATIO_NUM: u64 = 1;
pub(crate) const IDLE_CPU_RATIO_DEN: u64 = 10;

#[derive(Debug, PartialEq)]
pub(crate) enum Verdict {
    Ok(String),
    Kill { aid: u32, why: String },
    SuspendDeep { aid: u32, why: String },
}

pub(crate) fn judge(a: &AgentInfo, rss_samples: &[u64], cpu_ms: u64, wall_ms: u64) -> Verdict {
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
            labels: std::collections::BTreeMap::new(),
        }
    }

    #[test]
    fn rss_monotonic_rise_beyond_threshold_kills() {
        let v = judge(&running(7), &[1 << 20, 5 << 20, 9 << 20], 0, 0);
        assert!(matches!(v, Verdict::Kill { aid: 7, .. }));
    }

    #[test]
    fn rss_flat_or_below_threshold_is_ok() {
        let v = judge(&running(7), &[1 << 20, 5 << 20, 2 << 20], 0, 0);
        assert!(matches!(v, Verdict::Ok(_)));
        let v = judge(&running(7), &[1 << 20, 2 << 20, 3 << 20], 0, 0);
        assert!(matches!(v, Verdict::Ok(_)));
    }

    #[test]
    fn idle_low_cpu_long_run_suspends_deep() {
        let v = judge(&running(9), &[1 << 20, 1 << 20, 1 << 20], 1000, 20000);
        assert!(matches!(v, Verdict::SuspendDeep { aid: 9, .. }));
    }

    #[test]
    fn busy_agent_not_idle() {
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
        let v = judge(&running(9), &[], 0, 15000);
        assert!(matches!(v, Verdict::Ok(_)));
    }

    #[test]
    fn proc_wall_ms_whitelist_and_cooldown() {
        // uptime=120.5s, starttime=10050 ticks @ 100Hz (=100.5s) → 运行 20000ms
        let stat = "123 (my agent) S 1 1 1 0 -1 4194304 10 0 0 0 5 2 0 0 20 0 1 0 10050 1000 50";
        assert_eq!(parse_proc_wall_ms(stat, "120.50 400.00", 100), Some(20_000));

        let wl = parse_whitelist("health, critical-worker , ");
        assert!(wl.contains("health"));
        assert!(wl.contains("critical-worker"));
        assert!(!wl.contains("memhog"));

        let now = Instant::now();
        assert!(in_cooldown(Some(now - Duration::from_secs(5)), now));
        assert!(!in_cooldown(Some(now - Duration::from_secs(COOLDOWN_SECS + 1)), now));
        assert!(!in_cooldown(None, now));
    }
}
