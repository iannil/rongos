//! A daemon restart never restores creation authority.
pub fn restored_action(action: &str, granted: &[String]) -> bool {
    matches!(action, "list" | "info" | "logs") && granted.iter().any(|s| s == action)
}

/// Call only after establishing a common boot and time base.
pub fn remaining_ms(deadline: u64, now: u64) -> Option<u64> {
    deadline.checked_sub(now).filter(|ms| *ms > 0)
}

#[cfg(any(test, target_os = "linux"))]
fn earliest(task: [u64; 2], grant: [u64; 2], request: [u64; 2]) -> [u64; 2] {
    std::array::from_fn(|i| task[i].min(grant[i]).min(request[i]))
}

#[cfg(any(test, target_os = "linux"))]
fn budget(floor: [u64; 2], end: [u64; 2], now: [u64; 2]) -> Option<u64> {
    let mut left = u64::MAX;
    for i in 0..2 {
        if now[i] < floor[i] {
            return None;
        }
        left = left.min(remaining_ms(end[i], now[i])?);
    }
    Some(left)
}

/// Snapshot from one locked pass. A count alone never authorizes a downgrade.
#[cfg(any(test, target_os = "linux"))]
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Reconciliation {
    pub(crate) active: usize,
    pub(crate) pending: usize,
    pub(crate) terminal: usize,
    sealed: bool,
}

#[cfg(any(test, target_os = "linux"))]
impl Reconciliation {
    fn permits_downgrade(self) -> bool {
        self.sealed && self.active == 0 && self.pending == 0
    }
}

#[cfg(target_os = "linux")]
use super::journal::CreateRecord as Record;
#[cfg(target_os = "linux")]
mod catalog;
#[cfg(target_os = "linux")]
mod live;
#[cfg(target_os = "linux")]
mod reconcile;
#[cfg(target_os = "linux")]
mod startup;
#[cfg(target_os = "linux")]
pub use reconcile::{prepare_downgrade, DowngradeGuard};
#[cfg(target_os = "linux")]
pub(crate) use startup::restore;
#[cfg(target_os = "linux")]
pub(super) use startup::{still_current, visible, Evidence};
#[cfg(not(target_os = "linux"))]
pub(super) fn visible(_: &super::owned::OwnedTask, _: &super::identity::Grant) -> bool {
    true
}
#[cfg(target_os = "linux")]
pub(crate) use catalog::enrolled;
#[cfg(target_os = "linux")]
pub(super) use catalog::{admit, Registration};

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn downgrade_requires_complete_inventory_and_no_inflight_records() {
        let mut counts = Reconciliation::default();
        assert!(!counts.permits_downgrade());
        counts.sealed = true;
        assert!(counts.permits_downgrade());
        counts.pending = 1;
        assert!(!counts.permits_downgrade());
        counts.pending = 0;
        counts.active = 1;
        assert!(!counts.permits_downgrade());
        counts.active = 0;
        counts.terminal = 12;
        assert!(counts.permits_downgrade());
    }

    #[test]
    fn recovery_restricts_even_explicit_grants() {
        let g = ["list", "spawn", "wait", "logs"].map(String::from);
        assert!(restored_action("list", &g));
        assert!(restored_action("logs", &g));
        for a in ["spawn", "wait", "info", "suspend", "kill_tree"] {
            assert!(!restored_action(a, &g));
        }
        assert!(restored_action("info", &["info".into()]));
        assert_eq!(remaining_ms(100, 99), Some(1));
        assert_eq!(remaining_ms(100, 100), None);
        assert_eq!(remaining_ms(100, 101), None);
        assert_eq!(remaining_ms(0, u64::MAX), None);
    }
    #[test]
    fn both_original_clocks_continue_across_restart() {
        let end = earliest([200, 140], [150, 100], [180, 120]);
        assert_eq!(end, [150, 100]);
        assert_eq!(earliest([200, 140], [250, 120], [130, 150]), [130, 120]);
        assert_eq!(earliest([120, 80], [150, 100], [180, 120]), [120, 80]);
        let remaining = |wall, boot| budget([100, 40], end, [wall, boot]);
        assert_eq!(remaining(130, 95), Some(5));
        assert_eq!(remaining(149, 70), Some(1));
        for (wall, boot) in [(99, 70), (101, 39), (150, 41), (110, 100)] {
            assert_eq!(remaining(wall, boot), None);
        }
    }
}
