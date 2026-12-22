//! Platform-neutral contract. The Linux process-restart path is exercised by
//! tests/fixtures/scoped_guest.py with the real libtest executable and probe.
use agentd::scoped::recovery::{remaining_ms, restored_action};

#[test]
fn old_grant_can_only_narrow_and_never_restarts_a_timer() {
    let actions = ["spawn", "wait", "list", "logs", "suspend"].map(String::from);
    for op in ["spawn", "wait", "suspend", "resume", "info", "kill_tree"] {
        assert!(!restored_action(op, &actions));
    }
    assert!(restored_action("list", &actions));
    assert!(restored_action("logs", &actions));
    assert_eq!(remaining_ms(1250, 1000), Some(250));
    assert_eq!(remaining_ms(1250, 1249), Some(1));
    assert_eq!(remaining_ms(1250, 1250), None);
    assert_eq!(remaining_ms(1250, u64::MAX), None);
}
