/// 仅判断单个目标的动作权限。`list` 需逐行过滤归属，`spawn` 需另核模板。
///
/// 服务端核验调用主体后，从请求枚举穷尽映射出 `action`，从当前受信授权取得 `actions`。
/// `owns` 必须是本次对同一主体、同一目标调用 [`crate::control_scope::permits`] 的结果，
/// 不得缓存或采信客户端自报值。判定与执行须使用同一有效授权和任务快照。
/// `kill_tree` 须逐项核验根和全部受影响的后代，单个目标通过不代表整树获准。
pub fn target_allowed(action: &str, actions: &[&str], owns: bool) -> bool {
    owns && actions.contains(&action)
        && matches!(
            action,
            "info" | "logs" | "wait" | "suspend" | "resume" | "kill_tree"
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control_scope::permits;

    #[test]
    fn blueprint_control_action() {
        let allowed = ["info", "kill_tree", "spawn", "other"];
        assert!(target_allowed("info", &allowed, true));
        assert!(!target_allowed("kill_tree", &allowed, false));
        assert!(!target_allowed("wait", &allowed, true));
        assert!(!target_allowed("spawn", &allowed, true));
        assert!(!target_allowed("other", &allowed, true));
    }

    #[test]
    fn each_target_action_requires_ownership_and_an_explicit_grant() {
        for (action, other) in [
            ("info", "logs"),
            ("logs", "info"),
            ("wait", "info"),
            ("suspend", "resume"),
            ("resume", "suspend"),
            ("kill_tree", "suspend"),
        ] {
            assert!(target_allowed(action, &[other, action], true), "{action}");
            assert!(!target_allowed(action, &[other], true), "{action}");
            assert!(!target_allowed(action, &[action], false), "{action}");
        }
    }

    #[test]
    fn rejects_non_target_and_inexact_actions_even_when_granted() {
        for action in [
            "list",
            "spawn",
            "checkpoint",
            "kill",
            "unknown",
            "*",
            "",
            " ",
            "INFO",
            "Info",
            " info",
            "info ",
            "kill_tree\t",
        ] {
            assert!(!target_allowed(action, &[action], true), "{action:?}");
        }
        for grant in ["*", "INFO", " info", "info "] {
            assert!(!target_allowed("info", &[grant], true), "{grant:?}");
        }
    }

    #[test]
    fn requires_current_scope_and_action_together() {
        let grant = (501, 7, 100);
        let owner = Some((501, 7));
        let allowed = |actions: &[&str], target, now| {
            target_allowed("info", actions, permits(Some(501), grant, target, now))
        };
        assert!(allowed(&["info"], owner, 99));
        assert!(!allowed(&["info"], Some((502, 7)), 99));
        assert!(!allowed(&["info"], owner, 100));
        assert!(!allowed(&[], owner, 99));
    }
}
