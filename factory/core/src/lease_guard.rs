//! 任务租约守卫：仅当前租约能进入结果提交事务。
//! 时间以调度端为准；取消或完成后移除当前租约。
//! 节点身份由已认证连接解析，不能取自结果正文。

pub fn accepts(lease: Option<(&str, u64, u64)>, reply: (&str, u64), now: u64) -> bool {
    lease.is_some_and(|(node, n, end)| !node.is_empty() && n > 0 && (node, n) == reply && now < end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blueprint_lease_guard() {
        let l = Some(("n2", 2, 20));
        assert!(accepts(l, ("n2", 2), 19));
        assert!(!accepts(l, ("n1", 1), 19));
        assert!(!accepts(l, ("n2", 2), 20));
        assert!(!accepts(None, ("n2", 2), 19));
    }
}
