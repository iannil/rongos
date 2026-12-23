/// 独立 QA 签署的必要条件：签署人须为目标空间当前可签署的 QA 成员，且不得签署自己提交的制品。
/// 仅接受服务端解析的稳定主体，成员关系先按组织过滤有效任期；调用方仍须通过现有动作授权，
/// 单独的 QA 岗位不得隐含运维发布权。
pub fn may_sign(actor: &str, author: &str, space: &str, qa: &[(&str, &str)]) -> bool {
    !actor.is_empty()
        && !author.is_empty()
        && actor != author
        && !space.is_empty()
        && qa.contains(&(actor, space))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blueprint_review_scope() {
        let qa = [("q", "p1"), ("dev", "p1")];
        assert!(may_sign("q", "dev", "p1", &qa));
        assert!(!may_sign("q", "dev", "p2", &qa));
        assert!(!may_sign("dev", "dev", "p1", &qa));
        assert!(!may_sign("q", "dev", "p1", &[]));
    }
}
