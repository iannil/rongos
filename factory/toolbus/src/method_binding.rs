//! 绑定经过批准的外部方法与契约版本。
//!
//! 外部工具方法的准入按「供应方、规范摘要、operationId」三元组绑定，
//! 只选择该规范版本批准的方法；导入阶段拒绝同一规范中重复 operationId；
//! 执行仍受空间、方法、参数 schema、审批和网络策略约束。

pub fn admitted(call: (&str, &str, &str), grants: &[(&str, &str, &str)]) -> bool {
    !call.0.is_empty() && !call.1.is_empty() && !call.2.is_empty() && grants.contains(&call)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn blueprint_method_binding() {
        let g=[("srv","v1","read")];
        assert!(admitted(g[0],&g));
        for c in [("srv","v2","read"),("srv","v1","write"),("new","v1","read")] {
            assert!(!admitted(c,&g));
        }
    }
}
