//! 冻结需求前收齐三份独立报告：进入人工基线审批的必要条件。
//!
//! 报告顺序固定为 Governance、Doc、Planner；服务端从三份已核验且职责不同的
//! 报告填值，缺任一份传 `None`。

pub fn freezable(rev:u64, source:&str, open:usize, reports:[Option<u64>;3]) -> bool {
    rev>0 && !source.trim().is_empty() && open==0 && reports==[Some(rev);3]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn blueprint_baseline() {
        let r=[Some(4);3];
        assert!(freezable(4,"p3#7",0,r));
        assert!(!freezable(4," ",0,r));
        assert!(!freezable(4,"p3#7",1,r));
        assert!(!freezable(5,"p3#7",0,r));
        assert!(!freezable(4,"p3#7",0,[Some(4),None,Some(4)]));
    }
}
