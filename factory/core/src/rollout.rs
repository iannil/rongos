//! 扩批裁定：按已验真的实际回执决定是否进入下一批。
//! 保守语义：全员健康才扩批。

pub fn advance(targets:&[&str],plan:&str,receipts:&[(&str,&str,bool)]) -> bool {
    let ids:std::collections::BTreeSet<_>=targets.iter().copied().collect();
    !plan.is_empty() && !ids.is_empty() && !ids.contains("") && ids.len()==targets.len()
        && receipts.len()==ids.len() && ids.iter().all(|id| receipts.contains(&(*id,plan,true)))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn blueprint_rollout() {
        let t=["a","b"];
        assert!(advance(&t,"p",&[("a","p",true),("b","p",true)]));
        assert!(!advance(&t,"p",&[("a","p",true)]));
        assert!(!advance(&t,"p",&[("a","p",true),("a","p",true)]));
        assert!(!advance(&t,"p",&[("a","p",true),("b","p",false)]));
    }
}
