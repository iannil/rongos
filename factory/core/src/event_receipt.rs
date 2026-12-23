/// 事件回执幂等规则：同一组织、工单、步骤和尝试号下，已提交摘要为空则进入写事务，
/// 同摘要重投回放原结果，同号异文停止为冲突。
/// 摘要来自规范化的原始业务输入，排除传输重试时间；查询、判定和写入必须在同一工单事务完成。
pub fn apply_once(saved: Option<&str>, incoming: &str) -> Result<bool, &'static str> {
    if incoming.is_empty() {
        return Err("missing digest");
    }
    match saved {
        None => Ok(true),
        Some(d) if d == incoming => Ok(false),
        _ => Err("conflict"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blueprint_event_receipt() {
        assert_eq!(apply_once(None, "a"), Ok(true));
        assert_eq!(apply_once(Some("a"), "a"), Ok(false));
        assert!(apply_once(Some("a"), "b").is_err());
        assert!(apply_once(None, "").is_err());
    }
}
