/// 仅返回版本显式允许的候选槽位，调用方仍须与祖先白名单和活动插件求交。
pub fn extra_slot(line: &str, role: &str, release: &[String]) -> Option<&'static str> {
    let slot = match (line, role) {
        ("embedded", "design") => "emb.codegen",
        ("embedded", "ops") => "emb.sim",
        ("component", "code") => "comp.ai_dev",
        ("component", "ops") => "comp.observe",
        _ => return None,
    };
    release.iter().any(|s| s == slot).then_some(slot)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blueprint_line_access() {
        let all = ["emb.codegen", "emb.sim", "comp.ai_dev", "comp.observe"].map(String::from);
        for (i, (line, role)) in [
            ("embedded", "design"),
            ("embedded", "ops"),
            ("component", "code"),
            ("component", "ops"),
        ]
        .iter()
        .enumerate()
        {
            assert_eq!(extra_slot(line, role, &all), Some(all[i].as_str()));
            assert_eq!(extra_slot(line, role, &[]), None);
            let mut missing = all.to_vec();
            missing.remove(i);
            assert_eq!(extra_slot(line, role, &missing), None);
        }
        for line in ["main", "custom", "component", "embedded"] {
            for role in ["req", "test", "observe", "unknown"] {
                assert_eq!(extra_slot(line, role, &all), None);
            }
        }
        for line in ["main", "custom", "unknown"] {
            for role in ["design", "code", "ops"] {
                assert_eq!(extra_slot(line, role, &all), None);
            }
        }
        assert_eq!(extra_slot("component", "design", &all), None);
        assert_eq!(extra_slot("embedded", "code", &all), None);
    }
}
