use abi::Aid;
use serde::de::{Deserializer, Error, MapAccess, Visitor};
use std::collections::BTreeMap;

/// 对只读计量视图的游标 `(epoch, seq, sampled_ms)` 做无状态的时效与顺序初筛。
/// `sampled_ms` 和 `now` 采用同一受信时间基准，单位为毫秒。`ttl` 为配置的有效期（毫秒），含上限。
/// `last` 仅取同一会话授权范围内上次已接受的游标。`None` 不能免除初始化对账。
/// 会话层须核对同序心跳的业务值不变，换代时清点活跃预留和累计基线后才能重置游标。
/// 此检查不能单独用作并发准入锁。
pub fn fresh(last: Option<(u64, u64, u64)>, sample: (u64, u64, u64), now: u64, ttl: u64) -> bool {
    let (epoch, seq, ts) = sample;
    epoch != 0
        && ttl > 0
        && now.checked_sub(ts).is_some_and(|age| age <= ttl)
        && last.map_or(true, |(e, s, t)| epoch == e && seq >= s && ts >= t)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    scope: String,
    epoch: u64,
    seq: u64,
    sampled_ms: u64,
    #[serde(deserialize_with = "space_tokens")]
    space_tokens: BTreeMap<String, u64>,
    #[serde(deserialize_with = "used_by_aid")]
    used_by_aid: BTreeMap<Aid, u64>,
}

// 先解开 JSON 字符串转义，再校验键。直接反序列化到 BTreeMap 会覆盖重复键。
struct Counters<K>(fn(String) -> Option<K>);

impl<'de, K: Ord> Visitor<'de> for Counters<K> {
    type Value = BTreeMap<K, u64>;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a counter object")
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
        let mut counters = BTreeMap::new();
        while let Some((key, value)) = map.next_entry::<String, u64>()? {
            let key = (self.0)(key).ok_or_else(|| M::Error::custom("invalid counter key"))?;
            if counters.insert(key, value).is_some() {
                return Err(M::Error::custom("duplicate counter key"));
            }
        }
        Ok(counters)
    }
}

fn space_tokens<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<String, u64>, D::Error> {
    d.deserialize_map(Counters(|key| (!key.is_empty()).then_some(key)))
}

fn used_by_aid<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<Aid, u64>, D::Error> {
    d.deserialize_map(Counters(|key| {
        // u32::from_str 允许加号和前导零。
        if key.starts_with(['+', '0']) {
            return None;
        }
        key.parse::<Aid>().ok()
    }))
}

/// 校验只读计量响应的格式、受信范围和游标，返回候选视图。成员完整性及同序值由会话层核对。
pub fn decode(
    raw: &str,
    scope: &str,
    last: Option<(u64, u64, u64)>,
    now: u64,
    ttl: u64,
) -> Result<((u64, u64, u64), crate::budget::BudgetView), String> {
    // serde 派生的结构体也接受位置数组。仍将原文交给 JSON 解析器检查空白及尾随内容。
    if !raw.trim_start().starts_with('{') {
        return Err("invalid usage view".to_owned());
    }
    let e: Envelope = serde_json::from_str(raw).map_err(|_| "invalid usage view")?;
    let cursor = (e.epoch, e.seq, e.sampled_ms);
    if scope.is_empty() || scope != e.scope || !fresh(last, cursor, now, ttl) {
        return Err("untrusted usage view".to_owned());
    }
    Ok((
        cursor,
        crate::budget::BudgetView {
            space_tokens: e.space_tokens,
            used_by_aid: e.used_by_aid,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blueprint_usage_cursor() {
        let last = Some((3, 5, 90));
        assert!(fresh(last, (3, 5, 95), 100, 5));
        for s in [(2, 6, 99), (3, 4, 99), (3, 6, 89), (3, 6, 94), (3, 6, 101)] {
            assert!(!fresh(last, s, 100, 5), "{s:?}");
        }
        assert!(!fresh(None, (1, 0, 100), 100, 0));
        assert!(fresh(None, (1, 0, 100), 100, 1));
        assert!(!fresh(None, (0, 0, 100), 100, 5));
        assert!(!fresh(None, (1, 0, 94), 100, 5));
        assert!(!fresh(last, (4, 6, 99), 100, 5));

        let recent = Some((3, 5, 98));
        assert!(fresh(recent, (3, 5, 98), 100, 5));
        assert!(fresh(recent, (3, 6, 98), 100, 5));
        assert!(fresh(recent, (3, 9, 99), 100, 5));
        assert!(!fresh(recent, (3, 6, 97), 100, 5));

        let max = u64::MAX;
        assert!(fresh(None, (1, 0, 0), max, max));
        assert!(!fresh(None, (1, 0, max), 0, max));
        assert!(fresh(None, (max, max, max), max, 1));
        assert!(!fresh(Some((1, max, max)), (1, 0, max), max, 1));
    }
}

#[cfg(test)]
mod envelope_tests {
    use super::*;

    const SAMPLE: &str = r#"{"scope":"r1","epoch":1,"seq":7,"sampled_ms":99,"space_tokens":{"r1":40},"used_by_aid":{"8":20}}"#;

    fn reject(raw: &str) {
        assert!(decode(raw, "r1", None, 100, 2).is_err(), "accepted {raw}");
    }

    #[test]
    fn strict_usage_envelope() {
        let (cursor, v) = decode(SAMPLE, "r1", None, 100, 2).unwrap();
        assert_eq!(cursor, (1, 7, 99));
        assert_eq!(v.space_tokens["r1"], 40);
        assert_eq!(v.used_by_aid[&8], 20);
        assert!(decode(SAMPLE, "r2", None, 100, 2).is_err());
        assert!(decode(SAMPLE, "r1", Some((1, 8, 99)), 100, 2).is_err());
        assert!(decode(SAMPLE, "r1", None, 102, 2).is_err());
        assert!(decode(SAMPLE, "r1", Some(cursor), 101, 2).is_ok());
        for bad in ["{}", "{", &SAMPLE.replace("used_by_aid", "missing")] {
            reject(bad);
        }
    }

    #[test]
    fn scope_is_opaque_nonempty_and_exact() {
        let raw = SAMPLE.replacen("r1", "Pool A", 1);
        let (_, v) = decode(&raw, "Pool A", None, 100, 2).unwrap();
        assert_eq!(v.space_tokens["r1"], 40);
        for scope in ["r1", "pool a", "Pool A ", ""] {
            assert!(decode(&raw, scope, None, 100, 2).is_err());
        }
        assert!(decode(&SAMPLE.replacen("r1", "", 1), "", None, 100, 2).is_err());
    }

    #[test]
    fn empty_maps_and_unsigned_boundaries() {
        let empty = r#" {"scope":"r1","epoch":1,"seq":0,"sampled_ms":99,"space_tokens":{},"used_by_aid":{}} "#;
        let (cursor, v) = decode(empty, "r1", None, 100, 2).unwrap();
        assert_eq!(cursor, (1, 0, 99));
        assert!(v.space_tokens.is_empty() && v.used_by_aid.is_empty());

        let max = r#"{"scope":"r1","epoch":18446744073709551615,"seq":18446744073709551615,
            "sampled_ms":18446744073709551615,"space_tokens":{"a":0,"b":18446744073709551615},
            "used_by_aid":{"1":0,"4294967295":18446744073709551615}}"#;
        let (cursor, v) = decode(max, "r1", None, u64::MAX, 1).unwrap();
        assert_eq!(cursor, (u64::MAX, u64::MAX, u64::MAX));
        assert_eq!(v.space_tokens["a"], 0);
        assert_eq!(v.space_tokens["b"], u64::MAX);
        assert_eq!(v.used_by_aid[&1], 0);
        assert_eq!(v.used_by_aid[&u32::MAX], u64::MAX);
    }

    #[test]
    fn requires_one_object_with_exactly_six_fields() {
        reject(r#" ["r1",1,7,99,{"r1":40},{"8":20}]"#);
        reject(&format!("{SAMPLE} {{}}"));
        reject(&SAMPLE.replace("\"seq\":7", r#""seq":7,"extra":0"#));
        reject(&SAMPLE.replace("\"seq\":7", r#""seq":7,"seq":7"#));
        for field in [
            r#""scope":"r1","#,
            r#""epoch":1,"#,
            r#""seq":7,"#,
            r#""space_tokens":{"r1":40},"#,
            r#","used_by_aid":{"8":20}"#,
        ] {
            reject(&SAMPLE.replace(field, ""));
        }
    }

    #[test]
    fn sampled_ms_is_required_even_when_zero_is_fresh() {
        let field = r#""sampled_ms":99,"#;
        let zero = SAMPLE.replace(field, r#""sampled_ms":0,"#);
        let missing = SAMPLE.replace(field, "");
        assert_eq!(decode(&zero, "r1", None, 100, 100).unwrap().0, (1, 7, 0));
        assert!(decode(&missing, "r1", None, 100, 100).is_err());
    }

    const INVALID_U64: [&str; 9] = [
        "-1",
        "1.0",
        "1e2",
        "18446744073709551616",
        r#""1""#,
        "null",
        "true",
        "{}",
        "[]",
    ];

    #[test]
    fn requires_unsigned_integer_cursor_fields() {
        // 让任意 u64 时间戳都通过时效检查，避免掩盖错误的类型转换。
        let parse = |raw: &str| decode(raw, "r1", None, u64::MAX, u64::MAX);
        assert_eq!(parse(SAMPLE).unwrap().0, (1, 7, 99));
        for (name, value) in [("epoch", 1), ("seq", 7), ("sampled_ms", 99)] {
            let field = format!(r#""{name}":{value}"#);
            for bad in INVALID_U64 {
                let raw = SAMPLE.replace(&field, &format!(r#""{name}":{bad}"#));
                assert!(parse(&raw).is_err(), "accepted {raw}");
            }
        }
    }

    #[test]
    fn requires_objects_with_unsigned_integer_counts() {
        for map in [r#"{"r1":40}"#, r#"{"8":20}"#] {
            for bad in ["null", "[]", "0", "false", r#""""#] {
                reject(&SAMPLE.replace(map, bad));
            }
        }
        for count in ["40", "20"] {
            for bad in INVALID_U64 {
                reject(&SAMPLE.replace(count, bad));
            }
        }
    }

    #[test]
    fn validates_keys_after_json_unescaping() {
        let raw = SAMPLE.replace('8', r#"\u0038"#);
        let (_, v) = decode(&raw, "r1", None, 100, 2).unwrap();
        assert_eq!(v.used_by_aid[&8], 20);
        reject(&SAMPLE.replace('8', r#"\u00308"#));
        reject(&SAMPLE.replace(r#""seq":7"#, r#""seq":7,"\u0073eq":7"#));
    }

    #[test]
    fn rejects_duplicate_decoded_space_keys() {
        for pair in [r#""r1":40,"r1":0"#, r#""r1":40,"r\u0031":0"#] {
            reject(&SAMPLE.replace(r#""r1":40"#, pair));
        }
    }

    #[test]
    fn rejects_duplicate_decoded_account_keys() {
        for pair in [r#""8":20,"8":0"#, r#""8":20,"\u0038":0"#] {
            reject(&SAMPLE.replace(r#""8":20"#, pair));
        }
    }

    #[test]
    fn rejects_empty_space_key() {
        reject(&SAMPLE.replace(r#""r1":40"#, r#""":40"#));
    }

    #[test]
    fn requires_canonical_positive_aid() {
        for key in [
            "0",
            "",
            "-8",
            "+8",
            "08",
            " 8",
            "8 ",
            "8.0",
            "8e0",
            "4294967296",
        ] {
            reject(&SAMPLE.replace('8', key));
        }
    }

    #[test]
    fn errors_do_not_echo_input() {
        for bad in [
            SAMPLE.replace("seq", "private_marker"),
            SAMPLE.replace("40", r#""private_marker""#),
            SAMPLE.replace('8', "private_marker"),
            SAMPLE.replacen("r1", "private_marker", 1),
        ] {
            let error = decode(&bad, "r1", None, 100, 2).unwrap_err();
            assert!(!error.contains("private_marker"));
        }
    }
}
