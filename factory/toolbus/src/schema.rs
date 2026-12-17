//! 插件 `args_schema` 的 JSON Schema 受支持子集：注册时校验 schema 本身，调用时校验参数。
//!
//! 只接受关键字 `type` / `properties` / `required` / `additionalProperties` / `items` / `enum`。
//! 每个 `type = "object"` 的 schema 必须显式写 `additionalProperties = false`。

use serde_json::Value;

const TYPES: [&str; 7] = [
    "object", "string", "integer", "number", "boolean", "array", "null",
];

/// 注册时调用：根节点必须是 `type = "object"`，且整棵树只用受支持关键字。
pub fn validate_schema(schema: &Value) -> Result<(), String> {
    let obj = schema.as_object().ok_or("args_schema 必须是对象")?;
    if obj.get("type").and_then(Value::as_str) != Some("object") {
        return Err("args_schema 根节点必须是 type = \"object\"".into());
    }
    check_schema(schema, "args_schema")
}

fn check_schema(schema: &Value, at: &str) -> Result<(), String> {
    let obj = schema
        .as_object()
        .ok_or_else(|| format!("{at}: schema 必须是对象"))?;
    for key in obj.keys() {
        if !matches!(
            key.as_str(),
            "type" | "properties" | "required" | "additionalProperties" | "items" | "enum"
        ) {
            return Err(format!("{at}: 不支持的 schema 关键字 {key:?}"));
        }
    }
    let ty = obj
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{at}: 缺少字符串字段 type"))?;
    if !TYPES.contains(&ty) {
        return Err(format!("{at}: 不支持的 type {ty:?}"));
    }
    if let Some(req) = obj.get("required") {
        req.as_array()
            .filter(|a| a.iter().all(Value::is_string))
            .ok_or_else(|| format!("{at}: required 必须是字符串数组"))?;
    }
    if let Some(enum_v) = obj.get("enum") {
        enum_v
            .as_array()
            .filter(|a| !a.is_empty() && a.iter().all(|v| !v.is_array() && !v.is_object()))
            .ok_or_else(|| format!("{at}: enum 必须是非空标量数组"))?;
    }
    match ty {
        "object" => {
            if obj.get("additionalProperties") != Some(&Value::Bool(false)) {
                return Err(format!(
                    "{at}: object schema 必须显式写 additionalProperties = false"
                ));
            }
            if let Some(props) = obj.get("properties") {
                let map = props
                    .as_object()
                    .ok_or_else(|| format!("{at}: properties 必须是对象"))?;
                for (name, sub) in map {
                    check_schema(sub, &format!("{at}.properties.{name}"))?;
                }
            }
        }
        "array" => {
            let items = obj
                .get("items")
                .ok_or_else(|| format!("{at}: array schema 必须写 items"))?;
            check_schema(items, &format!("{at}.items"))?;
        }
        _ => {
            if obj.contains_key("properties")
                || obj.contains_key("required")
                || obj.contains_key("additionalProperties")
                || obj.contains_key("items")
            {
                return Err(format!("{at}: type = {ty} 不能带 object/array 关键字"));
            }
        }
    }
    Ok(())
}

/// 调用时校验参数对象。
pub fn validate_args(schema: &Value, args: &Value) -> Result<(), String> {
    let obj = args.as_object().ok_or("参数必须是 JSON 对象")?;
    let schema_obj = schema.as_object().ok_or("args_schema 必须是对象")?;
    if let Some(req) = schema_obj.get("required").and_then(Value::as_array) {
        for name in req.iter().filter_map(Value::as_str) {
            if !obj.contains_key(name) {
                return Err(format!("缺少必填参数: {name}"));
            }
        }
    }
    let props = schema_obj.get("properties").and_then(Value::as_object);
    for (name, value) in obj {
        let Some(sub) = props.and_then(|p| p.get(name)) else {
            return Err(format!("不允许的参数: {name}"));
        };
        check_value(sub, value, name)?;
    }
    Ok(())
}

fn check_value(schema: &Value, value: &Value, at: &str) -> Result<(), String> {
    let obj = schema
        .as_object()
        .ok_or_else(|| format!("{at}: schema 必须是对象"))?;
    if let Some(arr) = obj.get("enum").and_then(Value::as_array) {
        if !arr.iter().any(|e| e == value) {
            return Err(format!("{at}: 不在 enum 允许值内"));
        }
    }
    let ty = obj.get("type").and_then(Value::as_str).unwrap_or("");
    match ty {
        "string" if value.is_string() => Ok(()),
        "integer" if value.is_i64() || value.is_u64() => Ok(()),
        "number" if value.is_number() => Ok(()),
        "boolean" if value.is_boolean() => Ok(()),
        "null" if value.is_null() => Ok(()),
        "array" => {
            let items = value
                .as_array()
                .ok_or_else(|| format!("{at}: 类型不符，期望 array"))?;
            let sub = obj
                .get("items")
                .ok_or_else(|| format!("{at}: array schema 缺少 items"))?;
            for (i, v) in items.iter().enumerate() {
                check_value(sub, v, &format!("{at}[{i}]"))?;
            }
            Ok(())
        }
        "object" => {
            if !value.is_object() {
                return Err(format!("{at}: 类型不符，期望 object"));
            }
            validate_args(schema, value)
        }
        other => Err(format!("{at}: 类型不符，期望 {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn obj_schema() -> Value {
        json!({
            "type": "object",
            "required": ["query"],
            "additionalProperties": false,
            "properties": {
                "query": { "type": "string" },
                "limit": { "type": "integer", "enum": [1, 5, 10] }
            }
        })
    }

    #[test]
    fn schema_accepts_supported_subset_and_rejects_unknown_keywords() {
        validate_schema(&obj_schema()).unwrap();
        assert!(validate_schema(&json!({ "type": "string" })).is_err());
        assert!(validate_schema(&json!({ "type": "object" })).is_err());
        assert!(validate_schema(&json!({ "type": "object", "additionalProperties": true })).is_err());
        let mut bad = obj_schema();
        bad["pattern"] = json!("^a");
        assert!(validate_schema(&bad).unwrap_err().contains("pattern"));
        let no_items = json!({
            "type": "object", "additionalProperties": false,
            "properties": { "xs": { "type": "array" } }
        });
        assert!(validate_schema(&no_items).is_err());
        let bad_type = json!({
            "type": "object", "additionalProperties": false,
            "properties": { "d": { "type": "date" } }
        });
        assert!(validate_schema(&bad_type).is_err());
        let nested = json!({
            "type": "object", "additionalProperties": false,
            "properties": { "o": { "type": "object", "additionalProperties": false, "properties": {} } }
        });
        validate_schema(&nested).unwrap();
    }

    #[test]
    fn args_validation_enforces_required_additional_and_types() {
        let s = obj_schema();
        validate_args(&s, &json!({ "query": "x" })).unwrap();
        validate_args(&s, &json!({ "query": "x", "limit": 5 })).unwrap();
        assert!(validate_args(&s, &json!({})).unwrap_err().contains("query"));
        assert!(validate_args(&s, &json!({ "query": "x", "extra": 1 })).unwrap_err().contains("extra"));
        assert!(validate_args(&s, &json!({ "query": 1 })).is_err());
        assert!(validate_args(&s, &json!({ "query": "x", "limit": 3 })).is_err());
        assert!(validate_args(&s, &json!("x")).is_err());
    }

    #[test]
    fn args_validation_handles_arrays_and_nested_objects() {
        let s = json!({
            "type": "object", "additionalProperties": false,
            "properties": {
                "tags": { "type": "array", "items": { "type": "string" } },
                "opts": {
                    "type": "object", "additionalProperties": false,
                    "properties": { "deep": { "type": "boolean" } }
                }
            }
        });
        validate_args(&s, &json!({ "tags": ["a", "b"], "opts": { "deep": true } })).unwrap();
        assert!(validate_args(&s, &json!({ "tags": ["a", 1] })).is_err());
        assert!(validate_args(&s, &json!({ "opts": { "deep": "yes" } })).is_err());
        assert!(validate_args(&s, &json!({ "opts": { "other": 1 } })).is_err());
    }
}
