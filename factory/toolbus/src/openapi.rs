//! OpenAPI 契约准入：只发布审批过的服务与方法，保存 schema 摘要、超时与幂等语义；
//! 变更未重审标 `changed-schema` 并阻断，重审后 `reapproved` 且版本号递增。
//! 首次导入只接受 `approved`；`reapproved` 必须绑定与文档一致的 `spec_digest` 才能导入，
//! 这样重启或全新注册表也能恢复重审后的版本，且不会成为无摘要的常驻授权。

use crate::{MethodKind, ToolMethod, ToolPlugin, ToolPolicy};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

const HTTP_METHODS: [&str; 7] = ["get", "post", "put", "delete", "patch", "head", "options"];
const SCHEMA_KEYS: [&str; 6] = ["type", "properties", "required", "additionalProperties", "items", "enum"];
const SCHEMA_TYPES: [&str; 7] = ["object", "string", "integer", "number", "boolean", "array", "null"];

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum ApprovalState {
    Approved,
    ChangedSchema,
    Reapproved,
}

impl Default for ApprovalState {
    fn default() -> Self {
        ApprovalState::Approved
    }
}

impl ApprovalState {
    pub fn as_label(self) -> &'static str {
        match self {
            ApprovalState::Approved => "approved",
            ApprovalState::ChangedSchema => "changed-schema",
            ApprovalState::Reapproved => "reapproved",
        }
    }

    pub fn usable(self) -> bool {
        matches!(self, ApprovalState::Approved | ApprovalState::Reapproved)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct OpenApiApproval {
    pub service: String,
    pub methods: Vec<String>,
    #[serde(default)]
    pub state: ApprovalState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<u32>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ApprovedMethod {
    pub operation_id: String,
    pub http_method: String,
    pub path: String,
    pub schema_digest: String,
    pub timeout_ms: u64,
    pub idempotent: bool,
    pub args_schema: Value,
    pub url_args: Vec<String>,
    pub url_allowlist: Vec<String>,
    pub requires_approval: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct OpenApiContract {
    pub service: String,
    pub spec_digest: String,
    pub revision: u64,
    pub state: ApprovalState,
    pub methods: Vec<ApprovedMethod>,
}

impl OpenApiContract {
    pub fn admit(&self, operation_id: &str) -> bool {
        if !self.state.usable() {
            return false;
        }
        let grants: Vec<(&str, &str, &str)> = self
            .methods
            .iter()
            .map(|m| {
                (
                    self.service.as_str(),
                    self.spec_digest.as_str(),
                    m.operation_id.as_str(),
                )
            })
            .collect();
        crate::method_binding::admitted(
            (self.service.as_str(), self.spec_digest.as_str(), operation_id),
            &grants,
        )
    }

    pub fn method(&self, operation_id: &str) -> Option<&ApprovedMethod> {
        self.methods.iter().find(|m| m.operation_id == operation_id)
    }
}

fn digest_bytes(bytes: &[u8]) -> String {
    format!("sha256:{}", crate::sha256::sha256_hex(bytes))
}

fn digest_value(value: &Value) -> Result<String, String> {
    let bytes = serde_json::to_vec(value).map_err(|e| format!("serialize-json: {e}"))?;
    Ok(digest_bytes(&bytes))
}

/// 公开助手：计算文档的规范摘要（与契约 `spec_digest` 同源），供审批绑定与测试使用。
pub fn contract_spec_digest(document: &Value) -> Result<String, String> {
    digest_value(document)
}

/// 从 path 模板中按出现顺序提取 `{name}`，去重保序。
fn path_template_args(path: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = path;
    while let Some(start) = rest.find('{') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('}') else { break };
        let name = &after[..end];
        if !name.is_empty() && !out.iter().any(|n| n == name) {
            out.push(name.to_string());
        }
        rest = &after[end + 1..];
    }
    out
}

fn normalize_schema(value: &Value, op_id: &str) -> Result<Value, String> {
    let obj = value
        .as_object()
        .ok_or_else(|| format!("unsupported-schema: {op_id}: schema"))?;
    for key in obj.keys() {
        if !SCHEMA_KEYS.contains(&key.as_str()) {
            return Err(format!("unsupported-schema: {op_id}: {key}"));
        }
    }
    let ty = obj
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("unsupported-schema: {op_id}: type"))?;
    if !SCHEMA_TYPES.contains(&ty) {
        return Err(format!("unsupported-schema: {op_id}: type"));
    }
    let mut out = Map::new();
    out.insert("type".into(), Value::String(ty.to_string()));
    if let Some(enum_v) = obj.get("enum") {
        let ok = enum_v
            .as_array()
            .map(|a| !a.is_empty() && a.iter().all(|v| !v.is_array() && !v.is_object()))
            .unwrap_or(false);
        if !ok {
            return Err(format!("unsupported-schema: {op_id}: enum"));
        }
        out.insert("enum".into(), enum_v.clone());
    }
    match ty {
        "object" => {
            for key in ["items"] {
                if obj.contains_key(key) {
                    return Err(format!("unsupported-schema: {op_id}: {key}"));
                }
            }
            if let Some(props) = obj.get("properties") {
                let map = props
                    .as_object()
                    .ok_or_else(|| format!("unsupported-schema: {op_id}: properties"))?;
                let mut normalized = Map::new();
                for (name, sub) in map {
                    normalized.insert(name.clone(), normalize_schema(sub, op_id)?);
                }
                out.insert("properties".into(), Value::Object(normalized));
            }
            if let Some(req) = obj.get("required") {
                let ok = req.as_array().map(|a| a.iter().all(Value::is_string)).unwrap_or(false);
                if !ok {
                    return Err(format!("unsupported-schema: {op_id}: required"));
                }
                out.insert("required".into(), req.clone());
            }
            match obj.get("additionalProperties") {
                Some(Value::Bool(false)) | None => {
                    // 嵌套 object 也强制 additionalProperties:false
                    out.insert("additionalProperties".into(), Value::Bool(false));
                }
                Some(_) => {
                    return Err(format!("unsupported-schema: {op_id}: additionalProperties"));
                }
            }
        }
        "array" => {
            for key in ["properties", "required", "additionalProperties"] {
                if obj.contains_key(key) {
                    return Err(format!("unsupported-schema: {op_id}: {key}"));
                }
            }
            let items = obj
                .get("items")
                .ok_or_else(|| format!("unsupported-schema: {op_id}: items"))?;
            out.insert("items".into(), normalize_schema(items, op_id)?);
        }
        _ => {
            for key in ["properties", "required", "additionalProperties", "items"] {
                if obj.contains_key(key) {
                    return Err(format!("unsupported-schema: {op_id}: {key}"));
                }
            }
        }
    }
    Ok(Value::Object(out))
}

fn build_method(
    op_id: &str,
    http_method: &str,
    path: &str,
    op: &Value,
    url_allowlist: &[String],
) -> Result<ApprovedMethod, String> {
    let op_obj = op
        .as_object()
        .ok_or_else(|| format!("missing-operation-id: {path} {http_method}"))?;
    let timeout_ms = match op_obj.get("x-timeout-ms") {
        None => return Err(format!("missing-timeout: {op_id}")),
        Some(v) => match v.as_u64() {
            Some(n) if (1..=60_000).contains(&n) => n,
            _ => return Err(format!("invalid-timeout: {op_id}")),
        },
    };
    let idempotent = match op_obj.get("x-idempotent") {
        Some(Value::Bool(b)) => *b,
        _ => return Err(format!("missing-idempotency: {op_id}")),
    };

    let template_args = path_template_args(path);
    let mut props = Map::new();
    let mut required: BTreeSet<String> = BTreeSet::new();

    if let Some(params) = op_obj.get("parameters") {
        let params = params
            .as_array()
            .ok_or_else(|| format!("invalid-parameters: {op_id}"))?;
        for p in params {
            let p_obj = p
                .as_object()
                .ok_or_else(|| format!("invalid-parameters: {op_id}"))?;
            let name = p_obj
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("invalid-parameters: {op_id}"))?;
            let location = p_obj
                .get("in")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("invalid-parameters: {op_id}"))?;
            if location != "path" && location != "query" {
                return Err(format!("unsupported-parameter: {op_id}: {location}"));
            }
            let schema = p_obj
                .get("schema")
                .and_then(Value::as_object)
                .ok_or_else(|| format!("unsupported-schema: {op_id}: schema"))?;
            for key in schema.keys() {
                if key != "type" {
                    return Err(format!("unsupported-schema: {op_id}: {key}"));
                }
            }
            if schema.get("type").and_then(Value::as_str) != Some("string") {
                return Err(format!("unsupported-schema: {op_id}: type"));
            }
            if location == "path" && !template_args.iter().any(|n| n == name) {
                return Err(format!("invalid-parameters: {op_id}: {name} 不在 path 模板"));
            }
            if props.contains_key(name) {
                return Err(format!("duplicate-parameter: {op_id}: {name}"));
            }
            let mut string_schema = Map::new();
            string_schema.insert("type".into(), Value::String("string".into()));
            props.insert(name.to_string(), Value::Object(string_schema));
            if location == "path" || p_obj.get("required") == Some(&Value::Bool(true)) {
                required.insert(name.to_string());
            }
        }
    }

    if let Some(rb) = op_obj.get("requestBody") {
        let rb_obj = rb
            .as_object()
            .ok_or_else(|| format!("invalid-request-body: {op_id}"))?;
        let content = rb_obj
            .get("content")
            .and_then(Value::as_object)
            .ok_or_else(|| format!("invalid-request-body: {op_id}"))?;
        let schema = content
            .get("application/json")
            .and_then(|m| m.get("schema"))
            .ok_or_else(|| format!("invalid-request-body: {op_id}"))?;
        let normalized = normalize_schema(schema, op_id)?;
        let norm_obj = normalized
            .as_object()
            .ok_or_else(|| format!("unsupported-schema: {op_id}: schema"))?;
        if norm_obj.get("type").and_then(Value::as_str) != Some("object") {
            return Err(format!("unsupported-schema: {op_id}: type"));
        }
        if let Some(body_props) = norm_obj.get("properties").and_then(Value::as_object) {
            for (name, sub) in body_props {
                if props.contains_key(name) {
                    return Err(format!("duplicate-parameter: {op_id}: {name}"));
                }
                props.insert(name.clone(), sub.clone());
            }
        }
        if let Some(body_req) = norm_obj.get("required").and_then(Value::as_array) {
            for name in body_req.iter().filter_map(Value::as_str) {
                required.insert(name.to_string());
            }
        }
    }

    let mut root = Map::new();
    root.insert("type".into(), Value::String("object".into()));
    root.insert("properties".into(), Value::Object(props));
    if !required.is_empty() {
        root.insert(
            "required".into(),
            Value::Array(required.iter().map(|n| Value::String(n.clone())).collect()),
        );
    }
    root.insert("additionalProperties".into(), Value::Bool(false));
    let args_schema = Value::Object(root);
    crate::schema::validate_schema(&args_schema)
        .map_err(|e| format!("unsupported-schema: {op_id}: {e}"))?;
    let schema_digest = digest_value(&args_schema)?;

    Ok(ApprovedMethod {
        operation_id: op_id.to_string(),
        http_method: http_method.to_string(),
        path: path.to_string(),
        schema_digest,
        timeout_ms,
        idempotent,
        args_schema,
        url_args: template_args,
        url_allowlist: url_allowlist.to_vec(),
        requires_approval: http_method != "get" && !idempotent,
    })
}

struct ParsedOperation<'a> {
    operation_id: &'a str,
    http_method: &'a str,
    path: &'a str,
    op: &'a Value,
}

/// 校验并解析文档中所有 operation，拒绝重复 operationId（不论是否批准）。
fn parse_operations<'a>(document: &'a Value) -> Result<Vec<ParsedOperation<'a>>, String> {
    let paths = document
        .get("paths")
        .and_then(Value::as_object)
        .ok_or_else(|| "invalid-paths: paths 必须是对象".to_string())?;
    let mut ops = Vec::new();
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for (path, item) in paths {
        if !path.starts_with('/') {
            return Err(format!("invalid-path: {path}"));
        }
        let item_obj = item
            .as_object()
            .ok_or_else(|| format!("invalid-path: {path}"))?;
        for http_method in HTTP_METHODS {
            let Some(op) = item_obj.get(http_method) else {
                continue;
            };
            let op_id = op
                .as_object()
                .and_then(|o| o.get("operationId"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| format!("missing-operation-id: {path} {http_method}"))?;
            if !seen.insert(op_id) {
                return Err(format!("duplicate-operation-id: {op_id}"));
            }
            ops.push(ParsedOperation {
                operation_id: op_id,
                http_method,
                path,
                op,
            });
        }
    }
    Ok(ops)
}

fn validate_document_header(document: &Value, approval: &OpenApiApproval) -> Result<Vec<String>, String> {
    let openapi = document
        .get("openapi")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !openapi.starts_with("3.") {
        return Err(format!("unsupported-openapi: {openapi:?}"));
    }
    let title = document
        .get("info")
        .and_then(|i| i.get("title"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if title.is_empty() || title != approval.service {
        return Err(format!(
            "unapproved-service: 文档服务 {title:?} 与批准服务 {:?} 不符",
            approval.service
        ));
    }
    let servers = document
        .get("servers")
        .and_then(Value::as_array)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "invalid-servers: servers 必须是非空数组".to_string())?;
    let mut urls = Vec::new();
    for server in servers {
        let url = server
            .get("url")
            .and_then(Value::as_str)
            .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
            .ok_or_else(|| "invalid-servers: server.url 必须以 http:// 或 https:// 开头".to_string())?;
        urls.push(url.to_string());
    }
    Ok(urls)
}

/// 校验文档、构造首次批准契约（忽略 approval.state，由 import / sync_contract 判定）。
fn build_contract(document: &Value, approval: &OpenApiApproval) -> Result<OpenApiContract, String> {
    let url_allowlist = validate_document_header(document, approval)?;
    let ops = parse_operations(document)?;
    let mut methods: BTreeMap<String, ApprovedMethod> = BTreeMap::new();
    for id in &approval.methods {
        if methods.contains_key(id) {
            continue;
        }
        let Some(op) = ops.iter().find(|o| o.operation_id == id.as_str()) else {
            return Err(format!("approved-method-missing: {id}"));
        };
        let method = build_method(
            op.operation_id,
            op.http_method,
            op.path,
            op.op,
            &url_allowlist,
        )?;
        methods.insert(method.operation_id.clone(), method);
    }
    let spec_digest = digest_value(document)?;
    match approval.state {
        ApprovalState::Reapproved => match approval.spec_digest.as_deref() {
            Some(d) if d == spec_digest => {}
            Some(d) => {
                return Err(format!(
                    "approval-digest: 重审批准摘要 {d} 与文档摘要不符，变更后须重新审批"
                ))
            }
            None => return Err("approval-digest: reapproved 批准必须绑定 spec_digest".into()),
        },
        ApprovalState::Approved => {
            if let Some(d) = approval.spec_digest.as_deref() {
                if d != spec_digest {
                    return Err(format!(
                        "approval-digest: 批准摘要 {d} 与文档摘要不符，须更新审批或恢复文档"
                    ));
                }
            }
        }
        ApprovalState::ChangedSchema => {}
    }
    Ok(OpenApiContract {
        service: approval.service.clone(),
        spec_digest,
        revision: approval.revision.map_or(1, u64::from),
        state: approval.state,
        methods: methods.into_values().collect(),
    })
}

/// 首次导入：接受 `approved`，以及摘要与文档一致、绑定 `spec_digest` 的 `reapproved`
/// （重启/新注册表可恢复重审版本）；`changed-schema` 只能由同步生成，导入一律拒绝。
pub fn import(document: &Value, approval: &OpenApiApproval) -> Result<OpenApiContract, String> {
    match approval.state {
        ApprovalState::Approved | ApprovalState::Reapproved => build_contract(document, approval),
        ApprovalState::ChangedSchema => {
            Err("approval-state: changed-schema 只能由同步生成，首次批准须为 approved".into())
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncOutcome {
    Unchanged(OpenApiContract),
    ChangedSchema(OpenApiContract),
    Reapproved(OpenApiContract),
}

fn method_key(m: &ApprovedMethod) -> (&str, u64, bool, &Value) {
    (
        m.schema_digest.as_str(),
        m.timeout_ms,
        m.idempotent,
        &m.args_schema,
    )
}

fn methods_equivalent(fresh: &[ApprovedMethod], previous: &[ApprovedMethod]) -> bool {
    if fresh.len() != previous.len() {
        return false;
    }
    let prev_map: BTreeMap<&str, &ApprovedMethod> = previous
        .iter()
        .map(|m| (m.operation_id.as_str(), m))
        .collect();
    fresh.iter().all(|m| {
        prev_map
            .get(m.operation_id.as_str())
            .map(|p| method_key(m) == method_key(p))
            .unwrap_or(false)
    })
}

fn validate_metering(contract: &OpenApiContract) -> Result<(), String> {
    for m in &contract.methods {
        if !(1..=60_000).contains(&m.timeout_ms) {
            return Err(format!("metering-invalid: {} timeout_ms={}", m.operation_id, m.timeout_ms));
        }
        if m.schema_digest.is_empty() || !m.schema_digest.starts_with("sha256:") {
            return Err(format!("metering-invalid: {} schema_digest 为空或非法", m.operation_id));
        }
        if crate::schema::validate_schema(&m.args_schema).is_err() {
            return Err(format!("metering-invalid: {} args_schema 非法", m.operation_id));
        }
        let expected = digest_value(&m.args_schema).map_err(|e| format!("metering-invalid: {e}"))?;
        if m.schema_digest != expected {
            return Err(format!(
                "metering-invalid: {} schema_digest 与 args_schema 不符",
                m.operation_id
            ));
        }
    }
    Ok(())
}

pub fn sync_contract(
    previous: &OpenApiContract,
    document: &Value,
    approval: &OpenApiApproval,
) -> Result<SyncOutcome, String> {
    let fresh = build_contract(document, approval)?;
    if fresh.service != previous.service {
        return Err(format!(
            "service-changed: 契约服务 {} 与已批准服务 {} 不符",
            fresh.service, previous.service
        ));
    }
    if fresh.spec_digest == previous.spec_digest
        && methods_equivalent(&fresh.methods, &previous.methods)
    {
        return Ok(SyncOutcome::Unchanged(OpenApiContract {
            revision: previous.revision,
            state: previous.state,
            ..fresh
        }));
    }
    match approval.state {
        ApprovalState::Reapproved => {
            validate_metering(&fresh)?;
            Ok(SyncOutcome::Reapproved(OpenApiContract {
                revision: previous.revision + 1,
                state: ApprovalState::Reapproved,
                ..fresh
            }))
        }
        _ => Ok(SyncOutcome::ChangedSchema(OpenApiContract {
            revision: previous.revision,
            state: ApprovalState::ChangedSchema,
            ..fresh
        })),
    }
}

pub fn contract_methods(contract: &OpenApiContract) -> Result<Vec<ToolMethod>, String> {
    if !contract.state.usable() {
        return Err(format!(
            "changed-schema: 契约 {} 未通过重审，拒绝发布",
            contract.service
        ));
    }
    Ok(contract
        .methods
        .iter()
        .map(|m| ToolMethod {
            name: m.operation_id.clone(),
            kind: if m.http_method == "get" {
                MethodKind::Read
            } else {
                MethodKind::Write
            },
            path_args: Vec::new(),
            url_args: m.url_args.clone(),
            url_allowlist: m.url_allowlist.clone(),
            args_schema: m.args_schema.clone(),
        })
        .collect())
}

pub fn apply_contract(mut plugin: ToolPlugin, contract: &OpenApiContract) -> Result<ToolPlugin, String> {
    if !contract.state.usable() {
        return Err(format!(
            "changed-schema: 契约 {} 未通过重审，拒绝发布",
            contract.service
        ));
    }
    let declared: BTreeSet<&str> = plugin.methods.iter().map(|m| m.name.as_str()).collect();
    let contracted: BTreeSet<&str> = contract
        .methods
        .iter()
        .map(|m| m.operation_id.as_str())
        .collect();
    if declared != contracted {
        return Err(format!(
            "changed-schema: 方法集合与契约不符 (声明 {:?}, 契约 {:?})",
            declared, contracted
        ));
    }
    let methods = contract_methods(contract)?;
    plugin.policy = ToolPolicy {
        read_only: methods.iter().all(|m| m.kind == MethodKind::Read),
        requires_approval: contract.methods.iter().any(|m| m.requires_approval),
        default_wall_ms: contract
            .methods
            .iter()
            .map(|m| m.timeout_ms)
            .max()
            .unwrap_or(0),
    };
    plugin.methods = methods;
    plugin.version = format!("rev{}", contract.revision);
    plugin.validate().map_err(|e| format!("changed-schema: {e}"))?;
    Ok(plugin)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn base_doc() -> Value {
        json!({
            "openapi": "3.0.3",
            "info": { "title": "widgets", "version": "1.0.0" },
            "servers": [{ "url": "https://api.example.test/v1" }],
            "paths": {
                "/widgets": {
                    "get": {
                        "operationId": "list_widgets",
                        "x-timeout-ms": 2000,
                        "x-idempotent": true,
                        "parameters": [
                            { "name": "q", "in": "query", "schema": { "type": "string" } }
                        ]
                    },
                    "post": {
                        "operationId": "create_widget",
                        "x-timeout-ms": 5000,
                        "x-idempotent": false,
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "required": ["name"],
                                        "additionalProperties": false,
                                        "properties": { "name": { "type": "string" } }
                                    }
                                }
                            }
                        }
                    }
                },
                "/widgets/{id}": {
                    "get": {
                        "operationId": "get_widget",
                        "x-timeout-ms": 1500,
                        "x-idempotent": true,
                        "parameters": [
                            { "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }
                        ]
                    }
                }
            }
        })
    }

    fn approval(methods: &[&str], state: ApprovalState) -> OpenApiApproval {
        OpenApiApproval {
            service: "widgets".into(),
            methods: methods.iter().map(|s| s.to_string()).collect(),
            state,
            spec_digest: None,
            revision: None,
        }
    }

    fn reapproved_approval(
        methods: &[&str],
        document: &Value,
        revision: Option<u32>,
    ) -> OpenApiApproval {
        OpenApiApproval {
            service: "widgets".into(),
            methods: methods.iter().map(|s| s.to_string()).collect(),
            state: ApprovalState::Reapproved,
            spec_digest: Some(contract_spec_digest(document).unwrap()),
            revision,
        }
    }

    fn plugin_placeholder() -> ToolPlugin {
        let read = ToolMethod {
            name: "list_widgets".into(),
            kind: MethodKind::Read,
            path_args: vec![],
            url_args: vec![],
            url_allowlist: vec![],
            args_schema: json!({ "type": "object", "additionalProperties": false, "properties": {} }),
        };
        let write = ToolMethod {
            name: "create_widget".into(),
            kind: MethodKind::Write,
            path_args: vec![],
            url_args: vec![],
            url_allowlist: vec![],
            args_schema: json!({ "type": "object", "additionalProperties": false, "properties": {} }),
        };
        ToolPlugin {
            id: "widgets".into(),
            name: "Widgets".into(),
            stage: factory_core::roles::Stage::DevBuild,
            slot: "ext.widgets".into(),
            version: "0.1.0".into(),
            transport: crate::ToolTransport::McpHttp {
                url: "https://mcp.example.test/x".into(),
                auth_token_file: None,
            },
            policy: ToolPolicy::default(),
            methods: vec![read, write],
        }
    }

    #[test]
    fn import_publishes_only_approved_methods_with_digests_and_flags() {
        let doc = base_doc();
        let contract = import(&doc, &approval(&["list_widgets", "create_widget"], ApprovalState::Approved))
            .unwrap();
        assert_eq!(contract.service, "widgets");
        assert_eq!(contract.revision, 1);
        assert_eq!(contract.state, ApprovalState::Approved);
        assert_eq!(contract.methods.len(), 2);
        let ids: Vec<&str> = contract.methods.iter().map(|m| m.operation_id.as_str()).collect();
        assert_eq!(ids, ["create_widget", "list_widgets"]);
        assert!(contract.spec_digest.starts_with("sha256:"));
        assert_eq!(
            contract.spec_digest,
            format!("sha256:{}", crate::sha256::sha256_hex(&serde_json::to_vec(&doc).unwrap()))
        );
        for m in &contract.methods {
            assert!(m.schema_digest.starts_with("sha256:"));
            assert_eq!(
                m.schema_digest,
                format!("sha256:{}", crate::sha256::sha256_hex(&serde_json::to_vec(&m.args_schema).unwrap()))
            );
        }
        let create = contract.method("create_widget").unwrap();
        assert_eq!(create.http_method, "post");
        assert_eq!(create.timeout_ms, 5000);
        assert!(!create.idempotent);
        assert!(create.requires_approval);
        assert_eq!(create.args_schema["required"], json!(["name"]));
        assert_eq!(create.args_schema["additionalProperties"], json!(false));
        let list = contract.method("list_widgets").unwrap();
        assert_eq!(list.timeout_ms, 2000);
        assert!(list.idempotent);
        assert!(!list.requires_approval);
        assert_eq!(list.args_schema["properties"]["q"]["type"], json!("string"));

        assert!(contract.admit("list_widgets"));
        assert!(contract.admit("create_widget"));
        assert!(!contract.admit("get_widget"));
        assert_eq!(ApprovalState::ChangedSchema.as_label(), "changed-schema");
        assert!(ApprovalState::Approved.usable());
        assert!(ApprovalState::Reapproved.usable());
        assert!(!ApprovalState::ChangedSchema.usable());
    }

    #[test]
    fn import_accepts_path_arguments_and_url_allowlist() {
        let contract = import(&base_doc(), &approval(&["get_widget"], ApprovalState::Approved)).unwrap();
        let m = contract.method("get_widget").unwrap();
        assert_eq!(m.url_args, vec!["id".to_string()]);
        assert_eq!(m.url_allowlist, vec!["https://api.example.test/v1".to_string()]);
        assert_eq!(m.args_schema["required"], json!(["id"]));
        assert!(m.args_schema["properties"]["id"].is_object());
        let methods = contract_methods(&contract).unwrap();
        assert_eq!(methods[0].kind, MethodKind::Read);
        assert_eq!(methods[0].url_args, vec!["id".to_string()]);
    }

    #[test]
    fn import_rejects_duplicate_operation_ids_even_unapproved() {
        let mut doc = base_doc();
        doc["paths"]["/other"] = json!({
            "get": {
                "operationId": "get_widget",
                "x-timeout-ms": 1000,
                "x-idempotent": true
            }
        });
        let err = import(&doc, &approval(&["list_widgets"], ApprovalState::Approved)).unwrap_err();
        assert_eq!(err, "duplicate-operation-id: get_widget");
    }

    #[test]
    fn import_rejects_service_timeout_idempotency_and_missing_approved_methods() {
        let mut doc = base_doc();
        doc["info"]["title"] = json!("other-service");
        let err = import(&doc, &approval(&["list_widgets"], ApprovalState::Approved)).unwrap_err();
        assert!(err.starts_with("unapproved-service"), "{err}");

        let mut doc = base_doc();
        doc["paths"]["/widgets"]["get"].as_object_mut().unwrap().remove("x-timeout-ms");
        let err = import(&doc, &approval(&["list_widgets"], ApprovalState::Approved)).unwrap_err();
        assert_eq!(err, "missing-timeout: list_widgets");

        let mut doc = base_doc();
        doc["paths"]["/widgets"]["get"]["x-timeout-ms"] = json!(60_001);
        let err = import(&doc, &approval(&["list_widgets"], ApprovalState::Approved)).unwrap_err();
        assert_eq!(err, "invalid-timeout: list_widgets");

        let mut doc = base_doc();
        doc["paths"]["/widgets"]["get"].as_object_mut().unwrap().remove("x-idempotent");
        let err = import(&doc, &approval(&["list_widgets"], ApprovalState::Approved)).unwrap_err();
        assert_eq!(err, "missing-idempotency: list_widgets");

        let err = import(&base_doc(), &approval(&["list_widgets", "absent"], ApprovalState::Approved))
            .unwrap_err();
        assert_eq!(err, "approved-method-missing: absent");
    }

    #[test]
    fn import_rejects_unsupported_schema_keywords_and_forces_nested_additional_properties() {
        let mut doc = base_doc();
        doc["paths"]["/widgets"]["post"]["requestBody"]["content"]["application/json"]["schema"]["properties"]
            ["name"]["format"] = json!("uuid");
        let err = import(&doc, &approval(&["create_widget"], ApprovalState::Approved)).unwrap_err();
        assert_eq!(err, "unsupported-schema: create_widget: format");

        let mut doc = base_doc();
        doc["paths"]["/widgets"]["post"]["requestBody"]["content"]["application/json"]["schema"]["properties"]
            ["meta"] = json!({
            "type": "object",
            "properties": { "k": { "type": "string" } }
        });
        let contract = import(&doc, &approval(&["create_widget"], ApprovalState::Approved)).unwrap();
        let m = contract.method("create_widget").unwrap();
        // 嵌套 object 省略 additionalProperties 时被强制为 false
        assert_eq!(m.args_schema["properties"]["meta"]["additionalProperties"], json!(false));
    }

    #[test]
    fn first_import_rejects_non_approved_states() {
        // 无摘要的 reapproved 不再被当成常驻授权，必被摘要绑定拒绝
        let err = import(
            &base_doc(),
            &approval(&["list_widgets"], ApprovalState::Reapproved),
        )
        .unwrap_err();
        assert!(err.starts_with("approval-digest"), "{err}");
        let err = import(
            &base_doc(),
            &approval(&["list_widgets"], ApprovalState::ChangedSchema),
        )
        .unwrap_err();
        assert!(err.starts_with("approval-state"), "{err}");
    }

    #[test]
    fn sync_unchanged_keeps_revision_and_state() {
        let prev = import(&base_doc(), &approval(&["list_widgets", "create_widget"], ApprovalState::Approved))
            .unwrap();
        let outcome = sync_contract(
            &prev,
            &base_doc(),
            &approval(&["list_widgets", "create_widget"], ApprovalState::Approved),
        )
        .unwrap();
        match outcome {
            SyncOutcome::Unchanged(c) => {
                assert_eq!(c.revision, prev.revision);
                assert_eq!(c.state, prev.state);
                assert_eq!(c.spec_digest, prev.spec_digest);
                assert_eq!(c, prev);
            }
            other => panic!("expected Unchanged: {other:?}"),
        }
    }

    fn changed_doc() -> Value {
        let mut doc = base_doc();
        doc["paths"]["/widgets"]["post"]["requestBody"]["content"]["application/json"]["schema"]["properties"]
            ["color"] = json!({ "type": "string" });
        doc
    }

    #[test]
    fn sync_changed_schema_blocks_until_reapproved_and_old_version_still_works() {
        let prev = import(&base_doc(), &approval(&["list_widgets", "create_widget"], ApprovalState::Approved))
            .unwrap();
        let changed = sync_contract(
            &prev,
            &changed_doc(),
            &approval(&["list_widgets", "create_widget"], ApprovalState::Approved),
        )
        .unwrap();
        let pending = match changed {
            SyncOutcome::ChangedSchema(c) => c,
            other => panic!("expected ChangedSchema: {other:?}"),
        };
        assert_eq!(pending.state, ApprovalState::ChangedSchema);
        assert_eq!(pending.revision, prev.revision);
        assert!(!pending.admit("list_widgets"));
        // 旧已批准版本仍可放行旧 digest 三元组
        assert!(prev.admit("list_widgets"));
        let plugin = apply_contract(plugin_placeholder(), &pending).unwrap_err();
        assert!(plugin.starts_with("changed-schema:"), "{plugin}");

        let reapproved = sync_contract(
            &prev,
            &changed_doc(),
            &reapproved_approval(
                &["list_widgets", "create_widget"],
                &changed_doc(),
                None,
            ),
        )
        .unwrap();
        let fresh = match reapproved {
            SyncOutcome::Reapproved(c) => c,
            other => panic!("expected Reapproved: {other:?}"),
        };
        assert_eq!(fresh.state, ApprovalState::Reapproved);
        assert_eq!(fresh.revision, prev.revision + 1);
        assert_ne!(fresh.spec_digest, prev.spec_digest);
        assert!(fresh.admit("list_widgets"));
        let grants: Vec<(&str, &str, &str)> = fresh
            .methods
            .iter()
            .map(|m| (fresh.service.as_str(), fresh.spec_digest.as_str(), m.operation_id.as_str()))
            .collect();
        assert!(crate::method_binding::admitted(
            ("widgets", &fresh.spec_digest, "list_widgets"),
            &grants
        ));
        assert!(!crate::method_binding::admitted(
            ("widgets", &prev.spec_digest, "list_widgets"),
            &grants
        ));
        // 旧契约不可放行新三元组
        assert!(!prev.admit("get_widget"));
        let previous_grants: Vec<(&str, &str, &str)> = prev
            .methods
            .iter()
            .map(|m| (prev.service.as_str(), prev.spec_digest.as_str(), m.operation_id.as_str()))
            .collect();
        assert!(!crate::method_binding::admitted(
            ("widgets", &fresh.spec_digest, "list_widgets"),
            &previous_grants
        ));

        let applied = apply_contract(plugin_placeholder(), &fresh).unwrap();
        assert_eq!(applied.version, "rev2");
        assert!(!applied.policy.read_only);
        assert!(applied.policy.requires_approval);
        assert_eq!(applied.policy.default_wall_ms, 5000);
        let create = applied.methods.iter().find(|m| m.name == "create_widget").unwrap();
        assert_eq!(create.args_schema, fresh.method("create_widget").unwrap().args_schema);
        assert_eq!(create.kind, MethodKind::Write);
    }

    #[test]
    fn apply_contract_rejects_method_set_mismatch_and_applies_read_only_policy() {
        let read_only = import(&base_doc(), &approval(&["list_widgets", "get_widget"], ApprovalState::Approved))
            .unwrap();
        let placeholder = || ToolMethod {
            name: "get_widget".into(),
            kind: MethodKind::Read,
            path_args: vec![],
            url_args: vec![],
            url_allowlist: vec![],
            args_schema: json!({ "type": "object", "additionalProperties": false, "properties": {} }),
        };
        let mut plugin = plugin_placeholder();
        plugin.methods = vec![
            ToolMethod {
                name: "list_widgets".into(),
                kind: MethodKind::Read,
                path_args: vec![],
                url_args: vec![],
                url_allowlist: vec![],
                args_schema: json!({ "type": "object", "additionalProperties": false, "properties": {} }),
            },
            placeholder(),
        ];
        let applied = apply_contract(plugin.clone(), &read_only).unwrap();
        assert!(applied.policy.read_only);
        assert!(!applied.policy.requires_approval);
        assert_eq!(applied.policy.default_wall_ms, 2000);
        assert_eq!(applied.version, "rev1");
        assert_eq!(applied.methods.len(), 2);

        let err = apply_contract(plugin_placeholder(), &read_only).unwrap_err();
        assert!(err.starts_with("changed-schema:"), "{err}");
    }

    #[test]
    fn sync_rejects_service_change_and_rechecks_metering() {
        let prev = import(&base_doc(), &approval(&["list_widgets"], ApprovalState::Approved)).unwrap();
        let mut other = changed_doc();
        other["info"]["title"] = json!("other");
        let mut appr = reapproved_approval(&["list_widgets"], &other, None);
        appr.service = "other".into();
        let err = sync_contract(&prev, &other, &appr).unwrap_err();
        assert!(err.starts_with("service-changed"), "{err}");

        // 重审复验计量：空 schema_digest 视为计量无效
        let mut broken = prev.clone();
        broken.methods[0].schema_digest = String::new();
        let err = validate_metering(&broken).unwrap_err();
        assert!(err.starts_with("metering-invalid"), "{err}");
        broken.methods[0].schema_digest = "sha256:deadbeef".into();
        let err = validate_metering(&broken).unwrap_err();
        assert!(err.starts_with("metering-invalid"), "{err}");
    }

    #[test]
    fn import_reapproved_requires_matching_spec_digest_and_restores_revision() {
        let doc = changed_doc();
        // 摘要一致 + revision 2 → 重启/新注册表可恢复重审版本
        let contract = import(
            &doc,
            &reapproved_approval(&["list_widgets", "create_widget"], &doc, Some(2)),
        )
        .unwrap();
        assert_eq!(contract.state, ApprovalState::Reapproved);
        assert_eq!(contract.revision, 2);
        assert_eq!(contract.spec_digest, contract_spec_digest(&doc).unwrap());
        assert!(contract.admit("list_widgets"));
        assert!(contract.admit("create_widget"));

        // 摘要不符 → 拒绝
        let mut stale = reapproved_approval(&["list_widgets", "create_widget"], &doc, Some(2));
        stale.spec_digest = Some(contract_spec_digest(&base_doc()).unwrap());
        let err = import(&doc, &stale).unwrap_err();
        assert!(err.starts_with("approval-digest"), "{err}");

        // 无摘要 → 拒绝（不得成为无摘要的常驻授权）
        let mut unbound = reapproved_approval(&["list_widgets", "create_widget"], &doc, Some(2));
        unbound.spec_digest = None;
        let err = import(&doc, &unbound).unwrap_err();
        assert!(err.starts_with("approval-digest"), "{err}");

        // 未指定 revision 时缺省为 1
        let mut default_rev = reapproved_approval(&["list_widgets"], &doc, None);
        default_rev.methods = vec!["list_widgets".into()];
        let contract = import(&doc, &default_rev).unwrap();
        assert_eq!(contract.state, ApprovalState::Reapproved);
        assert_eq!(contract.revision, 1);
    }

    #[test]
    fn approved_bound_digest_rejects_changed_document_while_unbound_stays_changed_schema() {
        let doc = base_doc();
        let mut bound = approval(&["list_widgets", "create_widget"], ApprovalState::Approved);
        bound.spec_digest = Some(contract_spec_digest(&doc).unwrap());
        let unchanged = import(&doc, &bound).unwrap();
        assert_eq!(unchanged.state, ApprovalState::Approved);
        assert_eq!(unchanged.revision, 1);
        let err = import(&changed_doc(), &bound).unwrap_err();
        assert!(err.starts_with("approval-digest"), "{err}");

        // approved 无摘要：首次变更仍走 changed-schema 阻断路径
        let prev = import(&doc, &approval(&["list_widgets", "create_widget"], ApprovalState::Approved))
            .unwrap();
        let outcome = sync_contract(
            &prev,
            &changed_doc(),
            &approval(&["list_widgets", "create_widget"], ApprovalState::Approved),
        )
        .unwrap();
        assert!(matches!(outcome, SyncOutcome::ChangedSchema(_)), "{outcome:?}");
    }
}
