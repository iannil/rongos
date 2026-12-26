//! Factory operations use the caller's Unix socket identity. Local utilities run as the caller.
#[path = "factoryctl/ide.rs"]
mod ide;
use abi::{read_msg, write_msg};
use factory_core::governance::ActorRole;
use factory_core::incident::{
    FixRecord, IncidentEvent, IncidentEvidence, IncidentReport, KnowledgeEntry,
};
use factory_core::lines::LineKind;
use factory_core::metrics::{Complexity, PricingRequest};
use factory_core::rollout::{
    BatchRecord, BatchState, EnvState, EnvironmentRecord, PlanRecord, RollbackPoint,
    RolloutReceipt,
};
use factory_core::scheduler::{TaskRecord, TaskState, TeamProfile};
use factory_core::wal::feedback::Feedback;
use factoryd::{factory_sock_path, http, FactoryRequest as Request, FactoryResponse as Response};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::os::unix::net::UnixStream;

#[path = "../node_client.rs"]
mod node_client;

const USAGE: &str = "factoryctl [--jsonl] <command>
  ide status <org> <change> [diff] | ide dispatch <org> <context>
  ide <operation> --fields <one pipe-separated argument, e.g. alpha|chg-ide>
    Escapes: \\n newline, \\t tab, \\r CR, \\q double quote, \\| pipe, \\\\ backslash. @ means no current diff.
    Refresh status before editing. Review by a different actor. No patch is applied locally.
  ide revise <org> <change> <context-version> <change-version> <previous-diff|@> <commit> <digest> <patch>
  ide submit <org> <change> <context-version> <change-version> <previous-diff|@> <diff> <summary> <file>...
  ide <accept|reject> <org> <change> <context-version> <diff> <confirmation> <reason>
  space ls | space create <department|project|release> <id> <name> <parent|-> <tokens>
  tool ls | tool health | tool reload | app reload | app resources | audit ls
  workflow ls | workflow approve <id> | workflow retry <id> | workflow reject <id> <reason>
  asset search [keyword] | efficiency | sbom | req-specialists
  requirements list | requirements confirm ORG SET REV ITEM
  ticket ls | ticket open ID SPACE TITLE DETAIL | ticket triage ID OPS_OWNER
  ticket resolve ID RESOLUTION | ticket close ID | ticket reject ID REASON
  ticket delegate ID PRINCIPAL | ticket revoke ID | ticket history ID
  events register <subscriber> <owner> <organization> | events unregister <subscriber>
  events read <subscriber> <limit> | events ack <subscriber> <cursor>  (receipt from stdin)
  events pull <after> <limit> | events confirm <legacy-subscriber> <cursor>  (admin maintenance)
  workbench --json <FactoryRequest> (MarketListing, BlueprintCreate/List/Get/Diff, RolloutPlans/RolloutPlanView)
  workbench --json '{\"BlueprintEdit\":{\"expected_seq\":2,\"edit\":{\"BlueprintUndo\":{\"blueprint_id\":\"demo\"}}}}'
    expected_seq = length of Blueprint.history from the opened draft. Wrap BlueprintNodeAdd/NodeMove/NodeRemove,
    BlueprintEdgeConnect/EdgeRemove/Lock/Validate/Save/Undo/Reopen. Re-read on conflict or after validation.
  knowledge <change|list|history> --json <input>
  operations report [--json <query>] | operations record --json <reading> | operations resolve --json <outcome>
  operations <reuse|propose|review|trace> --json <input>
  compliance desensitize  (reads text from stdin)
  model status | model route <route> | model use <id|none> | model upstream <provider> <url> <model>
  model candidates | model verify <label> [--observations <json-file>] | model route-status
  budget <space_id> | dispatch-once <request_id> <space_id> <ai_req|ai_code|...> <workspace> <prompt> [tokens]
  price <simple|medium|complex> <main|embedded|component> [reusable_assets]
  line load <embedded|component> | token add <actor> <admin|architect|developer|ops_engineer|end_user>
  node register <id> <capacity> <teams> [sandbox] | node list | node heartbeat <id> <token> | node revoke <id>
  node work <id> [--loop | <task> <attempt>]  (token from stdin, local UDS only)
  task inspect <id> <space> <line> <team> <absolute-workspace>  (admin, duplicate file report)
  team set <team> <spaces> <lines> <department>
  task submit <id> <space> <line> <title> <priority> <team> [sandbox] | task list
  task claim <node> <token> | task result <node> <token> <task> <attempt> <digest> <summary> [--artifact <rel-path>]
  task cancel <task> <reason>
  memory put [--principal <p>] <content> | memory list [--principal <p>]
  memory export [--principal <p>] | memory delete [--principal <p>] <id>
  rollout env set --json <json> | rollout rollback-point set --json <json>
  rollout plan submit --json <json> | rollout plan approve --plan-id <id> --valid-until-ms <N>
  rollout plan view --plan-id <id> | rollout plan list --org <org> --space <space>
  rollout batch create --json <json>
  rollout batch state --batch-id <id> --state <planned|active|paused|frozen|completed|rolled_back> [--reason <text>]
  rollout batch list --plan-id <id> | rollout receipt record --json <json>
  rollout drift check --plan-id <id> --batch-id <id> --json <json>
  rollout rollback --plan-id <id> --batch-id <id>
  incident open --json <json>
  incident evidence add --incident-id <id> --json <json>
  incident report record --json <json>
  incident recovery record --incident-id <id> --attempt <N> --succeeded <true|false>
  incident fix register --json <json>
  incident fix review --fix-id <id> --accepted <true|false>
  incident knowledge publish --json <json>
  incident timeline record --incident-id <id> --stage <stage> --at-ms <N>
  incident view --incident-id <id>";

fn call(req: Request) -> Result<Response, String> {
    let sock = factory_sock_path();
    let mut s =
        UnixStream::connect(&sock).map_err(|e| format!("无法连接 factoryd ({sock}): {e}"))?;
    write_msg(&mut s, &req).map_err(|e| format!("发送请求失败: {e}"))?;
    read_msg::<Response>(&mut s).map_err(|e| format!("读取响应失败: {e}"))
}

/// 只公开 RouteStatus 的无密钥字段。错误文本、解码错误和其他帧可能含敏感信息。
fn query_route_status() -> Result<Value, &'static str> {
    use std::io::ErrorKind;
    use std::time::Duration;

    let mut s = UnixStream::connect(abi::gateway_sock_path()).map_err(|_| "unreachable")?;
    let timeout = Some(Duration::from_secs(3));
    s.set_read_timeout(timeout).map_err(|_| "unreachable")?;
    s.set_write_timeout(timeout).map_err(|_| "unreachable")?;
    write_msg(&mut s, &abi::GatewayRequest::RouteStatus).map_err(|_| "unreachable")?;
    let resp = read_msg::<abi::GatewayResponse>(&mut s).map_err(|e| match e.kind() {
        ErrorKind::InvalidData | ErrorKind::Other | ErrorKind::UnexpectedEof => "invalid_response",
        _ => "unreachable",
    })?;
    match resp {
        abi::GatewayResponse::RouteStatus {
            route,
            provider,
            model,
            remote_configured,
            api_key_present,
            local_configured,
            embedding_configured,
            model_aliased,
        } => {
            if gateway::route::Route::parse(&route).is_none()
                || [&provider, &model].iter().any(|label| {
                    label.contains("://")
                        || !factory_core::compliance::desensitize_check(label).is_empty()
                })
            {
                return Err("invalid_response");
            }
            let mut snapshot = json!({
                "route": route, "provider": provider, "model": model,
                "remote_configured": remote_configured, "api_key_present": api_key_present,
                "local_configured": local_configured, "embedding_configured": embedding_configured,
                "model_aliased": model_aliased,
            });
            // 兼容原先读取 live.RouteStatus / route_status.RouteStatus 的消费者。
            snapshot["RouteStatus"] = snapshot.clone();
            Ok(snapshot)
        }
        abi::GatewayResponse::Err { .. } => Err("rejected"),
        _ => Err("invalid_response"),
    }
}

fn attach_route_status(response: &mut Value, field: &str) {
    let live = query_route_status();
    response["live_available"] = json!(live.is_ok());
    match live {
        Ok(snapshot) => response[field] = snapshot,
        Err(reason) => {
            response["live_error"] = json!(reason);
            if field == "route_status" {
                response["error"] = json!(reason);
            }
        }
    }
}

/// rongos-model status 会把本地配置原值写入摘要，即使网关不可达也要过滤。
fn sanitize_model_status_line(line: &mut Value) {
    use gateway::Provider;

    let Some(text) = line.as_str() else { return };
    if text.starts_with("rongos-model: RONGOS_LLM_ROUTE=") {
        *line = json!("rongos-model: RONGOS_LLM_ROUTE 不是合法路由,按未设置处理");
        return;
    }
    let Some(rest) = text.strip_prefix("rongos-model: upstream=") else {
        return;
    };
    let (config, key) = rest.rsplit_once(" key=").unwrap_or((rest, ""));
    let (url, provider) = config.rsplit_once(" provider=").unwrap_or((config, ""));
    let upstream = if url == "none" { "none" } else { "[redacted]" };
    let provider = match provider {
        "anthropic" | "none" => provider,
        // 保留网关支持的 OpenAI 兼容别名。未知值会默认映射到 Anthropic，不能直接回显。
        s if matches!(Provider::from_env_str(s), Provider::OpenAi) => s,
        _ => "[redacted]",
    };
    let key = match key {
        "present" | "missing" => key,
        _ => "[redacted]",
    };
    *line = json!(format!(
        "rongos-model: upstream={upstream} provider={provider} key={key}"
    ));
}

// Use the Portal allowlists and rongos-model's exit 5 convention (saved, reload pending).
fn model(args: &[&str]) -> Result<Value, String> {
    match args {
        ["status"] => {
            let mut response = http::query_models_status();
            if let Some(lines) = response["status_lines"].as_array_mut() {
                for line in lines {
                    sanitize_model_status_line(line);
                }
            }
            attach_route_status(&mut response, "live");
            return Ok(response);
        }
        ["candidates"] => {
            let path = gateway::models::candidates_path();
            let candidates = gateway::models::list_candidates(&path)?;
            return Ok(json!({"candidates": candidates, "store": path.to_string_lossy()}));
        }
        ["route-status"] => {
            let mut response = json!({});
            attach_route_status(&mut response, "route_status");
            return Ok(response);
        }
        ["verify", label, rest @ ..] => {
            let file = match rest {
                [] => None,
                ["--observations", file] => Some(*file),
                _ => return Err(USAGE.into()),
            };
            let cfg = gateway::config::load_config();
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            let json_text = match file {
                Some(file) => {
                    let meta = std::fs::metadata(file)
                        .map_err(|e| format!("读不了观测文件 {file}: {e}"))?;
                    if meta.len() > 1_048_576 {
                        return Err(format!("观测文件超过 1 MiB: {file}"));
                    }
                    std::fs::read_to_string(file)
                        .map_err(|e| format!("读不了观测文件 {file}: {e}"))?
                }
                None => {
                    let authorized = cfg.remote_configured && cfg.api_key.is_some();
                    json!({
                        "availability": {"authorized": authorized, "available": authorized},
                        "observations": []
                    })
                    .to_string()
                }
            };
            let candidate = gateway::models::record_from_json(
                &gateway::models::candidates_path(),
                label,
                &json_text,
                &cfg,
                now_ms,
            )?;
            let status = candidate.status().as_str();
            let verified = candidate.verified();
            return Ok(json!({"candidate": candidate, "status": status, "verified": verified}));
        }
        _ => {}
    }
    let (argv, mut response, route) = match args {
        ["route", route] => {
            let body = json!({"route":route});
            let route = http::parse_model_route(&body.to_string())?;
            (
                vec!["route".to_owned(), route.into()],
                body,
                Some(route.to_string()),
            )
        }
        ["use", id] => {
            let body = json!({"id":id});
            let id = http::parse_model_use(&body.to_string())?;
            (
                vec![
                    "use".to_owned(),
                    if id == "none" { "--none" } else { id }.into(),
                ],
                body,
                None,
            )
        }
        ["upstream", provider, url, model] => {
            let body = json!({"provider":provider,"url":url,"model":model});
            let (provider, url, model) = http::parse_model_upstream(&body.to_string())?;
            (
                vec![
                    "upstream".into(),
                    "set".into(),
                    "--provider".into(),
                    provider,
                    "--url".into(),
                    url,
                    "--model".into(),
                    model,
                ],
                body,
                None,
            )
        }
        _ => return Err(USAGE.into()),
    };
    let output = std::process::Command::new(http::rongos_model_bin())
        .args(argv)
        .output()
        .map_err(|e| e.to_string())?;
    let code = output.status.code().unwrap_or(-1);
    response["ok"] = json!(matches!(code, 0 | 5));
    response["exit_code"] = json!(code);
    response["stdout"] = json!(String::from_utf8_lossy(&output.stdout).trim());
    response["stderr"] = json!(String::from_utf8_lossy(&output.stderr).trim());
    if let Some(route) = route {
        response["live"] = Value::Null;
        attach_route_status(&mut response, "live");
        response["reloaded"] = json!(response["ok"] == true && response["live"]["route"] == route);
    }
    Ok(response)
}

/// 解析 `--flag value` / `--flag=value` 形式的子命令参数（顺序无关，不接受位置参数）。
fn parse_flags<'a>(
    args: &[&'a str],
    allowed: &[&str],
) -> Result<BTreeMap<&'a str, &'a str>, String> {
    let mut out = BTreeMap::new();
    let mut i = 0;
    while i < args.len() {
        let Some(rest) = args[i].strip_prefix("--") else {
            return Err(USAGE.into());
        };
        let (name, value) = match rest.split_once('=') {
            Some((name, value)) => (name, value),
            None => {
                if i + 1 >= args.len() {
                    return Err(USAGE.into());
                }
                i += 1;
                (rest, args[i])
            }
        };
        if !allowed.contains(&name) || out.insert(name, value).is_some() {
            return Err(USAGE.into());
        }
        i += 1;
    }
    Ok(out)
}

/// 解析 `--json '<json串>'` 载荷为领域记录（格式错误显式拒绝）。
fn parse_json_arg<T: serde::de::DeserializeOwned>(flags: &BTreeMap<&str, &str>, what: &str) -> Result<T, String> {
    let raw = flags.get("json").ok_or_else(|| USAGE.to_string())?;
    serde_json::from_str::<T>(raw).map_err(|e| format!("{what} JSON 解析失败: {e}"))
}

fn required_flag<'a>(flags: &BTreeMap<&str, &'a str>, name: &str) -> Result<&'a str, String> {
    flags.get(name).copied().ok_or_else(|| USAGE.to_string())
}

/// 13.1 交付与运维中心子命令解析：复杂记录走 `--json`，简单参数走 flag。
fn parse_rollout(args: &[&str]) -> Result<Request, String> {
    match args {
        ["env", "set", rest @ ..] => {
            let flags = parse_flags(rest, &["json"])?;
            Ok(Request::RolloutEnvironmentSet {
                environment: parse_json_arg::<EnvironmentRecord>(&flags, "EnvironmentRecord")?,
            })
        }
        ["rollback-point", "set", rest @ ..] => {
            let flags = parse_flags(rest, &["json"])?;
            Ok(Request::RolloutRollbackPointSet {
                point: parse_json_arg::<RollbackPoint>(&flags, "RollbackPoint")?,
            })
        }
        ["plan", "submit", rest @ ..] => {
            let flags = parse_flags(rest, &["json"])?;
            Ok(Request::RolloutPlanSubmit {
                plan: parse_json_arg::<PlanRecord>(&flags, "PlanRecord")?,
            })
        }
        ["plan", "approve", rest @ ..] => {
            let flags = parse_flags(rest, &["plan-id", "valid-until-ms"])?;
            let plan_id = required_flag(&flags, "plan-id")?.to_string();
            let valid_until_ms = required_flag(&flags, "valid-until-ms")?
                .parse::<u64>()
                .map_err(|_| USAGE.to_string())?;
            Ok(Request::RolloutPlanApprove { plan_id, valid_until_ms })
        }
        ["plan", "view", rest @ ..] => {
            let flags = parse_flags(rest, &["plan-id"])?;
            Ok(Request::RolloutPlanView {
                plan_id: required_flag(&flags, "plan-id")?.to_string(),
            })
        }
        ["plan", "list", rest @ ..] => {
            let flags = parse_flags(rest, &["org", "space"])?;
            Ok(Request::RolloutPlans {
                organization: required_flag(&flags, "org")?.to_string(),
                space_id: required_flag(&flags, "space")?.to_string(),
            })
        }
        ["batch", "create", rest @ ..] => {
            let flags = parse_flags(rest, &["json"])?;
            Ok(Request::RolloutBatchCreate {
                batch: parse_json_arg::<BatchRecord>(&flags, "BatchRecord")?,
            })
        }
        ["batch", "state", rest @ ..] => {
            let flags = parse_flags(rest, &["batch-id", "state", "reason"])?;
            let batch_id = required_flag(&flags, "batch-id")?.to_string();
            let state = match required_flag(&flags, "state")? {
                "planned" => BatchState::Planned,
                "active" => BatchState::Active,
                "paused" => BatchState::Paused,
                "frozen" => BatchState::Frozen,
                "completed" => BatchState::Completed,
                "rolled_back" => BatchState::RolledBack,
                _ => return Err(USAGE.into()),
            };
            Ok(Request::RolloutBatchState {
                batch_id,
                state,
                reason: flags.get("reason").map(|reason| (*reason).to_string()),
            })
        }
        ["batch", "list", rest @ ..] => {
            let flags = parse_flags(rest, &["plan-id"])?;
            Ok(Request::RolloutBatchList {
                plan_id: required_flag(&flags, "plan-id")?.to_string(),
            })
        }
        ["receipt", "record", rest @ ..] => {
            let flags = parse_flags(rest, &["json"])?;
            Ok(Request::RolloutReceiptRecord {
                receipt: parse_json_arg::<RolloutReceipt>(&flags, "RolloutReceipt")?,
            })
        }
        ["drift", "check", rest @ ..] => {
            let flags = parse_flags(rest, &["plan-id", "batch-id", "json"])?;
            Ok(Request::RolloutDriftCheck {
                plan_id: required_flag(&flags, "plan-id")?.to_string(),
                batch_id: required_flag(&flags, "batch-id")?.to_string(),
                actual: parse_json_arg::<EnvState>(&flags, "EnvState")?,
            })
        }
        ["rollback", rest @ ..] => {
            let flags = parse_flags(rest, &["plan-id", "batch-id"])?;
            Ok(Request::RolloutRollback {
                plan_id: required_flag(&flags, "plan-id")?.to_string(),
                batch_id: required_flag(&flags, "batch-id")?.to_string(),
            })
        }
        _ => Err(USAGE.into()),
    }
}

/// 13.3 事件聚合 / AI 诊断报告 / 修复版本与知识回流子命令解析。
fn parse_incident(args: &[&str]) -> Result<Request, String> {
    match args {
        ["open", rest @ ..] => {
            let flags = parse_flags(rest, &["json"])?;
            Ok(Request::IncidentOpen {
                incident: parse_json_arg::<IncidentEvent>(&flags, "IncidentEvent")?,
            })
        }
        ["evidence", "add", rest @ ..] => {
            let flags = parse_flags(rest, &["incident-id", "json"])?;
            Ok(Request::IncidentEvidenceAdd {
                incident_id: required_flag(&flags, "incident-id")?.to_string(),
                evidence: parse_json_arg::<IncidentEvidence>(&flags, "IncidentEvidence")?,
            })
        }
        ["report", "record", rest @ ..] => {
            let flags = parse_flags(rest, &["json"])?;
            Ok(Request::IncidentReportRecord {
                report: parse_json_arg::<IncidentReport>(&flags, "IncidentReport")?,
            })
        }
        ["recovery", "record", rest @ ..] => {
            let flags = parse_flags(rest, &["incident-id", "attempt", "succeeded"])?;
            let incident_id = required_flag(&flags, "incident-id")?.to_string();
            let attempt = required_flag(&flags, "attempt")?
                .parse::<u32>()
                .map_err(|_| USAGE.to_string())?;
            let succeeded = match required_flag(&flags, "succeeded")? {
                "true" => true,
                "false" => false,
                _ => return Err(USAGE.into()),
            };
            Ok(Request::IncidentRecoveryRecord { incident_id, attempt, succeeded })
        }
        ["fix", "register", rest @ ..] => {
            let flags = parse_flags(rest, &["json"])?;
            Ok(Request::IncidentFixRegister {
                fix: parse_json_arg::<FixRecord>(&flags, "FixRecord")?,
            })
        }
        ["fix", "review", rest @ ..] => {
            let flags = parse_flags(rest, &["fix-id", "accepted"])?;
            let fix_id = required_flag(&flags, "fix-id")?.to_string();
            let accepted = match required_flag(&flags, "accepted")? {
                "true" => true,
                "false" => false,
                _ => return Err(USAGE.into()),
            };
            Ok(Request::IncidentFixReview { fix_id, accepted })
        }
        ["knowledge", "publish", rest @ ..] => {
            let flags = parse_flags(rest, &["json"])?;
            Ok(Request::IncidentKnowledgePublish {
                entry: parse_json_arg::<KnowledgeEntry>(&flags, "KnowledgeEntry")?,
            })
        }
        ["timeline", "record", rest @ ..] => {
            let flags = parse_flags(rest, &["incident-id", "stage", "at-ms"])?;
            let incident_id = required_flag(&flags, "incident-id")?.to_string();
            let stage = required_flag(&flags, "stage")?.to_string();
            let at_ms = required_flag(&flags, "at-ms")?
                .parse::<u64>()
                .map_err(|_| USAGE.to_string())?;
            Ok(Request::IncidentTimelineRecord { incident_id, stage, at_ms })
        }
        ["view", rest @ ..] => {
            let flags = parse_flags(rest, &["incident-id"])?;
            Ok(Request::IncidentView {
                incident_id: required_flag(&flags, "incident-id")?.to_string(),
            })
        }
        _ => Err(USAGE.into()),
    }
}

fn parse_operations(args: &[&str]) -> Result<Request, String> {
    if args == ["report"] {
        return Ok(Request::OperationsReport(Default::default()));
    }
    let (command, rest) = args.split_first().ok_or_else(|| USAGE.to_string())?;
    let flags = parse_flags(rest, &["json"])?;
    match *command {
        "trace" => Ok(Request::FeedbackTrace(parse_json_arg(&flags, "Trace")?)),
        "reuse" => Ok(Request::Feedback(Feedback::Reuse(parse_json_arg(&flags, "Reuse")?))),
        "propose" => Ok(Request::Feedback(Feedback::Propose(parse_json_arg(&flags, "Propose")?))),
        "review" => Ok(Request::Feedback(Feedback::Review(parse_json_arg(&flags, "Review")?))),
        "report" => Ok(Request::OperationsReport(parse_json_arg(&flags, "Query")?)),
        "record" => Ok(Request::ObservationRecord(parse_json_arg(&flags, "ObservationInput")?)),
        "resolve" => Ok(Request::DelayResolve(parse_json_arg(&flags, "Resolve")?)),
        _ => Err(USAGE.into()),
    }
}

fn execute(args: &[&str]) -> Result<Value, String> {
    let req = match args {
        ["ide", rest @ ..] => ide::parse(rest)?,
        ["model", rest @ ..] => return model(rest),
        ["workbench", "--json", body] => http::parse_workbench(body, false)?,
        ["rollout", rest @ ..] => parse_rollout(rest)?,
        ["incident", rest @ ..] => parse_incident(rest)?,
        ["compliance", "desensitize"] => {
            use std::io::Read;
            let mut text = String::new();
            std::io::stdin()
                .take(1_048_577)
                .read_to_string(&mut text)
                .map_err(|e| e.to_string())?;
            if text.len() > 1_048_576 {
                return Err("input exceeds 1 MiB".into());
            }
            let hits = factory_core::compliance::desensitize_check(&text);
            return Ok(json!({"clean":hits.is_empty(),"hits":hits}));
        }
        ["req-specialists"] => {
            use factory_core::compliance::{req_specialist_profile, ReqSpecialist::*};
            let specialists = [Governance, Doc, Planner].map(req_specialist_profile);
            return Ok(json!({"specialists": specialists}));
        }
        ["space", "create", kind, id, name, parent, tokens] => {
            let tokens = tokens.parse::<u64>().map_err(|_| USAGE.to_string())?;
            let space = serde_json::from_value(json!({"id":id,"kind":kind,"name":name,
                "parent_id":(*parent != "-").then_some(parent),
                "quota":{"cpu_ms":0,"mem_bytes":0,"wall_ms":0,"tokens":tokens,"pids_max":0,"disk_bytes":0}}))
                .map_err(|_|USAGE.to_string())?;
            Request::SpaceCreate(space)
        }
        ["space", "ls"] => Request::SpaceList,
        ["audit", "ls"] => Request::AuditList,
        ["tool", "health"] => Request::ToolHealthCheck,
        ["tool", "ls"] => Request::ToolList,
        ["tool", "reload"] => Request::ToolReload,
        ["app", "reload"] => Request::AppReload,
        ["app", "resources"] => Request::AppResources,
        ["line", "load", kind] => Request::LineLoadPack {
            kind: match *kind {
                "embedded" => LineKind::Embedded,
                "component" => LineKind::Component,
                _ => return Err(USAGE.into()),
            },
        },
        ["events", "register", subscriber, owner, organization] => Request::WorkflowEventRegister {
            subscriber: (*subscriber).into(), owner: (*owner).into(), organization: (*organization).into(),
        },
        ["events", "unregister", subscriber] => Request::WorkflowEventUnregister {
            subscriber: (*subscriber).into(),
        },
        ["events", "read", subscriber, limit] => Request::WorkflowEventRead {
            subscriber: (*subscriber).into(),
            limit: limit.parse().map_err(|_| USAGE.to_string())?,
        },
        ["events", "ack", subscriber, cursor] => {
            let cursor = cursor.parse().map_err(|_| USAGE.to_string())?;
            let mut receipt = String::new();
            std::io::stdin().read_line(&mut receipt).map_err(|e| e.to_string())?;
            Request::WorkflowEventAck {
                subscriber: (*subscriber).into(), cursor, receipt: receipt.trim().into(),
            }
        }
        ["events", "pull", after, limit] => Request::WorkflowEventPull {
            after: after.parse().map_err(|_| USAGE.to_string())?,
            limit: limit.parse().map_err(|_| USAGE.to_string())?,
        },
        ["events", "confirm", subscriber, cursor] => Request::WorkflowEventConfirm {
            subscriber: (*subscriber).into(),
            cursor: cursor.parse().map_err(|_| USAGE.to_string())?,
        },
        ["workflow", "ls"] => Request::WorkflowList,
        ["workflow", "approve", id] => Request::WorkflowApproveGate { id: (*id).into() },
        ["workflow", "retry", id] => Request::WorkflowRetryStage { id: (*id).into() },
        ["workflow", "reject", id, reason] => Request::WorkflowRejectGate {
            id: (*id).into(),
            reason: (*reason).into(),
        },
        ["token", "add", actor, role] => Request::TokenAdd {
            actor: (*actor).into(),
            role: match *role {
                "admin" => ActorRole::Admin,
                "architect" => ActorRole::Architect,
                "developer" => ActorRole::Developer,
                "ops" | "ops_engineer" => ActorRole::OpsEngineer,
                "end_user" => ActorRole::EndUser,
                _ => return Err(USAGE.into()),
            },
        },
        ["asset", "search"] | ["asset", "search", _] | ["sbom"] => Request::AssetSearch {
            kind: None,
            keyword: args.get(2).map(|kw| kw.to_string()),
            verified_only: false,
        },
        ["price", level, line, rest @ ..] => {
            let complexity = match *level {
                "simple" => Complexity::Simple,
                "medium" => Complexity::Medium,
                "complex" => Complexity::Complex,
                _ => return Err(USAGE.into()),
            };
            let reusable_assets = match rest {
                [] => 0,
                [n] => n.parse::<usize>().map_err(|_| USAGE.to_string())?,
                _ => return Err(USAGE.into()),
            };
            Request::PriceEstimate(PricingRequest {
                complexity,
                line: (*line).into(),
                reusable_assets,
                unit_price_per_1k_tokens_cny: 0.002,
            })
        }
        ["knowledge", command, rest @ ..] => {
            let flags = parse_flags(rest, &["json"])?;
            match *command {
                "change" => Request::KnowledgeChange(parse_json_arg(&flags, "Change")?),
                "history" => Request::KnowledgeHistory(parse_json_arg(&flags, "History")?),
                "list" => Request::KnowledgeList(parse_json_arg(&flags, "Scope")?),
                _ => return Err(USAGE.into()),
            }
        }
        ["operations", rest @ ..] => parse_operations(rest)?,
        ["efficiency"] => Request::EfficiencyReport,
        ["budget", space] => Request::SpaceBudget { space_id: (*space).into() },
        ["dispatch-once", id, space, role, workspace, prompt, rest @ ..] if rest.len() <= 1 => {
            let extra_quota = rest.first().map(|n| n.parse::<u64>()
                .map(|tokens| abi::Quota {tokens, ..abi::Quota::unspecified()})
                .map_err(|_| USAGE.to_string())).transpose()?;
            Request::DispatchOnce {
                request_id: (*id).into(), space_id: (*space).into(),
                role: serde_json::from_value(Value::String((*role).into())).map_err(|_| USAGE.to_string())?,
                workspace: (*workspace).into(), prompt: (*prompt).into(), extra_quota, line: None,
            }
        },
        ["requirements", "list"] => Request::RequirementReviewList,
        ["requirements", "confirm", org, set, rev, item] => Request::RequirementItemConfirm {
            organization: (*org).into(),
            set_id: (*set).into(),
            rev: rev.parse().map_err(|_| USAGE.to_string())?,
            item_id: (*item).into(),
        },
        ["ticket", "ls"] => Request::TicketList,
        ["ticket", "open", id, space, title, detail] => Request::TicketOpen {
            id: (*id).into(), space_id: (*space).into(), reporter: String::new(),
            reporter_party: factory_core::tickets::TicketParty::EndUser,
            title: (*title).into(), detail: (*detail).into(),
        },
        ["ticket", "triage", id, owner] => Request::TicketTriage { id: (*id).into(), ops_owner: (*owner).into() },
        ["ticket", "resolve", id, text] => Request::TicketResolve { id: (*id).into(), resolution: (*text).into() },
        ["ticket", "close", id] => Request::TicketClose { id: (*id).into() },
        ["ticket", "reject", id, reason] => Request::TicketReject { id: (*id).into(), reason: (*reason).into() },
        ["ticket", "delegate", id, who] => Request::TicketDelegate { id: (*id).into(), principal: Some((*who).into()) },
        ["ticket", "revoke", id] => Request::TicketDelegate { id: (*id).into(), principal: None },
        ["ticket", "history", id] => Request::TicketHistory { id: (*id).into() },
        ["node", "register", id, capacity, teams, rest @ ..] => {
            let capacity = capacity.parse::<u32>().map_err(|_| USAGE.to_string())?;
            let sandbox_active = match rest {
                [] => true,
                ["true"] => true,
                ["false"] => false,
                _ => return Err(USAGE.into()),
            };
            Request::NodeRegister {
                node_id: (*id).into(),
                capacity,
                teams: teams.split(',').filter(|t| !t.is_empty()).map(String::from).collect(),
                sandbox_active,
            }
        }
        ["node", "list"] => Request::NodeList,
        ["node", "work", node, rest @ ..] => return node_client::work(node, rest),
        ["task", "inspect", id, space, line, team, workspace] => Request::InspectionSubmit {
            task: TaskRecord {
                task_id: (*id).into(), space_id: (*space).into(), line: (*line).into(),
                title: "Snapshot duplicate check".into(), priority: 0, team: (*team).into(),
                sandbox_required: true, workspace: (*workspace).into(), state: TaskState::Queued,
            },
        },
        ["node", "heartbeat", id, token] => Request::NodeHeartbeat {
            node_id: (*id).into(),
            token: (*token).into(),
        },
        ["node", "revoke", id] => Request::NodeRevoke { node_id: (*id).into() },
        ["team", "set", team, spaces, lines, department] => Request::TeamProfileSet {
            profile: TeamProfile {
                team: (*team).into(),
                spaces: spaces.split(',').filter(|s| !s.is_empty()).map(String::from).collect(),
                lines: lines.split(',').filter(|s| !s.is_empty()).map(String::from).collect(),
                department: (*department).into(),
            },
        },
        ["task", "submit", id, space, line, title, priority, team, rest @ ..] => {
            let priority = priority.parse::<u32>().map_err(|_| USAGE.to_string())?;
            let sandbox_required = match rest {
                [] => true,
                ["true"] => true,
                ["false"] => false,
                _ => return Err(USAGE.into()),
            };
            Request::TaskSubmit {
                task: TaskRecord {
                    task_id: (*id).into(),
                    space_id: (*space).into(),
                    line: (*line).into(),
                    title: (*title).into(),
                    priority,
                    team: (*team).into(),
                    sandbox_required,
                    workspace: String::new(),
                    state: TaskState::Queued,
                },
            }
        }
        ["task", "list"] => Request::TaskList,
        ["task", "claim", node, token] => Request::TaskClaim {
            node_id: (*node).into(),
            token: (*token).into(),
        },
        ["task", "result", node, token, task_id, attempt, digest, summary, rest @ ..] => {
            let attempt = attempt.parse::<u64>().map_err(|_| USAGE.to_string())?;
            let artifact_rel_path = match rest {
                [] => None,
                ["--artifact", rel] => Some((*rel).to_string()),
                _ => return Err(USAGE.into()),
            };
            Request::TaskResultSubmit {
                node_id: (*node).into(),
                token: (*token).into(),
                task_id: (*task_id).into(),
                attempt,
                digest: (*digest).into(),
                summary: (*summary).into(),
                artifact_rel_path,
            }
        }
        ["task", "cancel", task_id, reason] => Request::TaskCancel {
            task_id: (*task_id).into(),
            reason: (*reason).into(),
        },
        ["memory", "put", rest @ ..] => {
            let (principal, positional) = memory_args(rest)?;
            match positional.as_slice() {
                [content] => Request::MemoryPut {
                    principal,
                    content: (*content).to_string(),
                },
                _ => return Err(USAGE.into()),
            }
        }
        ["memory", "list", rest @ ..] => {
            let (principal, positional) = memory_args(rest)?;
            if !positional.is_empty() {
                return Err(USAGE.into());
            }
            Request::MemoryList { principal }
        }
        ["memory", "export", rest @ ..] => {
            let (principal, positional) = memory_args(rest)?;
            if !positional.is_empty() {
                return Err(USAGE.into());
            }
            Request::MemoryExport { principal }
        }
        ["memory", "delete", rest @ ..] => {
            let (principal, positional) = memory_args(rest)?;
            match positional.as_slice() {
                [id] => Request::MemoryDelete {
                    principal,
                    id: (*id).to_string(),
                },
                _ => return Err(USAGE.into()),
            }
        }
        _ => return Err(USAGE.into()),
    };
    match call(req)? {
        Response::IdeStatus(mut view) => {
            // Keep exact patch bytes in JSON and show each line separately in IDE consoles.
            if let Some(patch) = view["patch"].as_str() {
                view["patch_lines"] = json!(patch.lines().collect::<Vec<_>>());
            }
            Ok(json!({"IdeStatus": view}))
        }
        Response::Assets(assets) if args == ["sbom"] => Ok(json!(
            factory_core::ontology::build_sbom("factory", &assets)?
        )),
        Response::MemoryExported { export, .. } => match serde_json::from_str::<Value>(&export) {
            Ok(value) => Ok(value),
            Err(_) => Ok(json!({"export": export})),
        },
        other => Ok(json!(other)),
    }
}

/// 从 memory 子命令剩余参数拆出可选 `--principal <p>` 与位置参数。
fn memory_args<'a>(rest: &[&'a str]) -> Result<(Option<String>, Vec<&'a str>), String> {
    let mut principal = None;
    let mut positional = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        if rest[i] == "--principal" {
            if i + 1 >= rest.len() || principal.is_some() {
                return Err(USAGE.into());
            }
            principal = Some(rest[i + 1].to_string());
            i += 2;
        } else if let Some(value) = rest[i].strip_prefix("--principal=") {
            if value.is_empty() || principal.is_some() {
                return Err(USAGE.into());
            }
            principal = Some(value.to_string());
            i += 1;
        } else {
            positional.push(rest[i]);
            i += 1;
        }
    }
    Ok((principal, positional))
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<_> = argv.iter().map(String::as_str).collect();
    let jsonl = args.first() == Some(&"--jsonl");
    let args = &args[usize::from(jsonl)..];
    if args == ["--help"] || args == ["-h"] {
        println!("{USAGE}");
        return;
    }
    let (value, code) = match execute(args) {
        Ok(value) => {
            let failed =
                value.get("Err").is_some() || value["ok"] == false || value["available"] == false;
            (value, i32::from(failed))
        }
        Err(message) => {
            let code = if message == USAGE { 2 } else { 1 };
            if !jsonl {
                eprintln!("{message}");
                std::process::exit(code);
            }
            (json!({"Err":{"code":code,"message":message}}), code)
        }
    };
    if jsonl {
        println!("{value}");
    } else if let Some(token) = value["Token"]["token"]
        .as_str()
        .or_else(|| value["NodeRegistered"]["token"].as_str())
    {
        println!("令牌（仅显示一次，请妥善保存）:\n{token}");
    } else {
        println!("{value:#}");
    }
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;
    use factory_core::incident::EvidenceKind;
    use factory_core::rollout::{EnvStage, PlanState};

    const ENV_JSON: &str = r#"{"env_id":"env1","organization":"alpha","space_id":"proj","name":"测试环境","stage":"test"}"#;
    const POINT_JSON: &str = r#"{"point_id":"rp1","env_id":"env1","artifact_digest":"art1","version_label":"v1","verified":true,"verified_by":"ops","verified_at_ms":7}"#;
    const PLAN_JSON: &str = r#"{"plan_id":"plan1","organization":"alpha","space_id":"proj","env_id":"env1","artifact_digest":"art2","version_label":"v2","change_diff":"升级","submitted_by":"arch","approved_by":"","approved_at_ms":0,"approval_valid_until_ms":0,"rollback_point_id":"rp1","target_state":{"env_id":"env1","cluster":"c","network":"n","config":"cfg","storage":"s","database":"d"},"device_group":"edge","targets":["d1"],"plan_digest":"sha256:00","state":"draft"}"#;
    const BATCH_JSON: &str = r#"{"batch_id":"b1","plan_id":"plan1","env_id":"env1","device_group":"edge","targets":["d1"],"attempt":1,"state":"planned","reason":null}"#;
    const RECEIPT_JSON: &str = r#"{"device_id":"d1","batch_id":"b1","plan_digest":"sha256:00","artifact_digest":"art2","attempt":1,"healthy":true,"offline":false,"version":"v2","at_ms":9}"#;
    const STATE_JSON: &str = r#"{"env_id":"env1","cluster":"c","network":"n","config":"cfg","storage":"s","database":"d"}"#;

    #[test]
    fn feedback_arguments() {
        assert!(parse_operations(&["review", "--json", r#"{"proposal_id":"p","approve":true,"comment":"通过"}"#]).is_err());
        assert!(parse_operations(&["trace", "--json", r#"{"proposal":"p"}"#]).is_err());
        for (cmd, body) in [
            ("trace", r#"{"ticket":"t"}"#),
            ("trace", r#"{"proposal":{"organization":"alpha","project_id":"proj-a","space_id":"proj-a","proposal_id":"p"}}"#),
            ("reuse", r#"{"event_id":"a","usage_id":"use-a","entry_id":"kb","run_id":"r","baseline_minutes":2,"actual_minutes":1,"review_minutes":1}"#),
            ("review", r#"{"target":{"organization":"alpha","project_id":"proj-a","space_id":"proj-a","proposal_id":"p"},"approve":true,"comment":"通过"}"#),
        ] {
            assert!(parse_operations(&[cmd, "--json", body]).is_ok(), "{cmd}");
        }
        assert!(parse_operations(&["review", "--json", r#"{"target":{"organization":"alpha","project_id":"proj-a","space_id":"proj-a","proposal_id":"p"},"approve":true,"comment":"通过","actor":"x"}"#]).is_err());
    }

    #[test]
    fn operations_arguments_reject_untrusted_fields() {
        for args in [
            &["record", "--json", r#"{"space_id":"other"}"#][..],
            &["record", "--json", "{}"],
            &["resolve", "--json", "{}"],
            &["report", "--json", r#"{"now_ms":2}"#],
            &["report", "--json", "{}", "--json", "{}"],
        ] {
            assert!(parse_operations(args).is_err(), "{args:?}");
        }
        assert!(matches!(
            parse_operations(&["report", "--json", r#"{"event_id":"a"}"#]),
            Ok(Request::OperationsReport(_))
        ));
    }

    #[test]
    fn rollout_subcommands_parse_to_expected_requests() {
        match parse_rollout(&["env", "set", "--json", ENV_JSON]).unwrap() {
            Request::RolloutEnvironmentSet { environment } => {
                assert_eq!(environment.env_id, "env1");
                assert_eq!(environment.stage, EnvStage::Test);
            }
            other => panic!("unexpected: {other:?}"),
        }
        match parse_rollout(&["rollback-point", "set", "--json", POINT_JSON]).unwrap() {
            Request::RolloutRollbackPointSet { point } => {
                assert_eq!(point.point_id, "rp1");
                assert!(point.verified);
            }
            other => panic!("unexpected: {other:?}"),
        }
        match parse_rollout(&["plan", "submit", "--json", PLAN_JSON]).unwrap() {
            Request::RolloutPlanSubmit { plan } => {
                assert_eq!(plan.plan_id, "plan1");
                assert_eq!(plan.state, PlanState::Draft);
                assert_eq!(plan.targets, vec!["d1".to_string()]);
            }
            other => panic!("unexpected: {other:?}"),
        }
        match parse_rollout(&["plan", "approve", "--plan-id", "plan1", "--valid-until-ms", "1234"])
            .unwrap()
        {
            Request::RolloutPlanApprove { plan_id, valid_until_ms } => {
                assert_eq!(plan_id, "plan1");
                assert_eq!(valid_until_ms, 1234);
            }
            other => panic!("unexpected: {other:?}"),
        }
        match parse_rollout(&["plan", "view", "--plan-id=plan1"]).unwrap() {
            Request::RolloutPlanView { plan_id } => assert_eq!(plan_id, "plan1"),
            other => panic!("unexpected: {other:?}"),
        }
        match parse_rollout(&["plan", "list", "--org", "alpha", "--space", "proj"]).unwrap() {
            Request::RolloutPlans { organization, space_id } => {
                assert_eq!(organization, "alpha");
                assert_eq!(space_id, "proj");
            }
            other => panic!("unexpected: {other:?}"),
        }
        match parse_rollout(&["batch", "create", "--json", BATCH_JSON]).unwrap() {
            Request::RolloutBatchCreate { batch } => {
                assert_eq!(batch.batch_id, "b1");
                assert_eq!(batch.state, BatchState::Planned);
                assert_eq!(batch.reason, None);
            }
            other => panic!("unexpected: {other:?}"),
        }
        match parse_rollout(&[
            "batch", "state", "--batch-id", "b1", "--state", "frozen", "--reason", "offline: d1",
        ])
        .unwrap()
        {
            Request::RolloutBatchState { batch_id, state, reason } => {
                assert_eq!(batch_id, "b1");
                assert_eq!(state, BatchState::Frozen);
                assert_eq!(reason.as_deref(), Some("offline: d1"));
            }
            other => panic!("unexpected: {other:?}"),
        }
        match parse_rollout(&["batch", "state", "--batch-id", "b1", "--state", "rolled_back"])
            .unwrap()
        {
            Request::RolloutBatchState { state, reason, .. } => {
                assert_eq!(state, BatchState::RolledBack);
                assert_eq!(reason, None);
            }
            other => panic!("unexpected: {other:?}"),
        }
        match parse_rollout(&["batch", "list", "--plan-id", "plan1"]).unwrap() {
            Request::RolloutBatchList { plan_id } => assert_eq!(plan_id, "plan1"),
            other => panic!("unexpected: {other:?}"),
        }
        match parse_rollout(&["receipt", "record", "--json", RECEIPT_JSON]).unwrap() {
            Request::RolloutReceiptRecord { receipt } => {
                assert_eq!(receipt.device_id, "d1");
                assert!(receipt.healthy);
                assert!(!receipt.offline);
            }
            other => panic!("unexpected: {other:?}"),
        }
        match parse_rollout(&[
            "drift", "check", "--plan-id", "plan1", "--batch-id", "b1", "--json", STATE_JSON,
        ])
        .unwrap()
        {
            Request::RolloutDriftCheck { plan_id, batch_id, actual } => {
                assert_eq!(plan_id, "plan1");
                assert_eq!(batch_id, "b1");
                assert_eq!(actual.database, "d");
            }
            other => panic!("unexpected: {other:?}"),
        }
        match parse_rollout(&["rollback", "--plan-id", "plan1", "--batch-id", "b1"]).unwrap() {
            Request::RolloutRollback { plan_id, batch_id } => {
                assert_eq!(plan_id, "plan1");
                assert_eq!(batch_id, "b1");
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn rollout_subcommands_reject_bad_input() {
        assert!(parse_rollout(&["env", "set"]).is_err());
        assert!(parse_rollout(&["env", "set", "--json", "{bad"]).is_err());
        assert!(parse_rollout(&["batch", "state", "--batch-id", "b1", "--state", "bogus"]).is_err());
        assert!(parse_rollout(&["plan", "approve", "--plan-id", "p"]).is_err());
        assert!(parse_rollout(&["plan", "list", "--org", "a", "--space", "s", "--extra", "x"]).is_err());
        assert!(parse_rollout(&["nope"]).is_err());
    }

    const INCIDENT_JSON: &str = r#"{"incident_id":"inc1","organization":"alpha","space_id":"proj","ticket_id":"tk1","release_id":"rel1","version_diff":"v1->v2","affected_services":["svc-a"],"recovery_attempts":0,"recovery_succeeded":false,"created_at_ms":1000,"evidence":[],"timeline":[]}"#;
    const EVIDENCE_JSON: &str = r#"{"evidence_id":"ev1","kind":"alert","ref_id":"alert-1","summary":"告警","at_ms":10}"#;
    const REPORT_JSON: &str = r#"{"report_id":"rep1","incident_id":"inc1","reported_by":"ops","evidence_refs":["ev1"],"candidate_causes":[{"cause":"配置漂移","confidence":70,"evidence_refs":["ev1"]}],"recap":"复盘","at_ms":20}"#;
    const FIX_JSON: &str = r#"{"fix_id":"fix1","incident_id":"inc1","version_label":"v2","artifact_digest":"sha256:fix","submitted_by":"dev","reviewed":false,"reviewed_by":"","review_accepted":false,"reviewed_at_ms":0}"#;
    const KNOWLEDGE_JSON: &str = r#"{"entry_id":"kn1","incident_id":"inc1","fix_id":"fix1","title":"回退","handling_steps":["停止扩批"],"published_by":"dev","at_ms":30}"#;

    #[test]
    fn incident_subcommands_parse_to_expected_requests() {
        match parse_incident(&["open", "--json", INCIDENT_JSON]).unwrap() {
            Request::IncidentOpen { incident } => {
                assert_eq!(incident.incident_id, "inc1");
                assert_eq!(incident.ticket_id, "tk1");
                assert_eq!(incident.affected_services, vec!["svc-a".to_string()]);
            }
            other => panic!("unexpected: {other:?}"),
        }
        match parse_incident(&["evidence", "add", "--incident-id", "inc1", "--json", EVIDENCE_JSON])
            .unwrap()
        {
            Request::IncidentEvidenceAdd { incident_id, evidence } => {
                assert_eq!(incident_id, "inc1");
                assert_eq!(evidence.evidence_id, "ev1");
                assert_eq!(evidence.kind, EvidenceKind::Alert);
            }
            other => panic!("unexpected: {other:?}"),
        }
        match parse_incident(&["report", "record", "--json", REPORT_JSON]).unwrap() {
            Request::IncidentReportRecord { report } => {
                assert_eq!(report.report_id, "rep1");
                assert_eq!(report.candidate_causes[0].confidence, 70);
            }
            other => panic!("unexpected: {other:?}"),
        }
        match parse_incident(&[
            "recovery", "record", "--incident-id", "inc1", "--attempt", "2", "--succeeded",
            "false",
        ])
        .unwrap()
        {
            Request::IncidentRecoveryRecord { incident_id, attempt, succeeded } => {
                assert_eq!(incident_id, "inc1");
                assert_eq!(attempt, 2);
                assert!(!succeeded);
            }
            other => panic!("unexpected: {other:?}"),
        }
        match parse_incident(&["fix", "register", "--json", FIX_JSON]).unwrap() {
            Request::IncidentFixRegister { fix } => {
                assert_eq!(fix.fix_id, "fix1");
                assert!(!fix.reviewed);
            }
            other => panic!("unexpected: {other:?}"),
        }
        match parse_incident(&["fix", "review", "--fix-id=fix1", "--accepted", "true"]).unwrap() {
            Request::IncidentFixReview { fix_id, accepted } => {
                assert_eq!(fix_id, "fix1");
                assert!(accepted);
            }
            other => panic!("unexpected: {other:?}"),
        }
        match parse_incident(&["knowledge", "publish", "--json", KNOWLEDGE_JSON]).unwrap() {
            Request::IncidentKnowledgePublish { entry } => {
                assert_eq!(entry.entry_id, "kn1");
                assert_eq!(entry.handling_steps, vec!["停止扩批".to_string()]);
            }
            other => panic!("unexpected: {other:?}"),
        }
        match parse_incident(&[
            "timeline", "record", "--incident-id", "inc1", "--stage", "triaged", "--at-ms",
            "1600",
        ])
        .unwrap()
        {
            Request::IncidentTimelineRecord { incident_id, stage, at_ms } => {
                assert_eq!(incident_id, "inc1");
                assert_eq!(stage, "triaged");
                assert_eq!(at_ms, 1600);
            }
            other => panic!("unexpected: {other:?}"),
        }
        match parse_incident(&["view", "--incident-id", "inc1"]).unwrap() {
            Request::IncidentView { incident_id } => assert_eq!(incident_id, "inc1"),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn incident_subcommands_reject_bad_input() {
        assert!(parse_incident(&["open"]).is_err());
        assert!(parse_incident(&["open", "--json", "{bad"]).is_err());
        assert!(parse_incident(&["evidence", "add", "--json", EVIDENCE_JSON]).is_err());
        assert!(parse_incident(&["evidence", "add", "--incident-id", "inc1"]).is_err());
        assert!(parse_incident(&["report", "record", "--json", "{bad"]).is_err());
        assert!(parse_incident(&[
            "recovery", "record", "--incident-id", "inc1", "--attempt", "two", "--succeeded",
            "false",
        ])
        .is_err());
        assert!(parse_incident(&[
            "recovery", "record", "--incident-id", "inc1", "--attempt", "1", "--succeeded", "yes",
        ])
        .is_err());
        assert!(parse_incident(&["recovery", "record", "--attempt", "1", "--succeeded", "true"])
            .is_err());
        assert!(parse_incident(&["fix", "register", "--json", "{}"]).is_err());
        assert!(parse_incident(&["fix", "review", "--fix-id", "fix1", "--accepted", "maybe"])
            .is_err());
        assert!(parse_incident(&["fix", "review", "--accepted", "true"]).is_err());
        assert!(parse_incident(&["knowledge", "publish", "--json", "{bad"]).is_err());
        assert!(parse_incident(&[
            "timeline", "record", "--incident-id", "inc1", "--stage", "reported", "--at-ms", "x",
        ])
        .is_err());
        assert!(parse_incident(&[
            "timeline", "record", "--incident-id", "inc1", "--at-ms", "100",
        ])
        .is_err());
        assert!(parse_incident(&["view"]).is_err());
        assert!(parse_incident(&["view", "--incident-id", "inc1", "--extra", "x"]).is_err());
        assert!(parse_incident(&["nope"]).is_err());
    }
}
