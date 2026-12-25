//! Factory operations use the caller's Unix socket identity. Local utilities run as the caller.
use abi::{read_msg, write_msg};
use factory_core::governance::ActorRole;
use factory_core::lines::LineKind;
use factory_core::metrics::{Complexity, PricingRequest};
use factory_core::scheduler::{TaskRecord, TaskState, TeamProfile};
use factoryd::{factory_sock_path, http, FactoryRequest as Request, FactoryResponse as Response};
use serde_json::{json, Value};
use std::os::unix::net::UnixStream;

const USAGE: &str = "factoryctl [--jsonl] <command>
  space ls | space create <department|project|release> <id> <name> <parent|-> <tokens>
  tool ls | tool health | tool reload | app reload | app resources | audit ls
  workflow ls | workflow approve <id> | workflow retry <id> | workflow reject <id> <reason>
  asset search [keyword] | ticket ls | efficiency | sbom | req-specialists
  compliance desensitize  (reads text from stdin)
  model status | model route <route> | model use <id|none> | model upstream <provider> <url> <model>
  model candidates | model verify <label> [--observations <json-file>] | model route-status
  price <simple|medium|complex> <main|embedded|component> [reusable_assets]
  line load <embedded|component> | token add <actor> <admin|architect|developer|ops_engineer|end_user>
  node register <id> <capacity> <teams> [sandbox] | node list | node heartbeat <id> <token> | node revoke <id>
  team set <team> <spaces> <lines> <department>
  task submit <id> <space> <line> <title> <priority> <team> [sandbox] | task list
  task claim <node> <token> | task result <node> <token> <task> <attempt> <digest> <summary> [--artifact <rel-path>]
  task cancel <task> <reason>
  memory put [--principal <p>] <content> | memory list [--principal <p>]
  memory export [--principal <p>] | memory delete [--principal <p>] <id>";

fn call(req: Request) -> Result<Response, String> {
    let sock = factory_sock_path();
    let mut s =
        UnixStream::connect(&sock).map_err(|e| format!("无法连接 factoryd ({sock}): {e}"))?;
    write_msg(&mut s, &req).map_err(|e| format!("发送请求失败: {e}"))?;
    read_msg::<Response>(&mut s).map_err(|e| format!("读取响应失败: {e}"))
}

fn route_status_live() -> Result<Value, String> {
    let sock = abi::gateway_sock_path();
    let mut s =
        UnixStream::connect(&sock).map_err(|e| format!("无法连接 gateway ({sock}): {e}"))?;
    write_msg(&mut s, &abi::GatewayRequest::RouteStatus)
        .map_err(|e| format!("发送请求失败: {e}"))?;
    let resp = read_msg::<abi::GatewayResponse>(&mut s)
        .map_err(|e| format!("读取响应失败: {e}"))?;
    serde_json::to_value(&resp).map_err(|e| e.to_string())
}

/// 查询网关实时路由状态；连接/发送/读失败不当作崩溃。
fn query_route_status() -> Value {
    match route_status_live() {
        Ok(v) => json!({"live_available": true, "route_status": v}),
        Err(e) => json!({"live_available": false, "error": e}),
    }
}

// Use the Portal allowlists and rongos-model's exit 5 convention (saved, reload pending).
fn model(args: &[&str]) -> Result<Value, String> {
    match args {
        ["status"] => {
            let mut response = http::query_models_status();
            let live = query_route_status();
            if live["live_available"].as_bool() == Some(true) {
                response["live_available"] = Value::Bool(true);
                response["live"] = live["route_status"].clone();
            } else {
                response["live_available"] = Value::Bool(false);
            }
            return Ok(response);
        }
        ["candidates"] => {
            let path = gateway::models::candidates_path();
            let candidates = gateway::models::list_candidates(&path)?;
            return Ok(json!({"candidates": candidates, "store": path.to_string_lossy()}));
        }
        ["route-status"] => {
            let live = query_route_status();
            if live["live_available"].as_bool() == Some(true) {
                return Ok(json!({
                    "live_available": true,
                    "route_status": live["route_status"].clone(),
                }));
            }
            return Ok(json!({
                "live_available": false,
                "error": live.get("error").cloned().unwrap_or(Value::Null),
            }));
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
        let live = query_route_status();
        response["live_available"] = live["live_available"].clone();
        response["reloaded"] = json!(live
            .get("route_status")
            .and_then(|rs| rs.get("route"))
            .and_then(Value::as_str)
            == Some(route.as_str()));
        response["live"] = live.get("route_status").cloned().unwrap_or(Value::Null);
    }
    Ok(response)
}

fn execute(args: &[&str]) -> Result<Value, String> {
    let req = match args {
        ["model", rest @ ..] => return model(rest),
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
        ["efficiency"] => Request::EfficiencyReport,
        ["ticket", "ls"] => Request::TicketList,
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
