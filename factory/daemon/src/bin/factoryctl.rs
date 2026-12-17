//! factoryctl: RongOS 应用层控制面轻量 CLI 客户端（连接 factoryd.sock）

use abi::{read_msg, write_msg};
use factory_core::governance::ActorRole;
use factory_core::lines::LineKind;
use factory_core::metrics::{Complexity, PricingRequest};
use factoryd::{factory_sock_path, AuthenticatedRequest, FactoryRequest, FactoryResponse};
use std::os::unix::net::UnixStream;

fn parse_role(s: &str) -> ActorRole {
    match s {
        "admin" => ActorRole::Admin,
        "architect" => ActorRole::Architect,
        "developer" => ActorRole::Developer,
        "ops" | "ops_engineer" => ActorRole::OpsEngineer,
        _ => ActorRole::EndUser,
    }
}

fn call(req: FactoryRequest) -> Result<FactoryResponse, String> {
    let sock = factory_sock_path();
    let actor = std::env::var("RONGOS_ACTOR").unwrap_or_else(|_| "cli-user".into());
    let role_str = std::env::var("RONGOS_ACTOR_ROLE").unwrap_or_else(|_| "end_user".into());
    let env = AuthenticatedRequest {
        actor,
        actor_role: parse_role(&role_str),
        request: req,
    };
    let mut s = UnixStream::connect(&sock)
        .map_err(|e| format!("无法连接 factoryd ({sock}): {e}"))?;
    write_msg(&mut s, &env).map_err(|e| format!("发送请求失败: {e}"))?;
    read_msg::<FactoryResponse>(&mut s).map_err(|e| format!("读取响应失败: {e}"))
}

fn usage() {
    eprintln!(
        "用法:\n  factoryctl space ls\n  factoryctl tool ls\n  factoryctl tool reload\n  factoryctl line load <embedded|component>\n  factoryctl workflow ls\n  factoryctl workflow approve <id> <approver>\n  factoryctl workflow reject <id> <reason>\n  factoryctl asset search [keyword]\n  factoryctl price <simple|medium|complex> <main|embedded|component> [reusable_assets]\n  factoryctl efficiency\n  factoryctl ticket ls"
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let req = match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["space", "ls"] => FactoryRequest::SpaceList,
        ["tool", "ls"] => FactoryRequest::ToolList,
        ["tool", "reload"] => FactoryRequest::ToolReload,
        ["line", "load", kind] => {
            let k = match *kind {
                "embedded" => LineKind::Embedded,
                "component" => LineKind::Component,
                _ => {
                    usage();
                    std::process::exit(2);
                }
            };
            FactoryRequest::LineLoadPack { kind: k }
        }
        ["workflow", "ls"] => FactoryRequest::WorkflowList,
        ["workflow", "approve", id, approver] => FactoryRequest::WorkflowApproveGate {
            id: (*id).to_string(),
            approver: (*approver).to_string(),
        },
        ["workflow", "reject", id, reason] => FactoryRequest::WorkflowRejectGate {
            id: (*id).to_string(),
            reason: (*reason).to_string(),
        },
        ["asset", "search"] => FactoryRequest::AssetSearch {
            kind: None,
            keyword: None,
            verified_only: false,
        },
        ["asset", "search", kw] => FactoryRequest::AssetSearch {
            kind: None,
            keyword: Some((*kw).to_string()),
            verified_only: false,
        },
        ["price", level, line, rest @ ..] => {
            let complexity = match *level {
                "simple" => Complexity::Simple,
                "medium" => Complexity::Medium,
                "complex" => Complexity::Complex,
                _ => {
                    usage();
                    std::process::exit(2);
                }
            };
            let reusable_assets = rest
                .first()
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(0);
            FactoryRequest::PriceEstimate(PricingRequest {
                complexity,
                line: (*line).to_string(),
                reusable_assets,
                unit_price_per_1k_tokens_cny: 0.002,
            })
        }
        ["efficiency"] => FactoryRequest::EfficiencyReport,
        ["ticket", "ls"] => FactoryRequest::TicketList,
        _ => {
            usage();
            std::process::exit(2);
        }
    };

    match call(req) {
        Ok(resp) => {
            println!("{}", serde_json::to_string_pretty(&resp).unwrap());
        }
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }
}
