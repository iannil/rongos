//! factoryctl: RongOS 应用层控制面轻量 CLI 客户端（连接 factoryd.sock）
//! 身份由内核给出的对端 uid 决定，客户端不再自带身份。

use abi::{read_msg, write_msg};
use factory_core::governance::ActorRole;
use factory_core::lines::LineKind;
use factory_core::metrics::{Complexity, PricingRequest};
use factoryd::{factory_sock_path, FactoryRequest, FactoryResponse};
use std::os::unix::net::UnixStream;

fn parse_role(s: &str) -> Option<ActorRole> {
    match s {
        "admin" => Some(ActorRole::Admin),
        "architect" => Some(ActorRole::Architect),
        "developer" => Some(ActorRole::Developer),
        "ops" | "ops_engineer" => Some(ActorRole::OpsEngineer),
        "end_user" => Some(ActorRole::EndUser),
        _ => None,
    }
}

fn call(req: FactoryRequest) -> Result<FactoryResponse, String> {
    let sock = factory_sock_path();
    let mut s = UnixStream::connect(&sock)
        .map_err(|e| format!("无法连接 factoryd ({sock}): {e}"))?;
    write_msg(&mut s, &req).map_err(|e| format!("发送请求失败: {e}"))?;
    read_msg::<FactoryResponse>(&mut s).map_err(|e| format!("读取响应失败: {e}"))
}

fn usage() {
    eprintln!(
        "用法:\n  factoryctl space ls\n  factoryctl tool ls\n  factoryctl tool reload\n  factoryctl app reload\n  factoryctl line load <embedded|component>\n  factoryctl workflow ls\n  factoryctl workflow approve <id>\n  factoryctl workflow retry <id>\n  factoryctl token add <actor> <admin|architect|developer|ops_engineer|end_user>\n  factoryctl workflow reject <id> <reason>\n  factoryctl asset search [keyword]\n  factoryctl price <simple|medium|complex> <main|embedded|component> [reusable_assets]\n  factoryctl efficiency\n  factoryctl ticket ls"
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let req = match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["space", "ls"] => FactoryRequest::SpaceList,
        ["tool", "ls"] => FactoryRequest::ToolList,
        ["tool", "reload"] => FactoryRequest::ToolReload,
        ["app", "reload"] => FactoryRequest::AppReload,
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
        ["workflow", "approve", id] => FactoryRequest::WorkflowApproveGate { id: (*id).to_string() },
        ["workflow", "retry", id] => FactoryRequest::WorkflowRetryStage { id: (*id).to_string() },
        ["token", "add", actor, role] => match parse_role(role) {
            Some(role) => FactoryRequest::TokenAdd { actor: (*actor).to_string(), role },
            None => {
                eprintln!("未知角色: {role}");
                std::process::exit(2);
            }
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
        Ok(FactoryResponse::Token { token }) => {
            println!("令牌（仅显示一次，请妥善保存）:\n{token}");
        }
        Ok(resp) => {
            println!("{}", serde_json::to_string_pretty(&resp).unwrap_or_default());
        }
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }
}
