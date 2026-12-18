//! 手工冒烟：经真实 TCP 对一个 MCP HTTP 服务做一次探活或一次工具调用。
//! 用法：
//!   mcp_http_smoke probe <url> <令牌文件或 ->
//!   mcp_http_smoke call  <url> <令牌文件或 -> <方法> <参数 JSON>
//! 退出码：0 成功，1 失败，2 用法错误。
use factory_toolbus::mcp_http::{load_bearer_token, McpHttpClient, UreqTransport};
use std::time::Duration;

fn usage() -> ! {
    eprintln!("用法: mcp_http_smoke probe <url> <令牌文件或 ->\n      mcp_http_smoke call  <url> <令牌文件或 -> <方法> <参数 JSON>");
    std::process::exit(2);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 3 {
        usage();
    }
    let (mode, url, token_arg) = (args[0].as_str(), args[1].as_str(), args[2].as_str());
    let bearer = if token_arg == "-" {
        None
    } else {
        match load_bearer_token(std::path::Path::new(token_arg)) {
            Ok(t) => Some(t),
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
    };
    let client = McpHttpClient::new(UreqTransport);
    let limit = Duration::from_secs(15);
    match mode {
        "probe" => match client.probe(url, bearer.as_deref(), limit) {
            Ok((name, tools)) => println!("server={name} tools={}", tools.into_iter().collect::<Vec<_>>().join(",")),
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        },
        "call" => {
            if args.len() != 5 {
                usage();
            }
            let arguments: serde_json::Value = match serde_json::from_str(&args[4]) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("参数不是合法 JSON: {e}");
                    std::process::exit(2);
                }
            };
            match client.call_tool(url, bearer.as_deref(), &args[3], &arguments, limit) {
                Ok(v) => println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default()),
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            }
        }
        _ => usage(),
    }
}
