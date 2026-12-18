//! rongos-toolsvc 入口：解析参数、加载令牌、检查目录、绑定端口并进入服务循环。

use rongos_toolsvc::kb::{Kb, KbTool, Limits};
use rongos_toolsvc::{auth, http, App};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;

const USAGE: &str = "用法: rongos-toolsvc --listen ADDR --token-file PATH --kb-root DIR --kb-index DIR";

struct Args {
    listen: String,
    token_file: PathBuf,
    kb_root: PathBuf,
    kb_index: PathBuf,
}

/// 四个参数缺一个、多一个不认识的、或某个参数没带值，都算用法错误。
fn parse_args() -> Result<Args, ()> {
    let mut listen: Option<String> = None;
    let mut token_file: Option<String> = None;
    let mut kb_root: Option<String> = None;
    let mut kb_index: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let slot = match arg.as_str() {
            "--listen" => &mut listen,
            "--token-file" => &mut token_file,
            "--kb-root" => &mut kb_root,
            "--kb-index" => &mut kb_index,
            _ => return Err(()),
        };
        *slot = Some(args.next().ok_or(())?);
    }
    Ok(Args {
        listen: listen.ok_or(())?,
        token_file: PathBuf::from(token_file.ok_or(())?),
        kb_root: PathBuf::from(kb_root.ok_or(())?),
        kb_index: PathBuf::from(kb_index.ok_or(())?),
    })
}

fn main() {
    let args = match parse_args() {
        Ok(args) => args,
        Err(()) => {
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    };

    let token = match auth::load_token_file(&args.token_file) {
        Ok(token) => token,
        Err(e) => {
            eprintln!("rongos-toolsvc: {e}");
            std::process::exit(1);
        }
    };

    if !args.kb_root.is_dir() {
        eprintln!(
            "rongos-toolsvc: --kb-root 必须是已存在的目录: {}",
            args.kb_root.display()
        );
        std::process::exit(1);
    }
    if let Err(e) = std::fs::create_dir_all(&args.kb_index) {
        eprintln!(
            "rongos-toolsvc: 无法创建 --kb-index {}: {e}",
            args.kb_index.display()
        );
        std::process::exit(1);
    }

    let kb = match Kb::open(&args.kb_root, &args.kb_index, Limits::default()) {
        Ok(kb) => Arc::new(kb),
        Err(e) => {
            eprintln!("rongos-toolsvc: {e}");
            std::process::exit(1);
        }
    };

    let listener = match TcpListener::bind(&args.listen) {
        Ok(listener) => listener,
        Err(e) => {
            eprintln!("rongos-toolsvc: 绑定 {} 失败: {e}", args.listen);
            std::process::exit(1);
        }
    };
    let addr = match listener.local_addr() {
        Ok(addr) => addr.to_string(),
        Err(_) => args.listen.clone(),
    };
    eprintln!("rongos-toolsvc: listening on {addr}");

    let app = Arc::new(App::new(token).with_tool(Box::new(KbTool::new(kb))));
    if let Err(e) = http::serve(listener, app) {
        eprintln!("rongos-toolsvc: 服务循环出错: {e}");
        std::process::exit(1);
    }
}
