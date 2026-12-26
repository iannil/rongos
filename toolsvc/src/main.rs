//! rongos-toolsvc 入口。受控模式和公开库分别初始化，校验模式不监听端口。

use rongos_toolsvc::kb::{catalog::Catalog, Kb, KbTool, Limits};
use rongos_toolsvc::{auth, http, App};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;

const USAGE: &str = "用法: rongos-toolsvc (--listen ADDR | --check-kb-catalog) --token-file PATH --kb-root DIR --kb-index DIR [--kb-catalog PATH]";

struct Args {
    listen: Option<String>,
    token_file: PathBuf,
    kb_root: PathBuf,
    kb_index: PathBuf,
    catalog: Option<PathBuf>,
}

fn parse_args() -> Result<Args, ()> {
    let (mut listen, mut token_file, mut kb_root, mut kb_index, mut catalog) =
        (None, None, None, None, None);
    let mut check = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let slot = match arg.as_str() {
            "--listen" => &mut listen,
            "--token-file" => &mut token_file,
            "--kb-root" => &mut kb_root,
            "--kb-index" => &mut kb_index,
            "--kb-catalog" => &mut catalog,
            "--check-kb-catalog" if !check => {
                check = true;
                continue;
            }
            _ => return Err(()),
        };
        let value = args.next().ok_or(())?;
        if value.starts_with("--") || slot.replace(value).is_some() {
            return Err(());
        }
    }
    if check == listen.is_some() || (check && catalog.is_none()) {
        return Err(());
    }
    Ok(Args {
        listen,
        token_file: PathBuf::from(token_file.ok_or(())?),
        kb_root: PathBuf::from(kb_root.ok_or(())?),
        kb_index: PathBuf::from(kb_index.ok_or(())?),
        catalog: catalog.map(PathBuf::from),
    })
}

fn run(args: Args) -> Result<(), String> {
    let app = if let Some(path) = &args.catalog {
        let (catalog, token) =
            Catalog::open(&args.kb_root, path, &args.kb_index, &args.token_file)?;
        if args.listen.is_none() {
            catalog.check()?;
            println!("catalog verified");
            return Ok(());
        }
        let mut app = App::new(token);
        app.catalog = Some(catalog);
        app
    } else {
        let token = auth::load_token_file(&args.token_file)?;
        if !args.kb_root.is_dir() {
            return Err(format!(
                "--kb-root 必须是已存在的目录: {}",
                args.kb_root.display()
            ));
        }
        std::fs::create_dir_all(&args.kb_index)
            .map_err(|e| format!("无法创建 --kb-index {}: {e}", args.kb_index.display()))?;
        let kb = Kb::open(&args.kb_root, &args.kb_index, Limits::default())?;
        App::new(token).with_tool(Box::new(KbTool::new(Arc::new(kb))))
    };
    let listen = args.listen.ok_or(USAGE)?;
    let listener = TcpListener::bind(&listen).map_err(|e| format!("绑定 {listen} 失败: {e}"))?;
    let addr = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or(listen);
    eprintln!("rongos-toolsvc: listening on {addr}");
    http::serve(listener, Arc::new(app)).map_err(|e| format!("服务循环出错: {e}"))
}

fn main() {
    let args = parse_args().unwrap_or_else(|_| {
        eprintln!("{USAGE}");
        std::process::exit(2);
    });
    if let Err(e) = run(args) {
        eprintln!("rongos-toolsvc: {e}");
        std::process::exit(1);
    }
}
