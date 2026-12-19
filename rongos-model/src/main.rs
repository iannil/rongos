//! rongos-model 入口:把 CliError 映射成退出码。

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(|s| s.as_str()) {
        Some("--version" | "-V") => {
            println!("rongos-model {}", env!("CARGO_PKG_VERSION"));
            return;
        }
        Some("--help" | "-h") => {
            print!("{}", rongos_model::cli::USAGE);
            return;
        }
        _ => {}
    }
    match rongos_model::cli::run(&args) {
        Ok(()) => {}
        Err(e) => {
            eprintln!("rongos-model: {e}");
            std::process::exit(e.exit_code());
        }
    }
}
