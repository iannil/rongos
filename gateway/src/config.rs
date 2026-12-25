//! 线 2:网关配置装配(规格 §6.1、§6.5)。启动与 SIGHUP 重载共用这一套:
//! 路由三键「文件优先」,其余键「环境变量优先」;外网没配置等同远端不可用(L2-9)。

use crate::route::Route;
use crate::{Config, Provider};
use std::path::{Path, PathBuf};

pub const DEFAULT_DATA_ENV_FILE: &str = "/var/lib/rongos/gateway.env";
pub const DEFAULT_ETC_ENV_FILE: &str = "/etc/rongos/gateway.env";
pub const DEFAULT_PID_FILE: &str = "/run/rongos/gateway.pid";

/// 出厂种子写的缺省上游(board/scripts/mk-uefi-image.sh 与 board/scripts/mk-board-image.sh)。
/// 没有 key 时它必然 401,而 401 不回落——所以「上游仍是它、且没有任何 key」按外网未配置处理
/// (L2-9 的目的:装了大模型、没配 key 时默认就能离线工作)。
pub const FACTORY_DEFAULT_UPSTREAM: &str = "https://api.deepseek.com/v1/chat/completions";

/// gateway.env 的全部内容(保序;同名键以后出现的为准)。
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FileConfig {
    pub entries: Vec<(String, String)>,
}

impl FileConfig {
    /// 解析 `KEY=value` / `export KEY=value`;空行与 `#` 开头的行跳过;
    /// 值两侧的成对单/双引号去掉。读不懂的行跳过并打一行 stderr。
    pub fn parse(text: &str) -> FileConfig {
        let mut entries = Vec::new();
        for (idx, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let line = line.strip_prefix("export ").unwrap_or(line).trim_start();
            let Some((k, v)) = line.split_once('=') else {
                eprintln!("gateway: env 文件第 {} 行不是 KEY=value,跳过: {raw}", idx + 1);
                continue;
            };
            let key = k.trim();
            if key.is_empty() {
                continue;
            }
            let val = v.trim();
            let val = val
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .or_else(|| val.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
                .unwrap_or(val);
            entries.push((key.to_string(), val.to_string()));
        }
        FileConfig { entries }
    }

    pub fn get(&self, key: &str) -> Option<String> {
        self.entries.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v.clone())
    }
}

fn nonempty(v: Option<String>) -> Option<String> {
    v.filter(|s| !s.is_empty())
}

pub fn read_env_file(path: &Path) -> Option<FileConfig> {
    std::fs::read_to_string(path).ok().map(|t| FileConfig::parse(&t))
}

/// 网关要读的 env 文件:RONGOS_LLM_ENV_FILE;否则 /var/lib/rongos/gateway.env,不存在就 /etc/rongos/gateway.env。
pub fn env_file_path() -> PathBuf {
    if let Some(p) = nonempty(std::env::var("RONGOS_LLM_ENV_FILE").ok()) {
        return PathBuf::from(p);
    }
    let data = PathBuf::from(DEFAULT_DATA_ENV_FILE);
    if data.exists() {
        data
    } else {
        PathBuf::from(DEFAULT_ETC_ENV_FILE)
    }
}

/// pid 文件:RONGOS_LLM_PID_FILE,缺省 /run/rongos/gateway.pid(rongos-model 按它找网关发 SIGHUP)。
pub fn pid_file_path() -> PathBuf {
    PathBuf::from(nonempty(std::env::var("RONGOS_LLM_PID_FILE").ok()).unwrap_or_else(|| DEFAULT_PID_FILE.to_string()))
}

fn read_key_file(path: &str) -> Option<String> {
    std::fs::read_to_string(path).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

pub fn default_upstream(provider: Provider) -> &'static str {
    match provider {
        Provider::Anthropic => "https://api.anthropic.com/v1/messages",
        Provider::OpenAi => "https://api.openai.com/v1/chat/completions",
    }
}

pub fn default_model(provider: Provider) -> &'static str {
    match provider {
        Provider::Anthropic => "claude-sonnet-5-5",
        Provider::OpenAi => "deepseek-chat",
    }
}

/// 解析多模型别名表：`alias1=target1,alias2=target2`（如 `glm=glm-4.5,kimi=kimi-k2,deepseek=deepseek-chat`）。
pub fn parse_model_aliases(spec: &str) -> Vec<(String, String)> {
    spec.split(',')
        .filter_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            let k = k.trim();
            let v = v.trim();
            if k.is_empty() || v.is_empty() {
                None
            } else {
                Some((k.to_string(), v.to_string()))
            }
        })
        .collect()
}

/// 若 `name` 命中别名表则返回映射后的目标模型名，否则原样返回。
pub fn resolve_model_alias(spec: &str, name: &str) -> String {
    parse_model_aliases(spec)
        .into_iter()
        .rev()
        .find(|(alias, _)| alias == name)
        .map(|(_, target)| target)
        .unwrap_or_else(|| name.to_string())
}

/// 解析 Embedding 上游地址（`RONGOS_EMBEDDING_UPSTREAM` 优先于 env 文件，未配置返回 `None`）。
pub fn resolve_embedding_upstream(file: &FileConfig, env: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    nonempty(env("RONGOS_EMBEDDING_UPSTREAM")).or_else(|| nonempty(file.get("RONGOS_EMBEDDING_UPSTREAM")))
}

/// 解析 Embedding 模型名（`RONGOS_EMBEDDING_MODEL` 环境变量优先于 env 文件，未配置返回 `None`）。
pub fn resolve_embedding_model(file: &FileConfig, env: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    nonempty(env("RONGOS_EMBEDDING_MODEL")).or_else(|| nonempty(file.get("RONGOS_EMBEDDING_MODEL")))
}

/// 装配一份 Config。`env` 只读进程环境;`file` 是 env 文件的内容(没有文件就传 `FileConfig::default()`)。
pub fn load_from(file: &FileConfig, env: &dyn Fn(&str) -> Option<String>) -> Config {
    // 路由三键:文件里有就用文件,没有才看环境变量(L2-10)
    let file_first = |key: &str| nonempty(file.get(key)).or_else(|| nonempty(env(key)));
    // 其余键:环境变量优先于文件
    let env_first = |key: &str| nonempty(env(key)).or_else(|| nonempty(file.get(key)));

    let provider = env_first("RONGOS_LLM_PROVIDER").map(|s| Provider::from_env_str(&s)).unwrap_or(Provider::Anthropic);
    let upstream_set = env_first("RONGOS_LLM_UPSTREAM");
    let upstream_url = upstream_set.clone().unwrap_or_else(|| default_upstream(provider).to_string());
    let raw_model = env_first("RONGOS_LLM_MODEL").unwrap_or_else(|| default_model(provider).to_string());
    let aliases_spec = env_first("RONGOS_LLM_MODEL_ALIASES");
    let model_aliased = aliases_spec.is_some();
    let model = match aliases_spec {
        Some(spec) => resolve_model_alias(&spec, &raw_model),
        None => raw_model,
    };
    let api_key = env_first("RONGOS_LLM_KEY_FILE")
        .and_then(|p| read_key_file(&p))
        .or_else(|| env_first("RONGOS_ANTHROPIC_KEY_FILE").and_then(|p| read_key_file(&p)))
        .or_else(|| env_first("RONGOS_LLM_API_KEY"))
        .or_else(|| env_first("RONGOS_ANTHROPIC_KEY"));
    // 探针只看进程环境:重载不影响它(规格 §6.5)
    let probe = env("RONGOS_LLM_PROBE").as_deref() == Some("1");
    let local_url = file_first("RONGOS_LLM_LOCAL_UPSTREAM");
    let local_model = file_first("RONGOS_LLM_LOCAL_MODEL");
    let route = match file_first("RONGOS_LLM_ROUTE") {
        Some(v) => match Route::parse(&v) {
            Some(r) => r,
            None => {
                eprintln!("gateway: RONGOS_LLM_ROUTE={v} 不是合法路由,按未设置处理");
                Route::compat(local_url.is_some())
            }
        },
        None => Route::compat(local_url.is_some()),
    };
    // 外网未配置 = 没显式写上游地址、也没有任何 key(L2-9);上游仍是出厂缺省(FACTORY_DEFAULT_UPSTREAM)
    // 且没有任何 key 时同样按未配置处理(终审修订 F-1:它必然 401,而 401 不回落)
    let remote_configured =
        api_key.is_some() || (upstream_set.is_some() && upstream_url != FACTORY_DEFAULT_UPSTREAM);
    let embedding_url = resolve_embedding_upstream(file, env);
    let embedding_model = resolve_embedding_model(file, env);
    Config {
        provider,
        upstream_url,
        api_key,
        model,
        probe,
        local_url,
        local_model,
        route,
        remote_configured,
        embedding_url,
        embedding_model,
        model_aliased,
    }
}

/// 启动与重载的入口:进程环境 + env 文件。
pub fn load_config() -> Config {
    let path = env_file_path();
    let file = match read_env_file(&path) {
        Some(f) => f,
        None => {
            if path.exists() {
                eprintln!("gateway: 读不了 {},按没有 env 文件处理", path.display());
            }
            FileConfig::default()
        }
    };
    load_from(&file, &|k| std::env::var(k).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env_of(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
        move |k| pairs.iter().find(|(key, _)| *key == k).map(|(_, v)| v.to_string())
    }

    #[test]
    fn parses_env_file_lines() {
        let f = FileConfig::parse(
            "# 注释\n\nRONGOS_LLM_ROUTE=local-first\nexport RONGOS_LLM_LOCAL_MODEL=\"8b\"\nRONGOS_LLM_UPSTREAM='http://x/v1'\nBARE\n  SPACED = v  \nRONGOS_LLM_ROUTE=local-only\n",
        );
        assert_eq!(f.get("RONGOS_LLM_ROUTE").as_deref(), Some("local-only"), "同名键以后出现的为准");
        assert_eq!(f.get("RONGOS_LLM_LOCAL_MODEL").as_deref(), Some("8b"));
        assert_eq!(f.get("RONGOS_LLM_UPSTREAM").as_deref(), Some("http://x/v1"));
        assert_eq!(f.get("SPACED").as_deref(), Some("v"));
        assert_eq!(f.get("BARE"), None);
        assert_eq!(f.get("MISSING"), None);
    }

    #[test]
    fn route_keys_prefer_the_file_and_other_keys_prefer_the_env() {
        let file = FileConfig::parse(
            "RONGOS_LLM_ROUTE=local-only\nRONGOS_LLM_LOCAL_UPSTREAM=http://file-local/v1\nRONGOS_LLM_LOCAL_MODEL=8b\nRONGOS_LLM_UPSTREAM=http://file-remote/v1\nRONGOS_LLM_MODEL=file-model\n",
        );
        let env = env_of(&[
            ("RONGOS_LLM_ROUTE", "remote-only"),
            ("RONGOS_LLM_LOCAL_UPSTREAM", "http://env-local/v1"),
            ("RONGOS_LLM_LOCAL_MODEL", "env-model"),
            ("RONGOS_LLM_UPSTREAM", "http://env-remote/v1"),
            ("RONGOS_LLM_MODEL", "env-model-2"),
        ]);
        let c = load_from(&file, &env);
        assert_eq!(c.route, Route::LocalOnly);
        assert_eq!(c.local_url.as_deref(), Some("http://file-local/v1"));
        assert_eq!(c.local_model.as_deref(), Some("8b"));
        assert_eq!(c.upstream_url, "http://env-remote/v1");
        assert_eq!(c.model, "env-model-2");
        assert!(c.remote_configured);
        assert!(!c.probe);
    }

    #[test]
    fn unset_route_falls_back_to_the_compat_rule() {
        let env = env_of(&[]);
        let none = load_from(&FileConfig::default(), &env);
        assert_eq!(none.route, Route::RemoteOnly);
        assert_eq!(none.local_url, None);
        assert_eq!(none.upstream_url, default_upstream(Provider::Anthropic));
        assert_eq!(none.model, default_model(Provider::Anthropic));
        assert!(!none.remote_configured, "没写上游也没有 key:远端视为未配置");

        let with_local = load_from(&FileConfig::parse("RONGOS_LLM_LOCAL_UPSTREAM=http://127.0.0.1:8902/v1/chat/completions\n"), &env);
        assert_eq!(with_local.route, Route::RemoteFirst);
        assert!(!with_local.remote_configured);

        let bad = load_from(&FileConfig::parse("RONGOS_LLM_ROUTE=Local-First\nRONGOS_LLM_LOCAL_UPSTREAM=http://l/v1\n"), &env);
        assert_eq!(bad.route, Route::RemoteFirst, "非法路由值按未设置处理");
    }

    #[test]
    fn provider_and_key_come_from_env_first_then_file() {
        let file = FileConfig::parse("RONGOS_LLM_PROVIDER=openai\nRONGOS_LLM_UPSTREAM=http://file/v1\n");
        let c = load_from(&file, &env_of(&[("RONGOS_LLM_PROVIDER", "qwen")]));
        assert_eq!(c.provider, Provider::OpenAi);
        assert_eq!(c.upstream_url, "http://file/v1");
        assert!(c.remote_configured);

        let dir = std::env::temp_dir().join(format!("gw-config-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key_file = dir.join("k");
        let key_env = dir.join("k2");
        std::fs::write(&key_file, "file-key\n").unwrap();
        std::fs::write(&key_env, "env-file-key\n").unwrap();
        let f2 = FileConfig::parse(&format!("RONGOS_LLM_KEY_FILE={}\n", key_file.display()));

        // 文件里的 RONGOS_LLM_KEY_FILE 与环境变量的同名键同位,先于 RONGOS_LLM_API_KEY(与旧的 main.rs 顺序一致)
        let c2 = load_from(&f2, &env_of(&[("RONGOS_LLM_API_KEY", "env-key")]));
        assert_eq!(c2.api_key.as_deref(), Some("file-key"));
        assert!(c2.remote_configured);
        let c3 = load_from(&f2, &env_of(&[]));
        assert_eq!(c3.api_key.as_deref(), Some("file-key"));

        // 同名键环境变量优先于文件
        let c4 = load_from(&f2, &|k: &str| match k {
            "RONGOS_LLM_KEY_FILE" => Some(key_env.to_string_lossy().into_owned()),
            "RONGOS_LLM_API_KEY" => Some("env-key".into()),
            _ => None,
        });
        assert_eq!(c4.api_key.as_deref(), Some("env-file-key"));

        // 只有环境变量里的 key
        let c5 = load_from(&FileConfig::default(), &env_of(&[("RONGOS_LLM_API_KEY", "env-key")]));
        assert_eq!(c5.api_key.as_deref(), Some("env-key"));
        assert!(c5.remote_configured);
        assert_eq!(c5.upstream_url, default_upstream(Provider::Anthropic));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn factory_default_upstream_without_key_counts_as_unconfigured() {
        let local = "RONGOS_LLM_LOCAL_UPSTREAM=http://127.0.0.1:8902/v1/chat/completions\n";
        // 出厂种子 + 没 key(指向不存在的 key 文件)+ 已装本地:未配置,remote-first 直接走本地
        let seed = FileConfig::parse(&format!(
            "RONGOS_LLM_PROVIDER=openai\nRONGOS_LLM_UPSTREAM={FACTORY_DEFAULT_UPSTREAM}\nRONGOS_LLM_MODEL=deepseek-chat\nRONGOS_LLM_KEY_FILE=/nonexistent/llm_key\n{local}"
        ));
        let c = load_from(&seed, &env_of(&[]));
        assert_eq!(c.api_key, None);
        assert!(!c.remote_configured);
        assert_eq!(c.route, Route::RemoteFirst);
        // 同一个上游,有 key 就是已配置
        let with_key = load_from(&seed, &env_of(&[("RONGOS_LLM_API_KEY", "k")]));
        assert!(with_key.remote_configured);
        // 自定义上游(哪怕没有 key)仍是已配置
        let custom = FileConfig::parse(&format!("RONGOS_LLM_UPSTREAM=http://my-llm/v1\n{local}"));
        assert!(load_from(&custom, &env_of(&[])).remote_configured);
    }

    #[test]
    fn factory_default_upstream_matches_the_image_seeds() {
        for seed in ["../board/scripts/mk-uefi-image.sh", "../board/scripts/mk-board-image.sh"] {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(seed);
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("读不到 {}: {e}", path.display()));
            assert!(text.contains(FACTORY_DEFAULT_UPSTREAM), "{seed} 里没有出厂缺省上游");
        }
    }

    #[test]
    fn key_variables_fall_back_to_the_env_file() {
        let file = FileConfig::parse("RONGOS_LLM_API_KEY=file-key\nRONGOS_ANTHROPIC_KEY=file-anthropic\n");
        let c = load_from(&file, &env_of(&[]));
        assert_eq!(c.api_key.as_deref(), Some("file-key"));
        // 环境变量仍然优先
        let c2 = load_from(&file, &env_of(&[("RONGOS_LLM_API_KEY", "env-key")]));
        assert_eq!(c2.api_key.as_deref(), Some("env-key"));
        // 只有 RONGOS_ANTHROPIC_KEY 时也能从文件拿到
        let c3 = load_from(&FileConfig::parse("RONGOS_ANTHROPIC_KEY=file-anthropic\n"), &env_of(&[]));
        assert_eq!(c3.api_key.as_deref(), Some("file-anthropic"));
    }

    #[test]
    fn model_aliases_resolve_configured_names() {
        let env = env_of(&[
            ("RONGOS_LLM_PROVIDER", "openai"),
            ("RONGOS_LLM_MODEL", "glm"),
            ("RONGOS_LLM_MODEL_ALIASES", "glm=glm-4.5,kimi=kimi-k2, bad , deepseek=deepseek-chat"),
        ]);
        let c = load_from(&FileConfig::default(), &env);
        assert_eq!(c.model, "glm-4.5");
        assert_eq!(resolve_model_alias("glm=glm-4.5,kimi=kimi-k2", "kimi"), "kimi-k2");
        assert_eq!(resolve_model_alias("glm=glm-4.5", "deepseek-chat"), "deepseek-chat");
    }

    #[test]
    fn embedding_upstream_prefers_env_over_file() {
        let file = FileConfig::parse("RONGOS_EMBEDDING_UPSTREAM=http://file-emb/v1/embeddings\n");
        assert_eq!(resolve_embedding_upstream(&file, &env_of(&[])).as_deref(), Some("http://file-emb/v1/embeddings"));
        assert_eq!(
            resolve_embedding_upstream(&file, &env_of(&[("RONGOS_EMBEDDING_UPSTREAM", "http://env-emb/v1/embeddings")])).as_deref(),
            Some("http://env-emb/v1/embeddings")
        );
        assert_eq!(resolve_embedding_upstream(&FileConfig::default(), &env_of(&[])), None);
    }

    #[test]
    fn model_aliased_flags_only_when_alias_table_is_configured() {
        let with_aliases = load_from(
            &FileConfig::default(),
            &env_of(&[
                ("RONGOS_LLM_PROVIDER", "openai"),
                ("RONGOS_LLM_MODEL", "glm"),
                ("RONGOS_LLM_MODEL_ALIASES", "glm=glm-4.5"),
            ]),
        );
        assert_eq!(with_aliases.model, "glm-4.5", "解析逻辑不变");
        assert!(with_aliases.model_aliased, "配置了别名表即保守标 true");

        // 别名键只在文件里配置(env 未设)同样算配置过
        let file_aliases = load_from(
            &FileConfig::parse("RONGOS_LLM_MODEL_ALIASES=glm=glm-4.5\nRONGOS_LLM_MODEL=glm\n"),
            &env_of(&[]),
        );
        assert_eq!(file_aliases.model, "glm-4.5");
        assert!(file_aliases.model_aliased);

        let plain = load_from(&FileConfig::default(), &env_of(&[("RONGOS_LLM_MODEL", "glm-4.5")]));
        assert_eq!(plain.model, "glm-4.5");
        assert!(!plain.model_aliased);
        let empty = load_from(&FileConfig::default(), &env_of(&[("RONGOS_LLM_MODEL_ALIASES", "")]));
        assert!(!empty.model_aliased, "空别名键按未配置处理");
    }
}
