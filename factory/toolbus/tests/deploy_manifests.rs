//! 随包工具清单的静态校验：deploy/tools.d 下只允许指向本机回环地址的 HTTP MCP 插件，
//! 且槽位集合恰好是评审通过的那一个。
//! 本测试只做静态校验：不连接任何服务、不启动任何进程、不监听任何端口。

use factory_toolbus::{MethodKind, ToolPlugin, ToolTransport};
use std::collections::BTreeSet;
use std::path::Path;

/// 清单里令牌文件的唯一合法路径（由 deploy/install-toolsvc.sh 创建）。
const TOKEN_FILE: &str = "/etc/rongos/toolsvc.token";

#[test]
fn shipped_manifests_are_http_only_and_cover_exactly_the_reviewed_slots() {
    let dir = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../deploy/tools.d"));
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("读取清单目录 {} 失败: {e}", dir.display()))
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("toml"))
        .collect();
    files.sort();
    assert!(!files.is_empty(), "deploy/tools.d 下没有任何清单");

    let mut slots = BTreeSet::new();
    let mut method_names = BTreeSet::new();
    let mut urls = BTreeSet::new();
    for path in &files {
        let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("?");
        let text = std::fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("读取清单 {name} 失败: {e}"));
        let plugin = ToolPlugin::from_toml_str(&text)
            .unwrap_or_else(|e| panic!("清单 {name} 未通过校验: {e}"));

        match &plugin.transport {
            ToolTransport::McpHttp { url, auth_token_file } => {
                assert!(
                    url.starts_with("http://127.0.0.1:"),
                    "{name}: URL 必须指向本机回环地址，实际是 {url}"
                );
                assert_eq!(
                    auth_token_file.as_deref(),
                    Some(TOKEN_FILE),
                    "{name}: 令牌文件路径必须是 {TOKEN_FILE}"
                );
                urls.insert(url.clone());
            }
            other => panic!("{name}: 随包清单只允许 mcp_http，实际是 {other:?}"),
        }

        assert!(plugin.policy.read_only, "{name}: 随包插件必须是只读的");
        assert!(!plugin.policy.requires_approval, "{name}: 随包插件不应要求审批");
        assert!(plugin.policy.default_wall_ms > 0, "{name}: 必须给出正的墙钟上限");

        for m in &plugin.methods {
            assert_eq!(m.kind, MethodKind::Read, "{name}: 方法 {} 必须是 read", m.name);
            assert!(
                m.path_args.is_empty(),
                "{name}: 方法 {} 不应声明 path_args",
                m.name
            );
            assert!(
                m.url_args.is_empty(),
                "{name}: 方法 {} 不应声明 url_args",
                m.name
            );
            assert!(
                m.url_allowlist.is_empty(),
                "{name}: 方法 {} 不应声明 url_allowlist",
                m.name
            );
            method_names.insert(m.name.clone());
            assert_eq!(
                m.args_schema.get("additionalProperties"),
                Some(&serde_json::Value::Bool(false)),
                "{name}: 方法 {} 的 args_schema 必须写 additionalProperties = false",
                m.name
            );
        }

        assert!(
            slots.insert(plugin.slot.clone()),
            "{name}: 槽位 {} 重复",
            plugin.slot
        );
    }

    let expected: BTreeSet<String> = ["kb.docs".to_string()].into_iter().collect();
    assert_eq!(slots, expected, "随包槽位集合与评审结果不一致");

    let expected_methods: BTreeSet<String> = ["kb_search".to_string()].into_iter().collect();
    assert_eq!(method_names, expected_methods, "随包方法名集合与评审结果不一致");

    let expected_urls: BTreeSet<String> = ["http://127.0.0.1:9200/mcp".to_string()].into_iter().collect();
    assert_eq!(urls, expected_urls, "随包 URL 集合与评审结果不一致");
}
