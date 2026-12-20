//! 内置模型清单:include_str! 进二进制;可用 /etc/rongos/models.toml 覆盖或追加。

use serde::Deserialize;
use std::path::Path;

pub const EMBEDDED: &str = include_str!("../manifest.toml");
pub const OVERRIDE_PATH: &str = "/etc/rongos/models.toml";

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct Model {
    pub id: String,
    /// "system"(系统槽 8901,命令翻译)或 "task"(任务槽 8902)。
    pub slot: String,
    /// 相对镜像站根的路径。
    pub path: String,
    /// 字节数;缺省表示不校验大小。
    #[serde(default)]
    pub size: Option<u64>,
    pub sha256: String,
    #[serde(default)]
    pub min_ram_gib: u64,
    #[serde(default)]
    pub min_disk_gib: u64,
    #[serde(default)]
    pub source: String,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct Manifest {
    #[serde(default)]
    pub mirrors: Vec<String>,
    #[serde(default)]
    pub model: Vec<Model>,
}

/// 覆盖文件里的一条模型(id / path 会拼进落盘路径,所以先校验;内置清单不校验)。
/// id:非空、不含 `/`、不含 NUL、不是 `.` 也不是 `..`。
/// path:非空、不是绝对路径、按 `/` 切开后没有任何一段是 `..`、不含 NUL。
fn validate_override(p: &Path, m: &Model) -> Result<(), String> {
    let bad_id = m.id.is_empty() || m.id.contains('/') || m.id.contains('\0') || m.id == "." || m.id == "..";
    if bad_id {
        return Err(format!("清单 {} 的模型 id「{}」不合法:不能为空、含 /、或是 . / ..", p.display(), m.id));
    }
    let bad_path =
        m.path.is_empty() || m.path.starts_with('/') || m.path.contains('\0') || m.path.split('/').any(|s| s == "..");
    if bad_path {
        return Err(format!(
            "清单 {} 的模型 path「{}」不合法:不能为空、不能是绝对路径、不能含 .. 段",
            p.display(),
            m.path
        ));
    }
    Ok(())
}

impl Manifest {
    pub fn parse(text: &str) -> Result<Manifest, String> {
        toml::from_str(text).map_err(|e| format!("清单解析失败: {e}"))
    }

    pub fn embedded() -> Manifest {
        Self::parse(EMBEDDED).expect("内置清单必须能解析")
    }

    /// 内置清单 + 覆盖文件(存在才读)。覆盖文件里同 id 的档整条替换,新 id 追加;
    /// 覆盖文件给了非空 mirrors 就整体替换镜像站列表。
    pub fn load_from(override_path: Option<&Path>) -> Result<Manifest, String> {
        let mut m = Self::embedded();
        let Some(p) = override_path else { return Ok(m) };
        if !p.exists() {
            return Ok(m);
        }
        let text = std::fs::read_to_string(p).map_err(|e| format!("读 {} 失败: {e}", p.display()))?;
        let over = Self::parse(&text)?;
        for om in &over.model {
            validate_override(p, om)?;
        }
        if !over.mirrors.is_empty() {
            m.mirrors = over.mirrors;
        }
        for om in over.model {
            match m.model.iter_mut().find(|x| x.id == om.id) {
                Some(slot) => *slot = om,
                None => m.model.push(om),
            }
        }
        Ok(m)
    }

    pub fn load() -> Result<Manifest, String> {
        Self::load_from(Some(Path::new(OVERRIDE_PATH)))
    }

    pub fn find(&self, id: &str) -> Option<&Model> {
        self.model.iter().find(|m| m.id == id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_manifest_parses_with_four_tiers() {
        let m = Manifest::embedded();
        assert_eq!(m.mirrors.len(), 2);
        let ids: Vec<&str> = m.model.iter().map(|x| x.id.as_str()).collect();
        assert_eq!(ids, ["small", "8b", "30b", "test"]);
        let small = m.find("small").unwrap();
        assert_eq!(small.slot, "system");
        assert_eq!(small.size, Some(639_446_688));
        assert_eq!(small.sha256, "9465e63a22add5354d9bb4b99e90117043c7124007664907259bd16d043bb031");
        let b30 = m.find("30b").unwrap();
        assert_eq!(b30.slot, "task");
        assert_eq!(b30.size, Some(18_556_689_568));
        assert_eq!((b30.min_ram_gib, b30.min_disk_gib), (32, 20));
        assert!(b30.source.starts_with("third-party:unsloth"));
        for x in &m.model {
            assert_eq!(x.sha256.len(), 64);
            assert!(x.sha256.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        }
        assert!(m.find("nope").is_none());
    }

    #[test]
    fn override_replaces_same_id_and_appends_new() {
        let dir = std::env::temp_dir().join(format!("rongos-model-manifest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("models.toml");
        std::fs::write(
            &p,
            r#"
mirrors = ["http://127.0.0.1:1"]
[[model]]
id = "8b"
slot = "task"
path = "x/y.gguf"
size = 1
sha256 = "aa"
[[model]]
id = "home"
slot = "task"
path = "h/ome.gguf"
sha256 = "bb"
"#,
        )
        .unwrap();
        let m = Manifest::load_from(Some(&p)).unwrap();
        assert_eq!(m.mirrors, ["http://127.0.0.1:1"]);
        assert_eq!(m.model.len(), 5);
        assert_eq!(m.find("8b").unwrap().sha256, "aa");
        assert_eq!(m.find("8b").unwrap().size, Some(1));
        assert_eq!(m.find("home").unwrap().size, None);
        assert_eq!(m.find("small").unwrap().sha256, "9465e63a22add5354d9bb4b99e90117043c7124007664907259bd16d043bb031");
        let none = Manifest::load_from(Some(&dir.join("absent.toml"))).unwrap();
        assert_eq!(none, Manifest::embedded());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn override_rejects_bad_ids_and_paths() {
        let dir = std::env::temp_dir().join(format!("rongos-model-manifest-bad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("models.toml");
        let doc = |id: &str, path: &str| {
            format!("[[model]]\nid = \"{id}\"\nslot = \"task\"\npath = \"{path}\"\nsha256 = \"aa\"\n")
        };
        for id in ["..", "a/b", ""] {
            std::fs::write(&p, doc(id, "x/y.gguf")).unwrap();
            let err = Manifest::load_from(Some(&p)).unwrap_err();
            assert!(err.contains(&p.display().to_string()), "{err}");
            assert!(err.contains("id「"), "{err}");
        }
        for path in ["/abs/x.gguf", "../x.gguf", "a/../b"] {
            std::fs::write(&p, doc("home", path)).unwrap();
            let err = Manifest::load_from(Some(&p)).unwrap_err();
            assert!(err.contains(&p.display().to_string()), "{err}");
            assert!(err.contains("path「"), "{err}");
        }
        // 合法的覆盖照旧通过。
        std::fs::write(&p, doc("home", "h/ome.gguf")).unwrap();
        assert!(Manifest::load_from(Some(&p)).is_ok());

        // NUL 不经 TOML 解析(转义写法靠不住),直接构造一条来验 id 与 path 都要拒。
        let mut m = Manifest::embedded().model[0].clone();
        m.id = "a\0b".into();
        assert!(validate_override(&p, &m).is_err());
        let mut m = Manifest::embedded().model[0].clone();
        m.path = "a\0b".into();
        assert!(validate_override(&p, &m).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn bad_toml_is_an_error() {
        assert!(Manifest::parse("[[model]").is_err());
        assert!(Manifest::parse("[[model]]\nid = \"x\"\n").is_err(), "缺 path / sha256 必须报错");
    }
}
