//! 控制面身份目录（C2）。
//! - UDS：内核给出的对端 uid → 角色映射表（uid 0 恒为 root/Admin）。
//! - HTTP：Bearer 令牌 →（actor，角色）；只存令牌的 SHA-256。
//! - 05.1 成员关系读侧管线：解析出的主体可查询其组织可见域（不做请求路径强制）。

use factory_core::governance::ActorRole;
use factory_core::membership::MembershipStore;
use factory_core::space::SpaceStore;
use factory_toolbus::sha256::sha256_hex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

#[derive(Debug, Deserialize)]
struct ActorsFile {
    #[serde(default)]
    actor: Vec<ActorEntry>,
}

#[derive(Debug, Deserialize)]
struct ActorEntry {
    uid: u32,
    name: String,
    role: ActorRole,
}

/// uid → (actor, role)。uid 0 恒为 root/Admin，不允许在表里登记。
#[derive(Debug, Default, Clone)]
pub struct ActorDirectory {
    by_uid: BTreeMap<u32, (String, ActorRole)>,
}

impl ActorDirectory {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn from_entries(entries: Vec<(u32, String, ActorRole)>) -> Result<Self, String> {
        let mut by_uid = BTreeMap::new();
        for (uid, name, role) in entries {
            if uid == 0 {
                return Err("uid 0 恒为 root/Admin，不允许在映射表里登记".into());
            }
            if name.trim().is_empty() || name.len() > 64 {
                return Err(format!("uid {uid} 的 name 非法"));
            }
            if by_uid.insert(uid, (name, role)).is_some() {
                return Err(format!("uid {uid} 重复登记"));
            }
        }
        Ok(Self { by_uid })
    }

    /// 读取映射表。文件不存在视为空表（只有 root 是 Admin）。
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::empty()),
            Err(e) => return Err(format!("读取 uid 映射表 {} 失败: {e}", path.display())),
        };
        check_not_group_or_other_writable(path)?;
        let parsed: ActorsFile = toml::from_str(&text)
            .map_err(|e| format!("解析 uid 映射表 {} 失败: {e}", path.display()))?;
        Self::from_entries(parsed.actor.into_iter().map(|a| (a.uid, a.name, a.role)).collect())
    }

    pub fn resolve(&self, uid: u32) -> Option<(String, ActorRole)> {
        if uid == 0 {
            return Some(("root".into(), ActorRole::Admin));
        }
        self.by_uid.get(&uid).cloned()
    }

    pub fn is_empty(&self) -> bool {
        self.by_uid.is_empty()
    }

    /// 已登记的（uid、name、角色）条目（不含恒为 root/Admin 的 uid 0），按 uid 升序。
    /// 05.3 身份源重载比对新旧目录、给被注销的 uid 留 `revoked` 审计时用。
    pub fn entries(&self) -> Vec<(u32, String, ActorRole)> {
        self.by_uid
            .iter()
            .map(|(uid, (name, role))| (*uid, name.clone(), *role))
            .collect()
    }
}

/// 05.1 成员关系读侧管线：UDS 解析出的主体在指定组织内当前可见的空间集合。
/// 只做读侧查询，不做请求路径的过滤强制（05.2 接入）：
/// - 未登记的 uid、没有成员关系的主体、任期已失效都得到空集；
/// - 成员关系与空间目录之间的数据漂移显式返回 `Err`。
/// root（uid 0）是系统管理员而不是成员关系主体，同样只按成员关系表回答；
/// 服务身份（01 册 scoped 服务）不进成员关系表。
pub fn uid_visible_spaces(
    directory: &ActorDirectory,
    memberships: &MembershipStore,
    spaces: &SpaceStore,
    uid: u32,
    organization: &str,
    now: u64,
) -> Result<BTreeSet<String>, String> {
    match directory.resolve(uid) {
        Some((actor, _)) => memberships.visible_spaces(spaces, &actor, organization, now),
        None => Ok(BTreeSet::new()),
    }
}

#[derive(Debug, Deserialize, Serialize)]
struct TokensFile {
    #[serde(default)]
    token: Vec<TokenEntry>,
}

#[derive(Debug, Deserialize, Serialize)]
struct TokenEntry {
    sha256: String,
    actor: String,
    role: ActorRole,
}

#[derive(Debug, Default, Clone)]
pub struct TokenStore {
    by_hash: BTreeMap<String, (String, ActorRole)>,
}

impl TokenStore {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn from_entries(entries: Vec<(String, String, ActorRole)>) -> Result<Self, String> {
        let mut by_hash = BTreeMap::new();
        for (sha256, actor, role) in entries {
            if !is_sha256_hex(&sha256) {
                return Err(format!("令牌哈希格式非法: {sha256}"));
            }
            if actor.trim().is_empty() || actor.len() > 64 {
                return Err("令牌的 actor 非法".into());
            }
            if by_hash.insert(sha256.to_ascii_lowercase(), (actor, role)).is_some() {
                return Err("令牌哈希重复".into());
            }
        }
        Ok(Self { by_hash })
    }

    /// 读取令牌表。文件不存在视为空表。
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::empty()),
            Err(e) => return Err(format!("读取令牌表 {} 失败: {e}", path.display())),
        };
        check_private(path)?;
        let parsed: TokensFile = toml::from_str(&text)
            .map_err(|e| format!("解析令牌表 {} 失败: {e}", path.display()))?;
        Self::from_entries(parsed.token.into_iter().map(|t| (t.sha256, t.actor, t.role)).collect())
    }

    pub fn is_empty(&self) -> bool {
        self.by_hash.is_empty()
    }

    /// 已登记的（sha256、actor、角色）条目，按哈希升序。
    /// 05.3 身份源重载比对新旧令牌表、给被删除的令牌留 `revoked` 审计时用。
    pub fn entries(&self) -> Vec<(String, String, ActorRole)> {
        self.by_hash
            .iter()
            .map(|(hash, (actor, role))| (hash.clone(), actor.clone(), *role))
            .collect()
    }

    /// 常量时间比较：遍历全部条目，不因命中位置提前返回。
    pub fn verify(&self, token: &str) -> Option<(String, ActorRole)> {
        if token.is_empty() {
            return None;
        }
        self.verify_hash(&sha256_hex(token.as_bytes()))
    }

    pub(super) fn verify_hash(&self, candidate: &str) -> Option<(String, ActorRole)> {
        let mut found = None;
        for (hash, identity) in &self.by_hash {
            if constant_time_eq(hash.as_bytes(), candidate.as_bytes()) {
                found = Some(identity.clone());
            }
        }
        found
    }

    pub fn insert(&mut self, token: &str, actor: String, role: ActorRole) -> Result<(), String> {
        let hash = sha256_hex(token.as_bytes());
        if self.by_hash.contains_key(&hash) {
            return Err("令牌哈希重复".into());
        }
        self.by_hash.insert(hash, (actor, role));
        Ok(())
    }

    /// 原子写回，文件权限 0600。
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let file = TokensFile {
            token: self
                .by_hash
                .iter()
                .map(|(sha256, (actor, role))| TokenEntry {
                    sha256: sha256.clone(),
                    actor: actor.clone(),
                    role: *role,
                })
                .collect(),
        };
        let text = toml::to_string(&file).map_err(|e| format!("序列化令牌表失败: {e}"))?;
        write_private_atomic(path, text.as_bytes())
    }
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

/// 32 字节随机数 → 64 位小写十六进制。
pub fn generate_token() -> Result<String, String> {
    let mut buf = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .map_err(|e| format!("读取 /dev/urandom 失败: {e}"))?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

fn check_not_group_or_other_writable(path: &Path) -> Result<(), String> {
    let meta = std::fs::metadata(path)
        .map_err(|e| format!("读取 {} 的权限失败: {e}", path.display()))?;
    if meta.mode() & 0o022 != 0 {
        return Err(format!("{} 可被组或其他用户写入，拒绝加载", path.display()));
    }
    Ok(())
}

fn check_private(path: &Path) -> Result<(), String> {
    let meta = std::fs::metadata(path)
        .map_err(|e| format!("读取 {} 的权限失败: {e}", path.display()))?;
    if meta.mode() & 0o077 != 0 {
        return Err(format!("{} 的权限不是 0600，拒绝加载", path.display()));
    }
    Ok(())
}

fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("创建目录 {} 失败: {e}", dir.display()))?;
    }
    let tmp = path.with_extension("tmp");
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| format!("写入 {} 失败: {e}", tmp.display()))?;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("设置 {} 权限失败: {e}", tmp.display()))?;
        f.write_all(bytes)
            .map_err(|e| format!("写入 {} 失败: {e}", tmp.display()))?;
        f.sync_all()
            .map_err(|e| format!("刷盘 {} 失败: {e}", tmp.display()))?;
    }
    std::fs::rename(&tmp, path).map_err(|e| format!("替换 {} 失败: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use factory_core::membership::MembershipRecord;
    use factory_core::space::{Space, SpaceKind};
    use std::os::unix::fs::PermissionsExt;
    use abi::Quota;

    fn tmp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("rongos-factoryd-auth-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn actor_directory_resolves_root_and_mapped_uids_only() {
        let dir = ActorDirectory::from_entries(vec![(1001, "alice".into(), ActorRole::Architect)]).unwrap();
        assert_eq!(dir.resolve(0), Some(("root".into(), ActorRole::Admin)));
        assert_eq!(dir.resolve(1001), Some(("alice".into(), ActorRole::Architect)));
        assert_eq!(dir.resolve(4242), None);
        assert!(!dir.is_empty());
        assert!(ActorDirectory::empty().is_empty());
    }

    #[test]
    fn actor_directory_rejects_bad_entries_and_files() {
        assert!(ActorDirectory::from_entries(vec![(0, "x".into(), ActorRole::Admin)]).is_err());
        assert!(ActorDirectory::from_entries(vec![(1, "  ".into(), ActorRole::Admin)]).is_err());
        assert!(ActorDirectory::from_entries(vec![
            (1, "a".into(), ActorRole::Admin),
            (1, "b".into(), ActorRole::Admin),
        ])
        .is_err());

        let d = tmp_dir("actors");
        let path = d.join("actors.toml");
        assert!(ActorDirectory::load(&path).unwrap().is_empty(), "文件不存在应视为空表");

        std::fs::write(&path, "[[actor]]\nuid = 1001\nname = \"alice\"\nrole = \"architect\"\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(ActorDirectory::load(&path).unwrap().resolve(1001).unwrap().1, ActorRole::Architect);

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert!(ActorDirectory::load(&path).is_err(), "组可写必须拒绝");

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::write(&path, "[[actor]]\nuid = 1001\nname = \"alice\"\nrole = \"superuser\"\n").unwrap();
        assert!(ActorDirectory::load(&path).is_err(), "未知角色必须拒绝");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn token_store_verifies_only_known_tokens() {
        let hash = sha256_hex(b"secret-token");
        let store = TokenStore::from_entries(vec![(hash.clone(), "alice".into(), ActorRole::Architect)]).unwrap();
        assert_eq!(store.verify("secret-token"), Some(("alice".into(), ActorRole::Architect)));
        assert_eq!(store.verify("other"), None);
        assert_eq!(store.verify(""), None);
        assert!(TokenStore::from_entries(vec![("abc".into(), "a".into(), ActorRole::Admin)]).is_err());
        assert!(TokenStore::from_entries(vec![
            (hash.clone(), "a".into(), ActorRole::Admin),
            (hash, "b".into(), ActorRole::Admin),
        ])
        .is_err());
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
    }

    #[test]
    fn token_store_round_trips_through_a_private_file() {
        let d = tmp_dir("tokens");
        let path = d.join("tokens.toml");
        assert!(TokenStore::load(&path).unwrap().is_empty(), "文件不存在应视为空表");

        let mut store = TokenStore::empty();
        store.insert("t1", "alice".into(), ActorRole::Architect).unwrap();
        store.insert("t2", "bob".into(), ActorRole::EndUser).unwrap();
        store.save(&path).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o077, 0, "令牌文件必须是 0600");

        let loaded = TokenStore::load(&path).unwrap();
        assert_eq!(loaded.verify("t1"), Some(("alice".into(), ActorRole::Architect)));
        assert_eq!(loaded.verify("t2"), Some(("bob".into(), ActorRole::EndUser)));
        assert_eq!(loaded.verify("t3"), None);

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(TokenStore::load(&path).is_err(), "组或其他用户可读必须拒绝");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn generate_token_yields_distinct_hex_tokens() {
        let a = generate_token().unwrap();
        let b = generate_token().unwrap();
        assert!(is_sha256_hex(&a) && is_sha256_hex(&b));
        assert_ne!(a, b);
    }

    #[test]
    fn uid_visible_spaces_answers_the_membership_view() {
        let mut spaces = SpaceStore::default();
        for (id, parent, kind) in [
            ("dept-a", None, SpaceKind::Department),
            ("proj-a", Some("dept-a"), SpaceKind::Project),
            ("dept-b", None, SpaceKind::Department),
        ] {
            spaces
                .create(Space {
                    id: id.into(),
                    name: id.into(),
                    parent_id: parent.map(String::from),
                    kind,
                    quota: Quota::unspecified(),
                    shared_assets: vec![],
                    allowed_slots: vec![],
                })
                .unwrap();
        }
        let mut memberships = MembershipStore::empty();
        memberships.bind_department(&spaces, "alpha", "dept-a").unwrap();
        memberships.bind_department(&spaces, "beta", "dept-b").unwrap();
        memberships
            .add_membership(
                &spaces,
                MembershipRecord {
                    organization: "alpha".into(),
                    space: "proj-a".into(),
                    principal: "alice".into(),
                    post: "qa".into(),
                    term: factory_core::membership::Term { not_before: 0, not_after: Some(500) },
                    policy_version: 1,
                },
            )
            .unwrap();

        let directory =
            ActorDirectory::from_entries(vec![(1001, "alice".into(), ActorRole::Developer)]).unwrap();
        // 解析出的主体按成员关系与任期回答，组织之间互不可见
        assert_eq!(
            uid_visible_spaces(&directory, &memberships, &spaces, 1001, "alpha", 100).unwrap(),
            BTreeSet::from(["proj-a".to_string()])
        );
        assert!(uid_visible_spaces(&directory, &memberships, &spaces, 1001, "alpha", 500).unwrap().is_empty());
        assert!(uid_visible_spaces(&directory, &memberships, &spaces, 1001, "beta", 100).unwrap().is_empty());
        // 未登记的 uid 与 root 都不产生成员关系可见域
        assert!(uid_visible_spaces(&directory, &memberships, &spaces, 4242, "alpha", 100).unwrap().is_empty());
        assert!(uid_visible_spaces(&directory, &memberships, &spaces, 0, "alpha", 100).unwrap().is_empty());
    }
}
