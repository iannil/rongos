//! 受管目录。只读取权威清单中已授权的原件，不使用公开库的遍历和落盘索引。
mod embedding;
use super::*;
use crate::{auth, citation_access::visible};
use std::collections::HashSet;
use std::os::unix::fs::MetadataExt;

const ERROR: &str = "controlled knowledge unavailable";
type Checked<T> = Result<T, &'static str>;
const MIB: u64 = 1024 * 1024;

pub(crate) struct SearchError(pub &'static str, pub Option<Value>);
impl From<&'static str> for SearchError {
    fn from(message: &'static str) -> Self {
        Self(message, None)
    }
}

pub struct Catalog {
    root: PathBuf,
    path: PathBuf,
    discovery: String,
    vectors: embedding::Cache,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    documents: Vec<Document>,
    grants: Vec<Grant>,
    embedding: Option<embedding::Policy>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    subject: String,
    token_sha256: String,
    readable: Vec<String>,
}

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Document {
    id: String,
    version: u64,
    path: String,
    sha256: String,
    kind: String,
    width: Option<u32>,
    height: Option<u32>,
    duration_ms: Option<u64>,
    sidecar: Option<Sidecar>,
}

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Sidecar {
    version: u64,
    sha256: String,
    source: String,
    extractor_version: String,
    segments: Vec<Segment>,
}

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Segment {
    text: String,
    location: Location,
}

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(untagged, deny_unknown_fields)]
enum Location {
    Region {
        x: u32,
        y: u32,
        width: u32,
        height: u32,
    },
    Time {
        start_ms: u64,
        end_ms: u64,
    },
}

fn label(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && s.trim() == s && !s.chars().any(char::is_control)
}

fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

impl Document {
    fn valid(&self) -> bool {
        if !label(&self.id)
            || self.version == 0
            || !digest(&self.sha256)
            || !label(&self.path)
            || self.path.contains(['\\', ':'])
            || self
                .path
                .split('/')
                .any(|p| !label(p) || p.starts_with('.'))
        {
            return false;
        }
        let Some(sc) = &self.sidecar else {
            return self.kind == "text"
                && self.width.is_none()
                && self.height.is_none()
                && self.duration_ms.is_none();
        };
        sc.version == self.version
            && sc.sha256 == self.sha256
            && label(&sc.source)
            && label(&sc.extractor_version)
            && !sc.segments.is_empty()
            && sc.segments.iter().all(|seg| {
                !seg.text.trim().is_empty()
                    && seg.text.len() <= 65536
                    && self.contains(&seg.location)
            })
    }

    fn contains(&self, location: &Location) -> bool {
        match *location {
            Location::Region {
                x,
                y,
                width,
                height,
            } => {
                self.kind == "image"
                    && self.duration_ms.is_none()
                    && width > 0
                    && height > 0
                    && x.checked_add(width)
                        .is_some_and(|n| n <= self.width.unwrap_or(0))
                    && y.checked_add(height)
                        .is_some_and(|n| n <= self.height.unwrap_or(0))
            }
            Location::Time { start_ms, end_ms } => {
                matches!(self.kind.as_str(), "audio" | "video")
                    && self.width.is_none()
                    && self.height.is_none()
                    && start_ms < end_ms
                    && end_ms <= self.duration_ms.unwrap_or(0)
            }
        }
    }
}

impl Grant {
    // 固定长度的令牌摘要加主体，同一令牌重新绑定后也不能复用旧会话。
    fn scope(&self) -> String {
        format!("{}:{}", self.token_sha256, self.subject)
    }
}

impl Manifest {
    fn validate(&self, discovery: &str) -> Checked<()> {
        let (mut ids, mut paths, mut subjects, mut tokens) = (
            HashSet::new(),
            HashSet::new(),
            HashSet::new(),
            HashSet::new(),
        );
        if self.documents.len() > 1024
            || self.grants.len() > 1024
            || self.embedding.as_ref().is_some_and(|p| !p.valid())
        {
            return Err(ERROR);
        }
        for d in &self.documents {
            if !d.valid() || !ids.insert(&d.id) || !paths.insert(&d.path) {
                return Err(ERROR);
            }
        }
        for g in &self.grants {
            let mut seen = HashSet::new();
            if !label(&g.subject)
                || !subjects.insert(&g.subject)
                || !digest(&g.token_sha256)
                || g.token_sha256 == discovery
                || !tokens.insert(&g.token_sha256)
                || g.readable
                    .iter()
                    .any(|id| !ids.contains(id) || !seen.insert(id))
            {
                return Err(ERROR);
            }
        }
        Ok(())
    }

    fn grant(&self, scope: &str) -> Checked<&Grant> {
        self.grants.iter().find(|g| g.scope() == scope).ok_or(ERROR)
    }

    fn visible_docs(&self, scope: &str) -> Checked<Vec<&Document>> {
        let readable: HashSet<_> = self.grant(scope)?.readable.iter().collect();
        let mut docs: Vec<_> = self
            .documents
            .iter()
            .filter(|d| readable.contains(&d.id))
            .collect();
        docs.sort_by_key(|d| &d.id);
        Ok(docs)
    }
}

// 部署路径要求为无链接的绝对路径。每次重开目录，不能沿已删除的旧目录句柄续读。
fn private_dir(path: &Path) -> Checked<()> {
    if !path.is_absolute() || path.canonicalize().map_err(|_| ERROR)? != path {
        return Err(ERROR);
    }
    // 上级只信任 root 和服务账户。允许 /tmp 这类有 sticky bit 的共享祖先。
    let uid = unsafe { libc::geteuid() };
    for dir in path.ancestors() {
        let md = dir.symlink_metadata().map_err(|_| ERROR)?;
        if !md.is_dir()
            || (md.uid() != uid && md.uid() != 0)
            || (md.mode() & 0o022 != 0 && md.mode() & 0o1000 == 0)
            || (dir == path && (md.uid() != uid || md.mode() & 0o077 != 0))
        {
            return Err(ERROR);
        }
    }
    Ok(())
}

fn read_checked(path: &Path, limit: u64, private: bool) -> Checked<Vec<u8>> {
    let parent = path.parent().ok_or(ERROR)?;
    private_dir(parent)?;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| ERROR)?;
    let md = file.metadata().map_err(|_| ERROR)?;
    if !md.is_file()
        || md.nlink() != 1
        || md.uid() != unsafe { libc::geteuid() }
        || md.mode() & (if private { 0o077 } else { 0o022 }) != 0
        || md.len() == 0
        || md.len() > limit
    {
        return Err(ERROR);
    }
    let mut data = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut data)
        .map_err(|_| ERROR)?;
    if data.len() as u64 != md.len() {
        return Err(ERROR);
    }
    Ok(data)
}

impl Catalog {
    pub fn open(
        root: &Path,
        path: &Path,
        index: &Path,
        token_file: &Path,
    ) -> Checked<(Self, String)> {
        private_dir(root)?;
        private_dir(index)?;
        if [path, index, token_file]
            .iter()
            .any(|p| p.starts_with(root))
            || root.starts_with(index)
            || token_file == path
        {
            return Err(ERROR);
        }
        let token = read_checked(token_file, 4096, true)?;
        let discovery = std::str::from_utf8(&token).map_err(|_| ERROR)?.trim();
        if discovery.is_empty() || discovery.chars().any(char::is_control) {
            return Err(ERROR);
        }
        let catalog = Self {
            root: root.into(),
            path: path.into(),
            vectors: Default::default(),
            discovery: sha256_hex(discovery.as_bytes()),
        };
        catalog.load()?;
        Ok((catalog, discovery.into()))
    }

    fn load(&self) -> Checked<Manifest> {
        let m: Manifest =
            serde_json::from_slice(&read_checked(&self.path, MIB, true)?).map_err(|_| ERROR)?;
        m.validate(&self.discovery)?;
        Ok(m)
    }

    pub(crate) fn authenticate(&self, bearer: &str) -> Option<String> {
        if !digest(bearer) {
            return None;
        }
        let hash = sha256_hex(bearer.as_bytes());
        self.load()
            .ok()?
            .grants
            .iter()
            .find(|g| auth::constant_time_eq(&hash, &g.token_sha256))
            .map(Grant::scope)
    }

    fn original(&self, doc: &Document, budget: &mut u64) -> Checked<Vec<u8>> {
        private_dir(&self.root)?;
        let limit = if doc.kind == "text" { MIB } else { 32 * MIB };
        let bytes = read_checked(&self.root.join(&doc.path), limit.min(*budget), false)?;
        if sha256_hex(&bytes) != doc.sha256 {
            return Err(ERROR);
        }
        *budget -= bytes.len() as u64;
        Ok(bytes)
    }

    pub fn check(&self) -> Checked<()> {
        let m = self.load()?;
        let docs: Vec<_> = m.documents.iter().collect();
        self.extract(&docs)?;
        Ok(())
    }

    fn recheck(
        &self,
        scope: &str,
        docs: &[&Document],
        policy: Option<&embedding::Policy>,
    ) -> Checked<()> {
        let mut budget = 64 * MIB;
        for d in docs {
            self.original(d, &mut budget)?;
        }
        let current = self.load()?;
        let readable: Vec<_> = current
            .grant(scope)?
            .readable
            .iter()
            .map(String::as_str)
            .collect();
        let now = current.visible_docs(scope)?;
        if current.embedding.as_ref() != policy
            || now.len() != docs.len()
            || docs.iter().zip(now).any(|(old, new)| {
                !visible(&old.id, old.version, Some(new.version), &readable) || *old != new
            })
        {
            return Err(ERROR);
        }
        Ok(())
    }
}

struct Fragment<'a> {
    doc: &'a Document,
    text: String,
    location: Value,
    extractor: &'a str,
    ordinal: usize,
}

impl Catalog {
    fn extract<'a>(&self, docs: &[&'a Document]) -> Checked<Vec<Fragment<'a>>> {
        let mut budget = 64 * MIB;
        let mut text_budget = MIB as usize;
        let mut fragments = Vec::new();
        for &doc in docs {
            let bytes = self.original(doc, &mut budget)?;
            let start = fragments.len();
            let mut push = |text: &str, location: Value, extractor: &'a str| {
                if fragments.len() >= 4096 || text.len() > 65536 {
                    return Err(ERROR);
                }
                text_budget = text_budget.checked_sub(text.len()).ok_or(ERROR)?;
                fragments.push(Fragment {
                    doc,
                    text: text.into(),
                    location,
                    extractor,
                    ordinal: fragments.len() - start + 1,
                });
                Ok(())
            };
            if let Some(sc) = &doc.sidecar {
                for seg in &sc.segments {
                    push(&seg.text, json!(seg.location), &sc.extractor_version)?;
                }
            } else {
                let text = std::str::from_utf8(&bytes).map_err(|_| ERROR)?;
                if text.contains('\0') {
                    return Err(ERROR);
                }
                for (page, body) in text.split('\x0c').enumerate() {
                    let body = body.replace("\r\n", "\n");
                    for (para, part) in body
                        .split("\n\n")
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .enumerate()
                    {
                        push(part, json!({"page":page+1,"paragraph":para+1}), "text/1")?;
                    }
                }
            }
            if fragments.len() == start {
                return Err(ERROR);
            }
        }
        Ok(fragments)
    }

    // 版本也绑定凭据与主体，令牌重新分配时不能沿用相同文档集的旧确认。
    fn revision(scope: &str, docs: &[&Document]) -> Checked<String> {
        Ok(sha256_hex(
            &serde_json::to_vec(&(scope, TOKENIZER_VERSION, "text/1", docs)).map_err(|_| ERROR)?,
        ))
    }

    pub(crate) fn confirm_revision(&self, scope: &str) -> Checked<String> {
        let manifest = self.load()?;
        let docs = manifest.visible_docs(scope)?;
        let revision = Self::revision(scope, &docs)?;
        self.recheck(scope, &docs, manifest.embedding.as_ref())?;
        Ok(revision)
    }

    pub(crate) fn search(&self, scope: &str, arguments: &Value) -> Result<Value, SearchError> {
        let (query, k, prefix) = parse_search(arguments).map_err(|_| "invalid search arguments")?;
        let query = validate_search(query, k, prefix).map_err(|_| "invalid search arguments")?;
        let manifest = self.load()?;
        let docs = manifest.visible_docs(scope)?;
        let mut fragments = self.extract(&docs)?;
        if let Some(prefix) = prefix {
            fragments.retain(|f| f.doc.path.starts_with(prefix));
        }
        let revision = Self::revision(scope, &docs)?;
        let policy = manifest.embedding.as_ref();
        let check = || self.recheck(scope, &docs, policy);
        let mut retrieval = embedding::Retrieval::new(policy, fragments.len());
        if let Some(p) = policy {
            let key =
                sha256_hex(&serde_json::to_vec(&(scope, &revision, prefix, p)).map_err(|_| ERROR)?);
            // 冷、热请求均在外发前复查。授权或原件失效时整单失败。
            if p.allow && !fragments.is_empty() {
                check()?;
            }
            retrieval.embed(p, &self.vectors, key, query, &fragments);
        }
        let hits = rank(&fragments, query, k, retrieval.scores.as_deref());
        let result = json!({"query":query,"total_docs":docs.len(),"index_revision":revision,"hits":hits,"retrieval":retrieval});
        let verified = check();
        let discarded = retrieval.finish(&self.vectors, verified.is_ok());
        verified.map_err(|message| SearchError(message, discarded))?;
        Ok(result)
    }
}

/// 所有召回与重排共享这份已授权的片段集合，编号只在本次请求中使用。
fn rank(fragments: &[Fragment<'_>], query: &str, k: usize, scores: Option<&[f64]>) -> Vec<Value> {
    let terms = distinct_terms(query);
    let mut postings = BTreeMap::new();
    let docs = fragments
        .iter()
        .enumerate()
        .map(|(i, f)| DocMeta {
            path: f.doc.path.clone(),
            len_terms: index_text(&mut postings, i, &f.text),
            mtime_ns: 0,
            size: f.text.len() as u64,
            sha256: f.doc.sha256.clone(),
        })
        .collect();
    let index = IndexFile {
        format: INDEX_FORMAT,
        tokenizer: TOKENIZER_VERSION,
        revision: String::new(),
        docs,
        postings,
    };
    let mut ranked = index.bm25(&terms, fragments.len(), None);
    if let Some(scores) = scores {
        ranked = fuse(ranked, scores);
    }
    ranked
        .into_iter()
        .take(k)
        .map(|(i, score, matched)| {
            let f = &fragments[i as usize];
            let d = f.doc;
            json!({
                "path": d.path, "score": score, "matched_terms": matched,
                "snippet": snippet(&f.text, &terms), "id": d.id, "version": d.version,
                "kind": d.kind, "sha256": d.sha256, "location": f.location,
                "fragment_id": format!("{}:{}:{}", d.id, d.version, f.ordinal),
                "extractor_version": f.extractor,
                "source": d.sidecar.as_ref().map_or("original", |sc| sc.source.as_str())
            })
        })
        .collect()
}

/// 两路各按名次投票。只收正余弦，等分时沿用确定的文档和片段顺序。
fn fuse(lexical: Vec<(u32, f64, usize)>, scores: &[f64]) -> Vec<(u32, f64, usize)> {
    let mut combined = BTreeMap::new();
    for (rank, (i, _, matched)) in lexical.into_iter().enumerate() {
        combined.insert(i, (1.0 / (61 + rank) as f64, matched));
    }
    let mut semantic: Vec<_> = scores
        .iter()
        .enumerate()
        .filter(|(_, s)| **s > 0.)
        .collect();
    semantic.sort_by(|a, b| b.1.total_cmp(a.1));
    for (rank, (i, _)) in semantic.into_iter().enumerate() {
        combined.entry(i as u32).or_default().0 += 1.0 / (61 + rank) as f64;
    }
    let mut ranked: Vec<_> = combined
        .into_iter()
        .map(|(i, (score, matched))| (i, score, matched))
        .collect();
    ranked.sort_by(|a, b| b.1.total_cmp(&a.1));
    ranked
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn final_check_rejects_version_or_grant_change_after_ranking() {
        let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "kb-final-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let catalog = Catalog {
            root: root.join("originals"),
            path: root.join("manifest"),
            vectors: Default::default(),
            discovery: sha256_hex(b"discovery"),
        };
        let bearer = sha256_hex(b"test subject");
        fs::create_dir(&catalog.root).unwrap();
        fs::set_permissions(&catalog.root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(catalog.root.join("a"))
            .unwrap()
            .write_all(b"needle")
            .unwrap();
        let publish = |version, readable: Value| {
            let data = json!({"documents":[{"id":"a","version":version,"kind":"text","path":"a","sha256":sha256_hex(b"needle")}],
                "grants":[{"subject":"one","token_sha256":sha256_hex(bearer.as_bytes()),"readable":readable}]});
            let temp = root.join("next");
            fs::write(&temp, data.to_string()).unwrap();
            fs::set_permissions(&temp, fs::Permissions::from_mode(0o600)).unwrap();
            fs::rename(temp, &catalog.path).unwrap();
        };
        publish(1, json!(["a"]));
        let who = catalog.authenticate(&bearer).unwrap();
        let initial = catalog.load().unwrap();
        let docs = initial.visible_docs(&who).unwrap();
        assert!(catalog.recheck(&who, &docs, None).is_ok());
        let fragments = catalog.extract(&docs).unwrap();
        let hits = rank(&fragments, "needle", 1, None);
        assert_eq!(hits[0]["version"], 1);
        publish(2, json!(["a"]));
        assert!(catalog.recheck(&who, &docs, None).is_err());
        publish(1, json!([]));
        assert!(catalog.recheck(&who, &docs, None).is_err());
        fs::remove_dir_all(root).unwrap();
    }
}
