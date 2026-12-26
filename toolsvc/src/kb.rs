//! 知识库全文检索后端：递归扫描语料、BM25 倒排索引、落盘复用与命中片段。
//!
//! 公开模式的索引只在语料的 `(路径, 大小, 修改时间)` 列表发生变化时才重建；重建结果写到
//! `{index_dir}/kb-index.json`，下次启动可以直接读回。

pub mod catalog;

use crate::mcp::{Tool, ToolSpec};
use abi::sha256::sha256_hex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::UNIX_EPOCH;

/// 落盘索引的格式版本；变了就丢弃旧索引。
pub const INDEX_FORMAT: u32 = 1;
/// 分词规则的版本；变了就视为索引失效。
pub const TOKENIZER_VERSION: u32 = 1;

/// 索引文件名（位于 `--kb-index` 目录下）。
const INDEX_FILE_NAME: &str = "kb-index.json";
/// BM25 词频饱和参数。
const K1: f64 = 1.2;
/// BM25 文档长度归一化参数。
const B: f64 = 0.75;
/// 会被索引的扩展名（比较时先转小写）。
const ALLOWED_EXTENSIONS: [&str; 8] = ["md", "txt", "rst", "adoc", "json", "yaml", "yml", "toml"];
/// 单个词的最大字符数，超出部分截断。
const MAX_TERM_CHARS: usize = 64;
/// 片段在命中位置之前保留的字符数。
const SNIPPET_LEAD_CHARS: usize = 40;
/// 片段最多取的字符数（不含首尾的省略号）。
const SNIPPET_MAX_CHARS: usize = 120;
/// 查询去掉首尾空白后的最大字符数。
const MAX_QUERY_CHARS: usize = 512;
/// 一次最多返回的命中数。
const MAX_TOP_K: usize = 50;
/// `top_k` 缺省值。
const DEFAULT_TOP_K: usize = 10;
/// `path_prefix` 的最大字符数。
const MAX_PREFIX_CHARS: usize = 256;

/// 语料规模上限；超过就报错，不做静默截断。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// 最多索引的文件数。
    pub max_files: usize,
    /// 被索引文件的总字节数上限。
    pub max_total_bytes: u64,
    /// 单个文件的大小上限，超过的文件不进索引。
    pub max_file_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_files: 20_000,
            max_total_bytes: 256 * 1024 * 1024,
            max_file_bytes: 1024 * 1024,
        }
    }
}

/// 一条命中。
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Hit {
    /// 相对知识库根目录的路径，用 `/` 分隔。
    pub path: String,
    /// BM25 分数，四舍五入到 4 位小数。
    pub score: f64,
    /// 命中的不同查询词个数。
    pub matched_terms: usize,
    /// 命中位置附近的原文片段。
    pub snippet: String,
}

/// 一次检索的结果。
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct SearchResult {
    /// 去掉首尾空白后的查询。
    pub query: String,
    /// 当前索引的版本号（64 位十六进制）。
    pub index_revision: String,
    /// 索引里的文档总数（不受 `path_prefix` 影响）。
    pub total_docs: usize,
    /// 按分数降序、同分按路径升序排列的命中。
    pub hits: Vec<Hit>,
}

/// 索引里的一篇文档。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
struct DocMeta {
    path: String,
    size: u64,
    mtime_ns: u64,
    sha256: String,
    /// 文档的词数（含 CJK 二元组）。
    len_terms: u32,
}

/// 落盘的索引文件内容。
#[derive(Serialize, Deserialize)]
struct IndexFile {
    format: u32,
    tokenizer: u32,
    revision: String,
    docs: Vec<DocMeta>,
    /// 倒排表：词 → `(文档号, 词频)`，按文档号升序。
    postings: BTreeMap<String, Vec<(u32, u32)>>,
}

impl IndexFile {
    /// 读回来的索引是否自洽：倒排表不越界，且版本号与文档表对得上。
    fn is_consistent(&self) -> bool {
        let doc_count = self.docs.len();
        let postings_ok = self
            .postings
            .values()
            .all(|list| list.iter().all(|(doc, tf)| (*doc as usize) < doc_count && *tf > 0));
        postings_ok && self.revision == compute_revision(&self.docs)
    }
}

/// 元数据遍历得到的一条记录（不读文件内容）。
struct ScanEntry {
    path: String,
    size: u64,
    mtime_ns: u64,
}

/// 索引的内存状态；查询期间全程持锁。
struct State {
    /// 内存里的索引；`None` 表示还没有可用的。
    index: Option<IndexFile>,
    /// 内存里的索引所对应的磁盘文件指纹 `(长度, 修改时间)`。
    stamp: Option<(u64, u64)>,
    /// 累计重建次数。
    build_count: u64,
}

/// 一个本地知识库及其索引。
pub struct Kb {
    root: PathBuf,
    index_path: PathBuf,
    limits: Limits,
    state: Mutex<State>,
}

impl Kb {
    /// 打开知识库。`root` 与 `index_dir` 都必须是已存在的目录，本函数不创建目录。
    pub fn open(root: &Path, index_dir: &Path, limits: Limits) -> Result<Self, String> {
        if !root.is_dir() {
            return Err(format!("知识库根目录不存在或不是目录: {}", root.display()));
        }
        if !index_dir.is_dir() {
            return Err(format!("索引目录不存在或不是目录: {}", index_dir.display()));
        }
        Ok(Self {
            root: root.to_path_buf(),
            index_path: index_dir.join(INDEX_FILE_NAME),
            limits,
            state: Mutex::new(State {
                index: None,
                stamp: None,
                build_count: 0,
            }),
        })
    }

    /// 按 BM25 检索。索引可复用时直接复用，否则读全部文件重建并落盘。
    pub fn search(
        &self,
        query: &str,
        top_k: usize,
        path_prefix: Option<&str>,
    ) -> Result<SearchResult, String> {
        let query = validate_search(query, top_k, path_prefix)?;

        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let scan = self.scan()?;
        if !self.reusable(&mut state, &scan) {
            let index = self.build(&scan)?;
            self.persist(&index)?;
            state.stamp = file_stamp(&self.index_path);
            state.index = Some(index);
            state.build_count += 1;
        }
        let index = state
            .index
            .as_ref()
            .ok_or_else(|| "索引状态异常：重建后仍没有索引".to_string())?;
        let hits = self.rank(index, query, top_k, path_prefix)?;
        Ok(SearchResult {
            query: query.to_string(),
            index_revision: index.revision.clone(),
            total_docs: index.docs.len(),
            hits,
        })
    }

    /// 累计重建索引的次数（测试用）。
    pub fn build_count(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .build_count
    }

    /// 内存里的索引是否与当前语料一致；不一致（或者需要重新读盘）时返回 `false`。
    fn reusable(&self, state: &mut State, scan: &[ScanEntry]) -> bool {
        // 磁盘上的索引文件才是持久化的真相：文件被换过就重新读一遍，读不回来就重建。
        let stamp = file_stamp(&self.index_path);
        if state.index.is_none() || state.stamp != stamp {
            state.index = load_index(&self.index_path);
            state.stamp = stamp;
        }
        let Some(index) = state.index.as_ref() else {
            return false;
        };
        index.docs.len() == scan.len()
            && index
                .docs
                .iter()
                .zip(scan)
                .all(|(doc, entry)| doc.path == entry.path && doc.size == entry.size && doc.mtime_ns == entry.mtime_ns)
    }

    /// 只做元数据遍历：按路径升序返回会被索引的文件的 `(路径, 大小, 修改时间)`。
    fn scan(&self) -> Result<Vec<ScanEntry>, String> {
        let mut entries = Vec::new();
        let mut total_bytes = 0u64;
        self.walk(&self.root, "", &mut entries, &mut total_bytes)?;
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(entries)
    }

    fn walk(
        &self,
        dir: &Path,
        prefix: &str,
        entries: &mut Vec<ScanEntry>,
        total_bytes: &mut u64,
    ) -> Result<(), String> {
        let read_dir = fs::read_dir(dir)
            .map_err(|e| format!("读取目录失败 {}: {e}", dir.display()))?;
        let mut children = Vec::new();
        for entry in read_dir {
            let entry = entry.map_err(|e| format!("读取目录项失败 {}: {e}", dir.display()))?;
            // 非 UTF-8 的文件名没法表示成文档路径，跳过。
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            children.push((name, entry.path()));
        }
        children.sort_by(|a, b| a.0.cmp(&b.0));

        for (name, path) in children {
            if name.starts_with('.') {
                continue;
            }
            let meta = fs::symlink_metadata(&path)
                .map_err(|e| format!("读取元数据失败 {}: {e}", path.display()))?;
            let file_type = meta.file_type();
            // 符号链接（文件与目录）一律不跟随，其他非普通文件也不要。
            if file_type.is_symlink() || !(file_type.is_file() || file_type.is_dir()) {
                continue;
            }
            let rel = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            if file_type.is_dir() {
                self.walk(&path, &rel, entries, total_bytes)?;
                continue;
            }
            if !has_allowed_extension(&name) {
                continue;
            }
            let size = meta.len();
            if size > self.limits.max_file_bytes {
                continue;
            }
            if entries.len() + 1 > self.limits.max_files {
                return Err(format!(
                    "知识库文件数超过上限 {}: {}",
                    self.limits.max_files,
                    self.root.display()
                ));
            }
            *total_bytes += size;
            if *total_bytes > self.limits.max_total_bytes {
                return Err(format!(
                    "知识库总字节数超过上限 {}: {}",
                    self.limits.max_total_bytes,
                    self.root.display()
                ));
            }
            entries.push(ScanEntry {
                path: rel,
                size,
                mtime_ns: mtime_ns(&meta),
            });
        }
        Ok(())
    }

    /// 读全部文件内容，重建倒排索引。
    fn build(&self, scan: &[ScanEntry]) -> Result<IndexFile, String> {
        let mut docs = Vec::with_capacity(scan.len());
        let mut postings: BTreeMap<String, Vec<(u32, u32)>> = BTreeMap::new();
        for (doc_id, entry) in scan.iter().enumerate() {
            let bytes = read_file(&self.root.join(&entry.path))?;
            let text = String::from_utf8_lossy(&bytes);
            let len_terms = index_text(&mut postings, doc_id, &text);
            docs.push(DocMeta {
                path: entry.path.clone(),
                size: bytes.len() as u64,
                mtime_ns: entry.mtime_ns,
                sha256: sha256_hex(&bytes),
                len_terms,
            });
        }
        let revision = compute_revision(&docs);
        Ok(IndexFile {
            format: INDEX_FORMAT,
            tokenizer: TOKENIZER_VERSION,
            revision,
            docs,
            postings,
        })
    }

    /// 先写临时文件再 `rename` 覆盖；新建的文件权限是 0600。
    fn persist(&self, index: &IndexFile) -> Result<(), String> {
        let json = serde_json::to_vec(index).map_err(|e| format!("序列化索引失败: {e}"))?;
        let tmp = self
            .index_path
            .with_file_name(format!("{INDEX_FILE_NAME}.tmp.{}", std::process::id()));
        // 上次崩溃可能留下同名的临时文件。
        let _ = fs::remove_file(&tmp);
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| format!("创建临时索引文件失败 {}: {e}", tmp.display()))?;
        file.write_all(&json)
            .map_err(|e| format!("写临时索引文件失败 {}: {e}", tmp.display()))?;
        drop(file);
        fs::rename(&tmp, &self.index_path).map_err(|e| {
            format!(
                "替换索引文件失败 {} -> {}: {e}",
                tmp.display(),
                self.index_path.display()
            )
        })
    }

    /// 按 BM25 打分并取前 `top_k` 条；片段只对最终返回的命中读文件生成。
    fn rank(
        &self,
        index: &IndexFile,
        query: &str,
        top_k: usize,
        path_prefix: Option<&str>,
    ) -> Result<Vec<Hit>, String> {
        let terms = distinct_terms(query);
        let candidates = index.bm25(&terms, top_k, path_prefix);
        let mut hits = Vec::with_capacity(candidates.len());
        for (doc_id, score, matched_terms) in candidates {
            let doc = &index.docs[doc_id as usize];
            let bytes = read_file(&self.root.join(&doc.path))?;
            let text = String::from_utf8_lossy(&bytes);
            hits.push(Hit {
                path: doc.path.clone(),
                score,
                matched_terms,
                snippet: snippet(&text, &terms),
            });
        }
        Ok(hits)
    }
}

impl IndexFile {
    fn bm25(&self, terms: &[String], top_k: usize, path_prefix: Option<&str>) -> Vec<(u32, f64, usize)> {
        let doc_count = self.docs.len() as f64;
        let total_terms: u64 = self.docs.iter().map(|d| u64::from(d.len_terms)).sum();
        let avgdl = if self.docs.is_empty() {
            0.0
        } else {
            total_terms as f64 / doc_count
        };

        // 文档号 → (原始分数, 命中的不同查询词个数)
        let mut scored: BTreeMap<u32, (f64, usize)> = BTreeMap::new();
        for term in terms {
            let Some(list) = self.postings.get(term) else {
                continue;
            };
            let df = list.len() as f64;
            let idf = (1.0 + (doc_count - df + 0.5) / (df + 0.5)).ln();
            for &(doc_id, tf) in list {
                let Some(doc) = self.docs.get(doc_id as usize) else {
                    continue;
                };
                let tf = f64::from(tf);
                let norm = K1 * (1.0 - B + B * f64::from(doc.len_terms) / avgdl);
                let score = idf * tf * (K1 + 1.0) / (tf + norm);
                let entry = scored.entry(doc_id).or_insert((0.0, 0));
                entry.0 += score;
                entry.1 += 1;
            }
        }

        let mut candidates: Vec<(u32, f64, usize)> = scored
            .into_iter()
            .filter(|(doc_id, _)| match (self.docs.get(*doc_id as usize), path_prefix) {
                (Some(doc), Some(prefix)) => doc.path.starts_with(prefix),
                (Some(_), None) => true,
                (None, _) => false,
            })
            .map(|(doc_id, (score, matched))| (doc_id, round4(score), matched))
            .collect();
        candidates.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| {
            let path_a = &self.docs[a.0 as usize].path;
            let path_b = &self.docs[b.0 as usize].path;
            path_a.cmp(path_b)
        }));
        candidates.truncate(top_k);
        candidates
    }
}

fn index_text(postings: &mut BTreeMap<String, Vec<(u32, u32)>>, doc_id: usize, text: &str) -> u32 {
    let mut term_freq: HashMap<String, u32> = HashMap::new();
    let mut len_terms = 0u32;
    tokenize(text, |term| {
        *term_freq.entry(term.to_string()).or_insert(0) += 1;
        len_terms += 1;
    });
    for (term, tf) in term_freq {
        postings.entry(term).or_default().push((doc_id as u32, tf));
    }
    len_terms
}

/// `kb_search` 工具：把 JSON 参数翻译成对 [`Kb`] 的检索调用。
pub struct KbTool {
    kb: Arc<Kb>,
}

impl KbTool {
    pub fn new(kb: Arc<Kb>) -> Self {
        Self { kb }
    }
}

impl Tool for KbTool {
    fn spec(&self) -> ToolSpec {
        search_spec()
    }

    fn call(&self, arguments: &Value) -> Result<Value, String> {
        let (query, top_k, path_prefix) = parse_search(arguments)?;
        let result = self.kb.search(query, top_k, path_prefix)?;
        serde_json::to_value(result).map_err(|e| format!("序列化检索结果失败: {e}"))
    }
}

pub(crate) fn search_spec() -> ToolSpec {
    ToolSpec {
        name: "kb_search",
        description: "BM25 full-text search over the local knowledge-base documents; returns ranked paths with snippets.",
        input_schema: json!({
            "type": "object",
            "required": ["query"],
            "additionalProperties": false,
            "properties": {
                "query": { "type": "string", "minLength": 1, "maxLength": 512 },
                "top_k": { "type": "integer", "minimum": 1, "maximum": 50 },
                "path_prefix": { "type": "string" }
            }
        }),
    }
}

fn parse_search(arguments: &Value) -> Result<(&str, usize, Option<&str>), String> {
    let object = arguments
        .as_object()
        .ok_or_else(|| "arguments 必须是对象".to_string())?;
    for key in object.keys() {
        if !matches!(key.as_str(), "query" | "top_k" | "path_prefix") {
            return Err(format!("unknown argument: {key}"));
        }
    }
    let query = object
        .get("query")
        .ok_or_else(|| "缺少 query".to_string())?
        .as_str()
        .ok_or_else(|| "query 必须是字符串".to_string())?;
    let top_k = match object.get("top_k") {
        None => DEFAULT_TOP_K,
        Some(value) => parse_top_k(value)?,
    };
    let path_prefix = match object.get("path_prefix") {
        None => None,
        Some(value) => Some(
            value
                .as_str()
                .ok_or_else(|| "path_prefix 必须是字符串".to_string())?,
        ),
    };
    Ok((query, top_k, path_prefix))
}

fn validate_search<'a>(query: &'a str, top_k: usize, path_prefix: Option<&str>) -> Result<&'a str, String> {
    let query = query.trim();
    if !(1..=MAX_QUERY_CHARS).contains(&query.chars().count()) {
        return Err(format!("query 去掉首尾空白后必须是 1..={MAX_QUERY_CHARS} 个字符"));
    }
    if !(1..=MAX_TOP_K).contains(&top_k) {
        return Err(format!("top_k 必须在 1..={MAX_TOP_K} 之间"));
    }
    if let Some(prefix) = path_prefix {
        validate_prefix(prefix)?;
    }
    Ok(query)
}

/// `top_k` 必须是取值在 1..=50 的整数：带小数部分的数字、非数字都拒绝。
fn parse_top_k(value: &Value) -> Result<usize, String> {
    let message = format!("top_k 必须是 1..={MAX_TOP_K} 的整数");
    let number = value.as_f64().ok_or_else(|| message.clone())?;
    if number.fract() != 0.0 || !(1.0..=MAX_TOP_K as f64).contains(&number) {
        return Err(message);
    }
    Ok(number as usize)
}

/// `path_prefix`：最长 256 个字符、不以 `/` 开头、不含 `..` 段。
fn validate_prefix(prefix: &str) -> Result<(), String> {
    if prefix.chars().count() > MAX_PREFIX_CHARS {
        return Err(format!("path_prefix 最长 {MAX_PREFIX_CHARS} 个字符"));
    }
    if prefix.starts_with('/') {
        return Err("path_prefix 不能以 / 开头".to_string());
    }
    if prefix.split('/').any(|segment| segment == "..") {
        return Err("path_prefix 不能包含 .. 段".to_string());
    }
    Ok(())
}

/// 分数四舍五入到 4 位小数。
fn round4(score: f64) -> f64 {
    (score * 10_000.0).round() / 10_000.0
}

/// 扩展名是否在白名单里（忽略大小写）。
fn has_allowed_extension(name: &str) -> bool {
    Path::new(name)
        .extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| ext.to_lowercase())
        .is_some_and(|ext| ALLOWED_EXTENSIONS.contains(&ext.as_str()))
}

fn mtime_ns(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

/// 磁盘索引文件的指纹 `(长度, 修改时间)`；文件不存在时为 `None`。
fn file_stamp(path: &Path) -> Option<(u64, u64)> {
    let meta = fs::symlink_metadata(path).ok()?;
    Some((meta.len(), mtime_ns(&meta)))
}

/// 读回索引文件；文件不存在、解析失败、格式或分词版本不符、内容不自洽都返回 `None`。
fn load_index(path: &Path) -> Option<IndexFile> {
    let bytes = fs::read(path).ok()?;
    let index: IndexFile = serde_json::from_slice(&bytes).ok()?;
    if index.format != INDEX_FORMAT || index.tokenizer != TOKENIZER_VERSION {
        return None;
    }
    index.is_consistent().then_some(index)
}

/// 索引版本号：按路径排序后的 `"{path}\t{size}\t{sha256}\n"` 逐行拼接后取 SHA-256。
/// 不含修改时间，所以内容相同则版本相同。
fn compute_revision(docs: &[DocMeta]) -> String {
    let mut sorted: Vec<&DocMeta> = docs.iter().collect();
    sorted.sort_by(|a, b| a.path.cmp(&b.path));
    let mut buf = String::new();
    for doc in sorted {
        buf.push_str(&format!("{}\t{}\t{}\n", doc.path, doc.size, doc.sha256));
    }
    sha256_hex(buf.as_bytes())
}

/// 读文件内容；最后一级路径是符号链接时直接失败，不跟随。
fn read_file(path: &Path) -> Result<Vec<u8>, String> {
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| format!("读取文件失败 {}: {e}", path.display()))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|e| format!("读取文件失败 {}: {e}", path.display()))?;
    Ok(bytes)
}

/// 字符归类：CJK 字符自成一类，其余字母数字算普通词，其余都是分隔符。
#[derive(Clone, Copy, PartialEq, Eq)]
enum CharKind {
    Cjk,
    Word,
    Separator,
}

fn char_kind(c: char) -> CharKind {
    if is_cjk(c) {
        CharKind::Cjk
    } else if c.is_alphanumeric() {
        CharKind::Word
    } else {
        CharKind::Separator
    }
}

/// 汉字、假名、谚文。
fn is_cjk(c: char) -> bool {
    matches!(
        c as u32,
        0x3400..=0x4DBF
            | 0x4E00..=0x9FFF
            | 0xF900..=0xFAFF
            | 0x20000..=0x323AF
            | 0x3040..=0x30FF
            | 0x31F0..=0x31FF
            | 0xFF66..=0xFF9F
            | 0x1100..=0x11FF
            | 0x3130..=0x318F
            | 0xA960..=0xA97F
            | 0xAC00..=0xD7A3
            | 0xD7B0..=0xD7FF
    )
}

/// 对文本分词，每个词交给 `emit`。
///
/// 文本逐字符转小写后归类：连续的字母数字算一个词（超过 64 个字符时截断），
/// 连续的 CJK 字符算一段，段内同时产出单字和相邻二元组（段长 ≥ 2 才产出二元组）。
fn tokenize(text: &str, mut emit: impl FnMut(&str)) {
    let mut word = String::new();
    let mut word_chars = 0usize;
    let mut cjk: Vec<char> = Vec::new();
    for c in text.chars() {
        for lower in c.to_lowercase() {
            match char_kind(lower) {
                CharKind::Word => {
                    flush_cjk(&mut cjk, &mut emit);
                    if word_chars < MAX_TERM_CHARS {
                        word.push(lower);
                        word_chars += 1;
                    }
                }
                CharKind::Cjk => {
                    flush_word(&mut word, &mut word_chars, &mut emit);
                    cjk.push(lower);
                }
                CharKind::Separator => {
                    flush_word(&mut word, &mut word_chars, &mut emit);
                    flush_cjk(&mut cjk, &mut emit);
                }
            }
        }
    }
    flush_word(&mut word, &mut word_chars, &mut emit);
    flush_cjk(&mut cjk, &mut emit);
}

fn flush_word(word: &mut String, word_chars: &mut usize, emit: &mut impl FnMut(&str)) {
    if !word.is_empty() {
        emit(word);
        word.clear();
        *word_chars = 0;
    }
}

fn flush_cjk(cjk: &mut Vec<char>, emit: &mut impl FnMut(&str)) {
    if cjk.is_empty() {
        return;
    }
    let mut buf = [0u8; 4];
    for c in cjk.iter() {
        emit(c.encode_utf8(&mut buf));
    }
    if cjk.len() >= 2 {
        let mut bigram = String::with_capacity(8);
        for pair in cjk.windows(2) {
            bigram.clear();
            bigram.push(pair[0]);
            bigram.push(pair[1]);
            emit(&bigram);
        }
    }
    cjk.clear();
}

/// 查询词：按与文档相同的规则分词后去重。
fn distinct_terms(query: &str) -> Vec<String> {
    let mut terms = Vec::new();
    tokenize(query, |term| terms.push(term.to_string()));
    terms.sort();
    terms.dedup();
    terms
}

/// 转小写后的文本，以及小写文本里每个字符在原文中的起始字节偏移。
///
/// 偏移按产出的每个小写字符记录：每个小写字符都指回产生它的那个原文字符。
/// 不能按原文字符数去数小写文本里的位置，因为有的字符小写后变长（如 `İ` → `i` + U+0307）。
/// 末尾多记一个 `text.len()`，所以"小写文本里前 n 个字符"的下标 n 永远在表内。
fn lowercase_with_offsets(text: &str) -> (String, Vec<usize>) {
    let mut lower = String::with_capacity(text.len());
    let mut offsets = Vec::new();
    for (offset, c) in text.char_indices() {
        for lower_char in c.to_lowercase() {
            offsets.push(offset);
            lower.push(lower_char);
        }
    }
    offsets.push(text.len());
    (lower, offsets)
}

/// 命中片段：从最靠前的查询词出现位置前 40 个字符起取最多 120 个字符，
/// 首尾被截断时加 `…`，空白折叠成单个空格；找不到查询词时取开头 120 个字符。
fn snippet(text: &str, terms: &[String]) -> String {
    let (lower, offsets) = lowercase_with_offsets(text);
    let found = terms
        .iter()
        .filter_map(|term| lower.find(term.as_str()))
        .min();
    // 命中位置在原文里的字节偏移；找不到就是 0。
    // `pos` 是小写文本里的字符边界，它前面的字符数不会超过偏移表的长度（含末尾哨兵）。
    let found_byte = found.map_or(0, |pos| offsets[lower[..pos].chars().count()]);

    let chars: Vec<(usize, char)> = text.char_indices().collect();
    let found_index = chars.partition_point(|(offset, _)| *offset < found_byte);
    let begin = found_index.saturating_sub(SNIPPET_LEAD_CHARS);
    let end = (begin + SNIPPET_MAX_CHARS).min(chars.len());
    let mut out = String::new();
    if begin > 0 {
        out.push('…');
    }
    if begin < end {
        let slice = &text[chars[begin].0..chars[end - 1].0 + chars[end - 1].1.len_utf8()];
        out.push_str(&slice.split_whitespace().collect::<Vec<_>>().join(" "));
    }
    if end < chars.len() {
        out.push('…');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    struct Fixture {
        base: PathBuf,
        root: PathBuf,
        index: PathBuf,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.base);
        }
    }

    fn fixture(tag: &str) -> Fixture {
        let base = std::env::temp_dir().join(format!("rongos-kb-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let root = base.join("root");
        let index = base.join("index");
        fs::create_dir_all(&root).expect("建 root");
        fs::create_dir_all(&index).expect("建 index");
        Fixture { base, root, index }
    }

    fn write(root: &Path, rel: &str, content: &str) {
        let path = root.join(rel);
        fs::create_dir_all(path.parent().expect("相对路径应有父目录")).expect("建父目录");
        fs::write(path, content).expect("写文档");
    }

    fn open(f: &Fixture) -> Kb {
        Kb::open(&f.root, &f.index, Limits::default()).expect("打开知识库")
    }

    fn paths(result: &SearchResult) -> Vec<&str> {
        result.hits.iter().map(|hit| hit.path.as_str()).collect()
    }

    #[test]
    fn ranks_by_bm25_and_is_deterministic() {
        let f = fixture("rank");
        let filler = "lorem ipsum dolor sit amet ".repeat(80);
        write(&f.root, "short.md", "egress egress egress");
        write(&f.root, "long.md", &format!("egress {filler}"));
        write(&f.root, "other.md", "unrelated words only");
        let kb = open(&f);

        let first = kb.search("egress", 10, None).expect("检索应成功");
        let second = kb.search("egress", 10, None).expect("检索应成功");
        assert_eq!(first, second, "同一查询两次结果应完全相同");
        assert_eq!(first.total_docs, 3);
        assert_eq!(paths(&first), ["short.md", "long.md"]);
        assert!(first.hits[0].score > first.hits[1].score);
        assert_eq!(first.hits[0].matched_terms, 1);
        assert_eq!(first.hits[1].matched_terms, 1);
    }

    #[test]
    fn cjk_query_matches_chinese_text() {
        let f = fixture("cjk");
        write(&f.root, "policy.md", "所有业务 Agent 必须零外网。");
        let kb = open(&f);
        for query in ["零外网", "外网"] {
            let result = kb.search(query, 10, None).expect("检索应成功");
            assert_eq!(paths(&result), ["policy.md"], "查询: {query}");
            assert!(result.hits[0].snippet.contains("零外网"), "查询: {query}");
        }
    }

    #[test]
    fn path_prefix_filters_results() {
        let f = fixture("prefix");
        write(&f.root, "a/x.md", "egress policy");
        write(&f.root, "b/y.md", "egress policy");
        let kb = open(&f);

        let only_a = kb.search("egress", 10, Some("a/")).expect("检索应成功");
        assert_eq!(paths(&only_a), ["a/x.md"]);
        assert_eq!(only_a.total_docs, 2, "total_docs 不受 path_prefix 影响");

        let only_b = kb.search("egress", 10, Some("b")).expect("检索应成功");
        assert_eq!(paths(&only_b), ["b/y.md"]);

        let none = kb.search("egress", 10, Some("c")).expect("检索应成功");
        assert!(none.hits.is_empty());
    }

    #[test]
    fn path_prefix_rejects_dotdot_and_absolute() {
        let f = fixture("prefix-bad");
        let kb = open(&f);
        let too_long = "a".repeat(MAX_PREFIX_CHARS + 1);
        for bad in ["..", "../x", "a/../b", "/etc", "/", too_long.as_str()] {
            assert!(
                kb.search("egress", 10, Some(bad)).is_err(),
                "应拒绝: {bad}"
            );
        }
        assert!(kb.search("egress", 10, Some("")).is_ok());
        assert!(kb.search("egress", 10, Some(&"a".repeat(MAX_PREFIX_CHARS))).is_ok());
    }

    #[test]
    fn snippet_contains_the_matched_term_and_is_bounded() {
        let f = fixture("snippet");
        let lead = "alpha ".repeat(60);
        let tail = "omega ".repeat(60);
        write(
            &f.root,
            "doc.md",
            &format!("{lead}\tneedle\n\n  in\ta haystack\n{tail}"),
        );
        write(&f.root, "start.md", "needle in a haystack");
        let kb = open(&f);

        let result = kb.search("needle", 10, None).expect("检索应成功");
        let middle = result
            .hits
            .iter()
            .find(|hit| hit.path == "doc.md")
            .expect("doc.md 应命中");
        let snippet = &middle.snippet;
        assert!(snippet.contains("needle"));
        assert!(snippet.chars().count() <= 130, "片段过长: {snippet}");
        assert!(snippet.starts_with('…') && snippet.ends_with('…'), "{snippet}");
        assert!(!snippet.contains('\n') && !snippet.contains('\t'));
        assert!(!snippet.contains("  "), "空白应折叠: {snippet}");

        let start = result
            .hits
            .iter()
            .find(|hit| hit.path == "start.md")
            .expect("start.md 应命中");
        assert_eq!(start.snippet, "needle in a haystack");
    }

    #[test]
    fn skips_hidden_symlinks_and_unsupported_files() {
        let f = fixture("skip");
        write(&f.root, "a.md", "visible");
        write(&f.root, "upper.TXT", "visible");
        write(&f.root, "real/z.md", "visible");
        write(&f.root, ".hidden/x.md", "hidden");
        write(&f.root, ".secret.md", "hidden");
        write(&f.root, "a.bin", "binary");
        write(&f.root, "big.txt", &"x".repeat(64));
        let outside = f.base.join("outside.md");
        fs::write(&outside, "outside").expect("写 root 外的文件");
        symlink(&outside, f.root.join("link.md")).expect("建文件符号链接");
        symlink(f.root.join("real"), f.root.join("linkdir")).expect("建目录符号链接");

        let limits = Limits {
            max_file_bytes: 32,
            ..Limits::default()
        };
        let kb = Kb::open(&f.root, &f.index, limits).expect("打开知识库");
        let result = kb.search("visible", 10, None).expect("检索应成功");
        assert_eq!(result.total_docs, 3, "只数被索引的文件");
        let mut found = paths(&result);
        found.sort_unstable();
        assert_eq!(found, ["a.md", "real/z.md", "upper.TXT"]);
        for word in ["hidden", "outside", "binary", "xxxx"] {
            let none = kb.search(word, 10, None).expect("检索应成功");
            assert!(none.hits.is_empty(), "不应命中: {word}");
        }
    }

    #[test]
    fn index_is_reused_until_the_corpus_changes() {
        let f = fixture("reuse");
        write(&f.root, "a.md", "egress");
        let kb = open(&f);

        let first = kb.search("egress", 10, None).expect("检索应成功");
        assert_eq!(kb.build_count(), 1);
        let index_file = f.index.join(INDEX_FILE_NAME);
        assert!(index_file.is_file(), "索引文件应已落盘");
        let mode = fs::metadata(&index_file).expect("读索引文件元数据").permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "索引文件权限应为 0600");

        let second = kb.search("egress", 10, None).expect("检索应成功");
        assert_eq!(kb.build_count(), 1, "语料不变应复用索引");
        assert_eq!(first.index_revision, second.index_revision);

        write(&f.root, "b.md", "egress too");
        let third = kb.search("egress", 10, None).expect("检索应成功");
        assert_eq!(kb.build_count(), 2, "新增文档应触发重建");
        assert_ne!(first.index_revision, third.index_revision);
        assert_eq!(third.total_docs, 2);
        assert!(third.hits.iter().any(|hit| hit.path == "b.md"));
    }

    #[test]
    fn revision_depends_on_content_not_location() {
        let one = fixture("rev-1");
        let two = fixture("rev-2");
        for f in [&one, &two] {
            write(&f.root, "a/b.md", "egress policy");
            write(&f.root, "c.md", "零外网");
        }
        let first = open(&one).search("egress", 10, None).expect("检索应成功");
        let second = open(&two).search("egress", 10, None).expect("检索应成功");
        assert_eq!(first.index_revision, second.index_revision);
        assert_eq!(first.index_revision.len(), 64);

        write(&two.root, "c.md", "零外网。");
        let third = open(&two).search("egress", 10, None).expect("检索应成功");
        assert_ne!(first.index_revision, third.index_revision, "内容变了版本应变");
    }

    #[test]
    fn corrupt_index_file_is_rebuilt() {
        let f = fixture("corrupt");
        write(&f.root, "a.md", "egress");
        let index_file = f.index.join(INDEX_FILE_NAME);
        let kb = open(&f);
        kb.search("egress", 10, None).expect("检索应成功");
        assert_eq!(kb.build_count(), 1);

        // 完好的索引文件能被新实例直接读回，不重建。
        let reloaded = open(&f);
        reloaded.search("egress", 10, None).expect("检索应成功");
        assert_eq!(reloaded.build_count(), 0);

        fs::write(&index_file, b"{ not json").expect("写垃圾");
        let result = kb.search("egress", 10, None).expect("索引损坏仍应能检索");
        assert_eq!(paths(&result), ["a.md"]);
        assert_eq!(kb.build_count(), 2, "解析失败应丢弃重建");

        // 分词版本不符同样丢弃重建。多写一个字节，让文件长度也变，不依赖时间戳精度。
        let mut stored: Value = serde_json::from_slice(&fs::read(&index_file).expect("读索引"))
            .expect("重建后的索引应是合法 JSON");
        stored["tokenizer"] = json!(TOKENIZER_VERSION + 1);
        let mut bytes = serde_json::to_vec(&stored).expect("序列化");
        bytes.push(b'\n');
        fs::write(&index_file, bytes).expect("写回");
        let result = kb.search("egress", 10, None).expect("检索应成功");
        assert_eq!(paths(&result), ["a.md"]);
        assert_eq!(kb.build_count(), 3, "分词版本不符应丢弃重建");

        // 重建后的索引又能被新实例直接读回。
        let reloaded = open(&f);
        let result = reloaded.search("egress", 10, None).expect("检索应成功");
        assert_eq!(paths(&result), ["a.md"]);
        assert_eq!(reloaded.build_count(), 0);
    }

    #[test]
    fn rejects_empty_and_overlong_queries() {
        let f = fixture("query");
        let kb = open(&f);
        assert!(kb.search("", 10, None).is_err());
        assert!(kb.search("  \t\n ", 10, None).is_err());
        assert!(kb.search(&"a".repeat(MAX_QUERY_CHARS + 1), 10, None).is_err());
        assert!(kb.search(&"a".repeat(MAX_QUERY_CHARS), 10, None).is_ok());
        assert!(kb.search("  egress  ", 10, None).is_ok(), "首尾空白应被去掉");
    }

    #[test]
    fn rejects_top_k_out_of_range() {
        let f = fixture("topk");
        write(&f.root, "a.md", "egress");
        let kb = KbTool::new(Arc::new(open(&f)));

        for bad in [json!(0), json!(51), json!(5.5), json!("5"), json!(null), json!(true)] {
            let arguments = json!({ "query": "egress", "top_k": bad });
            assert!(kb.call(&arguments).is_err(), "应拒绝: {bad}");
        }
        for good in [json!(1), json!(5), json!(5.0), json!(50)] {
            let arguments = json!({ "query": "egress", "top_k": good });
            assert!(kb.call(&arguments).is_ok(), "应接受: {good}");
        }
        // 缺省 top_k 是 10。
        let default = kb.call(&json!({ "query": "egress" })).expect("缺省 top_k 应可用");
        assert_eq!(default["hits"].as_array().map(Vec::len), Some(1));

        let raw = Kb::open(&f.root, &f.index, Limits::default()).expect("打开知识库");
        assert!(raw.search("egress", 0, None).is_err());
        assert!(raw.search("egress", MAX_TOP_K + 1, None).is_err());
        assert!(raw.search("egress", MAX_TOP_K, None).is_ok());
    }

    #[test]
    fn rejects_unknown_arguments() {
        let f = fixture("unknown");
        write(&f.root, "a.md", "egress");
        let tool = KbTool::new(Arc::new(open(&f)));
        let error = tool
            .call(&json!({ "query": "egress", "foo": 1 }))
            .expect_err("未知参数应报错");
        assert_eq!(error, "unknown argument: foo");
        assert!(tool.call(&json!({ "query": "egress", "topK": 3 })).is_err());
        assert!(tool.call(&json!({ "query": "egress" })).is_ok());
    }

    #[test]
    fn rejects_non_object_arguments() {
        let f = fixture("non-object");
        let tool = KbTool::new(Arc::new(open(&f)));
        for bad in [json!([1, 2]), json!("egress"), json!(null), json!(7)] {
            assert!(tool.call(&bad).is_err(), "应拒绝: {bad}");
        }
    }

    #[test]
    fn rejects_arguments_of_the_wrong_type() {
        let f = fixture("wrong-type");
        let tool = KbTool::new(Arc::new(open(&f)));
        assert!(tool.call(&json!({})).is_err(), "缺 query 应报错");
        assert!(tool.call(&json!({ "query": 5 })).is_err());
        assert!(tool.call(&json!({ "query": ["egress"] })).is_err());
        assert!(tool.call(&json!({ "query": "egress", "path_prefix": 5 })).is_err());
        // 工具自己报错时知识库不应被建索引。
        assert_eq!(tool.kb.build_count(), 0);
    }

    #[test]
    fn empty_corpus_returns_no_hits() {
        let f = fixture("empty");
        let kb = open(&f);
        let result = kb.search("egress", 10, None).expect("检索应成功");
        assert_eq!(result.total_docs, 0);
        assert!(result.hits.is_empty());
        assert_eq!(result.query, "egress");
        assert_eq!(result.index_revision.len(), 64);
    }

    #[test]
    fn open_rejects_missing_root() {
        let f = fixture("missing");
        let missing = f.base.join("nope");
        assert!(Kb::open(&missing, &f.index, Limits::default()).is_err());
        assert!(Kb::open(&f.root, &missing, Limits::default()).is_err());
        assert!(Kb::open(&f.root, &f.index, Limits::default()).is_ok());
    }

    #[test]
    fn file_count_over_limit_is_an_error() {
        let f = fixture("limit");
        write(&f.root, "a.md", "egress");
        write(&f.root, "b.md", "egress");
        write(&f.root, "c.md", "egress");
        let limits = Limits {
            max_files: 2,
            ..Limits::default()
        };
        let kb = Kb::open(&f.root, &f.index, limits).expect("打开知识库");
        assert!(kb.search("egress", 10, None).is_err());
        assert_eq!(kb.build_count(), 0, "超限不应留下半截索引");
        assert!(!f.index.join(INDEX_FILE_NAME).exists());

        let total = Limits {
            max_total_bytes: 10,
            ..Limits::default()
        };
        let kb = Kb::open(&f.root, &f.index, total).expect("打开知识库");
        assert!(kb.search("egress", 10, None).is_err());
    }

    #[test]
    fn kb_search_spec_matches_the_contract() {
        let f = fixture("spec");
        let spec = KbTool::new(Arc::new(open(&f))).spec();
        assert_eq!(spec.name, "kb_search");
        assert_eq!(
            spec.description,
            "BM25 full-text search over the local knowledge-base documents; returns ranked paths with snippets."
        );
        assert_eq!(
            spec.input_schema,
            json!({
                "type": "object",
                "required": ["query"],
                "additionalProperties": false,
                "properties": {
                    "query": { "type": "string", "minLength": 1, "maxLength": 512 },
                    "top_k": { "type": "integer", "minimum": 1, "maximum": 50 },
                    "path_prefix": { "type": "string" }
                }
            })
        );
    }

    #[test]
    fn snippet_maps_lowercase_offsets_back_to_the_original() {
        // `İ` 小写后是两个字符（`i` + U+0307）；按原文字符数去数小写文本里的位置会错位。
        // 命中词落在开头 40 个字符之内，片段从原文开头起，所以整段文本能钉住映射出来的位置。
        let near = format!("İ{}needle {}", "a".repeat(39), "b".repeat(100));
        let near_expected = format!("İ{}needle {}…", "a".repeat(39), "b".repeat(73));
        assert_eq!(snippet(&near, &["needle".to_string()]), near_expected);

        // 错位超过 40 个字符时，命中词会被挤出片段。
        let far = format!("{}needle {}", "İ".repeat(45), "b".repeat(100));
        let far_expected = format!("…{}needle {}…", "İ".repeat(40), "b".repeat(73));
        assert_eq!(snippet(&far, &["needle".to_string()]), far_expected);
    }

    #[test]
    fn tokenizer_splits_words_and_cjk_runs() {
        let mut terms = Vec::new();
        tokenize("Hello, World! 零外网", |term| terms.push(term.to_string()));
        terms.sort();
        let mut expected: Vec<String> =
            ["hello", "world", "外网", "外", "零外", "零", "网"].map(String::from).to_vec();
        expected.sort();
        assert_eq!(terms, expected);
        let mut single = Vec::new();
        tokenize("零", |term| single.push(term.to_string()));
        assert_eq!(single, ["零"], "段长为 1 时不产出二元组");

        let mut long = Vec::new();
        tokenize(&"a".repeat(100), |term| long.push(term.to_string()));
        assert_eq!(long, ["a".repeat(MAX_TERM_CHARS)], "超长词应截断");
    }
}
