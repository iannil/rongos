//! 受控检索。受信路由只存在于 factoryd，既不修改插件也不交给通用执行器。
use super::*;
use factory_toolbus::{
    mcp_http::{McpHttpClient, UreqTransport},
    MethodKind, ToolTransport,
};
use serde_json::{json, Value};
use std::{
    collections::HashSet,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    time::{Duration, Instant},
};

const SLOT: &str = "kb.docs";
const METHOD: &str = "kb_search";
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Routes {
    url: String,
    bundle_digest: String,
    grants: Vec<Grant>,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    organization: String,
    project: String,
    space_id: String,
    file: String,
    token_sha256: String,
}
#[derive(PartialEq)]
struct Route {
    url: String,
    key: String,
    pin: kb::ToolPin,
    wall_ms: u64,
}

fn private_file(dir: &Path, name: &str, limit: u64) -> Option<String> {
    let uid = unsafe { libc::geteuid() };
    if !dir.is_absolute() || dir.canonicalize().ok()? != dir {
        return None;
    }
    for path in dir.ancestors() {
        let m = path.symlink_metadata().ok()?;
        if !m.is_dir()
            || (m.uid() != uid && m.uid() != 0)
            || (m.mode() & 0o022 != 0 && m.mode() & 0o1000 == 0)
            || (path == dir && (m.mode() & 0o7777 != 0o700 || m.uid() != uid))
        {
            return None;
        }
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir.join(name))
        .ok()?;
    let m = file.metadata().ok()?;
    if !m.is_file()
        || m.nlink() != 1
        || m.uid() != uid
        || m.mode() & 0o7777 != 0o600
        || m.len() > limit
    {
        return None;
    }
    let mut data = String::new();
    file.take(limit + 1).read_to_string(&mut data).ok()?;
    (data.len() as u64 == m.len()).then_some(data)
}
fn hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
impl Routes {
    fn key(&self, dir: &Path, o: &kb::Owner) -> Option<String> {
        let mut scopes = HashSet::new();
        let mut files = HashSet::new();
        let mut tokens = HashSet::new();
        let mut selected = None;
        for g in &self.grants {
            if [&g.organization, &g.space_id, &g.project]
                .iter()
                .any(|v| v.trim().is_empty())
                || !scopes.insert((&g.organization, &g.space_id, &g.project))
                || !files.insert(&g.file)
                || !tokens.insert(&g.token_sha256)
                || !hex(&g.token_sha256)
                || !g.file.ends_with(".key")
                || !factory_core::ids::is_safe_id(&g.file, 96)
            {
                return None;
            }
            if g.organization == o.organization
                && g.space_id == o.space_id
                && g.project == o.project
            {
                selected = Some(g);
            }
        }
        let g = selected?;
        // 多行封装不能当成普通 MCP Bearer 文件使用。
        let data = private_file(dir, &g.file, 80)?;
        let key = data.strip_prefix("kb-v1\n")?.strip_suffix('\n')?;
        (hex(key) && sha256_hex(key.as_bytes()) == g.token_sha256).then(|| key.to_owned())
    }
}

enum Target<E: ToolExecutor> {
    Search {
        call: Box<PreparedCall<E>>,
        dispatch: String,
        pid: u32,
    },
    History {
        response: Box<FactoryResponse>,
        actor: String,
        owner: kb::Owner,
        author: String,
        role: ActorRole,
    },
}
pub(super) enum Reader {
    Internal,
    Uid(u32),
    Http(String),
}
pub struct Pending<E: ToolExecutor> {
    pub(super) reader: Reader,
    route: Route,
    target: Target<E>,
}
pub(super) enum Reply {
    Candidate(Value, kb::SearchRecord),
    Discarded(kb::Discarded),
}

fn discarded(value: &Value) -> Option<kb::Discarded> {
    // 仅接受两字段投影，拒绝嵌套额外字段和缺失用量。旧错误无回执时正常拒绝。
    let item: kb::Discarded = serde_json::from_value(value.clone()).ok()?;
    (serde_json::to_value(&item).ok()? == *value
        && !matches!(item.usage, kb::Usage::NotRequested)
        && item.receipt.len() == 32
        && item
            .receipt
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
    .then_some(item)
}

impl<E: ToolExecutor> Pending<E> {
    pub(super) fn run(&self, current: impl FnOnce() -> bool) -> Option<Reply> {
        let limit = Duration::from_millis(self.route.wall_ms);
        let start = Instant::now();
        // 受控清单禁止以点开头的路径。空候选只核对可见集版本，不向量化或取回正文。
        let probe = json!({"query":"revision","path_prefix":".revision/","top_k":1});
        let args = match &self.target {
            Target::Search { call, .. } => call.arguments(),
            Target::History { .. } => &probe,
        };
        let client = McpHttpClient::new(UreqTransport);
        let output = client
            .controlled_search(&self.route.url, &self.route.key, args, limit)
            .ok()?;
        if output.get("isError") == Some(&Value::Bool(true)) {
            return discarded(&output["_meta"]["discarded"]).map(Reply::Discarded);
        }
        let record: kb::SearchRecord =
            serde_json::from_str(output["content"][0]["text"].as_str()?).ok()?;
        if !hex(&record.index_revision)
            || record.hits.iter().any(|h| {
                !hex(&h.sha256)
                    || h.version == 0
                    || h.location.is_empty()
                    || !h
                        .fragment_id
                        .starts_with(&format!("{}:{}:", h.id, h.version))
            })
        {
            return None;
        }
        // 本地短锁复核之后放锁确认。两次会话共享插件时限，失败不可重发搜索。
        let confirmed = current()
            && limit
                .checked_sub(start.elapsed())
                .filter(|d| !d.is_zero())
                .and_then(|left| {
                    client
                        .confirm_kb_revision(&self.route.url, &self.route.key, left)
                        .ok()
                })
                .is_some_and(|v| {
                    v["index_revision"] == record.index_revision && start.elapsed() <= limit
                });
        if !confirmed {
            return Some(Reply::Discarded(kb::Discarded {
                receipt: record.retrieval.receipt?,
                usage: record.retrieval.usage,
            }));
        }
        Some(Reply::Candidate(output, record))
    }
}
fn history_rows(response: &mut FactoryResponse) -> &mut [kb::TaskContext] {
    match response {
        FactoryResponse::KnowledgeContexts(rows)
        | FactoryResponse::KnowledgePage { contexts: rows, .. } => rows,
        _ => &mut [],
    }
}
impl<R: RuntimeClient + 'static, E: ToolExecutor + 'static> FactoryService<R, E> {
    fn route(&self, owner: &kb::Owner) -> Option<Route> {
        let dir = self.controlled_dir.as_ref()?;
        let routes: Routes =
            serde_json::from_str(&private_file(dir, "routes.json", 256 * 1024)?).ok()?;
        let port = routes
            .url
            .strip_prefix("http://127.0.0.1:")?
            .strip_suffix("/mcp")?
            .parse::<u16>()
            .ok()?;
        if port == 0 || routes.url != format!("http://127.0.0.1:{port}/mcp") {
            return None;
        }
        let plugin = self.tools.get_slot(SLOT)?;
        let meta = self.tools.app_metadata_for_slot(SLOT)?;
        if meta.app_id != "org.rongos.toolsvc"
            || meta.bundle_digest != routes.bundle_digest
            || meta.plugin_id != "rongos-kb-docs"
            || plugin.id != meta.plugin_id
            || !plugin.policy.read_only
            || plugin.policy.requires_approval
            || !matches!(&plugin.transport,ToolTransport::McpHttp{url,..} if *url==routes.url)
            || !matches!(plugin.methods.as_slice(),[m] if m.name==METHOD && m.kind==MethodKind::Read)
            || !AppDiscovery::load_registry(&self.app_registry_path)
                .ok()?
                .iter()
                .any(|a| {
                    a.id == meta.app_id
                        && a.version == meta.app_version
                        && a.digest == meta.bundle_digest
                })
        {
            return None;
        }
        Some(Route {
            key: routes.key(dir, owner)?,
            url: routes.url,
            pin: knowledge::tool_pin(plugin, Some(meta)),
            wall_ms: factory_toolbus::proxy::wall_limit_ms(plugin),
        })
    }
    fn search_route(&self, call: &PreparedCall<E>) -> Option<(Route, String)> {
        let ctx = self.knowledge.task(call.aid)?;
        if !ctx.controlled
            || ctx.files.is_none()
            || !knowledge::current_workflow(ctx, &self.workflows)
            || call.method != METHOD
            || ctx.searches.len() + ctx.discarded.len() >= 256
        {
            return None;
        }
        let route = self.route(ctx.owner.as_ref()?)?;
        if ctx.tools.get(SLOT) != Some(&route.pin)
            || !self.proxy.grants.get(&call.aid)?.bound.contains_key(SLOT)
        {
            return None;
        }
        Some((route, ctx.dispatch_id.clone()))
    }
    fn deny_search(
        &mut self,
        call: PreparedCall<E>,
        hit: Option<&(kb::Pin, kb::Rule)>,
    ) -> FactoryResponse {
        let response = self.proxy.reject_controlled(call, hit);
        self.persist_tool_audit()
            .unwrap_or(FactoryResponse::ToolProxy(response))
    }
    pub(super) fn begin_search(&mut self, call: PreparedCall<E>, pid: u32) -> Deferred<E> {
        let Some((route, dispatch)) = self.search_route(&call) else {
            return Deferred::Immediate(self.deny_search(call, None));
        };
        Deferred::Knowledge(Pending {
            reader: Reader::Internal,
            route,
            target: Target::Search {
                call: Box::new(call),
                pid,
                dispatch,
            },
        })
    }
    fn history_route(&self, o: &kb::Owner, author: &str) -> Option<Route> {
        if self
            .member_owner(&o.organization, &o.space_id, author)
            .as_ref()
            != Some(o)
            || self
                .verified_active(o, true)
                .ok()?
                .iter()
                .any(|v| matches!(&v.tested,Some(kb::Body::Rule(r)) if r.denies(SLOT,METHOD)))
        {
            return None;
        }
        self.route(o)
    }
    pub(super) fn begin_history(
        &mut self,
        q: kb::History,
        actor: &str,
        role: ActorRole,
    ) -> Deferred<E> {
        let mut response = self.knowledge_history(q, actor, role);
        let rows = history_rows(&mut response);
        let Some(row) = rows.iter().find(|c| !c.searches.is_empty()) else {
            return Deferred::Immediate(response);
        };
        let owner = row.owner.clone().expect("scoped history");
        let author = row.actor.clone();
        let Some(route) = self.history_route(&owner, &author) else {
            for c in rows {
                c.searches.clear();
            }
            return Deferred::Immediate(response);
        };
        Deferred::Knowledge(Pending {
            reader: Reader::Internal,
            route,
            target: Target::History {
                response: Box::new(response),
                actor: actor.into(),
                owner,
                role,
                author,
            },
        })
    }
    pub(super) fn pending_current(&self, p: &Pending<E>) -> bool {
        if self.is_halted() {
            return false;
        }
        match &p.target {
            Target::Search {
                call,
                dispatch,
                pid,
            } => {
                cred::verify_task(&self.proc_dir, *pid, call.aid, Some(dispatch))
                    && self
                        .search_route(call)
                        .is_some_and(|(route, id)| route == p.route && id == *dispatch)
            }
            Target::History { owner, author, .. } => {
                self.history_route(owner, author).as_ref() == Some(&p.route)
            }
        }
    }
    pub(super) fn finish_knowledge(
        &mut self,
        p: Pending<E>,
        reply: Option<Reply>,
    ) -> FactoryResponse {
        if self.is_halted() {
            return FactoryResponse::Err {
                code: abi::EIO,
                message: "服务已停机".into(),
            };
        }
        match p.target {
            Target::Search {
                call,
                dispatch,
                pid,
            } => {
                let call = *call;

                let rules = self.task_rules(call.aid);
                // 成员撤销可能已追加到 WAL，却在压缩时停机。禁止用旧水位再次写入。
                if self.is_halted() {
                    return FactoryResponse::Err {
                        code: abi::EIO,
                        message: "服务已停机".into(),
                    };
                }
                let current = rules.is_some()
                    && cred::verify_task(&self.proc_dir, pid, call.aid, Some(&dispatch))
                    && self.search_route(&call) == Some((p.route, dispatch.clone()));
                let hit = rules
                    .as_ref()
                    .filter(|_| current)
                    .and_then(|rs| rs.iter().find(|(_, r)| r.denies(SLOT, METHOD)));
                let mut snap = self.snapshot();
                let (op, output) = match reply {
                    Some(Reply::Candidate(output, record))
                        if current
                            && hit.is_none()
                            && snap
                                .knowledge
                                .record_search(call.aid, &dispatch, &record)
                                .is_ok() =>
                    {
                        (
                            FactoryWalOp::KnowledgeSearch {
                                aid: call.aid,
                                dispatch,
                                record: Box::new(record),
                            },
                            Some(output),
                        )
                    }
                    other => {
                        // Toolsvc 和本地两处终审均按原派发对账，绝不转发错误正文。
                        let item = match other {
                            Some(Reply::Discarded(item)) => item,
                            Some(Reply::Candidate(_, record)) => {
                                let Some(receipt) = record.retrieval.receipt else {
                                    return self.deny_search(call, hit);
                                };
                                kb::Discarded {
                                    receipt,
                                    usage: record.retrieval.usage,
                                }
                            }
                            None => return self.deny_search(call, hit),
                        };
                        if snap.knowledge.record_discard(&dispatch, &item).is_err() {
                            return FactoryResponse::Err {
                                code: abi::EIO,
                                message: "检索计量回执无效".into(),
                            };
                        }
                        (FactoryWalOp::KnowledgeDiscarded { dispatch, item }, None)
                    }
                };
                let next = snap.knowledge.clone();
                if let Err(message) = self.wal_append(snap, &op) {
                    return FactoryResponse::Err {
                        code: abi::EIO,
                        message,
                    };
                }
                self.knowledge = next;
                if let Some(output) = output {
                    self.finish_tool(call, Ok(output))
                } else {
                    self.deny_search(call, hit)
                }
            }
            Target::History {
                mut response,
                actor,
                owner,
                role,
                author,
            } => {
                // HTTP 令牌表和 UDS 角色表也可能在锁外检索期间被替换。
                let allowed = |identity: Option<(String, ActorRole)>| {
                    identity.is_some_and(|(name, role)| {
                        name == actor && authorize(role, Action::KnowledgeRead).is_ok()
                    })
                };
                let current = match p.reader {
                    Reader::Internal => true,
                    Reader::Http(hash) => {
                        self.reload_tokens().is_ok() && allowed(self.tokens.verify_hash(&hash))
                    }
                    Reader::Uid(uid) => {
                        let request = FactoryRequest::KnowledgeList(kb::Scope {
                            organization: owner.organization.clone(),
                            space_id: owner.space_id.clone(),
                        });
                        if let Some(err) = self.reload_actors_for(uid, &request) {
                            return err;
                        }
                        allowed(self.actors.resolve(uid))
                    }
                };
                if !current {
                    return self.reject_code_with_audit(
                        &actor,
                        role,
                        Action::KnowledgeRead,
                        "knowledge".into(),
                        abi::EPERM,
                        "认证已失效".into(),
                    );
                }
                if let Some(err) = self.reload_memberships(
                    &actor,
                    Some(role),
                    Some(&(Action::KnowledgeRead, "knowledge".into())),
                ) {
                    return err;
                }
                if self
                    .member_owner(&owner.organization, &owner.space_id, &actor)
                    .as_ref()
                    != Some(&owner)
                {
                    return self.reject_code_with_audit(
                        &actor,
                        role,
                        Action::KnowledgeRead,
                        "knowledge".into(),
                        abi::EPERM,
                        "知识资源不可用".into(),
                    );
                }
                let revision = reply
                    .filter(|_| self.history_route(&owner, &author) == Some(p.route))
                    .and_then(|r| match r {
                        Reply::Candidate(_, record) => Some(record.index_revision),
                        Reply::Discarded(_) => None,
                    });
                for c in history_rows(&mut response) {
                    c.searches.retain(|r| {
                        c.actor == author && Some(&r.index_revision) == revision.as_ref()
                    });
                }
                *response
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discarded_metadata_accepts_only_the_wire_projection() {
        let id = "a".repeat(32);
        for invalid in [
            Value::Null,
            json!({"receipt":id}),
            json!({"receipt":id,"usage":{"status":"not_requested"}}),
            json!({"receipt":id,"usage":{"status":"unknown","input_tokens":0}}),
            json!({"receipt":id,"usage":{"status":"settled","input_tokens":0,"message":"secret"}}),
            json!({"receipt":id,"usage":{"status":"settled","input_tokens":13},"hits":[]}),
            json!({"receipt":"bad","usage":{"status":"settled","input_tokens":13}}),
        ] {
            assert!(discarded(&invalid).is_none());
        }
        for usage in [
            json!({"status":"settled","input_tokens":0}),
            json!({"status":"unknown","reconciliation_id":null}),
        ] {
            assert!(discarded(&json!({"receipt":id,"usage":usage})).is_some());
        }
    }
}
