//! 单控制面持有 FactoryService 独占锁直到 spawn、绑定和授权结束。计量检查点不进
//! 允许跳过坏行的业务 WAL：读数和未决占用共同原子替换，损坏、缺页、提交失败均停用。
use super::*;
use factory_core::budget::{BudgetView, UsageStamp, UsageStatus};
use factory_core::usage_cursor;
use gateway::usage::{AccountProof, ClientConfig, Error, LocalGateway, Sample};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::time::Instant;

type Checked<T> = Result<T, Error>;
type Cursor = (u64, u64, u64);
struct Reading {
    stamp: UsageStamp,
    view: BudgetView,
    live: Vec<abi::AgentInfo>,
    pending: BTreeMap<Aid, u64>,
}

fn require(ok: bool) -> Checked<()> {
    ok.then_some(()).ok_or(Error::Invalid)
}

fn managed(path: &Path) -> Checked<ClientConfig> {
    require(path.is_absolute() && path.canonicalize()?.as_os_str() == path.as_os_str())?;
    for parent in path.ancestors().skip(1) {
        let m = fs::symlink_metadata(parent)?;
        require(m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0)?;
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let m = file.metadata()?;
    require(m.is_file() && m.uid() == 0 && m.mode() & 0o022 == 0 && m.len() <= 1_048_576)?;
    let config: ClientConfig = serde_json::from_reader(file)?;
    config.validate_managed()?;
    require(config.reader_uid == unsafe { libc::geteuid() })?;
    Ok(config)
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Reservation {
    space: String,
    quota: Quota,
    fingerprint: String,
    after_seq: u64,
    // None 表示结果未知，不能因找不到进程或超时而重新派发。
    aid: Option<Aid>,
    // 绑定时先存拟返回的工具列表；ToolGrant 的持久回执才是授权成功的提交点。
    tools: Option<Vec<String>>,
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    client: ClientConfig,
    cursor: Cursor,
    wall_ms: u64,
    expires_ms: u64,
    view: BudgetView,
    accounts: BTreeMap<Aid, AccountProof>,
    reservations: BTreeMap<String, Reservation>,
}

impl Checkpoint {
    fn stamp(&self, status: UsageStatus) -> UsageStamp {
        let (epoch, seq, sampled) = self.cursor;
        UsageStamp {
            status,
            epoch: Some(epoch),
            seq: Some(seq),
            sampled_ms: Some(sampled),
            expires_ms: Some(self.expires_ms),
        }
    }

    fn candidate(
        client: ClientConfig,
        sample: Sample,
        old: Option<&Self>,
        now: u64,
    ) -> Checked<Self> {
        if let Some(last) = old {
            // 传输上限由本次 fetch 重新校验；不能因调参丢失原游标和预留。
            let binding = &last.client;
            require(
                binding.socket == client.socket
                    && binding.reader_uid == client.reader_uid
                    && binding.gateway_uid == client.gateway_uid
                    && binding.scope == client.scope
                    && binding.generation == client.generation
                    && binding.period == client.period
                    && binding.epoch == client.epoch
                    && binding.spaces == client.spaces,
            )?;
            if now < last.wall_ms {
                return Err(Error::Stale);
            }
        }
        let (cursor, view) = usage_cursor::decode(
            &sample.body,
            &client.scope,
            old.map(|o| o.cursor),
            now,
            client.ttl_ms,
        )
        .map_err(|_| Error::Invalid)?;
        let (_, seq, sampled) = cursor;
        let expires_ms = sampled
            .checked_add(client.ttl_ms)
            .ok_or(Error::Invalid)?
            .min(sample.expires_ms);
        if now >= expires_ms {
            return Err(Error::Stale);
        }
        require(cursor.0 == client.epoch && client.spaces.iter().eq(view.space_tokens.keys()))?;
        // fetch 已核验所有实例序号、逐空间合计、终态序号、在用表、预扣与结算互斥。
        if let Some(last) = old {
            if seq == last.cursor.1 {
                require(view == last.view && sample.accounts == last.accounts)?;
            }
            for (space, value) in &last.view.space_tokens {
                require(view.space_tokens.get(space).is_some_and(|n| n >= value))?;
            }
            for (aid, before) in &last.accounts {
                let after = sample.accounts.get(aid).ok_or(Error::Invalid)?;
                require(
                    before.instance == after.instance
                        && before.limit == after.limit
                        && before.space == after.space
                        && before.used <= after.used,
                )?;
                if before.settled_seq.is_some() {
                    require(after == before)?;
                } else if let Some(end) = after.settled_seq {
                    require(end > last.cursor.1)?;
                }
            }
            for (aid, after) in &sample.accounts {
                require(last.accounts.contains_key(aid) || after.instance > last.cursor.1)?;
            }
        }
        Ok(Self {
            client,
            cursor,
            wall_ms: now,
            expires_ms,
            view,
            accounts: sample.accounts,
            reservations: old.map(|o| o.reservations.clone()).unwrap_or_default(),
        })
    }

    fn reconcile(&self, live: &[abi::AgentInfo]) -> Checked<()> {
        let mut active = BTreeSet::new();
        for agent in live.iter().filter(|a| a.state != abi::AgentState::Dead) {
            let space = agent.labels.get("rongos.space");
            if !space.is_some_and(|s| self.client.spaces.contains(s))
                && !self.accounts.contains_key(&agent.aid)
            {
                continue;
            }
            let proof = self.accounts.get(&agent.aid).ok_or(Error::Invalid)?;
            require(
                active.insert(agent.aid)
                    && space == Some(&proof.space)
                    && agent.quota.tokens == proof.limit
                    && proof.settled_seq.is_none(),
            )?;
        }
        for (aid, p) in &self.accounts {
            require(p.settled_seq.is_some() || active.contains(aid))?;
        }
        let mut bound = BTreeSet::new();
        for hold in self.reservations.values() {
            let aid = hold.aid.ok_or(Error::Unavailable)?;
            let p = self.accounts.get(&aid).ok_or(Error::Unavailable)?;
            require(
                bound.insert(aid)
                    && p.instance > hold.after_seq
                    && p.space == hold.space
                    && p.limit == hold.quota.tokens,
            )?;
        }
        Ok(())
    }
}

pub(super) struct Session {
    dir: PathBuf,
    local: Option<ClientConfig>,
    last: Option<(Checkpoint, Instant)>,
    failed: bool,
}

impl Session {
    pub(super) fn new(state: &Path) -> Self {
        Self {
            dir: state.with_extension("usage-v1"),
            local: None,
            last: None,
            failed: false,
        }
    }

    fn config(&self) -> Checked<ClientConfig> {
        if let Some(c) = &self.local {
            return Ok(c.clone());
        }
        let path = std::env::var_os("RONGOS_FACTORY_USAGE_CONFIG").ok_or(Error::Unavailable)?;
        managed(Path::new(&path))
    }

    fn marker(&self) -> PathBuf {
        self.dir.with_extension("usage-initialized")
    }

    fn recover(&mut self) -> Checked<()> {
        require(!self.failed)?;
        let path = self.dir.join("committed.json");
        if !self.dir.try_exists()? {
            return require(self.last.is_none() && !self.marker().try_exists()?);
        }
        // 独立哨兵避免重启时把整目录丢失误判为首次授权。
        require(fs::symlink_metadata(self.marker())?.is_file())?;
        let m = fs::symlink_metadata(&self.dir)?;
        require(m.is_dir() && m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o077 == 0)?;
        let m = fs::symlink_metadata(&path)?;
        require(m.is_file() && m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o077 == 0)?;
        let bytes = fs::read(path)?;
        let (digest, bytes) = bytes.split_at_checked(64).ok_or(Error::Invalid)?;
        require(digest == sha256_hex(bytes).as_bytes())?;
        if let Some((old, _)) = &self.last {
            require(bytes == serde_json::to_vec(old)?)?;
        } else {
            let checkpoint: Checkpoint = serde_json::from_slice(bytes)?;
            require(bytes == serde_json::to_vec(&checkpoint)?)?;
            self.last = Some((checkpoint, Instant::now()));
        }
        Ok(())
    }

    fn save(&mut self, checkpoint: Checkpoint, start: Instant) -> Checked<()> {
        self.failed = true;
        if self.last.is_none() {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(self.marker())?
                .sync_all()?;
            fs::DirBuilder::new().mode(0o700).create(&self.dir)?;
            File::open(self.dir.parent().ok_or(Error::Invalid)?)?.sync_all()?;
        }
        let tmp = self.dir.join("next");
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)?;
        let bytes = serde_json::to_vec(&checkpoint)?;
        file.write_all(sha256_hex(&bytes).as_bytes())?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(tmp, self.dir.join("committed.json"))?;
        File::open(&self.dir)?.sync_all()?;
        self.last = Some((checkpoint, start));
        self.failed = false;
        Ok(())
    }

    fn valid_time(&self) -> Checked<()> {
        let (cp, accepted) = self.last.as_ref().ok_or(Error::Unavailable)?;
        let now = now_ms();
        let elapsed = accepted.elapsed().as_millis();
        if now < cp.wall_ms
            || now >= cp.expires_ms
            || elapsed >= u128::from(cp.expires_ms.saturating_sub(cp.wall_ms))
        {
            return Err(Error::Stale);
        }
        Ok(())
    }

    fn refresh(
        &mut self,
        spaces: &SpaceStore,
        budgets: &BudgetStore,
        runtime: &dyn RuntimeClient,
    ) -> Checked<Reading> {
        self.recover()?;
        let client = self.config()?;
        require(
            client
                .spaces
                .iter()
                .all(|s| spaces.get(s).is_some() || budgets.archived_department(s).is_some()),
        )?;
        let live = runtime.list().map_err(|_| Error::Unavailable)?;
        // Keep the configured client immutable for checkpoint comparisons.
        // A node request may have spent part of its budget on runtime.list().
        let mut transport = client.clone();
        if let Some(until) = factory_core::runtime::control_deadline() {
            let remaining = until.saturating_duration_since(Instant::now()).as_millis();
            if remaining == 0 { return Err(Error::Unavailable); }
            transport.timeout_ms = transport.timeout_ms.min(remaining as u64);
        }
        let sample = transport.fetch()?;
        let start = Instant::now();
        let now = now_ms();
        if let Some((old, at)) = &self.last {
            // 毫秒取整与微小晶振差异不应累计；墙钟后退时不可用新心跳续期。
            if now < old.wall_ms || at.elapsed().as_millis() > u128::from(now - old.wall_ms) + 5 {
                return Err(Error::Stale);
            }
        }
        let cp = Checkpoint::candidate(client, sample, self.last.as_ref().map(|p| &p.0), now)?;
        cp.reconcile(&live)?;
        let result = Reading {
            stamp: cp.stamp(UsageStatus::Fresh),
            view: cp.view.clone(),
            live,
            pending: cp
                .accounts
                .iter()
                .filter(|(_, p)| p.pending > 0)
                .map(|(&aid, p)| (aid, p.pending))
                .collect(),
        };
        self.save(cp, start)?;
        self.valid_time()?;
        Ok(result)
    }
}

fn unavailable(status: UsageStatus) -> FactoryResponse {
    let name = if status == UsageStatus::Stale {
        "stale"
    } else {
        "unavailable"
    };
    FactoryResponse::Err {
        code: abi::EAGAIN,
        message: format!("计量视图 {name}，无法确认预算或未决请求"),
    }
}

impl<R: RuntimeClient + 'static, E: ToolExecutor + 'static> FactoryService<R, E> {
    /// 只供独立本地网关集成验证：不能通过文件、网络或任意同 UID ClientConfig 启用。
    pub fn use_local_gateway(&mut self, gateway: &LocalGateway) {
        self.usage.get_mut().expect("usage").local = Some(gateway.client());
    }

    fn measured(&self) -> Result<Reading, UsageStamp> {
        let mut session = self.usage.lock().map_err(|_| UsageStamp::default())?;
        session
            .refresh(&self.spaces, &self.budgets, self.runtime.as_ref())
            .map_err(|e| {
                if e == Error::Stale || e == Error::Unavailable && session.last.is_some() {
                    session
                        .last
                        .as_ref()
                        .map(|p| p.0.stamp(UsageStatus::Stale))
                        .unwrap_or(UsageStamp {
                            status: UsageStatus::Stale,
                            ..Default::default()
                        })
                } else {
                    UsageStamp::default()
                }
            })
    }

    pub(super) fn measured_tokens(
        &self,
        visible: Option<&BTreeSet<String>>,
    ) -> (UsageStamp, BTreeMap<String, u64>) {
        if visible.is_some_and(BTreeSet::is_empty) {
            return Default::default();
        }
        match self.measured() {
            Ok(Reading {
                stamp, mut view, ..
            }) => {
                if let Some(ids) = visible {
                    view.space_tokens.retain(|s, _| ids.contains(s));
                }
                if view.space_tokens.is_empty() {
                    return Default::default();
                }
                (stamp, view.space_tokens)
            }
            Err(mut stamp) => {
                // 失联时不能根据旧投影推断当前成员可见范围。
                if visible.is_some() {
                    stamp = UsageStamp {
                        status: stamp.status,
                        ..Default::default()
                    };
                }
                (stamp, BTreeMap::new())
            }
        }
    }

    pub(super) fn budget_status(&self, space: &str) -> Result<BudgetStatus, FactoryResponse> {
        let dept = self
            .spaces
            .department_of(space)
            .map_err(|message| FactoryResponse::Err {
                code: abi::ESRCH,
                message,
            })?;
        let Reading {
            stamp,
            view,
            live,
            pending,
        } = self.measured().map_err(|stamp| unavailable(stamp.status))?;
        let members = budget::department_members(&self.spaces, &self.budgets, &dept);
        if members.iter().any(|s| !view.space_tokens.contains_key(s)) {
            return Err(unavailable(UsageStatus::Unavailable));
        }
        let mut status =
            budget::status_with_pending(&self.budgets, &self.spaces, &view, &live, &dept, &pending);
        status.usage = stamp;
        Ok(status)
    }
}

fn pending(_: Error) -> FactoryResponse {
    unavailable(UsageStatus::Unavailable)
}

impl Session {
    fn update(&mut self, f: impl FnOnce(&mut Checkpoint) -> Checked<()>) -> Checked<()> {
        self.recover()?;
        let (mut cp, start) = self.last.clone().ok_or(Error::Unavailable)?;
        f(&mut cp)?;
        self.save(cp, start)
    }
}

impl<R: RuntimeClient + 'static, E: ToolExecutor + 'static> FactoryService<R, E> {
    fn meter(&mut self) -> Result<&mut Session, FactoryResponse> {
        self.usage
            .get_mut()
            .map_err(|_| pending(Error::Unavailable))
    }

    /// `DispatchOnce` 和旧 ABI 分开：旧 DispatchTask 允许连续相同任务，不能按 prompt 去重。
    pub(super) fn dispatch_once(
        &mut self,
        request: FactoryRequest,
        actor: &str,
        actor_role: ActorRole,
    ) -> FactoryResponse {
        let FactoryRequest::DispatchOnce {
            ref request_id,
            ref space_id,
            role,
            ref workspace,
            ref prompt,
            extra_quota,
            ref line,
        } = request
        else {
            unreachable!()
        };
        if !is_safe_id(request_id, 96) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: "非法预算请求标识".into(),
            };
        }
        let org = match self.memberships.organization_of(&self.spaces, space_id) {
            Ok(org) => org,
            Err(message) => {
                return FactoryResponse::Err {
                    code: abi::EPERM,
                    message,
                }
            }
        };
        let dept = match self.spaces.department_of(space_id) {
            Ok(d) => d,
            Err(message) => {
                return FactoryResponse::Err {
                    code: abi::ESRCH,
                    message,
                }
            }
        };
        if self.budgets.pool(&dept).is_none() {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message: "DispatchOnce 需要部门预算池".into(),
            };
        }
        let key = format!("once:{request_id}");
        let fingerprint = sha256_hex(
            &serde_json::to_vec(&(actor, actor_role, &org, &dept, &request))
                .expect("typed request"),
        );
        // begin_as 已按本次身份重载目录并执行 WorkflowCreate 和对象授权。只读回执不重做副作用。
        let old = match self.meter().and_then(|m| {
            m.recover().map_err(pending)?;
            Ok(m.last
                .as_ref()
                .and_then(|(cp, _)| cp.reservations.get(&key).cloned()))
        }) {
            Ok(v) => v,
            Err(e) => return e,
        };
        if let Some(old) = old {
            if old.fingerprint != fingerprint {
                return FactoryResponse::Err {
                    code: abi::EPERM,
                    message: "预算请求标识冲突".into(),
                };
            }
            if let Err(e) = self.budget_status(space_id) {
                return e;
            }
            return match (old.aid, old.tools) {
                (Some(aid), Some(resolved_tools))
                    if self.budgets.grant_committed(aid, &fingerprint) =>
                {
                    FactoryResponse::Dispatched {
                        aid,
                        effective_quota: old.quota,
                        resolved_tools,
                    }
                }
                _ => pending(Error::Unavailable),
            };
        }
        match self.prepare_dispatch(
            space_id,
            role,
            workspace,
            extra_quota,
            line.clone(),
            actor,
            None,
        ) {
            Ok(task) => self.spawn_with_key(task, prompt, Some((key, fingerprint))),
            Err(err) => err,
        }
    }

    pub(super) fn reserve_spawn(
        &mut self,
        space: &str,
        quota: Quota,
        identity: Option<(String, String)>,
    ) -> Result<Option<String>, FactoryResponse> {
        let dept = self
            .spaces
            .department_of(space)
            .map_err(|message| FactoryResponse::Err {
                code: abi::ESRCH,
                message,
            })?;
        if self.budgets.pool(&dept).is_none() {
            return Ok(None);
        }
        self.check_budget(space, quota.tokens)?;
        let (key, fingerprint) = match identity {
            Some(pair) => pair,
            None => (
                auth::generate_token().map_err(|_| pending(Error::Unavailable))?,
                String::new(),
            ),
        };
        let m = self.meter()?;
        m.update(|cp| {
            require(!cp.reservations.contains_key(&key))?;
            cp.reservations.insert(
                key.clone(),
                Reservation {
                    space: space.to_owned(),
                    quota,
                    fingerprint,
                    after_seq: cp.cursor.1,
                    aid: None,
                    tools: None,
                },
            );
            Ok(())
        })
        .map_err(pending)?;
        if let Err(err) = m.valid_time() {
            self.cancel_spawn(Some(&key))?;
            return Err(pending(err));
        }
        Ok(Some(key))
    }

    // Membership and credential revalidation after reservation may itself
    // cross the metering validity window. Do not start against an expired view.
    pub(super) fn inspection_meter_fresh(&mut self) -> bool {
        self.meter().is_ok_and(|m| m.valid_time().is_ok())
    }

    pub(super) fn cancel_spawn(&mut self, key: Option<&str>) -> Result<(), FactoryResponse> {
        let Some(key) = key else { return Ok(()) };
        self.meter()?
            .update(|cp| {
                let old = cp.reservations.remove(key).ok_or(Error::Invalid)?;
                require(old.aid.is_none())
            })
            .map_err(pending)
    }

    pub(super) fn bind_spawn(
        &mut self,
        key: Option<&str>,
        aid: Aid,
        tools: Option<Vec<String>>,
    ) -> Result<(), FactoryResponse> {
        let Some(key) = key else { return Ok(()) };
        self.meter()?
            .update(|cp| {
                require(aid != 0 && !cp.accounts.contains_key(&aid))?;
                let r = cp.reservations.get_mut(key).ok_or(Error::Invalid)?;
                require(r.aid.is_none() || r.aid == Some(aid))?;
                r.aid = Some(aid);
                r.tools = tools;
                Ok(())
            })
            .map_err(pending)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn f02_continuity_checks_business_values_not_only_cursor() {
        let c = ClientConfig {
            socket: PathBuf::from("/run/usage"),
            gateway_uid: 0,
            reader_uid: 9,
            scope: "r".into(),
            generation: 1,
            period: "p".into(),
            epoch: 1,
            spaces: ["s".into()].into(),
            timeout_ms: 1,
            ttl_ms: 50,
            max_frame: 4096,
        };
        let sample = |seq: u64, used: u64, instance: u64, ts: u64| Sample {
            body: serde_json::json!({"scope":"r","epoch":1,"seq":seq,"sampled_ms":ts,
                "space_tokens":{"s":used},"used_by_aid":{"8":used}})
            .to_string(),
            accounts: [(
                8,
                AccountProof {
                    space: "s".into(),
                    limit: 50,
                    used,
                    pending: 0,
                    instance,
                    settled_seq: None,
                },
            )]
            .into(),
            expires_ms: 500,
        };
        let base = Checkpoint::candidate(c.clone(), sample(5, 20, 1, 99), None, 100).unwrap();
        let check = |s| Checkpoint::candidate(c.clone(), s, Some(&base), 101);
        assert!(check(sample(5, 20, 1, 100)).is_ok());
        assert!(check(sample(5, 21, 1, 100)).is_err());
        assert!(check(sample(6, 19, 1, 100)).is_err());
        assert!(check(sample(6, 20, 6, 100)).is_err());
        assert!(check(sample(6, 20, 1, 102)).is_err());
        assert!(check(sample(6, 20, 1, 1)).is_err());
        assert!(Checkpoint::candidate(c.clone(), sample(5, 20, 1, 99), Some(&base), 99).is_err());
        let mut adjusted = c.clone();
        adjusted.timeout_ms += 1;
        adjusted.ttl_ms += 1;
        adjusted.max_frame += 1;
        assert!(Checkpoint::candidate(adjusted, sample(6, 20, 1, 100), Some(&base), 101).is_ok());
        let mut other = c.clone();
        other.generation += 1;
        assert!(Checkpoint::candidate(other, sample(6, 20, 1, 100), Some(&base), 101).is_err());
        let mut changed = sample(5, 20, 1, 100);
        changed.accounts.get_mut(&8).unwrap().pending = 1;
        assert!(check(changed).is_err());
        let mut gone = sample(6, 20, 1, 100);
        gone.accounts.clear();
        assert!(check(gone).is_err());
    }
}
