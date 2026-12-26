//! Projection evidence travels in the private ledger snapshot, never in the ABI.
//! The separate receipt commits its exact bytes *after* compaction and sync.
//! A dirty receipt, nonempty WAL or missing snapshot never bootstraps a new epoch.
use super::*;
use crate::ledger::{self, JournalOp};
use std::io::Write;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct State {
    gateway_uid: u32,
    reader_uid: u32,
    generation: u64,
    scope: String,
    spaces: BTreeSet<String>,
    epoch: u64,
    period: String,
    registrar_uid: u32,
    seq: u64,
    committed_ms: u64,
    proofs: BTreeMap<Aid, AccountProof>,
    // Private to the writer. Older proofs cannot authorize a delayed exit.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    exit_nonces: BTreeMap<Aid, [u8; 16]>,
    in_flight: BTreeMap<Aid, u64>,
    closing: BTreeSet<Aid>,
    // This state is bound to the writer, epoch and period. Tickets additionally
    // pin the registration sequence; the high-water mark retires resolved IDs.
    #[serde(default)]
    tickets: BTreeMap<u64, (Aid, u64)>,
    /// Permanent resolution audit: exact confirmed request and its posting sequence.
    #[serde(default)]
    resolved: BTreeMap<u64, (Resolution, u64)>,
    #[serde(skip)]
    writer: Option<Writer>,
}
struct Writer {
    path: PathBuf,
    digest: String,
    _lock: fs::File,
}

fn sync_dir(path: &Path) -> Result<()> {
    fs::File::open(path.parent().ok_or(Error::Invalid)?)?.sync_all()?;
    Ok(())
}
fn receipt(path: &Path, data: &str) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path.with_extension("usage"))?;
    file.write_all(data.as_bytes())?;
    file.sync_all()?;
    sync_dir(path)
}
fn digest(path: &Path) -> Result<String> {
    let wal = ledger::journal_path(path);
    require(!wal.try_exists()? || fs::metadata(wal)?.len() == 0)?;
    Ok(abi::sha256::sha256_hex(&fs::read(path)?))
}
fn verify(w: &Writer) -> Result<()> {
    protected(&w.path, unsafe { libc::geteuid() })?;
    require(fs::metadata(w.path.parent().ok_or(Error::Invalid)?)?.mode() & 0o077 == 0)?;
    require(
        !w.digest.is_empty()
            && fs::read_to_string(w.path.with_extension("usage"))? == w.digest
            && digest(&w.path)? == w.digest,
    )
}

/// `initialize` is an explicit operator action, not a startup fallback.
pub(super) fn open(path: &Path, grant: &ServerConfig, initialize: bool) -> Result<Ledger> {
    let c = &grant.client;
    grant.check()?;
    protected(path, c.gateway_uid)?;
    require(fs::metadata(path.parent().ok_or(Error::Invalid)?)?.mode() & 0o077 == 0)?;
    require(path.extension().is_some_and(|x| x == "json"))?;
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path.with_extension("usage-lock"))?;
    use std::os::fd::AsRawFd;
    require(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0)?;
    if initialize {
        for p in [
            path.to_owned(),
            ledger::journal_path(path),
            path.with_extension("usage"),
            path.with_extension("json.tmp"),
        ] {
            require(!p.try_exists()?)?;
        }
        let mut l = Ledger::default();
        l.usage = Some(State {
            gateway_uid: c.gateway_uid,
            reader_uid: c.reader_uid,
            generation: c.generation,
            scope: c.scope.clone(),
            spaces: c.spaces.clone(),
            epoch: c.epoch,
            period: c.period.clone(),
            registrar_uid: grant.registrar_uid,
            seq: 0,
            committed_ms: now()?,
            proofs: BTreeMap::new(),
            exit_nonces: BTreeMap::new(),
            in_flight: BTreeMap::new(),
            closing: BTreeSet::new(),
            tickets: BTreeMap::new(),
            resolved: BTreeMap::new(),
            writer: None,
        });
        receipt(path, "dirty")?;
        ledger::store(path, &l)?;
        sync_dir(path)?;
        receipt(path, &digest(path)?)?;
    }
    let writer = Writer {
        path: path.to_owned(),
        digest: digest(path)?,
        _lock: lock,
    };
    verify(&writer)?;
    let mut l = ledger::load(path);
    verify(&writer)?;
    let state = l.usage.as_mut().ok_or(Error::Invalid)?;
    require(state.bound_to(grant) && state.committed_ms <= now()? && state.in_flight.is_empty())?;
    state.writer = Some(writer);
    Ok(l)
}

impl State {
    // Bind terminal evidence and the cumulative baseline to one authorized
    // projection. A different grant requires explicit reconciliation, not a
    // relabel of the last snapshot. Transport deadlines may be retuned.
    fn bound_to(&self, grant: &ServerConfig) -> bool {
        let c = &grant.client;
        self.gateway_uid == c.gateway_uid
            && self.reader_uid == c.reader_uid
            && self.generation == c.generation
            && self.scope == c.scope
            && self.spaces == c.spaces
            && self.epoch == c.epoch
            && self.period == c.period
            && self.registrar_uid == grant.registrar_uid
    }
    pub(super) fn local_owners(&self) -> BTreeMap<Aid, String> {
        self.proofs
            .iter()
            .map(|(&aid, p)| (aid, p.space.clone()))
            .collect()
    }
    pub(super) fn already_resolved(&self, grant: &ServerConfig, r: &Resolution) -> Result<bool> {
        let p = self.proofs.get(&r.aid).ok_or(Error::Invalid)?;
        require(
            r.epoch == self.epoch
                && r.period == self.period
                && p.instance == r.instance
                && grant.owners.get(&r.aid) == Some(&p.space),
        )?;
        if let Some((previous, seq)) = self.resolved.get(&r.ticket) {
            require(previous == r && *seq <= self.seq)?;
            return Ok(true);
        }
        require(self.can_resolve(r.ticket, r.aid))?;
        Ok(false)
    }
    pub(crate) fn can_resolve(&self, id: u64, aid: Aid) -> bool {
        self.ready()
            && self.proofs.get(&aid).is_some_and(|p| {
                p.settled_seq.is_none() && self.tickets.get(&id) == Some(&(aid, p.instance))
            })
    }
    pub(crate) fn confirmed_exit(&self, aid: Aid) -> bool {
        self.proofs
            .get(&aid)
            .is_some_and(|p| p.settled_seq.is_some())
            && self.writer.as_ref().is_some_and(|w| verify(w).is_ok())
    }
    pub(crate) fn closing(&self, aid: Aid) -> bool {
        self.closing.contains(&aid)
    }
    pub(crate) fn busy(&self, aid: Aid) -> bool {
        self.in_flight.contains_key(&aid)
    }
    pub(crate) fn enabled(&self) -> bool {
        self.writer.is_some()
    }
    pub(crate) fn ready(&self) -> bool {
        self.writer.as_ref().is_some_and(|w| !w.digest.is_empty())
    }
    pub(crate) fn invalidate(&mut self) {
        if let Some(w) = &mut self.writer {
            w.digest.clear();
            let _ = receipt(&w.path, "dirty");
        }
    }
}

impl State {
    fn exit_receipt(&self, aid: Aid) -> Option<abi::ExitReceipt> {
        Some(abi::ExitReceipt {
            aid,
            gateway_uid: self.gateway_uid,
            generation: self.generation,
            epoch: self.epoch,
            period: self.period.clone(),
            instance: self.proofs.get(&aid)?.instance,
            nonce: *self.exit_nonces.get(&aid)?,
        })
    }
}

/// Called under the same ledger lock as registration and settlement, after
/// checking both registrar UID and managed PID on the ordinary socket.
pub(crate) fn lifecycle(l: &mut Ledger, msg: abi::GatewayLifecycle) -> abi::GatewayResponse {
    use abi::{GatewayLifecycle as Request, GatewayResponse as Response};
    let reject = || Response::Err {
        code: abi::EAGAIN,
        message: "unconfirmed registration or exit".into(),
    };
    let Some(s) = l.usage.as_mut().filter(|s| s.ready()) else {
        return reject();
    };
    match msg {
        Request::Register {
            aid,
            parent,
            declared,
            labels,
            exit_receipt,
        } => {
            // Reopening a previous AID (including after adoption) never issues
            // its receipt to a new process or poisons a committed projection.
            if !exit_receipt
                || aid == 0
                || s.proofs.contains_key(&aid)
                || l.accounts.contains_key(&aid)
            {
                return reject();
            }
            let mut nonce = [0; 16];
            if fs::File::open("/dev/urandom")
                .and_then(|mut f| f.read_exact(&mut nonce))
                .is_err()
            {
                return reject();
            }
            s.exit_nonces.insert(aid, nonce);
            eprintln!(
                "{}",
                l.register_with_labels(aid, parent, declared, labels.clone())
            );
            if !persist(
                l,
                &JournalOp::Register {
                    aid,
                    parent,
                    declared,
                    labels,
                },
            ) {
                return reject();
            }
            l.usage
                .as_ref()
                .and_then(|s| s.exit_receipt(aid))
                .map_or_else(reject, Response::Registered)
        }
        Request::VerifyRegistration(receipt) => {
            let aid = receipt.aid;
            if s.exit_receipt(aid).as_ref() == Some(&receipt)
                && l.accounts.contains_key(&aid)
                && !s.closing(aid)
                && s.proofs[&aid].settled_seq.is_none()
                && s.writer.as_ref().is_some_and(|w| verify(w).is_ok())
            {
                Response::Ok
            } else {
                reject()
            }
        }
        Request::AgentExitedBound(receipt) => {
            let aid = receipt.aid;
            if s.exit_receipt(aid).as_ref() != Some(&receipt) {
                eprintln!("gateway: rejected mismatched exit aid={aid}");
                return reject();
            }
            if s.closing(aid) || !l.accounts.contains_key(&aid) {
                // A lost acknowledgement must not advance even a pending close.
                return if (s.closing(aid) || s.proofs[&aid].settled_seq.is_some())
                    && s.writer.as_ref().is_some_and(|w| verify(w).is_ok())
                {
                    Response::Ok
                } else {
                    reject()
                };
            }
            eprintln!("{}", l.unregister(aid));
            if persist(l, &JournalOp::Unregister { aid }) {
                Response::Ok
            } else {
                reject()
            }
        }
    }
}

fn pending(l: &Ledger, aid: Aid) -> bool {
    l.usage.as_ref().is_some_and(|s| s.busy(aid)) || l.reconciliations.iter().any(|r| r.aid == aid)
}
pub(crate) fn defer_close(l: &Ledger, aid: Aid) -> bool {
    l.usage.as_ref().is_some_and(State::enabled) && pending(l, aid)
}

enum Change<'a> {
    Op(&'a JournalOp),
    Hold(Aid),
    Release(Aid),
}
impl Change<'_> {
    fn aid(&self) -> Aid {
        match self {
            Self::Hold(a)
            | Self::Release(a)
            | Self::Op(
                JournalOp::Register { aid: a, .. }
                | JournalOp::Unregister { aid: a }
                | JournalOp::Debit { aid: a, .. }
                | JournalOp::EmbeddingUnknown { aid: a, .. }
                | JournalOp::ReconcileResolved { aid: a, .. },
            ) => *a,
        }
    }
}

fn advance(l: &mut Ledger, change: &Change<'_>) -> Result<()> {
    let aid = change.aid();
    require(aid != 0)?;
    let state = l.usage.as_mut().ok_or(Error::Invalid)?;
    let seq = state.seq.checked_add(1).ok_or(Error::Invalid)?;
    state.seq = seq;
    let ms = now()?;
    require(ms >= state.committed_ms)?;
    state.committed_ms = ms;
    if let Change::Op(JournalOp::Register {
        declared, labels, ..
    }) = change
    {
        // The current ABI carries no adoption/instance token. A second register
        // cannot establish continuity, even if all self-reported fields match.
        require(!state.proofs.contains_key(&aid))?;
        state.proofs.insert(
            aid,
            AccountProof {
                space: labels.get("rongos.space").cloned().unwrap_or_default(),
                instance: seq,
                limit: *declared,
                used: 0,
                pending: 0,
                settled_seq: None,
            },
        );
    }
    let p = state.proofs.get_mut(&aid).ok_or(Error::Invalid)?;
    require(p.settled_seq.is_none())?;
    match change {
        Change::Op(JournalOp::EmbeddingUnknown { id, .. }) => {
            require(state.tickets.insert(*id, (aid, p.instance)).is_none())?;
        }
        Change::Op(JournalOp::ReconcileResolved { id, tokens, .. }) => {
            require(state.tickets.remove(id) == Some((aid, p.instance)))?;
            let posted = Resolution {
                period: state.period.clone(),
                epoch: state.epoch,
                aid,
                instance: p.instance,
                ticket: *id,
                actual_tokens: *tokens,
            };
            require(state.resolved.insert(*id, (posted, seq)).is_none())?;
        }
        _ => {}
    }
    match change {
        Change::Hold(_) => {
            let n = state.in_flight.entry(aid).or_default();
            *n = n.checked_add(1).ok_or(Error::Invalid)?;
        }
        Change::Op(JournalOp::Unregister { .. }) => {
            state.closing.insert(aid);
        }
        Change::Op(JournalOp::Register { .. } | JournalOp::ReconcileResolved { .. }) => {}
        _ => {
            let n = state.in_flight.get_mut(&aid).ok_or(Error::Invalid)?;
            *n = n.checked_sub(1).ok_or(Error::Invalid)?;
            if *n == 0 {
                state.in_flight.remove(&aid);
            }
        }
    }
    if let Change::Op(
        JournalOp::Debit { tokens, .. } | JournalOp::ReconcileResolved { tokens, .. },
    ) = change
    {
        p.used = p.used.checked_add(*tokens).ok_or(Error::Invalid)?;
    }
    p.pending = l
        .reserved
        .get(&aid)
        .copied()
        .unwrap_or(0)
        .try_into()
        .map_err(|_| Error::Invalid)?;
    if state.closing.contains(&aid)
        && !state.in_flight.contains_key(&aid)
        && !l.reconciliations.iter().any(|r| r.aid == aid)
    {
        require(p.pending == 0)?;
        p.settled_seq = Some(seq);
        state.closing.remove(&aid);
        l.accounts.remove(&aid);
    }
    Ok(())
}

fn commit(l: &mut Ledger, change: Change<'_>) -> Result<()> {
    let w = l
        .usage
        .as_ref()
        .and_then(|s| s.writer.as_ref())
        .ok_or(Error::Unavailable)?;
    verify(w)?;
    let path = w.path.clone();
    receipt(&path, "dirty")?;
    if let Change::Op(op) = change {
        ledger::append_journal(&path, op)?;
    }
    advance(l, &change)?;
    ledger::store(&path, l)?;
    let wal = ledger::journal_path(&path);
    if wal.try_exists()? {
        fs::OpenOptions::new().write(true).open(wal)?.sync_all()?;
    }
    sync_dir(&path)?;
    let hash = digest(&path)?;
    receipt(&path, &hash)?;
    l.usage.as_mut().unwrap().writer.as_mut().unwrap().digest = hash;
    Ok(())
}
fn record(l: &mut Ledger, change: Change<'_>) -> bool {
    if !l.usage.as_ref().is_some_and(State::enabled) {
        return true;
    }
    if commit(l, change).is_err() {
        l.usage.as_mut().unwrap().invalidate();
        eprintln!("gateway: usage publication stopped; reconciliation required");
        return false;
    }
    true
}
pub(crate) fn persist(l: &mut Ledger, op: &JournalOp) -> bool {
    record(l, Change::Op(op))
}
pub(crate) fn hold(l: &mut Ledger, aid: Aid) -> bool {
    record(l, Change::Hold(aid))
}
pub(crate) fn release(l: &mut Ledger, aid: Aid) {
    record(l, Change::Release(aid));
}

pub(super) fn project(l: &Ledger, grant: &ServerConfig) -> Result<(Sample, u64)> {
    let state = l.usage.as_ref().ok_or(Error::Unavailable)?;
    let w = state.writer.as_ref().ok_or(Error::Unavailable)?;
    verify(w)?;
    require(
        state.tickets.len() == l.reconciliations.len()
            && l.reconciliations
                .iter()
                .all(|r| r.reason != ledger::OVERFLOW && state.can_resolve(r.id, r.aid)),
    )?;
    let c = &grant.client;
    require(state.bound_to(grant) && state.proofs.len() == grant.owners.len())?;
    let mut accounts = BTreeMap::new();
    let mut used_by_aid = BTreeMap::new();
    let mut totals = BTreeMap::<String, u64>::new();
    let mut active = 0;
    for (&aid, p) in &state.proofs {
        require(grant.owners.get(&aid) == Some(&p.space))?;
        if p.used != 0 {
            let total = totals.entry(p.space.clone()).or_default();
            *total = total.checked_add(p.used).ok_or(Error::Invalid)?;
        }
        if p.settled_seq.is_none() {
            active += 1;
            let a = l.accounts.get(&aid).ok_or(Error::Invalid)?;
            require(
                a.used_tokens == p.used
                    && a.labels.get("rongos.space") == Some(&p.space)
                    && u64::try_from(*l.reserved.get(&aid).unwrap_or(&0)).ok() == Some(p.pending),
            )?;
        }
        if c.spaces.contains(&p.space) {
            accounts.insert(aid, p.clone());
            if p.settled_seq.is_none() {
                used_by_aid.insert(aid, p.used);
            }
        }
    }
    require(
        active == l.accounts.len()
            && totals.iter().all(|(k, v)| l.space_tokens.get(k) == Some(v))
            && l.space_tokens
                .iter()
                .all(|(k, v)| totals.get(k).copied().unwrap_or(0) == *v),
    )?;
    let space_tokens = c
        .spaces
        .iter()
        .map(|s| (s.clone(), totals.get(s).copied().unwrap_or(0)))
        .collect();
    let sampled_ms = now()?;
    require(sampled_ms >= state.committed_ms && sampled_ms < grant.expires_ms)?;
    let body = serde_json::to_string(&Body {
        scope: c.scope.clone(),
        epoch: c.epoch,
        seq: state.seq,
        sampled_ms,
        space_tokens,
        used_by_aid,
    })?;
    Ok((
        Sample {
            body,
            accounts,
            expires_ms: grant.expires_ms,
        },
        sampled_ms,
    ))
}
