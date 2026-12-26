//! Read-only v1 metering. Each fetch is an authenticated, uncached snapshot.
//! Cross-fetch cursor, reservation and account reconciliation belong to the consumer.
mod local;
pub(crate) mod meter;
mod transport;

use crate::ledger::Ledger;
use abi::Aid;
pub use local::LocalGateway;
pub(crate) use meter::State;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Expired grant/sample or untrustworthy time.
    Stale,
    /// Offline, refused, truncated, timed out or not durably committed.
    Unavailable,
    /// Bad configuration, credential, binding, schema or counters.
    Invalid,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "usage {:?}", self)
    }
}
impl std::error::Error for Error {}
impl From<std::io::Error> for Error {
    fn from(_: std::io::Error) -> Self {
        Self::Unavailable
    }
}
impl From<serde_json::Error> for Error {
    fn from(_: serde_json::Error) -> Self {
        Self::Invalid
    }
}
fn require(valid: bool) -> Result<()> {
    valid.then_some(()).ok_or(Error::Invalid)
}
fn now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Stale)?
        .as_millis()
        .try_into()
        .map_err(|_| Error::Stale)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    pub socket: PathBuf,
    pub gateway_uid: u32,
    pub reader_uid: u32,
    pub scope: String,
    pub generation: u64,
    pub period: String,
    pub epoch: u64,
    pub spaces: BTreeSet<String>,
    pub timeout_ms: u64,
    pub ttl_ms: u64,
    pub max_frame: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AccountProof {
    pub space: String,
    /// First trusted registration sequence. Reuse in an epoch is forbidden.
    pub instance: u64,
    pub limit: u64,
    pub used: u64,
    pub pending: u64,
    /// A trusted unregister after quiescence, covered by this snapshot.
    pub settled_seq: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Sample {
    /// Exact six-field JSON for factory_core::usage_cursor::decode.
    pub body: String,
    #[serde(deserialize_with = "unique")]
    pub accounts: BTreeMap<Aid, AccountProof>,
    pub expires_ms: u64,
}

// Decode keys before checking uniqueness, including escaped and noncanonical AIDs.
fn unique<'de, D, K, V>(d: D) -> std::result::Result<BTreeMap<K, V>, D::Error>
where
    D: serde::Deserializer<'de>,
    K: Ord + std::str::FromStr + ToString,
    V: Deserialize<'de>,
{
    use serde::de::{Error as _, MapAccess, Visitor};
    struct Map<K, V>(std::marker::PhantomData<(K, V)>);
    impl<'de, K: Ord + std::str::FromStr + ToString, V: Deserialize<'de>> Visitor<'de> for Map<K, V> {
        type Value = BTreeMap<K, V>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("unique keys")
        }
        fn visit_map<M: MapAccess<'de>>(
            self,
            mut map: M,
        ) -> std::result::Result<Self::Value, M::Error> {
            let mut out = BTreeMap::new();
            while let Some((key, value)) = map.next_entry::<String, V>()? {
                let k = key.parse::<K>().map_err(|_| M::Error::custom("bad key"))?;
                if k.to_string() != key || out.insert(k, value).is_some() {
                    return Err(M::Error::custom("bad key"));
                }
            }
            Ok(out)
        }
    }
    d.deserialize_map(Map(std::marker::PhantomData))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    scope: String,
    epoch: u64,
    seq: u64,
    sampled_ms: u64,
    #[serde(deserialize_with = "unique")]
    space_tokens: BTreeMap<String, u64>,
    #[serde(deserialize_with = "unique")]
    used_by_aid: BTreeMap<Aid, u64>,
}

impl ClientConfig {
    pub fn validate(&self) -> Result<()> {
        require(
            self.socket.is_absolute()
                && self.socket.file_name().is_some()
                && !self.scope.trim().is_empty()
                && !self.period.trim().is_empty()
                && self.generation != 0
                && self.epoch != 0
                && !self.spaces.is_empty()
                && self.spaces.iter().all(|s| !s.trim().is_empty())
                && self.timeout_ms > 0
                && self.timeout_ms < self.ttl_ms
                && self.max_frame > 0
                && self.max_frame as usize <= abi::MAX_FRAME_BYTES
                && Instant::now()
                    .checked_add(Duration::from_millis(self.ttl_ms))
                    .is_some(),
        )
    }
    /// Require independent service identities at managed configuration boundaries.
    pub fn validate_managed(&self) -> Result<()> {
        self.validate()?;
        require(self.reader_uid != 0 && self.reader_uid != self.gateway_uid)
    }
    pub fn fetch(&self) -> Result<Sample> {
        self.validate()?;
        require(unsafe { libc::geteuid() } == self.reader_uid)?;
        let start = now()?;
        let deadline = Instant::now()
            .checked_add(Duration::from_millis(self.timeout_ms))
            .ok_or(Error::Invalid)?;
        let sample = transport::exchange(self, deadline)?;
        require(sample.body.trim_start().starts_with('{'))?;
        let body: Body = serde_json::from_str(&sample.body)?;
        require(
            self.scope == body.scope
                && self.epoch == body.epoch
                && self.spaces.iter().eq(body.space_tokens.keys()),
        )?;
        let mut totals: BTreeMap<_, u64> = self.spaces.iter().map(|s| (s.clone(), 0)).collect();
        let mut active = BTreeMap::new();
        let mut instances = BTreeSet::new();
        for (&aid, p) in &sample.accounts {
            require(
                aid != 0
                    && p.instance > 0
                    && p.instance <= body.seq
                    && instances.insert(p.instance),
            )?;
            let total = totals.get_mut(&p.space).ok_or(Error::Invalid)?;
            *total = total.checked_add(p.used).ok_or(Error::Invalid)?;
            if let Some(seq) = p.settled_seq {
                require(seq > p.instance && seq <= body.seq && p.pending == 0)?;
            } else {
                active.insert(aid, p.used);
            }
        }
        require(totals == body.space_tokens && active == body.used_by_aid)?;
        let end = now()?;
        if end < start
            || end >= sample.expires_ms
            || body.sampled_ms < start
            || !end
                .checked_sub(body.sampled_ms)
                .is_some_and(|age| age <= self.ttl_ms)
        {
            return Err(Error::Stale);
        }
        if Instant::now() >= deadline {
            return Err(Error::Unavailable);
        }
        Ok(sample)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub client: ClientConfig,
    pub registrar_uid: u32,
    pub expires_ms: u64,
    /// Authoritative inventory, including out-of-scope and retired instances.
    #[serde(deserialize_with = "unique")]
    pub owners: BTreeMap<Aid, String>,
}

// Only root or the configured writer may control any path component. A sticky
// root-owned temp ancestor is safe above (never instead of) a private directory.
fn protected(path: &Path, uid: u32) -> Result<()> {
    let dir = path.parent().ok_or(Error::Invalid)?;
    require(dir.is_absolute() && dir.canonicalize()?.as_os_str() == dir.as_os_str())?;
    for ancestor in dir.ancestors() {
        let meta = fs::symlink_metadata(ancestor)?;
        require(
            meta.is_dir()
                && (meta.uid() == 0 || meta.uid() == uid)
                && (meta.mode() & 0o022 == 0
                    || (ancestor != dir && meta.uid() == 0 && meta.mode() & 0o1000 != 0)),
        )?;
    }
    Ok(())
}

impl ServerConfig {
    fn read(path: &Path) -> Result<Self> {
        let uid = unsafe { libc::geteuid() };
        protected(path, uid)?;
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let meta = file.metadata()?;
        require(
            meta.is_file() && (meta.uid() == 0 || meta.uid() == uid) && meta.mode() & 0o077 == 0,
        )?;
        let mut raw = Vec::new();
        file.take(abi::MAX_FRAME_BYTES as u64 + 1)
            .read_to_end(&mut raw)?;
        require(
            raw.len() <= abi::MAX_FRAME_BYTES
                && raw.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{'),
        )?;
        let grant: Self = serde_json::from_slice(&raw)?;
        grant.client.validate_managed()?;
        require(grant.client.gateway_uid == uid && grant.registrar_uid != grant.client.reader_uid)?;
        grant.check()?;
        Ok(grant)
    }
    fn check(&self) -> Result<()> {
        self.client.validate()?;
        require(
            self.owners
                .iter()
                .all(|(&aid, sp)| aid != 0 && !sp.trim().is_empty()),
        )?;
        if now()? >= self.expires_ms {
            return Err(Error::Stale);
        }
        Ok(())
    }
}

#[derive(Clone)]
enum Authority {
    Managed(PathBuf),
    Isolated(Arc<Mutex<ServerConfig>>),
}
impl Authority {
    fn current(&self) -> Result<ServerConfig> {
        match self {
            Self::Managed(path) => ServerConfig::read(path),
            Self::Isolated(grant) => {
                let grant = grant.lock().map_err(|_| Error::Unavailable)?.clone();
                grant.check()?;
                Ok(grant)
            }
        }
    }
}

fn config_path() -> Option<PathBuf> {
    std::env::var_os("RONGOS_USAGE_CONFIG").map(PathBuf::from)
}

/// Provision an empty epoch once, only on an operator-confirmed empty ledger.
/// A legacy snapshot or WAL is not proof of an empty authorized projection.
pub fn initialize(path: &Path) -> Result<()> {
    let config = ServerConfig::read(&config_path().ok_or(Error::Invalid)?)?;
    meter::open(path, &config, true)?;
    Ok(())
}

pub(crate) struct Managed {
    _server: transport::Server,
    registrar_uid: u32,
}
impl Managed {
    pub(crate) fn trusted_registrar(&self, s: &std::os::unix::net::UnixStream) -> bool {
        transport::peer_uid(s) == Ok(self.registrar_uid)
    }
}
pub(crate) fn start(path: &Path, general: &Path) -> Result<(Arc<Mutex<Ledger>>, Option<Managed>)> {
    let Some(config) = config_path() else {
        return Ok((Arc::new(Mutex::new(crate::ledger::load(path))), None));
    };
    let authority = Authority::Managed(config);
    let grant = authority.current()?;
    require(grant.client.socket != general && grant.client.socket != path)?;
    let ledger = Arc::new(Mutex::new(meter::open(path, &grant, false)?));
    let server = transport::Server::start(ledger.clone(), authority.clone())?;
    require(authority.current()? == grant)?;
    Ok((
        ledger,
        Some(Managed {
            _server: server,
            registrar_uid: grant.registrar_uid,
        }),
    ))
}

/// An operator-confirmed total for one exact registration in one ledger epoch.
/// Never accepted on the projection socket. Repeating the same resolution is
/// idempotent; attempts to change a committed receipt are rejected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resolution {
    pub period: String,
    pub epoch: u64,
    pub aid: Aid,
    pub instance: u64,
    pub ticket: u64,
    pub actual_tokens: u64,
}
pub fn resolve_offline(path: &Path, request: &Resolution) -> Result<()> {
    let config = ServerConfig::read(&config_path().ok_or(Error::Invalid)?)?;
    resolve_exclusive(path, &config, request)
}
fn resolve_exclusive(path: &Path, config: &ServerConfig, request: &Resolution) -> Result<()> {
    let ledger = meter::open(path, config, false)?;
    let state = ledger.usage.as_ref().ok_or(Error::Invalid)?;
    if state.already_resolved(config, request)? {
        return Ok(());
    }
    crate::ledger::resolve_embedding_reconciliation(
        &Arc::new(Mutex::new(ledger)),
        path,
        request.ticket,
        request.actual_tokens,
        1,
    )
    .map_err(|_| Error::Unavailable)
}
