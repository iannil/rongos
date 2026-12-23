//! Fixed, system-private discovery and high-water marks. No config/environment
//! switch can hide a previously enrolled namespace. Never initialize on read.
use super::Record;
use crate::scoped::{
    config::{private_directory, Config},
    store::Writer,
    wire::TaskRef,
};
use abi::sha256::sha256_hex;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, DirBuilder, File},
    io,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
};

const CATALOG: &str = "/var/lib/rongos/agentd-recovery";
type Id = (u64, u64);
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Seal {
    pub task: TaskRef,
    pub log: Id,
    pub pid: Option<u32>,
    pub digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed: Option<super::reconcile::Finding>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Root {
    pub cfg: Config,
    pub pin: PathBuf,
    pub path: PathBuf,
    pub ids: [Id; 3],
    pub tasks: BTreeMap<String, Seal>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Inventory {
    version: u8,
    identity: Id,
    pub roots: BTreeMap<String, Root>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopping: Option<bool>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub revoked: BTreeMap<String, u64>,
}

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
fn id(f: &File) -> io::Result<Id> {
    let m = f.metadata()?;
    Ok((m.dev(), m.ino()))
}
pub(super) fn private(path: &Path) -> io::Result<File> {
    private_directory(path).map_err(|_| invalid())
}
impl Root {
    pub fn check(&self) -> io::Result<()> {
        if self.ids
            != [
                id(&private(&self.cfg.state_dir)?)?,
                id(&private(&self.pin)?)?,
                id(&private(&self.path)?)?,
            ]
        {
            return Err(invalid());
        }
        Ok(())
    }
}
impl Inventory {
    fn bytes(&self) -> io::Result<Vec<u8>> {
        let digest = sha256_hex(&serde_json::to_vec(self)?);
        Ok(serde_json::to_vec(&(self, digest))?)
    }
    pub(super) fn verify(&self, w: &Writer) -> io::Result<()> {
        if self.identity != w.lock_id()? || self.bytes()? != w.read()? {
            return Err(invalid());
        }
        Ok(())
    }
    fn decode(bytes: &[u8], identity: Id) -> io::Result<Self> {
        let (value, _): (Self, String) = serde_json::from_slice(bytes)?;
        if value.version != 1
            || value.identity != identity
            || value.roots.is_empty()
            || value.bytes()? != bytes
        {
            return Err(invalid());
        }
        Ok(value)
    }
    fn open(first: bool) -> io::Result<(Writer, Self)> {
        let dir = private(Path::new(CATALOG))?;
        let writer = Writer::acquire(dir, 0, first)?;
        let identity = writer.lock_id()?;
        let inventory = if first {
            Self {
                version: 1,
                identity,
                roots: BTreeMap::new(),
                stopping: None,
                revoked: BTreeMap::new(),
            }
        } else {
            Self::decode(&writer.read()?, identity)?
        };
        Ok((writer, inventory))
    }
    pub(super) fn save(&self, w: &Writer) -> io::Result<()> {
        let bytes = self.bytes()?;
        w.begin_handoff()?;
        w.commit(&bytes)?;
        w.finish_handoff()?;
        if w.read()? != bytes {
            return Err(invalid());
        }
        Ok(())
    }
}

/// The private roots and their parents must already be durably provisioned.
/// Creation is restricted to a fresh, independently approved A4 manager.
#[derive(Clone)]
pub(in crate::scoped) struct Registration {
    name: String,
    identity: Id,
}
impl Registration {
    pub(in crate::scoped) fn enroll(cfg: &Config, pin: &Path, path: &Path) -> io::Result<Self> {
        let fixed = Path::new(CATALOG);
        let parent = fixed.parent().ok_or_else(invalid)?;
        let system = crate::scoped::config::trusted_directory(parent).map_err(|_| invalid())?;
        for p in [
            pin,
            path,
            &cfg.state_dir,
            &cfg.socket_dir,
            &cfg.template_dir,
        ] {
            if p.starts_with(fixed) || fixed.starts_with(p) {
                return Err(invalid());
            }
        }
        let first = match DirBuilder::new().mode(0o700).create(fixed) {
            Ok(()) => {
                system.sync_all()?;
                true
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => false,
            Err(e) => return Err(e),
        };
        let _admission = admit()?.ok_or_else(invalid)?;
        let (writer, mut inventory) = Inventory::open(first)?;
        if inventory.stopping.is_some() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let ids = [
            id(&private(&cfg.state_dir)?)?,
            id(&private(pin)?)?,
            id(&private(path)?)?,
        ];
        if inventory.roots.values().any(|root| {
            root.pin == pin || root.path == path || root.ids.iter().any(|x| ids.contains(x))
        }) {
            return Err(invalid());
        }
        let name = sha256_hex(&serde_json::to_vec(&(cfg, pin, path, ids))?);
        inventory.roots.insert(
            name.clone(),
            Root {
                cfg: cfg.clone(),
                pin: pin.into(),
                path: path.into(),
                ids,
                tasks: BTreeMap::new(),
            },
        );
        inventory.save(&writer)?;
        Ok(Self {
            name,
            identity: inventory.identity,
        })
    }
    /// Advance the independent record pin before the next phase becomes usable.
    pub(in crate::scoped) fn record(
        &self,
        r: &Record,
        prior: Option<&[u8]>,
        bytes: &[u8],
    ) -> io::Result<()> {
        let admission = matches!(
            r.phase,
            crate::scoped::journal::Phase::Prepared
                | crate::scoped::journal::Phase::Bound
                | crate::scoped::journal::Phase::Launching
        );
        let _gate = if admission {
            Some(admit()?.ok_or_else(invalid)?)
        } else {
            None
        };
        let (writer, mut inventory) = Inventory::open(false)?;
        if inventory.stopping.is_some() && admission {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if inventory.identity != self.identity {
            return Err(invalid());
        }
        let root = inventory.roots.get_mut(&self.name).ok_or_else(invalid)?;
        root.check()?;
        let name = &r.task.instance_id;
        if root.tasks.get(name).map(|s| &s.digest) != prior.map(sha256_hex).as_ref() {
            return Err(invalid());
        }
        root.tasks.insert(
            name.clone(),
            Seal {
                task: r.task.clone(),
                log: r.log_id,
                // Terminal receipts cannot reserve a later ordinary process's PID.
                pid: r
                    .child
                    .as_ref()
                    .filter(|_| r.cleanup.is_none())
                    .map(|c| c.pid),
                digest: sha256_hex(bytes),
                observed: None,
            },
        );
        inventory.save(&writer)
    }
}

/// The directory flock protects only the one-way stop marker. Requests hold
/// a shared lock across delivery, never the journal's catalog writer. Thus a
/// retry cannot contend with a Bound, Started or wait-status commit.
fn gate(exclusive: bool) -> io::Result<File> {
    use std::os::fd::AsRawFd;
    let dir = private(Path::new(CATALOG))?;
    let mode = if exclusive {
        libc::LOCK_EX
    } else {
        libc::LOCK_SH
    };
    if unsafe { libc::flock(dir.as_raw_fd(), mode | libc::LOCK_NB) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if id(&private(Path::new(CATALOG))?)? != id(&dir)? {
        return Err(invalid());
    }
    Ok(dir)
}

fn stopped(dir: &File) -> io::Result<bool> {
    use std::os::fd::AsRawFd;
    match fs::symlink_metadata(format!("/proc/self/fd/{}/stopping", dir.as_raw_fd())) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
        Ok(_) => Ok(true),
    }
}

pub(in crate::scoped) fn admit() -> io::Result<Option<File>> {
    if !enrolled() {
        return Ok(None);
    }
    let dir = gate(false)?;
    if stopped(&dir)? {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(Some(dir))
}

/// Persist the deny-only marker before opening individual roots. If the
/// inventory handoff fails, admission stays closed even after restart.
pub(super) fn stop() -> io::Result<(Writer, Inventory)> {
    use std::os::{fd::AsRawFd, unix::fs::OpenOptionsExt};
    let dir = gate(true)?;
    let path = format!("/proc/self/fd/{}/stopping", dir.as_raw_fd());
    if !stopped(&dir)? {
        File::options()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)?
            .sync_all()?;
    }
    let m = fs::symlink_metadata(&path)?;
    if !m.is_file() || m.nlink() != 1 || m.uid() != 0 || m.mode() & 0o7777 != 0o600 || m.len() != 0
    {
        return Err(invalid());
    }
    dir.sync_all()?;
    let (index, mut inventory) = Inventory::open(false)?;
    if inventory.stopping.is_none() {
        inventory.stopping = Some(true);
        inventory.save(&index)?;
    }
    Ok((index, inventory))
}

/// An unreadable registry is never proof that this is an unconfigured system.
pub(crate) fn enrolled() -> bool {
    !matches!(fs::symlink_metadata(CATALOG),Err(e) if e.kind()==io::ErrorKind::NotFound)
}

// Keep the snapshot locked through the exclusion and freeze passes. An
// in-flight manager cannot seal a new Bound child behind this scan.
pub(super) fn load() -> io::Result<Option<(Writer, Inventory)>> {
    match fs::symlink_metadata(CATALOG) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
        Ok(_) => (),
    }
    let gate = gate(false)?;
    let (index, mut inventory) = Inventory::open(false)?;
    if stopped(&gate)? && inventory.stopping.is_none() {
        inventory.stopping = Some(true);
        inventory.save(&index)?;
    }
    if inventory.stopping.is_some() && !stopped(&gate)? {
        return Err(invalid());
    }
    Ok(Some((index, inventory)))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn catalog_requires_its_original_writer_and_exact_bytes() {
        let mut roots = BTreeMap::new();
        roots.insert(
            "test".into(),
            Root {
                cfg: Config {
                    version: 1,
                    state_dir: "/state".into(),
                    template_dir: "/templates".into(),
                    socket_dir: "/socket".into(),
                    max_connections: 4,
                    max_per_principal: 2,
                    request_timeout_ms: 500,
                    audit_max_bytes: 8192,
                },
                pin: "/pin".into(),
                path: "/records".into(),
                ids: [(1, 2), (1, 3), (1, 4)],
                tasks: BTreeMap::new(),
            },
        );
        let v = Inventory {
            version: 1,
            identity: (8, 9),
            roots,
            stopping: None,
            revoked: BTreeMap::new(),
        };
        let mut b = v.bytes().unwrap();
        assert!(Inventory::decode(&b, (8, 9)).is_ok());
        assert!(Inventory::decode(&b, (8, 10)).is_err());
        b.push(b' ');
        assert!(Inventory::decode(&b, (8, 9)).is_err());
        b.pop();
        let at = b.windows(5).position(|p| p == b"state").unwrap();
        b[at] = b'X';
        assert!(Inventory::decode(&b, (8, 9)).is_err());
    }
}
