//! Allocation must precede opening a log, creating a gateway account or forking.
//! This file is separate from both the volatile process snapshot and the outbox:
//! losing a PID is never evidence that one of these registrations terminated.
use super::{private_dir, read_private, write_private};
use abi::{Aid, ExitReceipt};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io;
use std::path::Path;

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Registry {
    pub next_aid: Aid,
    pub metered: bool,
    // AID is never recycled. Check the immutable spawn identity too, not the
    // current parent, which can legitimately change after reparenting.
    pub active: BTreeMap<Aid, (String, ExitReceipt)>,
    // Offline instances must not be registered on adoption after an outage.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub offline: BTreeMap<Aid, String>,
}

impl Registry {
    pub fn load(dir: &Path) -> io::Result<Self> {
        if !dir.try_exists()? {
            return Ok(Self::default());
        }
        private_dir(dir, false)?;
        let state: Self = serde_json::from_slice(&read_private(&dir.join("state"))?)?;
        if state.next_aid == 0
            || state
                .offline
                .keys()
                .any(|&aid| aid == 0 || aid >= state.next_aid || state.active.contains_key(&aid))
            || state.active.iter().any(|(&aid, (_, r))| {
                !state.metered || aid == 0 || aid >= state.next_aid || r.aid != aid
            })
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(state)
    }

    pub fn save(&self, dir: &Path) -> io::Result<()> {
        let bytes = serde_json::to_vec(self)?;
        if bytes.len() > abi::MAX_FRAME_BYTES {
            return Err(io::ErrorKind::InvalidData.into());
        }
        private_dir(dir, true)?;
        write_private(&dir.join("state"), &bytes)
    }
}

// Upgrade from the pre-watermark layout: a surviving numeric log also retires
// its AID. Do not truncate it; a real DEEP resume must append to that log.
pub(super) fn log_floor(dir: Option<&Path>) -> Aid {
    dir.and_then(|d| d.read_dir().ok())
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|file| {
            file.file_name()
                .to_str()?
                .strip_suffix(".log")?
                .parse::<Aid>()
                .ok()
        })
        .max()
        .unwrap_or(0)
        .saturating_add(1)
}
