//! Offline checks only. A listener must pin and recheck the objects it uses.
use std::ffi::OsStr;
use std::path::PathBuf;

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub version: u8,
    pub socket_dir: PathBuf,
    pub state_dir: PathBuf,
    pub template_dir: PathBuf,
    pub max_connections: u32,
    pub max_per_principal: u32,
    pub request_timeout_ms: u64,
    pub audit_max_bytes: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ConfigError {
    Unsupported,
    InvalidPath,
    UntrustedPath,
    TooLarge,
    InvalidConfig,
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unsupported => "unsupported platform",
            Self::InvalidPath => "invalid path",
            Self::UntrustedPath => "untrusted or unavailable path",
            Self::TooLarge => "configuration too large",
            Self::InvalidConfig => "invalid configuration",
        })
    }
}

impl std::error::Error for ConfigError {}

// Check raw components before Path can normalize repeated separators or dots.
#[cfg(any(target_os = "linux", test))]
fn canonical(path: &OsStr) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let bytes = path.as_bytes();
    bytes.starts_with(b"/")
        && !bytes.contains(&0)
        && bytes[1..]
            .split(|&b| b == b'/')
            .all(|part| !matches!(part, b"" | b"." | b".."))
}

#[cfg(any(target_os = "linux", test))]
impl Config {
    fn parse(data: &[u8]) -> Result<Self, ConfigError> {
        let text = std::str::from_utf8(data).map_err(|_| ConfigError::InvalidConfig)?;
        let config: Self = toml::from_str(text).map_err(|_| ConfigError::InvalidConfig)?;
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), ConfigError> {
        let config = self;
        if config.version != 1
            || !(1..=1024).contains(&config.max_connections)
            || !(1..=config.max_connections).contains(&config.max_per_principal)
            || !(1..=60000).contains(&config.request_timeout_ms)
            || !(4096..=1073741824).contains(&config.audit_max_bytes)
        {
            return Err(ConfigError::InvalidConfig);
        }
        let dirs = [&config.socket_dir, &config.state_dir, &config.template_dir];
        for (i, dir) in dirs.iter().enumerate() {
            if !canonical(dir.as_os_str())
                || dirs[..i]
                    .iter()
                    .any(|other| dir.starts_with(other) || other.starts_with(dir))
            {
                return Err(ConfigError::InvalidConfig);
            }
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub(super) use linux::{directories, private_directory, trusted_directory};

/// `Some` confirms only the current configuration and directory checks.
pub fn preflight(path: Option<&OsStr>) -> Result<Option<Config>, ConfigError> {
    let Some(path) = path else { return Ok(None) };
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        Err(ConfigError::Unsupported)
    }
    #[cfg(target_os = "linux")]
    linux::check(path).map(Some)
}

#[cfg(target_os = "linux")]
mod linux {
    use super::{canonical, Config, ConfigError};
    use std::ffi::{CString, OsStr};
    use std::fs::File;
    use std::io::Read;
    use std::os::fd::{AsRawFd, FromRawFd, RawFd};
    use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
    use ConfigError::UntrustedPath;

    enum Kind {
        Directory,
        State,
        ConfigFile,
    }

    fn open_checked(parent: RawFd, name: &[u8], kind: Kind) -> Result<File, ConfigError> {
        let name = CString::new(name).map_err(|_| ConfigError::InvalidPath)?;
        let flags = libc::O_RDONLY
            | libc::O_CLOEXEC
            | libc::O_NOFOLLOW
            | match kind {
                Kind::ConfigFile => libc::O_NONBLOCK,
                _ => libc::O_DIRECTORY,
            };
        // SAFETY: name is NUL-terminated and flags never request creation.
        let fd = unsafe { libc::openat(parent, name.as_ptr(), flags) };
        if fd < 0 {
            return Err(UntrustedPath);
        }
        // SAFETY: successful openat returned a new, exclusively owned descriptor.
        let file = unsafe { File::from_raw_fd(fd) };
        let meta = file.metadata().map_err(|_| UntrustedPath)?; // fstat on this fd
        if meta.uid() != 0
            || meta.mode() & 0o022 != 0
            || match kind {
                Kind::ConfigFile => !meta.is_file() || meta.nlink() != 1,
                Kind::State => !meta.is_dir() || meta.mode() & 0o077 != 0,
                Kind::Directory => !meta.is_dir(),
            }
        {
            return Err(UntrustedPath);
        }
        Ok(file)
    }

    fn walk(root: &File, path: &OsStr, kind: Kind) -> Result<File, ConfigError> {
        // Both input paths and TOML directories have passed canonical() before walking.
        let mut parts = path.as_bytes()[1..].split(|&b| b == b'/');
        let leaf = parts.next_back().ok_or(ConfigError::InvalidPath)?;
        let mut parent = root.try_clone().map_err(|_| UntrustedPath)?;
        for name in parts {
            parent = open_checked(parent.as_raw_fd(), name, Kind::Directory)?;
        }
        open_checked(parent.as_raw_fd(), leaf, kind)
    }

    pub(in crate::scoped) fn trusted_directory(
        path: &std::path::Path,
    ) -> Result<File, ConfigError> {
        if !canonical(path.as_os_str()) {
            return Err(ConfigError::InvalidPath);
        }
        let root = open_checked(libc::AT_FDCWD, b"/", Kind::Directory)?;
        walk(&root, path.as_os_str(), Kind::Directory)
    }

    pub(in crate::scoped) fn private_directory(
        path: &std::path::Path,
    ) -> Result<File, ConfigError> {
        if !canonical(path.as_os_str()) {
            return Err(ConfigError::InvalidPath);
        }
        let root = open_checked(libc::AT_FDCWD, b"/", Kind::Directory)?;
        walk(&root, path.as_os_str(), Kind::State)
    }

    pub(in crate::scoped) fn directories(
        cfg: &Config,
        authority: &std::path::Path,
    ) -> Result<[File; 4], ConfigError> {
        cfg.validate()?;
        if !canonical(authority.as_os_str())
            || [&cfg.socket_dir, &cfg.template_dir, &cfg.state_dir]
                .iter()
                .any(|d| d.starts_with(authority) || authority.starts_with(d))
        {
            return Err(ConfigError::InvalidPath);
        }
        let root = open_checked(libc::AT_FDCWD, b"/", Kind::Directory)?;
        Ok([
            walk(&root, authority.as_os_str(), Kind::State)?,
            walk(&root, cfg.state_dir.as_os_str(), Kind::State)?,
            walk(&root, cfg.socket_dir.as_os_str(), Kind::Directory)?,
            walk(&root, cfg.template_dir.as_os_str(), Kind::Directory)?,
        ])
    }

    pub(super) fn check(path: &OsStr) -> Result<Config, ConfigError> {
        if !canonical(path) {
            return Err(ConfigError::InvalidPath);
        }
        let root = open_checked(libc::AT_FDCWD, b"/", Kind::Directory)?;
        let file = walk(&root, path, Kind::ConfigFile)?;
        let mut data = Vec::new();
        file.take(65537)
            .read_to_end(&mut data)
            .map_err(|_| UntrustedPath)?;
        if data.len() > 65536 {
            return Err(ConfigError::TooLarge);
        }
        let cfg = Config::parse(&data)?;
        walk(&root, cfg.socket_dir.as_os_str(), Kind::Directory)?;
        walk(&root, cfg.state_dir.as_os_str(), Kind::State)?;
        walk(&root, cfg.template_dir.as_os_str(), Kind::Directory)?;
        Ok(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::{preflight, Config};
    use std::ffi::OsStr;

    const VALID: &str = r#"version = 1
socket_dir = "/run/rongos/scoped"
state_dir = "/var/lib/rongos/scoped"
template_dir = "/etc/rongos/scoped/templates"
max_connections = 32
max_per_principal = 4
request_timeout_ms = 3000
audit_max_bytes = 10485760
"#;

    #[test]
    fn scoped_config_off_is_explicit() {
        assert!(matches!(preflight(None), Ok(None)));
        assert!(preflight(Some(OsStr::new(""))).is_err());
        assert!(preflight(Some(OsStr::new("relative.toml"))).is_err());
        #[cfg(not(target_os = "linux"))]
        assert!(matches!(
            preflight(Some(OsStr::new("/config"))),
            Err(super::ConfigError::Unsupported)
        ));
    }

    #[test]
    fn requires_exact_schema() {
        let cfg = Config::parse(VALID.as_bytes()).unwrap();
        assert_eq!(cfg.version, 1);
        assert_eq!(cfg.max_connections, 32);
        assert_eq!(cfg.max_per_principal, 4);
        assert_eq!(cfg.request_timeout_ms, 3000);
        assert_eq!(cfg.audit_max_bytes, 10485760);
        for line in VALID.lines() {
            assert!(
                Config::parse(VALID.replace(line, "").as_bytes()).is_err(),
                "missing {line}"
            );
            assert!(
                Config::parse(format!("{VALID}{line}").as_bytes()).is_err(),
                "duplicate {line}"
            );
        }
        for extra in ["authorization = true", "[templates]", "[unknown]"] {
            assert!(Config::parse(format!("{VALID}{extra}").as_bytes()).is_err());
        }
        assert!(Config::parse(&[0xff]).is_err());
    }

    #[test]
    fn numeric_bounds_are_inclusive() {
        for (old, allowed, denied) in [
            ("version = 1", "1", "0 2 257"),
            ("max_connections = 32", "4 1024", "0 3 1025"),
            ("max_per_principal = 4", "1 32", "0 33"),
            ("request_timeout_ms = 3000", "1 60000", "0 60001"),
            (
                "audit_max_bytes = 10485760",
                "4096 1073741824",
                "0 4095 1073741825",
            ),
        ] {
            let key = old.split_once(' ').unwrap().0;
            for (cases, ok) in [
                (allowed, true),
                (denied, false),
                ("-1 4.0 true \"4\"", false),
            ] {
                for n in cases.split_whitespace() {
                    let text = VALID.replace(old, &format!("{key} = {n}"));
                    assert_eq!(Config::parse(text.as_bytes()).is_ok(), ok, "{key} = {n}");
                }
            }
        }
        let one = VALID.replace("= 32", "= 1").replace("= 4", "= 1");
        Config::parse(one.as_bytes()).unwrap();
    }

    #[test]
    fn directories_must_be_canonical_and_disjoint() {
        let dirs = [
            "/run/rongos/scoped",
            "/var/lib/rongos/scoped",
            "/etc/rongos/scoped/templates",
        ];
        for dir in dirs {
            for bad in [
                "",
                "/",
                "relative",
                "//a",
                "/a/",
                "/a//b",
                "/a/.",
                "/./b",
                "/a/../b",
                "/a\\u0000b",
            ] {
                assert!(
                    Config::parse(VALID.replace(dir, bad).as_bytes()).is_err(),
                    "{dir} -> {bad}"
                );
            }
            for other in dirs.into_iter().filter(|&other| other != dir) {
                for overlap in [other.to_owned(), format!("{other}/nested")] {
                    assert!(Config::parse(VALID.replace(dir, &overlap).as_bytes()).is_err());
                }
                Config::parse(VALID.replace(dir, &format!("{other}-other")).as_bytes()).unwrap();
            }
        }
    }
}
