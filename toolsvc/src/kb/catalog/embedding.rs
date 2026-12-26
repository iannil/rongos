//! One query and at most one batch of authorized fragments per search.
use super::{label, Fragment};
use abi::{GatewayRequest, GatewayResponse};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Policy {
    pub(super) allow: bool,
    model: String,
    version: String,
    dimensions: u32,
    max_tokens: u32,
}

impl Policy {
    pub(super) fn valid(&self) -> bool {
        label(&self.model)
            && self.model.len() <= 128
            && label(&self.version)
            && (1..=8192).contains(&self.dimensions)
            && (1..=1_000_000).contains(&self.max_tokens)
    }
}

// The revision covers sorted documents, source hashes, extractor versions,
// ordered sidecar text and locations. Fragment order follows that same snapshot.
type Entry = (String, Arc<Vec<Vec<f32>>>);
#[derive(Default)]
pub(super) struct Cache(Mutex<VecDeque<Entry>>);

#[derive(Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum Usage {
    NotRequested,
    Settled { input_tokens: u64 },
    Unknown { reconciliation_id: Option<u64> },
}

#[derive(Serialize)]
pub(super) struct Retrieval<'a> {
    mode: &'static str,
    reason: Option<&'static str>,
    candidates: usize,
    cache: &'static str,
    model: Option<&'a str>,
    model_version: Option<&'a str>,
    dimensions: Option<u32>,
    usage: Usage,
    receipt: Option<String>,
    #[serde(skip)]
    pub(super) scores: Option<Vec<f64>>,
    #[serde(skip)]
    pending: Option<Entry>,
}

impl<'a> Retrieval<'a> {
    pub(super) fn new(policy: Option<&'a Policy>, candidates: usize) -> Self {
        Self {
            mode: "bm25",
            reason: None,
            candidates,
            cache: "bypass",
            model: policy.map(|p| p.model.as_str()),
            model_version: policy.map(|p| p.version.as_str()),
            dimensions: policy.map(|p| p.dimensions),
            usage: Usage::NotRequested,
            receipt: None,
            scores: None,
            pending: None,
        }
    }

    pub(super) fn embed(
        &mut self,
        p: &Policy,
        cache: &Cache,
        key: String,
        query: &str,
        fragments: &[Fragment<'_>],
    ) {
        match self.attempt(p, cache, key, query, fragments) {
            Ok(scores) => {
                self.scores = Some(scores);
                self.mode = "hybrid";
            }
            Err(reason) => self.reason = Some(reason),
        }
    }

    fn attempt(
        &mut self,
        p: &Policy,
        cache: &Cache,
        key: String,
        query: &str,
        fragments: &[Fragment<'_>],
    ) -> Result<Vec<f64>, &'static str> {
        if !p.allow {
            return Err("disabled");
        }
        if fragments.is_empty() {
            return Err("no_candidates");
        }
        let aid = std::env::var(abi::ENV_AID)
            .ok()
            .and_then(|s| s.parse::<abi::Aid>().ok())
            .filter(|a| *a > 0)
            .ok_or("missing_aid")?;
        let n = fragments.len() + 1;
        if n > 64 || n * p.dimensions as usize > 128 * 1024 {
            return Err("input_limit");
        }
        let cached = cache
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|(k, _)| k == &key)
            .map(|(_, v)| Arc::clone(v));
        self.cache = if cached.is_some() { "hit" } else { "miss" };
        let mut inputs = vec![query.to_owned()];
        if cached.is_none() {
            inputs.extend(fragments.iter().map(|f| f.text.clone()));
        }
        if inputs.iter().any(|s| s.len() > 8192)
            || inputs.iter().map(String::len).sum::<usize>() > (p.max_tokens as usize).min(65536)
        {
            return Err("input_limit");
        }
        let count = inputs.len();
        let request = GatewayRequest::Embedding {
            aid,
            model: Some(p.model.clone()),
            inputs,
            dimensions: Some(p.dimensions),
            max_tokens: p.max_tokens,
        };
        let id = crate::mcp::random_id().map_err(|_| "receipt_unavailable")?;
        let mut socket = TimedSocket::connect().map_err(|_| "gateway_unavailable")?;
        self.receipt = Some(id);
        self.usage = Usage::Unknown {
            reconciliation_id: None,
        };
        let response = socket.exchange(&request).map_err(|e| match e.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => "timeout",
            _ => "gateway_io",
        })?;
        let (mut vectors, dimensions, ok) = match response {
            GatewayResponse::EmbeddingResult {
                ok,
                vectors,
                dimensions,
                input_tokens,
                reconciliation_id,
            } => {
                if reconciliation_id.is_some() || (!ok && input_tokens == 0) {
                    self.usage = Usage::Unknown { reconciliation_id };
                    return Err("usage_unknown");
                }
                self.usage = Usage::Settled { input_tokens };
                (vectors, dimensions, ok)
            }
            GatewayResponse::Err {
                code: code @ (abi::EPERM | abi::EAGAIN),
                ..
            } => {
                // 15.2 拒绝发生在上游调用前，没有待结算请求。
                self.usage = Usage::NotRequested;
                self.receipt = None;
                return Err(if code == abi::EPERM {
                    "auth_denied"
                } else {
                    "quota_denied"
                });
            }
            GatewayResponse::Err { message, .. } => {
                // 15.2 error frames have no structured accounting field. Keep only the numeric suffix.
                let reconciliation_id = message
                    .rsplit_once("; 已登记对账 #")
                    .filter(|(_, s)| s.bytes().all(|b| b.is_ascii_digit()))
                    .and_then(|(_, s)| s.parse().ok());
                self.usage = Usage::Unknown { reconciliation_id };
                return Err("gateway_error");
            }
            _ => return Err("unexpected_response"),
        };
        if !ok
            || dimensions != p.dimensions
            || vectors.len() != count
            || vectors.iter().any(|v| {
                v.len() != dimensions as usize
                    || !v.iter().all(|x| x.is_finite())
                    || v.iter().all(|&x| x == 0.)
            })
        {
            return Err("invalid_vectors");
        }
        let query = vectors.remove(0);
        let docs = cached.unwrap_or_else(|| {
            let docs = Arc::new(vectors);
            self.pending = Some((key, Arc::clone(&docs)));
            docs
        });
        let norm = |v: &[f32]| v.iter().map(|&x| f64::from(x).powi(2)).sum::<f64>().sqrt();
        let qnorm = norm(&query);
        Ok(docs
            .iter()
            .map(|v| {
                let dot = query
                    .iter()
                    .zip(v)
                    .map(|(&x, &y)| f64::from(x) * f64::from(y))
                    .sum::<f64>();
                dot / (qnorm * norm(v))
            })
            .collect())
    }

    pub(super) fn finish(self, cache: &Cache, verified: bool) -> Option<serde_json::Value> {
        if let Some(receipt) = self.receipt {
            let outcome = if verified { self.mode } else { "discarded" };
            let event = serde_json::json!({"event":"kb_embedding","receipt":receipt,"outcome":outcome,"reason":self.reason,"usage":self.usage});
            let _ = writeln!(io::stderr().lock(), "{event}");
            if !verified {
                return Some(serde_json::json!({"receipt":receipt,"usage":self.usage}));
            }
        }
        if verified {
            if let Some(entry) = self.pending {
                let mut entries = cache.0.lock().unwrap_or_else(|e| e.into_inner());
                entries.retain(|(k, _)| k != &entry.0);
                entries.push_front(entry);
                entries.truncate(8);
            }
        }
        None
    }
}

// UnixStream::connect may block on a full listen queue. Fail fast there,
// then share one deadline across all partial reads and writes of this frame.
struct TimedSocket(UnixStream, Instant);
impl TimedSocket {
    fn connect() -> io::Result<Self> {
        let path = abi::gateway_sock_path();
        // SAFETY: zero is a valid empty sockaddr_un. The path remains NUL-terminated.
        let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        if !path.starts_with('/') || path.contains('\0') || path.len() >= addr.sun_path.len() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        addr.sun_family = libc::AF_UNIX as _;
        for (dst, b) in addr.sun_path.iter_mut().zip(path.bytes()) {
            *dst = b as _;
        }
        let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: transfer the newly allocated fd exactly once. connect only reads addr.
        let stream = unsafe { UnixStream::from_raw_fd(fd) };
        stream.set_nonblocking(true)?;
        let rc = unsafe {
            libc::connect(
                stream.as_raw_fd(),
                std::ptr::addr_of!(addr).cast(),
                std::mem::size_of_val(&addr) as _,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        stream.set_nonblocking(false)?;
        Ok(Self(stream, Instant::now() + Duration::from_secs(2)))
    }
    fn remaining(&self) -> io::Result<Duration> {
        self.1
            .checked_duration_since(Instant::now())
            .filter(|t| !t.is_zero())
            .ok_or(io::ErrorKind::TimedOut.into())
    }
    fn exchange(&mut self, request: &GatewayRequest) -> io::Result<GatewayResponse> {
        abi::write_msg(self, request)?;
        let mut header = [0; 4];
        self.read_exact(&mut header)?;
        if u32::from_le_bytes(header) > 2 * 1024 * 1024 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        abi::read_msg(&mut header.as_slice().chain(self))
    }
}
impl Read for TimedSocket {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.set_read_timeout(Some(self.remaining()?))?;
        self.0.read(buf)
    }
}
impl Write for TimedSocket {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.set_write_timeout(Some(self.remaining()?))?;
        self.0.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}
