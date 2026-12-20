//! 断点续传下载:.part + Range,镜像站依次尝试。

use std::io::{Read, Write};
use std::path::Path;
use std::time::Duration;

/// 下载过程的可见事件。
pub trait DownloadSink {
    /// 这次是续传:从第 n 字节接着写。
    fn resumed(&mut self, n: u64);
    /// 每跨过一个 5% 桶报一次(0 < pct <= 100)。
    fn progress(&mut self, id: &str, pct: u64);
}

/// 打到标准输出的实现。
#[derive(Debug, Default)]
pub struct StdoutSink;

impl DownloadSink for StdoutSink {
    fn resumed(&mut self, n: u64) {
        println!("rongos-model: resume from {n}");
    }

    fn progress(&mut self, id: &str, pct: u64) {
        println!("rongos-model: download {id} {pct}%");
    }
}

pub struct Downloader {
    agent: ureq::Agent,
}

impl Default for Downloader {
    fn default() -> Self {
        Self::new()
    }
}

/// `Content-Range: bytes <start>-<end>/<total>` 的起点。
fn parse_range_start(v: &str) -> Option<u64> {
    let rest = v.trim().strip_prefix("bytes ")?;
    let (range, _) = rest.split_once('/')?;
    range.split('-').next()?.trim().parse().ok()
}

impl Downloader {
    pub fn new() -> Self {
        Self::with_read_timeout(Duration::from_secs(60))
    }

    /// 读超时:body 连续这么久没有任何数据就算卡死(测试用短值)。默认 60 秒。
    /// 不设 timeout_recv_body:那是对整个 body 的总上限,会误杀慢速的大模型下载。
    pub fn with_read_timeout(read_timeout: Duration) -> Self {
        Self {
            agent: ureq::Agent::new_with_config(
                ureq::Agent::config_builder()
                    .http_status_as_error(false)
                    .timeout_resolve(Some(Duration::from_secs(10)))
                    .timeout_connect(Some(Duration::from_secs(15)))
                    .timeout_recv_response(Some(Duration::from_secs(30)))
                    .timeout_per_read(Some(read_timeout))
                    .build(),
            ),
        }
    }

    /// 依次尝试 urls,直到有一个把 part 补全。全部失败时返回每个镜像站的失败原因。
    /// 中途失败时 part 保留已写下的字节,下次(或下一个镜像站)从那里续。
    pub fn fetch(
        &self,
        urls: &[String],
        part: &Path,
        id: &str,
        total: Option<u64>,
        sink: &mut dyn DownloadSink,
    ) -> Result<(), Vec<String>> {
        let mut reasons = Vec::new();
        for url in urls {
            match self.fetch_one(url, part, id, total, sink) {
                Ok(()) => return Ok(()),
                Err(e) => reasons.push(format!("{url}: {e}")),
            }
        }
        Err(reasons)
    }

    fn fetch_one(
        &self,
        url: &str,
        part: &Path,
        id: &str,
        total: Option<u64>,
        sink: &mut dyn DownloadSink,
    ) -> Result<(), String> {
        let have = std::fs::metadata(part).map(|m| m.len()).unwrap_or(0);
        let mut req = self.agent.get(url).header("User-Agent", "rongos-model");
        if have > 0 {
            req = req.header("Range", format!("bytes={have}-"));
        }
        let resp = req.call().map_err(|e| format!("请求失败: {e}"))?;
        let status = resp.status().as_u16();
        let append = match status {
            200 => false,
            206 if have > 0 => {
                let start = resp
                    .headers()
                    .get("content-range")
                    .and_then(|v| v.to_str().ok())
                    .and_then(parse_range_start);
                match start {
                    Some(start) if start == have => true,
                    _ => return Err(format!("206 的 content-range 起点不是 {have}")),
                }
            }
            416 => {
                let _ = std::fs::remove_file(part);
                return Err("416:断点无效,已删除 .part,重跑即可".into());
            }
            other => return Err(format!("http {other}")),
        };
        if append {
            sink.resumed(have);
        }
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .append(append)
            .truncate(!append)
            .open(part)
            .map_err(|e| format!("打开 {} 失败: {e}", part.display()))?;
        let mut reader = resp.into_body().into_reader();
        let mut buf = vec![0u8; 256 * 1024];
        let mut done = if append { have } else { 0 };
        let mut bucket = total.filter(|t| *t > 0).map(|t| done.saturating_mul(20) / t).unwrap_or(0);
        loop {
            let n = reader.read(&mut buf).map_err(|e| format!("读响应失败: {e}"))?;
            if n == 0 {
                break;
            }
            file.write_all(&buf[..n]).map_err(|e| format!("写 {} 失败: {e}", part.display()))?;
            done += n as u64;
            if let Some(t) = total.filter(|t| *t > 0) {
                let b = done.saturating_mul(20) / t;
                if b > bucket {
                    bucket = b;
                    sink.progress(id, (b * 5).min(100));
                }
            }
        }
        file.sync_all().map_err(|e| format!("fsync {} 失败: {e}", part.display()))?;
        // 提前 EOF 不算成功:镜像站没带 Content-Length 时,读端把连接关掉当成「body 到此为止」。
        // .part 不动,fetch 会带着已写下的字节试下一个镜像站(下一次从那里续)。
        if let Some(t) = total {
            if done < t {
                return Err(format!("响应提前结束:只收到 {done}/{t} 字节(.part 已保留,续传)"));
            }
        }
        Ok(())
    }
}
