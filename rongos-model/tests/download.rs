use rongos_model::download::{DownloadSink, Downloader};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Default, PartialEq, Eq)]
struct Recorder {
    resumed: Vec<u64>,
    pcts: Vec<u64>,
}

impl DownloadSink for Recorder {
    fn resumed(&mut self, n: u64) {
        self.resumed.push(n);
    }

    fn progress(&mut self, _id: &str, pct: u64) {
        self.pcts.push(pct);
    }
}

#[derive(Clone, Copy)]
enum Mode {
    /// 200 + 整个文件。
    Full,
    /// 有 Range 就回 206(从请求的起点),没有就回 200。
    Honor,
    /// 收了 Range 也当没看见,回 200 + 整个文件。
    Ignore,
    /// 固定状态码。
    Status(u16),
    /// 206,但起点故意给错(400)。
    Misrange,
}

struct Seen {
    range: Option<String>,
}

fn body() -> Vec<u8> {
    (0..1000u32).map(|i| (i % 251) as u8).collect()
}

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("rongos-model-dl-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// 一次性 HTTP 服务:收一个请求,按 mode 回响应,响应体按 50 字节一块、间隔 gap_ms 发出。
/// 返回 (URL, 收尾线程);线程交回看到的 Range 头。
fn serve(mode: Mode, data: Vec<u8>, gap_ms: u64) -> (String, std::thread::JoinHandle<Seen>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        let (sock, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(sock.try_clone().unwrap());
        let mut seen = Seen { range: None };
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                break;
            }
            let t = line.trim_end();
            if t.is_empty() {
                break;
            }
            if let Some((k, v)) = t.split_once(": ") {
                if k.eq_ignore_ascii_case("range") {
                    seen.range = Some(v.to_string());
                }
            }
        }
        let mut sock = sock;
        let n = data.len();
        let from = seen
            .range
            .as_deref()
            .and_then(|r| r.strip_prefix("bytes="))
            .and_then(|r| r.split('-').next())
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(0);
        let head = match mode {
            Mode::Full | Mode::Ignore => {
                format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\nConnection: close\r\n\r\n")
            }
            Mode::Honor if from > 0 => format!(
                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {from}-{}/{n}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                n - 1,
                n - from
            ),
            Mode::Honor => format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\nConnection: close\r\n\r\n"),
            Mode::Misrange => format!(
                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 400-{}/{n}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                n - 1,
                n - 400
            ),
            Mode::Status(code) => format!("HTTP/1.1 {code} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
        };
        sock.write_all(head.as_bytes()).unwrap();
        let slice: &[u8] = match mode {
            Mode::Honor if from > 0 => &data[from..],
            Mode::Misrange => &data[400..],
            Mode::Status(_) => &[],
            _ => &data[..],
        };
        for chunk in slice.chunks(50) {
            // 客户端可能提前断开(例如 206 的起点不对时它直接拒绝),此时写失败不算服务端的错。
            let _ = sock.write_all(chunk);
            let _ = sock.flush();
            std::thread::sleep(std::time::Duration::from_millis(gap_ms));
        }
        seen
    });
    (format!("http://127.0.0.1:{port}/model.gguf"), handle)
}

#[test]
fn fresh_download_writes_whole_file_and_reports_every_five_percent() {
    let dir = tmp("fresh");
    let part = dir.join("model.gguf.part");
    let (url, h) = serve(Mode::Full, body(), 100);
    let mut rec = Recorder::default();
    Downloader::new().fetch(&[url], &part, "t", Some(1000), &mut rec).unwrap();
    assert_eq!(std::fs::read(&part).unwrap(), body());
    assert!(h.join().unwrap().range.is_none());
    assert!(rec.resumed.is_empty());
    assert_eq!(rec.pcts, (1..=20).map(|b| b * 5).collect::<Vec<u64>>());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn resume_appends_with_range_and_keeps_existing_bytes() {
    let dir = tmp("resume");
    let part = dir.join("model.gguf.part");
    std::fs::write(&part, &body()[..500]).unwrap();
    let (url, h) = serve(Mode::Honor, body(), 1);
    let mut rec = Recorder::default();
    Downloader::new().fetch(&[url], &part, "t", Some(1000), &mut rec).unwrap();
    assert_eq!(std::fs::read(&part).unwrap(), body());
    assert_eq!(h.join().unwrap().range.as_deref(), Some("bytes=500-"));
    assert_eq!(rec.resumed, [500]);
    assert_eq!(rec.pcts.last(), Some(&100));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn server_ignoring_range_restarts_from_zero() {
    let dir = tmp("ignore");
    let part = dir.join("model.gguf.part");
    std::fs::write(&part, &body()[..500]).unwrap();
    let (url, h) = serve(Mode::Ignore, body(), 1);
    let mut rec = Recorder::default();
    Downloader::new().fetch(&[url], &part, "t", Some(1000), &mut rec).unwrap();
    assert_eq!(std::fs::read(&part).unwrap(), body(), "不能把文件接成 1500 字节");
    assert_eq!(h.join().unwrap().range.as_deref(), Some("bytes=500-"));
    assert!(rec.resumed.is_empty());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn falls_back_to_next_mirror() {
    let dir = tmp("fallback");
    let part = dir.join("model.gguf.part");
    let (url, h) = serve(Mode::Full, body(), 1);
    let urls = vec!["http://127.0.0.1:1/model.gguf".to_string(), url];
    let mut rec = Recorder::default();
    Downloader::new().fetch(&urls, &part, "t", Some(1000), &mut rec).unwrap();
    h.join().unwrap();
    assert_eq!(std::fs::read(&part).unwrap(), body());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn all_mirrors_failing_reports_every_reason() {
    let dir = tmp("allfail");
    let part = dir.join("model.gguf.part");
    let (url, h) = serve(Mode::Status(404), body(), 1);
    let urls = vec!["http://127.0.0.1:1/model.gguf".to_string(), url];
    let mut rec = Recorder::default();
    let reasons = Downloader::new().fetch(&urls, &part, "t", Some(1000), &mut rec).unwrap_err();
    assert_eq!(reasons.len(), 2);
    assert!(reasons[0].starts_with("http://127.0.0.1:1/model.gguf: "), "{reasons:?}");
    assert!(reasons[1].contains("http 404"), "{reasons:?}");
    assert!(!part.exists());
    h.join().unwrap();
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn range_not_satisfiable_drops_the_part_file() {
    let dir = tmp("gone");
    let part = dir.join("model.gguf.part");
    std::fs::write(&part, &body()[..500]).unwrap();
    let (url, h) = serve(Mode::Status(416), body(), 1);
    let mut rec = Recorder::default();
    let reasons = Downloader::new().fetch(&[url], &part, "t", Some(1000), &mut rec).unwrap_err();
    assert!(reasons[0].contains("416"), "{reasons:?}");
    assert!(!part.exists());
    h.join().unwrap();
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn mismatched_content_range_is_refused_and_part_is_untouched() {
    let dir = tmp("misrange");
    let part = dir.join("model.gguf.part");
    std::fs::write(&part, &body()[..500]).unwrap();
    let (url, h) = serve(Mode::Misrange, body(), 1);
    let mut rec = Recorder::default();
    let reasons = Downloader::new().fetch(&[url], &part, "t", Some(1000), &mut rec).unwrap_err();
    assert!(reasons[0].contains("content-range"), "{reasons:?}");
    assert_eq!(std::fs::read(&part).unwrap(), &body()[..500]);
    h.join().unwrap();
    std::fs::remove_dir_all(&dir).ok();
}

/// 一次性 HTTP 服务:收一个请求,回 200 + Content-Length: {total},只发前 {sent} 字节,
/// 然后不再发任何数据、过几秒后关连接(镜像站发完响应头就卡死的形状)。
/// 收尾线程不交回给调用方:测试不 join 它。
fn serve_stalled(total: usize, sent: usize) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let (sock, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(sock.try_clone().unwrap());
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                break;
            }
            if line.trim_end().is_empty() {
                break;
            }
        }
        let mut sock = sock;
        let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n");
        let _ = sock.write_all(head.as_bytes());
        let _ = sock.write_all(&body()[..sent]);
        let _ = sock.flush();
        std::thread::sleep(std::time::Duration::from_secs(3));
        // sock 在这里关掉
    });
    format!("http://127.0.0.1:{port}/model.gguf")
}

#[test]
fn stalled_mirror_times_out_and_keeps_the_part_file() {
    let dir = tmp("stalled");
    let part = dir.join("model.gguf.part");
    let url = serve_stalled(1000, 400);
    let started = std::time::Instant::now();
    let mut rec = Recorder::default();
    let reasons = Downloader::with_read_timeout(Duration::from_secs(1))
        .fetch(&[url], &part, "t", Some(1000), &mut rec)
        .expect_err("卡死的镜像站应让 fetch 返回 Err,而不是 Ok");
    let elapsed = started.elapsed();
    assert!(reasons[0].contains("读响应失败"), "{reasons:?}");
    assert_eq!(std::fs::metadata(&part).unwrap().len(), 400, "已写的 400 字节要保留,下次从那里续");
    assert!(elapsed < Duration::from_secs(5), "整个测试应在几秒内结束(不依赖服务端的 3 秒),实际 {elapsed:?}");
    std::fs::remove_dir_all(&dir).ok();
}

/// 一次性 HTTP 服务:收一个请求,回 200 + `Connection: close`、**不带 Content-Length**,
/// 只发前 {sent} 字节就正常关闭连接(镜像站中途断流、但响应头没带长度的形状)。
/// 带 Content-Length 的截断响应 ureq 自己会报错,所以提前 EOF 的用例必须走这条。
/// 收尾线程不交回给调用方:测试不 join 它。
fn serve_close_delimited(sent: usize) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let (sock, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(sock.try_clone().unwrap());
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                break;
            }
            if line.trim_end().is_empty() {
                break;
            }
        }
        let mut sock = sock;
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n");
        let _ = sock.write_all(&body()[..sent]);
        let _ = sock.flush();
        // sock 在这里关掉:对端读到 EOF,以为响应体到此为止
    });
    format!("http://127.0.0.1:{port}/model.gguf")
}

#[test]
fn close_delimited_short_body_is_not_success_and_keeps_the_part() {
    let dir = tmp("short");
    let part = dir.join("model.gguf.part");
    let url = serve_close_delimited(400);
    let mut rec = Recorder::default();
    let reasons = Downloader::new()
        .fetch(&[url], &part, "t", Some(1000), &mut rec)
        .expect_err("提前 EOF 不算成功");
    assert!(reasons[0].contains("响应提前结束"), "{reasons:?}");
    assert_eq!(std::fs::metadata(&part).unwrap().len(), 400, "已写的 400 字节要保留,下次从那里续");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn close_delimited_full_body_succeeds() {
    let dir = tmp("closefull");
    let part = dir.join("model.gguf.part");
    let url = serve_close_delimited(1000);
    let mut rec = Recorder::default();
    Downloader::new().fetch(&[url], &part, "t", Some(1000), &mut rec).unwrap();
    assert_eq!(std::fs::read(&part).unwrap(), body());
    std::fs::remove_dir_all(&dir).ok();
}
