//! Reusable loopback fixture for the production toolsvc binary and factory client.
use abi::sha256::sha256_hex;
use factory_toolbus::mcp_http::{McpHttpClient, UreqTransport};
use serde_json::{json, Value};
use std::fs::{self, Permissions};
use std::io::Write;
use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

pub const TIMEOUT: Duration = Duration::from_secs(5);

pub fn random() -> String {
    let mut bytes = [0; 32];
    fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut bytes)
        .unwrap();
    sha256_hex(&bytes)
}

pub fn original(path: PathBuf, data: &str) {
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(data.as_bytes())
        .unwrap();
}

pub struct Fixture {
    pub base: PathBuf,
    pub alice: String,
    pub bob: String,
    pub discovery: String,
    pub catalog: Value,
    pub url: String,
    child: Option<Child>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = fs::remove_dir_all(&self.base);
    }
}

impl Fixture {
    pub fn new() -> Self {
        let base = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(&random()[..24]);
        for dir in ["", "originals", "index"] {
            fs::create_dir(base.join(dir)).unwrap();
            fs::set_permissions(base.join(dir), Permissions::from_mode(0o700)).unwrap();
        }
        let (alice, bob, discovery) = (random(), random(), random());
        fs::write(base.join("token"), &discovery).unwrap();
        fs::set_permissions(base.join("token"), Permissions::from_mode(0o600)).unwrap();
        let mut docs = vec![];
        for (kind, path, data) in [
            ("text", "guide.txt", "first\x0cintro\n\nneedle old"),
            ("image", "scan.png", "image fixture"),
            ("audio", "talk.wav", "audio fixture"),
            ("video", "demo.mp4", "video fixture"),
            ("text", "private.txt", "needle needle needle HIDDEN"),
        ] {
            original(base.join("originals").join(path), data);
            let digest = sha256_hex(data.as_bytes());
            let mut doc = json!({"id":path,"version":1,"path":path,"sha256":digest,"kind":kind});
            if kind != "text" {
                let location = if kind == "image" {
                    doc["width"] = json!(100);
                    doc["height"] = json!(80);
                    json!({"x":1,"y":2,"width":30,"height":40})
                } else {
                    doc["duration_ms"] = json!(3000);
                    json!({"start_ms":100,"end_ms":2500})
                };
                doc["sidecar"] = json!({"version":1,"sha256":digest,"source":"reviewed-job-7",
                    "extractor_version":"external/2","segments":[{"text":"needle media","location":location}]});
            }
            docs.push(doc);
        }
        let catalog = json!({"documents":docs,"grants":[
            {"subject":"alice","token_sha256":sha256_hex(alice.as_bytes()),"readable":["guide.txt","scan.png","talk.wav","demo.mp4"]},
            {"subject":"bob","token_sha256":sha256_hex(bob.as_bytes()),"readable":["private.txt"]}
        ]});
        let f = Self {
            base,
            alice,
            bob,
            discovery,
            catalog,
            url: String::new(),
            child: None,
        };
        f.publish();
        f
    }

    pub fn publish(&self) {
        self.publish_value(&self.catalog);
    }

    pub fn publish_value(&self, value: &Value) {
        let temp = self.base.join("next");
        fs::write(&temp, value.to_string()).unwrap();
        fs::set_permissions(&temp, Permissions::from_mode(0o600)).unwrap();
        fs::rename(temp, self.base.join("catalog.json")).unwrap();
    }

    pub fn command(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_rongos-toolsvc"));
        for (flag, name) in [
            ("--kb-root", "originals"),
            ("--kb-index", "index"),
            ("--token-file", "token"),
            ("--kb-catalog", "catalog.json"),
        ] {
            cmd.arg(flag).arg(self.base.join(name));
        }
        cmd.env_remove(abi::ENV_AID)
            .env("RONGOS_GATEWAY_SOCK", self.base.join("gw"));
        cmd
    }

    pub fn start(&mut self) {
        self.launch(self.command());
    }

    pub fn launch(&mut self, mut cmd: Command) {
        let mut child = cmd
            .args(["--listen", "127.0.0.1:0"])
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(child.stderr.as_mut().unwrap())
            .read_line(&mut line)
            .unwrap();
        self.child = Some(child);
        let addr = line
            .trim()
            .strip_prefix("rongos-toolsvc: listening on ")
            .unwrap_or_else(|| panic!("{line}"));
        self.url = format!("http://{addr}/mcp");
    }

    pub fn audit(&mut self) -> String {
        let mut child = self.child.take().unwrap();
        child.kill().unwrap();
        String::from_utf8(child.wait_with_output().unwrap().stderr).unwrap()
    }

    pub fn search(&self, token: &str, args: Value) -> Result<Value, String> {
        let result = McpHttpClient::new(UreqTransport)
            .call_tool(&self.url, Some(token), "kb_search", &args, TIMEOUT)
            .map_err(|e| e.to_string())?;
        Ok(serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap())
    }
}
