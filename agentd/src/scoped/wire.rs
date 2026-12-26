//! 受限控制协议 v1。只处理完整单包，接收方须先排除内核截断。

use serde::de::{value::MapAccessDeserializer, DeserializeOwned, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;

/// 包含四字节小端正文长度。
pub const MAX_PACKET_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    Length,
    Json,
    Invalid,
}

// 派生结构默认也可接受位置数组。先限定对象，再把原始键值流交给派生实现检查重名键。
macro_rules! object_only {
    ($(#[$attr:meta])* pub $kind:ident $ty:ident $fields:tt) => {
        #[derive(Clone, Debug, PartialEq, Eq, Serialize)]
        $(#[$attr])*
        pub $kind $ty $fields

        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                struct Object;
                impl<'de> Visitor<'de> for Object {
                    type Value = $ty;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str("JSON 对象")
                    }
                    fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<$ty, M::Error> {
                        // 派生入口仅在这里可见，直接调用公开类型的 deserialize 也必须走对象检查。
                        type Target = $ty;
                        #[derive(Deserialize)]
                        #[serde(remote = "Target")]
                        $(#[$attr])*
                        $kind Fields $fields
                        Fields::deserialize(MapAccessDeserializer::new(map))
                    }
                }
                d.deserialize_map(Object)
            }
        }
    };
}

pub(super) use object_only;

object_only! {
    #[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
    pub enum Request {
        List {
            version: u8,
            request_id: String,
        },
        Info {
            version: u8,
            request_id: String,
            aid: abi::Aid,
            instance_id: String,
        },
        Logs {
            version: u8,
            request_id: String,
            aid: abi::Aid,
            instance_id: String,
            tail_lines: u32,
        },
        Spawn {
            version: u8,
            request_id: String,
            template_id: String,
            workspace_id: String,
            run_ms: u64,
            #[serde(
                default,
                deserialize_with = "present_limits",
                skip_serializing_if = "Option::is_none"
            )]
            limits: Option<Limits>,
        },
    }
}

object_only! {
    #[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
    pub enum Response {
        Spawned {
            version: u8,
            request_id: String,
            task: TaskRef,
        },
        List {
            version: u8,
            request_id: String,
            tasks: Vec<TaskSummary>,
        },
        Info {
            version: u8,
            request_id: String,
            task: TaskRef,
            state: TaskState,
            template_id: String,
            limits: Limits,
        },
        Logs {
            version: u8,
            request_id: String,
            text: String,
            truncated: bool,
        },
        Error {
            version: u8,
            request_id: String,
            code: u16,
        },
    }
}

object_only! {
    #[serde(deny_unknown_fields)]
    pub struct TaskRef {
        pub aid: abi::Aid,
        pub instance_id: String,
    }
}

object_only! {
    #[serde(deny_unknown_fields)]
    pub struct TaskSummary {
        pub task: TaskRef,
        pub state: TaskState,
    }
}

object_only! {
    #[serde(deny_unknown_fields)]
    pub struct Limits {
        pub cpu_ms: u32,
        pub mem_bytes: u64,
        pub pids_max: u32,
        pub wall_ms: u64,
    }
}

// 只有字段缺省时才用 None，显式 null 必须拒绝。
fn present_limits<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Limits>, D::Error> {
    Deserialize::deserialize(d).map(Some)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskState {
    Running,
    Exited,
}

// 只接受字符串，排除枚举的对象表示。
impl<'de> Deserialize<'de> for TaskState {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match String::deserialize(d)?.as_str() {
            "running" => Ok(Self::Running),
            "exited" => Ok(Self::Exited),
            _ => Err(serde::de::Error::custom("无效任务状态")),
        }
    }
}

pub(super) fn valid_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id.as_bytes()[0].is_ascii_alphanumeric()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn valid_header(version: u8, request_id: &str) -> bool {
    version == 1 && valid_id(request_id)
}

impl TaskRef {
    /// Wire syntax only. The server must still verify the instance and grant.
    pub fn valid(&self) -> bool {
        self.aid != 0 && valid_id(&self.instance_id)
    }
}

impl Limits {
    pub(super) fn valid(&self) -> bool {
        self.cpu_ms > 0 && self.mem_bytes > 0 && self.pids_max > 0 && self.wall_ms > 0
    }
}

trait Message: Serialize + DeserializeOwned {
    fn valid(&self) -> bool;
}

impl Message for Request {
    fn valid(&self) -> bool {
        match self {
            Self::List {
                version,
                request_id,
            } => valid_header(*version, request_id),
            Self::Info {
                version,
                request_id,
                aid,
                instance_id,
            } => valid_header(*version, request_id) && *aid != 0 && valid_id(instance_id),
            Self::Logs {
                version,
                request_id,
                aid,
                instance_id,
                tail_lines,
            } => {
                valid_header(*version, request_id)
                    && *aid != 0
                    && valid_id(instance_id)
                    && (1..=4096).contains(tail_lines)
            }
            Self::Spawn {
                version,
                request_id,
                template_id,
                workspace_id,
                run_ms,
                limits,
            } => {
                valid_header(*version, request_id)
                    && valid_id(template_id)
                    && valid_id(workspace_id)
                    && *run_ms > 0
                    && limits
                        .as_ref()
                        .is_none_or(|l| l.valid() && *run_ms <= l.wall_ms)
            }
        }
    }
}

impl Message for Response {
    fn valid(&self) -> bool {
        match self {
            Self::Spawned {
                version,
                request_id,
                task,
            } => valid_header(*version, request_id) && task.valid(),
            Self::List {
                version,
                request_id,
                tasks,
            } => valid_header(*version, request_id) && tasks.iter().all(|t| t.task.valid()),
            Self::Info {
                version,
                request_id,
                task,
                template_id,
                limits,
                ..
            } => {
                valid_header(*version, request_id)
                    && task.valid()
                    && valid_id(template_id)
                    && limits.valid()
            }
            Self::Logs {
                version,
                request_id,
                ..
            } => valid_header(*version, request_id),
            Self::Error {
                version,
                request_id,
                code,
            } => {
                valid_header(*version, request_id)
                    && matches!(*code, abi::EPERM | abi::EINVAL | abi::EAGAIN | abi::EIO)
            }
        }
    }
}

fn body(packet: &[u8]) -> Result<&[u8], WireError> {
    if !(5..=MAX_PACKET_BYTES).contains(&packet.len()) {
        return Err(WireError::Length);
    }
    let (prefix, payload) = packet.split_at(4);
    let n = u32::from_le_bytes(prefix.try_into().map_err(|_| WireError::Length)?);
    if n as usize != payload.len() {
        return Err(WireError::Length);
    }
    Ok(payload)
}

fn decode<T: Message>(packet: &[u8]) -> Result<T, WireError> {
    let value: T = serde_json::from_slice(body(packet)?).map_err(|_| WireError::Json)?;
    if !value.valid() {
        return Err(WireError::Invalid);
    }
    Ok(value)
}

fn encode(value: &impl Message) -> Result<Vec<u8>, WireError> {
    if !value.valid() {
        return Err(WireError::Invalid);
    }
    let mut packet = vec![0; MAX_PACKET_BYTES];
    // 切片写满即失败，转义后的日志也不能越界或隐式截断。
    let mut out = &mut packet[4..];
    serde_json::to_writer(&mut out, value).map_err(|_| WireError::Length)?;
    let len = MAX_PACKET_BYTES - 4 - out.len();
    packet[..4].copy_from_slice(&(len as u32).to_le_bytes());
    packet.truncate(4 + len);
    Ok(packet)
}

pub fn decode_request(packet: &[u8]) -> Result<Request, WireError> {
    decode(packet)
}

pub fn encode_request(value: &Request) -> Result<Vec<u8>, WireError> {
    encode(value)
}

pub fn decode_response(packet: &[u8]) -> Result<Response, WireError> {
    decode(packet)
}

pub fn encode_response(value: &Response) -> Result<Vec<u8>, WireError> {
    encode(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(body: &[u8]) -> Vec<u8> {
        let mut p = (body.len() as u32).to_le_bytes().to_vec();
        p.extend_from_slice(body);
        p
    }

    #[test]
    fn scoped_wire_list_and_closed_fields() {
        let body = br#"{"version":1,"request_id":"r-1","op":"list"}"#;
        let req = decode_request(&packet(body)).unwrap();
        let encoded = encode_request(&req).unwrap();
        assert_eq!(decode_request(&encoded).unwrap(), req);
        for bad in [
            r#"{"version":1,"request_id":"r","op":"list","owner":1}"#,
            r#"{"version":1,"request_id":"r","op":"list","op":"info"}"#,
            r#"{"version":1,"request_id":"r","op":"wait","aid":7}"#,
            r#"{"version":1,"request_id":"r","op":"list"}{}"#,
        ] {
            assert!(decode_request(&packet(bad.as_bytes())).is_err());
        }
        let mut padded = body.to_vec();
        padded.resize(MAX_PACKET_BYTES - 4, b' ');
        assert!(decode_request(&packet(&padded)).is_ok());
        padded.push(b' ');
        assert_eq!(decode_request(&packet(&padded)), Err(WireError::Length));
    }

    const SPAWN: &str = r#"{"version":1,"request_id":"r-4","op":"spawn","template_id":"probe","workspace_id":"w-1","run_ms":250}"#;
    const INFO: &str = r#"{"version":1,"request_id":"r-2","result":"info","task":{"aid":7,"instance_id":"t-7"},"state":"running","template_id":"probe","limits":{"cpu_ms":50,"mem_bytes":67108864,"pids_max":1,"wall_ms":1000}}"#;
    const LIST: &str = r#"{"version":1,"request_id":"r-1","result":"list","tasks":[{"task":{"aid":7,"instance_id":"t-7"},"state":"running"}]}"#;
    const LOGS: &str = r#"{"version":1,"request_id":"r-3","op":"logs","aid":7,"instance_id":"t-7","tail_lines":20}"#;
    const LIMITS: &str = r#"{"cpu_ms":50,"mem_bytes":67108864,"pids_max":1,"wall_ms":1000}"#;

    fn check_json(encoded: &[u8], expected: &str) {
        // 只对合法用例比较对象语义，非法用例始终按原始字节送入解码器。
        assert_eq!(encoded[..4], ((encoded.len() - 4) as u32).to_le_bytes());
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&encoded[4..]).unwrap(),
            serde_json::from_str::<serde_json::Value>(expected).unwrap()
        );
    }

    fn with_limits(limits: &str) -> String {
        format!(r#"{},"limits":{limits}}}"#, SPAWN.trim_end_matches('}'))
    }

    const LIST_REQUEST: &str = r#"{"version":1,"request_id":"r-1","op":"list"}"#;
    const INFO_REQUEST: &str =
        r#"{"version":1,"request_id":"r-2","op":"info","aid":7,"instance_id":"t-7"}"#;

    #[test]
    fn v1_examples_round_trip() {
        for body in [
            LIST_REQUEST,
            INFO_REQUEST,
            LOGS,
            SPAWN,
            &with_limits(LIMITS),
            &with_limits(&LIMITS.replace("1000", "250")),
            &LOGS.replace("20", "4096"),
            &LOGS.replace("20", "1"),
            &LOGS.replace("r-3", &"A._-".repeat(16)),
        ] {
            let req = decode_request(&packet(body.as_bytes())).unwrap();
            let encoded = encode_request(&req).unwrap();
            check_json(&encoded, body);
            assert_eq!(decode_request(&encoded).unwrap(), req);
        }
        for body in [
            r#"{"version":1,"request_id":"r-4","result":"spawned","task":{"aid":7,"instance_id":"t-7"}}"#,
            LIST,
            INFO,
            &INFO.replace("running", "exited"),
            r#"{"version":1,"request_id":"r-3","result":"logs","text":"hello","truncated":false}"#,
            r#"{"version":1,"request_id":"r-2","result":"error","code":1}"#,
        ] {
            let res = decode_response(&packet(body.as_bytes())).unwrap();
            let encoded = encode_response(&res).unwrap();
            check_json(&encoded, body);
            assert_eq!(decode_response(&encoded).unwrap(), res);
        }
    }

    #[test]
    fn complete_packets_only() {
        for n in 0..=4 {
            assert_eq!(decode_request(&[0; 4][..n]), Err(WireError::Length));
            assert_eq!(decode_response(&[0; 4][..n]), Err(WireError::Length));
        }
        for n in [0, 1, SPAWN.len() as u32 + 1, u32::MAX] {
            let mut p = packet(SPAWN.as_bytes());
            p[..4].copy_from_slice(&n.to_le_bytes());
            assert_eq!(decode_request(&p), Err(WireError::Length));
        }
        // 日志允许任意合法文本，不能用替换字符容忍坏 UTF-8。
        let mut invalid = packet(
            br#"{"result":"logs","version":1,"request_id":"r","text":"X","truncated":false}"#,
        );
        *invalid.iter_mut().find(|b| **b == b'X').unwrap() = 0xff;
        assert_eq!(decode_response(&invalid), Err(WireError::Json));
        assert!(decode_response(&packet(format!("{INFO} null").as_bytes())).is_err());
    }

    #[test]
    fn management_frames_are_separate() {
        for req in [abi::Request::List, abi::Request::Info { aid: 7 }] {
            let mut old = vec![];
            abi::write_msg(&mut old, &req).unwrap();
            assert!(decode_request(&old).is_err());
        }
        for body in [LIST_REQUEST, INFO_REQUEST, LOGS, SPAWN] {
            let req = decode_request(&packet(body.as_bytes())).unwrap();
            let new = encode_request(&req).unwrap();
            assert!(
                abi::read_msg::<abi::Request>(&mut new.as_slice()).is_err(),
                "{body}"
            );
        }
    }

    fn reject_request(body: &str) {
        assert!(decode_request(&packet(body.as_bytes())).is_err(), "{body}");
    }

    fn reject_response(body: &str) {
        assert!(decode_response(&packet(body.as_bytes())).is_err(), "{body}");
    }

    #[test]
    fn direct_deserialization_rejects_positional_arrays() {
        use serde_json::Deserializer;
        assert!(TaskRef::deserialize(&mut Deserializer::from_str(r#"[7,"t-7"]"#)).is_err());
        assert!(Limits::deserialize(&mut Deserializer::from_str("[50,67108864,1,1000]")).is_err());
        assert!(TaskSummary::deserialize(&mut Deserializer::from_str(
            r#"[{"aid":7,"instance_id":"t-7"},"running"]"#
        ))
        .is_err());
        assert!(Request::deserialize(&mut Deserializer::from_str(r#"["list",1,"r"]"#)).is_err());
        assert!(
            Response::deserialize(&mut Deserializer::from_str(r#"["error",1,"r",1]"#)).is_err()
        );
    }

    #[test]
    fn requests_reject_ambiguous_or_extra_fields() {
        for bad in [
            r#"["list",1,"r"]"#,
            r#"{"op":0,"version":1,"request_id":"r"}"#,
            r#"{"op":"list","op":"list","version":1,"request_id":"r"}"#,
            r#"{"op":"list","version":1,"version":1,"request_id":"r"}"#,
            r#"{"op":"list","version":1,"request_id":"r","\u0072equest_id":"r"}"#,
            r#"{"op":"info","version":1,"request_id":"r","aid":7}"#,
        ] {
            reject_request(bad);
        }
        for key in ["args", "env", "parent", "authorization", "mounts"] {
            reject_request(&SPAWN.replace("250", &format!(r#"250,"{key}":[]"#)));
        }
        for bad in [
            "null",
            "[50,67108864,1,1000]",
            "{}",
            &LIMITS.replace("50", r#"50,"cpu_ms":50"#),
            &LIMITS.replace("50", r#"50,"\u0063pu_ms":50"#),
            &LIMITS.replace("50", r#"50,"extra":0"#),
            &LIMITS.replace("50", "null"),
            &LIMITS.replace("50", "4294967296"),
            &LIMITS.replace("50", "0"),
            &LIMITS.replace("67108864", "0"),
            &LIMITS.replace(":1,", ":0,"),
            &LIMITS.replace("1000", "0"),
        ] {
            reject_request(&with_limits(bad));
            reject_response(&INFO.replace(LIMITS, bad));
        }
    }

    #[test]
    fn only_spawn_compares_run_ms_to_wall_ms() {
        let short = LIMITS.replace("1000", "249");
        reject_request(&with_limits(&short));
        assert!(decode_response(&packet(INFO.replace(LIMITS, &short).as_bytes())).is_ok());
    }

    #[test]
    fn responses_require_closed_objects_and_string_states() {
        reject_response(r#"["error",1,"r",1]"#);
        reject_response(&LIST.replace("list", "wait"));
        reject_response(&LIST.replace("\"list\"", r#""list","result":"list""#));
        for bad in [
            "null",
            r#"[7,"t-7"]"#,
            r#"{"aid":7,"instance_id":"t-7","owner":1}"#,
            r#"{"aid":7,"\u0061id":7,"instance_id":"t-7"}"#,
        ] {
            reject_response(&INFO.replace(r#"{"aid":7,"instance_id":"t-7"}"#, bad));
        }
        for bad in [
            "null",
            r#"[{"aid":7,"instance_id":"t-7"},"running"]"#,
            r#"{"task":{"aid":7,"instance_id":"t-7"},"state":"running","\u0073tate":"exited"}"#,
            r#"{"task":{"aid":7,"instance_id":"t-7"},"state":"running","extra":0}"#,
        ] {
            reject_response(&LIST.replace(
                r#"{"task":{"aid":7,"instance_id":"t-7"},"state":"running"}"#,
                bad,
            ));
        }
        for state in [r#""pending""#, "0", "null", r#"{"running":null}"#] {
            reject_response(&INFO.replace(r#""running""#, state));
        }
    }

    #[test]
    fn versions_ids_and_integer_ranges() {
        for version in ["0", "2", "256"] {
            reject_request(&LOGS.replace(":1,", &format!(":{version},")));
            reject_response(&LIST.replace(":1,", &format!(":{version},")));
        }
        for id in ["", ".t", "_t", "-t", "a/b", "a\\n", "测试", &"a".repeat(65)] {
            reject_request(&LOGS.replace("r-3", id));
            reject_request(&LOGS.replace("t-7", id));
            reject_request(&SPAWN.replace("probe", id));
            reject_request(&SPAWN.replace("w-1", id));
            reject_response(&INFO.replace("probe", id));
            reject_response(&LIST.replace("t-7", id));
            reject_response(&LIST.replace("r-1", id));
        }
        for n in ["0", "-1", "4294967296"] {
            reject_request(&LOGS.replace(":7,", &format!(":{n},")));
            reject_response(&INFO.replace(":7,", &format!(":{n},")));
            reject_request(&LOGS.replace("20", n));
        }
        reject_request(&LOGS.replace("20", "4097"));
        for n in ["0", "-1", "1.0", "18446744073709551616"] {
            reject_request(&SPAWN.replace("250", n));
        }
    }

    #[test]
    fn error_codes_are_closed_and_carry_no_target() {
        for code in [abi::EPERM, abi::EINVAL, abi::EAGAIN, abi::EIO] {
            let res = Response::Error {
                version: 1,
                request_id: "r".into(),
                code,
            };
            assert_eq!(
                decode_response(&encode_response(&res).unwrap()).unwrap(),
                res
            );
        }
        for value in ["0", "2", "65536", r#"1,"aid":7"#, r#"1,"message":"secret""#] {
            reject_response(&format!(
                r#"{{"result":"error","version":1,"request_id":"r","code":{value}}}"#
            ));
        }
    }

    #[test]
    fn encoding_checks_hand_built_values() {
        for req in [
            Request::List {
                version: 2,
                request_id: "r".into(),
            },
            Request::Info {
                version: 1,
                request_id: "r".into(),
                aid: 0,
                instance_id: "t".into(),
            },
            Request::Logs {
                version: 1,
                request_id: "r".into(),
                aid: 1,
                instance_id: "t".into(),
                tail_lines: 0,
            },
            Request::Spawn {
                version: 1,
                request_id: "r".into(),
                template_id: "t".into(),
                workspace_id: "w".into(),
                run_ms: 2,
                limits: Some(Limits {
                    cpu_ms: 1,
                    mem_bytes: 1,
                    pids_max: 1,
                    wall_ms: 1,
                }),
            },
        ] {
            assert!(encode_request(&req).is_err());
        }
        for res in [
            Response::Spawned {
                version: 1,
                request_id: "r".into(),
                task: TaskRef {
                    aid: 1,
                    instance_id: String::new(),
                },
            },
            Response::Error {
                version: 1,
                request_id: "r".into(),
                code: 2,
            },
            Response::List {
                version: 1,
                request_id: String::new(),
                tasks: vec![],
            },
        ] {
            assert!(encode_response(&res).is_err());
        }
    }

    #[test]
    fn logs_count_escaped_utf8_bytes_including_prefix() {
        let empty = r#"{"version":1,"request_id":"r","result":"logs","text":"","truncated":false}"#;
        let mut text = "中\n\"\\".to_owned();
        text.push_str(&"x".repeat(65536 - 4 - empty.len() - 9));
        let logs = |text| Response::Logs {
            version: 1,
            request_id: "r".into(),
            text,
            truncated: false,
        };
        let res = logs(text.clone());
        let mut encoded = encode_response(&res).unwrap();
        assert_eq!(encoded.len(), 65536);
        assert_eq!(decode_response(&encoded).unwrap(), res);
        encoded.push(b' ');
        encoded[..4].copy_from_slice(&65533u32.to_le_bytes());
        assert_eq!(decode_response(&encoded), Err(WireError::Length));
        text.push('x');
        assert_eq!(encode_response(&logs(text)), Err(WireError::Length));
    }
}
