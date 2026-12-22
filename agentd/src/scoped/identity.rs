//! 系统侧授权快照。调用方负责核验进程来源、持久高水位和可信时钟。

use super::wire::{object_only, valid_id, Limits};
use serde::de::{value::MapAccessDeserializer, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::HashSet;
use std::fmt;

object_only! {
    #[serde(deny_unknown_fields)]
    pub struct ProcessIdentity {
        pub boot_id: String,
        pub pid: u32,
        pub start_ticks: u64,
        pub unit_instance: String,
        pub cgroup: String,
    }
}

object_only! {
    #[serde(deny_unknown_fields)]
    pub struct GrantRecord {
        pub principal: String,
        pub uid: u32,
        pub epoch: u64,
        pub expires_ms: u64,
        pub scope: String,
        pub service_instance: ProcessIdentity,
        pub actions: Vec<String>,
        pub template_ids: Vec<String>,
        pub limits: Limits,
    }
}

impl ProcessIdentity {
    /// 只检查格式，来源和存活性由服务端独立核实。按原始路径检查，避免折叠点段和重斜线。
    pub fn valid(&self) -> bool {
        valid_id(&self.boot_id)
            && valid_id(&self.unit_instance)
            && (1..=i32::MAX as u32).contains(&self.pid)
            && self.start_ticks != 0
            && self.cgroup.len() < 4096
            && !self.cgroup.chars().any(char::is_control)
            && self.cgroup.strip_prefix('/').is_some_and(|path| {
                path.split('/')
                    .all(|part| part.len() <= 255 && !matches!(part, "" | "." | ".."))
            })
    }
}

/// 写者可在 GrantRecord 上分配代次。快照仅提供只读字段，校验时间不落盘。
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct Grant {
    record: GrantRecord,
    #[serde(skip)]
    checked_at: Option<u64>,
}

impl std::ops::Deref for Grant {
    type Target = GrantRecord;
    fn deref(&self) -> &GrantRecord {
        &self.record
    }
}

impl Grant {
    /// 仅检查该快照的动作和模板范围。须与同次 authorize 及目标归属、恢复限制取交集。
    pub fn allows(&self, action: &str, template_id: Option<&str>) -> bool {
        self.checked_at.is_some()
            && self.actions.iter().any(|a| a == action)
            && match (action, template_id) {
                ("list" | "info" | "logs", None) => true,
                ("spawn", Some(id)) => self.template_ids.iter().any(|t| t == id),
                _ => false,
            }
    }
}

impl GrantRecord {
    /// v1 摘要使用声明顺序的紧凑 JSON，保留数组顺序，覆盖全部持久字段。
    /// 此方法只计算摘要，不能替代 [`Self::validate_history`] 对记录的校验。
    pub fn digest(&self) -> serde_json::Result<String> {
        Ok(abi::sha256::sha256_hex(&serde_json::to_vec(self)?))
    }

    /// 历史记录只检查结构。过期记录仍可对账，不据此授予权限。
    pub fn validate_history(&self) -> Result<(), &'static str> {
        if !valid_id(&self.principal)
            || !valid_id(&self.scope)
            || matches!(self.uid, 0 | u32::MAX)
            || self.epoch == 0
            || matches!(self.expires_ms, 0 | u64::MAX)
            || !self.service_instance.valid()
            || !self.limits.valid()
        {
            return Err("invalid grant record");
        }
        let mut actions = HashSet::new();
        if self.actions.is_empty()
            || !self.actions.iter().all(|s| {
                matches!(s.as_str(), "list" | "info" | "logs" | "spawn")
                    && actions.insert(s.as_str())
            })
        {
            return Err("invalid actions");
        }
        let mut templates = HashSet::new();
        if (actions.contains("spawn") && self.template_ids.is_empty())
            || !self
                .template_ids
                .iter()
                .all(|id| valid_id(id) && templates.insert(id))
        {
            return Err("invalid templates");
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for Grant {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let record = GrantRecord::deserialize(d)?;
        record
            .validate_history()
            .map_err(serde::de::Error::custom)?;
        Ok(Self {
            record,
            checked_at: None,
        })
    }
}

/// 由系统管理者独立提供，不从授权记录推导。
pub struct Policy {
    reserved: HashSet<u32>,
    templates: HashSet<String>,
}

impl Policy {
    pub fn new(
        daemon_uid: u32,
        worker_uid: u32,
        reserved: &[u32],
        approved: &[&str],
    ) -> Result<Self, &'static str> {
        let mut uids = HashSet::from([0, daemon_uid, worker_uid]);
        uids.extend(reserved);
        let mut templates = HashSet::new();
        if worker_uid == 0
            || uids.contains(&u32::MAX)
            || !approved
                .iter()
                .all(|id| valid_id(id) && templates.insert((*id).to_owned()))
        {
            return Err("invalid policy");
        }
        Ok(Self {
            reserved: uids,
            templates,
        })
    }

    /// 须传入全部当前记录。无法确认时基时传 None，任何一项失败均不返回快照。
    pub fn validate_current(
        &self,
        records: &[GrantRecord],
        now_ms: Option<u64>,
    ) -> Result<Vec<Grant>, &'static str> {
        let now = now_ms.filter(|&t| t != 0).ok_or("unverified clock")?;
        if records.is_empty() {
            return Err("missing grants");
        }
        let mut principals = HashSet::new();
        let mut uids = HashSet::new();
        let mut epochs = HashSet::new();
        let mut grants = Vec::new();
        for record in records {
            record.validate_history()?;
            if !principals.insert(&record.principal)
                || !uids.insert(record.uid)
                || !epochs.insert(record.epoch)
            {
                return Err("conflicting grants");
            }
            if self.reserved.contains(&record.uid)
                || record.expires_ms <= now
                || record
                    .template_ids
                    .iter()
                    .any(|id| !self.templates.contains(id))
            {
                return Err("invalid grant");
            }
            grants.push(Grant {
                record: record.clone(),
                checked_at: Some(now),
            });
        }
        Ok(grants)
    }
}

/// 对已独立核实的内核对端与当前授权做逐请求比对。
pub fn authorize(
    grant: &Grant,
    peer: &ProcessIdentity,
    uid: u32,
    now_ms: u64,
    revoked_through: u64,
) -> bool {
    grant.checked_at.is_some_and(|checked| now_ms >= checked)
        && uid != 0
        && uid == grant.uid
        && grant.epoch > revoked_through
        && now_ms < grant.expires_ms
        && grant.service_instance == *peer
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> GrantRecord {
        GrantRecord {
            principal: "service-a".into(),
            uid: 1001,
            epoch: 7,
            expires_ms: 100,
            scope: "area-1".into(),
            service_instance: ProcessIdentity {
                boot_id: "b".into(),
                pid: 23,
                start_ticks: 9,
                unit_instance: "u".into(),
                cgroup: "/a".into(),
            },
            actions: vec!["list".into(), "spawn".into()],
            template_ids: vec!["probe".into()],
            limits: Limits {
                cpu_ms: 50,
                mem_bytes: 67108864,
                pids_max: 1,
                wall_ms: 1000,
            },
        }
    }

    fn policy() -> Policy {
        Policy::new(10, 20, &[30], &["probe", "other"]).unwrap()
    }

    fn current(r: GrantRecord) -> Grant {
        policy().validate_current(&[r], Some(90)).unwrap().remove(0)
    }

    #[test]
    fn malformed_fields_fail_even_when_peer_would_match() {
        use serde_json::json;
        let base = json!(record());
        for (path, bad) in [
            ("/principal", json!("")),
            ("/scope", json!("../a")),
            ("/scope", json!("x".repeat(65))),
            ("/uid", json!(0)),
            ("/uid", json!(u32::MAX)),
            ("/epoch", json!(0)),
            ("/expires_ms", json!(0)),
            ("/expires_ms", json!(u64::MAX)),
            ("/service_instance/boot_id", json!("")),
            ("/service_instance/boot_id", json!("b".repeat(65))),
            ("/service_instance/unit_instance", json!("u/x")),
            ("/service_instance/unit_instance", json!("")),
            ("/service_instance/pid", json!(0)),
            ("/service_instance/pid", json!(u32::MAX)),
            ("/service_instance/start_ticks", json!(0)),
            ("/actions", json!([])),
            ("/actions", json!(["list", "list"])),
            ("/actions", json!(["list", "wait"])),
            ("/actions", json!(["*"])),
            ("/template_ids", json!([])),
            ("/template_ids", json!(["probe", "probe"])),
            ("/template_ids", json!(["."])),
            ("/limits/cpu_ms", json!(0)),
            ("/limits/mem_bytes", json!(0)),
            ("/limits/pids_max", json!(0)),
            ("/limits/wall_ms", json!(0)),
        ] {
            let mut input = base.clone();
            *input.pointer_mut(path).unwrap() = bad;
            let r = serde_json::from_value(input.clone()).unwrap();
            assert!(policy().validate_current(&[r], Some(90)).is_err(), "{path}");
            assert!(serde_json::from_value::<Grant>(input).is_err(), "{path}");
        }
    }

    #[test]
    fn cgroup_must_be_a_canonical_absolute_child() {
        for path in [
            "", "/", "a", "//a", "/a/", "/a//b", "/./a", "/a/..", "/a\0b", "/a\nb",
        ] {
            let mut r = record();
            r.service_instance.cgroup = path.into();
            assert!(
                policy().validate_current(&[r], Some(90)).is_err(),
                "{path:?}"
            );
        }
        let mut r = record();
        r.service_instance.cgroup = "/system.slice/a.service".into();
        current(r);
    }

    #[test]
    fn trusted_reservations_and_approvals_are_mandatory() {
        assert!(Policy::new(0, 0, &[], &[]).is_err());
        assert!(Policy::new(0, 20, &[], &["../probe"]).is_err());
        assert!(Policy::new(0, 20, &[], &["probe", "probe"]).is_err());
        for uid in [0, 10, 20, 30] {
            assert!(policy()
                .validate_current(&[GrantRecord { uid, ..record() }], Some(90))
                .is_err());
        }
        let mut r = record();
        r.template_ids.push("unapproved".into());
        assert!(policy().validate_current(&[r], Some(90)).is_err());
        let read_policy = Policy::new(0, 20, &[], &[]).unwrap();
        assert!(read_policy.validate_current(&[record()], Some(90)).is_err());
        let mut r = record();
        r.actions = vec!["logs".into()];
        r.template_ids.clear();
        assert!(read_policy.validate_current(&[r], Some(90)).is_ok());
    }

    #[test]
    fn current_batch_requires_clock_and_distinct_principal_uid_epoch() {
        let p = policy();
        for now in [None, Some(0), Some(100), Some(101)] {
            assert!(p.validate_current(&[record()], now).is_err());
        }
        assert!(p.validate_current(&[], Some(90)).is_err());
        let b = GrantRecord {
            principal: "service-b".into(),
            uid: 1002,
            epoch: 8,
            ..record()
        };
        assert_eq!(
            p.validate_current(&[record(), b.clone()], Some(90))
                .unwrap()
                .len(),
            2
        );
        for bad in [
            GrantRecord {
                principal: "service-a".into(),
                ..b.clone()
            },
            GrantRecord {
                uid: 1001,
                ..b.clone()
            },
            GrantRecord { epoch: 7, ..b },
        ] {
            assert!(p.validate_current(&[record(), bad], Some(90)).is_err());
        }
        let mut draft = GrantRecord {
            epoch: 0,
            ..record()
        };
        draft.epoch = 8;
        assert_eq!(current(draft).epoch, 8);
    }

    const JSON: &str = r#"{"principal":"service-a","uid":1001,"epoch":7,"expires_ms":100,"scope":"area-1","service_instance":{"boot_id":"b","pid":23,"start_ticks":9,"unit_instance":"u","cgroup":"/a"},"actions":["list","spawn"],"template_ids":["probe"],"limits":{"cpu_ms":50,"mem_bytes":67108864,"pids_max":1,"wall_ms":1000}}"#;

    #[test]
    fn closed_objects_only_at_every_depth() {
        for bad in [
            JSON.replace("\"uid\":1001", "\"uid\":1001,\"uid\":1001"),
            JSON.replace("\"uid\":1001", "\"uid\":1001,\"checked_at\":90"),
            JSON.replace("\"pid\":23", "\"pid\":23,\"pid\":23"),
            JSON.replace("\"pid\":23", "\"pid\":23,\"owner\":true"),
            JSON.replace("\"cpu_ms\":50", "\"cpu_ms\":50,\"cpu_ms\":50"),
            JSON.replace("\"cpu_ms\":50", "\"cpu_ms\":50,\"extra\":1"),
            JSON.replace("\"epoch\":7,", ""),
            JSON.replace(r#"{"boot_id":"b","pid":23,"start_ticks":9,"unit_instance":"u","cgroup":"/a"}"#, r#"["b",23,9,"u","/a"]"#),
            JSON.replace(r#"{"cpu_ms":50,"mem_bytes":67108864,"pids_max":1,"wall_ms":1000}"#, "[50,67108864,1,1000]"),
            r#"["service-a",1001,7,100,"area-1",{"boot_id":"b","pid":23,"start_ticks":9,"unit_instance":"u","cgroup":"/a"},["list","spawn"],["probe"],{"cpu_ms":50,"mem_bytes":67108864,"pids_max":1,"wall_ms":1000}]"#.into(),
        ] {
            assert!(serde_json::from_str::<GrantRecord>(&bad).is_err());
            assert!(serde_json::from_str::<Grant>(&bad).is_err());
        }
    }

    #[test]
    fn history_roundtrip_preserves_digest_but_never_grants_access() {
        let grant = current(record());
        let bytes = serde_json::to_string(&grant).unwrap();
        assert_eq!(bytes, JSON);
        let history: Grant = serde_json::from_str(&bytes).unwrap();
        assert_eq!(*history, *grant);
        assert!(!authorize(&history, &history.service_instance, 1001, 99, 0));
        assert!(!history.allows("list", None));
        assert!(history.validate_history().is_ok());
        assert!(policy()
            .validate_current(std::slice::from_ref(&*history), Some(100))
            .is_err());
        let reserved: Grant = serde_json::from_str(&JSON.replace("1001", "20")).unwrap();
        assert!(!authorize(&reserved, &reserved.service_instance, 20, 99, 0));
        assert!(!reserved.allows("spawn", Some("probe")));
        let digest = grant.digest().unwrap();
        assert_eq!(
            digest,
            "cf05505a82b21456ebf0bfffc7547bc99fd68bae407710d1e44b223ca7c89185"
        );
        let reordered: Grant = serde_json::from_str(
            &JSON.replace(r#""uid":1001,"epoch":7"#, r#""epoch":7, "uid":1001"#),
        )
        .unwrap();
        assert_eq!(reordered.digest().unwrap(), digest);
        let mut changed = record();
        changed.limits.wall_ms += 1;
        assert_ne!(changed.digest().unwrap(), digest);
    }

    #[test]
    fn only_exact_actions_and_explicit_spawn_templates_are_allowed() {
        let grant = current(record());
        assert!(grant.allows("list", None));
        assert!(grant.allows("spawn", Some("probe")));
        assert!(!grant.allows("spawn", None));
        assert!(!grant.allows("spawn", Some("other")));
        assert!(!grant.allows("list", Some("probe")));
        for action in ["info", "logs", "wait", "kill_tree", "LIST", "list ", "*"] {
            assert!(!grant.allows(action, None));
        }
        for action in ["list", "info", "logs"] {
            let g = current(GrantRecord {
                actions: vec![action.into()],
                ..record()
            });
            assert!(g.allows(action, None));
            assert!(!g.allows("spawn", Some("probe")));
        }
    }

    #[test]
    fn pid_alone_is_not_an_instance() {
        let grant = current(record());
        let a = &grant.service_instance;
        assert!(authorize(&grant, a, 1001, 99, 6));
        for peer in [
            ProcessIdentity {
                boot_id: "c".into(),
                ..a.clone()
            },
            ProcessIdentity {
                pid: 24,
                ..a.clone()
            },
            ProcessIdentity {
                start_ticks: 10,
                ..a.clone()
            },
            ProcessIdentity {
                unit_instance: "v".into(),
                ..a.clone()
            },
            ProcessIdentity {
                cgroup: "/b".into(),
                ..a.clone()
            },
        ] {
            assert!(!authorize(&grant, &peer, 1001, 99, 6));
        }
        for (uid, now, revoked) in [
            (0, 99, 0),
            (1002, 99, 0),
            (1001, 0, 0),
            (1001, 89, 0),
            (1001, 100, 0),
            (1001, 101, 0),
            (1001, 99, 7),
            (1001, 99, 8),
        ] {
            assert!(!authorize(&grant, a, uid, now, revoked));
        }
    }
}
