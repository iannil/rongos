//! 需求侧三专家多 Agent 协作模板与国军标合规/脱敏引擎。
//!
//! 对应全蓝图规格 §3 与参考蓝图图 2/3/6/9：
//! - `ReqSpecialist`：`req-governance`（需求治理）、`req-doc`（文档生成/438C）、`req-planner`（规划拆分/影响分析）
//! - `desensitize_check`：发布前与低代码输出脱敏扫描（绝不回显命中的完整密钥）
//! - `gjb438c_outline`：生成 GJB438C 软件需求规格说明骨架
//! - `gjb5000b_audit`：核验 GJB5000B 过程合规证据项并返回通过/缺失清单

use crate::roles::{RoleKind, Stage};
use abi::Quota;
use serde::{Deserialize, Serialize};

/// 需求侧三专家子角色（细化单一 `ai-req`，不破坏既有 `RoleKind` 穷举匹配）。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ReqSpecialist {
    /// 需求治理专家：规范性、重复与冲突需求检测
    Governance,
    /// 文档生成专家：GJB438C / 需求文档合规生成
    Doc,
    /// 需求规划专家：拆分、排期与变更影响分析
    Planner,
}

impl ReqSpecialist {
    pub fn as_label(self) -> &'static str {
        match self {
            ReqSpecialist::Governance => "req-governance",
            ReqSpecialist::Doc => "req-doc",
            ReqSpecialist::Planner => "req-planner",
        }
    }

    pub fn parent_role(self) -> RoleKind {
        RoleKind::AiReq
    }

    pub fn stage(self) -> Stage {
        Stage::ProjectMgmt
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ReqSpecialistProfile {
    pub specialist: ReqSpecialist,
    pub label: String,
    pub allowed_slots: Vec<String>,
    pub default_quota: Quota,
    pub system_focus: String,
}

pub fn req_specialist_profile(specialist: ReqSpecialist) -> ReqSpecialistProfile {
    let base_quota = Quota {
        cpu_ms: 500,
        mem_bytes: 256 * 1024 * 1024,
        wall_ms: 120_000,
        tokens: 20_000,
        pids_max: 16,
        disk_bytes: 16 * 1024 * 1024,
    };
    match specialist {
        ReqSpecialist::Governance => ReqSpecialistProfile {
            specialist,
            label: specialist.as_label().into(),
            allowed_slots: vec!["kb.docs".into(), "pm.issue".into()],
            default_quota: base_quota,
            system_focus: "审查需求规范性，识别重复需求与相互冲突的约束条件。".into(),
        },
        ReqSpecialist::Doc => ReqSpecialistProfile {
            specialist,
            label: specialist.as_label().into(),
            allowed_slots: vec!["kb.docs".into(), "doc.gjb438c".into()],
            default_quota: base_quota,
            system_focus: "依据需求资产库与模板生成符合 GJB438C 的结构化文档。".into(),
        },
        ReqSpecialist::Planner => ReqSpecialistProfile {
            specialist,
            label: specialist.as_label().into(),
            allowed_slots: vec!["pm.issue".into(), "metrics.query".into()],
            default_quota: base_quota,
            system_focus: "拆解任务树、评估变更影响范围并给出迭代作业调度建议。".into(),
        },
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SensitiveKind {
    ApiKey,
    PrivateKey,
    BearerToken,
    CnMobile,
    CnIdCard,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SensitiveHit {
    pub line: usize,
    pub kind: SensitiveKind,
    pub summary: String,
}

/// 扫描文本中的疑似敏感信息；仅输出行号与类别，绝不回显明文密钥。
pub fn desensitize_check(text: &str) -> Vec<SensitiveHit> {
    let mut hits = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let ln = idx + 1;
        let lower = line.to_ascii_lowercase();
        if line.contains("BEGIN PRIVATE KEY") || line.contains("BEGIN RSA PRIVATE KEY") {
            hits.push(SensitiveHit {
                line: ln,
                kind: SensitiveKind::PrivateKey,
                summary: "检测到私钥 PEM 头".into(),
            });
        }
        if lower.contains("authorization: bearer ") {
            hits.push(SensitiveHit {
                line: ln,
                kind: SensitiveKind::BearerToken,
                summary: "检测到明文 Bearer 令牌头".into(),
            });
        }
        if contains_api_key_token(line) {
            hits.push(SensitiveHit {
                line: ln,
                kind: SensitiveKind::ApiKey,
                summary: "检测到疑似明文 API Key（sk-/AKIA）".into(),
            });
        }
        if contains_digit_run(line, 11, |s| s.starts_with('1') && matches!(s.as_bytes()[1], b'3'..=b'9')) {
            hits.push(SensitiveHit {
                line: ln,
                kind: SensitiveKind::CnMobile,
                summary: "检测到疑似中国大陆手机号".into(),
            });
        }
        if contains_cn_id(line) {
            hits.push(SensitiveHit {
                line: ln,
                kind: SensitiveKind::CnIdCard,
                summary: "检测到疑似 18 位身份证号".into(),
            });
        }
    }
    hits
}

fn contains_api_key_token(line: &str) -> bool {
    line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
        .any(|tok| (tok.starts_with("sk-") && tok.len() >= 16) || (tok.starts_with("AKIA") && tok.len() >= 16))
}

fn contains_digit_run(line: &str, len: usize, pred: impl Fn(&str) -> bool) -> bool {
    line.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|tok| tok.len() == len && tok.bytes().all(|b| b.is_ascii_digit()) && pred(tok))
}

fn contains_cn_id(line: &str) -> bool {
    line.split(|c: char| !c.is_ascii_alphanumeric()).any(|tok| {
        tok.len() == 18
            && tok.as_bytes()[..17].iter().all(|b| b.is_ascii_digit())
            && (tok.as_bytes()[17].is_ascii_digit() || tok.as_bytes()[17] == b'X' || tok.as_bytes()[17] == b'x')
    })
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SrsInput {
    pub work_item_id: String,
    pub space_id: String,
    pub title: String,
    pub description: String,
    #[serde(default)]
    pub interfaces: Vec<String>,
    #[serde(default)]
    pub acceptance_criteria: Vec<String>,
}

/// 生成 GJB438C 软件需求规格说明（SRS）结构化 Markdown 骨架。
pub fn gjb438c_outline(input: &SrsInput) -> String {
    let ifaces = if input.interfaces.is_empty() {
        "- 待补充外部与内部接口清单".to_string()
    } else {
        input.interfaces.iter().map(|i| format!("- `{i}`")).collect::<Vec<_>>().join("\n")
    };
    let criteria = if input.acceptance_criteria.is_empty() {
        "- 待补充可量化合格性检验判据".to_string()
    } else {
        input.acceptance_criteria.iter().map(|c| format!("- {c}")).collect::<Vec<_>>().join("\n")
    };
    format!(
        "# 软件需求规格说明（GJB438C 骨架）\n\n\
         - 工单编号：`{}`\n\
         - 所属空间：`{}`\n\
         - 文档标题：{}\n\n\
         ## 1. 范围\n\n{}\n\n\
         ## 2. 引用文档\n\n- GJB 438C / GJB 5000B 过程规范\n- RongOS 空间规制与安全基线\n\n\
         ## 3. 需求规定\n\n### 3.1 功能与接口需求\n{}\n\n\
         ### 3.2 安全与运行环境\n- 默认启用沙箱隔离（cgroup v2 / namespaces / seccomp）与密钥文件 0600 隔离。\n\n\
         ## 4. 合格性规定（验收准则）\n{}\n",
        input.work_item_id, input.space_id, input.title, input.description, ifaces, criteria
    )
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Gjb5000bEvidence {
    pub req_reviewed: bool,
    pub design_reviewed: bool,
    pub tests_passed: bool,
    pub secret_scan_clean: bool,
    pub sbom_generated: bool,
    pub rollback_verified: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Gjb5000bReport {
    pub passed: bool,
    pub score_pct: u8,
    pub missing_items: Vec<String>,
}

/// 核验 GJB5000B 过程合规证据项。
pub fn gjb5000b_audit(ev: &Gjb5000bEvidence) -> Gjb5000bReport {
    let checks = [
        (ev.req_reviewed, "需求评审结论（req-governance / req-doc）"),
        (ev.design_reviewed, "架构设计评审结论（4A / 审批门禁）"),
        (ev.tests_passed, "自动化质量验证报告（单元 / 集成）"),
        (ev.secret_scan_clean, "敏感信息与脱敏扫描零命中"),
        (ev.sbom_generated, "供应链 SBOM / 漏洞扫描记录"),
        (ev.rollback_verified, "发布回滚预案与演练证据（A/B）"),
    ];
    let mut missing = Vec::new();
    let mut ok = 0u32;
    for (present, label) in checks {
        if present {
            ok += 1;
        } else {
            missing.push(label.to_string());
        }
    }
    let score_pct = ((ok * 100) / (checks.len() as u32)) as u8;
    Gjb5000bReport {
        passed: missing.is_empty(),
        score_pct,
        missing_items: missing,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn req_specialists_cover_governance_doc_and_planner() {
        for sp in [ReqSpecialist::Governance, ReqSpecialist::Doc, ReqSpecialist::Planner] {
            let p = req_specialist_profile(sp);
            assert_eq!(p.specialist, sp);
            assert_eq!(sp.stage(), Stage::ProjectMgmt);
            assert_eq!(sp.parent_role(), RoleKind::AiReq);
            assert!(!p.allowed_slots.is_empty());
        }
    }

    #[test]
    fn desensitize_detects_secrets_without_echoing_them() {
        let fake_key = "sk-1234567890abcdef1234567890";
        let sample = format!(
            "ok line\napi={fake_key}\nAuthorization: Bearer topsecret\nphone=13800138000\nid=11010119900101123X\n-----BEGIN PRIVATE KEY-----\n"
        );
        let hits = desensitize_check(&sample);
        assert_eq!(hits.len(), 5, "{hits:?}");
        for h in &hits {
            assert!(!h.summary.contains(fake_key), "不得回显明文密钥");
            assert!(!h.summary.contains("topsecret"), "不得回显明文令牌");
        }
        assert!(desensitize_check("clean text only").is_empty());
    }

    #[test]
    fn gjb438c_and_gjb5000b_work_deterministically() {
        let doc = gjb438c_outline(&SrsInput {
            work_item_id: "REQ-1".into(),
            space_id: "dept-a".into(),
            title: "边缘网关".into(),
            description: "支持离线推理".into(),
            interfaces: vec!["sensor.read@1".into()],
            acceptance_criteria: vec!["断网冷启成功".into()],
        });
        assert!(doc.contains("GJB438C"));
        assert!(doc.contains("sensor.read@1"));
        assert!(doc.contains("断网冷启成功"));

        let partial = gjb5000b_audit(&Gjb5000bEvidence {
            req_reviewed: true,
            design_reviewed: true,
            tests_passed: true,
            ..Default::default()
        });
        assert!(!partial.passed);
        assert_eq!(partial.score_pct, 50);
        assert_eq!(partial.missing_items.len(), 3);

        let full = gjb5000b_audit(&Gjb5000bEvidence {
            req_reviewed: true,
            design_reviewed: true,
            tests_passed: true,
            secret_scan_clean: true,
            sbom_generated: true,
            rollback_verified: true,
        });
        assert!(full.passed);
        assert_eq!(full.score_pct, 100);
        assert!(full.missing_items.is_empty());
    }
}
