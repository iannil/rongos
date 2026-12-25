//! 11 册嵌入式产线固件证据契约：
//! 生成（模型摘要 + 生成器版本）、交叉编译（源码提交 / 工具链 / 编译参数 / 目标架构）、
//! 仿真与实板四类证据分别登记。镜像摘要与试验板板号是证据之间的关联键：
//! 仿真与实板记录只认已在同组织同空间登记过的镜像；实板记录只认已授权的试验板。
//! 错架构（声明目标架构与 ELF 实测架构不符）与未授权试验板在登记时即被拒绝。
//! `boot-reverted` 预留给 11.3 的启动失败回退记录。

use crate::firmware_proof;
use crate::ids::is_safe_id;
use crate::provenance::ToolIdentity;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// 归档标签（验收路径 C）：正常 `hil`、拒绝 `wrong-target`、恢复 `boot-reverted`。
pub const AUDIT_LABEL_HIL: &str = "hil";
pub const AUDIT_LABEL_WRONG_TARGET: &str = "wrong-target";
pub const AUDIT_LABEL_BOOT_REVERTED: &str = "boot-reverted";
/// 固件证据登记（非归档标签）及其它拒绝前缀。
pub const AUDIT_LABEL_FIRMWARE: &str = "firmware";
/// 资格闸门未通过（待验 / 未通过）时审计用的标签（非归档三标签）。
pub const AUDIT_LABEL_FIRMWARE_PENDING: &str = "firmware-pending";
pub const AUDIT_LABEL_FIRMWARE_FAILED: &str = "firmware-failed";
pub const AUDIT_LABEL_BOARD_UNAUTHORIZED: &str = "board-unauthorized";
pub const AUDIT_LABEL_IMAGE_UNKNOWN: &str = "image-unknown";

const MAX_FIRMWARE_TEXT_BYTES: usize = 256;
const MAX_SOURCE_COMMIT_BYTES: usize = 128;
const MAX_SERIAL_BYTES: usize = 128;
const MAX_COMPILE_ARGS: usize = 64;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum FirmwareArch {
    Aarch64,
    X86_64,
}

impl FirmwareArch {
    pub fn as_str(self) -> &'static str {
        match self {
            FirmwareArch::Aarch64 => "aarch64",
            FirmwareArch::X86_64 => "x86_64",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "aarch64" => Some(FirmwareArch::Aarch64),
            "x86_64" => Some(FirmwareArch::X86_64),
            _ => None,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FirmwareBuild {
    pub build_id: String,
    pub organization: String,
    pub space_id: String,
    pub model_digest: String,
    pub generator: ToolIdentity,
    pub source_commit: String,
    pub toolchain: ToolIdentity,
    pub compile_args: Vec<String>,
    pub target_arch: FirmwareArch,
    pub elf_arch: FirmwareArch,
    pub image_digest: String,
    pub by: String,
    pub at_ms: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FirmwareSim {
    pub sim_id: String,
    pub organization: String,
    pub space_id: String,
    pub image_digest: String,
    pub emulator: ToolIdentity,
    pub scenario: String,
    pub passed: bool,
    pub evidence_digest: String,
    pub by: String,
    pub at_ms: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FirmwareBoard {
    pub record_id: String,
    pub organization: String,
    pub space_id: String,
    pub image_digest: String,
    pub board_serial: String,
    pub unit_passed: bool,
    pub integration_passed: bool,
    pub device_receipt: String,
    pub by: String,
    pub at_ms: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TestBoard {
    pub board_serial: String,
    pub organization: String,
    pub space_id: String,
    pub model: String,
    pub authorized_by: String,
    pub at_ms: u64,
}

/// 资格闸门判定结果（11.2）：同一镜像 + 板号，仿真与实板分别出结果，任一设备缺席保持待验。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FirmwareQualification {
    pub image_digest: String,
    pub board_serial: String,
    pub qualified: bool,
    pub pending: bool,                 // 任一设备缺席（无仿真记录或无该板实板记录）
    pub sim_evidence_id: Option<String>,   // 该镜像最新的仿真记录 ID
    pub board_evidence_id: Option<String>, // 该镜像 + 板号最新的实板记录 ID
    pub fault: Option<String>,             // 未通过原因（待验或通过时为 None）
}

/// 固件证据清单（11.2）：按镜像摘要列出该组织空间内的构建 / 仿真 / 实板记录。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FirmwareEvidence {
    pub image_digest: String,
    pub build: Option<FirmwareBuild>,  // 该镜像最新一条构建记录
    pub sims: Vec<FirmwareSim>,        // 按 sim_id 字典序
    pub boards: Vec<FirmwareBoard>,    // 按 record_id 字典序
}

/// 固件证据 WAL 内层枚举：镜像 store 写方法；重放与写路径共用 `FirmwareStore::apply_op`。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum FirmwareWalOp {
    RecordTestBoard(TestBoard),
    RecordBuild(FirmwareBuild),
    RecordSim(FirmwareSim),
    RecordBoard(FirmwareBoard),
}

/// 授权试验板与构建 / 仿真 / 实板证据台账。
#[derive(Default, Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FirmwareStore {
    #[serde(default)]
    pub test_boards: BTreeMap<String, TestBoard>,
    #[serde(default)]
    pub builds: BTreeMap<String, FirmwareBuild>,
    #[serde(default)]
    pub sims: BTreeMap<String, FirmwareSim>,
    #[serde(default)]
    pub boards: BTreeMap<String, FirmwareBoard>,
}

fn check_text(what: &str, value: &str, max: usize) -> Result<(), String> {
    if value.trim().is_empty() {
        return Err(format!("{what}不能为空"));
    }
    if value.len() > max {
        return Err(format!("{what}超过 {max} 字节上限"));
    }
    Ok(())
}

fn check_id(what: &str, value: &str) -> Result<(), String> {
    if !is_safe_id(value, 64) {
        return Err(format!(
            "{what}非法（须为小写字母数字与 . _ -，≤64 字节，不含 ..）: {value:?}"
        ));
    }
    Ok(())
}

/// 试验板板号：非空 ≤ 128 字节，字节集 `[A-Za-z0-9._-]`，不含 `..`。
fn valid_serial(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > MAX_SERIAL_BYTES || s.contains("..") {
        return false;
    }
    b.iter()
        .copied()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

impl TestBoard {
    pub fn validate(&self) -> Result<(), String> {
        if !valid_serial(&self.board_serial) {
            return Err(format!(
                "试验板板号非法（须为字母数字与 . _ -，≤{MAX_SERIAL_BYTES} 字节，不含 ..）: {:?}",
                self.board_serial
            ));
        }
        check_text("试验板所属组织", &self.organization, MAX_FIRMWARE_TEXT_BYTES)?;
        check_text("试验板所属空间", &self.space_id, MAX_FIRMWARE_TEXT_BYTES)?;
        check_text("试验板型号", &self.model, MAX_FIRMWARE_TEXT_BYTES)?;
        Ok(())
    }
}

impl FirmwareBuild {
    pub fn validate(&self) -> Result<(), String> {
        check_id("固件构建 ID", &self.build_id)?;
        check_text("固件构建所属组织", &self.organization, MAX_FIRMWARE_TEXT_BYTES)?;
        check_text("固件构建所属空间", &self.space_id, MAX_FIRMWARE_TEXT_BYTES)?;
        check_text("模型摘要", &self.model_digest, MAX_FIRMWARE_TEXT_BYTES)?;
        self.generator
            .validate()
            .map_err(|e| format!("生成器工具身份非法: {e}"))?;
        check_text("源码提交", &self.source_commit, MAX_SOURCE_COMMIT_BYTES)?;
        self.toolchain
            .validate()
            .map_err(|e| format!("工具链工具身份非法: {e}"))?;
        if self.compile_args.len() > MAX_COMPILE_ARGS {
            return Err(format!(
                "编译参数超过 {MAX_COMPILE_ARGS} 项上限（实为 {} 项）",
                self.compile_args.len()
            ));
        }
        for arg in &self.compile_args {
            check_text("编译参数", arg, MAX_FIRMWARE_TEXT_BYTES)?;
        }
        check_text("固件镜像摘要", &self.image_digest, MAX_FIRMWARE_TEXT_BYTES)?;
        if self.target_arch != self.elf_arch {
            return Err(format!(
                "{AUDIT_LABEL_WRONG_TARGET}: ELF 实测架构 {} 与声明目标架构 {} 不符",
                self.elf_arch.as_str(),
                self.target_arch.as_str()
            ));
        }
        Ok(())
    }
}

impl FirmwareSim {
    pub fn validate(&self) -> Result<(), String> {
        check_id("仿真记录 ID", &self.sim_id)?;
        check_text("仿真所属组织", &self.organization, MAX_FIRMWARE_TEXT_BYTES)?;
        check_text("仿真所属空间", &self.space_id, MAX_FIRMWARE_TEXT_BYTES)?;
        check_text("仿真镜像摘要", &self.image_digest, MAX_FIRMWARE_TEXT_BYTES)?;
        self.emulator
            .validate()
            .map_err(|e| format!("仿真器工具身份非法: {e}"))?;
        check_text("仿真场景", &self.scenario, MAX_FIRMWARE_TEXT_BYTES)?;
        check_text("仿真证据摘要", &self.evidence_digest, MAX_FIRMWARE_TEXT_BYTES)?;
        Ok(())
    }
}

impl FirmwareBoard {
    pub fn validate(&self) -> Result<(), String> {
        check_id("实板验收记录 ID", &self.record_id)?;
        check_text("实板验收所属组织", &self.organization, MAX_FIRMWARE_TEXT_BYTES)?;
        check_text("实板验收所属空间", &self.space_id, MAX_FIRMWARE_TEXT_BYTES)?;
        check_text("实板验收镜像摘要", &self.image_digest, MAX_FIRMWARE_TEXT_BYTES)?;
        if !valid_serial(&self.board_serial) {
            return Err(format!(
                "试验板板号非法（须为字母数字与 . _ -，≤{MAX_SERIAL_BYTES} 字节，不含 ..）: {:?}",
                self.board_serial
            ));
        }
        check_text("设备回执", &self.device_receipt, MAX_FIRMWARE_TEXT_BYTES)?;
        Ok(())
    }
}

impl FirmwareStore {
    fn image_registered(&self, organization: &str, space_id: &str, image_digest: &str) -> bool {
        self.builds.values().any(|b| {
            b.image_digest == image_digest
                && b.organization == organization
                && b.space_id == space_id
        })
    }

    pub fn record_test_board(&mut self, board: TestBoard) -> Result<(), String> {
        board.validate()?;
        if self.test_boards.contains_key(&board.board_serial) {
            return Err(format!("授权试验板已登记（重复板号）: {}", board.board_serial));
        }
        self.test_boards.insert(board.board_serial.clone(), board);
        Ok(())
    }

    pub fn record_build(&mut self, build: FirmwareBuild) -> Result<(), String> {
        build.validate()?;
        if self.builds.contains_key(&build.build_id) {
            return Err(format!("固件构建记录已登记（重复 build_id）: {}", build.build_id));
        }
        self.builds.insert(build.build_id.clone(), build);
        Ok(())
    }

    pub fn record_sim(&mut self, sim: FirmwareSim) -> Result<(), String> {
        sim.validate()?;
        if self.sims.contains_key(&sim.sim_id) {
            return Err(format!("仿真记录已登记（重复 sim_id）: {}", sim.sim_id));
        }
        if !self.image_registered(&sim.organization, &sim.space_id, &sim.image_digest) {
            return Err(format!(
                "{AUDIT_LABEL_IMAGE_UNKNOWN}: 镜像 {} 未在组织 {} 空间 {} 登记固件构建记录",
                sim.image_digest, sim.organization, sim.space_id
            ));
        }
        self.sims.insert(sim.sim_id.clone(), sim);
        Ok(())
    }

    pub fn record_board(&mut self, board: FirmwareBoard) -> Result<(), String> {
        board.validate()?;
        if self.boards.contains_key(&board.record_id) {
            return Err(format!("实板验收记录已登记（重复 record_id）: {}", board.record_id));
        }
        if !self.image_registered(&board.organization, &board.space_id, &board.image_digest) {
            return Err(format!(
                "{AUDIT_LABEL_IMAGE_UNKNOWN}: 镜像 {} 未在组织 {} 空间 {} 登记固件构建记录",
                board.image_digest, board.organization, board.space_id
            ));
        }
        let authorized = self
            .test_boards
            .get(&board.board_serial)
            .is_some_and(|tb| {
                tb.organization == board.organization && tb.space_id == board.space_id
            });
        if !authorized {
            return Err(format!(
                "{AUDIT_LABEL_BOARD_UNAUTHORIZED}: 试验板 {} 未获授权或不属于组织 {} 空间 {}",
                board.board_serial, board.organization, board.space_id
            ));
        }
        self.boards.insert(board.record_id.clone(), board);
        Ok(())
    }

    pub fn apply_op(&mut self, op: &FirmwareWalOp) -> Result<(), String> {
        match op {
            FirmwareWalOp::RecordTestBoard(board) => self.record_test_board(board.clone()),
            FirmwareWalOp::RecordBuild(build) => self.record_build(build.clone()),
            FirmwareWalOp::RecordSim(sim) => self.record_sim(sim.clone()),
            FirmwareWalOp::RecordBoard(board) => self.record_board(board.clone()),
        }
    }

    /// 11.2 资格判定：同一镜像 + 板号，仿真与实板分别出结果，任一设备缺席保持待验。
    /// 取每类记录中最新的（`at_ms` 最大；并列取 ID 字典序较大者）；资格本身交由
    /// `firmware_proof::qualified` 判定，这里只整理证据关联与给出待验/未通过原因。
    pub fn qualification(
        &self,
        organization: &str,
        space_id: &str,
        image_digest: &str,
        board_serial: &str,
    ) -> FirmwareQualification {
        let build = self
            .builds
            .values()
            .filter(|b| {
                b.organization == organization
                    && b.space_id == space_id
                    && b.image_digest == image_digest
            })
            .max_by(|a, b| (a.at_ms, a.build_id.as_str()).cmp(&(b.at_ms, b.build_id.as_str())));
        let sim = self
            .sims
            .values()
            .filter(|s| {
                s.organization == organization
                    && s.space_id == space_id
                    && s.image_digest == image_digest
            })
            .max_by(|a, b| (a.at_ms, a.sim_id.as_str()).cmp(&(b.at_ms, b.sim_id.as_str())));
        let board = self
            .boards
            .values()
            .filter(|b| {
                b.organization == organization
                    && b.space_id == space_id
                    && b.image_digest == image_digest
                    && b.board_serial == board_serial
            })
            .max_by(|a, b| (a.at_ms, a.record_id.as_str()).cmp(&(b.at_ms, b.record_id.as_str())));

        let sim_ok = sim
            .filter(|s| s.passed && !s.evidence_digest.trim().is_empty())
            .map(|_| image_digest);
        let hil_ok = board
            .filter(|b| {
                b.unit_passed
                    && b.integration_passed
                    && b.board_serial == board_serial
                    && !b.device_receipt.trim().is_empty()
            })
            .map(|_| (board_serial, image_digest));
        let qualified = build.is_some()
            && firmware_proof::qualified(image_digest, board_serial, sim_ok, hil_ok);

        let (pending, fault) = if qualified {
            (false, None)
        } else if build.is_none() {
            (
                false,
                Some(format!(
                    "镜像 {image_digest} 未在组织 {organization} 空间 {space_id} 登记固件构建记录"
                )),
            )
        } else if sim.is_none() || board.is_none() {
            (true, None)
        } else if let Some(s) = sim.filter(|s| !s.passed) {
            (
                false,
                Some(format!("仿真 {} 未通过（场景 {}）", s.sim_id, s.scenario)),
            )
        } else if let Some(b) = board.filter(|b| !(b.unit_passed && b.integration_passed)) {
            (
                false,
                Some(format!(
                    "实板验收 {} 未通过（单元 {}，集成 {}）",
                    b.record_id, b.unit_passed, b.integration_passed
                )),
            )
        } else {
            (false, Some("证据齐全但资格判定未通过".into()))
        };

        FirmwareQualification {
            image_digest: image_digest.into(),
            board_serial: board_serial.into(),
            qualified,
            pending,
            sim_evidence_id: sim.map(|s| s.sim_id.clone()),
            board_evidence_id: board.map(|b| b.record_id.clone()),
            fault,
        }
    }

    /// 11.2 证据清单：限定组织 / 空间 / 镜像摘要；构建取最新，仿真与实板按 ID 升序。
    pub fn evidence(&self, organization: &str, space_id: &str, image_digest: &str) -> FirmwareEvidence {
        let build = self
            .builds
            .values()
            .filter(|b| {
                b.organization == organization
                    && b.space_id == space_id
                    && b.image_digest == image_digest
            })
            .max_by(|a, b| (a.at_ms, a.build_id.as_str()).cmp(&(b.at_ms, b.build_id.as_str())))
            .cloned();
        let mut sims: Vec<FirmwareSim> = self
            .sims
            .values()
            .filter(|s| {
                s.organization == organization
                    && s.space_id == space_id
                    && s.image_digest == image_digest
            })
            .cloned()
            .collect();
        sims.sort_by(|a, b| a.sim_id.cmp(&b.sim_id));
        let mut boards: Vec<FirmwareBoard> = self
            .boards
            .values()
            .filter(|b| {
                b.organization == organization
                    && b.space_id == space_id
                    && b.image_digest == image_digest
            })
            .cloned()
            .collect();
        boards.sort_by(|a, b| a.record_id.cmp(&b.record_id));
        FirmwareEvidence {
            image_digest: image_digest.into(),
            build,
            sims,
            boards,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tool(vendor: &str, tool_id: &str, version: &str) -> ToolIdentity {
        ToolIdentity {
            vendor: vendor.into(),
            tool_id: tool_id.into(),
            version: version.into(),
        }
    }

    fn generator() -> ToolIdentity {
        tool("rongos", "rongos-mcp-tools", "0.1.0")
    }

    fn toolchain() -> ToolIdentity {
        tool("gcc", "aarch64-linux-gnu-gcc", "12.1.0")
    }

    fn emulator() -> ToolIdentity {
        tool("qemu", "qemu-system-aarch64", "8.0.0")
    }

    fn test_board(serial: &str, org: &str, space: &str) -> TestBoard {
        TestBoard {
            board_serial: serial.into(),
            organization: org.into(),
            space_id: space.into(),
            model: "device-a1".into(),
            authorized_by: "root".into(),
            at_ms: 10,
        }
    }

    fn build(id: &str, org: &str, space: &str, image: &str, target: FirmwareArch, elf: FirmwareArch) -> FirmwareBuild {
        FirmwareBuild {
            build_id: id.into(),
            organization: org.into(),
            space_id: space.into(),
            model_digest: "sha256:model-1".into(),
            generator: generator(),
            source_commit: "abc123".into(),
            toolchain: toolchain(),
            compile_args: vec!["-O2".into()],
            target_arch: target,
            elf_arch: elf,
            image_digest: image.into(),
            by: "alice".into(),
            at_ms: 20,
        }
    }

    fn sim(id: &str, org: &str, space: &str, image: &str) -> FirmwareSim {
        FirmwareSim {
            sim_id: id.into(),
            organization: org.into(),
            space_id: space.into(),
            image_digest: image.into(),
            emulator: emulator(),
            scenario: "boot-to-shell".into(),
            passed: true,
            evidence_digest: "sha256:evidence-1".into(),
            by: "alice".into(),
            at_ms: 30,
        }
    }

    fn board_record(id: &str, org: &str, space: &str, image: &str, serial: &str) -> FirmwareBoard {
        FirmwareBoard {
            record_id: id.into(),
            organization: org.into(),
            space_id: space.into(),
            image_digest: image.into(),
            board_serial: serial.into(),
            unit_passed: true,
            integration_passed: true,
            device_receipt: "receipt-1".into(),
            by: "alice".into(),
            at_ms: 40,
        }
    }

    #[test]
    fn firmware_arch_serde_round_trip() {
        assert_eq!(
            serde_json::to_string(&FirmwareArch::X86_64).unwrap(),
            "\"x86_64\""
        );
        assert_eq!(
            serde_json::to_string(&FirmwareArch::Aarch64).unwrap(),
            "\"aarch64\""
        );
        let parsed: FirmwareArch = serde_json::from_str("\"x86_64\"").unwrap();
        assert_eq!(parsed, FirmwareArch::X86_64);
        let parsed: FirmwareArch = serde_json::from_str("\"aarch64\"").unwrap();
        assert_eq!(parsed, FirmwareArch::Aarch64);
        assert_eq!(FirmwareArch::parse("aarch64"), Some(FirmwareArch::Aarch64));
        assert_eq!(FirmwareArch::parse("x86_64"), Some(FirmwareArch::X86_64));
        assert_eq!(FirmwareArch::parse("arm"), None);
        assert_eq!(FirmwareArch::parse(""), None);
        assert_eq!(FirmwareArch::parse("AARCH64"), None);
    }

    #[test]
    fn firmware_labels_archive_names() {
        assert_eq!(AUDIT_LABEL_HIL, "hil");
        assert_eq!(AUDIT_LABEL_WRONG_TARGET, "wrong-target");
        assert_eq!(AUDIT_LABEL_BOOT_REVERTED, "boot-reverted");
        assert_eq!(AUDIT_LABEL_FIRMWARE_PENDING, "firmware-pending");
        assert_eq!(AUDIT_LABEL_FIRMWARE_FAILED, "firmware-failed");
    }

    #[test]
    fn build_validation_rejects_wrong_target_and_bounds() {
        let ok = build("build-1", "alpha", "proj-a", "sha256:image-1", FirmwareArch::Aarch64, FirmwareArch::Aarch64);
        assert!(ok.validate().is_ok());

        let mut wrong = ok.clone();
        wrong.target_arch = FirmwareArch::X86_64;
        let err = wrong.validate().expect_err("错架构必须拒绝");
        assert!(err.starts_with("wrong-target"), "{err}");

        let mut empty_model = ok.clone();
        empty_model.model_digest.clear();
        assert!(empty_model.validate().is_err());

        let mut long_commit = ok.clone();
        long_commit.source_commit = "c".repeat(129);
        assert!(long_commit.validate().is_err());

        let mut too_many_args = ok.clone();
        too_many_args.compile_args = vec!["-O2".into(); 65];
        assert!(too_many_args.validate().is_err());

        let mut empty_arg = ok.clone();
        empty_arg.compile_args = vec!["".into()];
        assert!(empty_arg.validate().is_err());

        let mut bad_generator = ok.clone();
        bad_generator.generator = tool("", "rongos-mcp-tools", "0.1.0");
        assert!(bad_generator.validate().is_err());
    }

    #[test]
    fn store_binds_evidence_to_image_and_authorized_board() {
        let mut store = FirmwareStore::default();
        store.record_test_board(test_board("board-a1", "alpha", "proj-a")).unwrap();
        store
            .record_build(build("build-1", "alpha", "proj-a", "sha256:image-1", FirmwareArch::Aarch64, FirmwareArch::Aarch64))
            .unwrap();
        store.record_sim(sim("sim-1", "alpha", "proj-a", "sha256:image-1")).unwrap();
        store
            .record_board(board_record("rec-1", "alpha", "proj-a", "sha256:image-1", "board-a1"))
            .unwrap();
        assert_eq!(store.test_boards.len(), 1);
        assert_eq!(store.builds.len(), 1);
        assert_eq!(store.sims.len(), 1);
        assert_eq!(store.boards.len(), 1);

        // 重复 ID / 板号各自拒绝
        assert!(store.record_test_board(test_board("board-a1", "alpha", "proj-a")).is_err());
        assert!(store
            .record_build(build("build-1", "alpha", "proj-a", "sha256:image-1", FirmwareArch::Aarch64, FirmwareArch::Aarch64))
            .is_err());
        assert!(store.record_sim(sim("sim-1", "alpha", "proj-a", "sha256:image-1")).is_err());
        assert!(store
            .record_board(board_record("rec-1", "alpha", "proj-a", "sha256:image-1", "board-a1"))
            .is_err());

        // 错架构构建不入 store
        let wrong = build("build-wrong", "alpha", "proj-a", "sha256:image-2", FirmwareArch::X86_64, FirmwareArch::Aarch64);
        let err = store.record_build(wrong).expect_err("错架构不得入库");
        assert!(err.starts_with("wrong-target"), "{err}");
        assert!(!store.builds.contains_key("build-wrong"));

        // 仿真引用未登记镜像
        let err = store
            .record_sim(sim("sim-ghost", "alpha", "proj-a", "sha256:image-absent"))
            .expect_err("未登记镜像必须拒绝");
        assert!(err.starts_with("image-unknown"), "{err}");

        // 实板记录引用未登记板号
        let err = store
            .record_board(board_record("rec-board-ghost", "alpha", "proj-a", "sha256:image-1", "board-x9"))
            .expect_err("未授权板号必须拒绝");
        assert!(err.starts_with("board-unauthorized"), "{err}");

        // 实板记录引用另一个空间的试验板（板号存在但归属不符）
        store.record_test_board(test_board("board-b2", "beta", "proj-b")).unwrap();
        let err = store
            .record_board(board_record("rec-board-b2", "alpha", "proj-a", "sha256:image-1", "board-b2"))
            .expect_err("跨空间试验板必须拒绝");
        assert!(err.starts_with("board-unauthorized"), "{err}");

        // 实板记录镜像未登记（板号已授权）
        let err = store
            .record_board(board_record("rec-image-ghost", "alpha", "proj-a", "sha256:image-absent", "board-a1"))
            .expect_err("未登记镜像必须拒绝");
        assert!(err.starts_with("image-unknown"), "{err}");

        // apply_op 走一遍全部四类，与直接调用同结果
        let mut direct = FirmwareStore::default();
        direct.record_test_board(test_board("board-a1", "alpha", "proj-a")).unwrap();
        direct
            .record_build(build("build-1", "alpha", "proj-a", "sha256:image-1", FirmwareArch::Aarch64, FirmwareArch::Aarch64))
            .unwrap();
        direct.record_sim(sim("sim-1", "alpha", "proj-a", "sha256:image-1")).unwrap();
        direct
            .record_board(board_record("rec-1", "alpha", "proj-a", "sha256:image-1", "board-a1"))
            .unwrap();

        let mut replayed = FirmwareStore::default();
        replayed
            .apply_op(&FirmwareWalOp::RecordTestBoard(test_board("board-a1", "alpha", "proj-a")))
            .unwrap();
        replayed
            .apply_op(&FirmwareWalOp::RecordBuild(build(
                "build-1",
                "alpha",
                "proj-a",
                "sha256:image-1",
                FirmwareArch::Aarch64,
                FirmwareArch::Aarch64,
            )))
            .unwrap();
        replayed
            .apply_op(&FirmwareWalOp::RecordSim(sim("sim-1", "alpha", "proj-a", "sha256:image-1")))
            .unwrap();
        replayed
            .apply_op(&FirmwareWalOp::RecordBoard(board_record(
                "rec-1",
                "alpha",
                "proj-a",
                "sha256:image-1",
                "board-a1",
            )))
            .unwrap();
        assert_eq!(replayed, direct);
    }

    #[test]
    fn qualification_requires_both_devices_and_same_image_and_board() {
        let mut store = FirmwareStore::default();
        store.record_test_board(test_board("board-a", "alpha", "proj-a")).unwrap();
        store.record_test_board(test_board("board-other", "alpha", "proj-a")).unwrap();
        store
            .record_build(build(
                "build-1",
                "alpha",
                "proj-a",
                "sha256:image-1",
                FirmwareArch::Aarch64,
                FirmwareArch::Aarch64,
            ))
            .unwrap();

        // 只登记 build：缺两份设备证据，保持待验且尚无证据 ID
        let only_build = store.qualification("alpha", "proj-a", "sha256:image-1", "board-a");
        assert!(!only_build.qualified);
        assert!(only_build.pending);
        assert_eq!(only_build.fault, None);
        assert_eq!(only_build.sim_evidence_id, None);
        assert_eq!(only_build.board_evidence_id, None);

        // 加通过仿真：仍缺实板设备，保持待验
        store.record_sim(sim("sim-1", "alpha", "proj-a", "sha256:image-1")).unwrap();
        let sim_only = store.qualification("alpha", "proj-a", "sha256:image-1", "board-a");
        assert!(!sim_only.qualified);
        assert!(sim_only.pending);
        assert_eq!(sim_only.fault, None);
        assert_eq!(sim_only.sim_evidence_id.as_deref(), Some("sim-1"));
        assert_eq!(sim_only.board_evidence_id, None);

        // 另一板号的通过实板记录不得让 board-a 通过（按板号关联）
        store
            .record_board(board_record(
                "rec-other",
                "alpha",
                "proj-a",
                "sha256:image-1",
                "board-other",
            ))
            .unwrap();
        let other_board = store.qualification("alpha", "proj-a", "sha256:image-1", "board-other");
        assert!(other_board.qualified);
        assert!(!other_board.pending);
        assert_eq!(other_board.fault, None);
        assert_eq!(other_board.sim_evidence_id.as_deref(), Some("sim-1"));
        assert_eq!(other_board.board_evidence_id.as_deref(), Some("rec-other"));

        let still_a = store.qualification("alpha", "proj-a", "sha256:image-1", "board-a");
        assert!(!still_a.qualified);
        assert!(still_a.pending);
        assert_eq!(still_a.fault, None);
        assert_eq!(still_a.sim_evidence_id.as_deref(), Some("sim-1"));
        assert_eq!(still_a.board_evidence_id, None);

        // 同一板号补通过实板记录：两份证据齐全，判定通过
        store
            .record_board(board_record(
                "rec-a",
                "alpha",
                "proj-a",
                "sha256:image-1",
                "board-a",
            ))
            .unwrap();
        let passed = store.qualification("alpha", "proj-a", "sha256:image-1", "board-a");
        assert!(passed.qualified);
        assert!(!passed.pending);
        assert_eq!(passed.fault, None);
        assert_eq!(passed.sim_evidence_id.as_deref(), Some("sim-1"));
        assert_eq!(passed.board_evidence_id.as_deref(), Some("rec-a"));

        // 更新的失败仿真覆盖旧的通过仿真：不再通过，且不再是待验
        let mut later_fail = sim("sim-2", "alpha", "proj-a", "sha256:image-1");
        later_fail.passed = false;
        later_fail.at_ms = 77;
        store.record_sim(later_fail).unwrap();
        let failed = store.qualification("alpha", "proj-a", "sha256:image-1", "board-a");
        assert!(!failed.qualified);
        assert!(!failed.pending);
        assert!(
            failed
                .fault
                .as_deref()
                .is_some_and(|f| f.starts_with("仿真 ")),
            "{:?}",
            failed.fault
        );
        assert_eq!(failed.sim_evidence_id.as_deref(), Some("sim-2"));
        assert_eq!(failed.board_evidence_id.as_deref(), Some("rec-a"));
    }

    #[test]
    fn qualification_faults_cover_unregistered_image_and_failed_board() {
        let mut store = FirmwareStore::default();
        // 未登记的镜像：构建记录缺席，不是待验而是未通过
        let unregistered = store.qualification("alpha", "proj-a", "sha256:ghost", "board-a");
        assert!(!unregistered.qualified);
        assert!(!unregistered.pending);
        assert!(
            unregistered
                .fault
                .as_deref()
                .is_some_and(|f| f.contains("未在组织 alpha 空间 proj-a 登记")),
            "{:?}",
            unregistered.fault
        );

        store.record_test_board(test_board("board-b", "alpha", "proj-a")).unwrap();
        store
            .record_build(build(
                "build-2",
                "alpha",
                "proj-a",
                "sha256:image-2",
                FirmwareArch::Aarch64,
                FirmwareArch::Aarch64,
            ))
            .unwrap();
        store.record_sim(sim("sim-2", "alpha", "proj-a", "sha256:image-2")).unwrap();

        // 单元未过
        let mut unit_fail = board_record("rec-b1", "alpha", "proj-a", "sha256:image-2", "board-b");
        unit_fail.unit_passed = false;
        unit_fail.at_ms = 40;
        store.record_board(unit_fail).unwrap();
        let failed_unit = store.qualification("alpha", "proj-a", "sha256:image-2", "board-b");
        assert!(!failed_unit.qualified);
        assert!(!failed_unit.pending);
        assert!(
            failed_unit
                .fault
                .as_deref()
                .is_some_and(|f| f.starts_with("实板验收 ")),
            "{:?}",
            failed_unit.fault
        );

        // 更新的实板记录集成未过（最新记录覆盖旧记录）
        let mut integration_fail =
            board_record("rec-b2", "alpha", "proj-a", "sha256:image-2", "board-b");
        integration_fail.integration_passed = false;
        integration_fail.at_ms = 50;
        store.record_board(integration_fail).unwrap();
        let failed_integration = store.qualification("alpha", "proj-a", "sha256:image-2", "board-b");
        assert!(!failed_integration.qualified);
        assert!(!failed_integration.pending);
        assert!(
            failed_integration
                .fault
                .as_deref()
                .is_some_and(|f| f.starts_with("实板验收 ")),
            "{:?}",
            failed_integration.fault
        );
        assert_eq!(
            failed_integration.board_evidence_id.as_deref(),
            Some("rec-b2")
        );

        // 板号为空串：找不到该板实板记录，资格必为 false
        store
            .record_board(board_record("rec-a", "alpha", "proj-a", "sha256:image-2", "board-b"))
            .unwrap();
        let blank_board = store.qualification("alpha", "proj-a", "sha256:image-2", "");
        assert!(!blank_board.qualified);
        assert!(blank_board.pending);
    }

    #[test]
    fn qualification_is_scoped_to_organization_and_space() {
        let mut store = FirmwareStore::default();
        store.record_test_board(test_board("board-a1", "alpha", "proj-a")).unwrap();
        store.record_test_board(test_board("board-b1", "beta", "proj-b")).unwrap();

        // 同一 image_digest 在两个组织空间各有一套完整证据（ID 不同）；
        // alpha 侧时间戳更晚，若不过滤作用域会优先被当成最新证据命中。
        for (org, space, suffix, board_serial, base_ms) in [
            ("alpha", "proj-a", "a", "board-a1", 200),
            ("beta", "proj-b", "b", "board-b1", 20),
        ] {
            let mut b = build(
                &format!("build-{suffix}"),
                org,
                space,
                "sha256:image-1",
                FirmwareArch::Aarch64,
                FirmwareArch::Aarch64,
            );
            b.at_ms = base_ms;
            store.record_build(b).unwrap();
            let mut s = sim(&format!("sim-{suffix}"), org, space, "sha256:image-1");
            s.at_ms = base_ms + 10;
            store.record_sim(s).unwrap();
            let mut r = board_record(
                &format!("rec-{suffix}"),
                org,
                space,
                "sha256:image-1",
                board_serial,
            );
            r.at_ms = base_ms + 20;
            store.record_board(r).unwrap();
        }

        // 另有一份只在 alpha/proj-a 登记的镜像，供跨组织借用查询使用。
        store
            .record_build(build(
                "build-alpha-only",
                "alpha",
                "proj-a",
                "sha256:image-alpha-only",
                FirmwareArch::Aarch64,
                FirmwareArch::Aarch64,
            ))
            .unwrap();
        store
            .record_sim(sim(
                "sim-alpha-only",
                "alpha",
                "proj-a",
                "sha256:image-alpha-only",
            ))
            .unwrap();
        store
            .record_board(board_record(
                "rec-alpha-only",
                "alpha",
                "proj-a",
                "sha256:image-alpha-only",
                "board-a1",
            ))
            .unwrap();

        // 在 beta/proj-b 查询只命中本空间证据（通过，ID 为 beta 侧）。
        let beta_pass = store.qualification("beta", "proj-b", "sha256:image-1", "board-b1");
        assert!(beta_pass.qualified);
        assert!(!beta_pass.pending);
        assert_eq!(beta_pass.fault, None);
        assert_eq!(beta_pass.sim_evidence_id.as_deref(), Some("sim-b"));
        assert_eq!(beta_pass.board_evidence_id.as_deref(), Some("rec-b"));

        // 在 alpha/proj-a 查询只命中本空间证据（通过）。
        let alpha_pass = store.qualification("alpha", "proj-a", "sha256:image-1", "board-a1");
        assert!(alpha_pass.qualified);
        assert!(!alpha_pass.pending);
        assert_eq!(alpha_pass.fault, None);
        assert_eq!(alpha_pass.sim_evidence_id.as_deref(), Some("sim-a"));
        assert_eq!(alpha_pass.board_evidence_id.as_deref(), Some("rec-a"));

        // beta/proj-b 用 alpha 的板号查同一镜像：看不到 alpha 的实板记录，保持待验。
        let beta_cross_board = store.qualification("beta", "proj-b", "sha256:image-1", "board-a1");
        assert!(!beta_cross_board.qualified);
        assert!(beta_cross_board.pending);
        assert_eq!(beta_cross_board.fault, None);
        assert_eq!(beta_cross_board.sim_evidence_id.as_deref(), Some("sim-b"));
        assert_eq!(beta_cross_board.board_evidence_id, None);

        // beta/proj-b 借用只在 alpha 登记的镜像：查不到本地构建记录，直接未通过。
        let beta_borrow =
            store.qualification("beta", "proj-b", "sha256:image-alpha-only", "board-a1");
        assert!(!beta_borrow.qualified);
        assert!(!beta_borrow.pending);
        assert_eq!(beta_borrow.sim_evidence_id, None);
        assert_eq!(beta_borrow.board_evidence_id, None);
        assert!(
            beta_borrow.fault.as_deref().is_some_and(|f| {
                f.contains("未在组织 beta 空间 proj-b 登记")
            }),
            "{:?}",
            beta_borrow.fault
        );

        // 同组织另一空间 alpha/proj-a2 同样查不到 proj-a 的登记。
        let alpha_other_space =
            store.qualification("alpha", "proj-a2", "sha256:image-1", "board-a1");
        assert!(!alpha_other_space.qualified);
        assert!(!alpha_other_space.pending);
        assert_eq!(alpha_other_space.sim_evidence_id, None);
        assert_eq!(alpha_other_space.board_evidence_id, None);
        assert!(
            alpha_other_space
                .fault
                .as_deref()
                .is_some_and(|f| f.contains("未在组织 alpha 空间 proj-a2 登记")),
            "{:?}",
            alpha_other_space.fault
        );
    }

    #[test]
    fn evidence_lists_are_scoped_and_sorted() {
        let mut store = FirmwareStore::default();
        store.record_test_board(test_board("board-a1", "alpha", "proj-a")).unwrap();
        store.record_test_board(test_board("board-a2", "alpha", "proj-a2")).unwrap();
        store.record_test_board(test_board("board-b1", "beta", "proj-b")).unwrap();

        let mut old_build = build(
            "build-a-old",
            "alpha",
            "proj-a",
            "sha256:image-1",
            FirmwareArch::Aarch64,
            FirmwareArch::Aarch64,
        );
        old_build.at_ms = 20;
        let mut new_build = build(
            "build-a-new",
            "alpha",
            "proj-a",
            "sha256:image-1",
            FirmwareArch::Aarch64,
            FirmwareArch::Aarch64,
        );
        new_build.at_ms = 30;
        store.record_build(old_build).unwrap();
        store.record_build(new_build).unwrap();
        store
            .record_build(build(
                "build-x",
                "alpha",
                "proj-a2",
                "sha256:image-1",
                FirmwareArch::Aarch64,
                FirmwareArch::Aarch64,
            ))
            .unwrap();
        store
            .record_build(build(
                "build-b",
                "beta",
                "proj-b",
                "sha256:image-1",
                FirmwareArch::Aarch64,
                FirmwareArch::Aarch64,
            ))
            .unwrap();

        let mut sim_two = sim("sim-2", "alpha", "proj-a", "sha256:image-1");
        sim_two.at_ms = 30;
        let mut sim_one = sim("sim-1", "alpha", "proj-a", "sha256:image-1");
        sim_one.at_ms = 20;
        store.record_sim(sim_two).unwrap();
        store.record_sim(sim_one).unwrap();
        store
            .record_sim(sim("sim-x", "alpha", "proj-a2", "sha256:image-1"))
            .unwrap();
        store
            .record_sim(sim("sim-b", "beta", "proj-b", "sha256:image-1"))
            .unwrap();

        let mut rec_b = board_record("rec-b", "alpha", "proj-a", "sha256:image-1", "board-a1");
        rec_b.at_ms = 50;
        let mut rec_a = board_record("rec-a", "alpha", "proj-a", "sha256:image-1", "board-a1");
        rec_a.at_ms = 40;
        store.record_board(rec_b).unwrap();
        store.record_board(rec_a).unwrap();
        store
            .record_board(board_record(
                "rec-x",
                "alpha",
                "proj-a2",
                "sha256:image-1",
                "board-a2",
            ))
            .unwrap();
        store
            .record_board(board_record(
                "rec-b1",
                "beta",
                "proj-b",
                "sha256:image-1",
                "board-b1",
            ))
            .unwrap();

        let ev = store.evidence("alpha", "proj-a", "sha256:image-1");
        assert_eq!(ev.image_digest, "sha256:image-1");
        assert_eq!(ev.build.as_ref().map(|b| b.build_id.as_str()), Some("build-a-new"));
        let sim_ids: Vec<&str> = ev.sims.iter().map(|s| s.sim_id.as_str()).collect();
        assert_eq!(sim_ids, vec!["sim-1", "sim-2"]);
        let board_ids: Vec<&str> = ev.boards.iter().map(|b| b.record_id.as_str()).collect();
        assert_eq!(board_ids, vec!["rec-a", "rec-b"]);
        assert!(ev
            .sims
            .iter()
            .all(|s| s.organization == "alpha" && s.space_id == "proj-a"));
        assert!(ev
            .boards
            .iter()
            .all(|b| b.organization == "alpha" && b.space_id == "proj-a"));

        // 其它空间/组织互不串扰
        let ev_a2 = store.evidence("alpha", "proj-a2", "sha256:image-1");
        assert_eq!(ev_a2.build.as_ref().map(|b| b.build_id.as_str()), Some("build-x"));
        assert_eq!(ev_a2.sims.len(), 1);
        assert_eq!(ev_a2.sims[0].sim_id, "sim-x");
        assert_eq!(ev_a2.boards.len(), 1);
        assert_eq!(ev_a2.boards[0].record_id, "rec-x");
        let ev_b = store.evidence("beta", "proj-b", "sha256:image-1");
        assert_eq!(ev_b.build.as_ref().map(|b| b.build_id.as_str()), Some("build-b"));
        assert_eq!(ev_b.sims.len(), 1);
        assert_eq!(ev_b.boards.len(), 1);
        assert_eq!(ev_b.boards[0].record_id, "rec-b1");

        // 未知镜像：无构建、两列表为空
        let ev_unknown = store.evidence("alpha", "proj-a", "sha256:ghost");
        assert_eq!(ev_unknown.image_digest, "sha256:ghost");
        assert!(ev_unknown.build.is_none());
        assert!(ev_unknown.sims.is_empty());
        assert!(ev_unknown.boards.is_empty());
    }
}
