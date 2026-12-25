//! 11 册嵌入式产线固件证据契约：
//! 生成（模型摘要 + 生成器版本）、交叉编译（源码提交 / 工具链 / 编译参数 / 目标架构）、
//! 仿真与实板四类证据分别登记。镜像摘要与试验板板号是证据之间的关联键：
//! 仿真与实板记录只认已在同组织同空间登记过的镜像；实板记录只认已授权的试验板。
//! 错架构（声明目标架构与 ELF 实测架构不符）与未授权试验板在登记时即被拒绝。
//! `boot-reverted` 预留给 11.3 的启动失败回退记录。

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
}
