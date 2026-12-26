//! RongOS 应用层核心领域模型（A1–A3）：
//! - 多级空间模型（部门空间 / 项目空间 / 版本空间）与配额逐级封顶
//! - 五态与六类 AI 助手角色模板
//! - 五态工作流引擎（含 DEEP 挂起人工审批门禁）
//! - 共享资源库目录（五类公共资产与分厂资产回流晋升）
//! - 体制规制底座（RBAC 权限裁决与合规审计）
//! - 组织与成员关系（组织绑定部门根、多组织隔离、任期过滤、自定义空间受控视图）
//! - 岗位会签台账与撤销水位（独立签署登记、撤权优先于备份恢复）
//! - 需求定价评估与研发效能度量引擎（含 Prometheus 导出）
//! - 运行侧三方协同工单闭环（用户 ↔ 运维保障中心 ↔ 研制单位）
//! - 面向底座 `librongos` 的 `RuntimeClient` 抽象边界

pub mod assembler;
pub mod assets;
pub mod audit;
pub mod baseline;
pub mod blueprint;
pub mod budget;
pub mod build;
pub mod build_coverage;
pub mod change;
pub mod clause_check;
pub mod compliance;
pub mod countersign;
pub mod design;
pub mod dsl;
pub mod event_receipt;
pub mod event_subscriber;
pub mod firmware;
pub mod firmware_proof;
pub mod governance;
pub mod ids;
pub mod incident;
pub mod lease_guard;
pub mod line_access;
pub mod lines;
pub mod lock_order;
pub mod market;
pub mod membership;
pub mod memory_store;
pub mod metrics;
pub mod ontology;
pub mod planning;
pub mod preview;
pub mod preview_input;
pub mod preview_script;
pub mod promotion;
pub mod provenance;
pub mod ratio;
pub mod release;
pub mod roles;
pub mod revocation;
pub mod requirements;
pub mod review_scope;
pub mod rollout;
pub mod runtime;
pub mod scheduler;
pub mod snapshot;
pub mod space;
pub mod standards;
pub mod tickets;
pub mod usage_cursor;
pub mod wal;
pub mod workflow;
pub mod workflow_event;
pub mod workflow_template;

pub mod knowledge;
