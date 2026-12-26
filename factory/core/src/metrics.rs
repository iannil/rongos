//! 需求定价评估与研发效能度量引擎（A3）：
//! - 需求定价评估：结合复杂度、产线特征与共享资产复用折扣，输出成本估算与推荐配额
//! - 过程量化与可视：汇总空间/五态工单/公共资产/运行工单/gateway 真实 Token 消耗，支持 Prometheus 导出

pub mod operations;

use crate::assets::AssetCatalog;
use crate::budget::{UsageStamp, UsageStatus};
use crate::space::SpaceStore;
use crate::tickets::{TicketStatus, TicketStore};
use crate::workflow::{WorkItemStatus, WorkflowStore};
use abi::Quota;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Complexity {
    Simple,
    Medium,
    Complex,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct PricingRequest {
    pub complexity: Complexity,
    /// 产线："main" / "embedded" / "component"
    pub line: String,
    /// 命中共享资源库可复用构件数（每复用 1 个降低 10% 估算成本，最高 40%）
    #[serde(default)]
    pub reusable_assets: usize,
    /// 每 1k tokens 参考单价（人民币，默认 0.002 元/1k tokens）
    #[serde(default = "default_unit_price_cny")]
    pub unit_price_per_1k_tokens_cny: f64,
}

fn default_unit_price_cny() -> f64 {
    0.002
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct PricingEstimate {
    #[serde(default)]
    pub usage: UsageStamp,
    pub estimated_tokens: u64,
    pub estimated_wall_ms: u64,
    pub estimated_person_days: f64,
    pub reuse_discount_pct: u32,
    pub estimated_llm_cost_cny: f64,
    pub recommended_quota: Quota,
    #[serde(default)]
    pub calibrated_from_history: bool,
    #[serde(default)]
    pub history_sample_count: usize,
}

pub fn estimate_pricing(req: &PricingRequest) -> PricingEstimate {
    let (base_tokens, base_wall_ms, base_days) = match req.complexity {
        Complexity::Simple => (30_000u64, 180_000u64, 1.0f64),
        Complexity::Medium => (100_000u64, 600_000u64, 3.0f64),
        Complexity::Complex => (300_000u64, 1_800_000u64, 8.0f64),
    };
    let line_factor = match req.line.as_str() {
        "embedded" => 1.35,  // 交叉编译 + 仿真/HIL 验证额外开销
        "component" => 0.80, // 构件式拼装提效
        _ => 1.0,
    };
    let discount_pct = (req.reusable_assets.min(4) as u32) * 10;
    let discount_factor = 1.0 - (discount_pct as f64 / 100.0);

    let est_tokens = ((base_tokens as f64) * line_factor * discount_factor).round() as u64;
    let est_wall_ms = ((base_wall_ms as f64) * line_factor * discount_factor).round() as u64;
    let est_days = ((base_days * line_factor * discount_factor) * 10.0).round() / 10.0;
    let cost_cny = ((est_tokens as f64) / 1000.0) * req.unit_price_per_1k_tokens_cny;

    // 推荐配额留出 25% 安全缓冲
    let rec_tokens = est_tokens.saturating_mul(125) / 100;
    let recommended_quota = Quota {
        cpu_ms: if req.line == "embedded" { 2000 } else { 1000 },
        mem_bytes: if req.complexity == Complexity::Complex {
            1024 * 1024 * 1024
        } else {
            512 * 1024 * 1024
        },
        wall_ms: est_wall_ms,
        tokens: rec_tokens,
        pids_max: 64,
        disk_bytes: 128 * 1024 * 1024,
    };

    PricingEstimate {
        usage: UsageStamp::default(),
        estimated_tokens: est_tokens,
        estimated_wall_ms: est_wall_ms,
        estimated_person_days: est_days,
        reuse_discount_pct: discount_pct,
        estimated_llm_cost_cny: (cost_cny * 10_000.0).round() / 10_000.0,
        recommended_quota,
        calibrated_from_history: false,
        history_sample_count: 0,
    }
}

/// P4: 基于历史已完成工单与 gateway 真实 Token 账本做历史校准定价
pub fn estimate_pricing_calibrated(
    req: &PricingRequest,
    workflows: &WorkflowStore,
    tokens_by_space: &BTreeMap<String, u64>,
) -> PricingEstimate {
    let mut est = estimate_pricing(req);
    let completed: Vec<&crate::workflow::WorkItem> = workflows
        .items
        .values()
        .filter(|w| w.status == WorkItemStatus::Completed)
        .collect();
    let total_hist_tokens: u128 = tokens_by_space.values().map(|&n| u128::from(n)).sum();
    if !completed.is_empty() && total_hist_tokens > 0 {
        let hist_avg = total_hist_tokens / completed.len() as u128;
        let Ok(blended) = u64::try_from((u128::from(est.estimated_tokens) + hist_avg) / 2) else { return est };
        est.estimated_tokens = blended.max(1_000);
        est.estimated_llm_cost_cny =
            (((est.estimated_tokens as f64) / 1000.0) * req.unit_price_per_1k_tokens_cny * 10_000.0)
                .round()
                / 10_000.0;
        est.recommended_quota.tokens = est.estimated_tokens.saturating_mul(125) / 100;
        est.calibrated_from_history = true;
        est.history_sample_count = completed.len();
    }
    est
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct EfficiencySnapshot {
    #[serde(default)]
    pub usage: UsageStamp,
    pub total_spaces: usize,
    pub total_workflows: usize,
    pub running_workflows: usize,
    pub awaiting_approval_workflows: usize,
    pub completed_workflows: usize,
    pub rejected_workflows: usize,
    pub workflow_completion_rate: f64,
    #[serde(default)]
    pub avg_lead_time_ms: u64,
    pub total_assets: usize,
    pub verified_shared_assets: usize,
    pub open_tickets: usize,
    pub resolved_tickets: usize,
    pub tokens_by_space: BTreeMap<String, u64>,
}

/// 仅供离线历史导入，空表不表示本期零用量。
pub fn read_gateway_space_tokens(ledger_path: &Path) -> BTreeMap<String, u64> {
    #[derive(Deserialize)]
    struct PartialLedger {
        #[serde(default)]
        space_tokens: BTreeMap<String, u64>,
    }
    std::fs::read_to_string(ledger_path)
        .ok()
        .and_then(|s| serde_json::from_str::<PartialLedger>(&s).ok())
        .map(|l| l.space_tokens)
        .unwrap_or_default()
}

pub fn compute_efficiency(
    spaces: &SpaceStore,
    workflows: &WorkflowStore,
    assets: &AssetCatalog,
    tickets: &TicketStore,
    tokens_by_space: BTreeMap<String, u64>,
) -> EfficiencySnapshot {
    let mut running = 0;
    let mut awaiting = 0;
    let mut completed = 0;
    let mut rejected = 0;
    let mut lead_sum = 0u64;
    let mut lead_cnt = 0u64;
    for w in workflows.items.values() {
        match w.status {
            WorkItemStatus::Running { .. } => running += 1,
            WorkItemStatus::AwaitingApproval { .. } => awaiting += 1,
            WorkItemStatus::Completed => {
                completed += 1;
                if let Some(done_ms) = w.completed_at_ms {
                    if done_ms >= w.created_at_ms && w.created_at_ms > 0 {
                        lead_sum = lead_sum.saturating_add(done_ms - w.created_at_ms);
                        lead_cnt += 1;
                    }
                }
            }
            WorkItemStatus::Rejected { .. } => rejected += 1,
            WorkItemStatus::Pending => {}
        }
    }
    let avg_lead_time_ms = if lead_cnt == 0 { 0 } else { lead_sum / lead_cnt };
    let total_wf = workflows.items.len();
    let completion_rate = if total_wf == 0 {
        0.0
    } else {
        (completed as f64) / (total_wf as f64)
    };
    let verified_assets = assets.assets.values().filter(|a| a.shared_verified).count();
    let mut open_tickets = 0;
    let mut resolved_tickets = 0;
    for t in tickets.tickets.values() {
        match t.status {
            TicketStatus::Resolved { .. } | TicketStatus::Closed => resolved_tickets += 1,
            _ => open_tickets += 1,
        }
    }

    EfficiencySnapshot {
        usage: UsageStamp::default(),
        total_spaces: spaces.spaces.len(),
        total_workflows: total_wf,
        running_workflows: running,
        awaiting_approval_workflows: awaiting,
        completed_workflows: completed,
        rejected_workflows: rejected,
        workflow_completion_rate: completion_rate,
        avg_lead_time_ms,
        total_assets: assets.assets.len(),
        verified_shared_assets: verified_assets,
        open_tickets,
        resolved_tickets,
        tokens_by_space,
    }
}

impl EfficiencySnapshot {
    pub fn render_prometheus(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("rongos_factory_spaces_total {}\n", self.total_spaces));
        out.push_str(&format!("rongos_factory_workflows_total {}\n", self.total_workflows));
        out.push_str(&format!("rongos_factory_workflows_running {}\n", self.running_workflows));
        out.push_str(&format!(
            "rongos_factory_workflows_awaiting_approval {}\n",
            self.awaiting_approval_workflows
        ));
        out.push_str(&format!(
            "rongos_factory_workflows_completed {}\n",
            self.completed_workflows
        ));
        out.push_str(&format!(
            "rongos_factory_workflows_rejected {}\n",
            self.rejected_workflows
        ));
        out.push_str(&format!(
            "rongos_factory_shared_assets_verified {}\n",
            self.verified_shared_assets
        ));
        out.push_str(&format!("rongos_factory_tickets_open {}\n", self.open_tickets));
        out.push_str(&format!("rongos_factory_tickets_resolved {}\n", self.resolved_tickets));
        out.push_str(&format!("rongos_factory_avg_lead_time_ms {}\n", self.avg_lead_time_ms));
        let available = self.usage.status == UsageStatus::Fresh;
        out.push_str(&format!("rongos_factory_usage_available {}\n", u8::from(available)));
        if !available {
            return out;
        }
        if let Some(seq) = self.usage.seq {
            out.push_str(&format!("rongos_factory_usage_seq {seq}\n"));
        }
        for (space, tokens) in &self.tokens_by_space {
            out.push_str(&format!(
                "rongos_factory_space_tokens_total{{space=\"{space}\"}} {tokens}\n"
            ));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pricing_applies_line_factor_and_reuse_discount() {
        let est_main = estimate_pricing(&PricingRequest {
            complexity: Complexity::Medium,
            line: "main".into(),
            reusable_assets: 0,
            unit_price_per_1k_tokens_cny: 0.002,
        });
        assert_eq!(est_main.estimated_tokens, 100_000);
        assert_eq!(est_main.recommended_quota.tokens, 125_000);

        let est_reuse = estimate_pricing(&PricingRequest {
            complexity: Complexity::Medium,
            line: "component".into(),
            reusable_assets: 3, // 30% 折扣
            unit_price_per_1k_tokens_cny: 0.002,
        });
        assert_eq!(est_reuse.reuse_discount_pct, 30);
        assert!(est_reuse.estimated_tokens < est_main.estimated_tokens);
        assert_eq!(est_reuse.estimated_tokens, 56_000); // 100k * 0.8 * 0.7
    }
}
