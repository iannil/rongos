//! 新记录版本化，只有读取旧磁盘行时才按历史准出语义恢复。
//! 旧产品与发布和同状态的旧快照一样可追溯；所有新请求仍经 apply 重核。
use super::*;

pub(crate) struct LegacyReplay(());

#[derive(Serialize, Deserialize)]
struct ProductV2<T> {
    #[serde(rename = "ProductV2")]
    op: T,
}

fn versioned(op: &FactoryWalOp) -> bool {
    use FactoryWalOp::*;
    matches!(
        op,
        PromotionStageRegister(_)
            | QualityApprove(_)
            | AssessmentRegister(_)
            | ProvenanceBindingRegister(_)
            | PromotionCreate(_)
            | PromotionReportGatedCreate(_)
            | ReleaseRegister(_)
            | ReleaseRegisterChecked { .. }
            | TestResultRegister(_)
            | ReleaseQualityGate { .. }
    )
}

pub(super) fn encode(op: &FactoryWalOp) -> serde_json::Result<String> {
    if versioned(op) {
        serde_json::to_string(&ProductV2 { op })
    } else {
        serde_json::to_string(op)
    }
}

pub(super) fn restore_checked(s: &mut FactoryStateSnapshot, line: &[u8]) -> Result<bool, String> {
    if !line.starts_with(br#"{"ProductV2":"#) {
        return Ok(false);
    }
    let ProductV2 { op } =
        serde_json::from_slice::<ProductV2<FactoryWalOp>>(line).map_err(|e| e.to_string())?;
    if !versioned(&op) {
        return Err("产品记录类型不符".into());
    }
    match &op {
        FactoryWalOp::ReleaseRegisterChecked { record, qa } => s.register_product(record, qa)?,
        _ => s.apply_recorded(&op)?,
    }
    Ok(true)
}

impl FactoryStateSnapshot {
    pub(super) fn check_current_qa(&self, op: &FactoryWalOp) -> Result<(), String> {
        let (org, space, at, claimed) = match op {
            FactoryWalOp::QualityApprove(req) => {
                (&req.organization, &req.space_id, req.at_ms, &req.qa)
            }
            FactoryWalOp::PromotionCreate(req) | FactoryWalOp::PromotionReportGatedCreate(req) => {
                (&req.organization, &req.space_id, req.at_ms, &req.qa)
            }
            _ => return Ok(()),
        };
        // 仅从未配置成员目录、无基线且无撤销水位的旧模式沿用请求判据。
        // 已配置后清空基线不是退回旧模式，不能通过自报名单恢复岗位。
        if !self.memberships_configured
            && self.membership_baseline.is_empty()
            && self.revocations.entries().is_empty()
        {
            return Ok(());
        }
        let expected = crate::membership::active_qa(
            &self.membership_baseline,
            &self.revocations,
            org,
            space,
            at / 1000,
        );
        if claimed != &expected {
            return Err("approval-rejected: 在岗 QA 名单与当前成员依据不符".into());
        }
        Ok(())
    }

    pub(super) fn register_product(
        &mut self,
        record: &ReleaseRecord,
        qa: &[(String, String)],
    ) -> Result<(), String> {
        self.releases.register_release(
            &self.promotions,
            &self.builds,
            &self.designs,
            &self.requirements,
            &self.standards,
            &self.provenance,
            qa,
            record.clone(),
        )
    }

    pub(super) fn restore_legacy(&mut self, op: &FactoryWalOp) -> Result<(), String> {
        let history = LegacyReplay(());
        match op {
            FactoryWalOp::PromotionStageRegister(entry) => {
                self.promotions
                    .register_stage_inner(entry.clone(), Some(history))?;
            }
            FactoryWalOp::AssessmentRegister(a) => {
                self.promotions.register_assessment(a.clone())?;
                self.promotions.last_assessment_ids.remove(
                    &crate::promotion::PromotionStore::stage_key(
                        &a.organization,
                        &a.space_id,
                        &a.artifact_digest,
                    ),
                );
            }
            FactoryWalOp::QualityApprove(req) => {
                self.promotions
                    .approve(req, &self.standards, &self.provenance)?;
                self.promotions.approval_builds.remove(&req.approval_id);
            }
            FactoryWalOp::ProvenanceBindingRegister(binding) => {
                self.provenance.register_binding(binding.clone())?;
            }
            FactoryWalOp::PromotionCreate(req) => {
                self.promotions.promote_bound(
                    req,
                    &self.standards,
                    &self.provenance,
                    None,
                    Some(history),
                )?;
            }
            FactoryWalOp::PromotionReportGatedCreate(req) => {
                crate::release::promote_gated(
                    &mut self.promotions,
                    &mut self.releases,
                    &self.builds,
                    &self.designs,
                    &self.requirements,
                    &self.standards,
                    &self.provenance,
                    req,
                    Some(history),
                )?;
            }
            FactoryWalOp::ReleaseRegister(record) => {
                self.releases.restore_release(
                    history,
                    &self.promotions,
                    &self.builds,
                    &self.designs,
                    record.clone(),
                )?;
            }
            FactoryWalOp::TestResultRegister(result) => {
                // 旧快照缺登记序，旧 WAL 也保留旧排序来还原历史评价。歧义时新准出必须复测。
                self.promotions.register_test_result(result.clone())?;
                self.promotions
                    .last_test_ids
                    .remove(&crate::promotion::PromotionStore::stage_key(
                        &result.organization,
                        &result.space_id,
                        &result.artifact_digest,
                    ));
            }
            _ => self.apply(op)?,
        }
        Ok(())
    }
}

pub(super) fn legacy_product(op: &FactoryWalOp) -> bool {
    use crate::promotion::LibraryStage;
    use FactoryWalOp::*;
    match op {
        PromotionStageRegister(entry) => entry.stage == LibraryStage::Product,
        PromotionCreate(req) | PromotionReportGatedCreate(req) => {
            req.to_stage == LibraryStage::Product
        }
        ReleaseRegister(_) | ReleaseRegisterChecked { .. } => true,
        _ => false,
    }
}
