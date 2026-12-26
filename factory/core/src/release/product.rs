use super::*;

impl ReleaseStore {
    /// 每次登记均在决策时刻重核证据。历史闸门只证明该制品经逐级晋升进入产品库。
    pub fn register_release(
        &mut self,
        promotions: &PromotionStore,
        builds: &BuildStore,
        designs: &DesignStore,
        requirements: &RequirementStore,
        standards: &StandardsStore,
        provenance: &ProvenanceStore,
        qa: &[(String, String)],
        record: ReleaseRecord,
    ) -> Result<(), String> {
        let gated = self.registration_basis(promotions, builds, &record)?;
        let org = &record.organization;
        let space = &record.space_id;
        let digest = &record.artifact_digest;
        let promotion = promotions
            .promotions
            .iter()
            .find(|p| {
                p.promotion_id == gated.promotion_id
                    && p.organization == *org
                    && p.space_id == *space
                    && p.target_space_id == *space
                    && p.artifact_digest == *digest
                    && p.to_stage == LibraryStage::Product
                    && p.from_stage == LibraryStage::Controlled
                    && p.at_ms == gated.at_ms
                    && p.at_ms <= record.at_ms
            })
            .ok_or_else(|| {
                format!("{AUDIT_LABEL_RELEASE_MISSING_REPORT}: 缺同空间产品库晋升依据")
            })?;
        let gate = report_gate_for_decision(builds, designs, requirements, org, space, digest, ReportDecision::Product).map_err(|msg| {
            format!("{AUDIT_LABEL_RELEASE_MISSING_REPORT}: 发布 {} 被拒：闸门晋升 {} 绑定的构建 {} 复核失败（{msg}）",record.release_id,gated.promotion_id,gated.build_id)
        })?;
        let build = &builds.builds[&gate.build_id];
        if gate.build_id != gated.build_id && build.at_ms <= builds.builds[&gated.build_id].at_ms {
            return Err(format!(
                "{AUDIT_LABEL_RELEASE_MISSING_REPORT}: 不得回退到较早构建 {}",
                gate.build_id
            ));
        }
        promotions.require_quality(
            org,
            space,
            digest,
            &format!("发布 {}", record.release_id),
            record.at_ms,
            false,
        )?;
        gate.check_product_reports(builds, promotions)?;
        let approval = qa_signoff_gate(
            promotions,
            standards,
            provenance,
            org,
            space,
            space,
            &promotion.object_type,
            digest,
            qa,
            record.at_ms,
        )?;
        promotions.check_product_approval(&approval, build, record.at_ms)?;
        promotions.require_product_source(
            provenance,
            org,
            space,
            digest,
            Some(build),
            record.at_ms,
        )?;
        self.release_builds.insert(record.release_id.clone(), gate.build_id);
        self.releases.insert(record.release_id.clone(), record);
        Ok(())
    }

    pub(crate) fn restore_release(
        &mut self,
        history: crate::wal::LegacyReplay,
        promotions: &PromotionStore,
        builds: &BuildStore,
        designs: &DesignStore,
        record: ReleaseRecord,
    ) -> Result<(), String> {
        let gated = self.registration_basis(promotions, builds, &record)?;
        builds.build_for_decision(designs, &builds.builds[&gated.build_id], Some(&history))?;
        self.releases.insert(record.release_id.clone(), record);
        Ok(())
    }

    fn registration_basis(
        &self,
        promotions: &PromotionStore,
        builds: &BuildStore,
        record: &ReleaseRecord,
    ) -> Result<&GatedPromotionRecord, String> {
        check_id("发布 ID", &record.release_id)?;
        check_id("发布所属组织", &record.organization)?;
        check_id("发布所属空间", &record.space_id)?;
        if !is_safe_version(&record.version_label, MAX_RELEASE_VERSION_BYTES) {
            return Err(format!(
                "发布版本标签非法（须为字母数字与 . _ + -，≤{MAX_RELEASE_VERSION_BYTES} 字节）: {:?}",
                record.version_label
            ));
        }
        check_digest("发布制品摘要", &record.artifact_digest)?;
        check_text("发布人", &record.released_by, MAX_RELEASE_TEXT_BYTES)?;
        if self.releases.contains_key(&record.release_id) {
            return Err(format!(
                "发布 ID 已存在，拒绝重复登记: {}",
                record.release_id
            ));
        }
        let Some(entry) = promotions.stage_of(
            &record.organization,
            &record.space_id,
            &record.artifact_digest,
        ) else {
            return Err(format!(
                "发布 {} 引用的制品 {} 在组织 {} 空间 {} 未登记入库",
                record.release_id, record.artifact_digest, record.organization, record.space_id
            ));
        };
        if entry.stage != LibraryStage::Product {
            return Err(format!(
                "发布 {} 被拒：制品 {} 在空间 {} 当前在 {} 库，发布须在产品库（dev→controlled→product 逐级晋升）",
                record.release_id,
                record.artifact_digest,
                record.space_id,
                entry.stage.as_label()
            ));
        }
        let gated = self
            .gated_promotions
            .values()
            .filter(|gated| {
                gated.organization == record.organization
                    && gated.target_space_id == record.space_id
                    && gated.artifact_digest == record.artifact_digest
                    && gated.to_stage == LibraryStage::Product
            })
            .max_by(|a, b| {
                (a.at_ms, a.promotion_id.as_str()).cmp(&(b.at_ms, b.promotion_id.as_str()))
            });
        let Some(gated) = gated else {
            return Err(format!(
                "{AUDIT_LABEL_RELEASE_MISSING_REPORT}: 发布 {} 被拒：制品 {} 在空间 {} 没有经报告闸门晋升到产品库的记录——缺报告禁止晋升，未经报告闸门的晋升不得登记发布",
                record.release_id, record.artifact_digest, record.space_id
            ));
        };
        // M-7：登记时刻复核闸门晋升绑定的构建仍当前有效——闸门之后构建失效（变更修订 / 08.1
        // 接口升版等）不得据此登记发布；须重建并重新经报告闸门晋升。
        let Some(build) = builds.builds.get(&gated.build_id) else {
            return Err(format!(
                "{AUDIT_LABEL_RELEASE_MISSING_REPORT}: 发布 {} 被拒：闸门晋升 {} 绑定的构建 {} 不在档——无法复核发布依据，须重建并重新经报告闸门晋升",
                record.release_id, gated.promotion_id, gated.build_id
            ));
        };
        if build.organization != record.organization
            || build.space_id != record.space_id
            || build.artifact_digest != record.artifact_digest
        {
            return Err(format!(
                "{AUDIT_LABEL_RELEASE_MISSING_REPORT}: 发布 {} 被拒：闸门晋升 {} 绑定的构建 {} 与发布制品 {}（组织 {}/空间 {}）不对应——无法复核发布依据",
                record.release_id,
                gated.promotion_id,
                gated.build_id,
                record.artifact_digest,
                record.organization,
                record.space_id
            ));
        }
        Ok(gated)
    }
}

impl ReportGateReport {
    /// 08.3 的闸门报告只存运行和报告 ID；在产品决策时还须核对实际在档的报告。
    pub(crate) fn check_product_reports(
        &self,
        builds: &BuildStore,
        promotions: &PromotionStore,
    ) -> Result<(), String> {
        let result = promotions
            .latest_test_result(&self.organization, &self.space_id, &self.artifact_digest)
            .ok_or_else(|| {
                format!(
                    "{}: 缺测试结果",
                    crate::promotion::AUDIT_LABEL_TEST_GATE_BLOCKED
                )
            })?;
        let seen = promotions.tested_run_counts.get(&result.result_id);
        if seen.is_some_and(|count| *count != builds.run_watermark(&self.build_id)) {
            return Err(format!(
                "{}: 构建 {} 的运行记录已变化，须复测并重新评价",
                crate::promotion::AUDIT_LABEL_TEST_GATE_BLOCKED,
                self.build_id
            ));
        }
        for item in &self.reports {
            let missing = || {
                format!("{AUDIT_LABEL_RELEASE_MISSING_REPORT}: 构建 {} 的报告 {} 缺失、已失效或与运行不符", self.build_id, item.report_id)
            };
            let run = builds.runs.get(&item.run_id).ok_or_else(missing)?;
            let report = builds.reports.get(&item.report_id).ok_or_else(missing)?;
            if report.organization != self.organization
                || report.space_id != self.space_id
                || report.kind != item.kind
                || report.build_id != self.build_id
                || report.report_id != item.report_id
                || report.digest != run.report_digest
                || report.stale.is_some()
                || report.at_ms != run.at_ms
                || run.organization != self.organization
                || run.space_id != self.space_id
                || builds.runs.values().any(|r| {
                    r.build_id == self.build_id
                        && r.kind == item.kind
                        && r.at_ms == run.at_ms
                        && r.outcome == RunOutcome::Failed
                })
            {
                return Err(missing());
            }
            // 无水位的旧记录不能证明同毫秒报告先于测试。
            if result.at_ms < report.at_ms || (result.at_ms == report.at_ms && seen.is_none()) {
                return Err(format!(
                    "{}: 最新报告 {} 晚于测试结果 {}，须复测并重新评价",
                    crate::promotion::AUDIT_LABEL_TEST_GATE_BLOCKED,
                    item.report_id,
                    result.result_id
                ));
            }
        }
        Ok(())
    }
}

/// 仅同一构建、同类运行内该用例的较新有效复测可以取代旧结果。
/// 同毫秒保留全部结论，缺测、其他用例通过、失效报告都不能消除失败。
pub(super) fn current_coverage(
    builds: &BuildStore,
    designs: &DesignStore,
    requirements: &RequirementStore,
    build: &crate::build::IsolatedBuild,
    items: &[String],
) -> Result<CoverageReport, String> {
    let mut latest = BTreeMap::new();
    for run in builds
        .runs
        .values()
        .filter(|run| run.build_id == build.build_id && run.stale.is_none())
    {
        for case in &run.case_results {
            let at = latest
                .entry((run.kind, case.case_id.as_str()))
                .or_insert(run.at_ms);
            *at = (*at).max(run.at_ms);
        }
    }
    builds.coverage_for_runs(
        designs,
        requirements,
        &build.organization,
        &build.build_id,
        items,
        None,
        |run, case| latest.get(&(run.kind, case.case_id.as_str())) == Some(&run.at_ms),
    )
}
