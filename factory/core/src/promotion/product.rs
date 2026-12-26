use super::*;

impl PromotionStore {
    pub(crate) fn require_quality(
        &self,
        organization: &str,
        space_id: &str,
        artifact_digest: &str,
        who: &str,
        now: u64,
        historical: bool,
    ) -> Result<(), String> {
        let Some(result) = self.latest_test_result(organization, space_id, artifact_digest) else {
            return Err(format!(
                "{AUDIT_LABEL_TEST_GATE_BLOCKED}: {who} 被拒：没有测试结果记录——发布前须有测试结果记录（无记录视为未达标）"
            ));
        };
        if !result.met() {
            return Err(format!(
                "{AUDIT_LABEL_TEST_GATE_BLOCKED}: {who} 被拒：最新测试结果 {} 未达标（{} 项中失败 {} 项）——测试未达标不得发布（决策时刻从测试结果重新推导，不采信陈旧评价）",
                result.result_id,
                result.total(),
                result.failed()
            ));
        }
        let evaluation = if historical {
            self.evaluations
                .iter()
                .filter(|e| {
                    e.organization == organization
                        && e.space_id == space_id
                        && e.artifact_digest == artifact_digest
                })
                .max_by_key(|e| (e.at_ms, e.evaluation_id.as_str()))
        } else {
            self.latest_evaluation(organization, space_id, artifact_digest)
        };
        let evaluation = match evaluation {
            Some(evaluation) if evaluation.met && evaluation.evidence_ref == result.result_id => evaluation,
            Some(evaluation) if !evaluation.met => {
                return Err(format!(
                    "{AUDIT_LABEL_TEST_GATE_BLOCKED}: {who} 被拒：最新评价 {} 未达标（{}）——测试未达标不得发布",
                    evaluation.evaluation_id, evaluation.detail
                ))
            }
            Some(evaluation) => {
                return Err(format!(
                    "{AUDIT_LABEL_TEST_GATE_BLOCKED}: {who} 被拒：最新评价 {} 的证据引用 {} 不是最新测试结果 {}——评价已陈旧，须对最新测试结果重跑质量门禁并回写评价",
                    evaluation.evaluation_id, evaluation.evidence_ref, result.result_id
                ))
            }
            None => {
                return Err(format!(
                    "{AUDIT_LABEL_TEST_GATE_BLOCKED}: {who} 被拒：没有评价记录——发布前须先做质量门禁核查并回写评价"
                ))
            }
        };
        if !historical {
            let key = Self::stage_key(organization, space_id, artifact_digest);
            let ambiguous = !self.last_test_ids.contains_key(&key)
                && self.test_results.values().any(|r| {
                    r.organization == organization
                        && r.space_id == space_id
                        && r.artifact_digest == artifact_digest
                        && r.at_ms == result.at_ms
                        && r.result_id != result.result_id
                });
            if !self.last_assessment_ids.contains_key(&key) {
                let times = self
                    .assessments
                    .values()
                    .filter(|a| {
                        a.organization == organization
                            && a.space_id == space_id
                            && a.artifact_digest == artifact_digest
                    })
                    .map(|a| a.at_ms);
                if let Some(latest) = times.clone().max() {
                    if times.filter(|&t| t == latest).count() > 1 {
                        return Err(format!(
                            "{AUDIT_LABEL_UNASSESSED}: 旧测评结论同毫秒并列，须重新测评"
                        ));
                    }
                }
            }
            if ambiguous || evaluation.at_ms < result.at_ms || evaluation.at_ms > now {
                return Err(format!("{AUDIT_LABEL_TEST_GATE_BLOCKED}: {who} 被拒：测试与评价时序不明或失效，须重新测试并回写评价"));
            }
        }
        Ok(())
    }

    /// 只接受该范围内真实的来源与受控验签；例外可供展示，不能替代产品证据。
    pub(crate) fn require_product_source(
        &self,
        provenance: &ProvenanceStore,
        org: &str,
        space: &str,
        digest: &str,
        build: Option<&crate::build::IsolatedBuild>,
        now: u64,
    ) -> Result<(), String> {
        use crate::provenance::PolicyStatus;
        // 规则库没有组织维度。每套已配置的离线规则采用最新登记版本，旧版本留档。
        let mut current = BTreeMap::new();
        for (key, pack) in &provenance.rule_packs {
            let version = current.entry(&pack.pack_id).or_insert((pack.at_ms, key));
            *version = (*version).max((pack.at_ms, key));
        }
        let packs = current
            .values()
            .map(|(_, key)| (*key).clone())
            .collect::<Vec<_>>();
        let gate = provenance.release_gate(org, space, digest, &packs, now)?;
        let denied = |why: &str| {
            format!("{AUDIT_LABEL_PROMOTION_REJECTED}: 制品 {digest} 来源准出被拒：{why}")
        };
        let binding = gate.binding.ok_or_else(|| denied("无来源绑定"))?;
        binding.validate()?;
        if gate.signer_revoked {
            return Err(denied("绑定签发者已撤销"));
        }
        if !gate.passed
            || !gate.signature_verified
            || !gate.gaps.is_empty()
            || binding.at_ms > now
            || !provenance.tools.contains_key(&binding.tool.key())
            || gate.rule_packs.iter().any(|p| p.at_ms > now)
        {
            return Err(denied("来源、签发者、验签或规则库无效"));
        }
        let verification = provenance
            .effective_verification_by_signer(org, space, digest, &binding.signer)
            .ok_or_else(|| denied("无有效验签"))?;
        let policy = &provenance.policies[&verification.policy];
        if verification.at_ms > now
            || verification.signature_digest.is_empty()
            || provenance.signature_recalled(digest, &verification.signature_digest)
            || !matches!(policy.status, PolicyStatus::Controlled {at_ms,..} if at_ms <= verification.at_ms)
            || policy.algorithm != verification.algorithm
            || !policy.required_signers.contains(&binding.signer)
            || !policy
                .trust_roots
                .iter()
                .any(|r| r.root_id == verification.trust_root)
        {
            return Err(denied("签名已召回或受控验签依据无效"));
        }
        if let Some(build) = build {
            let result = self
                .latest_test_result(org, space, digest)
                .ok_or_else(|| denied("缺测试结果"))?;
            if result.build_id != build.build_id {
                return Err(format!(
                    "{AUDIT_LABEL_TEST_GATE_BLOCKED}: 测试结果 {} 所属构建 {} 与报告构建 {} 不一致",
                    result.result_id, result.build_id, build.build_id
                ));
            }
            if binding.source_commit != build.commit_id || build.at_ms > now {
                return Err(denied("来源提交与当前构建不一致或构建时间无效"));
            }
        }
        Ok(())
    }
}

impl PromotionStore {
    pub fn register_test_for_build(
        &mut self,
        record: TestResultRecord,
        builds: &crate::build::BuildStore,
    ) -> Result<(), String> {
        // 运行只追加、ID 唯一；统计整构建，不以调用方选择的运行 ID 推断同毫秒顺序。
        let runs = builds.run_watermark(&record.build_id);
        let id = record.result_id.clone();
        self.register_test_result(record)?;
        self.tested_run_counts.insert(id, runs);
        Ok(())
    }

    pub fn approve_for_build(
        &mut self,
        req: &ApprovalRequest,
        standards: &StandardsStore,
        provenance: &ProvenanceStore,
        builds: &crate::build::BuildStore,
        designs: &crate::design::DesignStore,
    ) -> Result<(ApprovalRecord, RecheckReport), String> {
        let build = builds
            .builds
            .values()
            .filter(|b| {
                b.organization == req.organization
                    && b.space_id == req.space_id
                    && b.artifact_digest == req.artifact_digest
                    && builds.build_is_current(designs, b).is_ok()
            })
            .max_by_key(|b| (b.at_ms, b.build_id.as_str()))
            .map(|b| b.build_id.clone())
            .unwrap_or_default();
        let outcome = self.approve(req, standards, provenance)?;
        self.approval_builds.insert(req.approval_id.clone(), build);
        Ok(outcome)
    }

    pub(crate) fn check_product_approval(
        &self,
        approval: &ApprovalRecord,
        build: &crate::build::IsolatedBuild,
        now: u64,
    ) -> Result<(), String> {
        let entry = self.stage_of(&build.organization, &build.space_id, &build.artifact_digest);
        let matching = match self.approval_builds.get(&approval.approval_id) {
            Some(id) => *id == build.build_id && approval.at_ms >= build.at_ms,
            // 旧审批无法证明同毫秒顺序；只接受严格晚于构建的证据。
            None => approval.at_ms > build.at_ms,
        };
        if !matching || approval.at_ms > now || !entry.is_some_and(|e| e.author == approval.author)
        {
            return Err(format!(
                "{AUDIT_LABEL_APPROVAL_REJECTED}: 构建 {} 须重新独立 QA 签署",
                build.build_id
            ));
        }
        Ok(())
    }
}
