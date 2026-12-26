//! IDE clients share build records. No workspace access or client-side state.
use super::*;
use factory_core::build::DiffStatus;
use serde_json::json;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub enum IdeEdit {
    Revise {
        proposed_commit: String,
        commit_digest: String,
        patch: String,
    },
    Submit {
        diff_id: String,
        summary: String,
        files: Vec<String>,
    },
}

impl<R: RuntimeClient + 'static, E: ToolExecutor + 'static> FactoryService<R, E> {
    // A space ID can survive reassignment. Its current membership alone is
    // insufficient to read a patch registered under the previous organization.
    pub(super) fn ide_owner_error(&self, req: &FactoryRequest) -> Option<(u16, String, String)> {
        use FactoryRequest::*;
        let (org, space, target) = match req {
            IdeStatus {
                organization,
                change_id,
                ..
            }
            | IdeWrite {
                organization,
                change_id,
                ..
            }
            | BuildChangeRevise {
                organization,
                change_id,
                ..
            }
            | BuildChangePause {
                organization,
                change_id,
                ..
            }
            | BuildChangeResume {
                organization,
                change_id,
                ..
            }
            | BuildChangeRollback {
                organization,
                change_id,
                ..
            }
            | BuildDiffRegister {
                organization,
                change_id,
                ..
            }
            | BuildConfirmationSubmit {
                organization,
                change_id,
                ..
            }
            | BuildMergeRecord {
                organization,
                change_id,
                ..
            } => {
                let change = self.builds.changes.get(change_id)?;
                (
                    &change.organization,
                    &change.space_id,
                    format!("build-change:{organization}:{change_id}"),
                )
            }
            BuildContextQuery {
                organization,
                context_id,
            }
            | BuildContextDispatch {
                organization,
                context_id,
                ..
            }
            | BuildContextAdvance {
                organization,
                context_id,
                ..
            }
            | BuildContextPause {
                organization,
                context_id,
                ..
            }
            | BuildContextResume {
                organization,
                context_id,
                ..
            }
            | BuildContextRollback {
                organization,
                context_id,
                ..
            }
            | BuildChangeRegister {
                organization,
                context_id,
                ..
            } => {
                let ctx = self.builds.contexts.get(context_id)?;
                (
                    &ctx.organization,
                    &ctx.space_id,
                    format!("build-context:{organization}:{context_id}"),
                )
            }
            // A new context has no historical owner. Let the normal registration
            // path diagnose wrong orgs, but do not create one on a detached tree.
            BuildContextRegister {
                organization,
                space_id,
                context_id,
                ..
            } if self.memberships_configured
                && matches!(
                    self.memberships.organization_of(&self.spaces, space_id),
                    Ok(None)
                ) =>
            {
                (
                    organization,
                    space_id,
                    format!("build-context:{organization}:{context_id}"),
                )
            }
            _ => return None,
        };
        match self.memberships.organization_of(&self.spaces, space) {
            Ok(Some(owner)) if owner == *org => None,
            // A deliberately emptied directory is still configured, including after restart.
            Ok(None)
                if !self.memberships_configured
                    && !matches!(req, IdeStatus { .. } | IdeWrite { .. }) =>
            {
                None
            }
            _ => Some((abi::EPERM, "原组织与空间当前归属不一致".into(), target)),
        }
    }

    // Live protocols share this gate before build_commit appends anything. WAL
    // replay restores the original decisions without authorizing new work.
    pub(super) fn check_build_submission(&self, op: &FactoryWalOp) -> Result<(), String> {
        use factory_core::build::BuildStatus;
        use FactoryWalOp::*;
        let check_build = |id: &str| {
            // Leave missing or invalidated builds to their original diagnostic
            // (including the missing-report audit label).
            if let Some(build) = self
                .builds
                .builds
                .get(id)
                .filter(|b| b.status != BuildStatus::Invalidated)
            {
                self.builds.check_build_review(build)?;
            }
            Ok(())
        };
        match op {
            BuildContextDispatch { context_id, .. } => {
                if self
                    .builds
                    .contexts
                    .get(context_id)
                    .is_some_and(|ctx| ctx.status == LifecycleStatus::Paused)
                {
                    return Err(format!("上下文 {context_id} 已暂停，不能派发"));
                }
            }
            BuildDiffRegister { change_id, .. } => {
                self.builds.check_patch_context(change_id)?;
            }
            BuildConfirmationSubmit {
                change_id,
                diff_id,
                by,
                ..
            } => {
                self.builds.check_diff_review(change_id, diff_id, by)?;
            }
            BuildIsolatedCreate(input) => {
                self.builds.check_confirmed_diff(
                    &input.change_id,
                    &input.diff_id,
                    &input.confirmation_id,
                    input.context_version,
                )?;
            }
            BuildMergeRecord {
                change_id,
                confirmation_id,
                context_version,
                ..
            } => {
                if let Some(review) = self.builds.confirmations.get(confirmation_id) {
                    self.builds.check_confirmed_diff(
                        change_id,
                        &review.diff_id,
                        confirmation_id,
                        *context_version,
                    )?;
                }
            }
            BuildExecute { build_id, .. }
            | BuildGate {
                build_id,
                passed: true,
                ..
            } => return check_build(build_id),
            BuildRunRecord(input) => return check_build(&input.build_id),
            BuildPreviewRegister(input) => return check_build(&input.build_id),
            BuildPerfBaselineRegister { run_id, .. } => {
                if let Some(run) = self.builds.runs.get(run_id) {
                    return check_build(&run.build_id);
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn current_ide_diff(&self, id: &str) -> Option<&ChangeDiff> {
        self.builds
            .diffs
            .values()
            .find(|d| d.change_id == id && d.status == DiffStatus::Current)
    }

    // Compare under the same lock as the build operation. A client preflight would
    // race both change revisions and same-version diff replacement.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn ide_write(
        &mut self,
        org: &str,
        id: &str,
        context_version: u64,
        change_version: u64,
        previous: Option<&str>,
        edit: IdeEdit,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let (action, target) = match &edit {
            IdeEdit::Revise { .. } => (Action::WorkflowAdvance, format!("build-change:{org}:{id}")),
            IdeEdit::Submit { diff_id, .. } => (
                Action::WorkflowCreate,
                format!("build-diff:{org}:{diff_id}"),
            ),
        };
        let Some(change) = self
            .builds
            .changes
            .get(id)
            .filter(|c| c.organization == org)
        else {
            return self.reject_with_audit(actor, role, action, target, "变更不可用".into());
        };
        // The build confirmation gate excludes the patch author. Bind the IDE
        // diff submitter to that same identity so it excludes both.
        if matches!(edit, IdeEdit::Submit { .. }) && actor != change.author {
            return self.reject_with_audit(
                actor,
                role,
                action,
                target,
                "仅当前补丁作者可从 IDE 提交该版本差异".into(),
            );
        }
        let current = self.current_ide_diff(id).map(|d| d.diff_id.as_str());
        // A revision can rebase onto a newer context. Publishing the previous
        // patch against a different context without revising it cannot.
        if change.version != change_version
            || current != previous
            || (matches!(edit, IdeEdit::Submit { .. }) && change.context_version != context_version)
        {
            let reason = format!(
                "操作已过期，请刷新。变更 {id} 现行版本 {}，绑定上下文版本 {}，现行差异 {}",
                change.version,
                change.context_version,
                current.unwrap_or("@")
            );
            return self.reject_with_audit(actor, role, action, target, reason);
        }
        match edit {
            IdeEdit::Revise {
                proposed_commit,
                commit_digest,
                patch,
            } => self.build_change_revise(
                org,
                id,
                context_version,
                &proposed_commit,
                &commit_digest,
                &sha256_hex(patch.as_bytes()),
                &patch,
                actor,
                role,
            ),
            IdeEdit::Submit {
                diff_id,
                summary,
                files,
            } => self.build_diff_register(
                org,
                &diff_id,
                id,
                context_version,
                files,
                &summary,
                actor,
                role,
            ),
        }
    }

    pub(super) fn ide_status(
        &mut self,
        org: &str,
        id: &str,
        selected: Option<&str>,
        actor: &str,
        role: ActorRole,
    ) -> FactoryResponse {
        let target = format!("build-change:{org}:{id}");
        let Some(change) = self
            .builds
            .changes
            .get(id)
            .filter(|c| c.organization == org)
        else {
            return self.reject_with_audit(
                actor,
                role,
                Action::WorkflowCreate,
                target,
                "变更不可用".into(),
            );
        };
        let context_id = change.context_id.clone();
        let context = match self.build_context_query(org, &context_id, actor, role) {
            FactoryResponse::BuildContext(ctx) => ctx,
            other => return other,
        };
        let change = &self.builds.changes[id];
        if context.space_id != change.space_id {
            return self.reject_with_audit(
                actor,
                role,
                Action::WorkflowCreate,
                target,
                "变更与上下文空间不一致".into(),
            );
        }
        let current = self.current_ide_diff(id);
        let diff = match selected {
            None => current,
            Some(key) => match self.builds.diffs.get(key).filter(|d| {
                d.change_id == id
                    && d.context_id == context_id
                    && d.organization == org
                    && d.space_id == change.space_id
            }) {
                Some(d) => Some(d),
                None => {
                    return self.reject_with_audit(
                        actor,
                        role,
                        Action::WorkflowCreate,
                        target,
                        "差异不可用".into(),
                    )
                }
            },
        };
        let confirmation = diff.and_then(|d| {
            self.builds
                .confirmations
                .values()
                .find(|c| c.diff_id == d.diff_id)
        });
        // Never substitute the latest patch for a missing historical snapshot.
        let version = diff.map_or(change.version, |d| d.change_version);
        let (author, baseline, proposed, patch, digest) = if version == change.version {
            (
                &change.author,
                &change.baseline_commit,
                &change.proposed_commit,
                &change.patch,
                &change.patch_digest,
            )
        } else if let Some(old) = change.history.iter().find(|s| s.version == version) {
            (
                &old.by,
                &old.baseline_commit,
                &old.proposed_commit,
                &old.patch,
                &old.patch_digest,
            )
        } else {
            return self.reject_with_audit(
                actor,
                role,
                Action::WorkflowCreate,
                target,
                "历史补丁不可用".into(),
            );
        };
        FactoryResponse::IdeStatus(json!({
            "organization": org, "space_id": context.space_id, "work":context.work,
            "context_id":context_id, "context_version":context.version, "context_status":context.status,
            "source_commit":context.source_commit, "commit_digest":context.commit_digest,
            "change_id":id, "change_version":change.version, "change_status":change.status,
            "change_context_version":change.context_version, "current_diff_id":current.map(|d| &d.diff_id),
            "author":author, "baseline_commit":baseline, "proposed_commit":proposed,
            "patch":patch, "patch_digest":digest, "patch_version":version,
            "diff":diff, "confirmation":confirmation,
        }))
    }
}
