use super::*;
use factory_core::membership::MembershipRecord;

impl<R: RuntimeClient + 'static, E: ToolExecutor + 'static> FactoryService<R, E> {
    fn ticket_members<'a>(&'a self, space: &str) -> impl Iterator<Item = &'a MembershipRecord> {
        let now = now_secs();
        self.spaces
            .lineage(space)
            .unwrap_or_default()
            .into_iter()
            .rev()
            .flat_map(move |s| self.memberships.active_memberships(&s.id, now))
    }

    pub(super) fn ticket_member(&self, space: &str, actor: &str) -> Option<MembershipRecord> {
        self.ticket_members(space)
            .find(|m| m.principal == actor)
            .cloned()
    }

    // UDS 与 HTTP 只会自动重载各自的身份源，受托人可能来自另一个入口。
    fn ticket_user(&self, principal: &str) -> bool {
        let actors = self
            .actors_path
            .as_deref()
            .map(ActorDirectory::load)
            .transpose();
        let tokens = self
            .tokens_path
            .as_deref()
            .map(TokenStore::load)
            .transpose();
        let uds = actors.as_ref().is_ok_and(|directory| {
            directory
                .as_ref()
                .unwrap_or(&self.actors)
                .entries()
                .iter()
                .any(|(_, who, role)| who == principal && *role == ActorRole::EndUser)
        });
        uds || tokens.as_ref().is_ok_and(|directory| {
            directory
                .as_ref()
                .unwrap_or(&self.tokens)
                .entries()
                .iter()
                .any(|(_, who, role)| who == principal && *role == ActorRole::EndUser)
        })
    }

    pub(super) fn handoff_scope_matches(&self, organization: &str, space: &str) -> bool {
        match self.memberships.organization_of(&self.spaces, space) {
            Ok(Some(org)) => org == organization,
            // 旧单租户曾只按角色授权。已加载过目录即使后来清空，也不能回退。
            Ok(None) => !self.memberships_configured && self.memberships.organizations().is_empty(),
            Err(_) => false,
        }
    }

    // 流水线故障转单（含旧快照）有受信任的 handoff；不能从当前空间反推原组织，
    // 也不能为此前没有知识来源资格的单补造 knowledge.sources。
    pub(super) fn handoff_owner_matches(&self, t: &Ticket) -> bool {
        self.releases
            .handoffs
            .values()
            .filter(|h| h.ticket_id == t.id)
            .all(|h| {
                h.space_id == t.space_id && self.handoff_scope_matches(&h.organization, &t.space_id)
            })
    }

    pub(super) fn current_ticket(&self, t: &Ticket) -> bool {
        !self.tickets.retired(&t.id)
            && self.ticket_owner_matches(t)
            && self.handoff_owner_matches(t)
    }

    // 验收的业务前置也须在通用允许审计之前完成，失败仅写一条带具体动作的否认审计。
    pub(super) fn check_ticket_decision(&self, req: &FactoryRequest) -> Result<(), String> {
        use FactoryRequest::*;
        let (id, op) = match req {
            TicketClose { id } => (id, "close"),
            TicketReject { id, .. } => (id, "reject"),
            TicketDelegate { id, .. } => (id, "delegate"),
            _ => return Ok(()),
        };
        let ticket = self
            .tickets
            .get(id)
            .ok_or_else(|| format!("{op}: 工单不存在"))?;
        match req {
            TicketDelegate { .. } if matches!(ticket.status, TicketStatus::Closed) => {
                Err("delegate: 工单已关闭".into())
            }
            TicketDelegate { .. } => Ok(()),
            _ if !matches!(ticket.status, TicketStatus::Resolved { .. }) => {
                Err(format!("{op}: 仅 Resolved 工单可验收"))
            }
            TicketReject { reason, .. } if reason.trim().is_empty() => {
                Err("reject: 拒收须说明原因".into())
            }
            _ => Ok(()),
        }
    }

    pub(super) fn ticket_denial(
        &self,
        actor: &str,
        role: ActorRole,
        req: &FactoryRequest,
    ) -> Option<(u16, String, String)> {
        use FactoryRequest::*;
        let id = match req {
            TicketResolve { id, .. }
            | TicketTriage { id, .. }
            | TicketEscalateToWorkflow { ticket_id: id, .. }
            | TicketClose { id }
            | TicketReject { id, .. }
            | TicketHistory { id }
            | TicketDelegate { id, .. } => id,
            _ => return None,
        };
        let t = self.tickets.get(id)?;
        let deny = || {
            Some((
                abi::EPERM,
                "工单授权无效或原始归属不可核实".into(),
                format!("ticket:{id}"),
            ))
        };
        if role == ActorRole::Admin && matches!(req, TicketHistory { .. }) {
            return None;
        }
        if !self.handoff_owner_matches(t) {
            return deny();
        }
        if role == ActorRole::Admin && !matches!(req, TicketDelegate { .. }) {
            return None;
        }
        let record = self.tickets.records.get(id);
        if self.tickets.retired(id) {
            return deny();
        }
        if matches!(
            req,
            TicketResolve { .. } | TicketTriage { .. } | TicketEscalateToWorkflow { .. }
        ) {
            return None; // 历史工单仍按原有处理权限及归属校验办理。
        }
        if !self.knowledge.sources.contains_key(id) || !self.ticket_owner_matches(t) {
            return deny();
        }
        if matches!(req, TicketHistory { .. }) {
            return None; // 仍经通用成员与原始归属校验。
        }
        let live = |m: &&MembershipRecord| self.ticket_members(&t.space_id).any(|cur| cur == *m);
        let Some(owner) = record.and_then(|r| r.submitter.as_ref()).filter(live) else {
            return deny();
        };
        if role != ActorRole::EndUser {
            return deny();
        }
        if let TicketDelegate { principal, .. } = req {
            if owner.principal != actor
                || principal.as_ref().is_some_and(|p| {
                    p == actor
                        || self.scope_check_space(p, &t.space_id, now_secs()).is_err()
                        || self.ticket_member(&t.space_id, p).is_none()
                        || !self.ticket_user(p)
                })
            {
                return deny();
            }
        } else if owner.principal != actor
            && (!self.ticket_user(&owner.principal)
                || !record
                    .and_then(|r| r.delegate.as_ref())
                    .filter(live)
                    .is_some_and(|m| m.principal == actor))
        {
            return deny();
        }
        None
    }

    pub(super) fn update_ticket(
        &mut self,
        id: &str,
        actor: &str,
        step: TicketStep,
        workflow: Option<WorkItem>,
    ) -> FactoryResponse {
        let delegate = match &step {
            TicketStep::Delegated { principal: Some(p) } => self
                .tickets
                .get(id)
                .and_then(|t| self.ticket_member(&t.space_id, p)),
            _ => None,
        };
        let event = factory_core::tickets::TicketEvent {
            actor: actor.into(),
            step,
            at_ms: now_ms(),
        };
        self.commit_ticket(
            id,
            FactoryWalOp::TicketUpdated {
                id: id.into(),
                event,
                delegate,
                workflow: workflow.map(Box::new),
            },
        )
    }

    pub(super) fn commit_ticket(&mut self, id: &str, op: FactoryWalOp) -> FactoryResponse {
        let mut snap = self.snapshot();
        if let Err(message) = snap.apply(&op) {
            return FactoryResponse::Err {
                code: abi::EINVAL,
                message,
            };
        }
        let tickets = snap.tickets.clone();
        if let Err(message) = self.wal_append(snap, &op) {
            return FactoryResponse::Err {
                code: abi::EIO,
                message,
            };
        }
        self.tickets = tickets;
        match op {
            FactoryWalOp::TicketSubmitted {
                owner: Some(owner), ..
            } => {
                self.knowledge.sources.insert(id.into(), owner);
            }
            FactoryWalOp::TicketUpdated {
                workflow: Some(w), ..
            } => {
                self.workflows.items.insert(w.id.clone(), *w);
            }
            _ => {}
        }
        FactoryResponse::Ticket(self.tickets.get(id).unwrap().clone())
    }
}
