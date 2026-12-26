//! 07.3 全局保留水位只接受连续页。只读拉取可以跳过不可见项，不产生确认资格。
use super::*;
use factory_core::workflow_event::{EventSubscription, PageReceipt};

fn receipt_for(cursor: u64, receipt: &str) -> PageReceipt {
    PageReceipt { cursor, sha256: sha256_hex(receipt.as_bytes()) }
}

impl<R: RuntimeClient + 'static, E: ToolExecutor + 'static> FactoryService<R, E> {
    fn reader_scope(&self, actor: &str, org: &str) -> Option<BTreeSet<String>> {
        self.memberships
            .visible_spaces(&self.spaces, actor, org, now_secs())
            .ok()
            .filter(|visible| !visible.is_empty())
    }

    // Admin 也不能代领受管页。确认时按当前成员关系重查整页，不只检查末项。
    pub(super) fn subscription_denial(
        &self,
        actor: &str,
        req: &FactoryRequest,
    ) -> Option<(u16, String, String)> {
        use FactoryRequest::*;
        let allowed = match req {
            WorkflowEventRegister { subscriber, owner, organization } => {
                self.events.subscriber_cursor(subscriber).is_none()
                    && self.reader_scope(owner, organization).is_some()
            }
            WorkflowEventUnregister { subscriber } => self.events.subscriber_cursor(subscriber).is_some(),
            // 历史 WAL 允许落后于水位的旧游标。只在实时入口禁止新增这种阻塞。
            WorkflowEventConfirm { subscriber, cursor } => {
                *cursor >= self.events.watermark() && self.events.subscription(subscriber).is_none()
            }
            WorkflowEventRead { subscriber, .. } | WorkflowEventAck { subscriber, .. } => {
                self.events.subscription(subscriber).is_some_and(|(sub, start)| {
                    if sub.owner != actor || start < self.events.watermark() {
                        return false;
                    }
                    let Some(vis) = self.reader_scope(actor, &sub.organization) else { return false };
                    let WorkflowEventAck { cursor, receipt, .. } = req else { return true };
                    let page = receipt_for(*cursor, receipt);
                    let Some(mut seqs) = self.events.ack_sequences(subscriber, &page) else { return false };
                    seqs.all(|seq| {
                        self.events.get(seq).is_some_and(|e| {
                            e.organization == sub.organization
                                && self.subscription_visible(&vis, &e.event_id, Some(e))
                        })
                    })
                })
            }
            _ => return None,
        };
        if allowed {
            return None;
        }
        let (_, target) = required_action(req, &self.workflows)?;
        Some((abi::EPERM, "订阅授权或交付回执无效".into(), target))
    }

    pub(super) fn register_subscription(&mut self, subscriber: String, owner: String, org: String) -> FactoryResponse {
        let nonce = match auth::generate_token() {
            Ok(value) => value,
            Err(message) => return FactoryResponse::Err { code: abi::EIO, message },
        };
        let registration = match EventSubscription::new(&subscriber, owner, org, self.events.watermark(), nonce) {
            Ok(value) => value,
            Err(message) => return FactoryResponse::Err { code: abi::EINVAL, message },
        };
        let prior = self.events.retention_checkpoint().into();
        self.save_subscription(FactoryWalOp::EventRegister { prior, subscriber, registration })
    }

    pub(super) fn unregister_subscription(&mut self, subscriber: String) -> FactoryResponse {
        let generation = self.events.generation(&subscriber).into();
        let prior = self.events.retention_checkpoint().into();
        self.save_subscription(FactoryWalOp::EventUnregister { prior, subscriber, generation })
    }

    pub(super) fn ack_subscription(&mut self, subscriber: String, cursor: u64, receipt: &str) -> FactoryResponse {
        let generation = self.events.generation(&subscriber).into();
        let page = receipt_for(cursor, receipt);
        let prior = self.events.retention_checkpoint().into();
        self.save_subscription(FactoryWalOp::EventPageAck { prior, subscriber, generation, page })
    }

    pub(super) fn read_subscription(&mut self, name: &str, limit: u32, actor: &str) -> FactoryResponse {
        let Some((sub, start)) = self.events.subscription(name) else {
            return FactoryResponse::Err { code: abi::EPERM, message: "订阅未登记".into() };
        };
        let Some(vis) = self.reader_scope(actor, &sub.organization) else {
            return FactoryResponse::Err { code: abi::EPERM, message: "订阅授权已失效".into() };
        };
        let (mut entries, _) = self.events.pull_after(start, limit as usize, |_| true);
        if let Some(gap) = entries.iter().position(|row| {
            let e = &row.event;
            e.organization != sub.organization || !self.subscription_visible(&vis, &e.event_id, Some(e))
        }) {
            entries.truncate(gap);
        }
        for row in &mut entries {
            row.event.causal_id = row.event.causal_id.take().filter(|id| {
                self.subscription_visible(&vis, id, self.event_source(id))
            });
        }
        let Some(next_cursor) = entries.last().map(|row| row.seq) else {
            return FactoryResponse::EventPage { entries, next_cursor: start, receipt: None };
        };
        // 只有收到本页响应才有回执原文。落盘后断线可从同一确认点重拉。
        let receipt = match auth::generate_token() {
            Ok(value) => value,
            Err(message) => return FactoryResponse::Err { code: abi::EIO, message },
        };
        let page = match self.events.bind_page(name, receipt_for(next_cursor, &receipt)) {
            Ok(page) => page,
            Err(message) => return FactoryResponse::Err { code: abi::EINVAL, message },
        };
        let prior = self.events.retention_checkpoint().into();
        let op = FactoryWalOp::EventPageDelivered { prior, subscriber: name.into(), page };
        match self.save_subscription(op) {
            FactoryResponse::Ok => FactoryResponse::EventPage { entries, next_cursor, receipt: Some(receipt) },
            error => error,
        }
    }

    pub(super) fn save_subscription(&mut self, op: FactoryWalOp) -> FactoryResponse {
        let op = match op {
            FactoryWalOp::EventCursorConfirm { subscriber, cursor }
                if !self.events.retention_checkpoint().is_empty() => FactoryWalOp::EventMaintenance {
                    prior: self.events.retention_checkpoint().into(), subscriber, cursor,
                },
            other => other,
        };
        let mut snap = self.snapshot();
        if let Err(message) = snap.apply(&op) {
            return FactoryResponse::Err { code: abi::EINVAL, message };
        }
        if let Err(e) = self.wal.append(&snap, &op) {
            return FactoryResponse::Err {
                code: abi::EIO,
                message: self.halt(format!("WAL 持久化失败: {e}")),
            };
        }
        self.events = snap.events;
        match op {
            FactoryWalOp::EventCursorConfirm { .. } | FactoryWalOp::EventMaintenance { .. }
            | FactoryWalOp::EventPageAck { .. } => {
                FactoryResponse::EventRetention { watermark: self.events.watermark() }
            }
            _ => FactoryResponse::Ok,
        }
    }
}
