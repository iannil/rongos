mod ticket_acceptance {
    use super::*;
    use FactoryRequest as Req;
    use FactoryResponse as Resp;

    fn fixture(tag: &str) -> GovEnv {
        let env = governed_env(tag);
        let mut members = standard_members();
        members.extend([
            ("beta", "proj-b", "gina", "user", 1, None),
            ("beta", "proj-b", "erin", "dev", 1, None),
        ]);
        write_memberships_file(&env.memberships_path, &members);
        env
    }

    fn open() -> Req {
        Req::TicketOpen {
            id: "t".into(),
            space_id: "proj-b".into(),
            reporter: "gina".into(),
            reporter_party: TicketParty::EndUser,
            title: "failure".into(),
            detail: "trace".into(),
        }
    }
    fn resolve() -> Req {
        Req::TicketResolve {
            id: "t".into(),
            resolution: "fixed".into(),
        }
    }
    fn close() -> Req {
        Req::TicketClose { id: "t".into() }
    }
    fn ok(resp: Resp) {
        assert!(matches!(resp, Resp::Ticket(_)), "{resp:?}");
    }
    fn denied(resp: Resp) {
        assert!(
            matches!(
                resp,
                Resp::Err {
                    code: abi::EPERM,
                    ..
                }
            ),
            "{resp:?}"
        );
    }
    #[test]
    fn submitter_closes_after_restart_but_reporter_field_and_resolver_cannot() {
        let mut env = fixture("own-ticket");
        ok(env.svc.handle_uds(scoped_caller(1006), open()));
        denied(env.svc.handle_uds(scoped_caller(1006), resolve()));
        ok(env.svc.handle_uds(scoped_caller(1005), resolve()));
        let mut svc = restart_governed(&env);
        denied(svc.handle_uds(scoped_caller(1007), close()));
        assert!(!svc.audits.last().unwrap().allowed);
        ok(svc.handle_uds(scoped_caller(1006), close()));
        assert_eq!(svc.tickets.get("t").unwrap().status, TicketStatus::Closed);
        denied(svc.handle_uds(scoped_caller(1005), close()));
    }

    #[test]
    fn delegate_rejects_with_reason_then_rework_is_accepted_and_timed() {
        let mut env = fixture("delegate-ticket");
        let owner = scoped_caller(1006);
        let delegate = scoped_caller(1007);
        let dev = scoped_caller(1005);
        let grant =
            || serde_json::from_str(r#"{"TicketDelegate":{"id":"t","principal":"gina"}}"#).unwrap();
        let reject = |reason: &str| {
            serde_json::from_value(serde_json::json!({"TicketReject":{"id":"t","reason":reason}}))
                .unwrap()
        };
        let history = || serde_json::from_str(r#"{"TicketHistory":{"id":"t"}}"#).unwrap();
        ok(env.svc.handle_uds(owner, open()));
        denied(env.svc.handle_uds(delegate, grant()));
        ok(env.svc.handle_uds(owner, grant()));
        assert!(matches!(
            env.svc.handle_uds(delegate, close()),
            Resp::Err {
                code: abi::EINVAL,
                ..
            }
        ));
        ok(env.svc.handle_uds(dev, resolve()));
        let mut svc = restart_governed(&env);
        assert!(matches!(
            svc.handle_uds(delegate, reject("  ")),
            Resp::Err {
                code: abi::EINVAL,
                ..
            }
        ));
        ok(svc.handle_uds(delegate, reject("still broken")));
        assert_eq!(svc.tickets.get("t").unwrap().status, TicketStatus::Open);
        assert!(matches!(
            svc.handle_uds(owner, close()),
            Resp::Err {
                code: abi::EINVAL,
                ..
            }
        ));
        ok(svc.handle_uds(
            UdsCaller::root(None),
            Req::TicketTriage {
                id: "t".into(),
                ops_owner: "ops".into(),
            },
        ));
        ok(svc.handle_uds(dev, resolve()));
        ok(svc.handle_uds(delegate, close()));
        denied(svc.handle_uds(scoped_caller(1001), history()));
        let read = serde_json::to_value(svc.handle_uds(owner, history())).unwrap();
        let h = &read["TicketHistory"];
        assert_eq!(h["events"][3]["step"]["rejected"]["reason"], "still broken");
        assert_eq!(h["events"][6]["actor"], "gina");
        assert!(h["sla"]["resolution_ms"].is_u64());
        assert!(h["sla"]["closure_ms"].as_u64() >= h["sla"]["resolution_ms"].as_u64());
        assert!(h["sla"]["target_ms"].is_null());
        assert_eq!(restart_governed(&env).tickets, svc.tickets);
    }

    #[test]
    fn wal_failure_leaves_resolved_ticket_and_history_unchanged() {
        let mut env = fixture("ticket-io");
        ok(env.svc.handle_uds(scoped_caller(1006), open()));
        ok(env.svc.handle_uds(scoped_caller(1005), resolve()));
        env.svc.wal.compact(&env.svc.snapshot()).unwrap();
        let before = env.svc.tickets.clone();
        let path = env.svc.wal.wal_path().to_owned();
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(matches!(
            env.svc.handle_uds(UdsCaller::root(None), close()),
            Resp::Err { code: abi::EIO, .. }
        ));
        assert_eq!(env.svc.tickets, before);
        std::fs::remove_dir(&path).unwrap();
        let mut svc = restart_governed(&env);
        assert_eq!(svc.tickets, before);
        ok(svc.handle_uds(scoped_caller(1006), close()));
    }

    #[test]
    fn legacy_wal_and_snapshot_do_not_infer_user_or_sla_from_reporter() {
        let mut env = fixture("legacy-ticket");
        let mut snap = env.svc.snapshot();
        let legacy = Ticket {
            id: "t".into(),
            space_id: "proj-b".into(),
            reporter: "gina".into(),
            reporter_party: TicketParty::EndUser,
            title: "old".into(),
            detail: "old".into(),
            status: TicketStatus::Open,
        };
        for op in [
            FactoryWalOp::ScopedTicket {
                ticket: legacy,
                owner: env.svc.knowledge_owner("proj-b").unwrap(),
            },
            FactoryWalOp::TicketResolve {
                id: "t".into(),
                resolution: "done".into(),
            },
        ] {
            snap.apply(&op).unwrap();
            env.svc.wal.append(&snap, &op).unwrap();
        }
        let mut svc = restart_governed(&env);
        denied(svc.handle_uds(scoped_caller(1007), close()));
        svc.wal.compact(&svc.snapshot()).unwrap();
        let old = serde_json::to_value(&svc.tickets).unwrap();
        let recovered: TicketStore =
            serde_json::from_value(serde_json::json!({"tickets":old["tickets"]})).unwrap();
        assert_eq!(recovered, svc.tickets);
        let mut svc = restart_governed(&env);
        denied(svc.handle_uds(scoped_caller(1007), close()));
        ok(svc.handle_uds(UdsCaller::root(None), close()));
        let h = svc.tickets.history("t").unwrap();
        assert_eq!(h.events.len(), 1);
        assert_eq!(h.sla, Default::default());
    }

    #[test]
    fn revoked_grant_membership_and_recreated_space_do_not_revive_acceptance() {
        let mut env = fixture("retire-ticket");
        let owner = scoped_caller(1006);
        let delegate = scoped_caller(1007);
        let grant = |name: Option<&str>| Req::TicketDelegate {
            id: "t".into(),
            principal: name.map(String::from),
        };
        ok(env.svc.handle_uds(owner, open()));
        ok(env.svc.handle_uds(scoped_caller(1005), resolve()));
        denied(env.svc.handle_uds(owner, grant(Some("alice"))));
        ok(env.svc.handle_uds(owner, grant(Some("gina"))));
        ok(env.svc.handle_uds(owner, grant(None)));
        env.svc = restart_governed(&env);
        denied(env.svc.handle_uds(delegate, close()));
        ok(env.svc.handle_uds(owner, grant(Some("gina"))));
        write_memberships_file(&env.memberships_path, &standard_members());
        denied(env.svc.handle_uds(delegate, close()));
        let mut new = standard_members();
        new.push(("beta", "proj-b", "gina", "user", 2, None));
        write_memberships_file(&env.memberships_path, &new);
        denied(env.svc.handle_uds(delegate, close()));
        let space = env.svc.spaces.get("proj-b").unwrap().clone();
        let root = UdsCaller::root(None);
        assert!(matches!(
            env.svc.handle_uds(
                root,
                Req::SpaceArchive {
                    space_id: "proj-b".into()
                }
            ),
            Resp::Ok
        ));
        assert!(matches!(
            env.svc.handle_uds(root, Req::SpaceCreate(space)),
            Resp::Ok
        ));
        let mut svc = restart_governed(&env);
        denied(svc.handle_uds(owner, close()));
        denied(svc.handle_uds(owner, Req::TicketHistory { id: "t".into() }));
        ok(svc.handle_uds(root, close()));
    }

    #[test]
    fn invalid_grant_wal_cannot_resurrect_permission() {
        let mut env = fixture("ticket-grant");
        let owner = scoped_caller(1006);
        ok(env.svc.handle_uds(owner, open()));
        let grant = |actor: &str| Req::TicketDelegate {
            id: "t".into(),
            principal: Some(actor.into()),
        };

        ok(env.svc.handle_uds(owner, grant("gina")));
        denied(env.svc.handle_uds(scoped_caller(1007), grant("frank")));
        ok(env.svc.handle_uds(scoped_caller(1005), resolve()));
        let path = env.svc.wal.wal_path();
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().append(true).open(path).unwrap();
        writeln!(
            f,
            "{}",
            r#"{"TicketUpdated":{"id":"t","event":{"step":{"delegated":{"principal":null}}}}}"#
        )
        .unwrap();
        assert!(
            env.svc.wal.load().is_err(),
            "不得跳过损坏的撤销记录继续使用历史委托"
        );
    }

    #[test]
    fn archived_space_does_not_expose_prior_tickets_to_new_members() {
        let mut env = fixture("ticket-rebind");
        ok(env.svc.handle_uds(scoped_caller(1006), open()));
        let root = UdsCaller::root(None);
        let space = env.svc.spaces.get("proj-b").unwrap().clone();
        assert!(matches!(
            env.svc.handle_uds(
                root,
                Req::SpaceArchive {
                    space_id: "proj-b".into()
                }
            ),
            Resp::Ok
        ));
        assert!(matches!(
            env.svc.handle_uds(root, Req::SpaceCreate(space)),
            Resp::Ok
        ));
        let mut svc = restart_governed(&env);
        assert!(
            matches!(svc.handle_uds(scoped_caller(1007),Req::TicketList), Resp::Tickets(rows) if rows.is_empty())
        );
        denied(svc.handle_uds(scoped_caller(1005), resolve()));
    }

    #[test]
    fn grant_requires_user_role() {
        let mut env = fixture("ticket-grant-role");
        let owner = scoped_caller(1006);
        ok(env.svc.handle_uds(owner, open()));
        denied(env.svc.handle_uds(
            owner,
            Req::TicketDelegate {
                id: "t".into(),
                principal: Some("erin".into()),
            },
        ));
        assert!(!env.svc.audits.last().unwrap().allowed);
    }

    #[test]
    fn torn_update_tail_keeps_prior_state_before_and_after_future_append() {
        let mut env = fixture("ticket-tail");
        let actor = scoped_caller(1006);
        ok(env.svc.handle_uds(actor, open()));
        ok(env.svc.handle_uds(scoped_caller(1005), resolve()));
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(env.svc.wal.wal_path())
            .unwrap();
        f.write_all(br#"{"TicketUpdated":{"id":"t","event":{"actor":"frank","step":"clo"#)
            .unwrap();
        drop(f);
        let mut svc = restart_governed(&env);
        assert_eq!(svc.tickets, env.svc.tickets);
        ok(svc.handle_uds(actor, close()));
        assert_eq!(restart_governed(&env).tickets, svc.tickets);
    }

    #[test]
    fn ticket_invalid_decisions_audit_denial_and_preserve_events() {
        let mut env = fixture("ticket-denial");
        let actor = scoped_caller(1006);
        ok(env.svc.handle_uds(actor, open()));
        for (op, request) in [
            ("close", close()),
            (
                "reject",
                Req::TicketReject {
                    id: "t".into(),
                    reason: "  ".into(),
                },
            ),
            (
                "delegate",
                Req::TicketDelegate {
                    id: "t".into(),
                    principal: Some("gina".into()),
                },
            ),
        ] {
            let before = env.svc.tickets.clone();
            assert!(matches!(
                env.svc.handle_uds(actor, request),
                Resp::Err {
                    code: abi::EINVAL,
                    ..
                }
            ));
            assert_eq!(before, env.svc.tickets);
            let audit = env.svc.audits.last().unwrap();
            assert!(
                !audit.allowed && audit.action == Action::TicketAccept && audit.reason.contains(op),
                "{audit:?}"
            );
            match op {
                "close" => ok(env.svc.handle_uds(scoped_caller(1005), resolve())),
                "reject" => ok(env.svc.handle_uds(actor, close())),
                _ => (),
            }
        }
    }

    #[test]
    fn ticket_recreated_space_hides_audit_and_efficiency_and_blocks_new_incident() {
        let mut env = fixture("ticket-derived");
        let actor = scoped_caller(1007);
        ok(env.svc.handle_uds(scoped_caller(1006), open()));
        ok(env.svc.handle_uds(scoped_caller(1005), resolve()));
        let root = UdsCaller::root(None);
        let space = env.svc.spaces.get("proj-b").unwrap().clone();
        assert!(matches!(
            env.svc.handle_uds(
                root,
                Req::SpaceArchive {
                    space_id: "proj-b".into()
                }
            ),
            Resp::Ok
        ));
        assert!(matches!(
            env.svc.handle_uds(root, Req::SpaceCreate(space)),
            Resp::Ok
        ));
        let mut svc = restart_governed(&env);
        let audit_hidden = matches!(svc.handle_uds(actor, Req::AuditList),Resp::Audits(rows) if !rows.iter().any(|a| a.target=="ticket:t"));
        let counts_hidden = matches!(svc.handle_uds(actor,Req::EfficiencyReport),Resp::Efficiency(e) if e.open_tickets==0 && e.resolved_tickets==0);
        let incident = IncidentEvent {
            incident_id: "new-incident".into(),
            organization: "beta".into(),
            space_id: "proj-b".into(),
            ticket_id: "t".into(),
            release_id: String::new(),
            version_diff: String::new(),
            affected_services: vec!["svc".into()],
            recovery_attempts: 0,
            recovery_succeeded: false,
            created_at_ms: 1,
            evidence: vec![],
            timeline: vec![],
        };
        let response = svc.handle_uds(actor, Req::IncidentOpen { incident });
        assert!(
            audit_hidden
                && counts_hidden
                && matches!(
                    response,
                    Resp::Err {
                        code: abi::EPERM,
                        ..
                    }
                ),
            "{audit_hidden:?} {counts_hidden:?} {response:?}"
        );
        assert!(
            matches!(svc.handle_uds(root,Req::AuditList),Resp::Audits(rows) if rows.iter().any(|a| a.target=="ticket:t"))
        );
        assert!(matches!(
            svc.handle_uds(root, Req::TicketHistory { id: "t".into() }),
            Resp::TicketHistory(_)
        ));
    }

    #[test]
    fn final_i2_escalation_persistence_failure_revokes_stage_not_budget() {
        let (dir, mut svc, ws) = budget_env("i2-ticket");
        set_budget(&mut svc, "dept-x", 20_000);
        let gateway = connect_budget(&mut svc, &dir);
        let root = UdsCaller::root(None);
        ok(svc.handle_uds(
            root,
            Req::TicketOpen {
                id: "ops".into(),
                space_id: "dept-x".into(),
                reporter: "ops".into(),
                reporter_party: TicketParty::OpsCenter,
                title: "t".into(),
                detail: "d".into(),
            },
        ));
        let state = dir.join("factory.state.json");
        // 第一次写 ToolGrant，第二次写转研工单时压缩失败；不要在授权阶段提前失败。
        svc.wal = FactoryWal::new(state.clone(), 2);
        let fault = state.with_extension(format!("json.{}.tmp", std::process::id()));
        std::fs::create_dir(&fault).unwrap();
        let response = svc.handle_uds(
            root,
            Req::TicketEscalateToWorkflow {
                ticket_id: "ops".into(),
                workflow_id: "w".into(),
                workspace: ws.display().to_string(),
                line: None,
            },
        );
        assert!(
            matches!(response, Resp::Err { code: abi::EIO, .. }),
            "{response:?}"
        );
        assert!(svc.is_halted());
        assert_eq!(svc.runtime.spawned.lock().unwrap().len(), 1);
        assert!(svc.wal.load().unwrap().tool_grants.contains_key(&1));
        assert!(svc.workflows.get("w").is_none());
        assert_eq!(svc.tickets.get("ops").unwrap().status, TicketStatus::Open);
        assert_eq!(*svc.runtime.killed_trees.lock().unwrap(), vec![1]);
        assert!(!svc.proxy.grants.contains_key(&1));
        assert!(!svc.knowledge.live.contains_key(&1));
        assert!(!svc.watched.contains(&1));
        assert_eq!(svc.budget_status("dept-x").unwrap().reserved, 20_000);
        // 只重启控制面。沿用尚未结算的底座记录，不能替换成空运行时伪造已退出。
        std::fs::remove_dir(fault).unwrap();
        let mut restored = FactoryService::with_executor(
            Arc::try_unwrap(svc.runtime).ok().unwrap(),
            MockExec,
            state,
            dir.join("audit.jsonl"),
            dir.join("spaces"),
            dir.join("tools.d"),
            dir.join("shared"),
            dir.join("workspaces"),
        )
        .unwrap();
        restored.use_local_gateway(&gateway);
        assert!(restored.workflows.get("w").is_none());
        assert!(!restored.proxy.grants.contains_key(&1));
        assert_eq!(
            restored.tickets.get("ops").unwrap().status,
            TicketStatus::Open
        );
        assert_eq!(restored.budget_status("dept-x").unwrap().reserved, 20_000);
        restored.runtime.set_state(1, abi::AgentState::Dead);
        assert!(restored.budget_status("dept-x").is_err());
        gateway.unregister(1).unwrap();
        assert_eq!(
            restored.budget_status("dept-x").unwrap().available,
            Some(20_000)
        );
    }

    #[test]
    fn final_i3_legacy_archived_snapshot_and_wal_isolate_ambiguous_tickets() {
        let mut env = fixture("i3-ticket");
        let root = UdsCaller::root(None);
        let space = env.svc.spaces.get("proj-b").unwrap().clone();
        let mut snap = env.svc.snapshot();
        let old = Ticket {
            id: "t".into(),
            space_id: "proj-b".into(),
            reporter: "frank".into(),
            reporter_party: TicketParty::EndUser,
            title: "legacy".into(),
            detail: "old details".into(),
            status: TicketStatus::Open,
        };
        for op in [
            FactoryWalOp::ScopedTicket {
                ticket: old,
                owner: env.svc.knowledge_owner("proj-b").unwrap(),
            },
            FactoryWalOp::SpaceArchive {
                space_id: space.id.clone(),
            },
            FactoryWalOp::SpaceCreate(space),
        ] {
            snap.apply(&op).unwrap();
            env.svc.wal.append(&snap, &op).unwrap();
        }
        let verify = |svc: &mut FactoryService<MockRuntimeClient, MockExec>| {
            assert!(
                matches!(svc.handle_uds(scoped_caller(1007),Req::TicketList),Resp::Tickets(v) if v.iter().all(|t|t.id!="t"))
            );
            denied(svc.handle_uds(scoped_caller(1005), resolve()));
            assert!(
                matches!(svc.handle_uds(root,Req::TicketHistory{id:"t".into()}),Resp::TicketHistory(h) if h.ticket.title=="legacy")
            );
        };
        verify(&mut restart_governed(&env));
        env.svc.wal.compact(&snap).unwrap();
        let path = env.dir.join("factory.state.json");
        let mut old: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        old["tickets"].as_object_mut().unwrap().remove("records");
        std::fs::write(&path, serde_json::to_vec(&old).unwrap()).unwrap();
        std::fs::remove_file(env.svc.wal.wal_path()).unwrap();
        let mut recovered = restart_governed(&env);
        verify(&mut recovered);
        let mut fresh = open();
        if let Req::TicketOpen { id, .. } = &mut fresh {
            *id = "fresh".into();
        }
        ok(recovered.handle_uds(scoped_caller(1006), fresh));
        recovered.wal.compact(&recovered.snapshot()).unwrap();
        let mut again = restart_governed(&env);
        verify(&mut again);
        ok(again.handle_uds(
            scoped_caller(1005),
            Req::TicketResolve {
                id: "fresh".into(),
                resolution: "ok".into(),
            },
        ));
        ok(again.handle_uds(scoped_caller(1006), Req::TicketClose { id: "fresh".into() }));
    }

    #[test]
    fn final_i4_handoff_rechecks_original_organization_for_live_wal_and_legacy_snapshot() {
        let mut env = governed_env("i4-ticket");
        let alice = scoped_caller(1001);
        // 既有故障登记作为快照前像，转单走正常认证和 WAL。
        env.svc.releases.failures.insert(
            "failure-a".into(),
            factory_core::release::PipelineFailure {
                failure_id: "failure-a".into(),
                organization: "alpha".into(),
                space_id: "proj-a".into(),
                build_id: "bld-a".into(),
                run_id: String::new(),
                kind: PipelineFailureKind::MissingReport,
                detail: "historical".into(),
                evidence_ref: "e".into(),
                owner: "erin".into(),
                reported_by: "alice".into(),
                at_ms: 1,
            },
        );
        env.svc.wal.compact(&env.svc.snapshot()).unwrap();
        let response = env.svc.handle_uds(
            alice,
            Req::PipelineFailureTicketHandoff {
                failure_id: "failure-a".into(),
                ticket_id: "t".into(),
                organization: "alpha".into(),
            },
        );
        assert!(
            matches!(response, Resp::PipelineFailureHandoff { .. }),
            "{response:?}"
        );
        assert!(
            matches!(env.svc.handle_uds(scoped_caller(1005),Req::TicketList),Resp::Tickets(v) if v.iter().any(|t| t.id=="t"))
        );
        let mut legacy = env.svc.snapshot();
        legacy.knowledge.sources.remove("t");
        legacy.tickets.records.clear();
        std::fs::write(
            &env.memberships_path,
            r#"[[organization]]
id="beta"
departments=["dept-a","dept-b"]
[[membership]]
organization="beta"
space="proj-a"
principal="erin"
post="dev"
not_before=0
policy_version=2
"#,
        )
        .unwrap();
        let verify = |svc: &mut FactoryService<MockRuntimeClient, MockExec>| {
            let caller = scoped_caller(1005);
            assert!(
                matches!(svc.handle_uds(caller,Req::SpaceList),Resp::Spaces(v) if v.iter().any(|s| s.id=="proj-a"))
            );
            assert!(
                matches!(svc.handle_uds(caller,Req::TicketList),Resp::Tickets(v) if v.iter().all(|t|t.id!="t"))
            );
            assert!(
                matches!(svc.handle_uds(caller,Req::AuditList),Resp::Audits(v) if v.iter().all(|a|a.target!="pipeline-handoff:failure-a:t"))
            );
            denied(svc.handle_uds(caller, resolve()));
            assert!(!svc.audits.last().unwrap().allowed);
            assert_eq!(svc.tickets.get("t").unwrap().status, TicketStatus::Open);
        };
        verify(&mut env.svc);
        verify(&mut restart_governed(&env));
        env.svc.wal.compact(&legacy).unwrap();
        verify(&mut restart_governed(&env));
    }

    #[test]
    fn recheck_i3_legacy_scoped_ticket_in_new_generation_survives_compaction() {
        let mut env = fixture("i3-current-ticket");
        let space = env.svc.spaces.get("proj-b").unwrap().clone();
        let mut snap = env.svc.snapshot();
        let old = Ticket {
            id: "t".into(),
            space_id: "proj-b".into(),
            reporter: "frank".into(),
            reporter_party: TicketParty::EndUser,
            title: "legacy".into(),
            detail: "in current generation".into(),
            status: TicketStatus::Open,
        };
        for op in [
            FactoryWalOp::SpaceArchive {
                space_id: space.id.clone(),
            },
            FactoryWalOp::SpaceCreate(space.clone()),
            FactoryWalOp::ScopedTicket {
                ticket: old,
                owner: env.svc.knowledge_owner("proj-b").unwrap(),
            },
        ] {
            snap.apply(&op).unwrap();
            env.svc.wal.append(&snap, &op).unwrap();
        }
        let mut svc = restart_governed(&env);
        let visible = |svc: &mut FactoryService<MockRuntimeClient, MockExec>| matches!(svc.handle_uds(scoped_caller(1006),Req::TicketList),Resp::Tickets(rows) if rows.iter().any(|t|t.id=="t"));
        assert!(visible(&mut svc), "归档重建之后的明确开单不应被隔离");
        svc.wal.compact(&svc.snapshot()).unwrap();
        let mut svc = restart_governed(&env);
        assert!(visible(&mut svc), "压缩不能抹去开单代次证明");
        ok(svc.handle_uds(scoped_caller(1005), resolve()));
        denied(svc.handle_uds(scoped_caller(1006), close()));
        let h = svc.tickets.history("t").unwrap();
        assert_eq!(h.events.len(), 1);
        assert_eq!(h.sla, Default::default());
        let root = UdsCaller::root(None);
        assert!(matches!(
            svc.handle_uds(
                root,
                Req::SpaceArchive {
                    space_id: space.id.clone()
                }
            ),
            Resp::Ok
        ));
        assert!(matches!(
            svc.handle_uds(root, Req::SpaceCreate(space)),
            Resp::Ok
        ));
        svc.wal.compact(&svc.snapshot()).unwrap();
        assert!(
            !visible(&mut restart_governed(&env)),
            "再度归档必须撤销原代次"
        );
    }

    #[test]
    fn recheck_i4_never_configured_role_only_handoff_but_not_formal_unbinding() {
        let dir = std::env::temp_dir().join(format!("rongos-i4-role-only-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut svc = mk_svc(&dir);
        let root = UdsCaller::root(None);
        assert!(matches!(
            svc.handle_uds(root, Req::SpaceCreate(sample_space("dept"))),
            Resp::Ok
        ));
        for id in ["a", "b"] {
            svc.releases.failures.insert(
                id.into(),
                factory_core::release::PipelineFailure {
                    failure_id: id.into(),
                    organization: "alpha".into(),
                    space_id: "dept".into(),
                    build_id: "bld".into(),
                    run_id: String::new(),
                    kind: PipelineFailureKind::MissingReport,
                    detail: "failure".into(),
                    evidence_ref: "e".into(),
                    owner: "ops".into(),
                    reported_by: "root".into(),
                    at_ms: 1,
                },
            );
        }
        svc.wal.compact(&svc.snapshot()).unwrap();
        let handoff = |id: &str, ticket: &str| Req::PipelineFailureTicketHandoff {
            failure_id: id.into(),
            ticket_id: ticket.into(),
            organization: "alpha".into(),
        };
        assert!(matches!(
            svc.handle_uds(root, handoff("a", "t")),
            Resp::PipelineFailureHandoff { .. }
        ));
        ok(svc.handle_uds(
            root,
            Req::TicketTriage {
                id: "t".into(),
                ops_owner: "ops".into(),
            },
        ));
        let mut svc = mk_svc(&dir);
        svc.actors = ActorDirectory::from_entries(vec![
            (1005, "dev".into(), ActorRole::Developer),
            (1006, "user".into(), ActorRole::EndUser),
        ])
        .unwrap();
        denied(svc.handle_uds(scoped_caller(1006), resolve()));
        ok(svc.handle_uds(scoped_caller(1005), resolve()));
        let path = dir.join("memberships.toml");
        std::fs::write(
            &path,
            "[[organization]]\nid=\"alpha\"\ndepartments=[\"dept\"]\n",
        )
        .unwrap();
        let mut svc = svc.with_memberships(&path).unwrap();
        std::fs::write(&path, "").unwrap();
        denied(svc.handle_uds(root, close()));
        denied(svc.handle_uds(root, handoff("b", "t2")));
        std::fs::write(&path, "membership = []\n").unwrap();
        denied(svc.handle_uds(root, close()));
        denied(svc.handle_uds(root, handoff("b", "t2")));
        svc.wal.compact(&svc.snapshot()).unwrap();
        let mut again = mk_svc(&dir);
        denied(again.handle_uds(root, close()));
        assert!(again.tickets.get("t2").is_none());
        let _ = std::fs::remove_dir_all(dir);
    }
}
