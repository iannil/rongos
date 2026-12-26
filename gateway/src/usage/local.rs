//! Unprivileged isolated fixture. No constructor takes a production ledger,
//! grant, UID or socket, and a managed client rejects this same-UID endpoint.
use super::*;
use crate::ledger::{self, JournalOp};
use std::os::unix::fs::DirBuilderExt;

pub struct LocalGateway {
    _server: transport::Server,
    ledger: Arc<Mutex<Ledger>>,
    client: ClientConfig,
    grant: Arc<Mutex<ServerConfig>>,
    path: PathBuf,
}
impl LocalGateway {
    pub fn start(dir: &Path, spaces: BTreeSet<String>) -> Result<Self> {
        let dir = dir.canonicalize()?.join("usage.local");
        let uid = unsafe { libc::geteuid() };
        let path = dir.join("ledger.json");
        let initialize = !dir.try_exists()?;
        if initialize {
            fs::DirBuilder::new().mode(0o700).create(&dir)?;
        }
        protected(&path, uid)?;
        let meta = fs::symlink_metadata(&dir)?;
        require(meta.uid() == uid && meta.mode() & 0o077 == 0)?;
        let client = ClientConfig {
            socket: dir.join("u"),
            gateway_uid: uid,
            reader_uid: uid,
            scope: "local".into(),
            generation: 1,
            period: "local".into(),
            epoch: 1,
            spaces,
            timeout_ms: 500,
            ttl_ms: 5000,
            max_frame: 1024 * 1024,
        };
        let mut grant = ServerConfig {
            client: client.clone(),
            registrar_uid: uid,
            expires_ms: u64::MAX,
            owners: BTreeMap::new(),
        };
        let l = meter::open(&path, &grant, initialize)?;
        grant.owners = l.usage.as_ref().ok_or(Error::Invalid)?.local_owners();
        let ledger = Arc::new(Mutex::new(l));
        let grant = Arc::new(Mutex::new(grant));
        let server = transport::Server::start(ledger.clone(), Authority::Isolated(grant.clone()))?;
        Ok(Self {
            _server: server,
            ledger,
            client,
            grant,
            path,
        })
    }
    pub fn client(&self) -> ClientConfig {
        self.client.clone()
    }
    fn write(&self, l: &mut Ledger, op: JournalOp) -> Result<()> {
        ledger::persist_op(&self.path, l, &op, 1);
        if !l.usage.as_ref().is_some_and(State::ready) {
            return Err(Error::Unavailable);
        }
        Ok(())
    }
    pub fn register(&self, aid: Aid, space: &str, limit: u64) -> Result<()> {
        let mut l = self.ledger.lock().map_err(|_| Error::Unavailable)?;
        let mut grant = self.grant.lock().map_err(|_| Error::Unavailable)?;
        require(
            aid != 0
                && !grant.owners.contains_key(&aid)
                && !space.trim().is_empty()
                && limit <= i64::MAX as u64,
        )?;
        grant.owners.insert(aid, space.to_owned());
        let labels = BTreeMap::from([("rongos.space".to_string(), space.to_string())]);
        l.register_with_labels(aid, 0, limit, labels.clone());
        self.write(
            &mut l,
            JournalOp::Register {
                aid,
                parent: 0,
                declared: limit,
                labels,
            },
        )
    }
    pub fn debit(&self, aid: Aid, tokens: u64) -> Result<()> {
        let mut l = self.ledger.lock().map_err(|_| Error::Unavailable)?;
        require(tokens <= i64::MAX as u64)?;
        let held = l.reserve(aid, tokens).map_err(|_| Error::Unavailable)?;
        l.settle(aid, held, tokens);
        self.write(
            &mut l,
            JournalOp::Debit {
                aid,
                tokens,
                upstream: "local".into(),
            },
        )
    }
    pub fn unregister(&self, aid: Aid) -> Result<()> {
        let mut l = self.ledger.lock().map_err(|_| Error::Unavailable)?;
        require(l.accounts.contains_key(&aid))?;
        l.unregister(aid);
        self.write(&mut l, JournalOp::Unregister { aid })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Dir(PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn setup() -> (Dir, LocalGateway) {
        let mut suffix = [0; 8];
        fs::File::open("/dev/urandom")
            .unwrap()
            .read_exact(&mut suffix)
            .unwrap();
        let dir = Dir(std::env::temp_dir().join(format!("gu{:x}", u64::from_le_bytes(suffix))));
        fs::create_dir(&dir.0).unwrap();
        let server = LocalGateway::start(&dir.0, ["space".to_string()].into()).unwrap();
        server.register(8, "space", 50).unwrap();
        (dir, server)
    }

    #[test]
    fn trusted_unregister_waits_for_final_call_including_reconciliation() {
        let (dir, server) = setup();
        let client = server.client();
        let held = server.ledger.lock().unwrap().reserve(8, 30).unwrap();
        server.unregister(8).unwrap();
        let live = client.fetch().unwrap();
        assert_eq!(live.accounts[&8].pending, 30);
        assert_eq!(live.accounts[&8].settled_seq, None);
        {
            let mut l = server.ledger.lock().unwrap();
            assert_eq!(l.reserve(8, 1), Err(abi::EPERM));
            l.reconciliations.push(ledger::Reconciliation {
                id: 1,
                aid: 8,
                held,
                upstream: "embedding".into(),
                model: "test".into(),
                reason: "pending".into(),
            });
            server
                .write(
                    &mut l,
                    JournalOp::EmbeddingUnknown {
                        id: 1,
                        aid: 8,
                        held,
                        upstream: "embedding".into(),
                        model: "test".into(),
                        reason: "pending".into(),
                    },
                )
                .unwrap();
        }
        drop(server);
        let server = LocalGateway::start(&dir.0, client.spaces.clone()).unwrap();
        let pending = client.fetch().unwrap();
        assert_eq!(live.accounts, pending.accounts);
        ledger::resolve_embedding_reconciliation(&server.ledger, &server.path, 1, 20, 1).unwrap();
        let paid = client.fetch().unwrap();
        assert_eq!(paid.accounts[&8].used, 20);
        assert_eq!(paid.accounts[&8].pending, 0);
        assert!(paid.accounts[&8].settled_seq.is_some());
        assert!(
            ledger::resolve_embedding_reconciliation(&server.ledger, &server.path, 1, 20, 1)
                .is_err()
        );
    }
    #[test]
    fn interrupted_http_call_cannot_restart_as_an_idle_account() {
        let (dir, server) = setup();
        let client = server.client();
        server.ledger.lock().unwrap().reserve(8, 10).unwrap();
        drop(server);
        assert!(LocalGateway::start(&dir.0, client.spaces).is_err());
    }
    #[test]
    fn rechecks_owner_expiry_and_generation_on_every_request() {
        let (_dir, server) = setup();
        let client = server.client();
        let original = server.grant.lock().unwrap().clone();
        assert!(client.fetch().is_ok());
        for change in [
            |g: &mut ServerConfig| {
                g.owners.clear();
            },
            |g: &mut ServerConfig| {
                g.owners.insert(8, "other".into());
            },
            |g: &mut ServerConfig| {
                g.owners.insert(9, "space".into());
            },
            |g: &mut ServerConfig| g.expires_ms = 1,
            |g: &mut ServerConfig| g.client.generation += 1,
            |g: &mut ServerConfig| g.client.reader_uid += 1,
        ] {
            let mut grant = original.clone();
            change(&mut grant);
            *server.grant.lock().unwrap() = grant;
            assert!(client.fetch().is_err());
        }
    }
    #[test]
    fn changed_receipt_and_truncated_wal_never_publish() {
        let (dir, server) = setup();
        let client = server.client();
        let wal = ledger::journal_path(&server.path);
        fs::write(&wal, b"{").unwrap();
        assert!(client.fetch().is_err());
        drop(server);
        assert!(LocalGateway::start(&dir.0, client.spaces.clone()).is_err());
        fs::write(&wal, b"").unwrap();
        fs::write(wal.with_extension("usage"), b"bad").unwrap();
        assert!(LocalGateway::start(&dir.0, client.spaces).is_err());
    }
    #[test]
    fn failed_meter_commit_does_not_append_the_same_debit_twice() {
        let (_dir, server) = setup();
        let mut l = server.ledger.lock().unwrap();
        let held = l.reserve(8, 20).unwrap();
        fs::create_dir(server.path.with_extension("json.tmp")).unwrap();
        l.settle(8, held, 20);
        assert!(server
            .write(
                &mut l,
                JournalOp::Debit {
                    aid: 8,
                    tokens: 20,
                    upstream: "remote".into()
                }
            )
            .is_err());
        drop(l);
        assert!(server.client().fetch().is_err());
        assert_eq!(ledger::load(&server.path).space_used_tokens("space"), 20);
    }
    fn config() -> crate::Config {
        let mut c = crate::config::load_config();
        c.provider = crate::Provider::OpenAi;
        c.route = crate::route::Route::RemoteOnly;
        c.remote_configured = true;
        c.embedding_url = Some("http://127.0.0.1".into());
        c
    }
    fn unknown(server: &LocalGateway, aid: Aid, fail: bool) -> abi::GatewayResponse {
        let proc = server.path.parent().unwrap();
        fs::write(proc.join(aid.to_string()), format!("pid={aid}\n")).unwrap();
        ledger::handle_embedding(
            &server.ledger,
            proc,
            Some(aid),
            &server.path,
            &config(),
            &|_, _, _, _| {
                if fail {
                    let wal = ledger::journal_path(&server.path);
                    fs::remove_file(&wal).unwrap();
                    fs::create_dir(&wal).unwrap();
                }
                Ok(crate::upstream::EmbeddingReply {
                    vectors: vec![vec![1.]],
                    usage_tokens: None,
                })
            },
            aid,
            Some("e"),
            &["x".into()],
            None,
            30,
            1,
        )
    }
    fn call(
        server: &LocalGateway,
        result: std::result::Result<(u64, u64), String>,
        stream: bool,
    ) -> abi::GatewayResponse {
        let proc = server.path.parent().unwrap();
        fs::write(proc.join("8"), "pid=8\n").unwrap();
        let breaker = Arc::new(crate::upstream::CircuitBreaker::default_production());
        let mut meta = crate::route::CallMeta::default();
        if stream {
            ledger::handle_stream(
                &server.ledger,
                &Arc::new(ledger::StreamRegistry::default()),
                proc,
                Some(8),
                &server.path,
                &config(),
                &breaker,
                |_, _, _, _, _, _, _, _, _| {
                    result.clone().map(|(input_tokens, output_tokens)| {
                        crate::upstream::StreamOutcome {
                            text: "ok".into(),
                            input_tokens,
                            output_tokens,
                            tool_calls: vec![],
                            cancelled: false,
                        }
                    })
                },
                |_, _, _, _, _, _, _, _, _| unreachable!(),
                |_| true,
                8,
                1,
                "",
                "x",
                &[],
                &[],
                None,
                30,
                1,
                &mut meta,
            )
        } else {
            ledger::handle_concurrent_ext(
                &server.ledger,
                proc,
                Some(8),
                &server.path,
                &config(),
                &breaker,
                &|_, _, _, _, _, _, _| result.clone().map(|(i, o)| ("ok".into(), i, o, vec![])),
                &|_, _, _, _, _, _, _| unreachable!(),
                abi::GatewayRequest::LlmCall {
                    aid: 8,
                    system: String::new(),
                    prompt: "x".into(),
                    max_tokens: 30,
                    messages: vec![],
                    tools: vec![],
                    model: None,
                },
                1,
                &mut meta,
            )
        }
    }
    #[test]
    fn missing_usage_or_transport_failure_cannot_certify_zero() {
        for stream in [false, true] {
            let (_dir, server) = setup();
            let response = call(&server, Err("response truncated".into()), stream);
            server.unregister(8).unwrap();
            let sample = server.client().fetch().unwrap();
            assert_eq!(sample.accounts[&8].settled_seq, None);
            assert_eq!(sample.accounts[&8].pending, 30);
            assert!(
                matches!(response,abi::GatewayResponse::Err{message,..} if message.contains("已登记对账"))
            );
            ledger::resolve_embedding_reconciliation(&server.ledger, &server.path, 1, 20, 1)
                .unwrap();
            let final_view = server.client().fetch().unwrap();
            assert_eq!(final_view.accounts[&8].used, 20);
            assert!(final_view.accounts[&8].settled_seq.is_some());
        }
    }
    #[test]
    fn usage_overflow_is_unavailable_until_reconciled() {
        for stream in [false, true] {
            let (_dir, server) = setup();
            let response = call(&server, Ok((u64::MAX, 1)), stream);
            assert!(matches!(response, abi::GatewayResponse::Err { .. }));
            assert!(server.client().fetch().is_err());
            server.unregister(8).unwrap();
            assert!(server.client().fetch().is_err());
            ledger::resolve_embedding_reconciliation(&server.ledger, &server.path, 1, 20, 1)
                .unwrap();
            assert_eq!(server.client().fetch().unwrap().accounts[&8].used, 20);
        }
    }
    #[test]
    fn failed_resolution_is_not_acknowledged() {
        let (_dir, server) = setup();
        assert!(matches!(
            unknown(&server, 8, false),
            abi::GatewayResponse::EmbeddingResult {
                reconciliation_id: Some(1),
                ..
            }
        ));
        fs::create_dir(server.path.with_extension("json.tmp")).unwrap();
        assert!(
            ledger::resolve_embedding_reconciliation(&server.ledger, &server.path, 1, 20, 1)
                .is_err()
        );
        assert!(
            ledger::resolve_embedding_reconciliation(&server.ledger, &server.path, 1, 20, 1)
                .is_err()
        );
        assert!(server.client().fetch().is_err());
        assert_eq!(ledger::load(&server.path).space_used_tokens("space"), 20);
    }
    #[test]
    fn failed_unknown_registration_does_not_issue_a_ticket() {
        let (_dir, server) = setup();
        assert!(
            matches!(unknown(&server,8,true),abi::GatewayResponse::Err{message,..} if !message.contains("已登记") && message.contains("待核实"))
        );
        assert!(server.client().fetch().is_err());
    }
    #[test]
    fn old_resolution_cannot_charge_another_instance_after_restart() {
        let (dir, server) = setup();
        assert!(matches!(
            unknown(&server, 8, false),
            abi::GatewayResponse::EmbeddingResult {
                reconciliation_id: Some(1),
                ..
            }
        ));
        ledger::resolve_embedding_reconciliation(&server.ledger, &server.path, 1, 20, 1).unwrap();
        drop(server);
        let server = LocalGateway::start(&dir.0, ["space".into()].into()).unwrap();
        server.register(9, "space", 50).unwrap();
        let response = unknown(&server, 9, false);
        server.unregister(9).unwrap();
        assert!(
            ledger::resolve_embedding_reconciliation(&server.ledger, &server.path, 1, 20, 1)
                .is_err()
        );
        assert!(matches!(
            response,
            abi::GatewayResponse::EmbeddingResult {
                reconciliation_id: Some(2),
                ..
            }
        ));
        let p = &server.client().fetch().unwrap().accounts[&9];
        assert_eq!((p.used, p.pending, p.settled_seq), (0, 30, None));
    }
    #[test]
    fn actual_last_charge_can_exceed_declared_limit() {
        let (_dir, server) = setup();
        server.debit(8, 51).unwrap();
        server.unregister(8).unwrap();
        let p = &server.client().fetch().unwrap().accounts[&8];
        assert_eq!((p.used, p.pending, p.limit), (51, 0, 50));
        assert!(p.settled_seq.is_some());
    }
    #[test]
    fn offline_resolution_requires_exclusive_writer_and_matching_period_and_instance() {
        let (_dir, server) = setup();
        assert!(matches!(
            unknown(&server, 8, false),
            abi::GatewayResponse::EmbeddingResult {
                reconciliation_id: Some(1),
                ..
            }
        ));
        server.unregister(8).unwrap();
        let grant = server.grant.lock().unwrap().clone();
        let path = server.path.clone();
        let request = Resolution {
            period: "local".into(),
            epoch: 1,
            aid: 8,
            instance: 1,
            ticket: 1,
            actual_tokens: 20,
        };
        assert!(resolve_exclusive(&path, &grant, &request).is_err());
        drop(server);
        for invalid in [
            Resolution {
                period: "old".into(),
                ..request.clone()
            },
            Resolution {
                epoch: 2,
                ..request.clone()
            },
            Resolution {
                instance: 2,
                ..request.clone()
            },
            Resolution {
                aid: 9,
                ..request.clone()
            },
        ] {
            assert!(resolve_exclusive(&path, &grant, &invalid).is_err());
        }
        resolve_exclusive(&path, &grant, &request).unwrap();
        resolve_exclusive(&path, &grant, &request).unwrap();
        assert!(resolve_exclusive(
            &path,
            &grant,
            &Resolution {
                actual_tokens: 21,
                ..request.clone()
            }
        )
        .is_err());
        assert_eq!(ledger::load(&path).space_used_tokens("space"), 20);
    }
    #[test]
    fn complete_zero_and_rejected_requests_do_not_leak_reservations() {
        for stream in [false, true] {
            for result in [Ok((0, 0)), Err("http 400".into())] {
                let (_dir, server) = setup();
                call(&server, result, stream);
                server.unregister(8).unwrap();
                let p = &server.client().fetch().unwrap().accounts[&8];
                assert_eq!((p.used, p.pending), (0, 0));
                assert!(p.settled_seq.is_some());
            }
        }
    }
    #[test]
    fn repeated_exit_only_acknowledges_a_confirmed_terminal_instance() {
        let (_dir, server) = setup();
        server.debit(8, 20).unwrap();
        server.unregister(8).unwrap();
        let before = fs::read(&server.path).unwrap();
        let notify = |aid| {
            ledger::handle_concurrent_ext(
                &server.ledger,
                server.path.parent().unwrap(),
                None,
                &server.path,
                &config(),
                &Arc::new(crate::upstream::CircuitBreaker::default_production()),
                &|_, _, _, _, _, _, _| unreachable!(),
                &|_, _, _, _, _, _, _| unreachable!(),
                abi::GatewayRequest::AgentExited { aid },
                1,
                &mut crate::route::CallMeta::default(),
            )
        };
        assert!(matches!(notify(8), abi::GatewayResponse::Ok));
        assert!(matches!(notify(9), abi::GatewayResponse::Err { .. }));
        assert_eq!(fs::read(&server.path).unwrap(), before);
        let sample = server.client().fetch().unwrap();
        assert_eq!(sample.accounts.len(), 1);
        assert!(sample.accounts[&8].settled_seq.is_some());
    }
}
