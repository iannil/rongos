//! 可在临时 Portal 探针中用 #[path] 引入。只通过实际派发创建工单、事件和观测。
use factory_core::runtime::MockRuntimeClient;
use factory_core::space::{Space, SpaceKind};
use factory_core::workflow::now_ms;
use factory_core::workflow_template::{TemplateNodeDef, WorkflowTemplate};
use factoryd::{cred::UdsCaller, FactoryRequest as Req, FactoryResponse as Resp, FactoryService};
use serde_json::{json, Value};

pub type Service = FactoryService<MockRuntimeClient>;

pub fn root(s: &mut Service, req: Req) -> Resp {
    s.handle_uds(UdsCaller::root(None), req)
}

pub fn commit(s: &mut Service, suffix: &str, id: &str) {
    commit_after(s, suffix, id, None)
}

pub fn commit_after(s: &mut Service, suffix: &str, id: &str, previous: Option<&str>) {
    let workflow_id = format!("work-{id}");
    let start = Req::TemplateInstanceStart {
        instance_id: workflow_id.clone(),
        template_id: format!("line-{suffix}"),
        version: "1.0.0".into(),
    };
    assert!(matches!(root(s, start), Resp::TemplateInstance(_)));
    let response = root(
        s,
        Req::WorkflowEventDeliver {
            event_id: id.into(),
            causal_id: previous.map(String::from),
            organization: "alpha".into(),
            space_id: format!("proj-{suffix}"),
            workflow_id,
            step: "check".into(),
            attempt: 1,
            payload: format!("raw-{id}"),
        },
    );
    assert!(matches!(response, Resp::EventDelivery { .. }), "{response:?}");
}

pub fn input(id: &str, success: bool) -> Value {
    let now = now_ms();
    json!({"event_id":id, "revision":1, "line":"main", "complexity":"simple",
        "occurred_ms":now-1000, "sampled_ms":now, "estimated_tokens":100, "actual_tokens":125,
        "success":success, "quality_passed":success, "defect_escaped":!success,
        "release_stable":success, "rework_minutes":if success {0} else {90},
        "reuse_id":format!("use-{id}"), "delayed":!success})
}

pub fn record(value: &Value) -> Req {
    serde_json::from_value(json!({"ObservationRecord":value})).unwrap()
}

pub fn seed_operations(s: &mut Service) -> [Value; 2] {
    for (id, kind, parent) in [
        ("dept", SpaceKind::Department, None),
        ("proj-a", SpaceKind::Project, Some("dept")),
        ("proj-b", SpaceKind::Project, Some("dept")),
    ] {
        assert!(matches!(
            root(
                s,
                Req::SpaceCreate(Space {
                    id: id.into(),
                    name: id.into(),
                    kind,
                    parent_id: parent.map(String::from),
                    quota: abi::Quota::unspecified(),
                    shared_assets: vec![],
                    allowed_slots: vec![],
                })
            ),
            Resp::Ok
        ));
    }
    if s.memberships_path.is_none() {
        s.memberships.bind_department(&s.spaces, "alpha", "dept").unwrap();
    }
    for suffix in ["a", "b"] {
        let template = WorkflowTemplate {
            id: format!("line-{suffix}"),
            version: "1.0.0".into(),
            organization: "alpha".into(),
            space_id: format!("proj-{suffix}"),
            edges: vec![],
            nodes: vec![TemplateNodeDef {
                step_id: "check".into(),
                name: "验收".into(),
                required_predecessors: vec![],
                requires_approval: false,
                timeout_ms: None,
                compensation_step: None,
                max_attempts: None,
                role: None,
            }],
        };
        assert!(matches!(root(s, Req::TemplateRegister(template)), Resp::Template(_)));
        commit(s, suffix, suffix);
    }
    let rows = [input("a", true), input("b", false)];
    for row in &rows {
        let response = root(s, record(row));
        assert!(matches!(response, Resp::Ok), "{response:?}");
    }
    rows
}
