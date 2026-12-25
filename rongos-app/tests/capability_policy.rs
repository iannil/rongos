use rongos_app::capability::{
    ApprovalContext, CapabilityAuthorization, CapabilityGrant, CapabilityName, CapabilityPolicy,
};
use rongos_app::error::AppError;
use rongos_app::manifest::AppManifest;

fn manifest_with(capabilities: &[(&str, CapabilityAuthorization)]) -> AppManifest {
    AppManifest {
        id: "org.example.policy".to_string(),
        name: "Policy App".to_string(),
        version: "1.0.0".to_string(),
        package_type: "APPL".to_string(),
        architectures: vec!["x86_64".to_string()],
        main_executable: "app".to_string(),
        capabilities: capabilities
            .iter()
            .map(|(name, authorization)| {
                CapabilityGrant::new(CapabilityName::parse(name).unwrap(), *authorization)
            })
            .collect(),
        dependencies: Vec::new(),
        conflicts: Vec::new(),
        services: Vec::new(),
        tools: Vec::new(),
        agents: Vec::new(),
        skills: Vec::new(),
        rules: Vec::new(),
        factory_lines: Vec::new(),
        web_resources: Vec::new(),
        config_schema: None,
        health_check: None,
        default_quota: None,
        content_digest: None,
        signature: None,
    }
}

#[test]
fn automatic_capability_is_not_authorized_by_the_manifest_alone() {
    let policy = CapabilityPolicy::from_manifest(&manifest_with(&[(
        "workspace.read",
        CapabilityAuthorization::Automatic,
    )]))
    .unwrap();

    assert!(policy
        .authorize("workspace.read", ApprovalContext::default())
        .is_err());
    assert!(policy
        .authorize("workspace.read", ApprovalContext::automatic_approved())
        .is_ok());
}

#[test]
fn approval_levels_require_the_matching_context() {
    let cases = [
        (
            "network.external",
            CapabilityAuthorization::AdminApproval,
            ApprovalContext::admin_approved(),
        ),
        (
            "artifact.publish",
            CapabilityAuthorization::UserConfirmation,
            ApprovalContext::user_confirmed(),
        ),
        (
            "agent.observe",
            CapabilityAuthorization::SandboxOnly,
            ApprovalContext::sandboxed(),
        ),
        (
            "network.gateway",
            CapabilityAuthorization::GatewayOnly,
            ApprovalContext::via_gateway(),
        ),
    ];

    for (name, level, approved) in cases {
        let policy = CapabilityPolicy::from_manifest(&manifest_with(&[(name, level)])).unwrap();
        assert!(policy.authorize(name, ApprovalContext::default()).is_err());
        assert!(policy.authorize(name, approved).is_ok());
    }
}

#[test]
fn external_network_cannot_start_without_explicit_admin_approval() {
    let policy = CapabilityPolicy::from_manifest(&manifest_with(&[(
        "network.external",
        CapabilityAuthorization::AdminApproval,
    )]))
    .unwrap();

    let error = policy
        .authorize("network.external", ApprovalContext::default())
        .unwrap_err();
    assert!(matches!(error, AppError::CapabilityApprovalRequired { .. }));
    assert!(policy
        .authorize("network.external", ApprovalContext::admin_approved())
        .is_ok());
}

#[test]
fn external_network_requires_approval_even_when_manifest_uses_legacy_required_level() {
    let policy = CapabilityPolicy::from_manifest(&manifest_with(&[(
        "network.external",
        CapabilityAuthorization::Required,
    )]))
    .unwrap();

    assert!(policy
        .authorize("network.external", ApprovalContext::default())
        .is_err());
}

#[test]
fn gateway_network_requires_gateway_context_regardless_of_declared_level() {
    let policy = CapabilityPolicy::from_manifest(&manifest_with(&[(
        "network.gateway",
        CapabilityAuthorization::Automatic,
    )]))
    .unwrap();

    assert!(policy
        .authorize("network.gateway", ApprovalContext::default())
        .is_err());
    assert!(policy
        .authorize("network.gateway", ApprovalContext::via_gateway())
        .is_ok());
}

#[test]
fn read_only_capability_is_authorized_and_remains_marked_read_only() {
    let policy = CapabilityPolicy::from_manifest(&manifest_with(&[(
        "workspace.read",
        CapabilityAuthorization::ReadOnly,
    )]))
    .unwrap();

    assert!(policy
        .authorize("workspace.read", ApprovalContext::default())
        .is_ok());
    assert!(policy.is_read_only("workspace.read"));
}

#[test]
fn read_only_grants_deny_mutating_and_execution_capabilities() {
    for name in ["deployment.apply", "agent.spawn", "network.external"] {
        let policy = CapabilityPolicy::from_manifest(&manifest_with(&[(
            name,
            CapabilityAuthorization::ReadOnly,
        )]))
        .unwrap();
        assert!(
            policy.authorize(name, ApprovalContext::default()).is_err(),
            "{name}"
        );
    }
}

#[test]
fn undeclared_capability_is_denied() {
    let policy = CapabilityPolicy::from_manifest(&manifest_with(&[])).unwrap();

    let error = policy
        .authorize("network.external", ApprovalContext::default())
        .unwrap_err();
    assert!(matches!(error, AppError::CapabilityNotDeclared { .. }));
}
