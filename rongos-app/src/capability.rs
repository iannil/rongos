use crate::error::AppError;
use crate::manifest::AppManifest;
use std::collections::BTreeMap;
use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CapabilityName(String);

impl CapabilityName {
    pub fn parse(value: &str) -> Result<Self, AppError> {
        if value.is_empty()
            || value.len() > 128
            || value.starts_with('.')
            || value.ends_with('.')
            || value.split('.').any(|segment| {
                segment.is_empty()
                    || !segment.bytes().all(|byte| {
                        byte.is_ascii_lowercase()
                            || byte.is_ascii_digit()
                            || byte == b'-'
                            || byte == b'_'
                    })
            })
        {
            return Err(AppError::InvalidField {
                field: "capability".to_string(),
                reason: format!("invalid capability name {value:?}"),
            });
        }
        Ok(Self(value.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CapabilityName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapabilityAuthorization {
    Automatic,
    AdminApproval,
    UserConfirmation,
    SandboxOnly,
    GatewayOnly,
    ReadOnly,
    Required,
    Optional,
    Prompt,
}

impl CapabilityAuthorization {
    pub(crate) fn parse(value: &str) -> Result<Self, AppError> {
        match value {
            "automatic" => Ok(Self::Automatic),
            "admin_approval" => Ok(Self::AdminApproval),
            "user_confirmation" => Ok(Self::UserConfirmation),
            "sandbox_only" => Ok(Self::SandboxOnly),
            "gateway_only" => Ok(Self::GatewayOnly),
            "read_only" => Ok(Self::ReadOnly),
            other => Err(AppError::UnknownCapabilityAuthorization {
                level: other.to_string(),
            }),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityGrant {
    pub name: CapabilityName,
    pub authorization: CapabilityAuthorization,
}

impl CapabilityGrant {
    pub fn new(name: CapabilityName, authorization: CapabilityAuthorization) -> Self {
        Self {
            name,
            authorization,
        }
    }

    pub fn allows(&self, requested: &CapabilityName) -> bool {
        &self.name == requested
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ApprovalContext {
    admin_approved: bool,
    user_confirmed: bool,
    sandboxed_agent: bool,
    gateway: bool,
    automatic_approved: bool,
}

impl ApprovalContext {
    pub fn automatic_approved() -> Self {
        Self {
            automatic_approved: true,
            ..Self::default()
        }
    }

    pub fn admin_approved() -> Self {
        Self {
            admin_approved: true,
            ..Self::default()
        }
    }

    pub fn user_confirmed() -> Self {
        Self {
            user_confirmed: true,
            ..Self::default()
        }
    }

    pub fn sandboxed() -> Self {
        Self {
            sandboxed_agent: true,
            ..Self::default()
        }
    }

    pub fn via_gateway() -> Self {
        Self {
            gateway: true,
            ..Self::default()
        }
    }

    pub fn trusted_installation() -> Self {
        Self {
            admin_approved: true,
            gateway: true,
            automatic_approved: true,
            ..Self::default()
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct CapabilityPolicy {
    grants: BTreeMap<CapabilityName, CapabilityAuthorization>,
}

impl CapabilityPolicy {
    pub fn from_manifest(manifest: &AppManifest) -> Result<Self, AppError> {
        let mut grants = BTreeMap::new();
        for grant in &manifest.capabilities {
            grants.insert(grant.name.clone(), grant.authorization);
        }
        Ok(Self { grants })
    }

    pub fn authorize(&self, capability: &str, approval: ApprovalContext) -> Result<(), AppError> {
        let name = CapabilityName::parse(capability)?;
        let Some(level) = self.grants.get(&name).copied() else {
            return Err(AppError::CapabilityNotDeclared {
                capability: capability.to_string(),
            });
        };
        if level == CapabilityAuthorization::ReadOnly && is_mutating_or_sensitive(capability) {
            return Err(AppError::CapabilityApprovalRequired {
                capability: capability.to_string(),
                level: "read_only".to_string(),
            });
        }
        let authorized = if capability == "network.external" {
            approval.admin_approved
        } else if capability == "network.gateway" {
            approval.gateway
        } else {
            match level {
                CapabilityAuthorization::Automatic => approval.automatic_approved,
                CapabilityAuthorization::ReadOnly
                | CapabilityAuthorization::Required
                | CapabilityAuthorization::Optional => true,
                CapabilityAuthorization::AdminApproval => approval.admin_approved,
                CapabilityAuthorization::UserConfirmation | CapabilityAuthorization::Prompt => {
                    approval.user_confirmed
                }
                CapabilityAuthorization::SandboxOnly => approval.sandboxed_agent,
                CapabilityAuthorization::GatewayOnly => approval.gateway,
            }
        };
        if authorized {
            Ok(())
        } else {
            Err(AppError::CapabilityApprovalRequired {
                capability: capability.to_string(),
                level: authorization_name(level).to_string(),
            })
        }
    }

    pub fn is_read_only(&self, capability: &str) -> bool {
        CapabilityName::parse(capability)
            .ok()
            .and_then(|name| self.grants.get(&name))
            .is_some_and(|level| *level == CapabilityAuthorization::ReadOnly)
    }
}

fn is_mutating_or_sensitive(capability: &str) -> bool {
    matches!(
        capability,
        "agent.spawn"
            | "agent.observe"
            | "model.chat"
            | "model.embedding"
            | "tool.proxy"
            | "workspace.write"
            | "artifact.publish"
            | "deployment.plan"
            | "deployment.apply"
            | "network.gateway"
            | "network.external"
    ) || [
        "delete", "remove", "create", "update", "write", "apply", "publish", "spawn", "exec",
        "network",
    ]
    .iter()
    .any(|suffix| capability == *suffix || capability.ends_with(&format!(".{suffix}")))
}

fn authorization_name(authorization: CapabilityAuthorization) -> &'static str {
    match authorization {
        CapabilityAuthorization::Automatic => "automatic",
        CapabilityAuthorization::AdminApproval => "admin_approval",
        CapabilityAuthorization::UserConfirmation => "user_confirmation",
        CapabilityAuthorization::SandboxOnly => "sandbox_only",
        CapabilityAuthorization::GatewayOnly => "gateway_only",
        CapabilityAuthorization::ReadOnly => "read_only",
        CapabilityAuthorization::Required => "required",
        CapabilityAuthorization::Optional => "optional",
        CapabilityAuthorization::Prompt => "prompt",
    }
}
