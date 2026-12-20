use crate::error::AppError;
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
    Required,
    Optional,
    Prompt,
}

impl CapabilityAuthorization {
    pub(crate) fn parse(value: &str) -> Result<Self, AppError> {
        match value {
            "required" => Ok(Self::Required),
            "optional" => Ok(Self::Optional),
            "prompt" => Ok(Self::Prompt),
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
