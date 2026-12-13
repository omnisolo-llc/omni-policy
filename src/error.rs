// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC.

//! Error types and identifier validation helpers for `omni-policy`.

use std::str::FromStr;

use cedar_policy::{EntityId, EntityTypeName, EntityUid};
use thiserror::Error;

/// Errors returned while compiling Cedar bundles or evaluating authorization requests.
#[derive(Debug, Error)]
pub enum PolicyError {
    /// An entity type, entity ID, action name, or attribute key failed validation.
    #[error("invalid identifier for `{field}`: {reason}")]
    InvalidIdentifier { field: &'static str, reason: String },

    /// A caller attempted to overwrite a pack-reserved security attribute.
    #[error("reserved security attribute `{key}` cannot be supplied as a custom attribute")]
    ReservedAttribute { key: String },

    /// A custom policy attempted to use a reserved built-in policy ID prefix.
    #[error("custom policy attempted to use reserved built-in policy ID `{id}`")]
    ReservedPolicyId { id: String },

    /// A baseline invariant policy was malformed or was not a `forbid` policy.
    #[error("invalid baseline policy `{id}`: {reason}")]
    InvalidBaselinePolicy { id: String, reason: String },

    /// Failed to parse Cedar policy text.
    #[error("failed to parse Cedar policy set: {0}")]
    PolicyParse(String),

    /// Failed to parse a Cedar schema (human-readable `.cedarschema` or JSON).
    #[error("failed to parse Cedar schema: {0}")]
    SchemaParse(String),

    /// Cedar strict schema validation rejected one or more policies.
    #[error("Cedar policy validation against schema failed: {0}")]
    SchemaValidation(String),

    /// An evaluation or compilation DoS limit was exceeded.
    #[error("policy limit `{limit}` exceeded: actual {actual} > max {max}")]
    LimitExceeded {
        limit: &'static str,
        actual: usize,
        max: usize,
    },

    /// Failed to construct Cedar entities, context, or request for evaluation.
    #[error("failed to construct Cedar evaluation inputs: {0}")]
    EvaluationSetup(String),

    /// Internal lock error in non-`native` fallback storage.
    #[error("policy engine state lock was poisoned")]
    LockPoisoned,
}

/// Validates that an identifier is non-empty, non-whitespace, and contains no ASCII control chars.
///
/// # Errors
///
/// Returns [`PolicyError::InvalidIdentifier`] on invalid input.
pub fn validate_non_empty(field: &'static str, value: &str) -> Result<(), PolicyError> {
    if value.trim().is_empty() {
        return Err(PolicyError::InvalidIdentifier {
            field,
            reason: "must not be empty or whitespace".to_owned(),
        });
    }
    if value.bytes().any(|b| b.is_ascii_control()) {
        return Err(PolicyError::InvalidIdentifier {
            field,
            reason: "must not contain ASCII control characters".to_owned(),
        });
    }
    Ok(())
}

/// Validates a Cedar entity type name (including optional namespaces such as `Trading::Order`).
///
/// # Errors
///
/// Returns [`PolicyError::InvalidIdentifier`] if `value` is not a valid Cedar [`EntityTypeName`].
pub fn validate_entity_type_name(field: &'static str, value: &str) -> Result<(), PolicyError> {
    validate_non_empty(field, value)?;
    EntityTypeName::from_str(value).map_err(|err| PolicyError::InvalidIdentifier {
        field,
        reason: err.to_string(),
    })?;
    Ok(())
}

/// Constructs a Cedar [`EntityUid`] structurally without string interpolation.
///
/// # Errors
///
/// Returns [`PolicyError::InvalidIdentifier`] if `entity_type` or `id` is invalid.
pub fn build_uid(entity_type: &str, id: &str) -> Result<EntityUid, PolicyError> {
    validate_non_empty("entity.id", id)?;
    let ty =
        EntityTypeName::from_str(entity_type).map_err(|err| PolicyError::InvalidIdentifier {
            field: "entity.type",
            reason: err.to_string(),
        })?;
    Ok(EntityUid::from_type_name_and_id(ty, EntityId::new(id)))
}
