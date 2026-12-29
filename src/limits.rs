// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC.

//! Bounded DoS evaluation limits and typed Cedar attribute values.

use std::collections::BTreeMap;

use cedar_policy::RestrictedExpression;
use serde::{Deserialize, Serialize};

use crate::error::{build_uid, validate_non_empty, PolicyError};

/// Maximum UTF-8 byte length permitted for a Cedar schema source (`1 MiB`).
pub const MAX_SCHEMA_BYTES: usize = 1_048_576;

/// Maximum number of top-level attributes permitted on a single entity.
pub const MAX_ENTITY_ATTRS: usize = 256;

/// Maximum number of direct parent UIDs permitted on a single entity.
pub const MAX_ENTITY_PARENTS: usize = 256;

/// Maximum cardinality permitted for a single `AttrValue::Set` or `AttrValue::Record`.
pub const MAX_ATTR_COLLECTION_LEN: usize = 4_096;

/// Maximum total nested value nodes permitted within a single attribute value tree.
pub const MAX_ATTR_TOTAL_NODES: usize = 16_384;

/// Bounded resource limits enforced at bundle compile time and request evaluation time.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct EvaluationLimits {
    /// Maximum UTF-8 byte length of custom Cedar policy text.
    pub max_policy_bytes: usize,
    /// Maximum total policies (baseline `forbid`s + custom policies) in a compiled bundle.
    pub max_policy_count: usize,
    /// Maximum number of entities constructed for a single authorization request.
    pub max_entities: usize,
    /// Maximum number of top-level attributes in a request `context`.
    pub max_context_attrs: usize,
    /// Maximum nesting depth of structured `Set` / `Record` values in `context` or entities.
    pub max_context_depth: usize,
}

impl Default for EvaluationLimits {
    fn default() -> Self {
        Self {
            max_policy_bytes: 1_048_576,
            max_policy_count: 1_024,
            max_entities: 4_096,
            max_context_attrs: 64,
            max_context_depth: 8,
        }
    }
}

impl EvaluationLimits {
    /// Validates `policy_bytes` against [`Self::max_policy_bytes`].
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::LimitExceeded`] when `policy_bytes > self.max_policy_bytes`.
    pub const fn check_policy_bytes(&self, policy_bytes: usize) -> Result<(), PolicyError> {
        if policy_bytes > self.max_policy_bytes {
            return Err(PolicyError::LimitExceeded {
                limit: "max_policy_bytes",
                actual: policy_bytes,
                max: self.max_policy_bytes,
            });
        }
        Ok(())
    }

    /// Validates `schema_bytes` against [`MAX_SCHEMA_BYTES`].
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::LimitExceeded`] when `schema_bytes > MAX_SCHEMA_BYTES`.
    pub const fn check_schema_bytes(&self, schema_bytes: usize) -> Result<(), PolicyError> {
        if schema_bytes > MAX_SCHEMA_BYTES {
            return Err(PolicyError::LimitExceeded {
                limit: "max_schema_bytes",
                actual: schema_bytes,
                max: MAX_SCHEMA_BYTES,
            });
        }
        Ok(())
    }

    /// Validates `policy_count` against [`Self::max_policy_count`].
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::LimitExceeded`] when `policy_count > self.max_policy_count`.
    pub const fn check_policy_count(&self, policy_count: usize) -> Result<(), PolicyError> {
        if policy_count > self.max_policy_count {
            return Err(PolicyError::LimitExceeded {
                limit: "max_policy_count",
                actual: policy_count,
                max: self.max_policy_count,
            });
        }
        Ok(())
    }

    /// Validates `entity_count` against [`Self::max_entities`].
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::LimitExceeded`] when `entity_count > self.max_entities`.
    pub const fn check_entity_count(&self, entity_count: usize) -> Result<(), PolicyError> {
        if entity_count > self.max_entities {
            return Err(PolicyError::LimitExceeded {
                limit: "max_entities",
                actual: entity_count,
                max: self.max_entities,
            });
        }
        Ok(())
    }

    /// Validates a context map against [`Self::max_context_attrs`], [`Self::max_context_depth`],
    /// and structured `Set` / `Record` cardinality bounds.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::LimitExceeded`] if attribute count, nesting depth, or collection
    /// cardinality exceeds limits.
    pub fn check_context_map(
        &self,
        attrs: &BTreeMap<String, AttrValue>,
    ) -> Result<(), PolicyError> {
        if attrs.len() > self.max_context_attrs {
            return Err(PolicyError::LimitExceeded {
                limit: "max_context_attrs",
                actual: attrs.len(),
                max: self.max_context_attrs,
            });
        }
        for value in attrs.values() {
            self.check_attr_value(value)?;
        }
        Ok(())
    }

    /// Validates entity attribute count, parent count, nesting depth, and `Set`/`Record`
    /// cardinality bounds.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::LimitExceeded`] if any entity attribute/parent count, depth, or
    /// collection cardinality exceeds limits.
    pub fn check_entity_limits(
        &self,
        attrs: &BTreeMap<String, AttrValue>,
        parent_count: usize,
    ) -> Result<(), PolicyError> {
        if parent_count > MAX_ENTITY_PARENTS {
            return Err(PolicyError::LimitExceeded {
                limit: "max_entity_parents",
                actual: parent_count,
                max: MAX_ENTITY_PARENTS,
            });
        }
        if attrs.len() > MAX_ENTITY_ATTRS {
            return Err(PolicyError::LimitExceeded {
                limit: "max_entity_attrs",
                actual: attrs.len(),
                max: MAX_ENTITY_ATTRS,
            });
        }
        self.check_attr_depths(attrs)
    }

    /// Validates attribute nesting depth and collection cardinality on an entity against
    /// [`Self::max_context_depth`] and [`MAX_ATTR_COLLECTION_LEN`].
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::LimitExceeded`] if any attribute value exceeds depth or cardinality limits.
    pub fn check_attr_depths(
        &self,
        attrs: &BTreeMap<String, AttrValue>,
    ) -> Result<(), PolicyError> {
        for value in attrs.values() {
            self.check_attr_value(value)?;
        }
        Ok(())
    }

    /// Iteratively validates nesting depth, single-collection cardinality, and total node count
    /// of `value` without recursion.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::LimitExceeded`] if any structural bound is exceeded.
    pub fn check_attr_value(&self, value: &AttrValue) -> Result<(), PolicyError> {
        let mut total_nodes = 0usize;
        let mut stack: Vec<(&AttrValue, usize)> = vec![(value, 1)];
        while let Some((node, depth)) = stack.pop() {
            if depth > self.max_context_depth {
                return Err(PolicyError::LimitExceeded {
                    limit: "max_context_depth",
                    actual: depth,
                    max: self.max_context_depth,
                });
            }
            total_nodes = total_nodes.saturating_add(1);
            if total_nodes > MAX_ATTR_TOTAL_NODES {
                return Err(PolicyError::LimitExceeded {
                    limit: "max_attr_total_nodes",
                    actual: total_nodes,
                    max: MAX_ATTR_TOTAL_NODES,
                });
            }
            match node {
                AttrValue::Bool(_)
                | AttrValue::Long(_)
                | AttrValue::String(_)
                | AttrValue::EntityRef { .. } => {}
                AttrValue::Set(items) => {
                    if items.len() > MAX_ATTR_COLLECTION_LEN {
                        return Err(PolicyError::LimitExceeded {
                            limit: "max_attr_collection_len",
                            actual: items.len(),
                            max: MAX_ATTR_COLLECTION_LEN,
                        });
                    }
                    let next_depth = depth.saturating_add(1);
                    for item in items {
                        stack.push((item, next_depth));
                    }
                }
                AttrValue::Record(map) => {
                    if map.len() > MAX_ATTR_COLLECTION_LEN {
                        return Err(PolicyError::LimitExceeded {
                            limit: "max_attr_collection_len",
                            actual: map.len(),
                            max: MAX_ATTR_COLLECTION_LEN,
                        });
                    }
                    let next_depth = depth.saturating_add(1);
                    for v in map.values() {
                        stack.push((v, next_depth));
                    }
                }
            }
        }
        Ok(())
    }
}

/// Typed attribute value supported on Cedar entities and request context maps.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum AttrValue {
    Bool(bool),
    Long(i64),
    String(String),
    EntityRef { entity_type: String, id: String },
    Set(Vec<AttrValue>),
    Record(BTreeMap<String, AttrValue>),
}

impl AttrValue {
    /// Creates an [`AttrValue::EntityRef`] referencing `entity_type::"id"`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`] if `entity_type` or `id` is invalid.
    pub fn entity_ref(
        entity_type: impl Into<String>,
        id: impl Into<String>,
    ) -> Result<Self, PolicyError> {
        let entity_type = entity_type.into();
        let id = id.into();
        let _ = build_uid(&entity_type, &id)?;
        Ok(Self::EntityRef { entity_type, id })
    }

    /// Creates an [`AttrValue::Set`] of string items.
    #[must_use]
    pub fn string_set<I, S>(items: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self::Set(items.into_iter().map(|s| Self::String(s.into())).collect())
    }

    /// Iteratively computes the nesting depth of this attribute value (scalars have depth `1`).
    #[must_use]
    pub fn depth(&self) -> usize {
        let mut max_depth = 0usize;
        let mut stack: Vec<(&Self, usize)> = vec![(self, 1)];
        while let Some((node, d)) = stack.pop() {
            if d > max_depth {
                max_depth = d;
            }
            match node {
                Self::Bool(_) | Self::Long(_) | Self::String(_) | Self::EntityRef { .. } => {}
                Self::Set(items) => {
                    let next = d.saturating_add(1);
                    for item in items {
                        stack.push((item, next));
                    }
                }
                Self::Record(map) => {
                    let next = d.saturating_add(1);
                    for v in map.values() {
                        stack.push((v, next));
                    }
                }
            }
        }
        max_depth
    }

    /// Converts this attribute value into a Cedar [`RestrictedExpression`].
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if an entity reference or record key is invalid.
    pub fn to_restricted_expr(&self) -> Result<RestrictedExpression, PolicyError> {
        match self {
            Self::Bool(b) => Ok(RestrictedExpression::new_bool(*b)),
            Self::Long(n) => Ok(RestrictedExpression::new_long(*n)),
            Self::String(s) => Ok(RestrictedExpression::new_string(s.clone())),
            Self::EntityRef { entity_type, id } => {
                let uid = build_uid(entity_type, id)?;
                Ok(RestrictedExpression::new_entity_uid(uid))
            }
            Self::Set(items) => {
                let mut exprs = Vec::with_capacity(items.len());
                for item in items {
                    exprs.push(item.to_restricted_expr()?);
                }
                Ok(RestrictedExpression::new_set(exprs))
            }
            Self::Record(map) => {
                let mut fields = Vec::with_capacity(map.len());
                for (k, v) in map {
                    validate_non_empty("record.key", k)?;
                    fields.push((k.clone(), v.to_restricted_expr()?));
                }
                RestrictedExpression::new_record(fields)
                    .map_err(|err| PolicyError::EvaluationSetup(err.to_string()))
            }
        }
    }
}

impl From<bool> for AttrValue {
    fn from(value: bool) -> Self {
        Self::Bool(value)
    }
}

impl From<i64> for AttrValue {
    fn from(value: i64) -> Self {
        Self::Long(value)
    }
}

impl From<String> for AttrValue {
    fn from(value: String) -> Self {
        Self::String(value)
    }
}

impl From<&str> for AttrValue {
    fn from(value: &str) -> Self {
        Self::String(value.to_owned())
    }
}

impl From<Vec<String>> for AttrValue {
    fn from(values: Vec<String>) -> Self {
        Self::string_set(values)
    }
}
