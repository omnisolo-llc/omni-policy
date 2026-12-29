// SPDX-License-Identifier: Apache-2.0
// Copyright (c) OmniSolo LLC.

//! Pure open-source content-addressed caching for Cedar schemas and [`CompiledBundle`]s.
//!
//! Provides:
//! - Process-local `OnceLock` caching of built-in domain pack [`Schema`]s so pack engines avoid
//!   re-parsing static `.cedarschema` sources on every compile.
//! - A cache-agnostic [`BundleCache`] trait so applications can plug in in-process, shared-memory,
//!   or cross-app caches keyed by deterministic SHA-256 `bundle_hash`.
//! - A built-in bounded LRU [`CompiledBundleCache`] (`#![forbid(unsafe_code)]`, WASM-safe).

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, OnceLock};

use cedar_policy::Schema;

#[cfg(any(
    feature = "tenant",
    feature = "agent",
    feature = "trading",
    feature = "billing"
))]
use crate::bundle::parse_schema_uncached;
use crate::bundle::{CompiledBundle, PolicyBundle};
use crate::error::PolicyError;

/// Default maximum number of compiled bundles retained in [`CompiledBundleCache`].
pub const DEFAULT_BUNDLE_CACHE_CAPACITY: usize = 64;

/// Cache-agnostic hook for sharing compiled [`CompiledBundle`] instances across callers or apps
/// keyed by deterministic SHA-256 `bundle_hash`.
pub trait BundleCache: Send + Sync + std::fmt::Debug {
    /// Returns a previously compiled bundle matching `bundle_hash`, if present.
    fn get(&self, bundle_hash: &str) -> Option<Arc<CompiledBundle>>;

    /// Inserts or refreshes a compiled bundle keyed by `bundle.bundle_hash()`.
    fn insert(&self, bundle: Arc<CompiledBundle>);

    /// Evicts a single entry by `bundle_hash`.
    fn invalidate(&self, bundle_hash: &str);

    /// Removes all cached entries.
    fn clear(&self);
}

#[derive(Debug)]
struct LruState {
    entries: HashMap<String, Arc<CompiledBundle>>,
    order: VecDeque<String>,
}

/// Thread-safe, bounded LRU cache of [`CompiledBundle`]s keyed by deterministic SHA-256
/// `bundle_hash`.
#[derive(Debug)]
pub struct CompiledBundleCache {
    max_entries: usize,
    state: Mutex<LruState>,
}

impl CompiledBundleCache {
    /// Creates a bounded LRU cache holding at most `max_entries` compiled bundles.
    ///
    /// A `max_entries` of `0` disables caching (all lookups miss and inserts are no-ops).
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries,
            state: Mutex::new(LruState {
                entries: HashMap::new(),
                order: VecDeque::new(),
            }),
        }
    }

    /// Returns the configured maximum number of cached bundles.
    #[must_use]
    pub const fn max_entries(&self) -> usize {
        self.max_entries
    }

    /// Returns the current number of cached bundles.
    #[must_use]
    pub fn len(&self) -> usize {
        self.state.lock().map_or(0, |guard| guard.entries.len())
    }

    /// Returns `true` when the cache contains no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Looks up `bundle` by its deterministic `bundle_hash` or compiles and caches it on miss.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if compilation or strict validation fails.
    pub fn get_or_compile(
        &self,
        bundle: &PolicyBundle,
    ) -> Result<Arc<CompiledBundle>, PolicyError> {
        compile_with_cache(bundle, self)
    }
}

impl Default for CompiledBundleCache {
    fn default() -> Self {
        Self::new(DEFAULT_BUNDLE_CACHE_CAPACITY)
    }
}

impl BundleCache for CompiledBundleCache {
    fn get(&self, bundle_hash: &str) -> Option<Arc<CompiledBundle>> {
        if self.max_entries == 0 {
            return None;
        }
        let mut guard = self.state.lock().ok()?;
        let found = guard.entries.get(bundle_hash).cloned()?;
        if let Some(pos) = guard.order.iter().position(|k| k == bundle_hash) {
            guard.order.remove(pos);
        }
        guard.order.push_back(bundle_hash.to_owned());
        Some(found)
    }

    fn insert(&self, bundle: Arc<CompiledBundle>) {
        if self.max_entries == 0 {
            return;
        }
        let Ok(mut guard) = self.state.lock() else {
            return;
        };
        let key = bundle.bundle_hash().to_owned();
        if let Some(pos) = guard.order.iter().position(|k| k == &key) {
            guard.order.remove(pos);
        }
        guard.entries.insert(key.clone(), bundle);
        guard.order.push_back(key);
        while guard.entries.len() > self.max_entries {
            if let Some(oldest) = guard.order.pop_front() {
                guard.entries.remove(&oldest);
            } else {
                break;
            }
        }
    }

    fn invalidate(&self, bundle_hash: &str) {
        if let Ok(mut guard) = self.state.lock() {
            guard.entries.remove(bundle_hash);
            if let Some(pos) = guard.order.iter().position(|k| k == bundle_hash) {
                guard.order.remove(pos);
            }
        }
    }

    fn clear(&self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.entries.clear();
            guard.order.clear();
        }
    }
}

/// Returns the process-wide default content-addressed [`CompiledBundleCache`].
#[must_use]
pub fn global_bundle_cache() -> &'static CompiledBundleCache {
    static GLOBAL: OnceLock<CompiledBundleCache> = OnceLock::new();
    GLOBAL.get_or_init(CompiledBundleCache::default)
}

/// Looks up `bundle` in `cache` by its deterministic `bundle_hash`, compiling and storing it
/// on cache miss.
///
/// # Errors
///
/// Returns [`PolicyError`] if bundle compilation or strict validation fails.
pub fn compile_with_cache(
    bundle: &PolicyBundle,
    cache: &dyn BundleCache,
) -> Result<Arc<CompiledBundle>, PolicyError> {
    let hash = bundle.bundle_hash();
    if let Some(hit) = cache.get(&hash) {
        return Ok(hit);
    }
    let compiled = Arc::new(bundle.compile()?);
    cache.insert(Arc::clone(&compiled));
    Ok(compiled)
}

#[cfg(any(
    feature = "tenant",
    feature = "agent",
    feature = "trading",
    feature = "billing"
))]
fn get_or_parse_builtin(cell: &'static OnceLock<Option<Schema>>, src: &str) -> Option<Schema> {
    cell.get_or_init(|| parse_schema_uncached(src).ok()).clone()
}

/// Returns a cached pre-parsed [`Schema`] when `schema_src` matches an embedded domain pack schema.
pub(crate) fn cached_builtin_schema(schema_src: &str) -> Option<Schema> {
    #[cfg(feature = "tenant")]
    if schema_src == crate::packs::tenant::TENANT_SCHEMA {
        static SCHEMA: OnceLock<Option<Schema>> = OnceLock::new();
        return get_or_parse_builtin(&SCHEMA, crate::packs::tenant::TENANT_SCHEMA);
    }
    #[cfg(feature = "agent")]
    if schema_src == crate::packs::agent::AGENT_SCHEMA {
        static SCHEMA: OnceLock<Option<Schema>> = OnceLock::new();
        return get_or_parse_builtin(&SCHEMA, crate::packs::agent::AGENT_SCHEMA);
    }
    #[cfg(feature = "trading")]
    if schema_src == crate::packs::trading::TRADING_SCHEMA {
        static SCHEMA: OnceLock<Option<Schema>> = OnceLock::new();
        return get_or_parse_builtin(&SCHEMA, crate::packs::trading::TRADING_SCHEMA);
    }
    #[cfg(feature = "billing")]
    if schema_src == crate::packs::billing::BILLING_SCHEMA {
        static SCHEMA: OnceLock<Option<Schema>> = OnceLock::new();
        return get_or_parse_builtin(&SCHEMA, crate::packs::billing::BILLING_SCHEMA);
    }
    let _ = schema_src;
    None
}
