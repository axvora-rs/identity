//! Bounded, tenant-scoped in-memory cache.
//!
//! Keys are always namespaced by the caller's [`TenantContext`]. Two tenants
//! using the same logical key can never observe each other's value, and the
//! cache has a hard capacity instead of growing without bound.

use std::collections::BTreeMap;

use super::{TenancyError, TenantContext, TenantId};

/// A tenant cache cannot be created with zero capacity.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("tenant cache capacity must be greater than zero")]
pub struct InvalidCacheCapacity;

#[derive(Clone, Debug)]
struct Entry<V> {
    value: V,
    last_used: u64,
}

/// A bounded least-recently-used cache partitioned by tenant.
#[derive(Clone, Debug)]
pub struct TenantCache<K, V> {
    capacity: usize,
    clock: u64,
    entries: BTreeMap<(TenantId, K), Entry<V>>,
}

impl<K: Ord + Clone, V: Clone> TenantCache<K, V> {
    /// Creates a cache with a non-zero capacity.
    pub fn new(capacity: usize) -> Result<Self, InvalidCacheCapacity> {
        if capacity == 0 {
            return Err(InvalidCacheCapacity);
        }
        Ok(Self {
            capacity,
            clock: 0,
            entries: BTreeMap::new(),
        })
    }

    fn stamp(&mut self) -> u64 {
        self.clock = self.clock.saturating_add(1);
        self.clock
    }

    /// Reads a value for the active tenant and marks it recently used.
    pub fn get(&mut self, context: &TenantContext, key: &K) -> Option<&V> {
        let stamp = self.stamp();
        let entry = self
            .entries
            .get_mut(&(context.tenant().clone(), key.clone()))?;
        entry.last_used = stamp;
        Some(&entry.value)
    }

    /// Inserts a value for the active tenant, returning the previous value.
    pub fn insert(&mut self, context: &TenantContext, key: K, value: V) -> Option<V> {
        let stamp = self.stamp();
        let scoped = (context.tenant().clone(), key);
        if self.entries.len() >= self.capacity && !self.entries.contains_key(&scoped) {
            self.evict_least_recently_used();
        }
        self.entries
            .insert(
                scoped,
                Entry {
                    value,
                    last_used: stamp,
                },
            )
            .map(|entry| entry.value)
    }

    /// Removes one tenant-scoped entry.
    pub fn remove(&mut self, context: &TenantContext, key: &K) -> Option<V> {
        self.entries
            .remove(&(context.tenant().clone(), key.clone()))
            .map(|entry| entry.value)
    }

    /// Removes every entry owned by one tenant and returns the count.
    pub fn clear_tenant(&mut self, tenant: &TenantId) -> usize {
        let before = self.entries.len();
        self.entries.retain(|(owner, _), _| owner != tenant);
        before - self.entries.len()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    fn evict_least_recently_used(&mut self) {
        let victim = self
            .entries
            .iter()
            .min_by_key(|(_, entry)| entry.last_used)
            .map(|(key, _)| key.clone());
        if let Some(victim) = victim {
            self.entries.remove(&victim);
        }
    }
}

impl TenantContext {
    /// Fails closed when tenant resolution produced no tenant.
    pub fn require(tenant: Option<TenantId>) -> Result<Self, TenancyError> {
        tenant.map(Self::new).ok_or(TenancyError::MissingTenant)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context(tenant: &str) -> Result<TenantContext, TenancyError> {
        Ok(TenantContext::new(TenantId::new(tenant)?))
    }

    #[test]
    fn identical_keys_are_isolated_between_tenants() -> Result<(), Box<dyn std::error::Error>> {
        let mut cache = TenantCache::new(8)?;
        let acme = context("acme")?;
        let globex = context("globex")?;
        cache.insert(&acme, "orders", "acme-orders");
        cache.insert(&globex, "orders", "globex-orders");
        assert_eq!(cache.get(&acme, &"orders"), Some(&"acme-orders"));
        assert_eq!(cache.get(&globex, &"orders"), Some(&"globex-orders"));
        assert_eq!(cache.len(), 2);
        Ok(())
    }

    #[test]
    fn capacity_is_hard_and_evicts_the_least_recently_used_entry()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut cache = TenantCache::new(2)?;
        let acme = context("acme")?;
        cache.insert(&acme, "a", 1);
        cache.insert(&acme, "b", 2);
        assert_eq!(cache.get(&acme, &"a"), Some(&1));
        cache.insert(&acme, "c", 3);
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.get(&acme, &"a"), Some(&1));
        assert_eq!(cache.get(&acme, &"b"), None);
        assert_eq!(cache.get(&acme, &"c"), Some(&3));
        Ok(())
    }

    #[test]
    fn clearing_one_tenant_preserves_the_others() -> Result<(), Box<dyn std::error::Error>> {
        let mut cache = TenantCache::new(8)?;
        let acme = context("acme")?;
        let globex = context("globex")?;
        cache.insert(&acme, "a", 1);
        cache.insert(&acme, "b", 2);
        cache.insert(&globex, "a", 3);
        assert_eq!(cache.clear_tenant(acme.tenant()), 2);
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.get(&globex, &"a"), Some(&3));
        Ok(())
    }

    #[test]
    fn zero_capacity_is_rejected() {
        assert_eq!(
            TenantCache::<String, String>::new(0).err(),
            Some(InvalidCacheCapacity)
        );
    }

    #[test]
    fn missing_tenant_context_fails_closed() {
        assert_eq!(
            TenantContext::require(None),
            Err(TenancyError::MissingTenant)
        );
    }

    #[test]
    #[ignore = "informational timing: run explicitly with --ignored --nocapture"]
    fn isolation_overhead_against_a_plain_map() {
        let Ok(context) = context("acme") else {
            panic!("valid tenant context")
        };
        let Ok(mut cache) = TenantCache::new(1024) else {
            panic!("non-zero cache capacity")
        };
        let iterations = 200_000u64;
        let start = std::time::Instant::now();
        for value in 0..iterations {
            cache.insert(&context, (value % 1024) as usize, value);
        }
        let tenant_cache = start.elapsed();

        let mut plain = BTreeMap::new();
        let start = std::time::Instant::now();
        for value in 0..iterations {
            plain.insert((value % 1024) as usize, value);
        }
        let baseline = start.elapsed();
        println!("TenantCache: {tenant_cache:?}  plain BTreeMap: {baseline:?}");
    }
}
