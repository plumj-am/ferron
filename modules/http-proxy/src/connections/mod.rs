//! Connection pool using thread-local storage.
//!
//! This is a simple, single-threaded pool stored in thread-local storage.
//! Each thread owns its own pool exclusively, eliminating synchronization
//! overhead entirely.

use std::cell::UnsafeCell;
use std::net::IpAddr;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, RwLock};
use std::thread::ThreadId;
use std::time::Duration;

use rustc_hash::FxHashMap;
use tokio::sync::Notify;

mod pool;
mod stats;

use self::pool::SingleThreadPool;
use crate::send_request::SendRequestWrapper;
use crate::types::upstream::ResolvedUpstream;

pub use stats::*;

/// Connection pool key type: (upstream via Arc for cheap cloning, optional client IP for PROXY protocol).
pub type PoolKey = (Arc<ResolvedUpstream>, Option<IpAddr>);

/// Thread-local pool storage.
///
/// Since we use a thread-per-core runtime, each thread gets its own pool.
/// The pools are stored in `UnsafeCell` for interior mutability within the thread.
struct ThreadLocalPools {
    /// TCP connection pool.
    tcp_pool: Rc<SingleThreadPool<PoolKey, Arc<ResolvedUpstream>, SendRequestWrapper>>,
    /// Unix socket pool (unbounded, separate from TCP pools).
    #[cfg(unix)]
    unix_pool: Rc<SingleThreadPool<PoolKey, Arc<ResolvedUpstream>, SendRequestWrapper>>,
    /// Last per-thread TCP capacity that was synced into this TLS pool.
    last_global_limit: usize,
    /// Cached thread ID for this thread, computed once at pool initialization.
    thread_id: ThreadId,
}

// Thread-local storage for connection pools.
thread_local! {
    static TLS_POOLS: UnsafeCell<Option<ThreadLocalPools>> = const { UnsafeCell::new(None) };
}

/// Key that a request parks on while the corresponding limit is reached.
///
/// The first element is the upstream whose local limit blocked the request, or
/// `None` when the global limit did; the second separates the TCP and Unix
/// socket pools; the third is the worker thread that owns the pool. Pools are
/// thread-local, so capacity freed on one thread is only usable there.
type WaiterKey = (Option<Arc<ResolvedUpstream>>, bool, ThreadId);

/// Wake handles for requests waiting on pool capacity.
///
/// `Notify` stores no permits: `notify_waiters` reaches only the waiters
/// registered at that instant, and a waiter registers before awaiting. A waiter
/// dropped mid-wait (timeout, client disconnect) therefore cannot swallow a
/// wake meant for a live waiter, as a queued cancellation token could.
static PENDING_WAITERS: LazyLock<parking_lot::RwLock<FxHashMap<WaiterKey, Arc<Notify>>>> =
    LazyLock::new(|| parking_lot::RwLock::new(FxHashMap::default()));

/// Returns the wake handle for `key`, creating it on first use.
///
/// Stale entries are pruned while the map is held for writing: a live waiter
/// holds a second reference, so a strong count of one means nobody is parked.
fn waiter_notify(key: &WaiterKey) -> Arc<Notify> {
    if let Some(notify) = PENDING_WAITERS.read().get(key) {
        return notify.clone();
    }

    let mut waiters = PENDING_WAITERS.write();
    waiters.retain(|_, notify| Arc::strong_count(notify) > 1);
    waiters
        .entry(key.clone())
        .or_insert_with(|| Arc::new(Notify::new()))
        .clone()
}

/// Concrete pool item type used throughout the proxy.
pub struct PooledConnection {
    inner: Option<self::pool::PoolItem<PoolKey, Arc<ResolvedUpstream>, SendRequestWrapper>>,
}

impl PooledConnection {
    /// Creates a pooled connection from pool item
    const fn new(
        inner: self::pool::PoolItem<PoolKey, Arc<ResolvedUpstream>, SendRequestWrapper>,
    ) -> Self {
        Self { inner: Some(inner) }
    }

    /// Takes the inner value from the item, preventing it from being returned to the pool.
    #[allow(dead_code)]
    #[inline]
    pub fn take(mut self) -> Option<SendRequestWrapper> {
        self.inner
            .take()
            .expect("invalid pooled connection state")
            .take()
    }
}

impl std::ops::Deref for PooledConnection {
    type Target = self::pool::PoolItem<PoolKey, Arc<ResolvedUpstream>, SendRequestWrapper>;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.inner
            .as_ref()
            .expect("invalid pooled connection state")
    }
}

impl std::ops::DerefMut for PooledConnection {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.inner
            .as_mut()
            .expect("invalid pooled connection state")
    }
}

impl Drop for PooledConnection {
    #[inline]
    fn drop(&mut self) {
        let local_limit_key = self
            .inner
            .as_ref()
            .and_then(|item| item.local_limit_key().cloned());
        let is_unix = self
            .inner
            .as_ref()
            .and_then(|item| item.key())
            .is_some_and(|key| key.0.proxy_unix.is_some());

        if let Some(key) = self.inner.as_ref().and_then(|k| k.key()) {
            let stored = self.inner.as_ref().is_some_and(|i| i.inner().is_some()); // See what's in `pool.rs`...
            let thread_id = get_tls_thread_id();
            POOL_STATS.record_return(thread_id, &key.0, stored);
        }

        // Drop the item first: its own drop updates the pool accounting. A
        // returned connection goes through `PoolItem::drop`, which does not
        // wake waiters, so notify here as well.
        drop(self.inner.take());
        wake_pool_waiters(&local_limit_key, is_unix);
    }
}

/// Connection pool manager for the reverse proxy.
///
/// This manager coordinates thread-local pools with a global concurrent limit.
/// Each thread owns its own pool instance, eliminating cross-thread contention.
pub struct ConnectionManager {
    /// Pre-thread global limit. Uses `AtomicUsize` for thread-safe interior mutability.
    global_limit_per_thread: AtomicUsize,
    /// Per-upstream local limits, already scaled to the per-thread capacity.
    local_limits: RwLock<FxHashMap<Arc<ResolvedUpstream>, usize>>,
    /// Available parallelism for thread-local pool sizing.
    available_parallelism: usize,
}

impl ConnectionManager {
    /// Creates a new `ConnectionManager` with the given global limit.
    #[inline]
    pub fn with_global_limit(global_limit: usize) -> Self {
        let available_parallelism = std::thread::available_parallelism()
            .ok()
            .map(|p| p.get())
            .unwrap_or(1);
        let per_thread = if available_parallelism > 0 {
            global_limit.div_ceil(available_parallelism)
        } else {
            global_limit
        };
        Self {
            global_limit_per_thread: AtomicUsize::new(per_thread),
            local_limits: RwLock::new(FxHashMap::default()),
            available_parallelism,
        }
    }

    /// Set or update a per-upstream local connection limit.
    #[inline]
    pub fn set_local_limit(&self, upstream: Arc<ResolvedUpstream>, limit: usize) -> usize {
        let mut limits = self
            .local_limits
            .write()
            .expect("local_limits lock poisoned");

        POOL_STATS.record_local_limit(&upstream, limit);
        limits.insert(upstream, limit);
        limit
    }

    /// Get the local limit value for an upstream.
    #[inline]
    pub fn get_local_limit(&self, upstream: Arc<ResolvedUpstream>) -> Option<usize> {
        self.local_limits
            .read()
            .expect("local_limits lock poisoned")
            .get(&upstream)
            .copied()
    }

    /// Updates the global concurrent connections limit.
    ///
    /// Existing thread-local pools observe the new capacity on their next access.
    #[inline]
    pub fn update_global_limit(&self, new_limit: usize) {
        let available_parallelism = self.available_parallelism;
        let per_thread = if available_parallelism > 0 {
            new_limit.div_ceil(available_parallelism)
        } else {
            new_limit
        };

        self.global_limit_per_thread
            .store(per_thread, Ordering::Relaxed);
    }

    #[inline]
    async fn wait_until_available(
        &self,
        upstream: Arc<ResolvedUpstream>,
        local_limit: Option<usize>,
        evict: bool,
    ) {
        // Try evicting idle connections first for global limit being hit
        if evict && local_limit.is_none() {
            let at_global_limit = TLS_POOLS.with(|c| {
                let ptr = c.get();
                let opt = unsafe { &mut *ptr };
                if let Some(pool) = opt {
                    let (evicted, at_limit) = if upstream.proxy_unix.is_some() {
                        #[cfg(unix)]
                        let evicted = pool.unix_pool.evict_excess_idle();
                        #[cfg(not(unix))]
                        let evicted: usize = 0;

                        #[cfg(unix)]
                        let at_limit = pool.unix_pool.is_at_global_limit();
                        #[cfg(not(unix))]
                        let at_limit = false;

                        (evicted, at_limit)
                    } else {
                        let evicted = pool.tcp_pool.evict_excess_idle();
                        let at_limit = pool.tcp_pool.is_at_global_limit();

                        (evicted, at_limit)
                    };

                    if evicted > 0 {
                        let thread_id = get_tls_thread_id();
                        POOL_STATS.record_idle_eviction(thread_id, &upstream, evicted);
                    }

                    at_limit
                } else {
                    false
                }
            });

            if !at_global_limit {
                // No need to wait after eviction
                return;
            }
        }

        // Check if local limit is exceeded
        let at_local_limit = if let Some(ll) = local_limit {
            TLS_POOLS.with(|c| {
                let ptr = c.get();
                let opt = unsafe { &mut *ptr };
                opt.as_ref().is_some_and(|p| {
                    if upstream.proxy_unix.is_some() {
                        #[cfg(unix)]
                        let r = p.unix_pool.is_at_local_limit(&upstream, ll);
                        #[cfg(not(unix))]
                        let r = false;

                        r
                    } else {
                        p.tcp_pool.is_at_local_limit(&upstream, ll)
                    }
                })
            })
        } else {
            false
        };

        // Pool at capacity: wait for a release on this thread. The waiter is
        // registered only after the pool check, with no await in between, so a
        // release cannot slip through unnoticed; registering late also keeps
        // this task from waking itself when it drops a non-returned slot.
        let waiter_key = (
            at_local_limit.then(|| upstream.clone()),
            upstream.proxy_unix.is_some(),
            std::thread::current().id(),
        );
        let notify = waiter_notify(&waiter_key);
        let mut notified = std::pin::pin!(notify.notified());
        notified.as_mut().enable();

        notified.await;
    }

    /// Pulls a connection from the pool, waiting if necessary for one to become available.
    #[inline]
    pub async fn pull(
        &self,
        upstream: Arc<ResolvedUpstream>,
        client_ip: Option<IpAddr>,
        idle_timeout: Duration,
    ) -> PooledConnection {
        loop {
            if let Some(conn) = self.try_pull(upstream.clone(), client_ip, idle_timeout) {
                // Pool not under capacity.
                return conn;
            }

            self.wait_until_available(upstream.clone(), None, true)
                .await;
        }
    }

    /// Pull a connection from the pool with local limit, waiting if necessary for one to become
    /// available.
    ///
    /// Returns `None` if the pool is at capacity (caller should establish a new connection).
    #[inline]
    pub async fn pull_with_local_limit(
        &self,
        upstream: Arc<ResolvedUpstream>,
        client_ip: Option<IpAddr>,
        local_limit: Option<usize>,
        idle_timeout: Duration,
    ) -> PooledConnection {
        loop {
            if let Some(conn) = self.try_pull_with_local_limit(
                upstream.clone(),
                client_ip,
                local_limit,
                idle_timeout,
            ) {
                // Pool not under capacity.
                return conn;
            }

            self.wait_until_available(upstream.clone(), local_limit, true)
                .await;
        }
    }

    /// Pulls an existing connection from the pool, waiting if necessary for one to become available.
    #[inline]
    pub async fn pull_existing(
        &self,
        upstream: Arc<ResolvedUpstream>,
        client_ip: Option<IpAddr>,
        idle_timeout: Duration,
    ) -> PooledConnection {
        loop {
            let mut evict = true;

            if let Some(conn) = self.try_pull(upstream.clone(), client_ip, idle_timeout) {
                evict = false;
                if conn.inner().is_some() {
                    return conn;
                }
            }

            self.wait_until_available(upstream.clone(), None, evict)
                .await;
        }
    }

    /// Pull an existing connection from the pool with local limit, waiting if necessary for
    /// one to become available.
    ///
    /// Returns `None` if the pool is at capacity (caller should establish a new connection).
    #[inline]
    pub async fn pull_existing_with_local_limit(
        &self,
        upstream: Arc<ResolvedUpstream>,
        client_ip: Option<IpAddr>,
        local_limit: Option<usize>,
        idle_timeout: Duration,
    ) -> PooledConnection {
        loop {
            let mut evict = true;

            if let Some(conn) = self
                .try_pull_with_local_limit(upstream.clone(), client_ip, local_limit, idle_timeout)
                .filter(|c| c.inner().is_some())
            {
                evict = false;
                if conn.inner().is_some() {
                    return conn;
                }
            }

            self.wait_until_available(upstream.clone(), local_limit, evict)
                .await;
        }
    }

    /// Pull a connection from the pool, returning immediately.
    ///
    /// Returns `None` if the pool is at capacity (caller should establish a new connection).
    #[inline]
    pub fn try_pull(
        &self,
        upstream: Arc<ResolvedUpstream>,
        client_ip: Option<IpAddr>,
        idle_timeout: Duration,
    ) -> Option<PooledConnection> {
        let upstream_for_stats = upstream.clone();
        let key = (upstream, client_ip);
        let per_thread = self.global_limit_per_thread.load(Ordering::Relaxed);

        let result = TLS_POOLS.with(|c| {
            let ptr = c.get();
            let opt = unsafe { &mut *ptr };

            // Fast path: already initialized and limit matches
            if let Some(pools) = opt.as_ref() {
                if pools.last_global_limit == per_thread {
                    #[cfg(unix)]
                    if key.0.proxy_unix.is_some() {
                        return pools
                            .unix_pool
                            .pull(key, |c| c.check_ready(Some(idle_timeout)));
                    }
                    return pools
                        .tcp_pool
                        .pull(key, |c| c.check_ready(Some(idle_timeout)));
                }
            }

            // Slow path: initialize or update capacity
            if opt.is_none() {
                *opt = Some(ThreadLocalPools {
                    tcp_pool: Rc::new(SingleThreadPool::new(per_thread)),
                    #[cfg(unix)]
                    unix_pool: Rc::new(SingleThreadPool::new_unbounded()),
                    last_global_limit: per_thread,
                    thread_id: std::thread::current().id(),
                });
            }
            // Here, `opt` is guaranteed to be `Some`, because we just initialized
            // it if it was `None`
            let pools = opt.as_mut().expect("invalid thread-local pool state");
            if pools.last_global_limit != per_thread {
                pools.tcp_pool.update_capacity(per_thread);
                pools.last_global_limit = per_thread;
            }

            #[cfg(unix)]
            if key.0.proxy_unix.is_some() {
                return pools
                    .unix_pool
                    .pull(key, |c| c.check_ready(Some(idle_timeout)));
            }
            pools
                .tcp_pool
                .pull(key, |c| c.check_ready(Some(idle_timeout)))
        });

        if let Some((item, evicted)) = &result {
            let thread_id = get_tls_thread_id();
            POOL_STATS.record_idle_eviction(thread_id, &upstream_for_stats, *evicted);
            POOL_STATS.record_pull(thread_id, &upstream_for_stats, item.inner().is_some());
        }

        result.map(|(item, _)| PooledConnection::new(item))
    }

    /// Pull a connection with a local limit applied, returning immediately.
    ///
    /// Returns `None` if the local or global limit is reached.
    #[inline]
    pub fn try_pull_with_local_limit(
        &self,
        upstream: Arc<ResolvedUpstream>,
        client_ip: Option<IpAddr>,
        local_limit: Option<usize>,
        idle_timeout: Duration,
    ) -> Option<PooledConnection> {
        let upstream_for_stats = upstream.clone();
        let upstream_key = upstream;
        let key = (upstream_key.clone(), client_ip);
        let limit = local_limit.map(|limit| (upstream_key, limit));
        let per_thread = self.global_limit_per_thread.load(Ordering::Relaxed);

        let result = TLS_POOLS.with(|c| {
            let ptr = c.get();
            let opt = unsafe { &mut *ptr };

            // Fast path: already initialized and limit matches
            if let Some(pools) = opt.as_ref() {
                if pools.last_global_limit == per_thread {
                    #[cfg(unix)]
                    if key.0.proxy_unix.is_some() {
                        return pools.unix_pool.pull_with_local_limit(key, limit, |c| {
                            c.check_ready(Some(idle_timeout))
                        });
                    }
                    return pools
                        .tcp_pool
                        .pull_with_local_limit(key, limit, |c| c.check_ready(Some(idle_timeout)));
                }
            }

            // Slow path: initialize or update capacity
            if opt.is_none() {
                *opt = Some(ThreadLocalPools {
                    tcp_pool: Rc::new(SingleThreadPool::new(per_thread)),
                    #[cfg(unix)]
                    unix_pool: Rc::new(SingleThreadPool::new_unbounded()),
                    last_global_limit: per_thread,
                    thread_id: std::thread::current().id(),
                });
            }
            // Here, `opt` is guaranteed to be `Some`, because we just initialized
            // it if it was `None`
            let pools = opt.as_mut().expect("invalid thread-local pool state");
            if pools.last_global_limit != per_thread {
                pools.tcp_pool.update_capacity(per_thread);
                pools.last_global_limit = per_thread;
            }

            #[cfg(unix)]
            if key.0.proxy_unix.is_some() {
                return pools
                    .unix_pool
                    .pull_with_local_limit(key, limit, |c| c.check_ready(Some(idle_timeout)));
            }
            pools
                .tcp_pool
                .pull_with_local_limit(key, limit, |c| c.check_ready(Some(idle_timeout)))
        });

        if let Some((item, evicted)) = &result {
            let thread_id = get_tls_thread_id();
            POOL_STATS.record_idle_eviction(thread_id, &upstream_for_stats, *evicted);
            POOL_STATS.record_pull(thread_id, &upstream_for_stats, item.inner().is_some());
        }

        result.map(|(item, _)| PooledConnection::new(item))
    }
}

/// Return a connection to the thread-local pool.
///
/// This is used by `TrackedBody` to return connections after the response body
/// is fully consumed.
#[inline]
pub fn return_connection_to_pool(
    key: &PoolKey,
    wrapper: SendRequestWrapper,
    local_limit_key: Option<Arc<ResolvedUpstream>>,
    is_unix: bool,
) {
    let stored = TLS_POOLS.with(|tls| {
        // SAFETY: We are strictly single-threaded per core, and no re-entrant
        // mutable borrows occur during connection pulls.
        let guard = unsafe { &*tls.get() };
        let Some(pools) = guard.as_ref() else {
            return false; // Pool not initialized, discard connection
        };

        let stored = if is_unix {
            #[cfg(unix)]
            let stored = pools.unix_pool.return_connection_with_local_limit(
                key.clone(),
                wrapper,
                local_limit_key.clone(),
            );
            #[cfg(not(unix))]
            let stored = false;

            stored
        } else {
            pools.tcp_pool.return_connection_with_local_limit(
                key.clone(),
                wrapper,
                local_limit_key.clone(),
            )
        };

        // Freed capacity may unblock a waiter regardless of storing.
        wake_pool_waiters(&local_limit_key, is_unix);

        stored
    });

    let thread_id = get_tls_thread_id();
    POOL_STATS.record_return(thread_id, &key.0, stored);
}

/// Discard a pulled pool slot without returning a connection.
///
/// Used when a proxied response body was truncated or abandoned mid-stream:
/// an HTTP/1 connection with unread bytes cannot be safely reused, so the
/// slot is released (outstanding is decremented, waiters are woken) and the
/// connection is dropped instead of parked as idle.
#[inline]
pub fn discard_connection_to_pool(
    key: &PoolKey,
    local_limit_key: Option<Arc<ResolvedUpstream>>,
    is_unix: bool,
) {
    TLS_POOLS.with(|tls| {
        // SAFETY: same single-threaded-per-core confinement as the return path.
        let guard = unsafe { &*tls.get() };
        let Some(pools) = guard.as_ref() else {
            return;
        };

        if is_unix {
            #[cfg(unix)]
            pools
                .unix_pool
                .discard_slot_with_local_limit(local_limit_key.as_ref());
        } else {
            pools
                .tcp_pool
                .discard_slot_with_local_limit(local_limit_key.as_ref());
        }

        wake_pool_waiters(&local_limit_key, is_unix);
    });

    let thread_id = get_tls_thread_id();
    POOL_STATS.record_return(thread_id, &key.0, false);
}

/// Wake the waiters that a released slot can help.
///
/// Shared by the return and discard paths: both release an outstanding slot. A
/// release frees capacity in the upstream's own (local-limit) budget and in the
/// global budget, so waiters on both keys are woken. Notifying all of them
/// keeps a waiter that this release cannot help from being starved by one that
/// it can.
#[inline]
fn wake_pool_waiters(local_limit_key: &Option<Arc<ResolvedUpstream>>, is_unix: bool) {
    let waiters = PENDING_WAITERS.read();

    let thread_id = std::thread::current().id();

    if let Some(upstream) = local_limit_key {
        if let Some(notify) = waiters.get(&(Some(upstream.clone()), is_unix, thread_id)) {
            notify.notify_waiters();
        }
    }
    if let Some(notify) = waiters.get(&(None, is_unix, thread_id)) {
        notify.notify_waiters();
    }
}

/// Get the cached thread ID from thread-local pool storage.
///
/// Returns the thread ID that was captured when the pool was first initialized,
/// avoiding repeated `std::thread::current().id()` calls.
#[inline]
fn get_tls_thread_id() -> ThreadId {
    TLS_POOLS.with(|c| {
        let ptr = c.get();
        let opt = unsafe { &*ptr };
        opt.as_ref()
            .map(|p| p.thread_id)
            .unwrap_or_else(|| std::thread::current().id())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::Arc;

    fn test_upstream() -> Arc<ResolvedUpstream> {
        Arc::new(crate::types::upstream::ResolvedUpstream {
            proxy_to: "http://backend".to_string(),
            connect_to: None,
            proxy_unix: None,
            inner: crate::types::upstream::UpstreamInner {
                weight: 1,
                mtls: None,
                priority: 0,
                connection_timeout: None,
                idle_timeout: std::time::Duration::from_secs(60),
                limit: None,
            },
            dns_status: Default::default(),
        })
    }

    fn obtain_test_connection() -> (PooledConnection, ConnectionManager, Arc<ResolvedUpstream>) {
        let upstream = test_upstream();
        let item = crate::send_request::SendRequestWrapper::empty();

        let cm = ConnectionManager::with_global_limit(2);
        let mut conn = cm
            .try_pull(upstream.clone(), None, Duration::from_secs(10))
            .expect("failed to pull connection");

        *conn.inner_mut() = Some(item);

        (conn, cm, upstream)
    }

    fn get_stats_snapshot(upstream: &Arc<ResolvedUpstream>) -> (usize, usize) {
        let snapshot = POOL_STATS.snapshot();
        let snapshot_for_upstream = snapshot
            .iter()
            .find(|p| Arc::ptr_eq(&p.0 .1, upstream))
            .expect("snapshot for tested upstream not found");
        snapshot_for_upstream.1
    }

    #[test]
    fn test_pooled_connection_lifecycle_drop() {
        let (conn, _cm, up) = obtain_test_connection();

        // There should be one outstanding connection that's just pulled
        assert_eq!(get_stats_snapshot(&up), (0, 1)); // stats: (idle, outstanding)

        drop(conn);

        // There should be one idle connection that's just returned to the pool
        assert_eq!(get_stats_snapshot(&up), (1, 0));
    }

    #[test]
    fn test_pooled_connection_lifecycle_returninfo() {
        let (mut conn, _cm, up) = obtain_test_connection();

        // There should be one outstanding connection that's just pulled
        assert_eq!(get_stats_snapshot(&up), (0, 1)); // stats: (idle, outstanding)

        let wrapper = conn.inner_mut().take().expect("invalid connection state");
        let ret_info = crate::send_request::PoolReturnInfo::from_item(conn, wrapper, false);
        drop(ret_info);

        // There should be one idle connection that's just returned to the pool
        assert_eq!(get_stats_snapshot(&up), (1, 0));
    }

    #[test]
    fn test_pooled_connection_lifecycle_returninfo_discard() {
        let (mut conn, _cm, up) = obtain_test_connection();

        // There should be one outstanding connection that's just pulled
        assert_eq!(get_stats_snapshot(&up), (0, 1)); // stats: (idle, outstanding)

        let wrapper = conn.inner_mut().take().expect("invalid connection state");
        let ret_info = crate::send_request::PoolReturnInfo::from_item(conn, wrapper, false);
        ret_info.discard();

        // There should be zero idle connections (the connection is discarded earlier)
        assert_eq!(get_stats_snapshot(&up), (0, 0));
    }

    /// A waiter dropped by its request lifetime (pipeline timeout, client
    /// disconnect) must not swallow the wake that belongs to a live waiter.
    #[tokio::test]
    async fn test_cancelled_waiter_does_not_starve_live_waiter() {
        let upstream = test_upstream();
        let cm = ConnectionManager::with_global_limit(1);

        let held = cm
            .try_pull(upstream.clone(), None, Duration::from_secs(10))
            .expect("failed to occupy the only pool slot");

        // Park a request, then drop it mid-wait.
        let abandoned = tokio::time::timeout(
            Duration::from_millis(20),
            cm.pull(upstream.clone(), None, Duration::from_secs(10)),
        )
        .await;
        assert!(
            abandoned.is_err(),
            "the pool accepted a second pull; the test setup is wrong"
        );

        // A second request must be woken by the release that follows.
        let mut live = std::pin::pin!(cm.pull(upstream.clone(), None, Duration::from_secs(10)));
        assert!(
            tokio::time::timeout(Duration::from_millis(20), live.as_mut())
                .await
                .is_err(),
            "the live waiter returned while the pool was still saturated"
        );

        drop(held);

        let conn = tokio::time::timeout(Duration::from_secs(5), live.as_mut())
            .await
            .expect("live waiter was starved by the abandoned one");

        drop(conn);
        assert_eq!(get_stats_snapshot(&upstream), (0, 0));
    }
}
