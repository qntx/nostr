//! A multi-relay fan-out handle — one [`Relay`] per URL, concurrent
//! operations, per-relay results. Mechanism only; policy lives in the
//! higher-level client.
//!
//! Relays are either configured or routed. Configured relays are added
//! explicitly with [`RelayPool::add`] and are never evicted. Routed
//! relays are created on demand for one-off gossip/outbox fan-outs,
//! bounded by [`MAX_ROUTED_RELAYS`], and a single lazy sweeper drops
//! routed entries once both their last hand-out and their driver-idle
//! timestamp are at least [`PoolOptions::idle_timeout`] old. Dropping a
//! pool entry never closes a caller's cloned [`Relay`] handle.

mod subscription;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use futures_util::future::join_all;
use nk_core::{CountResult, Event, EventId, Filter, RelayUrl, Timestamp};
use tokio::sync::oneshot;
use tokio::time::Instant;

use crate::relay::{
    Error, FetchEnd, PublishOutcome, Reconciliation, Relay, RelayOptions, RelayStatus, Result,
};

pub(crate) use subscription::RecentIds;
pub use subscription::{PoolEvent, PoolSubscription};

/// A fan-out over one [`Relay`] per URL. `Clone` is cheap — every handle
/// shares the same relay map.
///
/// The fan-out methods create relays on demand and must therefore run
/// inside a tokio runtime.
#[derive(Clone)]
pub struct RelayPool {
    inner: Arc<Inner>,
}

/// Idle time after which a routed relay may be evicted. Long enough that
/// bursts of routed fetches reuse a socket, short enough that one-off
/// outbox relays from a feed scroll close.
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Maximum routed relays held by one pool. This leaves room for the
/// union of outbox relays of a normal following list (gossip keeps at
/// most four per pubkey) while bounding tasks and sockets.
pub const MAX_ROUTED_RELAYS: usize = 256;

/// Pool configuration. `#[non_exhaustive]` — construct via
/// `Default::default()` and mutate the fields:
///
/// ```
/// let mut opts = nk::pool::PoolOptions::default();
/// opts.idle_timeout = std::time::Duration::from_secs(60);
/// ```
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct PoolOptions {
    /// Options for every relay the pool creates.
    pub relay: RelayOptions,
    /// Idle time after which a routed relay may be evicted.
    pub idle_timeout: Duration,
}

impl Default for PoolOptions {
    fn default() -> Self {
        Self {
            relay: RelayOptions::default(),
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
        }
    }
}

/// One tracked relay.
struct Entry {
    relay: Relay,
    /// Added explicitly by the caller; never idle-evicted.
    configured: bool,
    /// Last time the pool handed this relay out.
    last_used: Instant,
}

struct Inner {
    /// Live relays keyed by normalized URL.
    relays: Mutex<HashMap<RelayUrl, Entry>>,
    /// Options for every relay the pool creates.
    options: PoolOptions,
    /// Routed relay cap — test-only construction can lower it.
    max_routed: usize,
    /// Dropped with the pool, which wakes the sweeper immediately.
    _shutdown: oneshot::Sender<()>,
    /// The lazy sweeper's shutdown receiver — taken by its first spawn.
    shutdown_rx: Mutex<Option<oneshot::Receiver<()>>>,
}

/// A `fetch` result across relays.
#[derive(Debug)]
#[non_exhaustive]
pub struct PoolFetch {
    /// Merged events, deduplicated by id, newest first.
    pub events: Vec<Event>,
    /// Each relay's end state or error.
    pub relays: BTreeMap<RelayUrl, Result<FetchEnd>>,
}

impl RelayPool {
    /// An empty pool; relays are created lazily per URL. Construction
    /// itself is runtime-free; the idle sweeper starts when the first
    /// routed relay is created inside a runtime.
    #[must_use]
    pub fn new(options: PoolOptions) -> Self {
        Self::with_max_routed(options, MAX_ROUTED_RELAYS)
    }

    #[cfg(all(test, feature = "test-util"))]
    pub(crate) fn with_max_routed_for_test(options: PoolOptions, max_routed: usize) -> Self {
        Self::with_max_routed(options, max_routed)
    }

    fn with_max_routed(options: PoolOptions, max_routed: usize) -> Self {
        let (shutdown, rx) = oneshot::channel();
        Self {
            inner: Arc::new(Inner {
                relays: Mutex::new(HashMap::new()),
                options,
                max_routed,
                _shutdown: shutdown,
                shutdown_rx: Mutex::new(Some(rx)),
            }),
        }
    }

    /// Adds `url` as a configured relay: it is never idle-evicted. An
    /// existing routed entry is promoted.
    ///
    /// # Panics
    ///
    /// Outside a tokio runtime when a new relay is created.
    #[must_use]
    pub fn add(&self, url: &RelayUrl) -> Relay {
        let now = Instant::now();
        let mut relays = self
            .inner
            .relays
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = relays.get_mut(url)
            && entry.relay.status() != RelayStatus::Closed
        {
            entry.configured = true;
            entry.last_used = now;
            return entry.relay.clone();
        }
        let relay = self.insert_relay(&mut relays, url, true, now);
        drop(relays);
        relay
    }

    /// The shared routed relay for `url`, creating it subject to the
    /// routed cap. An entry whose status is `Closed` is replaced.
    ///
    /// # Errors
    ///
    /// [`Error::PoolFull`] when `MAX_ROUTED_RELAYS` routed relays exist,
    /// none is idle, and the URL was not dialled.
    ///
    /// # Panics
    ///
    /// Outside a tokio runtime — a new relay calls `tokio::spawn`.
    pub fn relay(&self, url: &RelayUrl) -> Result<Relay> {
        let now = Instant::now();
        let (created, configured) = {
            let mut relays = self
                .inner
                .relays
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let configured = match relays.get_mut(url) {
                Some(entry) if entry.relay.status() != RelayStatus::Closed => {
                    entry.last_used = now;
                    return Ok(entry.relay.clone());
                }
                Some(entry) => entry.configured,
                None => false,
            };
            if !configured
                && relays.values().filter(|e| !e.configured).count() >= self.inner.max_routed
                && !evict_lru_idle(&mut relays)
            {
                return Err(Error::PoolFull);
            }
            let relay = self.insert_relay(&mut relays, url, configured, now);
            drop(relays);
            (relay, configured)
        };
        if !configured {
            self.ensure_sweeper();
        }
        Ok(created)
    }

    /// Inserts a fresh relay entry and returns its handle.
    fn insert_relay(
        &self,
        relays: &mut HashMap<RelayUrl, Entry>,
        url: &RelayUrl,
        configured: bool,
        now: Instant,
    ) -> Relay {
        let relay = Relay::new(url, self.inner.options.relay.clone());
        relays.insert(
            url.clone(),
            Entry {
                relay: relay.clone(),
                configured,
                last_used: now,
            },
        );
        relay
    }

    /// Starts the one lazy sweeper; the shutdown receiver makes it
    /// impossible to spawn a second one.
    fn ensure_sweeper(&self) {
        let rx = self
            .inner
            .shutdown_rx
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let Some(mut shutdown) = rx else {
            return;
        };
        let weak = Arc::downgrade(&self.inner);
        let period = (self.inner.options.idle_timeout / 2).max(Duration::from_millis(1));
        tokio::spawn(async move {
            let mut ticks = tokio::time::interval_at(Instant::now() + period, period);
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = &mut shutdown => break,
                    _ = ticks.tick() => {
                        let Some(inner) = weak.upgrade() else {
                            break;
                        };
                        sweep_idle(&inner);
                    }
                }
            }
        });
    }

    /// The status of every tracked relay.
    #[must_use]
    pub fn statuses(&self) -> BTreeMap<RelayUrl, RelayStatus> {
        self.inner
            .relays
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(url, entry)| (url.clone(), entry.relay.status()))
            .collect()
    }

    /// Closes and forgets the relay for `url`; `false` when absent.
    pub async fn remove(&self, url: &RelayUrl) -> bool {
        let relay = self
            .inner
            .relays
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(url);
        match relay {
            Some(entry) => {
                entry.relay.close().await;
                true
            }
            None => false,
        }
    }

    /// Closes every tracked relay concurrently and forgets them, including
    /// configured relays. The pool stays usable — later calls create fresh
    /// relays.
    pub async fn close(&self) {
        let relays: Vec<Relay> = self
            .inner
            .relays
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain()
            .map(|(_, entry)| entry.relay)
            .collect();
        join_all(relays.iter().map(Relay::close)).await;
    }

    /// Normalizes and deduplicates the URL set.
    fn urls<'a>(urls: impl IntoIterator<Item = &'a RelayUrl>) -> Vec<RelayUrl> {
        urls.into_iter()
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// Runs `op` on every plan entry's relay concurrently and collects
    /// the per-relay outputs.
    async fn fan_out<A, T, Fut>(
        &self,
        plan: impl IntoIterator<Item = (RelayUrl, A)>,
        op: impl Fn(Result<Relay>, A) -> Fut,
    ) -> BTreeMap<RelayUrl, T>
    where
        Fut: Future<Output = T>,
    {
        join_all(plan.into_iter().map(|(url, arg)| {
            let fut = op(self.relay(&url), arg);
            async move { (url, fut.await) }
        }))
        .await
        .into_iter()
        .collect()
    }

    /// Opens a `REQ` on every listed relay; the returned stream merges
    /// events and aggregates EOSE.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidFilters`] on an empty filter list.
    pub async fn subscribe<'a>(
        &self,
        urls: impl IntoIterator<Item = &'a RelayUrl>,
        filters: Vec<Filter>,
    ) -> Result<PoolSubscription> {
        if filters.is_empty() {
            return Err(Error::InvalidFilters);
        }
        let plan = Self::urls(urls)
            .into_iter()
            .map(|u| (u, filters.clone()))
            .collect();
        Ok(self.subscribe_routed(plan).await)
    }

    /// Opens a per-relay `REQ` plan — one filter list per relay.
    ///
    /// Use this when routes differ per relay (e.g. from
    /// `Gossip::route(..).with_fallback(..)`); a relay whose list is
    /// empty surfaces [`PoolEvent::Failed`] with
    /// [`Error::InvalidFilters`].
    pub async fn subscribe_routed(
        &self,
        plan: BTreeMap<RelayUrl, Vec<Filter>>,
    ) -> PoolSubscription {
        let relays = plan
            .into_iter()
            .map(|(u, filters)| {
                let relay = self.relay(&u);
                (u, relay, filters)
            })
            .collect();
        PoolSubscription::open(relays).await
    }

    /// A bounded read across relays: events merged by id, newest first;
    /// each relay's `FetchEnd` or error is in `relays`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidFilters`] on an empty filter list.
    pub async fn fetch<'a>(
        &self,
        urls: impl IntoIterator<Item = &'a RelayUrl>,
        filters: Vec<Filter>,
        timeout: Duration,
    ) -> Result<PoolFetch> {
        if filters.is_empty() {
            return Err(Error::InvalidFilters);
        }
        let plan = Self::urls(urls)
            .into_iter()
            .map(|u| (u, filters.clone()))
            .collect();
        Ok(self.fetch_routed(plan, timeout).await)
    }

    /// A bounded read with a per-relay filter plan — one list per
    /// relay. Use this when routes differ per relay (e.g. from
    /// `Gossip::route(..).with_fallback(..)`); a relay whose list is
    /// empty surfaces [`Error::InvalidFilters`] in `relays`.
    pub async fn fetch_routed(
        &self,
        plan: BTreeMap<RelayUrl, Vec<Filter>>,
        timeout: Duration,
    ) -> PoolFetch {
        let results = self
            .fan_out(plan, |relay, filters| async move {
                relay?.fetch(filters, timeout).await
            })
            .await;
        let mut by_id = HashMap::new();
        let mut ends = BTreeMap::new();
        for (url, outcome) in results {
            match outcome {
                Ok(outcome) => {
                    ends.insert(url, Ok(outcome.end));
                    by_id.extend(outcome.events.into_iter().map(|e| (e.id(), e)));
                }
                Err(error) => {
                    ends.insert(url, Err(error));
                }
            }
        }
        let mut events: Vec<Event> = by_id.into_values().collect();
        events.sort_by(Event::cmp_newest_first);
        PoolFetch {
            events,
            relays: ends,
        }
    }

    /// Publishes `event` on every listed relay concurrently.
    pub async fn publish<'a>(
        &self,
        urls: impl IntoIterator<Item = &'a RelayUrl>,
        event: &Event,
    ) -> BTreeMap<RelayUrl, Result<PublishOutcome>> {
        let plan = Self::urls(urls).into_iter().map(|u| (u, ()));
        self.fan_out(plan, |relay, ()| async move { relay?.publish(event).await })
            .await
    }

    /// `COUNT` on every listed relay concurrently.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidFilters`] on an empty filter list.
    pub async fn count<'a>(
        &self,
        urls: impl IntoIterator<Item = &'a RelayUrl>,
        filters: Vec<Filter>,
    ) -> Result<BTreeMap<RelayUrl, Result<CountResult>>> {
        if filters.is_empty() {
            return Err(Error::InvalidFilters);
        }
        let plan = Self::urls(urls).into_iter().map(|u| (u, filters.clone()));
        Ok(self
            .fan_out(plan, |relay, f| async move { relay?.count(f).await })
            .await)
    }

    /// NIP-77 reconcile on every listed relay concurrently.
    pub async fn reconcile<'a>(
        &self,
        urls: impl IntoIterator<Item = &'a RelayUrl>,
        filter: Filter,
        items: Vec<(Timestamp, EventId)>,
    ) -> BTreeMap<RelayUrl, Result<Reconciliation>> {
        let plan = Self::urls(urls)
            .into_iter()
            .map(|u| (u, (filter.clone(), items.clone())));
        self.fan_out(plan, |relay, (f, its)| async move {
            relay?.reconcile(f, its).await
        })
        .await
    }
}

/// Removes the least-recently-active idle routed relay, if any.
fn evict_lru_idle(relays: &mut HashMap<RelayUrl, Entry>) -> bool {
    let victim = relays
        .iter()
        .filter(|(_, entry)| !entry.configured)
        .filter_map(|(url, entry)| {
            entry
                .relay
                .idle_since()
                .map(|idle| (url.clone(), entry.last_used.max(idle)))
        })
        .min_by_key(|(_, activity)| *activity)
        .map(|(url, _)| url);
    victim.is_some_and(|url| relays.remove(&url).is_some())
}

/// Evicts routed relays idle for the configured timeout.
fn sweep_idle(inner: &Inner) {
    let now = Instant::now();
    let timeout = inner.options.idle_timeout;
    inner
        .relays
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .retain(|_, entry| {
            entry.configured
                || entry.relay.idle_since().is_none_or(|idle| {
                    now.duration_since(idle) < timeout
                        || now.duration_since(entry.last_used) < timeout
                })
        });
}

impl std::fmt::Debug for RelayPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.inner.relays.lock().map_or(0, |g| g.len());
        f.debug_struct("RelayPool")
            .field("relays", &count)
            .finish_non_exhaustive()
    }
}

#[cfg(all(test, feature = "test-util"))]
#[allow(
    clippy::panic,
    clippy::tests_outside_test_module,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "unit-test fixtures panic loudly"
)]
mod tests {
    use super::*;
    use crate::testing::MockRelay;
    use futures_util::StreamExt;
    use nk_core::{Event, EventBuilder, Keys, Kind, SysRng, rand_core::UnwrapErr};
    use nk_store::EventStore;

    fn event(text: &str) -> Event {
        let keys = Keys::generate().expect("keys");
        keys.sign_event(
            EventBuilder::new(Kind::new(1), text).build(keys.public_key()),
            &mut UnwrapErr(SysRng),
        )
        .expect("sign")
    }

    fn options(idle_timeout: Duration) -> PoolOptions {
        let mut options = PoolOptions {
            idle_timeout,
            ..PoolOptions::default()
        };
        options.relay.request_timeout = Duration::from_secs(1);
        options
    }

    async fn dead_url() -> RelayUrl {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        drop(listener);
        RelayUrl::parse(&format!("ws://{addr}")).expect("url")
    }

    async fn fetch_one(pool: &RelayPool, url: &RelayUrl) {
        let out = pool
            .fetch([url], vec![Filter::new()], Duration::from_secs(2))
            .await
            .expect("fetch");
        assert!(
            out.relays.contains_key(url),
            "fetch did not report the relay"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn idle_routed_relay_is_evicted() {
        let routed_mock = MockRelay::start().await.expect("routed mock");
        let configured_mock = MockRelay::start().await.expect("configured mock");
        configured_mock
            .store()
            .put(&event("configured"))
            .expect("seed");
        let pool = RelayPool::with_max_routed_for_test(options(Duration::from_secs(2)), 3);
        fetch_one(&pool, &routed_mock.url()).await;
        drop(pool.add(&configured_mock.url()));
        fetch_one(&pool, &configured_mock.url()).await;
        tokio::time::sleep(Duration::from_secs(5)).await;
        let statuses = pool.statuses();
        assert!(
            !statuses.contains_key(&routed_mock.url()),
            "routed relay kept"
        );
        assert!(
            statuses.contains_key(&configured_mock.url()),
            "configured relay evicted"
        );
        let mut yields = 0;
        while routed_mock.connections() != 0 && yields < 100 {
            tokio::task::yield_now().await;
            yields += 1;
        }
        assert_eq!(routed_mock.connections(), 0, "evicted socket stayed open");
        assert_eq!(configured_mock.connections(), 1, "configured socket closed");
    }

    #[tokio::test(start_paused = true)]
    async fn busy_routed_relay_is_kept() {
        let mock = MockRelay::start().await.expect("mock");
        let pool = RelayPool::with_max_routed_for_test(options(Duration::from_secs(2)), 3);
        // Paused time must not advance while the first real network connect
        // is still attaching the subscription: the relay is not busy yet in
        // that window, so the virtual-time sweeper could evict it before the
        // subscription exists. Attach in real time, then freeze time.
        tokio::time::resume();
        let _sub = pool
            .subscribe(&[mock.url()], vec![Filter::new()])
            .await
            .expect("sub");
        tokio::time::pause();
        tokio::time::sleep(Duration::from_secs(20)).await;
        assert!(pool.statuses().contains_key(&mock.url()));
    }

    #[tokio::test]
    async fn routed_cap_evicts_least_recently_used_idle() {
        let mocks = [
            MockRelay::start().await.expect("mock 1"),
            MockRelay::start().await.expect("mock 2"),
            MockRelay::start().await.expect("mock 3"),
        ];
        let pool = RelayPool::with_max_routed_for_test(options(Duration::from_secs(60)), 3);
        for mock in &mocks {
            fetch_one(&pool, &mock.url()).await;
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let fourth = MockRelay::start().await.expect("mock 4");
        fetch_one(&pool, &fourth.url()).await;
        let statuses = pool.statuses();
        assert!(!statuses.contains_key(&mocks[0].url()), "LRU relay kept");
        assert!(statuses.contains_key(&mocks[1].url()));
        assert!(statuses.contains_key(&mocks[2].url()));
        assert!(statuses.contains_key(&fourth.url()));
    }

    #[tokio::test]
    async fn routed_cap_full_of_busy_relays_skips_url() {
        let busy = [dead_url().await, dead_url().await, dead_url().await];
        let pool = RelayPool::with_max_routed_for_test(options(Duration::from_secs(60)), 3);
        let _sub = pool
            .subscribe(&busy, vec![Filter::new()])
            .await
            .expect("sub");
        let skipped = dead_url().await;
        let mut fetch_plan = BTreeMap::new();
        fetch_plan.insert(skipped.clone(), vec![Filter::new()]);
        let fetch = pool.fetch_routed(fetch_plan, Duration::from_secs(1)).await;
        assert!(matches!(fetch.relays[&skipped], Err(Error::PoolFull)));
        let mut sub_plan = BTreeMap::new();
        sub_plan.insert(skipped.clone(), vec![Filter::new()]);
        let mut sub = pool.subscribe_routed(sub_plan).await;
        match sub.next().await {
            Some(PoolEvent::Failed {
                relay,
                error: Error::PoolFull,
            }) => assert_eq!(relay, skipped),
            other => panic!("expected PoolFull failure, got {other:?}"),
        }
        assert!(
            !pool.statuses().contains_key(&skipped),
            "skipped URL dialled"
        );
    }
}

const _: () = {
    const fn assert_send_sync_unpin<T: Send + Sync + Unpin>() {}
    assert_send_sync_unpin::<RelayPool>();
    assert_send_sync_unpin::<PoolFetch>();
    assert_send_sync_unpin::<PoolSubscription>();
    assert_send_sync_unpin::<PoolEvent>();
};
