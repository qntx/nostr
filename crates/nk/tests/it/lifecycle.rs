//! Runtime task lifecycle: dropping the public handles must stop every
//! driver, sweeper, signer, and persister task instead of leaking them
//! behind timers or pending channels. Scenarios are armed in real time;
//! the clock is paused only for teardown because paused time can jump
//! over a loopback handshake before the connection task has run.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use nk::client::{Client, ClientOptions};
use nk::pool::{PoolOptions, RelayPool};
use nk::relay::{Relay, RelayOptions};
use nk::testing::MockRelay;
use nk_core::{Event, Filter, Keys, NostrSigner, PublicKey, SignerError, UnsignedEvent};

use crate::dead_url;

fn alive_tasks() -> usize {
    tokio::runtime::Handle::current()
        .metrics()
        .num_alive_tasks()
}

async fn settle() {
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
}

async fn assert_returns_to_baseline(baseline: usize) {
    // Real-time budget: several callers pause the tokio clock, so a tokio
    // sleep costs no real time while socket teardown is real I/O — the
    // iteration count must be bounded by the wall clock instead. The 10s
    // budget only bounds a hang; each iteration still yields so the runtime
    // can process the teardown.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while alive_tasks() != baseline {
        assert!(
            std::time::Instant::now() < deadline,
            "tasks did not return to baseline: baseline {baseline}, alive {}",
            alive_tasks()
        );
        tokio::task::yield_now().await;
        // real-time: wall-clock poll — under a paused clock a virtual sleep costs nothing
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

#[tokio::test]
async fn relay_driver_ends_when_idle_handles_drop() {
    let mock = MockRelay::start().await.expect("mock");
    settle().await;
    let baseline = alive_tasks();
    let idle_relay = Relay::new(&mock.url(), RelayOptions::default());
    idle_relay.connect().await.expect("idle connect");
    let live_relay = Relay::new(&mock.url(), RelayOptions::default());
    let sub = live_relay
        .subscribe(vec![Filter::new()])
        .await
        .expect("sub");
    tokio::time::timeout(Duration::from_secs(5), mock.wait_for_accepted(2))
        .await
        .expect("live relay never connected");
    tokio::time::pause();
    drop(idle_relay);
    drop(live_relay);
    drop(sub);
    assert_returns_to_baseline(baseline).await;
    assert_eq!(mock.connections(), 0, "relay socket stayed open");
}

#[tokio::test]
async fn relay_driver_ends_mid_fetch() {
    let mut mock = MockRelay::start().await.expect("mock");
    mock.set_hold(true);
    settle().await;
    let baseline = alive_tasks();
    let mut opts = RelayOptions::default();
    opts.request_timeout = Duration::from_secs(60);
    let relay = Relay::new(&mock.url(), opts);
    let fetching = relay.clone();
    let task = tokio::spawn(async move {
        drop(
            fetching
                .fetch(vec![Filter::new()], Duration::from_secs(60))
                .await,
        );
    });
    let frame = tokio::time::timeout(Duration::from_secs(5), mock.next_client_frame())
        .await
        .expect("fetch REQ timed out")
        .expect("mock closed");
    assert!(frame.contains(r#"["REQ""#), "unexpected frame: {frame}");
    task.abort();
    drop(relay);
    assert_returns_to_baseline(baseline).await;
}

#[tokio::test]
async fn relay_driver_ends_mid_backoff() {
    settle().await;
    let baseline = alive_tasks();
    let url = dead_url().await;
    let mut opts = RelayOptions::default();
    opts.reconnect_min = Duration::from_secs(30);
    opts.reconnect_max = Duration::from_secs(30);
    let relay = Relay::new(&url, opts);
    assert!(relay.connect().await.is_err(), "dead URL connected");
    tokio::time::pause();
    drop(relay);
    assert_returns_to_baseline(baseline).await;
}

#[derive(Debug)]
struct PendingSigner {
    keys: Keys,
    started: Arc<AtomicUsize>,
}

impl NostrSigner for PendingSigner {
    fn public_key(&self) -> nk_core::signer::BoxFuture<'_, Result<PublicKey, SignerError>> {
        let public_key = self.keys.public_key();
        Box::pin(async move { Ok(public_key) })
    }

    fn sign_event(
        &self,
        _unsigned: UnsignedEvent,
    ) -> nk_core::signer::BoxFuture<'_, Result<Event, SignerError>> {
        self.started.fetch_add(1, Ordering::Relaxed);
        Box::pin(std::future::pending())
    }
}

#[tokio::test]
async fn relay_driver_ends_mid_auth_signing() {
    let mock = MockRelay::start().await.expect("mock");
    mock.require_auth(true);
    let started = Arc::new(AtomicUsize::new(0));
    let mut opts = RelayOptions::default();
    opts.signer = Some(Arc::new(PendingSigner {
        keys: crate::keys(),
        started: Arc::clone(&started),
    }));
    settle().await;
    let baseline = alive_tasks();
    let relay = Relay::new(&mock.url(), opts);
    let sub = relay.subscribe(vec![Filter::new()]).await.expect("sub");
    for _ in 0..10_000 {
        if started.load(Ordering::Relaxed) != 0 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_ne!(started.load(Ordering::Relaxed), 0, "signer did not start");
    tokio::time::pause();
    drop(sub);
    drop(relay);
    assert_returns_to_baseline(baseline).await;
}

#[tokio::test]
async fn pool_tasks_end_when_pool_drops() {
    let configured = MockRelay::start().await.expect("configured mock");
    let routed = MockRelay::start().await.expect("routed mock");
    settle().await;
    let baseline = alive_tasks();
    let mut options = PoolOptions::default();
    options.idle_timeout = Duration::from_secs(10);
    let pool = RelayPool::new(options);
    drop(pool.add(&configured.url()));
    let routed_relay = pool.relay(&routed.url()).expect("routed relay");
    drop(routed_relay);
    assert!(pool.statuses().contains_key(&configured.url()));
    assert!(pool.statuses().contains_key(&routed.url()));
    tokio::time::pause();
    drop(pool);
    assert_returns_to_baseline(baseline).await;
}

#[tokio::test]
async fn client_tasks_end_when_client_drops() {
    let mock = MockRelay::start().await.expect("mock");
    settle().await;
    let baseline = alive_tasks();
    let mut options = ClientOptions::default();
    options.relays = vec![mock.url()];
    let client = Client::new(options);
    let sub = client
        .subscribe_to([&mock.url()], vec![Filter::new()])
        .await
        .expect("subscription");
    tokio::time::pause();
    drop(client);
    drop(sub);
    assert_returns_to_baseline(baseline).await;
}
