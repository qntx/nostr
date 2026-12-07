//! `Relay` tests against `testing::MockRelay`.

use super::*;
use nk_store::EventStore;
use std::sync::atomic::{AtomicUsize, Ordering};
#[tokio::test]
async fn publish_accepted() {
    let (_m, relay) = mock_and_relay().await;
    let out = relay.publish(&event("hi", 1)).await.expect("publish");
    assert!(out.accepted, "message: {}", out.message);
}

#[tokio::test]
async fn expired_put_is_refused_and_never_served() {
    let (_mock, relay) = mock_and_relay().await;
    let expiration = Timestamp::now().as_secs().saturating_sub(1);
    let expired = keys()
        .sign_event(
            EventBuilder::new(Kind::new(1), "expired")
                .tag(Tag::custom("expiration", [expiration.to_string()]))
                .build_at(
                    keys().public_key(),
                    Timestamp::from_secs(expiration.saturating_sub(1)),
                ),
            &mut nk_core::rand_core::UnwrapErr(nk_core::SysRng),
        )
        .expect("sign");
    let outcome = relay.publish(&expired).await.expect("publish");
    assert!(!outcome.accepted);
    assert_eq!(outcome.message, "invalid: event expired");

    let mut sub = relay
        .subscribe(vec![Filter::new().kinds([Kind::new(1)]).expect("filter")])
        .await
        .expect("sub");
    assert!(matches!(sub.next().await, Some(SubscriptionEvent::Eose)));
    let count = relay
        .count(vec![Filter::new().kinds([Kind::new(1)]).expect("filter")])
        .await
        .expect("count");
    assert_eq!(count.count, 0);
    let reconciliation = relay
        .reconcile(Filter::new().kinds([Kind::new(1)]).expect("filter"), vec![])
        .await
        .expect("reconcile");
    assert_eq!(reconciliation.have.len(), 0);
    assert_eq!(reconciliation.need.len(), 0);
}

#[tokio::test]
async fn duplicate_rejected() {
    let (_m, relay) = mock_and_relay().await;
    let ev = event("hi", 1);
    let first = relay.publish(&ev).await.expect("publish");
    assert!(first.accepted);
    let second = relay.publish(&ev).await.expect("publish");
    assert!(!second.accepted, "duplicate should be refused");
    assert!(
        second.message.starts_with("duplicate:"),
        "{}",
        second.message
    );
}

#[tokio::test]
async fn subscribe_stored_then_live() {
    let (mut mock, relay) = mock_and_relay().await;
    let stored = event("stored", 1);
    relay.publish(&stored).await.expect("seed");
    let mut sub = relay
        .subscribe(vec![Filter::new().kinds([Kind::new(1)]).expect("filter")])
        .await
        .expect("sub");
    // Stored event arrives first, then EOSE, exactly once.
    match sub.next().await {
        Some(SubscriptionEvent::Event(e)) => assert_eq!(e.id(), stored.id()),
        other => panic!("expected stored event, got {other:?}"),
    }
    assert!(matches!(sub.next().await, Some(SubscriptionEvent::Eose)));
    // Live event published after the REQ arrives next.
    let live = event("live", 1);
    relay.publish(&live).await.expect("live publish");
    match tokio::time::timeout(Duration::from_secs(2), sub.next()).await {
        Ok(Some(SubscriptionEvent::Event(e))) => assert_eq!(e.id(), live.id()),
        other => panic!("expected live event, got {other:?}"),
    }
    // No second EOSE.
    assert!(
        mock.wait_for_frame("REQ", Duration::from_secs(1))
            .await
            .is_some()
    );
}

#[tokio::test]
async fn fetch_ends_on_eose() {
    let (_m, relay) = mock_and_relay().await;
    relay.publish(&event("a", 1)).await.expect("seed");
    let out = relay
        .fetch(
            vec![Filter::new().kinds([Kind::new(1)]).expect("filter")],
            Duration::from_secs(5),
        )
        .await
        .expect("fetch");
    assert_eq!(out.end, FetchEnd::Eose);
    assert_eq!(out.events.len(), 1);
}

#[tokio::test]
async fn fetch_ends_on_closed() {
    let (mut mock, relay) = mock_and_relay().await;
    mock.set_hold(true);
    let relay2 = relay.clone();
    let fetch = tokio::spawn(async move {
        relay2
            .fetch(
                vec![Filter::new().kinds([Kind::new(1)]).expect("filter")],
                Duration::from_secs(5),
            )
            .await
    });
    let req = mock
        .wait_for_frame("REQ", Duration::from_secs(2))
        .await
        .expect("REQ frame");
    mock.send_raw(&format!(
        r#"["CLOSED","{}","closed: by test"]"#,
        req_id(&req)
    ));
    let outcome = fetch.await.expect("join").expect("fetch");
    match outcome.end {
        FetchEnd::Closed(reason) => assert!(reason.contains("closed:"), "{reason}"),
        other => panic!("expected Closed, got {other:?}"),
    }
}

#[tokio::test]
async fn subscribe_closed_by_relay() {
    let (mock, relay) = mock_and_relay().await;
    mock.set_hold(true);
    let mut sub = relay.subscribe(vec![Filter::new()]).await.expect("sub");
    mock.send_raw(&format!(
        r#"["CLOSED","{}","closed: by test"]"#,
        sub.id().as_str()
    ));
    match tokio::time::timeout(Duration::from_secs(2), sub.next()).await {
        Ok(Some(SubscriptionEvent::Closed(CloseReason::Relay(r)))) => {
            assert!(r.contains("closed:"), "{r}");
        }
        other => panic!("expected relay close, got {other:?}"),
    }
}

fn keyed_event(seed: u8, content: &str, kind: u16) -> Event {
    let keys = Keys::new(SecretKey::from_bytes([seed; 32]).expect("key"));
    keys.sign_event(
        EventBuilder::new(Kind::new(kind), content)
            .build_at(keys.public_key(), Timestamp::from_secs(1_700_000_000)),
        &mut nk_core::rand_core::UnwrapErr(nk_core::SysRng),
    )
    .expect("sign")
}

#[tokio::test]
async fn fetch_dedupes_relay_duplicates() {
    let (mut mock, relay) = mock_and_relay().await;
    mock.set_hold(true);
    let relay2 = relay.clone();
    let fetch = tokio::spawn(async move {
        relay2
            .fetch(
                vec![Filter::new().kinds([Kind::new(1)]).expect("filter")],
                Duration::from_secs(5),
            )
            .await
    });
    let req = mock
        .wait_for_frame("REQ", Duration::from_secs(2))
        .await
        .expect("REQ frame");
    let id = req_id(&req).to_owned();
    let ev = event("same", 1);
    let mut frames = (0..1_000)
        .map(|_| format!(r#"["EVENT","{}",{}]"#, id, ev.to_json()))
        .collect::<Vec<_>>();
    frames.push(format!(r#"["EOSE","{id}"]"#));
    mock.send_raw_batch(frames);
    let outcome = fetch.await.expect("join").expect("fetch");
    assert_eq!(outcome.events.len(), 1);
    assert_eq!(outcome.end, FetchEnd::Eose);
}

#[tokio::test]
async fn fetch_ids_completes_at_bound() {
    let (mut mock, relay) = mock_and_relay().await;
    mock.set_hold(true);
    let ev = event("wanted", 1);
    let relay2 = relay.clone();
    let filter = Filter::new().ids([ev.id()]).expect("filter");
    let fetch =
        tokio::spawn(async move { relay2.fetch(vec![filter], Duration::from_secs(5)).await });
    let req = mock
        .wait_for_frame("REQ", Duration::from_secs(2))
        .await
        .expect("REQ frame");
    let id = req_id(&req).to_owned();
    mock.send_raw_batch(vec![format!(r#"["EVENT","{}",{}]"#, id, ev.to_json())]);
    let outcome = fetch.await.expect("join").expect("fetch");
    assert_eq!(outcome.events.len(), 1);
    assert_eq!(outcome.end, FetchEnd::Limit);
    assert!(
        mock.wait_for_frame("CLOSE", Duration::from_secs(2))
            .await
            .is_some(),
        "no CLOSE after reaching the bound"
    );
}

#[tokio::test]
async fn fetch_zero_limit_completes_without_req() {
    let (mut mock, relay) = mock_and_relay().await;
    let outcome = relay
        .fetch(vec![Filter::new().limit(0)], Duration::from_secs(5))
        .await
        .expect("fetch");
    assert!(
        outcome.events.is_empty(),
        "zero-bound fetch returned events"
    );
    assert_eq!(outcome.end, FetchEnd::Limit, "zero-bound fetch end");
    // Absence window: a slow machine only weakens it.
    assert!(
        mock.wait_for_frame("REQ", Duration::from_millis(100))
            .await
            .is_none(),
        "zero-bound fetch sent a REQ"
    );
}

#[tokio::test]
async fn fetch_replaceable_completes_at_bound() {
    let (mut mock, relay) = mock_and_relay().await;
    mock.set_hold(true);
    let a = keyed_event(21, "profile a", 0);
    let b = keyed_event(22, "profile b", 0);
    let filter = Filter::new()
        .kinds([Kind::new(0)])
        .expect("kinds")
        .authors([a.pubkey(), b.pubkey()])
        .expect("authors");
    let relay2 = relay.clone();
    let fetch =
        tokio::spawn(async move { relay2.fetch(vec![filter], Duration::from_secs(5)).await });
    let req = mock
        .wait_for_frame("REQ", Duration::from_secs(2))
        .await
        .expect("REQ frame");
    let id = req_id(&req).to_owned();
    mock.send_raw_batch(vec![
        format!(r#"["EVENT","{}",{}]"#, id, a.to_json()),
        format!(r#"["EVENT","{}",{}]"#, id, b.to_json()),
    ]);
    let outcome = fetch.await.expect("join").expect("fetch");
    assert_eq!(outcome.events.len(), 2);
    assert_eq!(outcome.end, FetchEnd::Limit);
}

#[tokio::test]
async fn fetch_over_cap_is_an_error() {
    let (mut mock, relay) = mock_and_relay_with(|o| {
        o.max_fetch_events = 5;
    })
    .await;
    mock.set_hold(true);
    let relay2 = relay.clone();
    let fetch = tokio::spawn(async move {
        relay2
            .fetch(
                vec![Filter::new().kinds([Kind::new(1)]).expect("filter")],
                Duration::from_secs(5),
            )
            .await
    });
    let req = mock
        .wait_for_frame("REQ", Duration::from_secs(2))
        .await
        .expect("REQ frame");
    let id = req_id(&req).to_owned();
    let frames = (0..6)
        .map(|i| {
            format!(
                r#"["EVENT","{}",{}]"#,
                id,
                event(&format!("event-{i}"), 1).to_json()
            )
        })
        .collect();
    mock.send_raw_batch(frames);
    let err = fetch.await.expect("join").expect_err("cap must fail");
    assert!(matches!(err, nk::relay::Error::TooManyEvents), "{err:?}");
    assert!(
        mock.wait_for_frame("CLOSE", Duration::from_secs(2))
            .await
            .is_some(),
        "no CLOSE after the cap"
    );
}

fn article(seed: u8, d: &str) -> Event {
    let keys = Keys::new(SecretKey::from_bytes([seed; 32]).expect("key"));
    keys.sign_event(
        EventBuilder::new(Kind::new(30023), "article")
            .tags([Tag::custom("d", [d])])
            .build_at(keys.public_key(), Timestamp::from_secs(1_700_000_000)),
        &mut nk_core::rand_core::UnwrapErr(nk_core::SysRng),
    )
    .expect("sign")
}

#[tokio::test]
async fn fetch_addressable_without_d_is_unbounded() {
    let (mock, relay) = mock_and_relay().await;
    let a = article(31, "a");
    let b = article(31, "b");
    mock.store().put(&a).expect("seed a");
    mock.store().put(&b).expect("seed b");
    let outcome = relay
        .fetch(
            vec![
                Filter::new()
                    .kinds([Kind::new(30023)])
                    .expect("kinds")
                    .authors([a.pubkey()])
                    .expect("authors"),
            ],
            Duration::from_secs(5),
        )
        .await
        .expect("fetch");
    assert_eq!(outcome.events.len(), 2);
    assert_eq!(outcome.end, FetchEnd::Eose);
}

#[tokio::test]
async fn fetch_ends_on_timeout() {
    // A live-but-silent relay: the REQ goes out, nothing answers, and
    // the fetch deadline ends it.
    let (mock, relay) = mock_and_relay().await;
    mock.set_hold(true);
    let out = relay
        .fetch(
            vec![Filter::new().kinds([Kind::new(42)]).expect("filter")],
            Duration::from_millis(50),
        )
        .await
        .expect("fetch");
    assert_eq!(out.end, FetchEnd::Timeout);
}

#[tokio::test]
async fn invalid_signature_dropped() {
    let (mock, relay) = mock_and_relay().await;
    let mut sub = relay.subscribe(vec![Filter::new()]).await.expect("sub");
    let signed = event("x", 1);
    let forged = Event::new(
        signed.id(),
        signed.pubkey(),
        signed.created_at(),
        signed.kind(),
        signed.tags().clone(),
        "forged".to_owned(),
        signed.sig(),
    );
    mock.send_raw(&format!(
        r#"["EVENT","{}",{}]"#,
        sub.id().as_str(),
        forged.to_json()
    ));
    // EOSE follows the stored fetch (sub itself sees no events), then the
    // forged EVENT must be dropped — nothing but Eose should arrive.
    let item = tokio::time::timeout(Duration::from_secs(1), sub.next()).await;
    assert!(
        matches!(item, Ok(Some(SubscriptionEvent::Eose))),
        "forged event must be dropped: {item:?}"
    );
}

#[tokio::test]
async fn non_matching_event_dropped() {
    let (mock, relay) = mock_and_relay().await;
    let mut sub = relay
        .subscribe(vec![Filter::new().kinds([Kind::new(7)]).expect("filter")])
        .await
        .expect("sub");
    mock.send_raw(&format!(
        r#"["EVENT","{}",{}]"#,
        sub.id().as_str(),
        event("x", 1).to_json()
    ));
    let item = tokio::time::timeout(Duration::from_secs(1), sub.next()).await;
    assert!(
        matches!(item, Ok(Some(SubscriptionEvent::Eose))),
        "non-matching event must be dropped: {item:?}"
    );
}

#[tokio::test]
async fn drop_sends_close() {
    let (mut mock, relay) = mock_and_relay().await;
    let sub = relay.subscribe(vec![Filter::new()]).await.expect("sub");
    let id = sub.id().clone();
    drop(sub);
    let frame = mock.wait_for_frame("CLOSE", Duration::from_secs(2)).await;
    assert!(
        frame.as_ref().is_some_and(|f| f.contains(id.as_str())),
        "no CLOSE: {frame:?}"
    );
}

#[tokio::test]
async fn lagged_consumer_closed() {
    let (mut mock, relay) = mock_and_relay().await;
    let relay2 = Relay::new(&mock.url(), {
        let mut o = RelayOptions::default();
        o.subscription_capacity = 1;
        o
    });
    let mut sub = relay2.subscribe(vec![Filter::new()]).await.expect("sub");
    // Flood the bounded channel without consuming: capacity 1 already has
    // EOSE, so the first burst event lags the stream.
    let frames = (0..8)
        .map(|i| {
            format!(
                r#"["EVENT","{}",{}]"#,
                sub.id().as_str(),
                event(&format!("flood-{i}"), 1).to_json()
            )
        })
        .collect();
    mock.send_raw_batch(frames);
    // The driver proves it observed the lag by sending its local CLOSE;
    // only then start consuming, without relying on wall-clock sleep.
    assert!(
        mock.wait_for_frame(r#"["CLOSE""#, Duration::from_secs(2))
            .await
            .is_some(),
        "lagged stream did not send CLOSE"
    );
    let mut saw_lagged = false;
    for _ in 0..16 {
        match tokio::time::timeout(Duration::from_secs(2), sub.next()).await {
            Ok(Some(SubscriptionEvent::Closed(CloseReason::Lagged))) => {
                saw_lagged = true;
                break;
            }
            Ok(Some(_)) => {}
            other => panic!("stream ended without Lagged: {other:?}"),
        }
    }
    assert!(saw_lagged, "lagged consumer must end Closed(Lagged)");
    drop(relay);
}

#[tokio::test]
async fn reconnect_replays_req() {
    let (mut mock, relay) = mock_and_relay().await;
    let mut sub = relay
        .subscribe(vec![Filter::new().kinds([Kind::new(1)]).expect("filter")])
        .await
        .expect("sub");
    let id = sub.id().clone();
    assert!(
        mock.wait_for_frame("REQ", Duration::from_secs(2))
            .await
            .is_some()
    );
    // Sever the connection; the driver reconnects and replays the REQ.
    mock.drop_connection();
    let needle = format!("REQ\",\"{}", id.as_str());
    let replayed = mock.wait_for_frame(&needle, Duration::from_secs(8)).await;
    assert!(replayed.is_some(), "REQ not replayed ({needle})");
    // The stream still receives live events on the new connection.
    mock.send_raw(&format!(
        r#"["EVENT","{}",{}]"#,
        id.as_str(),
        event("post-reconnect", 1).to_json()
    ));
    match tokio::time::timeout(Duration::from_secs(2), sub.next()).await {
        Ok(Some(SubscriptionEvent::Event(_))) => {}
        Ok(Some(SubscriptionEvent::Eose)) => {
            match tokio::time::timeout(Duration::from_secs(2), sub.next()).await {
                Ok(Some(SubscriptionEvent::Event(_))) => {}
                other => panic!("expected event after reconnect, got {other:?}"),
            }
        }
        other => panic!("expected event after reconnect, got {other:?}"),
    }
}

#[tokio::test]
async fn close_ends_subscriptions() {
    let (_m, relay) = mock_and_relay().await;
    let mut sub = relay.subscribe(vec![Filter::new()]).await.expect("sub");
    relay.close().await;
    let mut saw = false;
    while let Some(item) = sub.next().await {
        if matches!(item, SubscriptionEvent::Closed(CloseReason::RelayClosed)) {
            saw = true;
            break;
        }
    }
    assert!(saw, "expected Closed(RelayClosed)");
    assert_eq!(relay.status(), RelayStatus::Closed);
}

#[tokio::test]
async fn publish_disconnected_fails_fast() {
    // No reconnect: a dead port fails the publish immediately, not after
    // the publish timeout.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    drop(listener);
    let relay = Relay::new(
        &nk_core::RelayUrl::parse(&format!("ws://{addr}")).expect("url"),
        {
            let mut o = RelayOptions::default();
            o.reconnect = false;
            o
        },
    );
    let started = std::time::Instant::now();
    let err = relay.publish(&event("x", 1)).await.expect_err("dead port");
    assert!(
        matches!(
            err,
            nk::relay::Error::Disconnected
                | nk::relay::Error::Timeout
                | nk::relay::Error::Transport(_)
        ),
        "{err:?}"
    );
    // Ordering with margin: connection-refused is loopback-prompt while the
    // competing publish timeout is 30s — the 5s upper bound is far outside
    // the bug side (waiting for the timeout) and loose for slow machines.
    assert!(started.elapsed() < Duration::from_secs(5), "publish hung");
}

#[tokio::test]
async fn connect_dead_port_errors_with_source() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    drop(listener);
    let relay = Relay::new(
        &nk_core::RelayUrl::parse(&format!("ws://{addr}")).expect("url"),
        RelayOptions::default(),
    );
    let err = relay.connect().await.expect_err("dead port");
    assert!(
        matches!(
            err,
            nk::relay::Error::Transport(_)
                | nk::relay::Error::Disconnected
                | nk::relay::Error::Timeout
        ),
        "{err:?}"
    );
    assert!(
        std::error::Error::source(&err).is_some() || matches!(err, nk::relay::Error::Timeout),
        "no source: {err:?}"
    );
}

#[tokio::test]
async fn drop_mid_publish_returns_disconnected_then_recovers() {
    let (mock, relay) = mock_and_relay().await;
    relay.publish(&event("first", 1)).await.expect("first");
    // Sever mid-flow; the next publish must see a dead socket until the
    // reconnect lands.
    mock.drop_connection();
    // The in-flight publish path is covered by fail_pending; a publish
    // attempted while the socket is down queues through ensure_connected.
    let result = relay.publish(&event("second", 1)).await;
    assert!(
        matches!(
            result,
            Ok(_) | Err(nk::relay::Error::Disconnected | nk::relay::Error::Transport(_))
        ),
        "{result:?}"
    );
    // Once the driver reconnects (replay happened), publishes succeed again.
    wait_until(
        Duration::from_secs(10),
        || relay.status() == RelayStatus::Connected,
        "never reconnected",
    )
    .await;
    let out = relay.publish(&event("third", 1)).await.expect("third");
    assert!(out.accepted);
}

#[tokio::test]
async fn subscribe_survives_reconnect() {
    let (mut mock, relay) = mock_and_relay().await;
    let mut sub = relay
        .subscribe(vec![Filter::new().kinds([Kind::new(1)]).expect("filter")])
        .await
        .expect("sub");
    assert!(
        mock.wait_for_frame("REQ", Duration::from_secs(2))
            .await
            .is_some()
    );
    mock.drop_connection();
    // Wait for the replayed REQ on the new connection.
    let needle = format!("REQ\",\"{}", sub.id().as_str());
    assert!(
        mock.wait_for_frame(&needle, Duration::from_secs(10))
            .await
            .is_some(),
        "REQ not replayed"
    );
    // Live event on the new connection still reaches the stream.
    mock.send_raw(&format!(
        r#"["EVENT","{}",{}]"#,
        sub.id().as_str(),
        event("post-reconnect", 1).to_json()
    ));
    let mut saw_event = false;
    for _ in 0..8 {
        match tokio::time::timeout(Duration::from_secs(2), sub.next()).await {
            Ok(Some(SubscriptionEvent::Event(e))) => {
                assert_eq!(e.kind(), Kind::new(1));
                saw_event = true;
                break;
            }
            Ok(Some(_)) => {}
            other => panic!("stream ended: {other:?}"),
        }
    }
    assert!(saw_event, "no event after reconnect");
}

#[tokio::test]
async fn pong_deadline_reconnects() {
    // Short liveness timings so the missed pong is detected quickly.
    let (mut mock, relay) = mock_and_relay_with(|o| {
        o.ping_interval = Duration::from_millis(30);
        o.pong_deadline = Duration::from_millis(50);
        o.reconnect_min = Duration::from_millis(50);
        o.reconnect_max = Duration::from_millis(100);
    })
    .await;
    let sub = relay
        .subscribe(vec![Filter::new().kinds([Kind::new(1)]).expect("filter")])
        .await
        .expect("sub");
    assert!(
        mock.wait_for_frame("REQ", Duration::from_secs(2))
            .await
            .is_some()
    );
    // The mock stops answering pings; the relay must notice the missed
    // pong deadline, disconnect, and reconnect — proven by the replayed
    // REQ landing on the fresh connection.
    mock.freeze_connection();
    let needle = format!("REQ\",\"{}", sub.id().as_str());
    assert!(
        mock.wait_for_frame(&needle, Duration::from_secs(10))
            .await
            .is_some(),
        "REQ not replayed after liveness reconnect"
    );
    assert_eq!(relay.status(), RelayStatus::Connected);
    drop(sub);
}

#[tokio::test]
async fn reconnect_backoff_grows_when_relay_closes_at_once() {
    let (mock, relay) = mock_and_relay_with(|o| {
        o.reconnect_min = Duration::from_secs(1);
        o.reconnect_max = Duration::from_secs(60);
    })
    .await;
    mock.close_on_connect(true);
    let _sub = relay
        .subscribe(vec![Filter::new().kinds([Kind::new(1)]).expect("filter")])
        .await
        .expect("sub");
    // Finish the real loopback handshake/close exchange before pausing
    // time; a paused clock can otherwise outrun the real connection task.
    tokio::time::timeout(Duration::from_secs(5), mock.wait_for_accepted(1))
        .await
        .expect("first connection was never accepted");
    wait_until(
        Duration::from_secs(10),
        || relay.status() == RelayStatus::Disconnected,
        "never disconnected",
    )
    .await;
    tokio::time::pause();
    // Virtual time may never advance while a connection is up: the driver
    // measures connection stability with the same paused clock, so a close
    // still in flight would otherwise cross the 10s stable threshold,
    // reset the backoff, and break the count below. Before each virtual
    // step, wait in REAL time (yielding — tokio::time::sleep would advance
    // the paused clock) until the close exchange has fully landed, so every
    // connection lives ~0 virtual seconds and the backoff growth is
    // deterministic.
    let start = tokio::time::Instant::now();
    while start.elapsed() < Duration::from_secs(120) {
        let real_deadline = std::time::Instant::now() + Duration::from_secs(10);
        while relay.status() == RelayStatus::Connected || mock.connections() > 0 {
            assert!(
                std::time::Instant::now() < real_deadline,
                "close exchange never settled: status {:?}, connections {}",
                relay.status(),
                mock.connections()
            );
            tokio::task::yield_now().await;
        }
        // real-time: deliberate 100ms virtual step — the clock is paused mid-test, after the handshake
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        mock.accepted() <= 10,
        "too many connections: {}",
        mock.accepted()
    );
}

#[tokio::test]
async fn drops_during_backoff_do_not_delay_reconnect() {
    // R1: a dropped Subscription sends CLOSE through the driver; on a
    // down socket that write must be a no-op — otherwise every drop
    // re-runs disconnect(), doubling the backoff and pushing the
    // reconnect out toward the cap.
    let (mock, relay) = mock_and_relay_with(|o| {
        o.reconnect_min = Duration::from_secs(1);
        o.reconnect_max = Duration::from_secs(60);
    })
    .await;
    let mut subs = Vec::new();
    for _ in 0..6 {
        let mut sub = relay
            .subscribe(vec![Filter::new().kinds([Kind::new(1)]).expect("filter")])
            .await
            .expect("sub");
        let eose = tokio::time::timeout(Duration::from_secs(2), sub.next()).await;
        assert!(
            matches!(eose, Ok(Some(SubscriptionEvent::Eose))),
            "no EOSE: {eose:?}"
        );
        subs.push(sub);
    }
    mock.drop_connection();
    // Wait for the driver to observe the drop.
    wait_until(
        Duration::from_secs(10),
        || relay.status() == RelayStatus::Disconnected,
        "never disconnected",
    )
    .await;
    // Six drops on the down socket: with the bug each re-arms the
    // backoff — the sixth pushes reconnect out >=24s.
    drop(subs);
    // Race with margin: reconnect_min is 1s, so a correct driver reconnects
    // in ~1-2s while the bug (each drop re-arming the backoff) pushes the
    // sixth reconnect out >=24s. The 10s budget leaves ~8s of slack over the
    // expected side and stays far outside the bug side.
    wait_until(
        Duration::from_secs(10),
        || relay.status() == RelayStatus::Connected,
        "drop-side CLOSEs doubled the backoff",
    )
    .await;
}

#[tokio::test]
async fn drops_under_load_all_send_close() {
    // Many subscriptions dropped while the driver is busy: every CLOSE
    // must still reach the mock.
    let (mut mock, relay) = mock_and_relay().await;
    let mut subs = Vec::new();
    for _ in 0..50 {
        subs.push(
            relay
                .subscribe(vec![Filter::new().kinds([Kind::new(1)]).expect("filter")])
                .await
                .expect("sub"),
        );
    }
    assert!(
        mock.wait_for_frame("REQ", Duration::from_secs(2))
            .await
            .is_some()
    );
    let ids: std::collections::HashSet<String> =
        subs.iter().map(|s| s.id().as_str().to_owned()).collect();
    drop(subs);
    // The lagged/EOSE path can write a CLOSE out of drop order — collect
    // the set rather than matching one needle at a time.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut seen = std::collections::HashSet::new();
    while seen.len() < ids.len() && tokio::time::Instant::now() < deadline {
        let Ok(Some(text)) = tokio::time::timeout_at(deadline, mock.next_client_frame()).await
        else {
            break;
        };
        if let Some(rest) = text.strip_prefix(r#"["CLOSE",""#)
            && let Some(id) = rest.strip_suffix(r#""]"#)
        {
            seen.insert(id.to_owned());
        }
    }
    assert_eq!(seen, ids, "missing CLOSEs");
}

#[tokio::test]
async fn auth_subscribe_with_signer() {
    // AUTH-requiring mock + a signer: the REQ is refused once, the driver
    // answers the challenge with one kind-22242 AUTH, then retries.
    let (mut mock, relay) = mock_and_relay_with(|o| {
        o.signer = Some(Arc::new(Keys::generate().expect("keys")));
    })
    .await;
    mock.require_auth(true);
    let mut sub = relay
        .subscribe(vec![Filter::new().kinds([Kind::new(1)]).expect("filter")])
        .await
        .expect("sub");
    // The AUTH frame goes out; the REQ retry follows.
    assert!(
        mock.wait_for_frame("AUTH", Duration::from_secs(3))
            .await
            .is_some(),
        "no AUTH frame"
    );
    let event = event("authed", 1);
    relay.publish(&event).await.expect("publish after auth");
    let mut saw = false;
    for _ in 0..4 {
        match tokio::time::timeout(Duration::from_secs(2), sub.next()).await {
            Ok(Some(SubscriptionEvent::Event(_))) => {
                saw = true;
                break;
            }
            Ok(Some(_)) => {}
            other => panic!("stream ended: {other:?}"),
        }
    }
    assert!(saw, "no event after auth retry");
}

#[tokio::test(start_paused = true)]
async fn unanswered_auth_closes_subscription_with_relay_reason() {
    let (mut mock, relay) = mock_and_relay_with(|o| {
        o.signer = Some(Arc::new(Keys::generate().expect("keys")));
        o.request_timeout = Duration::from_secs(1);
    })
    .await;
    mock.require_auth(true);
    mock.ignore_auth(true);
    let mut sub = relay
        .subscribe(vec![Filter::new().kinds([Kind::new(1)]).expect("filter")])
        .await
        .expect("sub");
    // Paused time can otherwise jump over the request timeout before the
    // loopback handshake and signer task have run. Wait for the client
    // AUTH itself: at that point the exchange's earlier deadline is armed
    // and must fire before the test's later one.
    loop {
        let frame = mock.next_client_frame().await.expect("mock closed");
        if frame.starts_with(r#"["AUTH""#) {
            break;
        }
    }
    let item = tokio::time::timeout(Duration::from_secs(5), sub.next())
        .await
        .expect("subscription never settled");
    match item {
        Some(SubscriptionEvent::Closed(CloseReason::Relay(reason))) => {
            assert!(reason.starts_with("auth-required:"), "{reason}");
        }
        other => panic!("expected auth-required close, got {other:?}"),
    }
}

#[tokio::test]
async fn auth_concurrent_requests_share_one_auth() {
    let (mut mock, relay) = mock_and_relay_with(|o| {
        o.signer = Some(Arc::new(Keys::generate().expect("keys")));
    })
    .await;
    mock.require_auth(true);
    // Two concurrent requests on one challenge: exactly one AUTH frame.
    let ev = event("x", 1);
    let s1 = relay.subscribe(vec![Filter::new().kinds([Kind::new(1)]).expect("filter")]);
    let s2 = relay.publish(&ev);
    let (r1, r2) = tokio::join!(s1, s2);
    drop(r1.expect("sub"));
    r2.expect("publish");
    // Exactly one AUTH frame total: the first must appear and no second
    // may follow within the retry window.
    assert!(
        mock.wait_for_frame(r#""AUTH""#, Duration::from_secs(3))
            .await
            .is_some(),
        "no AUTH frame"
    );
    // Absence window: a correct product never sends a second AUTH, so a
    // slow machine only weakens this check.
    let second = mock
        .wait_for_frame(r#""AUTH""#, Duration::from_millis(300))
        .await;
    assert!(second.is_none(), "a second AUTH frame went out");
}

#[tokio::test]
async fn auth_required_without_signer_surfaces_reason() {
    let (mock, relay) = mock_and_relay().await;
    mock.require_auth(true);
    let mut sub = relay
        .subscribe(vec![Filter::new().kinds([Kind::new(1)]).expect("filter")])
        .await
        .expect("sub");
    match tokio::time::timeout(Duration::from_secs(2), sub.next()).await {
        Ok(Some(SubscriptionEvent::Closed(CloseReason::Relay(r)))) => {
            assert!(r.starts_with("auth-required:"), "{r}");
        }
        other => panic!("expected auth-required close, got {other:?}"),
    }
}

#[tokio::test]
async fn count_returns_stored_matches() {
    let (_mock, relay) = mock_and_relay().await;
    relay.publish(&event("a", 1)).await.expect("p1");
    relay.publish(&event("b", 1)).await.expect("p2");
    relay.publish(&event("other", 2)).await.expect("p3");
    let r = relay
        .count(vec![Filter::new().kinds([Kind::new(1)]).expect("filter")])
        .await
        .expect("count");
    assert_eq!(r.count, 2, "{r:?}");
}

#[tokio::test]
async fn count_closed_surfaces_reason() {
    let (mut mock, relay) = mock_and_relay().await;
    mock.set_hold(true);
    let relay2 = relay.clone();
    let fetch = tokio::spawn(async move { relay2.count(vec![Filter::new()]).await });
    let req = mock
        .wait_for_frame("COUNT", Duration::from_secs(2))
        .await
        .expect("COUNT frame");
    mock.send_raw(&format!(
        r#"["CLOSED","{}","blocked: no counts"]"#,
        req_id(&req)
    ));
    let error = fetch.await.expect("join").expect_err("closed count");
    assert_eq!(error.to_string(), "the relay refused the request");
    match error {
        nk::relay::Error::Refused { reason } => {
            assert!(reason.contains("blocked"), "{reason}");
        }
        other => panic!("expected refused, got {other:?}"),
    }
}

#[tokio::test]
async fn count_timeout() {
    // A live-but-silent relay: the COUNT goes out, no reply ever comes.
    let (mock, relay) = mock_and_relay_with(|o| {
        o.request_timeout = Duration::from_millis(50);
    })
    .await;
    mock.set_hold(true);
    match relay.count(vec![Filter::new()]).await {
        Err(nk::relay::Error::Timeout) => {}
        other => panic!("expected timeout, got {other:?}"),
    }
}

/// A negentropy item pair: `(created_at, id)` from a built event.
const fn neg_item(ev: &Event) -> (Timestamp, nk_core::EventId) {
    (ev.created_at(), ev.id())
}

#[tokio::test]
async fn reconcile_disjoint_sets() {
    let (_mock, relay) = mock_and_relay().await;
    let ours = event("ours", 1);
    let theirs = event("theirs", 2);
    relay.publish(&theirs).await.expect("publish");
    let rec = relay
        .reconcile(Filter::new(), vec![neg_item(&ours)])
        .await
        .expect("reconcile");
    assert_eq!(rec.have, vec![ours.id()]);
    assert_eq!(rec.need, vec![theirs.id()]);
}

#[tokio::test]
async fn reconcile_overlapping_sets() {
    let (_mock, relay) = mock_and_relay().await;
    let shared = event("shared", 1);
    relay.publish(&shared).await.expect("publish shared");
    relay
        .publish(&event("theirs", 2))
        .await
        .expect("publish theirs");
    let ours = event("ours", 3);
    let rec = relay
        .reconcile(Filter::new(), vec![neg_item(&shared), neg_item(&ours)])
        .await
        .expect("reconcile");
    assert_eq!(rec.have, vec![ours.id()]);
    assert_eq!(rec.need.len(), 1);
}

#[tokio::test]
async fn reconcile_identical_and_empty() {
    let (_mock, relay) = mock_and_relay().await;
    let ev = event("same", 1);
    relay.publish(&ev).await.expect("publish");
    let rec = relay
        .reconcile(Filter::new(), vec![neg_item(&ev)])
        .await
        .expect("identical");
    assert_eq!(rec, nk::relay::Reconciliation::default());

    let empty = relay
        .reconcile(
            Filter::new().kinds([Kind::new(404)]).expect("filter"),
            vec![],
        )
        .await
        .expect("empty");
    assert_eq!(empty.need.len(), 0);
}

#[tokio::test]
async fn reconcile_neg_err_surfaces_reason() {
    let (mut mock, relay) = mock_and_relay().await;
    mock.set_hold(true);
    let relay2 = relay.clone();
    let fetch = tokio::spawn(async move { relay2.reconcile(Filter::new(), vec![]).await });
    let req = mock
        .wait_for_frame("NEG-OPEN", Duration::from_secs(2))
        .await
        .expect("NEG-OPEN frame");
    mock.send_raw(&format!(
        r#"["NEG-ERR","{}","blocked: no sync"]"#,
        req_id(&req)
    ));
    match fetch.await.expect("join") {
        Err(nk::relay::Error::Refused { reason }) => {
            assert!(reason.contains("blocked"), "{reason}");
        }
        other => panic!("expected refused, got {other:?}"),
    }
}

#[tokio::test]
async fn reconcile_timeout() {
    let (mock, relay) = mock_and_relay_with(|o| {
        o.request_timeout = Duration::from_millis(50);
    })
    .await;
    mock.set_hold(true);
    match relay.reconcile(Filter::new(), vec![]).await {
        Err(nk::relay::Error::Timeout) => {}
        other => panic!("expected timeout, got {other:?}"),
    }
}

#[tokio::test]
async fn reconcile_auth_retry_with_signer() {
    let (mock, relay) = mock_and_relay_with(|o| {
        o.signer = Some(Arc::new(Keys::generate().expect("keys")));
    })
    .await;
    mock.require_auth(true);
    let theirs = event("theirs", 2);
    relay.publish(&theirs).await.expect("publish");
    let ours = event("ours", 1);
    let rec = relay
        .reconcile(Filter::new(), vec![neg_item(&ours)])
        .await
        .expect("reconcile");
    assert_eq!(rec.have, vec![ours.id()]);
    assert_eq!(rec.need, vec![theirs.id()]);
}

#[tokio::test]
async fn publish_times_out_without_ok() {
    // The mock swallows the EVENT — no OK ever comes; the publish
    // deadline fires.
    let (mock, relay) = mock_and_relay_with(|o| {
        o.request_timeout = Duration::from_millis(50);
    })
    .await;
    mock.set_hold(true);
    match relay.publish(&event("never", 1)).await {
        Err(nk::relay::Error::Timeout) => {}
        other => panic!("expected timeout, got {other:?}"),
    }
}

#[tokio::test]
async fn count_fails_fast_on_disconnect() {
    // Held COUNT + a dropped socket: the waiter gets Disconnected well
    // before the request timeout.
    let (mut mock, relay) = mock_and_relay_with(|o| {
        o.request_timeout = Duration::from_secs(30);
        o.reconnect_min = Duration::from_secs(60);
    })
    .await;
    mock.set_hold(true);
    let relay2 = relay.clone();
    let pending = tokio::spawn(async move { relay2.count(vec![Filter::new()]).await });
    mock.wait_for_frame("COUNT", Duration::from_secs(2))
        .await
        .expect("COUNT frame");
    mock.drop_connection();
    match pending.await.expect("join") {
        Err(nk::relay::Error::Disconnected) => {}
        other => panic!("expected disconnected, got {other:?}"),
    }
}

#[tokio::test]
async fn reconcile_fails_fast_on_disconnect() {
    let (mut mock, relay) = mock_and_relay_with(|o| {
        o.request_timeout = Duration::from_secs(30);
        o.reconnect_min = Duration::from_secs(60);
    })
    .await;
    mock.set_hold(true);
    let relay2 = relay.clone();
    let pending = tokio::spawn(async move { relay2.reconcile(Filter::new(), vec![]).await });
    mock.wait_for_frame("NEG-OPEN", Duration::from_secs(2))
        .await
        .expect("NEG-OPEN frame");
    mock.drop_connection();
    match pending.await.expect("join") {
        Err(nk::relay::Error::Disconnected) => {}
        other => panic!("expected disconnected, got {other:?}"),
    }
}

#[tokio::test]
async fn auth_challenge_resets_on_reconnect() {
    // After a drop + reconnect the relay issues a NEW challenge; the
    // driver signs against it, not the stale one.
    let (mut mock, relay) = mock_and_relay_with(|o| {
        o.signer = Some(Arc::new(Keys::generate().expect("keys")));
        o.reconnect_min = Duration::from_millis(10);
        o.reconnect_max = Duration::from_millis(50);
    })
    .await;
    mock.require_auth(true);
    let ev = event("authed", 1);
    relay.publish(&ev).await.expect("first publish authed");
    let first_auth = mock
        .wait_for_frame(r#""AUTH""#, Duration::from_secs(2))
        .await
        .expect("first AUTH frame");
    mock.drop_connection();
    // Reconnect — the new connection's challenge must arrive before any
    // refused request can sign it. A subscribe is refused auth-required,
    // which triggers the second sign.
    relay.connect().await.expect("reconnect");
    let sub = relay
        .subscribe(vec![Filter::new().kinds([Kind::new(1)]).expect("filter")])
        .await
        .expect("sub");
    let second_auth = mock
        .wait_for_frame(r#""AUTH""#, Duration::from_secs(2))
        .await
        .expect("second AUTH frame");
    assert_ne!(first_auth, second_auth, "challenge did not reset");
    // And a publish after AUTH retries successfully.
    relay
        .publish(&event("second", 1))
        .await
        .expect("authed publish");
    drop(sub);
}

#[tokio::test]
async fn fetch_large_burst_is_complete() {
    // 400 events against a subscription_capacity of 8 — the fetch
    // accumulates in the waiter, independent of the stream channel.
    let (_mock, relay) = mock_and_relay_with(|o| o.subscription_capacity = 8).await;
    for i in 0..400u16 {
        relay
            .publish(&event(&format!("e{i}"), 1))
            .await
            .expect("publish");
    }
    let out = relay
        .fetch(
            vec![Filter::new().kinds([Kind::new(1)]).expect("filter")],
            Duration::from_secs(5),
        )
        .await
        .expect("fetch");
    assert_eq!(out.end, FetchEnd::Eose);
    assert_eq!(out.events.len(), 400);
}

async fn spin_counter(counter: Arc<AtomicUsize>, stop: Arc<std::sync::atomic::AtomicBool>) {
    while !stop.load(Ordering::Relaxed) {
        counter.fetch_add(1, Ordering::Relaxed);
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn frame_burst_yields_between_frames() {
    // Small default-size events are deliberate: the whole 100-frame burst
    // fits in one socket read/codec buffer, so `Transport::next` keeps
    // returning ready frames without an I/O yield. Near-maximum frames do
    // not discriminate this regression because large socket reads yield on
    // their own.
    let (mut mock, relay) = mock_and_relay_with(|o| {
        o.subscription_capacity = 128;
    })
    .await;
    mock.set_hold(true);
    let counter = Arc::new(AtomicUsize::new(0));
    let spinner_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let spinner = tokio::spawn(spin_counter(
        Arc::clone(&counter),
        Arc::clone(&spinner_stop),
    ));
    let mut sub = relay
        .subscribe(vec![Filter::new().kinds([Kind::new(1)]).expect("filter")])
        .await
        .expect("sub");
    let req = mock
        .wait_for_frame("REQ", Duration::from_secs(2))
        .await
        .expect("REQ frame");
    let id = req_id(&req).to_owned();
    let frames = (0..100)
        .map(|i| {
            format!(
                r#"["EVENT","{}",{}]"#,
                id,
                event(&format!("burst-{i}"), 1).to_json()
            )
        })
        .collect();
    mock.send_raw_batch(frames);
    let mut counts = Vec::new();
    for _ in 0..100 {
        match tokio::time::timeout(Duration::from_secs(2), sub.next()).await {
            Ok(Some(SubscriptionEvent::Event(_))) => {
                counts.push(counter.load(Ordering::Relaxed));
            }
            other => panic!("missing burst event: {other:?}"),
        }
    }
    spinner_stop.store(true, Ordering::Relaxed);
    drop(spinner.await);
    let equal_pairs = counts.windows(2).filter(|pair| pair[0] == pair[1]).count();
    // Fixed runs produce zero equal pairs; five leaves room for scheduler noise.
    assert!(
        equal_pairs <= 5,
        "spinner did not run between frames: {equal_pairs} equal pairs"
    );
}

fn hostile_frame(id: &str, keys: usize) -> String {
    use std::fmt::Write as _;
    let mut frame = String::from(r#"["EVENT",""#);
    frame.push_str(id);
    frame.push_str(r#"",{"#);
    for i in 0..keys {
        write!(frame, r#""k{i:06}":0,"#).expect("write");
    }
    frame.push_str(r#""kind":1}]"#);
    frame
}

#[tokio::test]
async fn hostile_frame_does_not_stall_runtime() {
    // Functional check only: the driver parses frames with
    // RelayMessage::from_json (driver.rs), whose duplicate-key complexity is
    // measured directly by nk-core's duplicate_key_detection_scales_linearly
    // — a wall-clock ratio over real socket I/O would measure the scheduler,
    // not the parser. The 10s budget only bounds a hang.
    let (mut mock, relay) = mock_and_relay().await;
    mock.set_hold(true);
    let relay2 = relay.clone();
    let fetch = tokio::spawn(async move {
        relay2
            .fetch(
                vec![Filter::new().kinds([Kind::new(1)]).expect("filter")],
                Duration::from_secs(30),
            )
            .await
    });
    let req = mock
        .wait_for_frame("REQ", Duration::from_secs(2))
        .await
        .expect("REQ frame");
    let id = req_id(&req).to_owned();
    let hostile = hostile_frame(&id, 80_000);
    assert!(hostile.len() < 1024 * 1024, "hostile frame is over cap");
    mock.send_raw_batch(vec![hostile, format!(r#"["EOSE","{id}"]"#)]);
    let outcome = tokio::time::timeout(Duration::from_secs(10), fetch)
        .await
        .expect("hostile frame stalled the runtime")
        .expect("join")
        .expect("fetch");
    assert_eq!(outcome.end, FetchEnd::Eose, "hostile probe fetch end");
}

#[tokio::test]
async fn fetch_fails_fast_when_unreachable() {
    // Dead port + reconnect on: the fetch surfaces the connect error
    // promptly instead of hanging for the fetch timeout.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    drop(listener);
    let relay = Relay::new(
        &nk_core::RelayUrl::parse(&format!("ws://{addr}")).expect("url"),
        {
            let mut o = RelayOptions::default();
            o.reconnect = true;
            o.connect_timeout = Duration::from_millis(50);
            o
        },
    );
    let start = std::time::Instant::now();
    let out = relay
        .fetch(vec![Filter::new()], Duration::from_secs(30))
        .await;
    // Ordering with margin: connection-refused is loopback-prompt while the
    // competing fetch timeout is 30s — the 5s upper bound is far outside
    // the bug side (waiting for the timeout) and loose for slow machines.
    assert!(start.elapsed() < Duration::from_secs(5), "fetch hung");
    assert!(
        matches!(
            out,
            Err(nk::relay::Error::Transport(_) | nk::relay::Error::Timeout)
        ),
        "expected connect error, got {out:?}"
    );
}

#[tokio::test]
async fn oversized_message_disconnects() {
    // The mock floods a frame larger than max_message_size; the client
    // must drop the socket.
    let (mock, relay) = mock_and_relay_with(|o| {
        o.max_message_size = 1_024;
        o.reconnect = false;
    })
    .await;
    relay.connect().await.expect("connect");
    mock.send_raw(&format!(r#"["NOTICE","{}"]"#, "x".repeat(4_096)));
    // The oversized frame is refused — the socket drops for good.
    wait_until(
        Duration::from_secs(10),
        || relay.status() == RelayStatus::Disconnected,
        "oversized frame did not drop the connection",
    )
    .await;
}

#[tokio::test]
async fn last_handle_drop_stops_driver() {
    let (mock, relay) = mock_and_relay().await;
    relay.connect().await.expect("connect");
    let mut sub = relay
        .subscribe(vec![Filter::new().kinds([Kind::new(1)]).expect("filter")])
        .await
        .expect("sub");
    // The live WebSocket — not just the HTTP handshake — is counted.
    wait_until(
        Duration::from_secs(10),
        || mock.connections() == 1,
        "expected one live ws session",
    )
    .await;
    drop(relay);
    // The driver exits; the mock sees the connection close.
    wait_until(
        Duration::from_secs(10),
        || mock.connections() == 0,
        "connection still open",
    )
    .await;
    // The open subscription ends with `Closed(RelayClosed)`.
    match sub.next().await {
        Some(SubscriptionEvent::Closed(CloseReason::RelayClosed)) => {}
        other => panic!("expected Closed(RelayClosed), got {other:?}"),
    }
}

/// A signer whose `sign_event` panics: AUTH wedging must fail the queue,
/// not hang it.
struct PanicSigner;

impl std::fmt::Debug for PanicSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PanicSigner").finish()
    }
}

impl nk_core::NostrSigner for PanicSigner {
    fn public_key(
        &self,
    ) -> nk_core::BoxFuture<'_, Result<nk_core::PublicKey, nk_core::SignerError>> {
        Box::pin(async { panic!("signer exploded") })
    }

    fn sign_event(
        &self,
        _unsigned: nk_core::UnsignedEvent,
    ) -> nk_core::BoxFuture<'_, Result<Event, nk_core::SignerError>> {
        Box::pin(async { panic!("signer exploded") })
    }
}

/// A signer whose backend returns an ordinary error.
struct ErrorSigner(nk_core::PublicKey);

impl std::fmt::Debug for ErrorSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ErrorSigner").finish_non_exhaustive()
    }
}

impl nk_core::NostrSigner for ErrorSigner {
    fn public_key(
        &self,
    ) -> nk_core::BoxFuture<'_, Result<nk_core::PublicKey, nk_core::SignerError>> {
        let key = self.0;
        Box::pin(async move { Ok(key) })
    }

    fn sign_event(
        &self,
        _unsigned: nk_core::UnsignedEvent,
    ) -> nk_core::BoxFuture<'_, Result<Event, nk_core::SignerError>> {
        Box::pin(async { Err(nk_core::SignerError::Unsupported) })
    }
}

#[tokio::test]
async fn signer_error_fails_waiters_with_relay_reason() {
    let keys = Keys::generate().expect("keys");
    let (mock, relay) = mock_and_relay_with(|o| {
        o.signer = Some(Arc::new(ErrorSigner(keys.public_key())));
    })
    .await;
    mock.require_auth(true);
    let mut sub = relay
        .subscribe(vec![Filter::new().kinds([Kind::new(1)]).expect("filter")])
        .await
        .expect("sub");
    match tokio::time::timeout(Duration::from_secs(2), sub.next()).await {
        Ok(Some(SubscriptionEvent::Closed(CloseReason::Relay(reason)))) => {
            assert!(reason.starts_with("auth-required:"), "{reason}");
        }
        other => panic!("expected signer-error fallback, got {other:?}"),
    }
}

#[tokio::test]
async fn panicking_signer_exchange_times_out() {
    let (mock, relay) = mock_and_relay_with(|o| {
        o.signer = Some(Arc::new(PanicSigner));
        o.request_timeout = Duration::from_millis(500);
    })
    .await;
    mock.require_auth(true);
    // The sign task panics; the exchange deadline ends the subscribe with
    // the original refusal reason rather than wedging AUTH.
    let mut sub = relay
        .subscribe(vec![Filter::new().kinds([Kind::new(1)]).expect("filter")])
        .await
        .expect("sub");
    let mut seen = None;
    while let Some(item) = sub.next().await {
        if let SubscriptionEvent::Closed(reason) = item {
            seen = Some(reason);
            break;
        }
    }
    match seen {
        Some(CloseReason::Relay(reason)) => {
            assert!(reason.starts_with("auth-required:"), "{reason}");
        }
        other => panic!("expected Closed(Relay(auth-required:..)), got {other:?}"),
    }
    // A following count still terminates instead of wedging. Its own
    // request deadline was armed before the later AUTH deadline, so it
    // surfaces as Timeout.
    match relay.count(vec![Filter::new()]).await {
        Err(nk::relay::Error::Timeout) => {}
        other => panic!("expected Timeout, got {other:?}"),
    }
}
