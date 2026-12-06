//! High-level NIP-77 sync — `sync_with` reconciles the local store
//! against one relay, then uploads/downloads the diff; `sync` fans out
//! to every default relay.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use futures_util::StreamExt;
use nk_core::{Event, EventId, Filter, RelayUrl};
use nk_store::PutOutcome;

use super::{Client, Error, Result};
use crate::relay::PublishOutcome;

/// Maximum events downloaded from one relay in one sync.
///
/// One sync run downloads at most 10 000 events: 100 sequential
/// 100-id fetches, each ending early at its `ids` bound. A relay
/// claiming an unbounded need list cannot drive unbounded work; the
/// next run picks up the rest.
pub const MAX_SYNC_DOWNLOAD: usize = 10_000;

/// Which way `sync_with` moves events.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SyncDirection {
    /// Local-only events go to the relay.
    Up,
    /// Remote-only events come to the store (default, as in TS).
    #[default]
    Down,
    /// Both directions.
    Both,
}

/// `sync_with`/`sync` options. `#[non_exhaustive]` — construct via
/// `Default::default()` and mutate the fields:
///
/// ```
/// let mut opts = nk::client::SyncOptions::default();
/// opts.dry_run = true;
/// ```
#[derive(Clone, Copy, Debug, Default)]
#[non_exhaustive]
pub struct SyncOptions {
    /// Which direction(s) to transfer.
    pub direction: SyncDirection,
    /// Report the diff without transferring anything.
    pub dry_run: bool,
}

/// The result of one `sync_with`: `have`/`need` are the reconciliation
/// sets (local-only / remote-only), `sent`/`received` what moved, and
/// `send_failures` every refused or failed upload by event id.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SyncReport {
    /// Ids the local store has and the relay lacks.
    pub have: Vec<EventId>,
    /// Ids the relay has and the local store lacks.
    pub need: Vec<EventId>,
    /// Events the relay accepted.
    pub sent: Vec<EventId>,
    /// Events written to (or reported for) the local store.
    pub received: Vec<EventId>,
    /// Downloaded events refused by the local store because they were expired at its clock.
    pub expired: Vec<EventId>,
    /// Uploads that failed — `OK(false)` messages or transport errors.
    pub send_failures: BTreeMap<EventId, String>,
    /// Need ids not attempted in this run because the download cap was
    /// reached; zero when the cap was not hit, and for uploads or dry runs.
    pub deferred: usize,
}

/// A downloaded event is retained only when it was requested in this
/// chunk and matches the caller's sync filter.
fn retain_download(event: &Event, sync_filter: &Filter, requested: &BTreeSet<EventId>) -> bool {
    let keep = requested.contains(&event.id()) && sync_filter.matches(event);
    if !keep {
        tracing::debug!("dropping out-of-sync event {}", event.id().to_hex());
    }
    keep
}

fn record_download_outcome(
    received: &mut Vec<EventId>,
    expired: &mut Vec<EventId>,
    event: &Event,
    outcome: PutOutcome,
) {
    if outcome == PutOutcome::Expired {
        expired.push(event.id());
    } else if outcome != PutOutcome::Rejected && outcome != PutOutcome::Duplicate {
        received.push(event.id());
    }
}

impl Client {
    /// Reconciles the local store against one relay for `filter`, then
    /// transfers the diff per `options`.
    ///
    /// Uploads run with bounded concurrency (8) and never abort on a
    /// per-event failure — each lands in `send_failures`. Downloads are
    /// batched 100 ids at a time, capped at 10 000 attempted ids per run
    /// (`deferred` counts the rest), filtered by the caller's sync filter
    /// and requested-id chunk, then written with an awaited `put_many`
    /// (not through the persister, so a failure is reported).
    ///
    /// Events still queued in the persister are not yet in the store's
    /// negentropy set — [`Client::flush`] first if that matters.
    ///
    /// # Errors
    ///
    /// [`Error::Store`] — reading items/events or the download write
    /// failed.
    /// [`Error::Relay`] — the `NEG` exchange or a download fetch failed.
    /// [`Error::Closed`] — the client is closed, or the runtime shut
    /// down mid-call.
    pub async fn sync_with(
        &self,
        url: &RelayUrl,
        filter: Filter,
        options: SyncOptions,
    ) -> Result<SyncReport> {
        self.sync_with_cap(url, filter, options, MAX_SYNC_DOWNLOAD)
            .await
    }

    async fn sync_with_cap(
        &self,
        url: &RelayUrl,
        filter: Filter,
        options: SyncOptions,
        cap: usize,
    ) -> Result<SyncReport> {
        self.check_open()?;
        let store = Arc::clone(self.store());
        let neg_filter = filter.clone();
        let items = tokio::task::spawn_blocking(move || store.negentropy_items(&neg_filter))
            .await
            .map_err(|_| Error::Closed)?
            .map_err(Error::Store)?
            .into_iter()
            .map(|i| (i.created_at, i.id))
            .collect();
        let sync_filter = filter.clone();
        let relay = self.pool().relay(url).map_err(Error::Relay)?;
        let rec = relay.reconcile(filter, items).await.map_err(Error::Relay)?;
        let mut report = SyncReport {
            have: rec.have,
            need: rec.need,
            ..SyncReport::default()
        };
        if options.dry_run {
            return Ok(report);
        }
        if matches!(options.direction, SyncDirection::Up | SyncDirection::Both)
            && !report.have.is_empty()
        {
            self.upload(&relay, &mut report).await?;
        }
        if matches!(options.direction, SyncDirection::Down | SyncDirection::Both)
            && !report.need.is_empty()
        {
            report.deferred = report.need.len().saturating_sub(cap);
            self.download(&relay, &mut report, &sync_filter, cap)
                .await?;
        }
        Ok(report)
    }

    /// `sync_with` on every default relay, concurrently.
    ///
    /// # Errors
    ///
    /// [`Error::NoRelays`] — no default relays configured.
    /// [`Error::Closed`] — the client is closed.
    pub async fn sync(
        &self,
        filter: Filter,
        options: SyncOptions,
    ) -> Result<BTreeMap<RelayUrl, Result<SyncReport>>> {
        self.check_open()?;
        if self.relays().is_empty() {
            return Err(Error::NoRelays);
        }
        let out = futures_util::future::join_all(self.relays().iter().map(|u| {
            let filter = filter.clone();
            async move { (u.clone(), self.sync_with(u, filter, options).await) }
        }))
        .await;
        Ok(out.into_iter().collect())
    }

    /// Upload `report.have`: look the events up locally (a missing id
    /// is a recorded failure), then publish with `buffer_unordered(8)`.
    async fn upload(&self, relay: &crate::relay::Relay, report: &mut SyncReport) -> Result<()> {
        let store = Arc::clone(self.store());
        let ids = report.have.clone();
        // `report.have` can be empty after a reconcile — nothing to look up.
        let events = if ids.is_empty() {
            Vec::new()
        } else {
            // `ids` is non-empty — `EmptyList` cannot occur.
            let filter = Filter::new().ids(ids).map_err(|_| Error::InvalidFilters)?;
            tokio::task::spawn_blocking(move || store.query(&[filter]))
                .await
                .map_err(|_| Error::Closed)?
                .map_err(Error::Store)?
        };
        let by_id: BTreeMap<EventId, Event> = events.into_iter().map(|e| (e.id(), e)).collect();
        for id in &report.have {
            if !by_id.contains_key(id) {
                report
                    .send_failures
                    .insert(*id, "event not in local store".into());
            }
        }
        let mut sent = futures_util::stream::iter(by_id)
            .map(|(id, event)| {
                let relay = relay.clone();
                async move { (id, relay.publish(&event).await) }
            })
            .buffer_unordered(8)
            .collect::<Vec<_>>()
            .await;
        sent.sort_by_key(|(id, _)| *id);
        for (id, res) in sent {
            match res {
                Ok(PublishOutcome { accepted: true, .. }) => report.sent.push(id),
                Ok(o) => drop(report.send_failures.insert(id, o.message)),
                Err(e) => drop(report.send_failures.insert(id, e.to_string())),
            }
        }
        Ok(())
    }

    /// Download the first capped part of `report.need` in serial 100-id
    /// chunks; only events both requested and matching the caller's sync
    /// filter are gossip-ingested, stored, and reported — `Rejected`
    /// outcomes don't count as received.
    async fn download(
        &self,
        relay: &crate::relay::Relay,
        report: &mut SyncReport,
        sync_filter: &Filter,
        cap: usize,
    ) -> Result<()> {
        let end = report.need.len().min(cap);
        for chunk in report.need.get(..end).unwrap_or(&[]).chunks(100) {
            let out = relay
                .fetch(
                    vec![
                        // `chunks` never yields an empty slice.
                        Filter::new()
                            .ids(chunk.iter().copied())
                            .map_err(|_| Error::InvalidFilters)?,
                    ],
                    self.request_timeout(),
                )
                .await
                .map_err(Error::Relay)?;
            let requested: BTreeSet<EventId> = chunk.iter().copied().collect();
            let events: Vec<Event> = out
                .events
                .into_iter()
                .filter(|event| retain_download(event, sync_filter, &requested))
                .collect();
            self.ingest_gossip(&events);
            if !self.persist_on() {
                report.received.extend(events.iter().map(Event::id));
                continue;
            }
            let store = Arc::clone(self.store());
            // The batch moves into the blocking task and comes back with
            // its outcomes — no copy of the events.
            let (events, outcomes) = tokio::task::spawn_blocking(move || {
                store.put_many(&events).map(|outcomes| (events, outcomes))
            })
            .await
            .map_err(|_| Error::Closed)?
            .map_err(Error::Store)?;
            for (event, outcome) in events.iter().zip(outcomes) {
                record_download_outcome(&mut report.received, &mut report.expired, event, outcome);
            }
        }
        Ok(())
    }
}

#[cfg(all(test, feature = "test-util"))]
#[allow(
    clippy::panic,
    clippy::tests_outside_test_module,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit-test fixtures panic loudly"
)]
mod tests {
    use std::collections::BTreeSet;

    use nk_core::{EventBuilder, Keys, Kind, SecretKey, SysRng, Timestamp, rand_core::UnwrapErr};
    use nk_store::EventStore;

    use super::*;
    use crate::client::ClientOptions;
    use crate::testing::MockRelay;

    fn keyed_event(seed: u8, content: &str, kind: u16) -> Event {
        let keys = Keys::new(SecretKey::from_bytes([seed; 32]).expect("key"));
        keys.sign_event(
            EventBuilder::new(Kind::new(kind), content)
                .build_at(keys.public_key(), Timestamp::from_secs(1_700_000_000)),
            &mut UnwrapErr(SysRng),
        )
        .expect("sign")
    }

    #[test]
    fn downloaded_events_must_match_filter_and_requested_chunk() {
        let wanted = keyed_event(1, "wanted", 1);
        let wrong_kind = keyed_event(2, "wrong", 2);
        let unrequested = keyed_event(3, "extra", 1);
        let filter = Filter::new().kinds([Kind::new(1)]).expect("filter");
        let requested: BTreeSet<_> = [wanted.id(), wrong_kind.id()].into_iter().collect();
        assert!(retain_download(&wanted, &filter, &requested));
        assert!(!retain_download(&wrong_kind, &filter, &requested));
        assert!(!retain_download(&unrequested, &filter, &requested));
    }

    #[tokio::test]
    async fn download_cap_defers_the_rest_of_need() {
        let mock = MockRelay::start().await.expect("mock");
        let events: Vec<_> = (1..=3)
            .map(|n| keyed_event(n, &format!("event {n}"), 1))
            .collect();
        for event in &events {
            mock.store().put(event).expect("seed");
        }
        let client = Client::new(ClientOptions {
            persist: false,
            ..ClientOptions::default()
        });
        let filter = Filter::new().kinds([Kind::new(1)]).expect("filter");
        let report = client
            .sync_with_cap(&mock.url(), filter, SyncOptions::default(), 2)
            .await
            .expect("sync");
        assert_eq!(report.need.len(), 3);
        assert_eq!(report.received.len(), 2);
        assert_eq!(report.deferred, 1);
    }
}
