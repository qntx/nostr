//! Hidden entry points cargo-fuzz uses to reach the crate-private sans-IO
//! relay state machines. This module exists only under `--cfg fuzzing`; it is
//! not part of the public API and its shape may change with the harnesses.

use nk_core::{Event, EventId, Filter, RelayMessage, SubscriptionId, Timestamp};

use crate::gossip::{Admission, admit_str};
use crate::relay::neg::NegSession;
use crate::relay::session::Session;

/// A snapshot of the session tables relevant to fuzz invariants.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SessionCounts {
    /// Every entry in the request table.
    pub requests: usize,
    /// Fetch, count, and reconcile entries — everything except live subscriptions.
    pub one_shots: usize,
    /// Unresolved publishes.
    pub publishes: usize,
}

/// A `Session` preloaded with one live subscription, one fetch, one count,
/// and one negentropy reconcile. Outputs are drained by every method.
#[derive(Debug)]
pub struct RelaySessionHarness {
    session: Session,
    auth_event: Event,
}

impl RelaySessionHarness {
    /// Feeds one raw relay frame when it parses; malformed frames are ignored.
    pub fn frame(&mut self, frame: &str) {
        if let Ok(message) = RelayMessage::from_json(frame) {
            self.session.handle(message.into_owned());
        }
        self.drain();
    }

    /// Completes the current signer request generation with the fixed event.
    pub fn signed(&mut self, generation: u64, challenge: &str) {
        self.session
            .signed(generation, challenge, self.auth_event.clone());
        self.drain();
    }

    /// Fails the current signer request generation.
    pub fn sign_failed(&mut self, generation: u64) {
        self.session.sign_failed(generation);
        self.drain();
    }

    /// Expires the pending AUTH waiters for a signer generation.
    pub fn auth_expired(&mut self, generation: u64) {
        self.session.auth_expired(generation);
        self.drain();
    }

    /// Applies the disconnect transition and returns the post-transition counts.
    pub fn disconnected(&mut self) -> SessionCounts {
        drop(self.session.disconnected());
        self.drain();
        self.counts()
    }

    /// The current table sizes.
    #[must_use]
    pub fn counts(&self) -> SessionCounts {
        let (requests, one_shots, publishes) = self.session.fuzz_counts();
        SessionCounts {
            requests,
            one_shots,
            publishes,
        }
    }

    fn drain(&mut self) {
        while self.session.poll_out().is_some() {}
    }
}

/// Builds the preloaded session harness. The fixed event is only a carrier for
/// the `signed` transition; the session does not require it to be a valid
/// NIP-42 event.
#[must_use]
pub fn relay_session() -> Option<RelaySessionHarness> {
    let auth_event = Event::from_json(
        r#"{"id":"791e76a4715f1514309947f51c1d20a6f80698833ecc97b7b3a9c56cc3063113","pubkey":"f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9","created_at":1700000000,"kind":22242,"tags":[],"content":"","sig":"35931bdb21989c9049272418de0df733b0ebede3bcb45c54161511d8633cab516d6b25cd808ddb8cbba7600940678e3ba3fe655a830abbe631e640e9fc460ff1"}"#,
    )
    .ok()?;
    let mut session = Session::new(true, 10_000);
    session.open_sub(&SubscriptionId::from_u64(1), vec![Filter::new()]);
    session.open_fetch(&SubscriptionId::from_u64(2), vec![Filter::new()]);
    session.open_count(&SubscriptionId::from_u64(3), vec![Filter::new()]);
    session
        .open_neg(
            SubscriptionId::from_u64(4),
            Filter::new(),
            vec![(Timestamp::from_secs(1), EventId::from_bytes([1; 32]))],
        )
        .ok()?;
    let mut harness = RelaySessionHarness {
        session,
        auth_event,
    };
    harness.drain();
    Some(harness)
}

/// Drives one crate-private negentropy session with relay frames.
///
/// `items` are `(unix timestamp, event id bytes)`; `frames` are raw relay JSON
/// frames. `NEG-MSG` payloads feed the negentropy machine, `NEG-ERR` ends it,
/// and every other frame is ignored. Codec errors end processing, matching the
/// terminal treatment in `Session`.
pub fn neg_round(items: &[(u64, [u8; 32])], frames: &[&str]) {
    let items: Vec<(Timestamp, EventId)> = items
        .iter()
        .map(|(timestamp, id)| (Timestamp::from_secs(*timestamp), EventId::from_bytes(*id)))
        .collect();
    let Ok((mut session, _initial)) = NegSession::start(&items) else {
        return;
    };
    for frame in frames {
        match RelayMessage::from_json(frame) {
            Ok(RelayMessage::NegMsg { message, .. }) => {
                if session.on_msg(&message).is_err() {
                    return;
                }
            }
            Ok(RelayMessage::NegErr { .. }) => return,
            _ => {}
        }
    }
}

/// Exercises untrusted relay-url admission under all four policy combinations.
/// Returns a bitmask of accepted policies so the result is not optimized away.
#[must_use]
pub fn gossip_admission(raw: &str) -> u8 {
    let mut bits = 0;
    for index in 0..4 {
        let policy = Admission {
            allow_insecure: index & 1 != 0,
            allow_private_hosts: index & 2 != 0,
        };
        if admit_str(raw, policy).is_some() {
            bits |= 1 << index;
        }
    }
    bits
}
