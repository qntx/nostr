//! `Relay` tuning. Public fields — the struct is a plain options bag like
//! `std`'s `OpenOptions`: every knob is inspectable, and
//! `RelayOptions::default()` is the sensible profile.

use std::sync::Arc;
use std::time::Duration;

/// Default distinct-event cap for one fetch. Relays commonly cap one
/// `REQ` at 500–5 000 events, so 10 000 leaves headroom while bounding
/// one fetch's memory to 10 000 × `max_message_size`.
pub const DEFAULT_MAX_FETCH_EVENTS: usize = 10_000;

/// Relay driver configuration. `#[non_exhaustive]` — construct via
/// `Default::default()` and mutate the fields:
///
/// ```
/// let mut opts = nk::relay::RelayOptions::default();
/// opts.reconnect = false;
/// ```
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct RelayOptions {
    /// Deadline for the WebSocket handshake.
    pub connect_timeout: Duration,
    /// Deadline for one-shot replies: a publish's `OK`, a `COUNT`, a
    /// `NEG` sync.
    pub request_timeout: Duration,
    /// Idle time before a WebSocket ping; any inbound frame restarts it.
    pub ping_interval: Duration,
    /// Maximum time to wait for a pong before reconnecting.
    pub pong_deadline: Duration,
    /// Reconnect with exponential backoff (jittered) after a drop.
    pub reconnect: bool,
    /// Initial reconnect delay.
    pub reconnect_min: Duration,
    /// Reconnect delay cap.
    pub reconnect_max: Duration,
    /// Maximum inbound message size.
    pub max_message_size: usize,
    /// Per-subscription channel capacity — a fuller consumer is lagged.
    pub subscription_capacity: usize,
    /// Distinct-event cap for one fetch. Reaching it fails the fetch
    /// with `Error::TooManyEvents` and discards the collected events.
    pub max_fetch_events: usize,
    /// NIP-42 signer: `auth-required:` replies are answered with a kind
    /// 22242 `AUTH` event and the request retried once. Each answer is
    /// bounded by `request_timeout`, and one connection may request at
    /// most eight signatures before its waiters fall back.
    pub signer: Option<Arc<dyn nk_core::NostrSigner>>,
}

impl Default for RelayOptions {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(10),
            ping_interval: Duration::from_secs(30),
            pong_deadline: Duration::from_secs(10),
            reconnect: true,
            reconnect_min: Duration::from_secs(1),
            reconnect_max: Duration::from_secs(60),
            max_message_size: 1024 * 1024,
            subscription_capacity: 1024,
            max_fetch_events: DEFAULT_MAX_FETCH_EVENTS,
            signer: None,
        }
    }
}
