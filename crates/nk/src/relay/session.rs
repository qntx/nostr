//! The sans-IO state machine behind [`Relay`](crate::relay::Relay): one
//! request table, pending publishes, and NIP-42 state. No I/O, clock, or
//! channels — the driver owns those; this owns the protocol decisions.
//! Protocol-driven writes and waiter resolutions are queued as [`Out`]s
//! and drained through [`Session::poll_out`].

use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};

use nk_core::limits::MAX_PEER_MESSAGE_CHARS;
use nk_core::{ClientMessage, CountResult, Event, EventId, Filter, RelayMessage, SubscriptionId};

use super::neg::{NegSession, Reconciliation, Round};
use super::{Error, Result};

/// What the session wants the driver to do.
#[derive(Debug)]
pub(crate) enum Out {
    /// Write this client message.
    Send(ClientMessage<'static>),
    /// Sign a kind-22242 `AUTH` event for this challenge (off-loop work).
    Sign {
        /// The latest relay challenge.
        challenge: String,
        /// The exchange generation this signature belongs to.
        generation: u64,
    },
    /// Deliver `event` to request `id` (a subscription or fetch).
    Event {
        /// The receiving request.
        id: SubscriptionId,
        /// The verified, matching event.
        event: Event,
    },
    /// `EOSE` for `id` — first one only for subscriptions, terminal for
    /// fetches (a `Send(CLOSE)` precedes it in the queue).
    Eose(SubscriptionId),
    /// A fetch reached its filters' intrinsic limit bound (a
    /// `Send(CLOSE)` precedes it in the queue).
    FetchDone(SubscriptionId),
    /// `id` ended; `reason` is the relay's `CLOSED`/`NEG-ERR` message.
    Closed {
        /// The ended request.
        id: SubscriptionId,
        /// The relay's machine-readable reason.
        reason: String,
    },
    /// A NIP-45 `COUNT` reply.
    Counted {
        /// The count's id.
        id: SubscriptionId,
        /// The relay's result.
        result: CountResult,
    },
    /// A finished NIP-77 sync.
    Reconciled {
        /// The NEG id.
        id: SubscriptionId,
        /// The final have/need sets.
        result: Reconciliation,
    },
    /// A request failed locally (negentropy build/codec error).
    Failed {
        /// The failed request.
        id: SubscriptionId,
        /// The error to surface.
        error: Error,
    },
    /// `EVENT` was accepted (`true`) or refused (`false`) with `message`.
    Published {
        /// The published event id.
        id: EventId,
        /// The relay's `saved` flag.
        accepted: bool,
        /// The machine-readable relay message.
        message: String,
    },
    /// An inbound `EVENT` failed acceptance on a live request.
    Rejected {
        /// The request the event targeted.
        id: SubscriptionId,
        /// Why it was dropped.
        reason: RejectReason,
    },
    /// The per-connection signature budget was spent without authenticating.
    AuthBudgetSpent,
    /// A `NOTICE` for tracing.
    Notice(String),
}

/// Why an inbound `EVENT` was dropped (NIP-01 acceptance).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RejectReason {
    /// `Event::verify` failed — bad id or signature.
    InvalidSignature,
    /// The event matched none of the request's filters.
    FilterMismatch,
}

/// Keeps at most the first [`MAX_PEER_MESSAGE_CHARS`] Unicode scalar values
/// of peer-supplied protocol text. `char_indices` yields scalar boundaries,
/// so truncation cannot split a character.
fn peer_message(mut message: String) -> String {
    if let Some((end, _)) = message.char_indices().nth(MAX_PEER_MESSAGE_CHARS) {
        message.truncate(end);
    }
    message
}

/// NIP-01 event acceptance: verified and matching at least one filter.
fn accept(event: &Event, filters: &[Filter]) -> Result<(), RejectReason> {
    if event.verify().is_err() {
        return Err(RejectReason::InvalidSignature);
    }
    if !filters.iter().any(|f| f.matches(event)) {
        return Err(RejectReason::FilterMismatch);
    }
    Ok(())
}

/// A request's position in the NIP-42 flow.
#[derive(Clone, Debug, Default)]
enum AuthMark {
    /// Never refused — the normal state.
    #[default]
    Fresh,
    /// Refused with `auth-required:`; the value is the original reason,
    /// surfaced when AUTH fails or can't run.
    Waiting(String),
    /// The good AUTH already resent this request once; a second refusal
    /// is terminal.
    Retried,
}

/// The kind of an open request, keyed by subscription id.
#[derive(Debug)]
enum Kind {
    /// A `REQ` stream — the only kind replayed after reconnect.
    Sub {
        /// The `REQ`'s filters — inbound events must match at least one.
        filters: Vec<Filter>,
        /// `EOSE` has been delivered once.
        eose: bool,
    },
    /// A bounded `REQ` closed by its `EOSE`.
    Fetch {
        /// The `REQ`'s filters.
        filters: Vec<Filter>,
        /// Verified matching ids already delivered.
        seen: HashSet<EventId>,
        /// Sum of the filters' intrinsic bounds; `None` when unbounded.
        bound: Option<usize>,
    },
    /// A `COUNT`.
    Count {
        /// The `COUNT`'s filters (kept for the AUTH retry).
        filters: Vec<Filter>,
    },
    /// A NIP-77 sync — the negentropy state machine lives here so the
    /// table stays protocol-routing only.
    Neg(Box<NegState>),
}

/// The `NEG` variant's payload.
#[derive(Debug)]
struct NegState {
    /// The `NEG-OPEN` filter (kept for the AUTH retry).
    filter: Filter,
    /// The caller's item set — rebuilds `neg` on a retry.
    items: Vec<(nk_core::Timestamp, EventId)>,
    /// The live sync.
    neg: NegSession,
}

impl NegState {
    /// Rebuilds the sync from `items` for an AUTH retry; returns the
    /// `NEG-OPEN` wire message.
    fn restart(&mut self, id: &SubscriptionId) -> Result<ClientMessage<'static>> {
        let (neg, message) = NegSession::start(&self.items)?;
        self.neg = neg;
        Ok(neg_open(id, &self.filter, message))
    }
}

/// The `NEG-OPEN` wire message for `id`.
fn neg_open(id: &SubscriptionId, filter: &Filter, message: String) -> ClientMessage<'static> {
    ClientMessage::NegOpen {
        subscription_id: Cow::Owned(id.clone()),
        filter: Cow::Owned(filter.clone()),
        message: Cow::Owned(message),
    }
}

/// One open request.
#[derive(Debug)]
struct Request {
    kind: Kind,
    auth: AuthMark,
}

/// A pending publish — concurrent publishes of the same id join it.
#[derive(Debug)]
struct Publish {
    /// The payload — resent after a good AUTH.
    event: Event,
    /// Its NIP-42 position.
    auth: AuthMark,
}

/// One AUTH exchange's phase.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum AuthPhase {
    /// No signature or AUTH `OK` is outstanding.
    #[default]
    Idle,
    /// A kind-22242 signature is being produced off-loop.
    Signing,
    /// This AUTH event was sent and awaits its `OK`.
    AwaitingOk(EventId),
}

/// NIP-42 state. `generation` is monotonic across connections so a late
/// signer result or deadline can never act on a new connection; the rest
/// is per-connection state reset by [`Session::disconnected`].
#[derive(Debug, Default)]
struct Auth {
    /// The latest challenge — challenges arriving while one signature is
    /// in flight coalesce here.
    challenge: Option<String>,
    /// The exchange phase.
    phase: AuthPhase,
    /// Monotonic exchange generation, never reset.
    generation: u64,
    /// Sign requests issued on this connection.
    signatures: u8,
    /// The budget warning has been emitted; the budget is spent.
    budget_warned: bool,
}

/// Signatures one connection may request before its waiters fall back.
///
/// This matches the TS SDK. A relay rotating challenges after every
/// signature would otherwise drive one signer call — for a remote signer,
/// one bunker RPC — per challenge for as long as a request waits.
pub(crate) const AUTH_SIGNATURE_BUDGET: u8 = 8;

/// What [`Session::disconnected`] reports — every one-shot in flight.
#[derive(Debug, Default)]
pub(crate) struct Lost {
    /// Publish ids to fail with `Disconnected`.
    pub(crate) publishes: Vec<EventId>,
    /// Non-subscription request ids to fail with `Disconnected`.
    pub(crate) requests: Vec<SubscriptionId>,
}

/// The relay session: requests, pending publishes, acceptance rules, AUTH.
#[derive(Debug)]
pub(crate) struct Session {
    requests: HashMap<SubscriptionId, Request>,
    publishes: HashMap<EventId, Publish>,
    auth: Auth,
    /// `options.signer.is_some()` — without a signer, `auth-required:`
    /// refusals are terminal.
    can_auth: bool,
    /// `RelayOptions::max_fetch_events` copied at construction.
    max_fetch_events: usize,
    /// Driver-bound outputs, in order — drained by `poll_out`.
    outs: VecDeque<Out>,
}

impl Session {
    /// A fresh session; `can_auth` mirrors `options.signer.is_some()`.
    pub(crate) fn new(can_auth: bool, max_fetch_events: usize) -> Self {
        Self {
            requests: HashMap::new(),
            publishes: HashMap::new(),
            auth: Auth::default(),
            can_auth,
            max_fetch_events,
            outs: VecDeque::new(),
        }
    }

    /// The next driver-bound output, in order.
    pub(crate) fn poll_out(&mut self) -> Option<Out> {
        self.outs.pop_front()
    }

    /// The wire message that (re)opens `id` — `REQ` for Sub/Fetch,
    /// `COUNT` for Count, `None` for NEG (it opens through `open_neg`).
    fn wire_msg(id: &SubscriptionId, kind: &Kind) -> Option<ClientMessage<'static>> {
        match kind {
            Kind::Sub { filters, .. } | Kind::Fetch { filters, .. } => Some(ClientMessage::Req {
                subscription_id: Cow::Owned(id.clone()),
                filters: Cow::Owned(filters.clone()),
            }),
            Kind::Count { filters } => Some(ClientMessage::Count {
                subscription_id: Cow::Owned(id.clone()),
                filters: Cow::Owned(filters.clone()),
            }),
            Kind::Neg(_) => None,
        }
    }

    /// Registers `kind` under `id` and queues its open message.
    fn open(&mut self, id: &SubscriptionId, kind: Kind) {
        if let Some(msg) = Self::wire_msg(id, &kind) {
            self.outs.push_back(Out::Send(msg));
        }
        self.requests.insert(
            id.clone(),
            Request {
                kind,
                auth: AuthMark::Fresh,
            },
        );
    }

    /// Registers a `REQ` subscription and queues the `REQ`.
    pub(crate) fn open_sub(&mut self, id: &SubscriptionId, filters: Vec<Filter>) {
        self.open(
            id,
            Kind::Sub {
                filters,
                eose: false,
            },
        );
    }

    /// Registers a bounded `REQ` and queues it.
    pub(crate) fn open_fetch(&mut self, id: &SubscriptionId, filters: Vec<Filter>) {
        let mut bound = Some(0usize);
        for filter in &filters {
            bound = bound.and_then(|sum| filter.limit_bound().and_then(|n| sum.checked_add(n)));
        }
        if bound == Some(0) {
            self.outs.push_back(Out::FetchDone(id.clone()));
            return;
        }
        self.open(
            id,
            Kind::Fetch {
                filters,
                seen: HashSet::new(),
                bound,
            },
        );
    }

    /// Registers a NIP-45 `COUNT` and queues it.
    pub(crate) fn open_count(&mut self, id: &SubscriptionId, filters: Vec<Filter>) {
        self.open(id, Kind::Count { filters });
    }

    /// Registers a NIP-77 sync and queues the `NEG-OPEN`.
    ///
    /// # Errors
    ///
    /// [`Error::Negentropy`] when the item set cannot be sealed — nothing
    /// is registered or queued.
    pub(crate) fn open_neg(
        &mut self,
        id: SubscriptionId,
        filter: Filter,
        items: Vec<(nk_core::Timestamp, EventId)>,
    ) -> Result<()> {
        let (neg, message) = NegSession::start(&items)?;
        let msg = neg_open(&id, &filter, message);
        self.requests.insert(
            id,
            Request {
                kind: Kind::Neg(Box::new(NegState { filter, items, neg })),
                auth: AuthMark::Fresh,
            },
        );
        self.outs.push_back(Out::Send(msg));
        Ok(())
    }

    /// Registers `event` for its `OK` and queues the `EVENT`; `false`
    /// joins the in-flight publish instead.
    pub(crate) fn publish(&mut self, event: Event) -> bool {
        if self.publishes.contains_key(&event.id()) {
            return false;
        }
        self.publishes.insert(
            event.id(),
            Publish {
                event: event.clone(),
                auth: AuthMark::Fresh,
            },
        );
        self.outs
            .push_back(Out::Send(ClientMessage::Event(Cow::Owned(event))));
        true
    }

    /// Removes request `id` and queues its local-close wire message —
    /// `CLOSE` for subs and fetches, `NEG-CLOSE` for syncs, nothing for
    /// counts and unknown ids.
    pub(crate) fn close(&mut self, id: &SubscriptionId) {
        let Some(req) = self.requests.remove(id) else {
            return;
        };
        match req.kind {
            Kind::Sub { .. } | Kind::Fetch { .. } => {
                self.outs
                    .push_back(Out::Send(ClientMessage::Close(Cow::Owned(id.clone()))));
            }
            Kind::Neg { .. } => {
                self.outs
                    .push_back(Out::Send(ClientMessage::NegClose(Cow::Owned(id.clone()))));
            }
            Kind::Count { .. } => {}
        }
    }

    /// Drops a pending publish without resolving it (deadline expiry).
    pub(crate) fn forget_publish(&mut self, id: &EventId) {
        self.publishes.remove(id);
    }

    /// `REQ`s for every live subscription — the reconnect replay set.
    pub(crate) fn replay(&self) -> Vec<ClientMessage<'static>> {
        self.requests
            .iter()
            .filter(|(_, req)| matches!(req.kind, Kind::Sub { .. }))
            .filter_map(|(id, req)| Self::wire_msg(id, &req.kind))
            .collect()
    }

    /// The socket dropped: every one-shot is lost, subscriptions survive
    /// with their auth marks reset, and the per-connection AUTH state
    /// clears — only the exchange generation carries forward.
    pub(crate) fn disconnected(&mut self) -> Lost {
        let mut lost = Lost {
            publishes: self.publishes.keys().copied().collect(),
            requests: Vec::new(),
        };
        self.publishes.clear();
        self.requests.retain(|id, req| {
            if matches!(req.kind, Kind::Sub { .. }) {
                req.auth = AuthMark::Fresh;
                true
            } else {
                lost.requests.push(id.clone());
                false
            }
        });
        self.auth.challenge = None;
        self.auth.phase = AuthPhase::Idle;
        self.auth.signatures = 0;
        self.auth.budget_warned = false;
        lost
    }

    /// Spends the signature budget: waiters fall back and the driver is
    /// notified once for this connection.
    fn spend_auth_budget(&mut self) {
        if self.auth.budget_warned {
            return;
        }
        self.auth.budget_warned = true;
        self.auth.phase = AuthPhase::Idle;
        self.fallbacks();
        self.outs.push_back(Out::AuthBudgetSpent);
    }

    /// Issues one off-loop signature request for the latest challenge.
    /// Every issue is a new generation, even when the challenge is the
    /// same, so late results can never be confused with it.
    fn issue_sign(&mut self) {
        let Some(challenge) = self.auth.challenge.clone() else {
            return;
        };
        if self.auth.signatures == AUTH_SIGNATURE_BUDGET {
            self.spend_auth_budget();
            return;
        }
        self.auth.generation = self.auth.generation.wrapping_add(1);
        self.auth.signatures = self.auth.signatures.saturating_add(1);
        self.auth.phase = AuthPhase::Signing;
        self.outs.push_back(Out::Sign {
            challenge,
            generation: self.auth.generation,
        });
    }

    /// Queues a signature when none is already in flight or awaiting its
    /// `OK`; challenges arriving meanwhile merely replace `challenge`.
    fn want_sign(&mut self) {
        if self.auth.phase != AuthPhase::Idle {
            return;
        }
        self.issue_sign();
    }

    /// An `auth-required:` refusal may retry once when a signer is
    /// present, a challenge is known, the budget is unspent, and the
    /// entry is still `Fresh`.
    const fn may_retry(&self, mark: &AuthMark) -> bool {
        self.can_auth
            && self.auth.challenge.is_some()
            && !self.auth.budget_warned
            && matches!(mark, AuthMark::Fresh)
    }

    /// A terminal refusal (`CLOSED`, `NEG-ERR`) on `id`. `kind_ok`
    /// restricts which request kinds the message applies to — a mismatch
    /// is ignored. `auth-required:` takes the NIP-42 path; anything else
    /// removes the entry and queues `Out::Closed`.
    fn refused_or_closed(
        &mut self,
        id: SubscriptionId,
        reason: String,
        kind_ok: impl Fn(&Kind) -> bool,
    ) {
        let Some(req) = self.requests.get(&id) else {
            return;
        };
        if !kind_ok(&req.kind) {
            return;
        }
        if reason.starts_with("auth-required:") && self.may_retry(&req.auth) {
            if let Some(entry) = self.requests.get_mut(&id) {
                entry.auth = AuthMark::Waiting(reason);
            }
            self.want_sign();
            return;
        }
        self.requests.remove(&id);
        self.outs.push_back(Out::Closed { id, reason });
    }

    /// Every `Waiting` entry on both tables — `(request ids, publish ids)`.
    fn waiting(&self) -> (Vec<SubscriptionId>, Vec<EventId>) {
        let requests = self
            .requests
            .iter()
            .filter(|(_, r)| matches!(r.auth, AuthMark::Waiting(_)))
            .map(|(id, _)| id.clone())
            .collect();
        let publishes = self
            .publishes
            .iter()
            .filter(|(_, p)| matches!(p.auth, AuthMark::Waiting(_)))
            .map(|(id, _)| *id)
            .collect();
        (requests, publishes)
    }

    /// An `OK` on the in-flight AUTH event: retry every `Waiting` entry
    /// (once) or surface its stored reason when refused.
    fn on_auth_ok(&mut self, accepted: bool) {
        self.auth.phase = AuthPhase::Idle;
        if accepted {
            let (requests, publishes) = self.waiting();
            for id in requests {
                self.retry_request(&id);
            }
            for id in publishes {
                self.retry_publish(&id);
            }
        } else {
            self.fallbacks();
        }
    }

    /// Resends one `Waiting` publish; `Retried` marks it terminal next.
    fn retry_publish(&mut self, id: &EventId) {
        let Some(p) = self.publishes.get_mut(id) else {
            return;
        };
        p.auth = AuthMark::Retried;
        let event = p.event.clone();
        self.outs
            .push_back(Out::Send(ClientMessage::Event(Cow::Owned(event))));
    }

    /// Resends one `Waiting` request; `Retried` marks it so a second
    /// `auth-required:` is terminal.
    fn retry_request(&mut self, id: &SubscriptionId) {
        /// What the retry produced — applied once the request borrow ends.
        enum Retry {
            /// Queue the (re)open message.
            Send(ClientMessage<'static>),
            /// The NEG session failed to rebuild — terminal.
            Fail(Error),
        }
        let retry = match self.requests.get_mut(id) {
            Some(req) => {
                req.auth = AuthMark::Retried;
                match &mut req.kind {
                    Kind::Sub { .. } | Kind::Fetch { .. } | Kind::Count { .. } => {
                        Self::wire_msg(id, &req.kind).map(Retry::Send)
                    }
                    Kind::Neg(state) => match state.restart(id) {
                        Ok(msg) => Some(Retry::Send(msg)),
                        Err(error) => Some(Retry::Fail(error)),
                    },
                }
            }
            None => None,
        };
        match retry {
            Some(Retry::Send(msg)) => self.outs.push_back(Out::Send(msg)),
            Some(Retry::Fail(error)) => {
                self.requests.remove(id);
                self.outs.push_back(Out::Failed {
                    id: id.clone(),
                    error,
                });
            }
            None => {}
        }
    }

    /// Every `Waiting` entry's normal terminal output — the stored reason.
    fn fallbacks(&mut self) {
        let (requests, publishes) = self.waiting();
        for id in requests {
            if let Some(req) = self.requests.remove(&id)
                && let AuthMark::Waiting(reason) = req.auth
            {
                self.outs.push_back(Out::Closed { id, reason });
            }
        }
        for id in publishes {
            if let Some(p) = self.publishes.remove(&id)
                && let AuthMark::Waiting(reason) = p.auth
            {
                self.outs.push_back(Out::Published {
                    id,
                    accepted: false,
                    message: reason,
                });
            }
        }
    }

    /// `true` when `generation` is the current exchange still awaiting a
    /// signer result.
    fn signing_now(&self, generation: u64) -> bool {
        self.auth.generation == generation && self.auth.phase == AuthPhase::Signing
    }

    /// The off-loop signer produced `event` for `challenge`.
    ///
    /// Results for another generation or outside `Signing` are late and
    /// do nothing. A stale challenge re-signs the latest challenge;
    /// with nothing `Waiting`, the event is dropped unused.
    pub(crate) fn signed(&mut self, generation: u64, challenge: &str, event: Event) {
        if !self.signing_now(generation) {
            return;
        }
        let (requests, publishes) = self.waiting();
        if requests.is_empty() && publishes.is_empty() {
            self.auth.phase = AuthPhase::Idle;
            return;
        }
        if self.auth.challenge.as_deref() != Some(challenge) {
            // The signed event answers a superseded challenge — sign the
            // current one as a fresh generation, or fail the waiters.
            if self.auth.challenge.is_some() {
                self.issue_sign();
            } else {
                self.auth.phase = AuthPhase::Idle;
                self.fallbacks();
            }
            return;
        }
        self.auth.phase = AuthPhase::AwaitingOk(event.id());
        self.outs
            .push_back(Out::Send(ClientMessage::Auth(Cow::Owned(event))));
    }

    /// Signing failed or was impossible — every `Waiting` entry falls
    /// back to its stored reason. Late failures do nothing.
    pub(crate) fn sign_failed(&mut self, generation: u64) {
        if !self.signing_now(generation) {
            return;
        }
        self.auth.phase = AuthPhase::Idle;
        self.fallbacks();
    }

    /// The current generation's signing/OK wait expired — every `Waiting`
    /// entry falls back with its original `auth-required:` reason. An
    /// already-idle or superseded generation does nothing.
    pub(crate) fn auth_expired(&mut self, generation: u64) {
        if self.auth.generation != generation || self.auth.phase == AuthPhase::Idle {
            return;
        }
        self.auth.phase = AuthPhase::Idle;
        self.fallbacks();
    }

    /// An inbound `EVENT` for a subscription or fetch.
    fn on_event(&mut self, id: SubscriptionId, event: Cow<'_, Event>) {
        let Some(req) = self.requests.get_mut(&id) else {
            return;
        };
        match &mut req.kind {
            Kind::Sub { filters, .. } => {
                if let Err(reason) = accept(&event, filters) {
                    self.outs.push_back(Out::Rejected { id, reason });
                    return;
                }
                self.outs.push_back(Out::Event {
                    id,
                    event: event.into_owned(),
                });
            }
            Kind::Fetch {
                filters,
                seen,
                bound,
                ..
            } => {
                if seen.contains(&event.id()) {
                    return;
                }
                if let Err(reason) = accept(&event, filters) {
                    self.outs.push_back(Out::Rejected { id, reason });
                    return;
                }
                if seen.len() >= self.max_fetch_events {
                    self.requests.remove(&id);
                    self.outs
                        .push_back(Out::Send(ClientMessage::Close(Cow::Owned(id.clone()))));
                    self.outs.push_back(Out::Failed {
                        id,
                        error: Error::TooManyEvents,
                    });
                    return;
                }
                seen.insert(event.id());
                let done = *bound == Some(seen.len());
                self.outs.push_back(Out::Event {
                    id: id.clone(),
                    event: event.into_owned(),
                });
                if done {
                    self.requests.remove(&id);
                    self.outs
                        .push_back(Out::Send(ClientMessage::Close(Cow::Owned(id.clone()))));
                    self.outs.push_back(Out::FetchDone(id));
                }
            }
            _ => {}
        }
    }

    /// One `NEG-MSG` round on a `Kind::Neg` entry — other kinds ignore
    /// it; the entry is removed only on the terminal round.
    fn on_neg_msg(&mut self, id: SubscriptionId, message: &str) {
        let round = match self.requests.get_mut(&id) {
            Some(req) => match &mut req.kind {
                Kind::Neg(state) => Some(state.neg.on_msg(message)),
                _ => None,
            },
            None => None,
        };
        let Some(round) = round else {
            return;
        };
        match round {
            Ok(Round::Next(next)) => {
                self.outs.push_back(Out::Send(ClientMessage::NegMsg {
                    subscription_id: Cow::Owned(id),
                    message: Cow::Owned(next),
                }));
            }
            Ok(Round::Done(result)) => {
                // Sync finished — `NEG-CLOSE`, then resolve the waiter.
                self.requests.remove(&id);
                self.outs
                    .push_back(Out::Send(ClientMessage::NegClose(Cow::Owned(id.clone()))));
                self.outs.push_back(Out::Reconciled { id, result });
            }
            Err(error) => {
                // Codec error — terminal, entry comes out.
                self.requests.remove(&id);
                self.outs
                    .push_back(Out::Send(ClientMessage::NegClose(Cow::Owned(id.clone()))));
                self.outs.push_back(Out::Failed { id, error });
            }
        }
    }

    /// A `NEG-ERR` applies only to `Kind::Neg`.
    fn on_neg_err(&mut self, id: SubscriptionId, reason: String) {
        self.refused_or_closed(id, reason, |k| matches!(k, Kind::Neg(_)));
    }

    /// An `OK` for a pending publish or the in-flight AUTH.
    fn on_ok(&mut self, id: EventId, accepted: bool, message: String) {
        if self.auth.phase == AuthPhase::AwaitingOk(id) {
            self.on_auth_ok(accepted);
            return;
        }
        let Some(pending) = self.publishes.get(&id) else {
            return;
        };
        if !accepted && message.starts_with("auth-required:") && self.may_retry(&pending.auth) {
            let Some(p) = self.publishes.get_mut(&id) else {
                return;
            };
            p.auth = AuthMark::Waiting(message);
            self.want_sign();
            return;
        }
        // Terminal — accepted, refused, or a second auth-required.
        if let Some(done) = self.publishes.remove(&id) {
            let message = match done.auth {
                AuthMark::Waiting(reason) => reason,
                _ => message,
            };
            self.outs.push_back(Out::Published {
                id,
                accepted,
                message,
            });
        }
    }

    /// `EOSE` on a sub fires once; on a fetch it also queues `CLOSE`.
    fn on_eose(&mut self, id: SubscriptionId) {
        if matches!(
            self.requests.get(&id).map(|r| &r.kind),
            Some(Kind::Fetch { .. })
        ) {
            self.requests.remove(&id);
            self.outs
                .push_back(Out::Send(ClientMessage::Close(Cow::Owned(id.clone()))));
            self.outs.push_back(Out::Eose(id));
            return;
        }
        let Some(req) = self.requests.get_mut(&id) else {
            return;
        };
        if let Kind::Sub { eose, .. } = &mut req.kind
            && !*eose
        {
            *eose = true;
            self.outs.push_back(Out::Eose(id));
        }
    }

    /// The single entry point for inbound relay traffic; every output
    /// lands in the `poll_out` queue.
    pub(crate) fn handle(&mut self, message: RelayMessage<'_>) {
        match message {
            RelayMessage::Event {
                subscription_id,
                event,
            } => self.on_event(subscription_id.into_owned(), event),
            RelayMessage::Ok {
                event_id,
                accepted,
                message,
                ..
            } => self.on_ok(event_id, accepted, peer_message(message.into_owned())),
            RelayMessage::Eose {
                subscription_id, ..
            } => self.on_eose(subscription_id.into_owned()),
            RelayMessage::Closed {
                subscription_id,
                message,
                ..
            } => {
                self.refused_or_closed(
                    subscription_id.into_owned(),
                    peer_message(message.into_owned()),
                    |_| true,
                );
            }
            RelayMessage::Auth { challenge } => {
                if !self.auth.budget_warned {
                    self.auth.challenge = Some(challenge.into_owned());
                }
            }
            RelayMessage::Count {
                subscription_id,
                result,
            } => {
                let id = subscription_id.into_owned();
                // S1: a COUNT reply only resolves a `Kind::Count` entry —
                // a misbehaving relay cannot kill a live subscription.
                if matches!(
                    self.requests.get(&id).map(|r| &r.kind),
                    Some(Kind::Count { .. })
                ) {
                    self.requests.remove(&id);
                    self.outs.push_back(Out::Counted { id, result });
                }
            }
            RelayMessage::NegMsg {
                subscription_id,
                message,
            } => self.on_neg_msg(subscription_id.into_owned(), &message),
            RelayMessage::NegErr {
                subscription_id,
                message,
            } => self.on_neg_err(subscription_id.into_owned(), message.into_owned()),
            RelayMessage::Notice(message) => {
                self.outs
                    .push_back(Out::Notice(peer_message(message.into_owned())));
            }
            _ => {}
        }
    }

    #[cfg(fuzzing)]
    pub(crate) fn fuzz_counts(&self) -> (usize, usize, usize) {
        let one_shots = self
            .requests
            .values()
            .filter(|request| !matches!(request.kind, Kind::Sub { .. }))
            .count();
        (self.requests.len(), one_shots, self.publishes.len())
    }
}

#[cfg(test)]
#[allow(
    clippy::panic,
    clippy::tests_outside_test_module,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit-test fixtures panic loudly"
)]
mod tests {
    use super::*;
    use nk_core::{EventBuilder, Keys, Kind, SecretKey, Timestamp};

    fn keys() -> Keys {
        Keys::new(SecretKey::from_bytes([7; 32]).unwrap())
    }

    fn event(content: &str, kind: u16) -> Event {
        keys()
            .sign_event(
                EventBuilder::new(Kind::new(kind), content)
                    .build_at(keys().public_key(), Timestamp::from_secs(1_700_000_000)),
                &mut nk_core::rand_core::UnwrapErr(nk_core::SysRng),
            )
            .unwrap()
    }

    fn auth_event(challenge: &str) -> Event {
        keys()
            .sign_event(
                EventBuilder::auth(
                    &nk_core::RelayUrl::parse("wss://relay.test").unwrap(),
                    challenge,
                )
                .build_at(keys().public_key(), Timestamp::from_secs(1_700_000_000)),
                &mut nk_core::rand_core::UnwrapErr(nk_core::SysRng),
            )
            .unwrap()
    }

    fn sub_id() -> SubscriptionId {
        SubscriptionId::generate().unwrap()
    }

    fn msg(json: &str) -> RelayMessage<'static> {
        RelayMessage::from_json(json).unwrap().into_owned()
    }

    /// Every output queued so far.
    fn drain(s: &mut Session) -> Vec<Out> {
        let mut outs = Vec::new();
        while let Some(out) = s.poll_out() {
            outs.push(out);
        }
        outs
    }

    /// A `REQ` sub whose open message is consumed at once.
    fn open(s: &mut Session, id: &SubscriptionId) {
        s.open_sub(id, vec![Filter::new()]);
        drop(drain(s));
    }

    fn long_peer_message() -> String {
        let mut message = "é".repeat(511);
        message.push('𝄞');
        message.push_str(&"x".repeat(10_000 - 512));
        message
    }

    fn assert_capped(message: &str) {
        assert_eq!(message.chars().count(), MAX_PEER_MESSAGE_CHARS);
        assert!(message.ends_with('𝄞'));
    }

    #[test]
    fn peer_messages_are_capped_at_the_session_boundary() {
        let mut s = Session::new(false, 10_000);
        let long = long_peer_message();
        assert_eq!(long.chars().count(), 10_000);

        let id = sub_id();
        open(&mut s, &id);
        let published = event("publish", 1);
        assert!(s.publish(published.clone()));
        drop(drain(&mut s));
        s.handle(RelayMessage::Notice(Cow::Owned(long.clone())));
        s.handle(RelayMessage::Ok {
            event_id: published.id(),
            accepted: false,
            message: Cow::Owned(long.clone()),
            params: None,
        });
        s.handle(RelayMessage::Closed {
            subscription_id: Cow::Owned(id),
            message: Cow::Owned(long),
            params: None,
        });

        let outs = drain(&mut s);
        assert!(
            outs.iter()
                .any(|out| matches!(out, Out::Notice(message) if {
                    assert_capped(message);
                    true
                }))
        );
        assert!(
            outs.iter()
                .any(|out| matches!(out, Out::Published { message, .. } if {
                    assert_capped(message);
                    true
                }))
        );
        assert!(
            outs.iter()
                .any(|out| matches!(out, Out::Closed { reason, .. } if {
                    assert_capped(reason);
                    true
                }))
        );
    }

    #[test]
    fn refused_display_hides_peer_text() {
        let secretish = long_peer_message();
        let error = Error::Refused {
            reason: secretish.clone(),
        };
        assert_eq!(error.to_string(), "the relay refused the request");
        assert!(!error.to_string().contains(&secretish));
    }

    #[test]
    fn eose_delivered_once() {
        let mut s = Session::new(false, 10_000);
        let id = sub_id();
        open(&mut s, &id);
        let eose = format!(r#"["EOSE","{}"]"#, id.as_str());
        s.handle(msg(&eose));
        assert!(matches!(drain(&mut s).as_slice(), [Out::Eose(_)]));
        s.handle(msg(&eose));
        assert!(drain(&mut s).is_empty());
    }

    #[test]
    fn fetch_eose_sends_close_and_removes() {
        let mut s = Session::new(false, 10_000);
        let id = sub_id();
        s.open_fetch(&id, vec![Filter::new()]);
        drop(drain(&mut s));
        s.handle(msg(&format!(r#"["EOSE","{}"]"#, id.as_str())));
        let out = drain(&mut s);
        assert!(matches!(
            out.as_slice(),
            [Out::Send(ClientMessage::Close(_)), Out::Eose(_)]
        ));
        // Gone — a second EOSE is unknown.
        s.handle(msg(&format!(r#"["EOSE","{}"]"#, id.as_str())));
        assert!(drain(&mut s).is_empty());
    }

    #[test]
    fn fetch_eose_with_hints_sends_close_and_removes() {
        let mut s = Session::new(false, 10_000);
        let id = sub_id();
        s.open_fetch(&id, vec![Filter::new()]);
        drop(drain(&mut s));
        // NIP-67 hints: the frame still ends the fetch.
        s.handle(msg(&format!(r#"["EOSE","{}",["finish"]]"#, id.as_str())));
        let out = drain(&mut s);
        assert!(matches!(
            out.as_slice(),
            [Out::Send(ClientMessage::Close(_)), Out::Eose(_)]
        ));
    }

    #[test]
    fn closed_with_params_closes_fetch_with_reason() {
        let mut s = Session::new(false, 10_000);
        let id = sub_id();
        s.open_fetch(&id, vec![Filter::new()]);
        drop(drain(&mut s));
        s.handle(msg(&format!(
            r#"["CLOSED","{}","rate-limited: slow down","1500"]"#,
            id.as_str()
        )));
        let out = drain(&mut s);
        assert!(matches!(
            out.as_slice(),
            [Out::Closed { reason, .. }] if reason == "rate-limited: slow down"
        ));
    }

    #[test]
    fn ok_with_params_resolves_publish() {
        let mut s = Session::new(false, 10_000);
        let ev = event("x", 1);
        assert!(s.publish(ev.clone()));
        drop(drain(&mut s));
        s.handle(msg(&format!(
            r#"["OK","{}",true,"saved","1000"]"#,
            ev.id().to_hex()
        )));
        let out = drain(&mut s);
        assert!(matches!(
            out.as_slice(),
            [Out::Published { accepted: true, .. }]
        ));
    }

    #[test]
    fn closed_removes_sub_and_forwards_reason() {
        let mut s = Session::new(false, 10_000);
        let id = sub_id();
        open(&mut s, &id);
        s.handle(msg(&format!(
            r#"["CLOSED","{}","auth-required: nope"]"#,
            id.as_str()
        )));
        let out = drain(&mut s);
        assert!(matches!(
            out.as_slice(),
            [Out::Closed { reason, .. }] if reason == "auth-required: nope"
        ));
        let ev = event("hi", 1);
        s.handle(msg(&format!(
            r#"["EVENT","{}",{}]"#,
            id.as_str(),
            ev.to_json()
        )));
        assert!(drain(&mut s).is_empty());
    }

    #[test]
    fn ok_routes_to_pending() {
        let mut s = Session::new(false, 10_000);
        let ev = event("x", 1);
        assert!(s.publish(ev.clone()));
        drop(drain(&mut s));
        s.handle(msg(&format!(r#"["OK","{}",true,""]"#, ev.id().to_hex())));
        let out = drain(&mut s);
        assert!(matches!(
            out.as_slice(),
            [Out::Published { accepted: true, .. }]
        ));
        s.handle(msg(&format!(r#"["OK","{}",true,""]"#, ev.id().to_hex())));
        assert!(drain(&mut s).is_empty());
    }

    #[test]
    fn joining_publish_reuses_pending_entry() {
        let mut s = Session::new(false, 10_000);
        let ev = event("x", 1);
        assert!(s.publish(ev.clone()));
        assert!(!s.publish(ev));
    }

    #[test]
    fn invalid_signature_dropped() {
        let mut s = Session::new(false, 10_000);
        let id = sub_id();
        open(&mut s, &id);
        let ev = event("x", 1);
        let bad = Event::new(
            ev.id(),
            ev.pubkey(),
            ev.created_at(),
            ev.kind(),
            ev.tags().clone(),
            "forged".to_owned(),
            ev.sig(),
        );
        s.handle(msg(&format!(
            r#"["EVENT","{}",{}]"#,
            id.as_str(),
            bad.to_json()
        )));
        let out = drain(&mut s);
        assert!(matches!(
            out.as_slice(),
            [Out::Rejected {
                reason: RejectReason::InvalidSignature,
                ..
            }]
        ));
    }

    #[test]
    fn non_matching_event_dropped() {
        let mut s = Session::new(false, 10_000);
        let id = sub_id();
        s.open_sub(
            &id,
            vec![Filter::new().kinds([Kind::new(7)]).expect("filter")],
        );
        drop(drain(&mut s));
        let ev = event("x", 1);
        s.handle(msg(&format!(
            r#"["EVENT","{}",{}]"#,
            id.as_str(),
            ev.to_json()
        )));
        let out = drain(&mut s);
        assert!(matches!(
            out.as_slice(),
            [Out::Rejected {
                reason: RejectReason::FilterMismatch,
                ..
            }]
        ));
    }

    #[test]
    fn unknown_subscription_event_ignored() {
        let mut s = Session::new(false, 10_000);
        let id = sub_id();
        let ev = event("x", 1);
        s.handle(msg(&format!(
            r#"["EVENT","{}",{}]"#,
            id.as_str(),
            ev.to_json()
        )));
        assert!(drain(&mut s).is_empty());
    }

    #[test]
    fn replay_lists_open_reqs_only() {
        let mut s = Session::new(false, 10_000);
        let a = sub_id();
        let b = sub_id();
        open(&mut s, &a);
        s.open_fetch(&b, vec![Filter::new()]);
        drop(drain(&mut s));
        let replay = s.replay();
        assert_eq!(replay.len(), 1);
        assert!(matches!(replay.first(), Some(ClientMessage::Req { .. })));
    }

    #[test]
    fn disconnected_drains_oneshots_keeps_subs() {
        let mut s = Session::new(true, 10_000);
        let sub = sub_id();
        open(&mut s, &sub);
        s.open_fetch(&sub_id(), vec![Filter::new()]);
        s.open_count(&sub_id(), vec![Filter::new()]);
        s.open_neg(sub_id(), Filter::new(), Vec::new()).unwrap();
        let ev = event("x", 1);
        assert!(s.publish(ev.clone()));
        drop(drain(&mut s));
        // Arm a challenge so we can check it clears.
        s.handle(msg(r#"["AUTH","chal-1"]"#));
        let lost = s.disconnected();
        assert_eq!(lost.publishes, vec![ev.id()]);
        let mut lost_ids = lost.requests;
        lost_ids.sort_by(|x, y| x.as_str().cmp(y.as_str()));
        assert_eq!(lost_ids.len(), 3);
        // Subs replay; AUTH state cleared — a later auth-required is terminal.
        assert_eq!(s.replay().len(), 1);
        let c = sub_id();
        open(&mut s, &c);
        s.handle(msg(&format!(
            r#"["CLOSED","{}","auth-required: stale"]"#,
            c.as_str()
        )));
        let out = drain(&mut s);
        assert!(matches!(out.as_slice(), [Out::Closed { .. }]));
    }

    #[test]
    fn disconnect_clears_inflight_auth() {
        let mut s = Session::new(true, 10_000);
        s.handle(msg(r#"["AUTH","chal-1"]"#));
        let a = sub_id();
        open(&mut s, &a);
        let refuse = |id: &SubscriptionId| {
            msg(&format!(
                r#"["CLOSED","{}","auth-required: x"]"#,
                id.as_str()
            ))
        };
        s.handle(refuse(&a));
        assert!(matches!(drain(&mut s).as_slice(), [Out::Sign { .. }]));
        // The AUTH goes out; the socket drops before its OK.
        s.signed(1, "chal-1", event("auth", 22242));
        let sent = drain(&mut s);
        assert!(matches!(sent.as_slice(), [Out::Send(_)]));
        drop(s.disconnected());
        // The new connection's challenge must be signable at once.
        s.handle(msg(r#"["AUTH","chal-2"]"#));
        s.handle(refuse(&a));
        let out = drain(&mut s);
        assert!(matches!(out.as_slice(), [Out::Sign { challenge: c, .. }] if c == "chal-2"));
    }

    #[test]
    fn auth_required_shares_one_sign() {
        let mut s = Session::new(true, 10_000);
        s.handle(msg(r#"["AUTH","chal"]"#));
        let a = sub_id();
        let b = sub_id();
        open(&mut s, &a);
        s.open_count(&b, vec![Filter::new()]);
        drop(drain(&mut s));
        s.handle(msg(&format!(
            r#"["CLOSED","{}","auth-required: x"]"#,
            a.as_str()
        )));
        let o1 = drain(&mut s);
        s.handle(msg(&format!(
            r#"["CLOSED","{}","auth-required: x"]"#,
            b.as_str()
        )));
        let o2 = drain(&mut s);
        assert!(matches!(o1.as_slice(), [Out::Sign { challenge: c, .. }] if c == "chal"));
        // Second refusal joins the in-flight sign — no second Sign.
        assert!(o2.is_empty());
    }

    #[test]
    fn signed_then_ok_retries_once() {
        let mut s = Session::new(true, 10_000);
        s.handle(msg(r#"["AUTH","chal"]"#));
        let a = sub_id();
        open(&mut s, &a);
        s.handle(msg(&format!(
            r#"["CLOSED","{}","auth-required: x"]"#,
            a.as_str()
        )));
        drop(drain(&mut s));
        let signed_ev = auth_event("chal");
        s.signed(1, "chal", signed_ev);
        let sent = drain(&mut s);
        assert!(matches!(
            sent.as_slice(),
            [Out::Send(ClientMessage::Auth(_))]
        ));
        // OK accepted → the REQ is resent once.
        s.handle(msg(&format!(
            r#"["OK","{}",true,""]"#,
            auth_event("chal").id().to_hex()
        )));
        let ok_out = drain(&mut s);
        assert!(
            matches!(ok_out.as_slice(), [Out::Send(ClientMessage::Req { .. })]),
            "{ok_out:?}"
        );
        // A second auth-required is terminal now.
        s.handle(msg(&format!(
            r#"["CLOSED","{}","auth-required: again"]"#,
            a.as_str()
        )));
        let out = drain(&mut s);
        assert!(matches!(out.as_slice(), [Out::Closed { .. }]));
    }

    #[test]
    fn signed_ok_refused_surfaces_original_reason() {
        let mut s = Session::new(true, 10_000);
        s.handle(msg(r#"["AUTH","chal"]"#));
        let a = sub_id();
        let b = sub_id();
        open(&mut s, &a);
        s.open_count(&b, vec![Filter::new()]);
        drop(drain(&mut s));
        s.handle(msg(&format!(
            r#"["CLOSED","{}","auth-required: first"]"#,
            a.as_str()
        )));
        drop(drain(&mut s));
        s.handle(msg(&format!(
            r#"["CLOSED","{}","auth-required: second"]"#,
            b.as_str()
        )));
        drop(drain(&mut s));
        s.signed(1, "chal", auth_event("chal"));
        let out = drain(&mut s);
        assert!(matches!(
            out.as_slice(),
            [Out::Send(ClientMessage::Auth(_))]
        ));
        s.handle(msg(&format!(
            r#"["OK","{}",false,"invalid: no"]"#,
            auth_event("chal").id().to_hex()
        )));
        let ok = drain(&mut s);
        // Both fall back with their ORIGINAL reasons.
        let mut reasons: Vec<&str> = ok
            .iter()
            .filter_map(|o| match o {
                Out::Closed { reason, .. } => Some(reason.as_str()),
                _ => None,
            })
            .collect();
        // HashMap order — the set is what matters, not the sequence.
        reasons.sort_unstable();
        assert_eq!(reasons, ["auth-required: first", "auth-required: second"]);
    }

    #[test]
    fn stale_challenge_resigns_current() {
        let mut s = Session::new(true, 10_000);
        s.handle(msg(r#"["AUTH","old"]"#));
        let a = sub_id();
        open(&mut s, &a);
        s.handle(msg(&format!(
            r#"["CLOSED","{}","auth-required: x"]"#,
            a.as_str()
        )));
        drop(drain(&mut s));
        // A new challenge arrives before signing finished.
        s.handle(msg(r#"["AUTH","new"]"#));
        s.signed(1, "old", auth_event("old"));
        let out = drain(&mut s);
        assert!(matches!(out.as_slice(), [Out::Sign { challenge: c, .. }] if c == "new"));
    }

    #[test]
    fn count_on_live_sub_id_is_ignored() {
        // S1: a COUNT reply for a non-Count id must not kill the request.
        let mut s = Session::new(false, 10_000);
        let id = sub_id();
        open(&mut s, &id);
        s.handle(msg(&format!(
            r#"["COUNT","{}",{{"count":7}}]"#,
            id.as_str()
        )));
        assert!(drain(&mut s).is_empty());
        // The sub is still open — an EVENT for it is delivered.
        let ev = event("hi", 1);
        s.handle(msg(&format!(
            r#"["EVENT","{}",{}]"#,
            id.as_str(),
            ev.to_json()
        )));
        let delivered = drain(&mut s);
        assert!(matches!(delivered.as_slice(), [Out::Event { .. }]));
    }

    #[test]
    fn neg_frames_on_sub_id_are_ignored() {
        // S2: NEG-ERR/NEG-MSG apply only to Kind::Neg.
        let mut s = Session::new(false, 10_000);
        let id = sub_id();
        open(&mut s, &id);
        s.handle(msg(&format!(
            r#"["NEG-ERR","{}","error: whatever"]"#,
            id.as_str()
        )));
        assert!(drain(&mut s).is_empty());
        s.handle(msg(&format!(r#"["NEG-MSG","{}","deadbeef"]"#, id.as_str())));
        assert!(drain(&mut s).is_empty());
        let ev = event("hi", 1);
        s.handle(msg(&format!(
            r#"["EVENT","{}",{}]"#,
            id.as_str(),
            ev.to_json()
        )));
        let delivered = drain(&mut s);
        assert!(matches!(delivered.as_slice(), [Out::Event { .. }]));
    }

    /// Feeds one inbound EVENT frame for `id`.
    fn inbound_event(s: &mut Session, id: &SubscriptionId, ev: &Event) {
        s.handle(msg(&format!(
            r#"["EVENT","{}",{}]"#,
            id.as_str(),
            ev.to_json()
        )));
    }

    #[test]
    fn fetch_drops_duplicate_before_verification() {
        let mut s = Session::new(false, 10_000);
        let id = sub_id();
        s.open_fetch(&id, vec![Filter::new()]);
        drop(drain(&mut s));
        let ev = event("x", 1);
        inbound_event(&mut s, &id, &ev);
        assert!(matches!(drain(&mut s).as_slice(), [Out::Event { .. }]));
        let forged = Event::new(
            ev.id(),
            ev.pubkey(),
            ev.created_at(),
            ev.kind(),
            ev.tags().clone(),
            "forged".to_owned(),
            ev.sig(),
        );
        inbound_event(&mut s, &id, &forged);
        assert!(
            drain(&mut s).is_empty(),
            "duplicate id was verified or delivered"
        );
    }

    #[test]
    fn fetch_bound_reached_closes_and_finishes() {
        let mut s = Session::new(false, 10_000);
        let id = sub_id();
        let ev = event("x", 1);
        s.open_fetch(&id, vec![Filter::new().ids([ev.id()]).expect("filter")]);
        assert!(matches!(drain(&mut s).as_slice(), [Out::Send(_)]));
        inbound_event(&mut s, &id, &ev);
        let out = drain(&mut s);
        assert!(
            matches!(
                out.as_slice(),
                [
                    Out::Event { .. },
                    Out::Send(ClientMessage::Close(_)),
                    Out::FetchDone(_)
                ]
            ),
            "{out:?}"
        );
        inbound_event(&mut s, &id, &ev);
        assert!(
            drain(&mut s).is_empty(),
            "finished fetch still accepts events"
        );
    }

    #[test]
    fn fetch_over_cap_closes_and_fails() {
        let mut s = Session::new(false, 2);
        let id = sub_id();
        s.open_fetch(&id, vec![Filter::new()]);
        drop(drain(&mut s));
        inbound_event(&mut s, &id, &event("a", 1));
        drop(drain(&mut s));
        inbound_event(&mut s, &id, &event("b", 1));
        drop(drain(&mut s));
        inbound_event(&mut s, &id, &event("c", 1));
        let out = drain(&mut s);
        assert!(
            matches!(
                out.as_slice(),
                [
                    Out::Send(ClientMessage::Close(_)),
                    Out::Failed {
                        error: Error::TooManyEvents,
                        ..
                    }
                ]
            ),
            "{out:?}"
        );
    }

    #[test]
    fn fetch_zero_bound_finishes_without_req() {
        let mut s = Session::new(false, 10_000);
        let id = sub_id();
        s.open_fetch(&id, vec![Filter::new().limit(0)]);
        let out = drain(&mut s);
        assert!(matches!(out.as_slice(), [Out::FetchDone(_)]), "{out:?}");
    }

    /// Opens one sub and puts it into `Waiting` with `reason`.
    fn waiting_sub(s: &mut Session, id: &SubscriptionId, challenge: &str, reason: &str) {
        s.handle(msg(&format!(r#"["AUTH","{challenge}"]"#)));
        open(s, id);
        s.handle(msg(&format!(r#"["CLOSED","{}","{reason}"]"#, id.as_str())));
    }

    #[test]
    fn auth_challenge_churn_spends_budget() {
        let mut s = Session::new(true, 10_000);
        let id = sub_id();
        waiting_sub(&mut s, &id, "c1", "auth-required: original");
        for generation in 1..=u64::from(AUTH_SIGNATURE_BUDGET) {
            let out = drain(&mut s);
            assert!(
                matches!(
                    out.as_slice(),
                    [Out::Sign {
                        challenge,
                        generation: actual
                    }] if challenge == &format!("c{generation}") && *actual == generation
                ),
                "{out:?}"
            );
            // The relay rotates the challenge while this signature is in
            // flight, so the result is stale and triggers the next one.
            let next = generation + 1;
            s.handle(msg(&format!(r#"["AUTH","c{next}"]"#)));
            s.signed(
                generation,
                &format!("c{generation}"),
                auth_event(&format!("c{generation}")),
            );
        }
        // The eighth stale result attempts a ninth signature; the budget
        // stops it and falls back with the original relay reason.
        let out = drain(&mut s);
        assert!(
            matches!(
                out.as_slice(),
                [Out::Closed { reason, .. }, Out::AuthBudgetSpent]
                    if reason == "auth-required: original"
            ),
            "{out:?}"
        );
    }

    #[test]
    fn auth_expiry_uses_original_reason_and_late_ok_is_ignored() {
        let mut s = Session::new(true, 10_000);
        let id = sub_id();
        waiting_sub(&mut s, &id, "c1", "auth-required: original");
        let publish = event("publish", 1);
        assert!(s.publish(publish.clone()));
        s.handle(msg(&format!(
            r#"["OK","{}",false,"auth-required: publish original"]"#,
            publish.id().to_hex()
        )));
        drop(drain(&mut s));
        let auth = auth_event("c1");
        let auth_id = auth.id();
        s.signed(1, "c1", auth);
        assert!(matches!(
            drain(&mut s).as_slice(),
            [Out::Send(ClientMessage::Auth(_))]
        ));
        s.auth_expired(1);
        let out = drain(&mut s);
        assert!(
            matches!(
                out.as_slice(),
                [
                    Out::Closed { reason, .. },
                    Out::Published {
                        accepted: false,
                        message,
                        ..
                    }
                ] if reason == "auth-required: original"
                    && message == "auth-required: publish original"
            ),
            "{out:?}"
        );
        s.handle(msg(&format!(r#"["OK","{}",true,""]"#, auth_id.to_hex())));
        assert!(drain(&mut s).is_empty());
    }

    #[test]
    fn auth_expiry_of_old_generation_is_noop() {
        let mut s = Session::new(true, 10_000);
        let id = sub_id();
        waiting_sub(&mut s, &id, "c1", "auth-required: original");
        drop(drain(&mut s));
        s.auth_expired(99);
        assert!(drain(&mut s).is_empty());
        s.signed(1, "c1", auth_event("c1"));
        assert!(matches!(
            drain(&mut s).as_slice(),
            [Out::Send(ClientMessage::Auth(_))]
        ));
    }

    #[test]
    fn late_signed_result_is_noop() {
        let mut s = Session::new(true, 10_000);
        let id = sub_id();
        waiting_sub(&mut s, &id, "old", "auth-required: original");
        drop(drain(&mut s));
        s.handle(msg(r#"["AUTH","new"]"#));
        s.signed(1, "old", auth_event("old"));
        let out = drain(&mut s);
        assert!(matches!(
            out.as_slice(),
            [Out::Sign {
                challenge,
                generation: 2
            }] if challenge == "new"
        ));
        s.signed(1, "old", auth_event("old"));
        assert!(drain(&mut s).is_empty());
    }

    #[test]
    fn auth_generation_survives_disconnect() {
        let mut s = Session::new(true, 10_000);
        let id = sub_id();
        waiting_sub(&mut s, &id, "c1", "auth-required: original");
        let first = drain(&mut s);
        assert!(matches!(
            first.as_slice(),
            [Out::Sign { generation: 1, .. }]
        ));
        drop(s.disconnected());
        let id2 = sub_id();
        waiting_sub(&mut s, &id2, "c2", "auth-required: again");
        let second = drain(&mut s);
        assert!(
            matches!(
                second.as_slice(),
                [Out::Sign {
                    challenge,
                    generation: 2
                }] if challenge == "c2"
            ),
            "{second:?}"
        );
    }

    #[test]
    fn no_signer_auth_required_is_terminal() {
        let mut s = Session::new(false, 10_000);
        s.handle(msg(r#"["AUTH","chal"]"#));
        let a = sub_id();
        open(&mut s, &a);
        s.handle(msg(&format!(
            r#"["CLOSED","{}","auth-required: x"]"#,
            a.as_str()
        )));
        let out = drain(&mut s);
        assert!(matches!(out.as_slice(), [Out::Closed { .. }]));
    }
}
