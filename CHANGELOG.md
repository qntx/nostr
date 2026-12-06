# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

A `vX.Y.Z` tag runs `publish-npm.yml` (publishing `packages/nostr`, `packages/nostr-wasm` and `packages/nostr-native` via npm trusted publishing / OIDC).

## [Unreleased]

### Security

- Direct id and coordinate tombstones are bounded at `MAX_TOMBSTONES` (100,000) in every TS and
  nk-store backend. Entries carry their deleter pubkey and a per-store sequence, coordinate
  re-deletions keep the original sequence, and over-cap insertion evicts the oldest entry of the
  deleter account with the largest `(count, oldest_seq)` — the same fair-share rule as pending
  deletions. An evicted id tombstone can let that event be accepted again; displacing another
  account's entries remains Sybil-limited.
- nk-core now routes every non-test JSON text parse — events, filters, relay/client frames,
  NIP-05/NIP-11/Blossom documents, NIP-46/NWC payloads, private tags, zap requests and HTTP-auth
  tokens — through one lone-surrogate-checking entry point; the document exception list is empty.
  `Tags::from_json` exposes the same strict parse for stored tag arrays, and clippy now rejects
  direct serde JSON text entry points outside `nk-core::json`.
- NIP-46 connection-secret echoes are compared in constant time in both SDKs. nk exposes the
  comparison only as `BunkerUri::secret_matches`/`NostrConnectUri::secret_matches` and no longer
  depends directly on `subtle`; TS keeps the comparison internal to `@qntx/nostr/core`.
- Relay `OK`/`CLOSED`/`NOTICE` reasons and NIP-46 remote-signer error strings are capped to
  `MAX_PEER_MESSAGE_CHARS` (512 Unicode scalar values) at the session boundary, so a peer cannot
  make the client retain unbounded protocol text. Truncation never splits a surrogate pair in TS
  or a Rust `char`.
- TS JSON parsing has one strict entry point, `parseJson` in `@qntx/nostr/core`: malformed text
  and any document containing an unpaired UTF-16 surrogate (literal or escaped, in keys or values)
  are rejected as `undefined` without carrying parser errors as `cause`. All SDK JSON consumers —
  relay frames, NIP-05/NIP-11/Blossom documents, profiles, zap requests, NIP-46/NWC RPC payloads,
  NIP-59 rumors, stored SQLite rows and test doubles — use it; the document allow-list is empty
  because these values are re-serialized into events or parsed by both SDKs. The oxlint rule
  `qntx/json-parse` keeps `JSON.parse` out of package source.
- `NwcClient` never publishes a request after its `signal` aborted or `close()` ran: each request
  owns one cancellation scope registered before its first await, every step (encryption
  negotiation, encrypt, sign, response-subscription wait, publish) re-checks it, and cancellation
  settles the caller synchronously (audit F4). `Nip46Signer` requests get the same scope:
  `close()` while the client signer is encrypting or signing rejects the request and nothing is
  published.
- NIP-42: at most one AUTH signature is in flight per connection, challenges arriving meanwhile
  coalesce onto one follow-up that signs the latest, and a connection gets at most
  `MAX_AUTH_SIGNATURES_PER_CONNECTION` (8) signatures, after which challenges are ignored and
  `authlimit` is emitted once (audit F5). The reconnect backoff resets only after a connection
  stayed open `STABLE_CONNECTION_MS` (10 s), so an accept-then-close relay cannot hold the
  reconnect rate (and a fresh AUTH budget) at the first backoff step.
- `KeysSigner`/`DelegatedSigner` keep NIP-44 conversation keys in one bounded LRU
  (`CONVERSATION_KEY_CACHE_SIZE`, 256) that zero-fills evicted and disposed keys and inserts a key
  only after the operation succeeded; NIP-59 unwrap marks the gift-wrap layer's ephemeral peer
  `{ cache: false }`, so one-off peers are never cached (audit F6).
- Relay URLs learned from untrusted data — NIP-19 pointer hints, `e`/`a` tag hints, NIP-65 and
  kind-10050 lists, bunker pointers and `switch_relays` results — pass through one admission
  function before any socket is opened: explicit `wss://` (`ws://` only for `.onion` or with
  `allowInsecure`), loopback/RFC 1918/link-local/ULA/`.local` hosts dropped unless
  `allowPrivateHosts`, de-duplicated, at most 3 per pointer or event (audit F7). Previously one
  `nevent` with 150 hints opened 150 sockets. Raw-string sources in both languages now require
  the `ws:`/`wss:` scheme exactly as written (ASCII case-insensitive), never upgrading
  scheme-less or HTTP input, and private-host/onion checks strip every trailing dot.
- TS NIP-05 lookups now refuse private-host domains before any network I/O with
  `HttpError.code === "private-host"` unless `allowPrivateHosts` is enabled, matching nk.
- TS relay fetches are capped at `DEFAULT_MAX_FETCH_EVENTS` (10,000 distinct events after
  dedupe), configurable with `RelayOptions.maxFetchEvents`; exceeding the cap closes the REQ,
  discards the collection, and rejects with `RelayTooManyEventsError`, matching nk F-09.
- One operation can be steered to at most `MAX_ROUTED_RELAYS_PER_OPERATION` (32) distinct
  gossip-routed relays in both languages. Caller-configured relays are never counted or skipped;
  publish results report skipped relays instead of dialing them.
- NIP-46 `auth_url` is passed to `onAuthUrl` at most once per request and only as an `https:` URL
  without credentials; anything else is reported through `onError` (audit F8). A
  `nostrconnect://` handshake that times out or aborts while its signer is being built closes
  that signer, and a closed signer no longer resubscribes from an in-flight `switch_relays`
  (audit F9).
- NIP-05, NIP-11 and Blossom HTTP exchanges have a whole-exchange deadline (`HTTP_TIMEOUT_MS`,
  10 s, also when the fetch adapter ignores the abort signal) and a response-size cap enforced
  from `content-length` and while reading the body stream (`MAX_JSON_BYTES` 1 MiB,
  `MAX_BLOB_BYTES` 16 MiB); a response with neither a body stream nor a `content-length` is
  refused instead of buffered (audit F12).
- NIP-05 `names`/`relays` lookups use own properties only and return only 64-hex pubkeys:
  `queryProfile("constructor@example.com")` no longer returns `{ pubkey: Object }` (audit F11).
- `subscribePrivateMessages` and every `onEventSeen` consumer only see EVENTs that matched the
  REQ filters and verified; the DM receipt buffer and the fan-in, DM and outbox dedupe sets are
  bounded (`RecentIds`, `RECENT_EVENT_IDS` 10 000) (audit F14).
- `@qntx/nostr-wasm` wipes the whole scratch region after every secret-bearing call (sign,
  public key, ECDH), so neither the ECDH shared secret nor the secret key or `aux` bytes stay in
  linear memory (audit F15). The native `ecdhX` wipes its output buffer before throwing.
- Relay ingest accepts an event only when the verifier returns exactly `true`; any other return
  value (a Promise, `1`) disables the verifier like a throw and emits `verifiererror`. NWC
  response/notification/info checks and NIP-59 unwrap apply the same rule (audit I2).
- `Client.sync` down-sync requests each id batch with the sync filter intersected with the batch,
  drops anything outside both, and downloads at most `SYNC_MAX_NEED_PER_RELAY` (10 000) ids per
  relay per run (audit I3).
- Blossom `upload`/`mirrorBlob` accept a descriptor only if its `sha256` matches and its `url` is
  `https:` (or the configured server's own scheme) with the hash in its path; the server's
  `x-reason` is no longer the error message (audit I5).
- NIP-49 `encrypt` wipes the derived key and both directions wipe the NFKC password bytes; the
  key security byte is validated at runtime (audit I6).
- Once an `NwcClient` has seen an authentic wallet info event advertising `nip44_v2`, it never
  negotiates NIP-04 for that wallet again; first contact remains exposed to a relay withholding
  the newest info event, as the spec treats an absent `encryption` tag as NIP-04 (audit I9).
- Error messages no longer embed input or remote text: relay URLs are shown without userinfo,
  NIP-05 identifiers, Blossom server URLs, `ncryptsec` strings (also dropped as `cause`), NIP-46
  connect/logout/ping results, and relay rejection details are not interpolated.
- Every TS event store and nk-store backend now honours NIP-40 expiration: expired events are
  refused without deletion/replacement side effects, never surface in reads, and are physically
  purged at the start of write batches. This is the store-layer privacy enforcement needed by
  NIP-17 disappearing messages; relay-layer delivery remains outside store scope, and deletion
  tombstones outlive an expired deletion event.

- NIP-09 pending deletion entries are now keyed by `(target id, deleter pubkey)` and bounded at
  `MAX_PENDING_DELETIONS` (100,000) with fair-share victim selection in every TS and nk-store
  backend. A third party's deletion of an unseen id no longer covers the target author's later
  event, and a flooding deleter evicts its own oldest entries before small accounts. SQLite stores
  move to schema version 4 with a persistent `pending_deletions` table; IndexedDB stores move to
  version 7 and replay pending entries in insertion order. Direct tombstones share the same bound; the old FIFO `maxTombstones` knobs are removed.
- Unpaired UTF-16 surrogates are invalid in wire JSON in both languages (rs F-13). TS accepted every shape — literal or `\uXXXX` escape, in keys or values, known or unknown members; Rust accepted them in ignored members, which serde decodes through `IgnoredAny` without decoding escapes. `parseRelayMessage`/`parseClientMessage` (TS) and every nk-core text entry point now reject the whole frame/event/filter with the invalid-JSON error; nk-core reports the new `JsonErrorKind::LoneSurrogate` with the escape's line/column.
- nk-core secret hygiene: transient secret material is zeroized in `nips::nip19` (bech32 decode working buffer), `nips::nip47` (`NwcUri::from_str` secret hex decoding — the form-decoded intermediate no longer copies the secret), `nips::nip49` (the NFKC-normalized password is collected into a `Zeroizing<String>` preallocated at input byte length x 11, the UAX #15 maximum expansion factor, and the derived scrypt key is zeroized) and `nips::nip44` (HKDF PRK/OKM and message-key buffers); the `zeroize` feature is enabled on `chacha20` and `sha2` so the NIP-44 ChaCha20 cipher state and HMAC/HKDF digest state are wiped on drop. `hkdf` 0.13 and `scrypt` 0.12 expose no zeroize feature; the HMAC state inside `Hkdf` is wiped transitively. (rs F-05 / I-10 / I-13)
- nk-core: hand-written redacted `Debug` for `nips::nip46::BunkerUri`, `nips::nip46::NostrConnectUri`, `nips::nip46::Request` (`connect` params) and `nips::nip47::NwcUri` — connection secrets print as `"<redacted>"` instead of the value.
- Errors raised while decoding or parsing no longer echo input text or bytes in any language surface. Rust: `JsonError` no longer carries the `serde_json` message (which quoted input values, e.g. a decrypted NIP-59 rumor) and has no `source()`; its `Display` is `invalid JSON (<kind>) at line L, column C` over the new `JsonErrorKind` (`Syntax`/`Data`/`Eof`/`LoneSurrogate`) and position accessors. `message::Error::UnknownType`, nip19 `UnknownPrefix`/`DecodeError`, nip49 `UnexpectedPrefix`/`UnsupportedVersion`/`InvalidKeySecurity`, `url::Error::UnsupportedScheme` and filter `InvalidTagLetter` no longer embed the input. TS: `hexToBytes`, `normalizeURL`, `parseClientMessage`/`parseRelayMessage`, nip19 `decode`, nip21 `parseNostrURI`, nip98 `unpackEventFromToken`, nip51 private-tag parsing and the ECDH wrapper throw fixed messages with no `cause` from the underlying parser. (ts F2)
- `parseContent`/`parse_content` (NIP-27) no longer scan quadratic input: trailing closers were re-counted over the whole URL run for every dropped `)`/`]` and every failed `http(s)://`/`ws(s)://` candidate resumed the scan one scalar later, so `"https://a.com/" + ")" * n` and `"http://" * n` cost O(n²) time in both languages. The tokenizer is linear now — same output on every input. (ts F1 / rs F-04)
- `getToken`/`validateAuthEvent` (TS NIP-98) no longer accept arbitrary objects as the `payload`: anything that was not a string or `Uint8Array` — notably an `ArrayBuffer` or `Blob` — was hashed as `JSON.stringify(payload)`, so binary request bodies silently hashed as `"{}"` and a token could validate against a body it was never bound to. The payload is now `string | Uint8Array` (strings hash as UTF-8, bytes as-is) and anything else throws `TypeError`.
- nk-core NIP-47: `PayInvoiceParams`/`MakeInvoiceParams` `metadata` was spliced into the request JSON verbatim, so a metadata string like `{},"invoice":"lnbc1evil"` injected a duplicate `invoice` key — a last-duplicate-wins parser (JS `JSON.parse`) would pay the attacker's invoice. The fields now take the new `nips::nip47::Metadata` type, which can only be built by `Metadata::parse` validating and canonicalizing a JSON object (unique member names at every depth, member order preserved, strings re-escaped, wire-profile numbers).
- nk-core: duplicate object-key detection in the strict wire-JSON parser (`Event`, `UnsignedEvent`, `Filter`, `COUNT` and relay-message decoding) was quadratic in the number of object members — a sub-1MiB relay frame with tens of thousands of keys took seconds to reject. Detection is now linear-log (`BTreeSet`), and the duplicate-key error no longer echoes the key text.
- nk gossip now admits relay URLs learned from untrusted event data through one policy before they can
  influence routing or publishing: plain `ws://` remains limited to opt-in or `.onion`, and loopback,
  private, link-local, and local-resolution hosts (`localhost`, `*.localhost`, `*.local`) are refused by
  default. This closes F-11, where a third-party `e`/`a` tag relay hint copied into a reply could make
  `Client::publish` dial an attacker's `ws://` relay.
- nk NIP-05 lookups refuse private-host domains before any network I/O unless
  `HttpOptions::allow_private_hosts` is enabled.
- nk Blossom upload/mirror descriptors must carry a parseable `https` or same-scheme URL whose path
  contains the blob's lowercase hex hash.
- nk relay fetches now deduplicate by event id before signature verification and are capped by
  `RelayOptions::max_fetch_events`; a relay can no longer make one fetch retain unbounded duplicate
  copies for its whole timeout (F-09).
- nk relay NIP-42 authentication now bounds every signing/`OK` exchange by `request_timeout`,
  coalesces rotating challenges into at most one signature in flight, and spends at most eight
  signatures per connection before waiters fail with the relay's original `auth-required:` reason
  (F-10/H-3).
- nk relay reconnect backoff no longer resets when a relay accepts the WebSocket handshake and
  immediately drops it; only connections stable for at least 10 seconds restart the backoff sequence,
  matching the TS SDK (H-5).
- nk's relay driver now yields to the runtime after each inbound text frame, so one buffered frame
  burst cannot monopolize a current-thread runtime between frames.
- nk relay pools now hold at most `MAX_ROUTED_RELAYS` (256) routed relays. A new routed relay evicts
  the least-recently-active idle routed entry, a pool full of busy relays refuses to dial with
  `relay::Error::PoolFull`, and one lazy sweeper drops routed relays after `PoolOptions::idle_timeout`
  of inactivity so feed scrolling cannot accumulate sockets and driver tasks (I-12).
- nk sync downloads now attempt at most 10 000 missing events per run and retain only events that
  both belong to the requested id chunk and match the caller's sync filter; a malicious or inconsistent
  relay can no longer smuggle unrelated events into gossip ingest and the local store, and an unbounded
  `need` list cannot drive unbounded download work (H-1/ts I3).
- nk stores NIP-46 connection secrets in zeroizing memory and compares secret echoes in constant
  time, reducing exposure of bunker handshake secrets in memory and timing side channels (F-05/I-13).
- nk honors at most one validated `https` NIP-46 `auth_url` challenge per request, without
  credentials in the URL; invalid and repeated challenges can no longer feed applications arbitrary
  URLs or re-arm the request deadline indefinitely.

- Event verifier caches are now owned by each `createEventVerifier` instance: a custom backend can
  no longer mark an event verified for the default `verifyEvent` (or vice versa), only an exact
  `true` backend result counts as verified, backend throws verify as `false`, and signing no longer
  pre-marks its output as verified. A poisoned `@qntx/nostr-wasm` instance therefore verifies
  `false` while other wasm calls keep throwing the sticky `WasmPoisonedError`.

### Added

- `admitRelayUrls`, `configuredRelayUrls`, `isPrivateRelayHost`, `AdmittedRelayUrl`,
  `RelayAdmissionPolicy`, `DEFAULT_RELAY_ADMISSION`, `MAX_RELAY_HINTS_PER_SOURCE`,
  `MAX_ROUTED_RELAYS_PER_OPERATION`; `Pool.admit`, `Pool.fetchRouted`, `Pool.subscribeRouted`,
  `RelayDialer`, `AdmittedRoutedJob`, `DEFAULT_MAX_RELAYS`, `PoolOptions.allowPrivateHosts`,
  `GossipOptions.admission`.
- `DEFAULT_MAX_FETCH_EVENTS`, `RelayOptions.maxFetchEvents`, `RelayTooManyEventsError`,
  NIP-05 `allowPrivateHosts`, `ReplaceableLoadResult.skippedHints`; nk
  `gossip::MAX_ROUTED_RELAYS_PER_OPERATION`, `Routing::skipped`, `PublishRouting`, and
  `relay::Error::Skipped`.
- `authlimit` event on `Relay` and `Pool`; `MAX_AUTH_SIGNATURES_PER_CONNECTION`,
  `STABLE_CONNECTION_MS`.
- `NwcCancelledError`; `Nip46SignerOptions.onError`.
- `HttpError`, `HttpErrorCode`, `HTTP_TIMEOUT_MS`, `MAX_JSON_BYTES`, `MAX_BLOB_BYTES`,
  `MAX_SERVER_TEXT_CHARS` (from the nip05, nip11 and blossom entries); `timeoutMs` on every
  NIP-05/NIP-11/Blossom HTTP function and `maxBytes` on the Blossom functions that read a body.
- `Nip44DecryptOptions` (optional third parameter of `NostrSigner.nip44Decrypt`),
  `CONVERSATION_KEY_CACHE_SIZE`.
- `SYNC_MAX_NEED_PER_RELAY`, `SyncSummary.deferred`; store limit constants
  `MAX_PENDING_DELETIONS`, `MAX_TOMBSTONES`, and `MAX_FILTER_PLANS`; signer limit constant
  `CONVERSATION_KEY_CACHE_SIZE`.
- `MemoryEventStoreOptions`, `SqliteEventStoreOptions`, and `StorageErrorCode` are exported
  from `@qntx/nostr/storage`; the root facade also re-exports the public store, gossip, and
  loader configuration types including `MemoryIndex`, `MemoryIndexOptions`, `GossipOptions`,
  and `CreateLoadersOptions`.
- Testing: `createFakeNip46Signer` options `secret`, `authUrlRepeat`, `silentMethods`;
  `FakeRelayOptions.unscopedNegentropy`; `AUTH_CREATED_AT_WINDOW_SECONDS`.

### Changed

- **BREAKING:** `RecentIds` and `RECENT_EVENT_IDS` are no longer exported from any package
  entry point; they are relay/client implementation details. Tests and downstream experiments
  must not depend on the dedupe cache.
- **BREAKING:** TS `Gossip.route` now takes a filter array and returns `GossipRouting`
  (`perRelay`, `remainder`, `skipped`); `RoutedFilter` is removed. nk `Gossip::publish_relays`
  returns `PublishRouting` and `Routing` gains `skipped`. `PoolPublishResult` gains the
  `{ status: "skipped" }` variant for relays not dialed because of the operation cap.
- **BREAKING:** `MemoryIndexOptions.maxTombstones` and `ReactiveEventStoreOptions.maxTombstones`
  are removed. Tombstone bounding is fixed store policy rather than per-index FIFO configuration.
- **BREAKING:** TS `SyncSummary` gains the required `expired` field; nk `SyncReport` gains
  `expired`. Locally expired downloaded events are reported there rather than as received.
- `eventExpiration`/`Event::expiration` are the shared NIP-40 accessors in TS core and nk-core;
  fake relays refuse expired puts with `invalid: event expired` and do not serve expired events.

- **BREAKING (nk):** `relay::Error::Refused` and `nip46::Error::Remote` are now struct variants
  (`reason`/`message`) whose fixed `Display` strings do not quote peer-supplied text. Consumer
  action: destructure the variants for the capped protocol data instead of parsing the display.
- **BREAKING:** `isMarkedFailed` is removed and event-verification caches are no longer global
  or externally markable. `finalizeEvent`/`signEvent` output is not pre-marked verified, so every
  verifier checks it through its own backend once. Consumer action: call the verifier that should
  own the verdict; there is no supported way to seed or inspect another verifier's cache.
- **BREAKING:** an aborted or closed `NwcClient` request rejects with `NwcCancelledError` instead
  of the bare `signal.reason` / `NwcError("client closed")`. `code` is `"not-sent"` (safe to
  retry) or `"outcome-unknown"` (the request was handed to the relays — do not retry a payment
  blindly); the abort reason is the `cause`. Consumer action: catch `NwcCancelledError` and branch
  on `code`.
- **BREAKING:** `Nip46SignerOptions.authTimeoutMs` is removed; an `auth_url` reply no longer
  extends the deadline. Consumer action: size `timeoutMs` to cover the user's out-of-band
  approval.
- **BREAKING:** relay URLs from untrusted data are admitted as above. Consumer action for
  development setups on loopback/LAN relays: set `allowInsecure: true` and `allowPrivateHosts:
  true` on the `Client`/`Pool` (and `GossipOptions.admission` for a custom `Gossip`).
  `publish({ gossip: true })` uses at most 3 `e`/`a` hints (was 5).
- **BREAKING:** `PoolOptions.maxRelays` defaults to `DEFAULT_MAX_RELAYS` (64) instead of no cap;
  the cap stays soft (only idle non-pinned relays are closed). Pass `Number.POSITIVE_INFINITY` to
  disable.
- **BREAKING:** `LoaderContextOptions.pool` and `OutboxFeedOptions.pool` are replaced by
  `dialer: RelayDialer` (a `Pool` satisfies it); `Nip46Transport` needs `admit(urls, max?)` and
  takes `AdmittedRelayUrl` relays (a `Pool` satisfies it); `Gossip` routes, `RoutedFilter.perRelay`
  and `Pool.connectedUrls()` return `AdmittedRelayUrl`.
- **BREAKING:** HTTP failures of NIP-05/NIP-11/Blossom helpers are `HttpError` with `code`
  (`timeout`, `too-large`, `bad-status`, `bad-content`, `network`), `status` and capped
  `serverText`; `BlossomError.status` is removed, `BlossomUploadError` has a fixed message and
  `failures[].error: BlossomError | HttpError`, and `Nip11Error` covers only URL validation.
  Consumer action: read `HttpError.status`/`serverText` instead of `BlossomError.status`/`message`.
- **BREAKING:** the `ManualFetch` adapter contract drops `json()`; an adapter response must expose
  a readable `body` stream or a truthful `content-length`. Consumer action: pre-buffering
  adapters (e.g. a React Native egress wrapper) report the buffered length as `content-length`.
  Large Blossom transfers should pass `timeoutMs` (and `maxBytes` where needed).
- **BREAKING:** `onEventSeen` (Relay, Pool, Client) fires only for verified, filter-matching
  EVENTs, including duplicates; duplicates are verified when an `onEventSeen` handler is set.
- **BREAKING:** `SyncSummary` gains the required field `deferred` (need ids beyond the per-relay
  cap, picked up by the next run).
- **BREAKING:** `@qntx/nostr-wasm` requires wasm ABI version 5 (`nostr_wipe` export); an older
  `nostr_wasm.wasm` is rejected at load. `NOSTR_WASM_INTEGRITY` changes accordingly.
- **BREAKING:** `createFakeNip46Signer` rejects a `connect` whose secret differs from the new
  `secret` option, and the fake relay rejects AUTH events outside NIP-42's ten-minute
  `created_at` window. Consumer action: pass `secret` in tests that connect with one.
- **BREAKING (nk-core):** `JsonError` is now a struct with `kind()`, `line()` and `column()` accessors over the new `JsonErrorKind` enum (`Syntax`/`Data`/`Eof`/`LoneSurrogate`); the tuple variant wrapping `serde_json::Error` is gone, so `source()` no longer yields the serde error (its message quoted input text).
- **BREAKING (nk-core):** `message::Error::UnknownType` is a unit variant — it no longer carries the offending type string.
- **BREAKING (nk-core):** nip19 `Error::UnknownPrefix` is a unit variant (no embedded prefix), `DecodeError::Bech32` is a unit variant with no `bech32` source error, and the `hrp` mismatch text is reported as `found: &'static str` instead of echoing the input.
- **BREAKING (nk-core):** nip49 `Error::UnexpectedPrefix`, `Error::UnsupportedVersion` and `Error::InvalidKeySecurity` are unit variants — they no longer carry input bytes/strings.
- **BREAKING (nk-core):** `url::Error::UnsupportedScheme` is a unit variant — it no longer carries the scheme string.
- **BREAKING (nk-core):** filter `Error::InvalidTagLetter` is a unit variant — it no longer carries the offending letters.
- **BREAKING (nk-core):** `nips::nip47::PayInvoiceParams::metadata` and `MakeInvoiceParams::metadata` are now `Option<Metadata>` instead of `Option<String>`; construct values with `Metadata::parse`/`FromStr` and read them with `Metadata::as_str`. `nips::nip47::Error` gained the `Metadata` variant for failures of that validation.
- **BREAKING (nk-core):** removed `impl Display` from `nips::nip46::BunkerUri` and `nips::nip46::NostrConnectUri` — they printed the connection secret. Use the new explicit `to_uri()` for the wire encoding; output is unchanged. `nips::nip46::NostrConnectUri::secret` is now a private field with a `secret()` getter.
- **BREAKING (both):** the NIP-01 `OK`/`CLOSED` `<params>` and NIP-67 EOSE hint handling no longer treats lone-surrogate strings "as absent" — the whole frame is rejected as invalid JSON in both languages. `JsonErrorKind` gained the `LoneSurrogate` variant.
- **BREAKING (ts):** the NIP-98 `payload` option of `getToken`/`validateAuthEvent` is now typed `string | Uint8Array`; callers convert `ArrayBuffer`/`Blob`/objects explicitly (`new Uint8Array(await req.arrayBuffer())`, `JSON.stringify(obj)`).
- **BREAKING (both):** `getFilterLimit` (TS) and `Filter::limit_bound` (nk-core) no longer treat an addressable kind without `#d` as one event per author: an author can publish any number of addressable events of one kind (one per `d` value), so such a filter is unbounded. The kind bound is now |authors| × (R + A × |#d|) over distinct replaceable (R) and addressable (A) kinds, applies only when `kinds` and `authors` are both present, every kind is replaceable or addressable, and `#d` is present whenever a kind is addressable; with only replaceable kinds `#d` no longer multiplies the bound.
- **BREAKING (both):** `isRegularKind` (TS) and `Kind::is_regular` (nk-core) now return `true` for kinds 40000–65535. `classifyKind`/`Kind::class()` is the single decision point — replaceable 0, 3, 10000–19999; ephemeral 20000–29999; addressable 30000–39999; everything else is stored like a regular event — and every `is_*` predicate derives from it. Previously the predicates disagreed with the classification for kinds 40000+.

- **BREAKING:** TS `PutResult` gains `"expired"`. `MemoryEventStore`, `IndexedDbEventStore`,
  `SqliteEventStore.open`, `MemoryIndex` and `ReactiveEventStore` accept a `now?: () => number`
  store clock (defaulting to wall-clock seconds); the same clock governs expiry and stamps
  `firstSeenAt`.

- **BREAKING:** the TS store conformance harness case signature is now
  `run(open: (options: { now: () => number }) => Promise<EventStore>)` so each case owns its
  injected clock and backend lifetime.

- **BREAKING (nk-store):** `PutOutcome` gains `Expired`; `MemoryStore` and `SqliteStore` honour NIP-40 expiration, expose `with_clock`, filter expired events from reads, and physically purge them at the start of write batches. The v4 SQLite DDL gains the nullable `events.expiration` column and partial index.

- **BREAKING:** SQLite stores now refuse `user_version` values newer than schema version 4
  before any write (`nk-store` returns `Error::UnsupportedSchema { found, supported }`; TS throws
  `StorageError` code `"unsupported-schema"`). IndexedDB version errors map to the same TS error
  code. Older SQLite schemas and older IndexedDB databases remain cache data and are dropped and
  recreated empty.

- **BREAKING:** `EventStore.query`, `count` and `negentropyItems` in the TS `MemoryEventStore`,
  `IndexedDbEventStore` and `SqliteEventStore` — and `query`, `count` and `negentropy_items` in
  nk-store's `MemoryStore` and `SqliteStore` — now refuse a filter whose IN-list chunks compile to
  more than `MAX_FILTER_PLANS` (1024) SQL statements, before any backend operation. Such filters
  previously executed an unbounded cartesian product of chunked statements. TS throws `StorageError`
  with the new `readonly code: StorageErrorCode` set to `"filter-too-complex"` (`StorageErrorCode`
  is exported from `@qntx/nostr/storage`; existing errors default to `"backend"`); nk-store returns
  the new `Error::FilterTooComplex { plans, max }` variant.
- **BREAKING (nk):** `Routes::write`, `Routes::read`, and `Routes::dm` now return `&[AdmittedUrl]`
  instead of `&[RelayUrl]`; use `AdmittedUrl::as_url` or `into_url` when a relay URL is needed.
- nk `GossipOptions::allow_private_hosts` (default `false`) controls private-host relay admission.
- nk `RemoteSignerOptions::{allow_insecure, allow_private_hosts}` (both default `false`) apply the same
  admission policy to untrusted NIP-46 `switch_relays` replies; caller-supplied bunker/nostrconnect URI
  relays remain trusted.
- **BREAKING (nk):** the per-event relay-hint cap in gossip publishing is now 3 (was 5), matching the
  TS SDK.
- **BREAKING (nk):** `HttpOptions::max_response_size` is renamed to `max_blob_size`; JSON documents no
  longer use that blob cap and are instead capped at `http::MAX_DOCUMENT_SIZE` (1 MiB).
- **BREAKING (nk):** `HttpClient::get_blob` now takes a per-call `max_size: Option<usize>` argument;
  `None` uses `HttpOptions::max_blob_size`.
- nk adds `http::Error::PrivateHost` and `http::Error::InvalidDescriptorUrl`.
- **BREAKING (nk):** `FetchEnd::Limit` is a new terminal state: a fetch whose filters have an
  intrinsic bound (`ids`, `limit`, or replaceable/addressable authors) completes as soon as that
  bound is reached and sends `CLOSE` without waiting for `EOSE`.
- **BREAKING (nk):** nk adds `relay::Error::TooManyEvents` and
  `RelayOptions::max_fetch_events` (default `DEFAULT_MAX_FETCH_EVENTS`, 10 000). Crossing the cap
  fails the fetch and discards its collected events.
- **BREAKING (nk):** a zero filter bound such as `limit: 0` now completes a fetch immediately with
  no events and no `REQ` instead of waiting for the relay.
- **BREAKING (nk):** `RelayPool::new` takes `PoolOptions` instead of `RelayOptions`; `PoolOptions`
  contains `relay` plus `idle_timeout` (default `DEFAULT_IDLE_TIMEOUT`, 300 seconds).
- **BREAKING (nk):** `RelayPool::relay` returns `Result<Relay>` and can fail with the new
  `relay::Error::PoolFull`; `RelayPool::add` configures a relay that is never idle-evicted.
- **BREAKING (nk):** `ClientOptions::relay` is renamed to `ClientOptions::pool`; the client signer
  still overwrites `pool.relay.signer`.
- nk `SyncReport::deferred` counts sync-download ids deferred by the per-run cap, and sync downloads
  discard events outside the requested chunk or sync filter.
- nk's crate metadata now builds docs.rs with all features and `docsrs` feature badges; `test-util`
  remains documented because `MockRelay`/`MockHttp` are supported downstream integration-test APIs.
- CI now runs the nk/nk-core cargo-fuzz matrix in-repo with per-target input-size limits, committed
  vector-derived seed corpora, artifact upload on failure, and a two-second per-input timeout;
  `scripts/check-version.ts` keeps the standalone fuzz lockfile's internal crates in workspace
  lockstep and `scripts/sync-versions.ts` refreshes only those internal entries.
- CI pins reusable qntx workflows to the v2.15.0 release commit SHA with Dependabot-updated tag
  comments; version tags now run the full Rust or Bun CI verification before crate and npm publishes,
  and a bare-metal `thumbv7em-none-eabihf` nk-core job checks both no_std feature sets for forbidden
  `getrandom`/`tokio` dependencies.

### Fixed

- nk-core's strict wire-JSON parser now rejects duplicate object keys recursively inside
  ignored unknown values and ignored trailing elements. serde's `IgnoredAny` previously skipped
  those nested objects without applying the documented unique-key rule.
- nk relay drivers publish their busy state before answering `subscribe`, so a routed-pool idle
  sweep can no longer evict a relay whose subscription was accepted but whose caller resumed before
  the driver reached its end-of-command bookkeeping.
- `onAbort` now observes an already-aborted signal asynchronously (matching Node's
  `addAbortListener`) and its disposer cancels that pending callback. NIP-77 reconciliation no
  longer waits until its timeout when the caller's signal aborts between two negentropy rounds.
- The NIP-77 responder truncates an IdList that exceeds the frame limit like the reference
  `reconcileAux` instead of dropping it and fingerprinting the empty tail, so a large divergence
  converges instead of reconciling to nothing.
- nk-store's `PutOutcome::Deleted` documentation now states that a valid deletion event is itself
  stored (NIP-09 expects deletion requests to remain publishable), matching the TS `PutResult`
  documentation. This corrects the docs only; store behaviour is unchanged.

- `EventStore.query`, `count` and `negentropyItems` in the TS stores — and `query`, `count` and
  `negentropy_items` in nk-store — now treat `limit: 0` or an empty inclusive `since`/`until`
  window as matching nothing before index or SQL planning. nk-store's `MemoryStore` previously
  panicked on `since > until`; TS `IndexedDbEventStore` previously threw an IndexedDB `DataError`
  for a `since` beyond `Number.MAX_SAFE_INTEGER` with no `until`.

- nk-store `MemoryStore::put` now resolves NIP-09 `a`-tag deletion targets through the
  replaceable-address index instead of scanning every stored event once per tag, and the Rust/TS
  SQLite deletion lookups deduplicate `a` tags in linear time. Deletion cost no longer grows with
  the number of unrelated stored events.

- nk-store `SqliteStore::negentropy_items` now merges every compiled SQL plan newest-first and
  deduplicates before applying the filter `limit`. A filter whose IN lists compile to multiple
  statements (for example more than 500 authors) previously kept the newest rows of the first
  statement and could drop newer rows from later statements; it now returns the same newest rows as
  `query`.

## [0.18.0] - 2026-11-28

### Added

- NIP-47 Nostr Wallet Connect (nostr-protocol/nips `47.md` @ `c53877571f`; NWC-02 notifications,
  NWC-05 transaction history, and NWC-13 budgets from nostr-wallet-connect/nwc @ `2e2070d129`).
  `@qntx/nostr/nips/nip47` exports the sans-I/O codecs (`parseNwcUri`, `parseInfoEvent`,
  `negotiateEncryption`, `encodeRequestPayload`/`encodeRequest`, `isResponseTo`,
  `parseResponsePayload`/`decodeResponse`, and `parseNotificationPayload`/`decodeNotification`)
  plus `NwcClient`, a structural-transport client session with per-call timeouts, abort cleanup,
  authentic-response matching, wallet-error typing, NIP-04/NIP-44 negotiation, and async NWC-02
  notification subscriptions that resolve once installed and expose setup failures.
- `createFakeNwcWallet` in `@qntx/nostr/testing`: a relay-backed regtest wallet harness with real
  parseable BOLT11 invoices, balance/budget enforcement, method overrides and silence controls,
  incoming-payment simulation, notifications, and secret zeroization on close.
- nk-core `nips::nip47` now covers the same codec surface: connection URIs, wallet info events,
  exact request JSON, typed responses and wallet errors, transaction lists/budgets, notifications,
  and response-envelope matching. Shared vectors live in `vectors/nip47/codec.json` and run in
  both languages as capability `nip47.codec`.

### Changed

- **BREAKING:** the `@qntx/nostr/nips/nip47` API is replaced by the codec/client surface above;
  the former client-side connection/info/response helpers and `NwcCrypto` type are removed without
  compatibility aliases.
- **BREAKING (nk-core):** `nips::nip47` is reshaped around `NwcUri`, `Info`, `Request`,
  `NwcResult`, `WalletError`, `Notification`, and the typed parameter/transaction/budget types;
  `parse_info_event`, `decode_response_payload`, and `NwcOutcome` are removed without compatibility
  aliases.

### Fixed

- `@qntx/nostr/nips/nip47` is now present in the package exports and bundle entries; the subpath
  previously existed in source but was never exported to consumers.

## [0.17.0] - 2026-11-27

### Fixed

- `parseRelayMessage`/`parseClientMessage` (TS) and `RelayMessage`/`ClientMessage::from_json`
  (nk-core) now require only each type's minimum arity: trailing elements are ignored, and the
  spec-defined optional elements — NIP-01 `<params>` on OK/CLOSED, NIP-67 EOSE completeness hints, the
  NIP-77 NEG-ERR 4th element (tolerated, not surfaced) — are kept when well-typed and treated as
  absent when mistyped, the same policy COUNT already applied to a bad `approximate`/`hll`.
  Conforming relay frames like `["EOSE",id,["finish"]]` and `["OK",id,ok,msg,"<params>"]`
  previously failed the exact-length check, were silently dropped by `Relay.#onMessage` /
  nk's driver, and left fetches, streams and publishes hanging until timeout.
- A socket frame that fails `parseRelayMessage` now fires the new `invalidmessage` event on
  `Relay` (`{ raw, error }`) and `Pool` (`{ url, raw, error }`) instead of vanishing; nk's driver
  logs it via `debug!("dropped malformed relay message: {e}")`.

### Added

- `onEose` receives the relay's NIP-67 hints (`ReadonlyArray<string>`) when a well-formed array
  was sent; `RelayFetchEnd` carries `hints` on `"eose"` and `params` on `"closed"`.
- `PublishResult`/`PoolPublishResult` carry `params` from the OK frame; `onClose` and
  `RelayFetchEnd`'s `"closed"` carry the CLOSED frame's `<params>`; `RelayClosedError` and
  `RelayPublishError` expose them as `.params`. `Pool.publishAny` rejections keep the params on
  the `RelayPublishError` inside the `AggregateError`.
- nk-core `RelayMessage::Ok`/`Closed` carry `params: Option<Cow<str>>` and `RelayMessage::Eose`
  `hints: Option<Vec<String>>`; `to_json`/serialization emit them when `Some`.

### Changed

- **BREAKING (nk-core):** `RelayMessage::Eose` is now a struct variant `{ subscription_id,
  hints }` (was a tuple variant), `Ok`/`Closed` gain the `params` field, and
  `Error::ObsoleteNegOpen` is removed — the real legacy `["NEG-OPEN",id,filter,32,hex]` form now
  fails as `InvalidMessage` like any other mistyped element.
- The TS legacy-NEG-OPEN `MessageError` no longer says "obsolete 5-element NEG-OPEN": it reports
  the generic invalid-message error since the trailing-hex check rejects it like any other
  mistyped element.

## [0.16.0] - 2026-11-12

Per-event first-seen times in every event store, live seen-on relay watches, NIP-13 mining
progress, and Blossom uploads that report progress, preflight optionally and say which server
won.

### Added

- `EventStore.firstSeenAt(id)`: the Unix-second wall-clock time at which the store physically
  inserted the stored event, or `undefined` when the id is not stored. A `duplicate` put keeps
  the original value; replacement, NIP-09 deletion, `remove` and `clear` drop it with the event,
  and a stored kind-5 deletion event carries its own. `MemoryEventStore`, `IndexedDbEventStore`
  and `SqliteEventStore` implement it, as do nk-store's `MemoryStore` and `SqliteStore`
  (`first_seen_at`); the sqlite interop fixture asserts identical values across languages.
  `ReactiveEventStore` does not expose it — hydration is not a first-seen. (#296)
- `ReactiveEventStore.watchSeenOn(id)`: a `Watch<ReadonlyArray<string>>` of the relay urls an
  event was seen on, cached per lowercased id like `watchEvent` and pinning nothing. The seen-on
  lists are now copy-on-write, so a snapshot keeps its reference until the list changes; adding a
  sighting, `maxSeenOnEntries` eviction and `clear()` notify the affected watches on the batched
  microtask flush. (#297)
- `MinePowOptions.onProgress`: a `PowProgress` callback fired once per `yieldEvery` hashes,
  immediately before each yield, carrying the total hash count (across `created_at` rebuilds) and
  the best proof-of-work seen so far. A throwing callback is reported via `reportError` and never
  aborts mining; aborting from inside the callback rejects the mine with the abort reason. The
  nonce sequence and results are unchanged — bit-identical to mining without the callback. (#298)
- `ManualFetchInit.onUploadProgress`: a `(sent, total)` hook fetch adapters that can observe
  request-body progress may call; the global `fetch` cannot, so `requireGlobalFetch` strips it.
  `upload` and `uploadToServers` accept `onProgress` and forward it. (#299)
- `BlobDescriptor.nip94`: the BUD-08 NIP-94 file-metadata tags, kept only when the value is an
  array whose every element is a non-empty array of strings — anything else is omitted while the
  descriptor still parses. nk-core's `BlobDescriptor` mirrors it with the same rule, and the
  shared vectors cover kept and dropped shapes. (#299)
- `createUploadAuth`, `upload` and `checkUpload` accept an optional `sha256`: a supplied hash is
  reused instead of re-hashing the `Blob`, so `uploadToServers` hashes the file at most once
  across its preflights and retries. (#299)
- `checkUpload` preflights a server with `HEAD /upload` and returns `"accepted"` for any 2xx or
  `"unsupported"` when the server has no BUD-06 route (404, 405, 501 — PUT anyway); any other
  status throws a `BlossomError` carrying the `X-Reason`. nk's `check_upload` returns the same
  verdict as `Preflight`. (#299)
- `uploadToServers` reports its outcome as a `ServerUpload` — the descriptor, the winning server
  and the ordered `UploadFailure`s before it — and accepts `preflight: { minBytes }` to
  `checkUpload` each server first when the file is large enough. When every server fails it
  throws a `BlossomUploadError` carrying every failure, with `status` taken from the last one;
  nk's `upload_to_servers` reports the same through `ServerUpload`/`Error::UploadsFailed`. (#299)

### Changed

- **BREAKING:** `EventStore` gains the required `firstSeenAt` member — every implementation and
  stub must provide it. `IndexedDbEventStore` databases are recreated at schema version 6 (new
  `first_seen` object store) and `SqliteEventStore`/nk-store `SqliteStore` databases at
  `user_version` 3 (new `events.first_seen` column): the stores are caches of relay data, so an
  older database is dropped and recreated, not migrated. (#296)
- **BREAKING:** `uploadToServers` resolves `ServerUpload` instead of the bare `BlobDescriptor`,
  and throws `BlossomUploadError` instead of the last error when every server fails. `checkUpload`
  returns `"accepted" | "unsupported"` instead of `void`. nk mirrors both: `check_upload` returns
  `Preflight`, `upload_to_servers` returns `ServerUpload`, and all-fail is the new
  `Error::UploadsFailed` carrying every server's failure. (#299)

## [0.15.4] - 2026-11-08

Trust insecure relays by origin, so a dev relay that serves several virtual relays under one
host and port needs one entry.

### Changed

- **BREAKING** `PoolOptions.trustedInsecureUrls` renamed to `trustedInsecureOrigins` and
  `Pool.setTrustedInsecureUrls` to `setTrustedInsecureOrigins`: each entry is now reduced to its
  `${protocol}//${host}` origin after normalization, so a trusted origin covers every relay URL on
  it (e.g. `ws://127.0.0.1:7777` also trusts `ws://127.0.0.1:7777/r/<name>`); entries that fail to
  normalize are skipped.

## [0.15.3] - 2026-10-30

### Fixed

- `@qntx/nostr-native`'s Android prefab publication could run before the native build and
  ship a header-only package, so consuming CMake builds linked `libNostrNative.so` with
  undefined `nostr_native_*` symbols; `fix-prefab.gradle` (ported from Nitro's, MIT) now
  orders the publication after `externalNativeBuild` and regenerates consumers' prefab
  configs.

## [0.15.2] - 2026-10-30

### Added

- `@qntx/nostr-native` publishes the Android library as the prefab module `NostrNative`. A
  consuming native module adds `implementation project(":<nostr-native project>")` and links
  `<project>::NostrNative` after `find_package(<project> REQUIRED CONFIG)` — the prefab package
  is named after the Gradle project, `qntx_nostr-native` under React Native autolinking.

### Changed

- `@qntx/nostr-native`'s public C ABI header moved from `cpp/` to `include/` and is the
  pod's declared public header (`nostr_native.h`); the C++ internals stay private.

## [0.15.1] - 2026-10-28

### Fixed

- `nostr-native`: declare the `ecdhX` override on `HybridNostrNative`. 0.15.0 added `ecdhX` to the Nitro spec and defined it in `HybridNostrNative.cpp`, but the class declaration lacked it, so the definition did not compile and the class stayed abstract — every iOS and Android consumer build of 0.15.0 failed (#281).

## [0.15.0] - 2026-10-26

### Added

- `NostrBackend` (`@qntx/nostr` `core/key.ts`): the injected signing/verification/ECDH backend — `publicKey`, `sign`, `verifySerialized`, `ecdhX` — with `nobleBackend` as the default implementation. Injection points: `Keys.generate`/`Keys.fromSecretKey(…, backend?)`, `KeysSigner({ backend? })` (NIP-04 shared secrets and NIP-44 conversation keys go through `backend.ecdhX`; the conversation-key cache and `dispose()` zeroing are unchanged), `nip04.encryptToPubkey`/`decryptFromPubkey`, `nip44.getConversationKey`, and `createEventVerifier(backend)`; `nip59.unwrap` accepts `{ verify? }` defaulting to `verifyEvent`.
- `nostr_core_ecdh_x` in the shared C core (vendored libsecp256k1 ECDH module enabled in the iOS podspec, Android CMake, wasm and host-test builds) and `nk_core::nips::ecdh::shared_x` — the x coordinate of the ECDH shared point, verified byte-for-byte by the shared `vectors/ecdh.json` (46 cases: all NIP-44 `get_conversation_key` spec rows cross-checked via HKDF, fixed-seed random pairs, and invalid inputs).
- `nostr-wasm`: `nostr_ecdh_x` export making `NostrWasm` a full `NostrBackend`; `NOSTR_ABI_VERSION` is now 4. The wasm is built reproducibly in a pinned container image (rust:1.99.1-slim by digest, binaryen 132 verified by SHA-256, `-ffile-prefix-map`) and committed as `src/nostr_wasm.wasm` (79,744 B / 32,755 B gzip); `NOSTR_WASM_INTEGRITY` (`src/integrity.ts`) is the SRI hash for `fetch(url, { integrity })` checks. CI and the publish pipeline rebuild the wasm and `git diff --exit-code` both artifacts, so the published tarball ships exactly the committed bytes.
- `nostr-native`: `HybridNostrNative::ecdhX` via the Nitro spec, making the native adapter a full `NostrBackend`. `nostr_native.h` is now the stable public C interface: `NOSTR_NATIVE_ABI_VERSION 2`, `nostr_native_abi_version()`, and `nostr_native_ecdh_x` (1/0, documented argument lengths, caller-wipes secret inputs, existing global context).
- `NostrSigner.unwrapGiftWraps?(events)` — optional batch DM unwrapping (`nips/nip59`): `KeysSigner` implements it by unwrapping each event, so one corrupt wrap yields an `Error` entry and the batch continues; `client.dm` uses it in batches of 50 when present and falls back to per-event unwrap otherwise, with identical results and ordering.
- `nips/nip47` — the Nostr Wallet Connect **client** (`@qntx/nostr/nips/nip47`): `parseConnectionUri` (`nostr+walletconnect://`, `wss://` relays, `ws://localhost` allowed), `parseInfoEvent` (kind 13194, `encryption`/`extensions` tags), `encodeRequest`/`decodeResponse` (kinds 23194/23195, NIP-44 only, full response validation), typed request/result/error unions, and `NwcError`. nk-core mirrors the surface in `nips::nip47` (`parse_connection_uri`, `parse_info_event`, `decode_response_payload`, always compiled) and both sides run the shared `vectors/nip47.json`. A cross-test exercises our client against `@getalby/sdk`'s `NWCWalletService` over the in-memory relay for `get_info`, `get_balance`, `pay_invoice` and an error arm.
- `nk`: Blossom on `http::HttpClient` — `upload`/`check_upload`/`list`/`delete`/`mirror`/`blob_exists`/`get_blob` (BUD-01/02/04/06, hash-verified descriptors and blobs), NIP-B7 `heal_blob_url` and `upload_to_servers`.
- `nk-core`: Blossom codecs — `BlobHash`, `Server`, `BlobDescriptor`, kind-24242 `Authorization`, `authorization_header` and the kind-10063 `ServerList`, verified by the new shared `vectors/blossom`.
- `nk`: `http` feature — `http::HttpClient` (hyper-util + rustls/ring + webpki-roots, never follows redirects, whole-exchange timeout, response-size cap) with NIP-11 `relay_information` and NIP-05 `nip05_document`/`nip05_profile`/`verify_nip05`; `testing::MockHttp` and `MockRelay::set_information` under `test-util`.
- `nk-core`: NIP-11 `RelayInformation`/`Limitation` and NIP-05 `Nip05Address`/`Nip05Document`/`Nip46Discovery` codecs, verified by the new shared `vectors/nip05` and `vectors/nip11`.
- `nk`: NIP-46 `nip46::RemoteSigner` (`connect`/`attach`/`nostr_connect`, `auth_url` challenges, `switch_relays`, `logout`) implementing `NostrSigner`; `nk-core` gains `Method::{SwitchRelays, Logout}`, `ClientMetadata`, `Request::{connect, sign_event}` and `parse_switch_relays`.
- `nk`: `client::Client` — `RelayPool` + gossip routing + an `EventStore` behind one handle, with NIP-77 `sync`/`sync_with` and NIP-17 private messages through any `NostrSigner`; `gossip::Gossip` NIP-65/10050 routing and `RelayPool::{fetch_routed, subscribe_routed}`; `RelayPool` multi-relay fan-out.
- `nk`: NIP-77 `Relay::reconcile(filter, items) -> Reconciliation { have, need }` over the `negentropy` crate (60 000-byte frame limit, `NEG-ERR` → `Error::Refused`, `auth-required:` retries through the NIP-42 path).
- `nk`: NIP-42 auth (`RelayOptions.signer`, one kind-22242 `AUTH` per challenge with one-shot request retry) and NIP-45 `Relay::count`.
- `nk-core`: `NostrSigner` object-safe async signer trait (`public_key`/`sign_event` required, NIP-44/NIP-04 with `Unsupported` defaults), `Keys` implements it under `os-rng`; `EventBuilder::auth`.
- `nk` (`crates/nk`) — the SDK crate: `Relay` (single-relay client with lazy connect, WebSocket ping liveness, and jittered exponential-backoff reconnect replaying open `REQ`s), `Subscription` (a `Stream` ended by `EOSE`/`CLOSED`/lag/`close()` and sending `CLOSE` on drop), `fetch`/`publish`/`status`/`close`, and `testing::MockRelay` behind `test-util`.
- `nk-store` (`crates/nk-store`) — the synchronous `EventStore` trait (`put`/`put_many`/`get`/`query`/`count`/`negentropy_items`/`remove`/`clear` with `PutOutcome` semantics), `MemoryStore`, and `SqliteStore` behind the `sqlite` feature; a shared private `policy` module keeps insertion/deletion rules identical across backends, and the SQLite schema is byte-identical to the TS store so files are interchangeable.
- `nk-core` (`crates/nk-core`) — the owned Rust implementation of the protocol: a `no_std + alloc`, platform-neutral, sans-IO leaf crate covering the core types and every NIP codec of the TypeScript surface; features gate optional dependencies only (`nip04`, `nip44`, `nip49`, `os-rng`, `clock`, `std`). One `#[non_exhaustive]` error enum per module, one RNG-taking function per operation, no third-party types in public APIs beyond `rand_core` traits and `serde` impls. Shared vectors and the seeded differential streams run on both languages with zero divergence; crates are versioned lockstep with the npm packages and published from release tags.

### Removed

- **BREAKING:** `SigningBackend` and `SerializedEventVerifier` are deleted without aliases — implement `NostrBackend` instead (`verifySerialized` replaces the standalone serialized verifier).
- `crates/interop` and the rust-nostr divergence registry — the Rust implementation is now owned (`nk-core`), so the cross-library comparison harness is obsolete.

### Changed

- **BREAKING:** `nostr-wasm` ABI bumped to 4 (`nostr_ecdh_x` added); a wasm built for ABI 3 is rejected by `NOSTR_ABI_VERSION` checking.
- **BREAKING:** `nostr_native.h` ABI bumped to 2 (`nostr_native_abi_version()`, `nostr_native_ecdh_x`); consumers should call `nostr_native_abi_version()` before dispatch.
- `nostr-wasm` publishes the committed reproducible wasm — the publish job packs the committed artifact after a reproducibility rebuild-and-diff gate instead of rebuilding on the release runner, so the published module always matches `NOSTR_WASM_INTEGRITY`.
- **BREAKING:** `@qntx/nostr` empty filter lists are rejected both on the wire and in developer-supplied `Filter` objects — `ids`/`authors`/`kinds`/`#x` may no longer be `[]`. `parseWireFilter` throws `MessageError`; `canonicalizeFilter`/`filterFingerprint`/`matchFilter`/`getFilterLimit`/`encodeClientMessage`/the event stores throw the new `FilterError`. The "empty set matches nothing" semantics are gone.
- **BREAKING:** `nk-core` `Filter::{ids, authors, kinds, tag}` are now fallible — `Result<Self, filter::Error>` with `EmptyList { field: Field }` and `InvalidTagValue { letter }` (non-hex `#e`/`#p` caller values); wire deserialization rejects empty lists.
- **BREAKING:** `@qntx/nostr` protocol text accepts lowercase hex only — uppercase hex in event tag values, wire filters (`REQ`/`COUNT`/`NEG-OPEN`), relay and client messages (`OK` ids, `NEG-*` hex), NIP-05 and NIP-11 documents, NIP-46 URIs and RPC results, and Blossom descriptors and blob URLs is now an invalid value, handled like any other invalid value of that field (the tag is skipped, the filter or message is rejected, the document field is dropped, the URI is rejected). Nothing lowercases protocol text. Typed API arguments (`assertHex32`-checked parameters, `Keys`/`PublicKey`, NIP-19 encoders, developer-supplied `Filter` objects, gossip lookups) are unchanged — they still accept any case and normalize once at the boundary.
- `nk-core`: protocol-text codecs are strict — `PublicKey::from_wire_hex`/`EventId::from_wire_hex` (lowercase only) are the wire decoders used across event/tag/message/filter/NEG-77/NIP-05/NIP-11/NIP-46/Blossom parsing and `Coordinate::from_wire_str`; `from_hex`/`FromStr` stay case-insensitive for caller-supplied values.
- **BREAKING:** `@qntx/nostr` canonicalization is now ASCII-only — whitespace trimming on protocol and caller tokens is ASCII whitespace (TAB, LF, FF, CR, SPACE) instead of JS `String.prototype.trim`/regex `\s`; case folding of protocol tokens and identifiers is ASCII (`lowerAscii`), so NIP-98 `Nostr` scheme whitespace and method compare, NIP-57 bolt11/lnurl, NIP-21 `nostr:`/`nsec1` prefixes, NIP-05 identifiers, and Blossom URI/hostname checks no longer accept Unicode whitespace or non-ASCII case variants. NIP-05 `names` keys must already match the lowercase local-part grammar `[a-z0-9._-]+`; any other key is skipped (no folding, so no collision or order dependence). NIP-51 mute words stay Unicode lowercase (natural-language text).
- `nk-core`: the JS-whitespace class is kept only for NIP-27 — `trim_js` is removed and `is_js_whitespace` is scoped to nip27's URL-run stop set; NIP-05/NIP-46/Blossom/NIP-98 use `trim_ascii`/`is_ascii_whitespace`, and NIP-05 `names` keys are grammar-checked (`[a-z0-9._-]+`) with non-matching keys skipped instead of folded — the `Object.entries`-order `DocumentVisitor`/`OrderedEntries` machinery is replaced by a `serde_json::Value` parse.
- **BREAKING:** `@qntx/nostr` `parseContent` follows the shared NIP-27 scanner rules — a hand-written tokenizer with no regex alternation, JS `\s`, or `iu` folding. Observable changes: URL runs stop at Unicode `White_Space` (U+0085 NEL now stops a run, U+FEFF no longer does — the reverse of before), and keyword/charset matching is ASCII-only so non-ASCII lookalikes like `noſtr:` or `lnbc1K…` no longer fold into tokens.
- `nk-core`: the same scanner replaces the JS-emulating tokenizer — `fold` (U+212A/U+017F), `is_js_whitespace` and the invoice `\d+` backtracking are removed (`nips/util.rs` deleted); the invoice splits at the run's last `1`, and the hashtag run is maximal with a 1–42 length validation.

- `@qntx/nostr`: NIP-11 `pubkey` and `self` are kept only as lowercase 64-hex public keys; other values are dropped like wrong-typed fields. `parseRelayInformation` is exported.
- Vector cases whose input is non-canonical JSON (duplicate keys, non-integral number spellings, `-0`) now carry `"nonCanonicalJson": true`; Rust rejects those inputs while `JSON.parse` accepts them — the single permitted platform difference.

## [0.14.0] - 2026-10-15

### Changed

- **BREAKING:** `Nip46Signer` no longer takes a raw client secret key — `Nip46SignerOptions.clientSecretKey` is replaced by the required `clientSigner: NostrSigner`, which signs kind-24133 request events and encrypts/decrypts the NIP-44 RPC payloads (the signer must implement `nip44Encrypt`/`nip44Decrypt`; construction rejects one that does not). The response event from `signEvent` is verified against the request (`signedMatchesUnsigned` + `verifyEvent`), and `fromNostrConnectURI` compares `clientSigner.getPublicKey()` with the URI's client pubkey. `fromBunker` is now `async` (the client public key comes from the signer). Migrate with `clientSigner: new KeysSigner(Keys.fromSecretKey(secretKey))` — generate/persist the key as before, e.g. `Keys.generate().secretKey.toHex()`.

## [0.13.0] - 2026-10-12

### Added

- `@qntx/nostr-native`: the React Native crypto backend — a Nitro C++ HybridObject over vendored libsecp256k1 v0.8.0 (MIT) exposing `verifySerialized` (`SerializedEventVerifier` for `createEventVerifier`) and `signing` (`SigningBackend` for `Keys.fromSecretKey`/`Keys.generate`), iOS and Android. The package may only import `@qntx/nostr/core`. Moved from Meowl's `@meowl-social/nostr-crypto` and relicensed MIT OR Apache-2.0; the host C suite compiles the core with ASan+UBSan and runs the shared `vectors/bip340/official.csv` cases. The C API is `nostr_native_*` and every vendored libsecp256k1 symbol is prefixed `nostr_native_secp256k1_`, so the module links cleanly next to other copies of the library in the same app binary.
- `@qntx/nostr`: `randomBytes` exported from `@qntx/nostr/core` (the same Web Crypto–backed helper key generation uses internally).

### Changed

- **BREAKING (internal):** `@qntx/nostr-wasm` is now built from the shared libsecp256k1 C core in `packages/nostr-native/cpp` (`nostr_core.c`), compiled for wasm32 with clang — the Rust `crates/wasm` crate is removed. Verification and signing are faster and the artifact is smaller (≈72.6 kB raw / ≈30 kB gzip, down from ≈225.5 kB / ≈81.6 kB). The byte ABI is version 3 and adds `nostr_init(seed32)` (context randomization, called by the loader with fresh randomness at instantiation) — internal to the package; the public JS API is unchanged.

- **BREAKING:** the self-maintained Rust protocol crates are retired. `nk` (and the earlier `nk-core`/`nk-nips`) is removed and is no longer published; Rust consumers should use the [rust-nostr](https://crates.io/crates/nostr) crates from crates.io instead. `crates/nk-wasm` moved to `crates/wasm` (`qntx-nostr-wasm`, unpublished) and now depends only on `secp256k1` and `sha2`; `crates/nk-vectors` moved to `crates/interop` (`qntx-nostr-interop`, unpublished) and replays the shared vectors and differential streams against rust-nostr, with known divergences tracked in `crates/interop/divergences.json`. The wasm ABI exported symbols were renamed `nk_*` → `nostr_*` and the ABI version bumped to 2 — this is internal to `@qntx/nostr-wasm`; its JS API is unchanged.
- **BREAKING:** `isRegularKind` now returns `true` for every kind below 10000 except 0 and 3 (NIP-01), so kinds 45–999 — including the defined 62, 64 and 818 — are classified as regular, matching `classifyKind` and rust-nostr/nostr-tools.
- **BREAKING:** `matchFilter` `#e`/`#p` conditions now compare the event's tag value verbatim and canonicalize only the filter values to lowercase — an event whose `e`/`p` tag carries uppercase hex no longer matches, like a relay. The memory, SQLite and IndexedDB event stores use the same semantics.
- **BREAKING:** NIP-05 identifiers, NIP-21 `nostr:` URIs and the NIP-27 content scanner use ASCII-only case-insensitive matching — the regex `i` flag is gone where it would Unicode-fold, so `noſtr:` (U+017F) and `lnbc1K…` (U+212A) are no longer accepted.
- **BREAKING:** NIP-19 `nprofile`/`nevent`/`naddr` encoding emits TLV entries in ascending type order (`0` special, `1` relays, `2` author, `3` kind), matching the NIP-19 examples; relays within a type keep input order. Decoding is unchanged; previously emitted strings still decode identically.
- **BREAKING:** existing `IndexedDbEventStore` and `SqliteEventStore` databases are reset on upgrade. Each backend keeps exactly one schema version (IndexedDB 5, SQLite `user_version` 2); opening a database at any other existing version drops every store table/object store and recreates the current schema. The stores are caches of relay data, so nothing user-owned is lost; the IndexedDB v1–v4 migration ladder and the SQLite "unsupported schema version" error are removed.
- **BREAKING:** `useWebSocketImplementation`/`getWebSocketImplementation` and the module-level WebSocket singleton are removed — a `Relay` resolves `opts.websocketImplementation ?? globalThis.WebSocket` at construction time and throws `RelayConnectionError` when neither exists. Pass `websocketImplementation` in `Relay`/`Pool`/`Client` options where a global is unavailable.
- **BREAKING:** `WasmPoisonedError` moved from `@qntx/nostr/core` to `@qntx/nostr-wasm` (`import { WasmPoisonedError } from "@qntx/nostr-wasm"`). A throwing event verifier now marks the `Relay` verifier dead, emits a single `verifiererror` event, drops all later `EVENT` frames, and no longer surfaces as an uncaught exception from socket listeners.
- **BREAKING:** the NIP-04 helpers follow the NIP-44 data-first convention: `nip04.encrypt(plaintext, sharedSecret)`, `nip04.decrypt(payload, sharedSecret)`, `nip04.encryptToPubkey(plaintext, secretKey, peerPubkey)` and `nip04.decryptFromPubkey(payload, secretKey, peerPubkey)`. The old secret-key-first `encrypt`/`decrypt` and `encryptWithSharedSecret`/`decryptWithSharedSecret` are gone, and secret keys are `Uint8Array` only (hex strings are no longer accepted).
- **BREAKING:** `parseRelayMessage` accepts only the exact 3-element `["NEG-ERR", <subscription id>, <reason>]` form of NIP-77; a fourth element is now rejected.
- **BREAKING:** `subscriptionToAsyncIterable` no longer takes an `includeEose` option; `EOSE` never auto-closes the stream.
- **BREAKING:** subscription callback properties are camelCase everywhere — `onevent` → `onEvent`, `oneose` → `onEose`, `onclose` → `onClose`, and `receivedEvent` → `onEventSeen` — across `SubscribeOptions`, `SubscriptionHandlers`, `PoolSubscribeOptions`, `fanIn`, `Client.subscribe`/`Client.dm` options, `Nip46Signer.subscribe` options, loaders, and testing helpers. No aliases are kept.
- `validateAuthEvent` (NIP-98) now rejects auth events carrying more than one `u` or more than one `method` tag instead of matching the first.
- `@qntx/nostr-wasm` throws `CryptoError("wasm scratch allocation failed")` when `nostr_buffer` returns NULL after a failed `memory.grow`, instead of writing at address 0 and corrupting linear memory.
- Internal: the nostr-tools `scripts/parity/cross-check.ts` script is removed; vector parity is covered by `crates/interop`.
- `Relay.subscribe` and `Relay.count` now throw `MessageError("duplicate subscription id: …")` synchronously when a caller-chosen `id` shadows an in-flight REQ or COUNT on the same relay; previously the second request silently replaced the first on the wire and starved the first waiter.
- `MemoryIndex`/`MemoryEventStore`/`ReactiveEventStore` queries pick the smallest of the kind/author/tag indexes and merge pre-sorted buckets, so bounded lookups no longer scan the whole index (a `kinds[1]` query over 100k events drops from tens of milliseconds to tens of microseconds). Every single-letter `#x` tag is now indexed, not only `#e`/`#p`. `matchFilter` compiles each filter once (per object identity), `validateSignedEvent` caches validated identities, and `hasLoneSurrogate` scans code units instead of code points.
- `decryptPrivateTags` (NIP-51) now rejects decrypted private-tag plaintext containing lone UTF-16 surrogates (`\ud800`-style escapes `JSON.parse` accepts) with `EventValidationError("invalid NIP-51 private tags")` (N10).
- `parseBolt11` (NIP-57) ignores the `x` expiry field when its value exceeds 2^53−1 (where a JS number loses precision) and keeps the 3600s default (N8).
- Internal: `crates/interop` is now a standalone Cargo project — `Cargo.toml`/`Cargo.lock`/`rust-toolchain.toml`/`rustfmt.toml`/`clippy.toml`/`deny.toml` moved under it and the root workspace manifest and `.cargo/config.toml` are gone; the repository root has no Rust files. `bun run test:parity` runs cargo inside `crates/interop`.
- Internal: every entry in `crates/interop/divergences.json` now carries an adjudicated `side` (`rust-nostr`, `platform`, or `unspecified`) with a spec-citing `reason`. `core.filter.limit` and `core.url.normalize` have no comparable rust-nostr API and are recorded `rust: null` in `parity.json` instead of being compared.

### Fixed

- `nip46.decodeNip46Request`/`decodeNip46Response` reject JSON payloads containing lone surrogates (`\ud800`-style escapes `JSON.parse` accepts but serde_json rejects), reporting `invalid NIP-46 request/response JSON` (N10).
- `nip46.parseNostrConnectURI` no longer echoes the input URI in the `invalid nostrconnect URI` error — the URI may carry the handshake `secret` (N11).
- `Relay.fetch` no longer leaves an armed timeout behind when `subscribe` throws synchronously (e.g. an invalid caller-chosen `id`): the rejection now propagates without a stray timer that would later touch a dead binding.
- `Relay.subscribe` with an already-aborted `AbortSignal` no longer registers the subscription or emits a `REQ`/`CLOSE` on the wire; `closeAll` drains subscriptions re-registered from inside `onclose` callbacks instead of leaving them as invisible zombies, and an attachment closed by a sibling's `receivedEvent` callback is no longer notified for that same event.
- `Client.shutdown()` closes the relay pool before draining the persistence queue, so live subscriptions can no longer refill the queue and keep `shutdown()` waiting forever; events ingested after shutdown are not queued for persistence.
- `subscriptionToAsyncIterable` resolves concurrent `next()` calls in call order via a waiter queue — a second pending `next()` no longer starves the first — and close/error now settle every pending `next()`.
- `IndexedDbEventStore.remove`/`clear`/`setOutboxBound` run through the same snapshot/restore write-transaction path as `putMany`: an aborted or failed transaction restores the in-memory deletion/replaceable mirrors so RAM can no longer diverge from the database (phantom deletions or resurrections), and `onabort` settles the write instead of hanging. Concurrent `open()` calls now share a single in-flight connection open.
- `ReactiveEventStore`: a subscriber that writes on every notification can no longer starve the microtask queue — the flush loop is bounded per turn and reschedules with a loud `reportError`; a malformed relay URL passed to `add`/`markSeen` is skipped for `seenOn` bookkeeping instead of throwing mid-ingest.
- `DataLoader` no longer evicts a newer in-flight entry when an older request for the same key settles after `clear()`.
- `subscribePrivateMessages` (NIP-17) releases the abort listener if `pool.subscribe` throws, and a wrap whose unwrap fails is now marked processed so its buffered relay receipts flush instead of pinning `pendingUrls` forever.
- Testing: `FakeSocket.send` throws `InvalidStateError` while `CONNECTING` like a browser WebSocket, and `FakeRelayCore` latency-delayed sends are cancelled when the socket detaches so they no longer reach a closed transport.

## [0.12.1] - 2026-10-10

### Fixed

- `@qntx/nostr` 0.12.0 was never published: its publish job ran Bun's built-in test runner instead of the package's `vp test` script and two runner-dependent `DelegatedSigner` tests failed (#242). 0.12.1 publishes every package and crate in lockstep with the 0.12.0 changes; `@qntx/nostr-wasm` 0.12.0 (peer `^0.12.0`) is satisfied by `@qntx/nostr` 0.12.1.

## [0.12.0] - 2026-10-10

### Added

- `DelegatedSigner`: a `NostrSigner` backed by a `NostrKeyOperations` key holder (`getPublicKey`, `signEventId`, optional `sharedSecret`) for wallets, NFC cards, and secure stores that never expose the secret. Signatures are BIP-340-verified before returning; NIP-44 conversation keys are derived via the new `nip44.getConversationKeyFromSharedSecret` and cached per peer; NIP-04 uses the new `nip04.encryptWithSharedSecret`/`nip04.decryptWithSharedSecret` with no cache; shared secrets are wiped after each use, and `dispose()` zero-fills the cache and makes later calls reject with `SignerDisposedError` (#223).
- `KeysSigner.dispose()`: zeroizes the wrapped secret key and every cached NIP-44 conversation key; all later signer calls reject with the new `SignerDisposedError`. `KeysSigner` also now wipes the per-call secret-key copies used by NIP-04 and conversation-key derivation (#211).
- `nk-nips` `nip21` feature: `NostrUri` (`parse`/`as_str`/`entity`/`into_entity`, `Display`, `FromStr`) and `is_nostr_uri` — the NIP-21 `nostr:` URI scheme over the NIP-19 codec, verified against the new `vectors/nip21/uri.json` cases by both languages. NIP-19 also gains a seeded differential stream (`nip19.codec` in `scripts/parity/diff.ts` and `nk-vectors`' diff replay) covering random pointers, corrupted bech32, and mutated inputs.
- `nk-nips` `nip04` feature: NIP-04 legacy encrypted direct messages — `SharedSecret` (`derive`, `from_bytes` for external key holders) plus `encrypt_with_iv`/`encrypt_with_rng`/`encrypt` (the last under `os-rng`) and `decrypt` over AES-256-CBC with the unhashed ECDH x coordinate, PKCS#7, and lossy UTF-8. Decryption reports only two errors — missing `?iv=` split and a generic invalid-payload — matching TS. Verified by both languages against the generated `vectors/nip04/codec.json` cases (fixed-IV byte-exact encryption, failure shapes, non-liftable peer keys).
- `nk-nips` `nip49` feature: NIP-49 `ncryptsec` secret-key encryption — `KeySecurity`, `EncryptOptions` (builder for `log_n`/`key_security`), `encrypt_with`/`encrypt_with_rng`/`encrypt` (the last under `os-rng`), and `decrypt` returning `Decrypted { secret_key, key_security }`. scrypt (`r=8`, `p=1`, `dkLen=32`) over the NFKC-normalized password derives the XChaCha20-Poly1305 key with the key-security byte as AAD; `decrypt` rejects `log_n > max_log_n` before scrypt runs, and every intermediate — the normalized password, the scrypt output, the decoded payload — is zeroized. Verified by both languages against `vectors/nip49/official.json` (the spec examples), the generated `vectors/nip49/codec.json` (NFKC-equivalent passwords, every key-security byte, deterministic `encrypt_with` equality, and all failure shapes), and `vectors/nip49/max-logn.json`.
- `nk-core`: `Tag::custom(name, values)` — an infallible constructor that is non-empty by construction because the name element is required (used by `nk-nips`' NIP-13 nonce and NIP-42 auth tags).
- `nk-nips` `nip13` feature: NIP-13 proof of work — `pow` (leading zero bits of an `EventId`) and `PowMiner`, the sans-IO counterpart of `minePow` that takes the current time and a per-call attempt budget, pauses the SHA-256 state before the nonce digits, and clones it per attempt. Verified against `vectors/nip13/codec.json` (leading-zero-bit boundaries plus fixed-`now` mining cases reproduced nonce-for-nonce by both languages).
- `nk-nips` `nip42` feature: NIP-42 relay authentication — `auth_event(&RelayUrl, challenge)` building the kind-22242 template with normalized relay tag, and `is_auth_required` for `auth-required:` CLOSED reasons. Verified against `vectors/nip42/codec.json`.
- `nk-nips` `nip98` feature: NIP-98 HTTP auth — `auth_event` (kind-27235 template with `u`/`method`/`payload` tags), `token` and `authorization_header` (standard base64 of the wire-order event JSON), `unpack_token` (optional `Nostr` scheme, missing `=` padding accepted, TS error messages mirrored), and `validate_auth_event` with `DEFAULT_MAX_SKEW_SECS`. Verified against `vectors/nip98/codec.json` (deterministically signed events via a fixed BIP-340 aux).
- `nk-nips` `nip59` feature: NIP-59 gift wrap — `Rumor` (`createRumor`/`rumorToJson`/`parseRumor` counterparts), `Timestamps`/`RandomScope`/`WrapOptions`, the local-key flow `seal_with_rng`/`gift_wrap_with_rng`/`wrap_with_rng`/`unwrap` (OS-entropy `seal`/`gift_wrap`/`wrap` under `os-rng`), and the pure steps `seal_template`/`check_gift_wrap`/`parse_seal`/`open_rumor` for remote-signer composition. Random offsets use the same big-endian-u32 rejection sampling as TS, unwrap mirrors the TS check order and `Nip59Error` messages, and every draw (timestamp offset, ephemeral key, NIP-44 nonce, BIP-340 aux) comes from the caller's `CryptoRng` in the documented order.
- `nk-nips` `nip17` feature: NIP-17 private direct messages — `Recipient`/`ReplyTo`/`ChatMessageOptions`, `chat_message_rumor` (kind-14 rumor with `p` tags, unmarked reply `e` tag, `subject`), `wrap_direct_message_with_rng`/`wrap_direct_message` (sender copy first, recipients deduplicated by public key, NIP-59 errors propagated per copy), `normalize_recipients`, and the kind-10050 DM relay list (`parse_dm_relay_list`, `dm_relay_list_tags`, `dm_relay_list`). Verified against `vectors/nip17/codec.json` replayed byte-for-byte under the recorded entropy stream.
- `nk-nips` `nip44` feature: NIP-44 v2 payload encryption — `ConversationKey` (`derive`, `from_shared_secret`, `from_bytes`, `to_bytes`), `MessageKeys`, `calc_padded_len`, `encrypt_with_nonce`/`encrypt_with_rng`/`encrypt` (the last under `os-rng`), and `decrypt`/`decrypt_with_max_len` under `DEFAULT_MAX_PAYLOAD_CHARS`. The MAC is verified in constant time before decryption, the extended u32 length prefix is used at ≥65536 bytes, and all key material and scratch buffers are zeroized. Verified by both languages against `vectors/nip44/official.json` (every section), the new `vectors/nip44/extended.json` spec-text boundary cases, and generated `shared-secret.json` cases proving `from_shared_secret(ecdh_x) == conversation_key`; a `nip44.v2` differential stream covers random plaintexts, keys, nonces, and corrupted payloads.
- `nk-nips` is now published to crates.io with the `nip04`, `nip13`, `nip17`, `nip19`, `nip21`, `nip42`, `nip44`, `nip49`, `nip59`, and `nip98` features (all default-off, each compiling independently).
- `finalizeEvent` and `signEvent` accept an optional 32-byte `auxRand` BIP-340 auxiliary randomness (default: a fresh `randomBytes(32)` draw) — the counterpart of nk-core `Keys::sign_event_with_aux`, for reproducible signatures in vectors and tests. Never reuse aux randomness in production.

### Changed

- **BREAKING:** `nip49.decrypt` now requires `opts.maxLogN` — an integer in `1..=22`. A payload whose `logn` exceeds the ceiling throws `Nip49Error` before scrypt runs, bounding memory use at `128 * r * 2^logn` bytes (#211).
- `nip49.decrypt` rejects key-security bytes other than `0x00`, `0x01`, or `0x02` and zero-fills the scrypt-derived key after use (NIP-49).
- `nip49.decrypt` rejects a decrypted secret that is not a valid secp256k1 scalar with `Nip49Error` (NIP-49 ruling N3 — a key that decrypts to `0` or `≥ n` can never sign or derive a conversation key).
- **BREAKING:** `nip98.getToken` encodes the signed event in canonical NIP-01 field order (`id`, `pubkey`, `created_at`, `kind`, `tags`, `content`, `sig`) and drops non-event properties from the signer's return value, so tokens are deterministic and byte-identical to nk-nips.
- **BREAKING:** `nip59` `WrapOptions.randomInt` is replaced by `randomBytes` — a single entropy stream feeding the ephemeral secret key, timestamp offsets (big-endian `u32` rejection sampling), the NIP-44 nonce, and the BIP-340 auxiliary randomness, in that order. Gift wraps are reproducible under an injected stream, matching the draw order of `nk-nips`' `*_with_rng` functions.
- `nip59.createGiftWrap` signs through `signEvent`'s `auxRand` parameter instead of an injected signing backend.

### Security

- `nip59.createGiftWrap` wipes the ephemeral secret key, its ephemeral-key candidate draws, and the NIP-44 conversation key after use; `signEvent`, `finalizeEvent`, and the `Keys` constructor wipe the secret-key copies handed to the `SigningBackend` after each call — reducing the lifetime of key material in memory.

### Fixed

- The version bump refreshes `Cargo.lock` again: bumpp runs `execute` without a shell, so the `&&`-chained `cargo update --workspace` never ran and the lockfile kept the pre-bump version. `sync-versions` now spawns the update itself and `check-version` fails lint when a workspace member's lockfile entry drifts.

## [0.11.0] - 2026-10-09

### Added

- `nk-core` is published to crates.io from this release on. The crate is a from-scratch implementation inside this repository and is unrelated to the old `nk` 0.3.x crates on crates.io.
- `nk-core` crate foundation: `no_std` + `alloc` error type, limits, internal hex codec, `Timestamp`, and `RelayUrl` — the Rust counterpart of `normalizeURL`/`normalizeRelayUrls`, verified byte-for-byte against the shared `vectors/core/url-normalize.json` cases by the new `nk-vectors` runner. The Hermes smoke test now runs the same vectors through the `whatwg-url` polyfill.
- `nk-core` event model: `Kind`/`KindClass` (every named `Kind` constant), `PublicKey`, `EventId`, `Signature`, `Tag`/`Tags`/`EventAddress`, `UnsignedEvent`/`Event`, canonical NIP-01 serialization and SHA-256 event ids, `cmp_newest_first`/`cmp_oldest_first`, and `ErrorKind::EventValidation` — parity-verified by the shared kind/tag/event/hex vectors in `nk-vectors`.
- `nk-core` keys, signing, and verification: `SecretKey` (zeroized on drop, `CryptoRng`-injected generation, `os-rng` convenience methods) and `Keys` with BIP-340 Schnorr signing (`sign_id_with_aux`, `sign_event_with_aux`/`_with_rng`/`sign_event`), `Signature::verify`, `Event::verify`, and `ErrorKind::Crypto` — parity-verified against `vectors/core/event-sign.json` and the official `vectors/bip340/official.csv` rows.
- `nk-core` filters: `SingleLetterTag`, `Filter` (chainable builders, set semantics, `matches`/`matches_any`, `limit_bound`, canonical serialization), and `fingerprint` — parity-verified by the shared filter vectors in `nk-vectors`.
- `nk-core` event builder: `ProfileMetadata`, `DeletionTarget`, and `EventBuilder` (`text_note`, `metadata`, `contacts`, `deletion`, `reaction`, `repost`, `generic_repost`, `tag`/`tags`, `build_at`/`build`) matching `EventBuilder` in `core/builder.ts` — parity-verified byte-for-byte against `vectors/core/builder.json`, including the NIP-18 repost content serialization.
- `nk-core` wire messages: `SubscriptionId` (1..=64 Unicode scalar values, RNG-injected generation), `CountHll`/`CountResult` (NIP-45), `ClientMessage`/`RelayMessage` with byte-identical `encode`, strict `parse`, and `ErrorKind::Message` — parity-verified by the shared message/count-hll vectors in `nk-vectors`.
- `nk-nips` crate: the `nips`-layer crate with the shared `Error`/`ErrorKind` and the `nip19` feature — the NIP-19 bech32 entity codec (`npub`/`nsec`/`note`/`nprofile`/`nevent`/`naddr`) with `decode`, `encode_*`, and pointer `to_bech32` — parity-verified by the shared `vectors/nip19` cases in `nk-vectors`.

### Changed

- `nk-core`: `SecretKey::to_secret_bytes` is replaced by the scoped accessor `SecretKey::with_secret_bytes`, which hands a zeroized-on-drop copy to a closure so no unwiped secret bytes escape the crate — a pre-release API change ahead of the first crates.io tag (#209).
- `nip19Decode` and the `nevent`/`naddr` encoders now require the kind TLV to be a NIP-01 kind (`0..=65535`); values above 65535 throw `Nip19Error` on both encode and decode (NIP-01/NIP-19).
- `nip19Decode` validates that an `nsec` payload is a valid secp256k1 scalar and throws `Nip19Error` otherwise (NIP-19).
- `assertSubscriptionId` counts Unicode scalar values (`[...id].length`), so astral characters count once per NIP-01's "chars" wording.
- `parseClientMessage` and `parseRelayMessage` now validate subscription ids (1..=64 scalar values) in both directions for every message type carrying one (NIP-01).
- `parseRelayMessage` requires the `OK` event id to be 64-char lowercase hex (NIP-01).
- `validateEvent`/`validateSignedEvent` reject `kind`/`created_at` that are not non-negative safe integers (`Number.isSafeInteger`) and `content` or tag values containing lone UTF-16 surrogates — both of which `JSON.parse` accepts but the Rust side cannot express (NIP-01).
- `parseClientMessage` wire filters require safe integers for `since`/`until`/`limit`/`kinds`, matching the `2^53-1` bound enforced by `nk-core` (NIP-01).

- `matchFilter` and the local event stores (memory, SQLite, IndexedDB) ignore multi-letter `#` keys, matching NIP-01's single-letter tag conditions; the SQLite fallback path for them is removed (NIP-01).
- `canonicalizeFilter` drops unknown non-`#` keys and multi-letter `#` keys, keeping only the NIP-01 known fields plus single-letter tag conditions (NIP-01).
- `canonicalizeFilter` now deduplicates every list so semantically equal filters share one `filterFingerprint` (NIP-01).
- `getFilterLimit` counts unique ids/authors/kinds/`#d` values after deduplication (NIP-01).
- `encodeClientMessage` canonicalizes the filters of `REQ`, `COUNT`, and `NEG-OPEN` before encoding; `parseClientMessage` validates wire filters per NIP-01 (64-hex `ids`/`authors` normalized lowercase, `kinds` in 0..=65535, non-negative `since`/`until`/`limit`, string `search` and `#<letter>` value arrays), lowercases `ids`/`authors`/`#e`/`#p`, and drops multi-letter `#` keys — malformed filters raise `MessageError` (NIP-01).
- `EventBuilder.metadata` emits `ProfileMetadata` keys in declaration order (name, display_name, about, picture, banner, website, nip05, lud06, lud16) regardless of the input object's key order, matching `nk-core`'s `ProfileMetadata` serialization (NIP-01).
- Rust toolchain and workspace MSRV (`rust-version`) moved to 1.99.
- `@qntx/nostr-wasm` now ships `nk_wasm.wasm` built on `nk-core` with its own versioned byte ABI (`nk_*` exports, zero imports, single scratch buffer); `wasm-bindgen` and its CLI are gone. The public API (`loadNostrWasm`, `NostrWasm`, `WasmPoisonedError`, sync call model, browser export) is unchanged.

### Fixed

- `Tag.e`/`Tag.p` now keep NIP-10/NIP-02 positional semantics: a present later slot (marker, pubkey, petname) pads earlier absent slots with `""` instead of shifting into them (e.g. `Tag.e(id, undefined, "root")` now emits `["e", id, "", "root"]`, not `["e", id, "root"]`). Emitted tags change only for callers that skipped an earlier optional position.

## [0.10.1] - 2026-10-08

### Fixed

- `@qntx/nostr-wasm` is published by CI through npm trusted publishing; the 0.10.0 publish job checked the wrong export and the version was published by hand (#199).

## [0.10.0] - 2026-10-08

### Added

- `@qntx/nostr-wasm`: the WebAssembly cryptography backend, published as its own package next to `@qntx/nostr` (#194).
- `FakeRelay.matchingLiveSubscribers(event)` in `@qntx/nostr/testing`: the number of subscriptions whose initial dump ended with EOSE and whose filters match the event (#184).

### Changed

- **Breaking:** the WASM acceleration layer moved out of `@qntx/nostr` into a dedicated `@qntx/nostr-wasm` package — replace `import { loadNostrWasm } from "@qntx/nostr/wasm"` with `import { loadNostrWasm } from "@qntx/nostr-wasm"`. `@qntx/nostr` no longer ships a `.wasm` file and no longer needs a Rust toolchain to build or publish. `WasmPoisonedError` stays exported from `@qntx/nostr/core` (#194).
- The TypeScript side is now a `packages/*` monorepo: `@qntx/nostr` at `packages/nostr`, `@qntx/nostr-wasm` at `packages/nostr-wasm`; versioning stays lockstep across both packages and the Cargo workspace (#194).
- Licensed under MIT OR Apache-2.0 (previously MIT); the repository moved to `github.com/qntx/nostr` (#184).
- `@qntx/nostr` declares `sideEffects: false` now that it ships no `.wasm` asset (#194).

## [0.9.0] - 2026-10-03

### Removed

- **Breaking:** `mergeFilters` — it narrowed rather than unioned when inputs constrained different fields and had no internal callers (#174).
- **Breaking:** `markVerified` and `markUnverified` are no longer exported from `@qntx/nostr/core`; marking externally could bypass signature verification (#179).

### Changed

- **Breaking:** `classifyKind` no longer returns `"unknown"`: NIP-01 leaves kinds 45–999 and 40000+ undefined and relays store them like regular events, so they classify `"regular"` (#177).
- **Breaking:** `ManualFetch`'s init type now declares `redirect: "manual"` — custom fetch adapters must forward it (NIP-05/NIP-11/Blossom must never follow redirects) (#173).
- **Breaking:** `Client.observe` and `Client.observeAll` throw `EventValidationError` for events that fail signature verification, instead of writing them into the index, gossip routes, and storage. `observeAll` is all-or-nothing.
- Runtime dependencies (`@noble/*`, `@scure/base`) use caret ranges so consumers can deduplicate them (#180).
- README no longer points at the intentionally untracked `docs/`; layering invariants and the dependency policy are recorded in `AGENTS.md` (#178).

### Fixed

- `fanIn` fires the aggregate `onclose` when a relay's subscription ends before another relay's connect fails; a subscription's last close reason is reported instead of the misleading "all relays failed", and any attach failure retires the URL instead of escaping as an unhandled rejection (#170).
- NIP-77: the initiator fails fast with `Nip77Error` on a protocol version mismatch instead of re-sending the version byte until `MAX_NEG_ROUNDS` (#171).
- A live subscription's reconnect `since` watermark clamps to the current wall clock, so one far-future `created_at` can no longer blank the feed after reconnect; the worst case is re-delivery, never loss (#172). `OutboxFeed.sync` applies the same clamp to its bound-derived `since`.
- Relays can no longer inject events into a subscription: an EVENT that does not match the subscription's filters is dropped before signature verification (silently — it does not count toward `invalidEventPolicy`).
- `SqliteEventStore` deletes tag rows explicitly instead of relying on `ON DELETE CASCADE`: expo-sqlite's `withExclusiveTransactionAsync` runs on a new connection where `PRAGMA foreign_keys` is off, so tag rows of replaced and deleted events leaked. A `tags(event_id)` index is added on open.
- `Nip46Signer.fromNostrConnectURI` rejects immediately on a pre-aborted signal (it previously never settled), ignores duplicate handshake responses, and closes the signer when the post-handshake `get_public_key` fails.
- `parseEventAddress` accepts only decimal kinds (`1e4`, `0x10`, `+1` were parsed as numbers).
- `parseRelayMessage` rejects COUNT replies whose `count` is not a non-negative safe integer.
- A stale relay's delayed `close` no longer evicts a newer relay for the same URL from the `Pool`.
- `Client.fetchEvents` and `Client.fetchEach` put each event into the reactive index once; additional relay deliveries record `seenOn` via `markSeen` instead of re-running the full put path (#175).
- Verify, sign, and storage `decidePut` paths no longer repeat structural event validation: an internal `serializeValidatedEvent` is used post-validation, and `decidePut` trusts the verified-event cache (#176).
- JSDoc drift: `GossipOptions.maxRelaysPerPubkey` documents first-N list order, and the facade header lists all published subpaths (#178).
- `tests/fan-in.test.ts` covers `fanIn`/`fetchRouted` completion interleavings directly (#181).

## [0.8.0] - 2026-10-03

### Changed

- **Breaking:** one event model for long-lived objects: `Pool` and `ReactiveEventStore` gain `on(type, listener)` like `Relay` and `Client`. `PoolOptions.onIdleRelaysClosed` / `onRelaySuspended` become `pool.on("idle", urls)` / `pool.on("suspend", { url, until })` (typed by `PoolEventMap`), and `ReactiveEventStore.onInsert` / `onRemove` become `store.on("insert" | "remove", listener)` (typed by `ReactiveEventStoreEventMap`). Per-operation callbacks (`subscribe`'s `onevent` / `oneose` / `onclose`, `fetch`'s `onevent`) are unchanged.
- **Breaking:** failure results carry the thrown `Error` instead of its message: `PoolPublishResult` / `PoolCountResult` `failed` variants have `error: Error`, `PoolFetchResult.end` `failed` is `{ type: "failed", error }`, `SyncSummary.persistFailures` maps ids to `Error`.
- **Breaking:** exported data and result types (NIP pointers and documents, relay/pool results, client, loader, gossip and storage results) are `readonly` with `ReadonlyArray` fields and `?: T | undefined` optionals. `BunkerPointer.secret` is optional.
- **Breaking:** `Pool.close(urls)` is split into `Pool.close()` (everything) and `Pool.closeRelays(urls)`.
- **Breaking:** a hashtag longer than 42 code points is now plain text instead of a hashtag block holding its first 42 code points.
- `Relay` is decomposed into cohesive internal units (subscription registry, OK/COUNT trackers, NIP-42 auth state); public behaviour is unchanged.
- `ReactiveEventStore` indexes query watches by kind, so an insert or removal only re-matches the watches that can contain its kind instead of every query watch.
- Async iteration over a subscription dequeues in O(1).

### Added

- NIP-17/59 disappearing messages: `WrapOptions.expiration` (and `SendPrivateMessageOptions.expiration`) adds an `expiration` tag to both the seal and the gift wrap, as NIP-17 recommends.
- NIP-59 ephemeral gift wraps: `WrapOptions.ephemeral` (and `SendPrivateMessageOptions.ephemeral`) produces `kind:21059`.

### Fixed

- A one-shot subscription with `closeOnEose` and `eoseTimeoutMs` now closes when the timeout synthesizes EOSE instead of hanging until a real EOSE.
- NIP-27 recognizes custom emoji shortcodes containing hyphens (`:my-emoji:`), which NIP-30 allows.

## [0.7.0] - 2026-10-03

### Removed

- **Breaking:** `ClientBuilder` and `Client.builder()`. Pass a `ClientOptions` object to `new Client(...)`.
- **Breaking:** NIP-96 (`@qntx/nostr/nips/nip96`). The spec is `unrecommended` in favor of NIP-B7 Blossom, which `@qntx/nostr/nips/blossom` implements.
- **Breaking:** `createOutboxFeed` (use `new OutboxFeed(...)`), `decodeNostrURI` (use `parseNostrURI` / `isNostrURI` from NIP-21), `markerOf`, `BUNKER_REGEX`, the `MutedEntity` type (mute lists use NIP-51 `MuteItem`), and the unreferenced `src/nips/index.ts` barrel.
- **Breaking:** the `Subscription` class is no longer exported; `Relay.subscribe` returns the `RelaySubscription` type. `ReactiveEventStore` no longer exposes `_version`, `_register`, or `_unregister`.

### Changed

- **Breaking:** `Relay` lifecycle callbacks `onnotice`, `onclose`, `onauth`, `onreconnect`, and `oninvalidevent` are replaced by `relay.on(type, listener)`, which returns an unsubscribe function and is typed by `RelayEventMap`. `Pool` registers its own bookkeeping through the same API, so user listeners can no longer overwrite it. `Client` replaces the `onstorageerror` option and property with `client.on("storageerror", listener)`.
- **Breaking:** `PoolPublishResult` and `PoolCountResult` are discriminated by `status` (`"ok" | "rejected" | "failed"`, and `"ok" | "failed"` for COUNT). `Pool.publishAny` resolves to the `"ok"` variant.
- **Breaking:** `PoolOptions` is derived from `RelayOptions` and `ClientOptions` from `PoolOptions`, so every relay option is accepted, and forwarded, at every layer. Exported option bags accept `undefined` for every optional property, and public methods take `ReadonlyArray` inputs.
- **Breaking:** NIP-65 `RelayListItem` is `{ url, marker }` with `RelayMarker = "read" | "write" | "both"`, so an item can no longer be neither read nor write.
- **Breaking:** NIP-57 `validateZapReceipt` returns a discriminated `ZapReceiptValidation` (`{ valid: true, request, amountMsats }` or `{ valid: false, reason }`), and `makeZapRequest` rejects an `amount` that is not a positive safe integer.
- **Breaking:** `WasmVerifyPoisonedError` is renamed `WasmPoisonedError`; it is also raised by `sign` and `publicKey` on an aborted instance.
- **Breaking:** `Pool.publish`, `publishAny`, `fetchEach`, and `count` de-duplicate relay URLs after normalization and report the normalized URL.
- `signEvent` throws `EventValidationError` (not `CryptoError`) for a structurally invalid unsigned event. NIP-04 decoding failures throw `CryptoError`, NIP-19 `decode` wraps bech32 failures in `Nip19Error`, and NIP-21 `parseNostrURI` throws `Nip21Error`.
- Blossom `createAuthTemplate` / `createUploadAuth` accept `servers` to add BUD-11 `server` scoping tags, and `upload` / `checkUpload` accept a precomputed `sha256` so the blob is not hashed twice.
- `Relay` connection state is a single status plus a manual-stop flag instead of four overlapping booleans.
- `ReactiveEventStore` tracks the ids pinned by subscribed watches incrementally instead of rebuilding the set on every over-capacity insert.
- `OutboxFeed` persists live outbox bounds in one trailing write per second instead of one write per event.
- NIP-13 `minePow` serializes the event once per second and writes only the nonce digits per hash.
- The NIP-77 decoder reads through a cursor instead of allocating a view per byte.

### Fixed

- Two concurrent `Relay.publish` calls for the same event no longer reject the first with a timeout after the relay answered OK; the second call joins the in-flight publish.
- `Relay.fetch`, `Pool.fetch`, `Pool.subscribe`, `subscriptionToAsyncIterable`, `Relay.count`, NIP-77 sessions, and `subscribePrivateMessages` no longer leave an `abort` listener on a long-lived `AbortSignal` after they finish.
- NIP-77 varints are decoded and encoded arithmetically, so timestamps after 2038 and values above 2^32 round-trip.
- NIP-46 `parseBunkerURL` parses with `URL`, so secrets containing `+`, spaces, or other reserved characters round-trip through `toBunkerURL`.
- `Relay` no longer references `WebAssembly`, which threw a `ReferenceError` on Hermes when a custom verifier threw.
- Profile metadata parsing keeps only string-valued `ProfileMetadata` fields instead of passing arbitrary JSON through.
- NIP-59 timestamp randomization uses unbiased rejection sampling.
- `vp pack` without `WASM_PACK` no longer deletes the `./wasm.browser` export from `package.json`.

## [0.6.0] - 2026-10-02

### Added

- `ReactiveEventStore.onRemove(listener)`: synchronous listener for every physical index removal (NIP-09 tombstones, superseded replaceables, eviction), called after watch invalidation. Symmetric with `onInsert`; a throwing listener is isolated via `reportError`.
- `./wasm` gains a `browser` export condition: a fetch-only loader with no `node:` specifiers, so bundlers no longer externalize `node:fs/promises` / `node:url` for the browser. Node keeps the file-reading entry.

### Changed

- `watchEvent(id)` and `watchReplaceable(kind, pubkey, d)` are interned by key (lowercased id, `formatEventAddress`) like `watchQuery`: repeated calls return the same watch until it is unsubscribed and unregistered.
- The crypto WASM is built with `secp256k1`'s `lowmemory` tables and `wasm-opt -Oz`: 1,288,146 → 230,427 bytes raw, 1,152,812 → 99,814 bytes gzip (`verifyEvent` throughput about 1.3× lower). `build:wasm` enforces a 100 KiB gzip budget and requires `wasm-opt` (binaryen devDependency).

### Fixed

- A kind-5 deletion now invalidates the watches of the ids (`e`) and addresses (`a`) it targets, so a watch on an event absent from the index sees `isDeleted` change.

## [0.5.0] - 2026-10-01

### Changed

- **Breaking:** `Relay.fetch` resolves to a `RelayFetchResult` (`{ events, end }`) instead of a bare `Event[]`; `end` reports `eose`, `closed` (with the relay's reason), or `timeout`, and events received before a CLOSED or the deadline are kept. `Pool.fetch` keeps its `Event[]` shape and still merges whatever each relay delivered.
- `fanIn` (`Pool.subscribe`, `Client.subscribe`): a relay's CLOSED or connect failure now removes it from the pending-EOSE set without counting as an EOSE. The aggregate `oneose` fires only once every remaining relay ended and at least one actually EOSE'd; when every relay closed or failed before any EOSE, only `onclose` fires (with the last reason).
- `Relay.subscribe` no longer merges a new live subscription into a coalesced wire that already EOSE'd — the late subscriber gets its own REQ and a full replay instead of an empty synthesized EOSE.

### Added

- `Pool.fetchEach` and `Client.fetchEach`: one-shot fetch returning one `PoolFetchResult` per relay (`{ url, events, end }`, with `failed` when the connect or REQ itself errored). `Client.fetchEach` ingests events into the index with their relay URL in `seenOn` and persists them like `fetchEvents`.

## [0.4.1] - 2026-09-29

### Added

- `nip57`: `parseBolt11` decodes the `d` description (UTF-8; omitted on invalid input), the invoice `timestamp` (unix seconds), and `x` expiry (default 3600) into `Bolt11Fields`.

### Fixed

- `nip27`: invoices with an amount-bearing HRP (`lnbc10u1…`) were left as text because the tokenizer expected the `1` separator right after the currency code; the amount and multiplier are now part of the recognized prefix.

## [0.4.0] - 2026-09-29

### Changed

- **Breaking:** `nip27` `parseContent` is a rewritten single-scan tokenizer that returns a `ContentBlock[]` array instead of a generator, and `parseContentBlocks` is removed. `ContentBlock` references now carry `bare`, URLs keep the original substring (no normalization), media classification honors NIP-92 `imeta` MIME hints before path extensions, and new block types cover Lightning invoices (`invoice`) and opt-in bare bech32 references (`ParseContentOptions.legacyBech32`). Hashtags and URL boundaries now understand Unicode letters, CJK punctuation, and full-width forms.

## [0.3.1] - 2026-09-29

### Fixed

- `IndexedDbEventStore` no longer hangs when another tab holds an older-schema connection: an `onblocked` open now rejects with `StorageError("IndexedDB open blocked by another connection")` instead of never settling, and an opened store closes its connection on `versionchange` so a newer-version open elsewhere is never blocked by it. Operations on a connection that yielded this way reject with `StorageError("IndexedDB connection closed by a newer version")` instead of a raw `InvalidStateError`.

## [0.3.0] - 2026-09-28

### Added

- `SigningBackend` (`@qntx/nostr/core`, also re-exported from the package root): a `{ publicKey, sign }` BIP-340 backend bound to `Keys` via `Keys.generate(backend)` and `Keys.fromSecretKey(secretKey, backend)`. `finalizeEvent`, `signEvent`, `KeysSigner`, and `EventBuilder.signWithKeys` route through `keys.backend`, so a WASM module or a React Native native signer (for example libsecp256k1 over Nitro) can replace noble signing. `NostrWasm` is now a `SigningBackend`, so `Keys.fromSecretKey(sk, wasm)` works directly.

### Changed

- **Breaking:** `nip49.encrypt` and `nip49.decrypt` are now async and take an options object in place of positional `logn`/`ksb`: `encrypt(secretKey, password, { logn, ksb, scrypt })` and `decrypt(ncryptsec, password, { scrypt })`. The `scrypt` option (`Scrypt` type) receives the NFKC-normalized UTF-8 password bytes, the payload salt, and `{ N, r, p, dkLen }`, letting runtimes delegate the KDF off the JS thread (for example OpenSSL scrypt via a native module); the default remains noble `scryptAsync` with the same parameters (logn 16, ksb 0x02). A throwing/rejecting scrypt surfaces as `Nip49Error("scrypt failed")` and a wrong-length result as `Nip49Error("scrypt returned N bytes, expected 32")`, both distinguishable from the `Nip49Error("failed to decrypt")` raised by a wrong password.

## [0.2.2] - 2026-09-28

### Added

- `createEventVerifier` and `SerializedEventVerifier` (`@qntx/nostr/core`, also re-exported from the package root): build an event verifier with `verifyEvent`'s exact semantics — shared verified/failed WeakSet caches, `validateSignedEvent`, canonical serialization — over a pluggable backend that receives the serialized UTF-8 bytes plus the raw `id`/`pubkey`/`sig` and answers whether `sha256(serialized)` equals `id` and `sig` is a valid BIP-340 signature. Backend exceptions propagate without marking the event, so backends can implement sticky-failure semantics (as the WASM adapter does with `WasmVerifyPoisonedError`). Intended for native verifiers such as libsecp256k1 Nitro modules on React Native.

### Changed

- The WASM event verifier is now built on `createEventVerifier` instead of the internal `makeVerifyEvent` adapter (removed, along with `WasmSerializedVerify`); no behaviour change. `verifyEvent` is itself `createEventVerifier` over the noble `sha256` + `schnorr.verify` backend — same semantics, single code path.

## [0.2.1] - 2026-09-28

### Added

- Per-relay invalid-event policy: `PoolOptions.invalidEventPolicy` (`{ limit, windowMs, cooldownMs }`) and `PoolOptions.onRelaySuspended(url, until)`, also exposed on `ClientOptions`/`ClientBuilder`. A relay whose `limit`-plus-one delivered EVENT fails id/signature verification inside a `windowMs` sliding window is disconnected and suspended for `cooldownMs`. During suspension `ensureRelay` rejects with the new `RelaySuspendedError` (`url`, `until`), so fetch/publish/subscribe treat it as that relay failing without affecting others; pinned relays are suspended too. Once the cooldown lifts, live subscriptions resume through the normal reconnect path. Supporting API: `Relay.oninvalidevent` (fired when a delivered EVENT fails verification) and `Relay.disconnect()` (sever the socket while keeping subscriptions for a later `connect()`).
- `FakeRelay.deliver`: push an event to matching subscriptions without storing it, so forged events used in verification-failure tests are never re-served on resubscribe.

### Fixed

- The `SqlDriver` TSDoc `expo-sqlite` example now runs transaction statements on the `txn` connection passed to `withExclusiveTransactionAsync` — which resolves `void` — and captures the callback result out-of-band, matching the actual API.
- Every package export gains a `default` condition pointing at `dist/*.mjs`, so `require`-based resolvers (e.g. jest-expo in React Native apps) resolve `@qntx/nostr/*` subpaths without a manual `moduleNameMapper`.

## [0.2.0] - 2026-09-27

### Breaking changes

- Event `id`/`pubkey`/`sig` must be canonical lowercase hex: `isHex32`/`isHex64` are strict lowercase predicates, `validateEvent`/`validateSignedEvent` and wire parsing (`parseRelayMessage`/`parseClientMessage`) reject uppercase fields, and `serializeEvent`/`verifyEvent` no longer lowercase them. Caller input stays case-insensitive via `assertHex32` and lowercased lookups (#129).
- `PutResult` gains `"invalid"`: `EventStore.put`/`MemoryIndex.put`/`ReactiveEventStore.add` return it for events failing `validateSignedEvent` instead of silently lowercasing and storing them; handle the new variant. The fake relay answers `OK false "invalid: malformed event"` (#129).
- `normalizeURL` throws `UrlError` for non-websocket schemes (`ftp:`, …); pass `ws:`/`wss:` (or `http(s):`/bare hosts, which are rewritten) (#129).
- Every abort-aware API rejects with `signal.reason` (falling back to an `AbortError`-named `Error`) instead of a synthesized `RelayConnectionError`/`Nip13Error`/`ClientError`; `fetchRouted`/`Pool.fetch`/`Pool.count`/`Client.fetchEvents` and outbox `sync` reject on abort instead of resolving partial results. Catch `signal.reason`/`AbortError`; subscription `onclose("aborted")` reason strings are unchanged (#131).
- `Nip46Transport.publish` must return `Promise<readonly { result?: { ok: boolean; message: string }; error?: string }[]>` (satisfied by `Pool.publish`); when no relay accepts the request event, `Nip46Signer` fails fast with `Nip46Error` instead of waiting for the timeout (#131).
- `RelayError` takes `options?: ErrorOptions` (so `cause` works), and every relay timeout — connect, publish, auth, COUNT, NIP-77 session — rejects with the new `RelayTimeoutError` subclass (#131).
- `ClientOptions.automaticAuth` defaults to `true` regardless of signer presence; the AUTH sign function reads the current signer at challenge time (a challenge with no signer is ignored). Pass `automaticAuth: false` to restore the 0.1.0 opt-in behavior (#123).
- `PoolOptions.allowInsecure` defaults to `false`; `ws://` relays are rejected unless listed in `trustedInsecureUrls` or `setAllowInsecure(true)` is called (#123).
- `Relay.connect` no longer lets a caller's `AbortSignal` own the shared connect attempt: every caller races its own signal and rejects with `signal.reason`, while the attempt keeps running and only `close()` cancels it (#135).
- `subscriptionToAsyncIterable` distinguishes local vs remote closes by state, not reason strings: an `onclose` without a preceding local close throws `RelayClosedError(reason)` from the iterator after draining queued events; locally initiated closes complete normally (#135).
- `createLoaders` requires `index: ReactiveEventStore` and drops the `cache` option — pass `client.index` (or your own store); fetched events flow through the new optional `ingest` callback (default `index.add`). `Loaders` drops `context` and gains `addRelay`/`removeRelay`/`replaceable(kind)`; `Client` wires `index` and `ingest` itself (#137).
- `EventBuilder.deletion` takes `targets, reason` where each target is an event-id string, `{ id, kind? }`, or `{ address }`; deduped `k` tags are emitted automatically (NIP-09 SHOULD) and the `kinds`/`addresses` options are gone (#133).
- `Nip96UploadResult` is a discriminated union — `{ status: "success"; url; tags }` or `{ status: "processing"; processingUrl; tags }`; check `status` before reading `url` (#133).
- `CountResult.hll` is a 512-char lowercase hex HyperLogLog sketch, not opaque base64.
- Validation that returned corrupt output in 0.1.0 now throws: NIP-19 encoders reject bad hex/kinds/>255-byte TLV values (`Nip19Error`), `getPow` rejects non-hex input (`Nip13Error`), `relayListToTags` rejects `{ read: false, write: false }` (`EventValidationError`), `dmRelayListEventBuilder`/`blossomServerListEventBuilder` throw when no valid tag would be emitted, and `createAuthTemplate` throws `BlossomError` for an explicitly empty `message` (#131, #133).
- Optional/absent values are `undefined` instead of `null` across the API — `Relay` callbacks (`onnotice`/`onclose`/`onauth`/`onreconnect`), `PoolOptions.automaticallyAuth`, `ReplaceableLoadResult.event`, `ListResult.event`, `NostrUser.event`, the NIP-46 `secret`, NIP-05/NIP-11/Blossom lookup results, `Nip46Signer.switchRelays()`, `parseBunkerURL()`, `NegentropyResult.nextMessage`, and the NIP-19 `{ type: "invalid" }` sentinel's `data`. Compare against `undefined` (`== null` still works; `=== null` and `toBeNull()` do not).
- `parseClientMessage` validates REQ/COUNT filter positions: a non-object filter (string, array, null, …) now throws `MessageError` instead of flowing through as a malformed `Filter`.
- Every `NostrError` subclass sets a fixed `name` field instead of deriving `new.target.name` at construction. A consumer subclassing a library error class no longer gets its own class name automatically — set `override name` in the subclass.
- Exported interfaces are now `type` aliases, so declaration merging and `interface extends` no longer apply to them.

### Added

- `SqliteEventStore`: a production `EventStore` over a minimal async SQLite driver (`SqlDriver`: `exec`/`run`/`all`/exclusive `transaction`), for React Native (`expo-sqlite`, `op-sqlite`) and desktop runtimes — no dependency on Expo. Same semantics as `MemoryEventStore`/`IndexedDbEventStore`: shared `decidePut` insertion policy, NIP-09 tombstones, single winner row per address, per-filter SQL query plans with 500-value `IN` chunking, outbox-bound persistence and derivation, `negentropyItems`, and `count`. One driver transaction per `putMany`; a mid-batch failure rolls back atomically. Covered by the shared `eventStoreConformanceCases` suite (#139).
- `@qntx/nostr/store`: `ReactiveEventStore`, a synchronous in-memory event store with `useSyncExternalStore`-style watches (`watchEvent`, `watchReplaceable`, `watchQuery`), per-relay `seenOn` tracking, insertion listeners, and bounded LRU eviction that never evicts a subscribed watch's snapshot; evicted replaceable/addressable winners leave a bounded watermark so a stale version stays rejected while a newer one is re-accepted (#121, #137). `Client` owns one by default (`client.index`, `ClientBuilder.index`) and writes every inbound and published event into it before invoking caller callbacks.
- `@qntx/nostr/testing`: transport-agnostic fake relay shared by an in-process `createFakeRelayNetwork` (`websocketImplementation` for `Client`/`Pool`/`Relay`) and `serveFakeRelay` (real `ws` server, `port: 0`). NIP-01 EVENT/REQ/CLOSE/EOSE/OK/NOTICE/CLOSED, NIP-42 AUTH gating, NIP-45 COUNT, NIP-50 `search`, NIP-77 `NEG-*`; faults (`latencyMs`, `rateLimited`, `inject`, `disconnect`, …). Also `eventStoreConformanceCases` (shared `EventStore` suite) and `createFakeNip46Signer` (#119).
- Source relay URL on callbacks: `onevent(event, relayUrl)` fires on first receipt, `receivedEvent(id, relayUrl)` fires for every receipt including deduped duplicates; `fetchRouted`/`Pool.fetch`/`fetchGossip`/`Client.fetchEvents` `onevent` fires per event per relay. `relayUrl` is the `normalizeURL` result; `ReceivedPrivateMessage.relayUrl` is populated (#117).
- `RelayTimeoutError` (`RelayError` subclass) for every relay timeout, and `Nip46SignerOptions.authTimeoutMs` (default 300s) applied while waiting for the real response after a bunker `auth_url` answer (#131).
- `Relay.resetAuth` / `Pool.resetAuth`: clear a cached AUTH rejection and re-fire `onauth` so automatic auth can retry; `Client.setSigner` calls it so a new signer applies to already-connected relays (#125).
- `OutboxFeedOptions.observe` receives the relay URL and new `OutboxFeedOptions.seen` fires for every event receipt from every relay (#125).
- `NoSignerError` (`NostrError` subclass): thrown by a lazy AUTH sign function when no signer is configured at challenge time; `Relay` ignores the challenge — no AUTH frame, connection stays open (#123).
- `PoolOptions.pinnedUrls` + `Pool.setPinnedUrls`: relays never closed by idle cleanup or `maxRelays` eviction (#123).
- `Relay.inFlightCount`: one-shot requests still awaiting a reply; idle detection uses it alongside `subscriptionCount` (#123).
- `ClientOptions`/`ClientBuilder` forward `allowInsecure`, `trustedInsecureUrls`, `idleTimeoutMs`, `maxRelays`, and `pinnedUrls` to the pool. `Client.setSigner` accepts `undefined` to remove the signer (#123).
- `GossipOptions.maxPubkeys` (default 10_000): routing state is LRU — route lookups refresh recency and inserts beyond the cap drop the oldest pubkey (#137).
- `nip44.getMessageKeys` export covering the spec's `get_message_keys` vectors (#133).
- `MemoryIndex` and `MemoryIndexOptions` are exported from `./storage` (the synchronous index behind `MemoryEventStore`/`ReactiveEventStore`), with `maxTombstones` bounding all three deletion-state collections (#135).
- Runtime requirements are now documented: the host must provide `crypto.getRandomValues`, `TextEncoder`, a UTF-8 `TextDecoder`, WHATWG `URL`/`URLSearchParams`, `queueMicrotask`, `setTimeout`, and `AbortController`, plus `fetch`/`WebSocket` for network features (Node, browsers, and Expo/React Native all satisfy them; the library ships no polyfills). Verified by a bundled smoke test run on the Hermes V1 engine React Native 0.86 ships (`bun run smoke:hermes`), exercised in CI on every pull request (#140).

### Changed

- `MemoryEventStore` internals moved into the synchronous `MemoryIndex`; `MemoryEventStore` is a thin async facade with unchanged `EventStore` semantics.
- User-facing throws use `NostrError` subclasses (`Nip19Error`, `OutboxError`, `RelayPublishError`, `RelayClosedError`, `CryptoError`, `StorageError`, `ClientError` for Client lifecycle, …); `WasmVerifyPoisonedError` keeps `name` for relay duck-typing.
- `subscribePrivateMessages` live REQ includes kind 21059 in addition to 1059; `fetchPrivateMessages` still REQs 1059 only. Kind 21059 wraps are not stored.
- `KeysSigner` caches NIP-44 conversation keys per peer pubkey; gift-wrap `encryptToPubkey` still derives per call.
- `Relay.subscribe` coalesces identical live REQs (`filterFingerprint`): the first subscribe sends REQ, later identical attaches reuse the wire id, and the last `close()` sends CLOSE; verify/watermark run once per EVENT then fan out; a late attach after EOSE fires that listener's `oneose` on a microtask; non-identical filters are not merged.
- Pool/Client `oneose` waits for the slowest relay unless `eoseTimeoutMs` is set; `eoseTimeoutMs` synthesizes `oneose` once and no longer closes the live REQ. `Relay.fetch` remains the one-shot closer.
- `Client.sync` runs per-relay sessions in parallel (`Promise.allSettled`) and merges fulfilled summaries, throwing only when every relay rejects. NIP-77 upload queries `ids: have` once, then publishes in chunks of 8.
- Gossip `publish` includes up to five normalized `e`/`a` tag relay hints; mixed-author feeds REQ unrouted keys on the Client default relays, and `onclose` fires once after every inner sub closes.
- `groupAuthorsByOutboxRelay`/`OutboxFeed` prefer already-connected candidate URLs; `OutboxFeed` rehydrates/persists via `EventStore.getOutboxBound`/`setOutboxBound` and splits mixed bounded/unbounded groups.
- `SyncOptions.observe: false` skips `putMany` and ingest meta; received ids are still listed.
- `Client.fetchEvents` merges storage, index, and network results through NIP-01 semantics — replaceable/addressable winners, kind-5 deletions, id dedupe, per-filter `limit` — instead of a plain id-keyed map (#125).
- Client inbound events share one ingest path — index add (with relay URL) -> gossip/loader meta -> persistence queue (#135).
- `Kind` catalog is 28 production names; dual-key DM kinds 10044/4454/4455 dropped.
- NIP spec alignments (#133): NIP-10 unknown `e` markers go to `mentions` only and `buildReplyTags` omits an unknown root pubkey hint; NIP-59 seals carry empty tags and `unwrap` accepts expiration-only seal tags (NIP-17); `isNip05`/`parseNip05` share one validator (`[a-z0-9._-]`, case-insensitive); `nip44.decodePayload` checks the `#` version marker then `DEFAULT_MAX_PAYLOAD_CHARS` before base64; NIP-77 `Negentropy.reconcile` answers a single `0x61` to foreign 0x60-0x6f queries; `fetchNip96Info` follows `delegated_to_url` exactly one hop.
- `bytesToHex`/`hexToBytes` delegate to `@noble/hashes` (`hexToBytes` still throws `HexError`); event ordering drops `localeCompare` for `created_at`-then-id over canonical ids; custom REQ/COUNT ids are validated to 1..64 characters (#129).
- `signEvent`/`finalizeEvent` accept a `Keys` instance and reuse its cached public key; `Nip07Signer.getPublicKey` validates with `assertHex32`; NIP-46 request ids are 128-bit random (#131).
- `MemoryIndexOptions.maxTombstones` bounds tombstoned ids, pending e-tag ids, and coordinate tombstones, each FIFO; `ReactiveEventStore` keeps a 100_000 default, `MemoryEventStore` stays unbounded (#135).
- IndexedDB `scanFilter` opens at most 64 merge cursors per filter, then falls back to one cursor per kind or a single `created_at` scan plus `matchFilter`; results and per-filter limits are unchanged (#135).
- TypeScript strictness: `tsconfig` enables `erasableSyntaxOnly`, `noUncheckedIndexedAccess`, `noImplicitOverride`, and `isolatedDeclarations`; every root export carries a TSDoc summary; `check:pkg` (`WASM_PACK=1 vp pack && publint && attw --pack . --profile esm-only`) validates the published package at the end of `build:wasm` (#138).

### Removed

- `isMarkedVerified`, `utf8Encoder`, and `utf8Decoder` are no longer exported from the root entry or `./core`; `cloneFilter` is deleted (it had no callers). Internal users import from `core/util.ts`/`core/event.ts` directly (#138).
- Loader internals are no longer exported from `./loaders` or the root entry: `DataLoader`, `LoaderError`, `LoaderContext`, `LoaderContextOptions`, `ReplaceableCache`, `createReplaceableLoader`, `createListLoaders`, `createProfileLoader`, `createEventLoader`; `Loaders.context` is gone — use `createLoaders` and `Loaders.replaceable(kind)` (#137).

### Fixed

- `decodeNip46Response` (and so `Nip46Signer`) treats explicit JSON `null` in `result`/`error` as absent — some remote signers emit `{"result": null, "error": "…"}`, which 0.1.0 rejected as an invalid response.
- A throwing `onevent` no longer drops the rest of a relay fetch batch; user-callback errors are isolated via `reportError` across `fetchRouted`/`fanIn`, REQ dispatch, `Subscription.close`, and store watch/`onInsert` listeners (#125).
- Equivalent relay URL spellings no longer duplicate fan-in attachments or `Client` relay entries: job URLs are normalized and deduped, and `Client` stores normalized `relays` (#125).
- Event stores canonicalize address coordinates (lowercase pubkey) in `isDeleted`/`getByAddress`, and a replacement newer than the tombstone's `until` clears the deletion (#125).
- `IndexedDbEventStore.setOutboxBound` serializes through the write queue so it cannot overlap `putMany` or `clear`.
- `Nip46Signer`: an `auth_url` reply re-arms the request under `authTimeoutMs` instead of consuming it, `close()` clears pending auth waits, and `onAuthUrl` (plus `Relay.onnotice`/`onclose`/`onauth`/`onreconnect`, `PoolOptions.onIdleRelaysClosed`, `Client.onstorageerror`, `OutboxFeed` `onEvent`/`observe`/`seen`) throwing is isolated via `reportError` (#131).
- `Relay.fetch` aborted mid-flight rejects with `signal.reason` instead of resolving a partial batch (#131).
- EVENT `auth-required:` rearms the publish timeout after AUTH.
- An extra live REQ while disconnected no longer resets reconnect backoff.
- `subscribePrivateMessages` close/abort skips later persist and `onevent`; junk wraps are not stored.

[Unreleased]: https://github.com/qntx/nostr/compare/v0.18.0...HEAD
[0.18.0]: https://github.com/qntx/nostr/compare/v0.17.0...v0.18.0
[0.17.0]: https://github.com/qntx/nostr/compare/v0.16.0...v0.17.0
[0.16.0]: https://github.com/qntx/nostr/compare/v0.15.4...v0.16.0
[0.15.4]: https://github.com/qntx/nostr/compare/v0.15.3...v0.15.4
[0.15.3]: https://github.com/qntx/nostr/compare/v0.15.2...v0.15.3
[0.15.2]: https://github.com/qntx/nostr/compare/v0.15.1...v0.15.2
[0.15.1]: https://github.com/qntx/nostr/compare/v0.15.0...v0.15.1
[0.15.0]: https://github.com/qntx/nostr/compare/v0.14.0...v0.15.0
[0.14.0]: https://github.com/qntx/nostr/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/qntx/nostr/compare/v0.12.1...v0.13.0
[0.12.1]: https://github.com/qntx/nostr/compare/v0.12.0...v0.12.1
[0.12.0]: https://github.com/qntx/nostr/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/qntx/nostr/compare/v0.10.1...v0.11.0
[0.10.1]: https://github.com/qntx/nostr/compare/v0.10.0...v0.10.1
[0.10.0]: https://github.com/qntx/nostr/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/qntx/nostr/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/qntx/nostr/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/qntx/nostr/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/qntx/nostr/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/qntx/nostr/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/qntx/nostr/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/qntx/nostr/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/qntx/nostr/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/qntx/nostr/compare/v0.2.2...v0.3.0
[0.2.2]: https://github.com/qntx/nostr/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/qntx/nostr/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/qntx/nostr/compare/v0.1.0...v0.2.0
