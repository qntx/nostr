# Migration from 0.18.0 to 0.19.0

This guide is for applications upgrading either `@qntx/nostr` or the Rust crates `nk-core`, `nk-store`, and `nk` from 0.18.0 to 0.19.0. It covers breaking API changes first, then behaviour changes that compile without a type error.

## Contents

- [TypeScript event verification](#typescript-event-verification)
- [TypeScript gossip routing](#typescript-gossip-routing)
- [TypeScript admitted relay URLs](#typescript-admitted-relay-urls)
- [Rust gossip routing](#rust-gossip-routing)
- [Expiration outcomes](#expiration-outcomes)
- [Error variants stop echoing inputs](#error-variants-stop-echoing-inputs)
- [NWC cancellation shape](#nwc-cancellation-shape)
- [NIP-46 transport options](#nip-46-transport-options)
- [TypeScript pool relay cap](#typescript-pool-relay-cap)
- [Rust relay pool options](#rust-relay-pool-options)
- [Loader context dialer](#loader-context-dialer)
- [HTTP exchange helpers](#http-exchange-helpers)
- [Rust fetch stream limit](#rust-fetch-stream-limit)
- [Rust relay and gossip types](#rust-relay-and-gossip-types)
- [Filter limit inference](#filter-limit-inference)
- [Bunker URI secret encoding](#bunker-uri-secret-encoding)
- [NIP-98 payload type](#nip-98-payload-type)
- [Kind classification](#kind-classification)
- [Schema versions](#schema-versions)
- [Store policy and test harness](#store-policy-and-test-harness)
- [NWC metadata values](#nwc-metadata-values)
- [WebAssembly artifact version](#webassembly-artifact-version)
- [NIP-46 test doubles](#nip-46-test-doubles)
- [Behaviour changes without a type error](#behaviour-changes-without-a-type-error)

## TypeScript event verification

Each verifier built with `createEventVerifier` now owns its verified/failed cache. Nothing verified by a custom backend is trusted by `verifyEvent` or by another verifier. A backend's `verifySerialized` counts as success only when it returns exactly `true`; a throw or any other value is a failed verification and is no longer propagated. `finalizeEvent`/`signEvent` output is not pre-marked verified either, so the first verification of your own event costs one check. `isMarkedFailed` is removed: use the verifier's boolean result. The wasm verifier on a poisoned instance returns `false`.

Before (TypeScript, 0.18.0)

```ts before
import { finalizeEvent, isMarkedFailed, SecretKey, verifyEvent } from "@qntx/nostr/core";

const event = finalizeEvent(
  { kind: 1, created_at: 1_700_000_000, tags: [], content: "gm" },
  SecretKey.generate(),
);
if (!verifyEvent(event) || isMarkedFailed(event)) {
  throw new Error("signature verification failed");
}
```

After (TypeScript)

```ts after
import { finalizeEvent, SecretKey, verifyEvent } from "@qntx/nostr/core";

const event = finalizeEvent(
  { kind: 1, created_at: 1_700_000_000, tags: [], content: "gm" },
  SecretKey.generate(),
);
if (!verifyEvent(event)) {
  throw new Error("signature verification failed");
}
```

Before (TypeScript, 0.18.0)

```ts before
import { createEventVerifier, nobleBackend } from "@qntx/nostr/core";
import type { NostrBackend } from "@qntx/nostr/core";

declare const legacyVerifySerialized: (
  ...args: Parameters<NostrBackend["verifySerialized"]>
) => unknown;
// The legacy backend returns a truthy non-boolean for some events and can throw for input
// shapes it does not understand; the cast is how that runtime object reached this API.
const backend = {
  ...nobleBackend,
  verifySerialized: legacyVerifySerialized,
} as unknown as NostrBackend;
const verify = createEventVerifier(backend);
void verify;
```

After (TypeScript)

```ts after
import { createEventVerifier, nobleBackend } from "@qntx/nostr/core";
import type { NostrBackend } from "@qntx/nostr/core";

declare const legacyVerifySerialized: (
  ...args: Parameters<NostrBackend["verifySerialized"]>
) => unknown;
const backend: NostrBackend = {
  ...nobleBackend,
  verifySerialized: (...args) => legacyVerifySerialized(...args) === true,
};
const verify = createEventVerifier(backend);
void verify;
```

## TypeScript gossip routing

`Gossip.route` now returns one routed-filter map, remainder filters, and relays skipped by the per-operation cap. `RoutedFilter` is gone; read the map and handle `skipped` explicitly.

Before (TypeScript, 0.18.0)

```ts before
import { Gossip } from "@qntx/nostr/gossip";

const gossip = new Gossip();
const routed = gossip.route({ kinds: [1] });
for (const [relay, filter] of routed.perRelay) {
  console.log(relay, filter);
}
console.log(routed.remainder);
```

After (TypeScript)

```ts after
import { Gossip } from "@qntx/nostr/gossip";

const gossip = new Gossip();
const routing = gossip.route([{ kinds: [1] }]);
for (const [relay, filters] of routing.perRelay) {
  void relay;
  void filters;
}
void routing.remainder;
void routing.skipped;
```

## TypeScript admitted relay URLs

Relay URLs that can reach a socket are now branded `AdmittedRelayUrl`: the type means the URL was either configured by the application itself or admitted through the relay-admission policy. This affects `PubkeyRoutes.write`/`read`/`dm`, `Gossip.outboxRelays`/`inboxRelays`/`dmRelays`, `GossipRouting.perRelay` keys, the `discoveryRelays`/`prefer` inputs and returned map keys of `groupAuthorsByOutboxRelay`, `Pool.connectedUrls()`, and the relay parameters of `Nip46Transport.subscribe`/`publish`.

Use `configuredRelayUrls(urls)` for URLs the application itself configured, such as bootstrap, indexer, or development relays; caller-configured URLs are normalized but never filtered. Use `pool.admit(urls)` or `admitRelayUrls(urls, policy)` for URLs learned from events, pointers, documents, or other untrusted data.

Before (TypeScript, 0.18.0)

```ts before
import { Gossip, groupAuthorsByOutboxRelay } from "@qntx/nostr";

const gossip = new Gossip();
const bootstrap = ["wss://relay.example"];
const grouped = groupAuthorsByOutboxRelay(["aa"], gossip, bootstrap);
void grouped;
```

After (TypeScript)

```ts after
import { configuredRelayUrls, Gossip, groupAuthorsByOutboxRelay } from "@qntx/nostr";

const gossip = new Gossip();
const bootstrap = configuredRelayUrls(["wss://relay.example"]);
const grouped = groupAuthorsByOutboxRelay(["aa"], gossip, bootstrap);
void grouped;
```

Before (TypeScript, 0.18.0)

```ts before
import type { Gossip } from "@qntx/nostr";

type GossipReader = Pick<Gossip, "outboxRelays" | "inboxRelays" | "dmRelays">;
const reader: GossipReader = {
  outboxRelays: () => ["wss://outbox.example"],
  inboxRelays: () => ["wss://inbox.example"],
  dmRelays: () => ["wss://dm.example"],
};
void reader;
```

After (TypeScript)

```ts after
import { configuredRelayUrls } from "@qntx/nostr";
import type { Gossip } from "@qntx/nostr";

type GossipReader = Pick<Gossip, "outboxRelays" | "inboxRelays" | "dmRelays">;
const reader: GossipReader = {
  outboxRelays: () => configuredRelayUrls(["wss://outbox.example"]),
  inboxRelays: () => configuredRelayUrls(["wss://inbox.example"]),
  dmRelays: () => configuredRelayUrls(["wss://dm.example"]),
};
void reader;
```

Loader `hints` (`loaders.follows(pk, { hints })` and the other loader hint options) are untrusted by definition: they are admitted, capped at three per source, and `ws://`/private hosts are dropped by default. Application-chosen relays belong in the client's configured relays or an explicit `relays` option of `Client.fetchEvents`/`subscribe`/`publish`, which are treated as caller-configured.

## Rust gossip routing

`Gossip::publish_relays` now returns a `PublishRouting` struct instead of a bare relay vector, and `Routing` exposes relays skipped by the per-operation cap. Consume `relays`/`skipped` explicitly; `GossipOptions` only controls admission and table sizing.

Before (Rust, 0.18.0)

```rust before
use nk::gossip::Gossip;
use nk_core::{Event, Filter};

fn inspect(gossip: &mut Gossip, filters: &[Filter], event: &Event) {
    let routing = gossip.route(filters);
    for (relay, filters) in &routing.per_relay {
        println!("{relay}: {}", filters.len());
    }
    let publish_relays = gossip.publish_relays(event);
    println!("{} remainder, {} publish relays", routing.remainder.len(), publish_relays.len());
}
```

After (Rust)

```rust after
use nk::gossip::{Gossip, PublishRouting};
use nk_core::{Event, Filter};

fn inspect(gossip: &mut Gossip, filters: &[Filter], event: &Event) {
    let routing = gossip.route(filters);
    for (relay, filters) in &routing.per_relay {
        println!("{relay}: {}", filters.len());
    }
    let publish: PublishRouting = gossip.publish_relays(event);
    println!(
        "{} remainder, {} routing skipped, {} publish relays, {} publish skipped",
        routing.remainder.len(),
        routing.skipped.len(),
        publish.relays.len(),
        publish.skipped.len()
    );
}
```

## Expiration outcomes

Expired events are now refused consistently by stores and are reported separately by synchronization. TS `PutResult` gains `"expired"` and nk-store `PutOutcome` gains `Expired`, so exhaustive switches and matches must cover the new outcome. `PutOutcome` is not `#[non_exhaustive]`; add the arm (its `Deleted` discriminant also moves, which only matters to `as` casts). Sync reports also gain expiration/deferral fields. nk-store `MemoryStore` and `SqliteStore` now hold their injected clock as `Arc<dyn Fn() -> Timestamp + Send + Sync>`, so they — and nk's `MockRelay` — are no longer `UnwindSafe`/`RefUnwindSafe`; wrap them in `AssertUnwindSafe` where `catch_unwind` needs it.

Before (TypeScript, 0.18.0)

```ts before
import type { SyncSummary } from "@qntx/nostr/client";
import type { PutResult } from "@qntx/nostr/storage";

function describe(result: PutResult): string {
  switch (result) {
    case "accepted":
      return "stored";
    case "duplicate":
      return "already stored";
    case "replaced":
      return "replaced an older event";
    case "rejected":
      return "stale or deleted";
    case "ephemeral":
      return "not stored";
    case "deleted":
      return "deletion processed";
    case "invalid":
      return "invalid";
  }
}

function report(summary: SyncSummary) {
  console.log(summary.sent.length, summary.received.length);
}
void describe;
void report;
```

After (TypeScript)

```ts after
import type { SyncSummary } from "@qntx/nostr/client";
import type { PutResult } from "@qntx/nostr/storage";

function describe(result: PutResult): string {
  switch (result) {
    case "accepted":
      return "stored";
    case "duplicate":
      return "already stored";
    case "replaced":
      return "replaced an older event";
    case "rejected":
      return "stale or deleted";
    case "ephemeral":
      return "not stored";
    case "deleted":
      return "deletion processed";
    case "invalid":
      return "invalid";
    case "expired":
      return "expired";
  }
}

function report(summary: SyncSummary) {
  void summary.sent.length;
  void summary.received.length;
  void summary.expired.length;
  void summary.deferred.length;
}
void describe;
void report;
```

Before (Rust, 0.18.0)

```rust before
use nk::client::SyncReport;
use nk_store::PutOutcome;

fn describe(outcome: PutOutcome) -> &'static str {
    match outcome {
        PutOutcome::Accepted => "stored",
        PutOutcome::Duplicate => "already stored",
        PutOutcome::Replaced => "replaced an older event",
        PutOutcome::Rejected => "stale or deleted",
        PutOutcome::Ephemeral => "not stored",
        PutOutcome::Deleted => "deletion processed",
    }
}

fn report(report: &SyncReport) {
    println!("sent {} received {}", report.sent.len(), report.received.len());
}
```

After (Rust)

```rust after
use nk::client::SyncReport;
use nk_store::PutOutcome;

fn describe(outcome: PutOutcome) -> &'static str {
    match outcome {
        PutOutcome::Accepted => "stored",
        PutOutcome::Duplicate => "already stored",
        PutOutcome::Replaced => "replaced an older event",
        PutOutcome::Rejected => "stale or deleted",
        PutOutcome::Ephemeral => "not stored",
        PutOutcome::Expired => "expired",
        PutOutcome::Deleted => "deletion processed",
    }
}

fn report(report: &SyncReport) {
    println!(
        "sent {} received {} expired {} deferred {}",
        report.sent.len(),
        report.received.len(),
        report.expired.len(),
        report.deferred
    );
}
```

## Error variants stop echoing inputs

Peer and input data moved out of error `Display` strings. nk relay and NIP-46 errors use struct fields for capped protocol data, nk-core JSON errors expose kind/position accessors, and TS HTTP failures use stable codes. Match fields or codes instead of parsing messages.

Before (TypeScript, 0.18.0)

```ts before
import { BlossomError } from "@qntx/nostr/nips/blossom";

declare const upload: () => Promise<unknown>;
try {
  await upload();
} catch (error) {
  if (error instanceof BlossomError) {
    console.log(error.status, error.message);
  }
}
```

After (TypeScript)

```ts after
import { HttpError } from "@qntx/nostr/nips/blossom";

declare const upload: () => Promise<unknown>;
try {
  await upload();
} catch (error) {
  if (error instanceof HttpError && error.code === "bad-status") {
    void error.status;
    void error.serverText;
  }
}
```

Before (Rust, 0.18.0)

```rust before
use nk::relay::Error;
use nk_core::JsonError;

fn handle(error: Error) {
    match error {
        Error::Refused(reason) => eprintln!("refused: {reason}"),
        _ => {}
    }
}

fn handle_json(error: JsonError) {
    if error.to_string().contains("lone leading surrogate") {
        eprintln!("lone surrogate in JSON input");
    }
}
```

After (Rust)

```rust after
use nk::relay::Error;
use nk_core::{JsonError, JsonErrorKind};

fn handle(error: Error) {
    match error {
        Error::Refused { reason } => eprintln!("refused with capped reason: {reason}"),
        _ => {}
    }
}

fn handle_json(error: JsonError) {
    if error.kind() == JsonErrorKind::LoneSurrogate {
        eprintln!("lone surrogate at {}:{}", error.line(), error.column());
    }
}
```

nk-core codec errors no longer carry the rejected input. These variants are now unit variants; match them without fields:

- `message::Error::UnknownType` (was `{ ty }`)
- `filter::Error::InvalidTagLetter` (was `{ letter }`)
- `url::Error::UnsupportedScheme` (was `{ scheme }`)
- `nips::nip19::Error::UnknownPrefix` (was `{ prefix }`) and `nips::nip19::DecodeError::Bech32` (was `Bech32(CheckedHrpstringError)`)
- `nips::nip49::Error::UnexpectedPrefix` (was `{ found }`), `UnsupportedVersion` (was `{ version }`), and `InvalidKeySecurity` (was `{ byte }`)

`nips::nip19::Error::UnexpectedPrefix` keeps its fields, but `found` is now `&'static str` (always a known NIP-19 prefix) instead of `String`.

## NWC cancellation shape

Aborted or closed requests now reject with `NwcCancelledError` carrying a stable `code` instead of the raw abort reason or a generic client-closed error. Branch on `code`; when it is `outcome-unknown`, reconcile with `lookupInvoice` before retrying.

Before (TypeScript, 0.18.0)

```ts before
import type { NwcClient } from "@qntx/nostr/nips/nip47";

declare const client: NwcClient;
try {
  await client.payInvoice({ invoice: "lnbc1example" });
} catch {
  const lookup = await client.lookupInvoice({ invoice: "lnbc1example" });
  console.log(lookup);
}
```

After (TypeScript)

```ts after
import { NwcCancelledError } from "@qntx/nostr/nips/nip47";
import type { NwcClient } from "@qntx/nostr/nips/nip47";

declare const client: NwcClient;
try {
  await client.payInvoice({ invoice: "lnbc1example" });
} catch (error) {
  if (!(error instanceof NwcCancelledError)) {
    throw error;
  }
  if (error.code === "outcome-unknown") {
    const lookup = await client.lookupInvoice({ invoice: "lnbc1example" });
    void lookup;
  }
}
```

## NIP-46 transport options

The TypeScript signer uses one operation `timeoutMs`; an `auth_url` reply no longer extends that deadline. Remove the deleted field and size `timeoutMs` for the user's out-of-band approval.

Before (TypeScript, 0.18.0)

```ts before
import type { Nip46SignerOptions, NostrSigner } from "@qntx/nostr/signer";

declare const clientSigner: NostrSigner;
const options: Nip46SignerOptions = {
  clientSigner,
  timeoutMs: 120_000,
  authTimeoutMs: 5_000,
};
void options;
```

After (TypeScript)

```ts after
import type { Nip46SignerOptions, NostrSigner } from "@qntx/nostr/signer";

declare const clientSigner: NostrSigner;
const options: Nip46SignerOptions = {
  clientSigner,
  timeoutMs: 120_000,
};
void options;
```

## TypeScript pool relay cap

`new Pool()` was uncapped in 0.18. It now defaults to a soft cap of 64 relays; the cap closes only idle non-pinned relays and never fails a request. Preserve the 0.18 behaviour explicitly with `maxRelays: Number.POSITIVE_INFINITY`, or choose your own bound.

Before (TypeScript, 0.18.0)

```ts before
import { Pool } from "@qntx/nostr/relay";

const pool = new Pool();
console.log(pool);
```

After (TypeScript)

```ts after
import { Pool } from "@qntx/nostr/relay";

const pool = new Pool({ maxRelays: Number.POSITIVE_INFINITY });
void pool;
```

## Rust relay pool options

nk pool construction now takes `PoolOptions`, with the former relay configuration nested at `PoolOptions::relay`. Client relay configuration likewise moves from `ClientOptions::relay` to `ClientOptions::pool`; routed relays are bounded and idle-evicted by pool policy.

Before (Rust, 0.18.0)

```rust before
use nk::client::ClientOptions;
use nk::pool::RelayPool;
use nk::relay::RelayOptions;

fn configure(relay_options: RelayOptions) {
    let pool = RelayPool::new(relay_options.clone());
    let mut client_options = ClientOptions::default();
    client_options.relay = relay_options;
    drop(pool);
    println!("client persistence: {}", client_options.persist);
}
```

After (Rust)

```rust after
use nk::client::ClientOptions;
use nk::pool::{PoolOptions, RelayPool};
use nk::relay::RelayOptions;

fn configure(relay_options: RelayOptions) {
    let mut pool_options = PoolOptions::default();
    pool_options.relay = relay_options;
    let pool = RelayPool::new(pool_options.clone());

    let mut client_options = ClientOptions::default();
    client_options.pool = pool_options;
    drop(pool);
    println!("client persistence: {}", client_options.persist);
}
```

## Loader context dialer

Loaders receive routing and admission through the pool-facing `RelayDialer` interface instead of a concrete pool. Rename the option and implement `fetch`/`subscribe`/`admit` when supplying a custom router. `Nip46Transport` changes the same way: `Pool` already satisfies it, while custom transports must expose `admit` and accept admitted relay URLs.

Before (TypeScript, 0.18.0)

```ts before
import type { CreateLoadersOptions } from "@qntx/nostr/loaders";
import { Pool } from "@qntx/nostr/relay";

const pool = new Pool();
declare const base: Omit<CreateLoadersOptions, "pool">;
const options: CreateLoadersOptions = { ...base, pool };
console.log(options);
```

After (TypeScript)

```ts after
import type { CreateLoadersOptions } from "@qntx/nostr/loaders";
import { Pool } from "@qntx/nostr/relay";
import type { RelayDialer } from "@qntx/nostr/relay";

const pool = new Pool();
const dialer: RelayDialer = pool;
declare const base: Omit<CreateLoadersOptions, "dialer">;
const options: CreateLoadersOptions = { ...base, dialer };
void options;
```

Before (TypeScript, 0.18.0)

```ts before
import type { Event, Filter } from "@qntx/nostr/core";
import type { Nip46SubscribeOptions, Nip46Transport } from "@qntx/nostr/signer";

type PublishResult = ReadonlyArray<{
  readonly status: "ok" | "rejected" | "failed";
  readonly message?: string;
  readonly error?: Error;
}>;
type Runner = {
  subscribe: (
    relays: ReadonlyArray<string>,
    filters: ReadonlyArray<Filter>,
    opts?: Nip46SubscribeOptions,
  ) => { close: (reason?: string) => void };
  publish: (relays: ReadonlyArray<string>, event: Event) => Promise<PublishResult>;
  close: () => void;
};
declare const inner: Runner;

const transport: Nip46Transport = {
  subscribe: (relays, filters, opts) => inner.subscribe(relays, filters, opts),
  publish: (relays, event) => inner.publish(relays, event),
  close: () => inner.close(),
};
void transport;
```

After (TypeScript)

```ts after
import type { Event, Filter } from "@qntx/nostr/core";
import { DEFAULT_RELAY_ADMISSION, admitRelayUrls } from "@qntx/nostr/relay";
import type { Nip46SubscribeOptions, Nip46Transport } from "@qntx/nostr/signer";

type PublishResult = ReadonlyArray<{
  readonly status: "ok" | "rejected" | "failed";
  readonly message?: string;
  readonly error?: Error;
}>;
type Runner = {
  subscribe: (
    relays: ReadonlyArray<string>,
    filters: ReadonlyArray<Filter>,
    opts?: Nip46SubscribeOptions,
  ) => { close: (reason?: string) => void };
  publish: (relays: ReadonlyArray<string>, event: Event) => Promise<PublishResult>;
  close: () => void;
};
declare const inner: Runner;

const transport: Nip46Transport = {
  admit: (urls, max) => admitRelayUrls(urls, DEFAULT_RELAY_ADMISSION, max),
  subscribe: (relays, filters, opts) => inner.subscribe(relays, filters, opts),
  publish: async (relays, event) => {
    const result = await inner.publish(relays, event);
    return result;
  },
  close: () => inner.close(),
};
void transport;
```

## HTTP exchange helpers

Shared HTTP helpers now expose bounded exchanges and a minimal adapter contract. Adapter responses no longer provide `json()`; provide bounded bytes through `arrayBuffer()` or a structurally readable stream body. An adapter without a readable stream body must report a truthful `content-length`, otherwise every exchange fails `too-large`. In nk, rename the blob cap field and pass the per-call blob limit.

Before (TypeScript, 0.18.0)

```ts before
import type { Nip05Fetch } from "@qntx/nostr/nips/nip05";

const fetchImpl: Nip05Fetch = async () => ({
  ok: true,
  status: 200,
  headers: { get: () => null },
  json: async () => ({ names: {} }),
  arrayBuffer: async () => new TextEncoder().encode('{"names":{}}').buffer,
});
void fetchImpl;
```

After (TypeScript)

```ts after
import type { Nip05Fetch } from "@qntx/nostr/nips/nip05";

const bytes = new TextEncoder().encode('{"names":{}}');
const fetchImpl: Nip05Fetch = async () => ({
  ok: true,
  status: 200,
  headers: {
    get: (name) => (name.toLowerCase() === "content-length" ? String(bytes.length) : null),
  },
  arrayBuffer: async () => {
    const buffer = new ArrayBuffer(bytes.length);
    new Uint8Array(buffer).set(bytes);
    return buffer;
  },
});
void fetchImpl;
```

Before (Rust, 0.18.0)

```rust before
use nk::http::{Error, HttpClient, HttpOptions};
use nk_core::nips::blossom::{BlobHash, Server};

fn client() -> Result<HttpClient, Error> {
    let mut options = HttpOptions::default();
    options.max_response_size = 32 * 1024 * 1024;
    HttpClient::new(options)
}

async fn fetch_blob(
    http: &HttpClient,
    server: &Server,
    hash: &BlobHash,
) -> Result<Vec<u8>, Error> {
    http.get_blob(server, hash).await
}
```

After (Rust)

```rust after
use nk::http::{Error, HttpClient, HttpOptions};
use nk_core::nips::blossom::{BlobHash, Server};

fn client() -> Result<HttpClient, Error> {
    let mut options = HttpOptions::default();
    options.max_blob_size = 32 * 1024 * 1024;
    HttpClient::new(options)
}

async fn fetch_blob(
    http: &HttpClient,
    server: &Server,
    hash: &BlobHash,
) -> Result<Vec<u8>, Error> {
    http.get_blob(server, hash, Some(32 * 1024 * 1024)).await
}
```

## Rust fetch stream limit

`FetchEnd::Limit` is a new terminal variant for a fetch stopped at the filters' intrinsic limit bound. Add it explicitly even though the enum is `#[non_exhaustive]` and downstream matches need a wildcard. The separate `RelayOptions::max_fetch_events` collection cap reports overflow as `Error::TooManyEvents`, not as `FetchEnd::Limit`.

Before (Rust, 0.18.0)

```rust before
use nk::relay::FetchEnd;

fn inspect(end: FetchEnd) {
    match end {
        FetchEnd::Eose => println!("end of stored events"),
        FetchEnd::Closed(reason) => println!("closed: {reason}"),
        FetchEnd::Timeout => println!("timed out"),
        _ => println!("other terminal state"),
    }
}
```

After (Rust)

```rust after
use nk::relay::FetchEnd;

fn inspect(end: FetchEnd) {
    match end {
        FetchEnd::Eose => println!("end of stored events"),
        FetchEnd::Limit => println!("the filter limit was reached"),
        FetchEnd::Closed(reason) => println!("closed: {reason}"),
        FetchEnd::Timeout => println!("timed out"),
        _ => println!("other terminal state"),
    }
}
```

## Rust relay and gossip types

Relay lookup previously returned the shared connection directly. It now returns `Result` because the routed-relay cap can refuse to create it; `Routes` accessors return admitted wrappers rather than raw relay URLs.

Before (Rust, 0.18.0)

```rust before
use nk::gossip::Routes;
use nk::pool::RelayPool;
use nk_core::RelayUrl;

fn inspect(pool: &RelayPool, url: &RelayUrl, routes: &Routes) {
    let relay = pool.relay(url);
    println!("{relay:?}");
    for relay in routes.write() {
        println!("write relay: {relay}");
    }
}
```

After (Rust)

```rust after
use nk::gossip::Routes;
use nk::pool::RelayPool;
use nk::relay::Relay;
use nk_core::RelayUrl;

fn inspect(pool: &RelayPool, url: &RelayUrl, routes: &Routes) {
    let relay: nk::relay::Result<Relay> = pool.relay(url);
    println!("{relay:?}");
    for admitted in routes.write() {
        println!("write relay: {}", admitted.as_url());
    }
}
```

## Filter limit inference

Addressable kinds without a `#d` constraint are now correctly treated as unbounded because an author can publish any number of distinct `d` values. Replaceable/addressable bounds are computed only when every kind is bounded and `#d` exists when needed.

Before (TypeScript, 0.18.0)

```ts before
import { getFilterLimit } from "@qntx/nostr/core";

const author = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";
const limit = getFilterLimit({ kinds: [30023], authors: [author] });
console.log(limit === 1 ? "one replaceable slot" : limit);
```

After (TypeScript)

```ts after
import { getFilterLimit } from "@qntx/nostr/core";

const author = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";
const limit = getFilterLimit({ kinds: [30023], authors: [author] });
if (limit !== Number.POSITIVE_INFINITY) {
  throw new Error("addressable kinds without #d are unbounded");
}
```

Before (Rust, 0.18.0)

```rust before
use nk_core::{Filter, PublicKey};

fn inspect() -> Result<(), Box<dyn std::error::Error>> {
    let author = PublicKey::from_wire_hex(
        "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
    )?;
    let filter = Filter::new().kinds([30023.into()])?.authors([author])?;
    println!("bound: {}", filter.limit_bound().unwrap_or(0));
    Ok(())
}
```

After (Rust)

```rust after
use nk_core::{Filter, PublicKey};

fn inspect() -> Result<(), Box<dyn std::error::Error>> {
    let author = PublicKey::from_wire_hex(
        "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
    )?;
    let filter = Filter::new().kinds([30023.into()])?.authors([author])?;
    if filter.limit_bound().is_some() {
        return Err("addressable kinds without #d are unbounded".into());
    }
    Ok(())
}
```

## Bunker URI secret encoding

`BunkerUri` and `NostrConnectUri` no longer implement `Display`, so secrets are not printed accidentally. Call `to_uri()` when producing the wire URI and `secret_matches`/`secret()` when checking or exporting a secret explicitly.

Before (Rust, 0.18.0)

```rust before
use nk_core::nips::nip46::{BunkerUri, NostrConnectUri};

fn print_uri(uri: &BunkerUri, connect: &NostrConnectUri) {
    println!("{uri}");
    println!("{connect}");
}
```

After (Rust)

```rust after
use nk_core::nips::nip46::{BunkerUri, NostrConnectUri};

fn print_uri(uri: &BunkerUri, connect: &NostrConnectUri) {
    println!("signer URI: {}", uri.to_uri());
    println!("connect URI: {}", connect.to_uri());
}
```

## NIP-98 payload type

NIP-98 payload options are typed as raw bytes or UTF-8 strings instead of `unknown`. Pass the exact request body so its SHA-256 can be bound to the token; serialize a JSON body yourself instead of relying on the old object fallback.

Before (TypeScript, 0.18.0)

```ts before
import type { Event, EventTemplate } from "@qntx/nostr/core";
import { getToken } from "@qntx/nostr/nips/nip98";

declare const sign: (template: EventTemplate) => Promise<Event>;
await getToken("https://api.example.com/upload", "POST", sign, {
  payload: { arbitrary: "object" },
});
```

After (TypeScript)

```ts after
import type { Event, EventTemplate } from "@qntx/nostr/core";
import { getToken } from "@qntx/nostr/nips/nip98";

declare const sign: (template: EventTemplate) => Promise<Event>;
const token = await getToken("https://api.example.com/upload", "POST", sign, {
  payload: JSON.stringify({ arbitrary: "object" }),
});
void token;
```

## Kind classification

`isRegularKind` and `Kind::is_regular` now agree with the central kind classification: regular means every kind outside the replaceable, ephemeral, and addressable classes, including kinds 40000 and above. Remove local `kind >= 40000` workarounds so storage logic has one classification decision point.

Before (TypeScript, 0.18.0)

```ts before
import { isRegularKind } from "@qntx/nostr/core";

function isPersistentKind(kind: number): boolean {
  return isRegularKind(kind) || kind >= 40_000;
}
void isPersistentKind;
```

After (TypeScript)

```ts after
import { isRegularKind } from "@qntx/nostr/core";

function isPersistentKind(kind: number): boolean {
  return isRegularKind(kind);
}
void isPersistentKind;
```

Before (Rust, 0.18.0)

```rust before
use nk_core::Kind;

fn is_persistent_kind(kind: Kind) -> bool {
    kind.is_regular() || kind.as_u16() >= 40_000
}
```

After (Rust)

```rust after
use nk_core::Kind;

fn is_persistent_kind(kind: Kind) -> bool {
    kind.is_regular()
}
```

## Schema versions

SQLite and IndexedDB caches use new schema versions. Old databases are recreated and lose only the local cache; databases written by a newer version are refused instead of being opened destructively. Opening code can remain unchanged, but catch `unsupported-schema`/`Error::UnsupportedSchema` when a controlled downgrade needs a clear operator error.

Before (TypeScript, 0.18.0)

```ts before
import { SqliteEventStore } from "@qntx/nostr/storage";
import type { SqlDriver } from "@qntx/nostr/storage";

declare const driver: SqlDriver;
const store = await SqliteEventStore.open(driver);
void store;
```

After (TypeScript)

```ts after
import { SqliteEventStore, StorageError } from "@qntx/nostr/storage";
import type { SqlDriver } from "@qntx/nostr/storage";

declare const driver: SqlDriver;
let store: SqliteEventStore;
try {
  store = await SqliteEventStore.open(driver);
} catch (error) {
  if (error instanceof StorageError && error.code === "unsupported-schema") {
    throw new Error("the cache database was written by a newer version", { cause: error });
  }
  throw error;
}
void store;
```

Before (Rust, 0.18.0)

```rust before
use nk_store::SqliteStore;

fn open() -> Result<SqliteStore, nk_store::Error> {
    SqliteStore::open("cache.db")
}
```

After (Rust)

```rust after
use nk_store::SqliteStore;

fn open() -> Result<SqliteStore, nk_store::Error> {
    match SqliteStore::open("cache.db") {
        Ok(store) => Ok(store),
        Err(error @ nk_store::Error::UnsupportedSchema { .. }) => {
            eprintln!("the cache database was written by a newer version: {error}");
            Err(error)
        }
        Err(error) => Err(error),
    }
}
```

## Store policy and test harness

Tombstone bounds are fixed store policy at `MAX_TOMBSTONES`, so the per-store `maxTombstones` knobs are gone. Store conformance cases now receive an `open` callback with an injected clock instead of an already-open store. Store query methods also reject filter plans above `MAX_FILTER_PLANS` with the typed `filter-too-complex` / `FilterTooComplex` error instead of executing an unbounded statement product.

Before (TypeScript, 0.18.0)

```ts before
import { MemoryEventStore, MemoryIndex } from "@qntx/nostr/storage";
import { ReactiveEventStore } from "@qntx/nostr/store";
import { eventStoreConformanceCases } from "@qntx/nostr/testing";

declare const test: (name: string, run: () => Promise<void>) => void;

const index = new MemoryIndex({ maxTombstones: 1_000 });
const reactive = new ReactiveEventStore({ maxTombstones: 1_000 });
for (const c of eventStoreConformanceCases) {
  test(c.name, async () => {
    await c.run(new MemoryEventStore());
  });
}
void index;
void reactive;
```

After (TypeScript)

```ts after
import { MemoryEventStore, MemoryIndex } from "@qntx/nostr/storage";
import { ReactiveEventStore } from "@qntx/nostr/store";
import { eventStoreConformanceCases } from "@qntx/nostr/testing";

declare const test: (name: string, run: () => Promise<void>) => void;

const index = new MemoryIndex();
const reactive = new ReactiveEventStore();
for (const c of eventStoreConformanceCases) {
  test(c.name, async () => {
    await c.run(async ({ now }) => {
      const store = new MemoryEventStore({ now });
      await store.clear();
      return store;
    });
  });
}
void index;
void reactive;
```

## NWC metadata values

NWC metadata is a validated canonical JSON object in nk-core, not an arbitrary string spliced into the request. Parse once with `Metadata::parse` and pass the typed value.

Before (Rust, 0.18.0)

```rust before
use nk_core::nips::nip47::PayInvoiceParams;

fn attach(params: &mut PayInvoiceParams) {
    params.metadata = Some(String::from(r#"{"comment":"coffee"}"#));
}
```

After (Rust)

```rust after
use nk_core::nips::nip47::{Metadata, PayInvoiceParams};

fn attach(params: &mut PayInvoiceParams) -> Result<(), nk_core::nips::nip47::Error> {
    params.metadata = Some(Metadata::parse(r#"{"comment":"coffee"}"#)?);
    Ok(())
}
```

## WebAssembly artifact version

`@qntx/nostr-wasm` requires ABI version 5 and the matching artifact integrity. Applications using the package's bundled artifact need no source change; applications self-hosting the artifact must replace the old bytes with the artifact shipped by 0.19.0. The URL need not change — the artifact content and `NOSTR_WASM_INTEGRITY` did.

Before (TypeScript, 0.18.0)

```ts before
import { NOSTR_WASM_INTEGRITY } from "@qntx/nostr-wasm";

// Serves the artifact copied from @qntx/nostr-wasm 0.18.0.
const response = await fetch("/static/nostr_wasm.wasm", {
  integrity: NOSTR_WASM_INTEGRITY,
});
console.log(response);
```

After (TypeScript)

```ts after
import { NOSTR_WASM_INTEGRITY } from "@qntx/nostr-wasm";

// Same URL, now serving the artifact copied from @qntx/nostr-wasm 0.19.0.
const response = await fetch("/static/nostr_wasm.wasm", {
  integrity: NOSTR_WASM_INTEGRITY,
});
void response;
```

## NIP-46 test doubles

The fake NIP-46 signer validates the connection secret. Tests that connect with a secret must configure the same secret on the fake signer.

Before (TypeScript, 0.18.0)

```ts before
import { createFakeNip46Signer } from "@qntx/nostr/testing";
import type { FakeRelayNetwork } from "@qntx/nostr/testing";

declare const network: FakeRelayNetwork;
// The client under test connects with secret "the-handshake-secret".
createFakeNip46Signer({
  network,
  relayUrl: "wss://relay.example",
  clientPubkey: "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
});
```

After (TypeScript)

```ts after
import { createFakeNip46Signer } from "@qntx/nostr/testing";
import type { FakeRelayNetwork } from "@qntx/nostr/testing";

declare const network: FakeRelayNetwork;
// Configure the same secret the client under test uses.
createFakeNip46Signer({
  network,
  relayUrl: "wss://relay.example",
  clientPubkey: "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
  secret: "the-handshake-secret",
});
```

## Behaviour changes without a type error

These changes can alter runtime behaviour even when existing code still compiles.

- **Untrusted relay URLs are default-deny.** Relays learned from events, pointers, and remote signers must carry an explicit `ws://` or `wss://` scheme as written. Plaintext `ws://` hints and private hosts are dropped unless the consuming API opts in: TS pool/client options use `allowInsecure` and `allowPrivateHosts`, while a standalone TS gossip table takes the same pair in `GossipOptions.admission`; TS NIP-05 exposes `allowPrivateHosts` (HTTP is not a relay hint there); nk `GossipOptions` and `RemoteSignerOptions` use `allow_insecure` and `allow_private_hosts`, while nk `HttpOptions` exposes `allow_private_hosts` for NIP-05 host admission. Admission never filters caller-configured relays. That does not bypass TS pool's plaintext-connection rule for a direct dial: `trustedInsecureOrigins` can trust a caller-configured `ws://` origin, but it never admits `ws://` hints learned from events. Dev setups whose seeded relay lists or hints point at `ws://127.0.0.1…` need both `allowInsecure` and `allowPrivateHosts` (TS) or `allow_insecure` and `allow_private_hosts` (nk), in dev builds only.

- **NIP-05 refuses private hosts before lookup.** TS and nk do not issue the HTTP request unless private hosts are explicitly enabled; TS fails with `HttpError` code `"private-host"` and nk with `http::Error::PrivateHost`.

- **NIP-40 expiration is enforced.** Memory, SQLite, IndexedDB, test utilities, and fake relays refuse expired events consistently. Sync reports expose refused downloads in `expired`/`SyncReport::expired`.

- **JSON validation is stricter.** Lone surrogates are rejected in event text and frames as well as NIP-05/NIP-11/Blossom documents, NWC/NIP-46 payloads, stored tag arrays, and tokens. Rust rejects duplicate object keys at any depth, including inside otherwise ignored values; TS follows `JSON.parse` last-wins for duplicate keys, the documented `nonCanonicalJson` divergence class.

- **HTTP exchanges are bounded and timed.** JSON documents cap at 1 MiB, blobs cap at 16 MiB by default, server-supplied text is truncated, and whole exchanges have a 10-second default deadline unless overridden.

- **NIP-42 authentication is budgeted.** A connection has at most one in-flight AUTH signature and spends at most 8 signatures before `authlimit`/failure. Reconnect backoff resets only after a connection stayed up for 10 seconds.

- **Relay routing is capped.** The TS pool has a configurable soft default of 64 relays; nk bounds routed relays at 256, evicts idle entries, and returns `Error::PoolFull` only when a full pool has no idle entry to evict. Each routed operation uses at most 32 distinct untrusted relays, first-come in the documented routing order, and reports skipped relays. Caller-configured relays are exempt.

- **Fetches are capped.** At most 10,000 distinct events are collected per fetch (`maxFetchEvents` in TS, `RelayOptions::max_fetch_events` in nk). TS rejects with `RelayTooManyEventsError` past the cap; nk fails with `Error::TooManyEvents`. A zero intrinsic filter bound such as `limit: 0` completes immediately without sending a REQ.

- **Peer messages are truncated.** Relay `OK`/`CLOSED`/`NOTICE` reasons (TS and nk) and nk NIP-46 remote-signer error strings are truncated to 512 Unicode scalar values (`MAX_PEER_MESSAGE_CHARS`). In nk they are data fields (`Refused { reason }`, `Remote { message }`, `PublishOutcome::message`, `FetchEnd::Closed`) and never part of `Display`.

- **Event verification is stricter and verifier-local.** Verification caches belong to a single verifier. A custom backend's `verifySerialized` succeeds only when it returns exactly `true`; a throw or any other value is a failed verification. `finalizeEvent`/`signEvent` output is not automatically treated as already verified. `onEventSeen` and private-message consumers receive events only after filter match and verification; duplicates may still be reported when a handler is installed.

- **`onAbort` on an already-aborted signal runs once in a microtask.** Previously it never ran. The returned disposer cancels the pending microtask.

- **Local database schemas changed.** SQLite and IndexedDB databases at older versions are recreated; the local cache is lost and events are fetched again from relays. Databases created by a newer version are refused with `unsupported-schema` in TS or `Error::UnsupportedSchema` in nk-store.

- **Store memory is bounded.** Pending deletions and direct tombstones are capped at 100,000 each with fair-share eviction: the deleter holding the most entries loses its oldest entry, and an evicted id tombstone lets that event be accepted again. These caps do not refuse work. Filter plans above 1024 statements are refused with `filter-too-complex` in TS or `Error::FilterTooComplex` in nk-store.
