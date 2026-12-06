# Migration from 0.18.0 to 0.19.0

This guide is for applications upgrading either `@qntx/nostr` or the Rust crates `nk-core`, `nk-store`, and `nk` from 0.18.0 to 0.19.0. It covers breaking API changes first, then behaviour changes that compile without a type error.

## Contents

- [TypeScript event verification](#typescript-event-verification)
- [TypeScript gossip routing](#typescript-gossip-routing)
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
- [TypeScript internal event cache](#typescript-internal-event-cache)
- [NIP-46 test doubles](#nip-46-test-doubles)
- [WebAssembly artifact version](#webassembly-artifact-version)
- [NWC metadata values](#nwc-metadata-values)
- [Store policy and test harness](#store-policy-and-test-harness)
- [Behaviour changes without a type error](#behaviour-changes-without-a-type-error)

## TypeScript event verification

Event verification now uses a fresh verifier backend for each verifier, returns a strict boolean, and no longer treats `finalizeEvent` output as pre-verified. `isMarkedFailed` is gone with the old shared-cache design; reuse one verifier object for batches and check the boolean result.

Before (TypeScript, 0.18.0)

```ts before
import { finalizeEvent, isMarkedFailed, verifyEvent } from "@qntx/nostr/core";
import { SecretKey } from "@qntx/nostr/core";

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
import { createEventVerifier, finalizeEvent, nobleBackend, SecretKey } from "@qntx/nostr/core";

const verify = createEventVerifier(nobleBackend);
const event = finalizeEvent(
  { kind: 1, created_at: 1_700_000_000, tags: [], content: "gm" },
  SecretKey.generate(),
);
if (!verify(event)) {
  throw new Error("signature verification failed");
}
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
use nk::gossip::{Gossip, PublishRouting, Routing};
use nk_core::{Event, Filter};

fn inspect(gossip: &mut Gossip, filters: &[Filter], event: &Event) {
    let routing = gossip.route(filters);
    for (relay, filters) in &routing.per_relay {
        println!("{relay}: {}", filters.len());
    }
    let publish: PublishRouting = gossip.publish_relays(event);
    println!(
        "{} remainder, {} publish relays, {} skipped",
        routing.remainder.len(),
        publish.relays.len(),
        publish.skipped.len()
    );
}
```

## Expiration outcomes

Expired events are now refused consistently by stores and are reported separately by synchronization. Read `expired` in sync reports and treat store `Expired` outcomes as normal refusals rather than errors.

Before (TypeScript, 0.18.0)

```ts before
import type { SyncSummary } from "@qntx/nostr/client";

function report(summary: SyncSummary) {
  console.log(summary.sent.length, summary.received.length);
}
void report;
```

After (TypeScript)

```ts after
import type { SyncSummary } from "@qntx/nostr/client";

function report(summary: SyncSummary) {
  void summary.sent.length;
  void summary.received.length;
  void summary.expired.length;
  void summary.deferred.length;
}
void report;
```

Before (Rust, 0.18.0)

```rust before
fn report(report: &nk::client::SyncReport) {
    println!("sent {} received {}", report.sent.len(), report.received.len());
}
```

After (Rust)

```rust after
use nk::client::SyncReport;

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

try {
  throw new BlossomError("bad status 500", { status: 500 });
} catch (error) {
  if (error instanceof BlossomError) console.log(error.status, error.message);
}
```

After (TypeScript)

```ts after
import { HttpError } from "@qntx/nostr/nips/http";

try {
  throw new HttpError("bad-status", { status: 500 });
} catch (error) {
  if (error instanceof HttpError && error.code === "bad-status") {
    void error.status;
  }
}
```

Before (Rust, 0.18.0)

```rust before
use nk::relay::Error;

fn handle(error: Error) {
    match error {
        Error::Refused(reason) => eprintln!("refused: {reason}"),
        _ => {}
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
  if (error instanceof NwcCancelledError && error.code === "outcome-unknown") {
    const lookup = await client.lookupInvoice({ invoice: "lnbc1example" });
    void lookup;
  }
  throw error;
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

The TypeScript pool applies a configurable soft relay cap, defaulting to 64. The cap closes only idle non-pinned relays; explicitly configured relays remain exempt.

Before (TypeScript, 0.18.0)

```ts before
import { Pool } from "@qntx/nostr/relay";

const pool = new Pool();
console.log(pool);
```

After (TypeScript)

```ts after
import { Pool } from "@qntx/nostr/relay";

const pool = new Pool({ maxRelays: 128 });
void pool;
```

## Rust relay pool options

nk pool construction now takes `PoolOptions`, and client relay configuration moves under `ClientOptions::pool`; routed relays are bounded and idle-evicted by pool policy.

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

let mut pool_options = PoolOptions::default();
pool_options.idle_timeout = core::time::Duration::from_secs(300);
let pool = RelayPool::new(pool_options.clone());

let mut client_options = ClientOptions::default();
client_options.pool = pool_options;
drop(pool);
println!("client persistence: {}", client_options.persist);
```

## Loader context dialer

Loaders receive routing and admission through the pool-facing `RelayDialer` interface instead of a concrete pool. Rename the option and implement `fetch`/`subscribe`/`admit` when supplying a custom router.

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

## HTTP exchange helpers

Shared HTTP helpers now expose bounded exchanges and a minimal `ManualFetch` adapter contract. Adapter responses no longer need `json()`; provide bounded bytes through `arrayBuffer()` or a stream body.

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
import type { ManualFetch } from "@qntx/nostr/nips/http";

const fetchImpl: ManualFetch = async () => ({
  ok: true,
  status: 200,
  headers: { get: () => null },
  arrayBuffer: async () => new TextEncoder().encode('{"names":{}}').buffer,
});
void fetchImpl;
```

Before (Rust, 0.18.0)

```rust before
use nk::http::{Error, HttpClient};
use nk_core::nips::blossom::{BlobHash, Server};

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

async fn fetch_blob(server: &Server, hash: &BlobHash) -> Result<Vec<u8>, Error> {
    let mut options = HttpOptions::default();
    options.max_blob_size = 32 * 1024 * 1024;
    let http = HttpClient::new(options)?;
    http.get_blob(server, hash, Some(32 * 1024 * 1024)).await
}
```

## Rust fetch stream limit

`FetchEnd::Limit` is a new terminal variant for a fetch stopped at its intrinsic or configured bound. Add it to exhaustive matches and use `RelayOptions::max_fetch_events` to control the collection cap.

Before (Rust, 0.18.0)

```rust before
use nk::relay::FetchEnd;

fn inspect(end: FetchEnd) {
    match end {
        FetchEnd::Eose => println!("end of stored events"),
        FetchEnd::Closed(reason) => println!("closed: {reason}"),
        FetchEnd::Timeout => println!("timed out"),
        _ => {}
    }
}
```

After (Rust)

```rust after
use nk::relay::FetchEnd;

fn inspect(end: FetchEnd) {
    match end {
        FetchEnd::Limit => println!("the configured fetch cap stopped the stream"),
        _ => {}
    }
}
```

## Rust relay and gossip types

Relay lookup previously returned the shared connection directly. It now returns `Result` because the routed-relay cap can refuse to create it; `Routes` accessors return admitted wrappers rather than raw relay URLs.

Before (Rust, 0.18.0)

```rust before
use nk::pool::RelayPool;
use nk_core::RelayUrl;

fn inspect(pool: &RelayPool, url: &RelayUrl) {
    let relay = pool.relay(url);
    println!("{relay:?}");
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
use nk_core::nips::nip46::BunkerUri;

fn print_uri(uri: &BunkerUri) {
    println!("{uri}");
}
```

After (Rust)

```rust after
use nk_core::nips::nip46::{BunkerUri, NostrConnectUri};

fn print_uri(uri: &BunkerUri, connect: &NostrConnectUri) {
    let wire = uri.to_uri();
    if uri.secret_matches("the-handshake-secret") {
        println!("verified signer URI: {wire}");
    } else {
        println!("signer URI: {wire}");
    }
    println!("connect URI: {}", connect.to_uri());
    println!("connect secret length: {}", connect.secret().len());
}
```

## NIP-98 payload type

NIP-98 payload options are typed as raw bytes or UTF-8 strings instead of `unknown`. Pass the exact request body so its SHA-256 can be bound to the token.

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
  payload: new Uint8Array(),
});
void token;
```

## Kind classification

`isRegularKind` and `Kind::is_regular` now agree with the central kind classification: regular means every kind outside the replaceable, ephemeral, and addressable classes, including kinds 40000 and above. Review any persistence logic that treated 40000+ kinds as non-regular.

Before (TypeScript, 0.18.0)

```ts before
import { isRegularKind } from "@qntx/nostr/core";

if (isRegularKind(40_000)) {
  throw new Error("0.18 did not classify this kind as regular");
}
```

After (TypeScript)

```ts after
import { isRegularKind } from "@qntx/nostr/core";

if (!isRegularKind(40_000)) {
  throw new Error("kinds 40000 and above are regular");
}
```

Before (Rust, 0.18.0)

```rust before
use nk_core::Kind;

fn check() -> Result<(), &'static str> {
    if Kind::from(40_000).is_regular() {
        return Err("0.18 did not classify this kind as regular");
    }
    Ok(())
}
```

After (Rust)

```rust after
use nk_core::Kind;

if !Kind::from(40_000).is_regular() {
    return Err("kinds 40000 and above are regular".into());
}
```

## Schema versions

SQLite and IndexedDB caches use new schema versions. Old databases are recreated and lose only the local cache; databases written by a newer version are refused instead of being opened destructively.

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
import { SqliteEventStore } from "@qntx/nostr/storage";
import type { SqlDriver } from "@qntx/nostr/storage";

declare const driver: SqlDriver;
const store = await SqliteEventStore.open(driver);
// Export important local data before upgrading; an old cache is recreated.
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
    // Export important local data before upgrading; an old cache is recreated.
    SqliteStore::open("cache.db")
}
```

## TypeScript internal event cache

`RecentIds` and `RECENT_EVENT_IDS` were implementation details introduced only during the 0.19 development cycle and are not exported in 0.19. There is no 0.18 public migration because neither name existed in 0.18. Use an event store, sync summary, or relay metadata instead of depending on relay-client dedupe internals.

After (TypeScript)

```ts after
import { MemoryEventStore } from "@qntx/nostr/storage";

const store = new MemoryEventStore();
void store;
```

## Store policy and test harness

Tombstone bounds are fixed store policy, so the per-store `maxTombstones` knobs are gone. Store conformance cases own their injected clock and backend lifetime through the new `run` callback shape. Store query methods also reject filter plans above `MAX_FILTER_PLANS` with the typed `filter-too-complex` / `FilterTooComplex` error instead of executing an unbounded statement product.

Before (TypeScript, 0.18.0)

```ts before
import { MemoryIndex } from "@qntx/nostr/storage";

const index = new MemoryIndex({ maxTombstones: 1_000 });
console.log(index);
```

After (TypeScript)

```ts after
import { MemoryEventStore } from "@qntx/nostr/storage";
import type { EventStore } from "@qntx/nostr/storage";

const store = new MemoryEventStore({ now: () => 1_700_000_000 });
const open = async ({ now }: { now: () => number }): Promise<EventStore> =>
  new MemoryEventStore({ now });
void store;
void open;
```

## NWC metadata values

NWC metadata is a validated canonical JSON object in nk-core, not an arbitrary string spliced into the request. Parse once with `Metadata::parse` and pass the typed value.

Before (Rust, 0.18.0)

```rust before
use nk_core::nips::nip47::PayInvoiceParams;

fn attach(params: &mut PayInvoiceParams) {
    params.metadata = Some(String::from("{}"));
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

`@qntx/nostr-wasm` requires ABI version 5 and the matching artifact integrity. Deploy the artifact shipped with the package rather than reusing a cached 0.18.0 artifact.

Before (TypeScript, 0.18.0)

```ts before
import { NOSTR_WASM_INTEGRITY } from "@qntx/nostr-wasm";

const response = await fetch("/static/nostr_wasm-0.18.0.wasm", {
  integrity: NOSTR_WASM_INTEGRITY,
});
console.log(response);
```

After (TypeScript)

```ts after
import { NOSTR_WASM_INTEGRITY } from "@qntx/nostr-wasm";

const response = await fetch("/nostr_wasm.wasm", {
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
createFakeNip46Signer({
  network,
  relayUrl: "wss://relay.example",
  clientPubkey: "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
  secret: "the-handshake-secret",
});
```

## Behaviour changes without a type error

These changes can alter runtime behaviour even when existing code still compiles.

- **Untrusted relay URLs are default-deny.** Relay hints learned from events and pointers must carry an explicit `ws://` or `wss://` scheme. `ws://` hints and private hosts are dropped unless the relevant TS Pool/Client/Gossip/NIP-05 option sets `allowInsecure` or `allowPrivateHosts`, or the nk `GossipOptions`, `RemoteSignerOptions`, or `HttpOptions` sets `allow_insecure` or `allow_private_hosts`. Caller-configured local development relays are not filtered; only relays learned from untrusted data are.

- **NIP-05 refuses private hosts before lookup.** TS and nk do not issue the HTTP request unless `allowPrivateHosts`/`allow_private_hosts` is enabled.

- **NIP-40 expiration is enforced.** Memory, SQLite, IndexedDB, test utilities, and fake relays refuse expired events consistently. Sync reports expose refused downloads in `expired`/`SyncReport::expired`.

- **JSON validation is stricter.** Lone surrogates are rejected in event text and NIP documents; Rust also rejects duplicate object keys recursively, including keys inside otherwise ignored values.

- **HTTP exchanges are bounded and timed.** JSON documents cap at 1 MiB, blobs cap at 16 MiB by default, server-supplied text is truncated, and whole exchanges use `HTTP_TIMEOUT_MS` (10 seconds) unless overridden.

- **NIP-42 authentication is budgeted.** A connection accepts at most 8 signatures. Backoff state resets after 10 seconds of stable connectivity. Store authentication failure state is capped.

- **Relay routing is capped.** The TS pool has a configurable soft default of 64 relays; nk accepts at most 256 routed relays and then returns `Error::PoolFull`. Each routed operation uses at most 32 distinct untrusted relays, first-come in the documented routing order, and reports skipped relays. Caller-configured relays are exempt.

- **Fetches are capped.** At most 10,000 distinct events are collected per fetch (`maxFetchEvents` in TS, `RelayOptions::max_fetch_events` in nk); excess events close the fetch and fail it. A zero intrinsic filter bound such as `limit: 0` completes immediately without sending a REQ.

- **Peer messages are truncated.** NIP-46/NIP-47 peer text embedded in diagnostics is limited to 512 characters.

- **Event verification is stricter and verifier-local.** Verification caches belong to a single verifier, success must be checked as `=== true` where a truthy union is returned, and `finalizeEvent` output is not automatically treated as already verified. `onEventSeen` and private-message consumers now receive only verified events matching their request filters; duplicates may still be reported when a handler is installed.

- **`onAbort` on an already-aborted signal runs consistently.** Consumers should not rely on registration-time ordering differences.

- **Local database schemas changed.** SQLite and IndexedDB databases at older versions are recreated; the local cache is lost and events are fetched again from relays. Databases created by a newer version are refused with `unsupported-schema` in TS or `Error::UnsupportedSchema` in nk-store.

- **Store memory is bounded.** Tombstones, pending deletions, and filter plans have hard caps; once a cap is reached the store refuses additional work instead of growing without bound.

- **HTTP URL admission is explicit.** Raw relay hints are not upgraded from bare hostnames or HTTP(S) URLs; normalize caller-owned configuration yourself before handing it to gossip or signer APIs.
