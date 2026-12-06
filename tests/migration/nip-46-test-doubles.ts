import { createFakeNip46Signer } from "@qntx/nostr/testing";
import type { FakeRelayNetwork } from "@qntx/nostr/testing";

declare const network: FakeRelayNetwork;
createFakeNip46Signer({
  network,
  relayUrl: "wss://relay.example",
  clientPubkey: "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
  secret: "the-handshake-secret",
});
