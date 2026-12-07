import { configuredRelayUrls } from "@qntx/nostr";
import type { Gossip } from "@qntx/nostr";

type GossipReader = Pick<Gossip, "outboxRelays" | "inboxRelays" | "dmRelays">;
const reader: GossipReader = {
  outboxRelays: () => configuredRelayUrls(["wss://outbox.example"]),
  inboxRelays: () => configuredRelayUrls(["wss://inbox.example"]),
  dmRelays: () => configuredRelayUrls(["wss://dm.example"]),
};
void reader;
