import { configuredRelayUrls, Gossip, groupAuthorsByOutboxRelay } from "@qntx/nostr";

const gossip = new Gossip();
const bootstrap = configuredRelayUrls(["wss://relay.example"]);
const grouped = groupAuthorsByOutboxRelay(["aa"], gossip, bootstrap);
void grouped;
