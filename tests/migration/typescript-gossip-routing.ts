import { Gossip } from "@qntx/nostr/gossip";

const gossip = new Gossip();
const routing = gossip.route([{ kinds: [1] }]);
for (const [relay, filters] of routing.perRelay) {
  void relay;
  void filters;
}
void routing.remainder;
void routing.skipped;
