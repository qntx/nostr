import * as ns_client from "../../src/client/index.ts";
import * as ns_core from "../../src/core/index.ts";
import * as ns_gossip from "../../src/gossip/index.ts";
import * as ns_index from "../../src/index.ts";
import * as ns_loaders from "../../src/loaders/index.ts";
import * as ns_nips_blossom from "../../src/nips/blossom.ts";
import * as ns_nips_nip04 from "../../src/nips/nip04.ts";
import * as ns_nips_nip05 from "../../src/nips/nip05.ts";
import * as ns_nips_nip10 from "../../src/nips/nip10.ts";
import * as ns_nips_nip11 from "../../src/nips/nip11.ts";
import * as ns_nips_nip13 from "../../src/nips/nip13.ts";
import * as ns_nips_nip17 from "../../src/nips/nip17.ts";
import * as ns_nips_nip19 from "../../src/nips/nip19.ts";
import * as ns_nips_nip21 from "../../src/nips/nip21.ts";
import * as ns_nips_nip27 from "../../src/nips/nip27.ts";
import * as ns_nips_nip42 from "../../src/nips/nip42.ts";
import * as ns_nips_nip44 from "../../src/nips/nip44.ts";
import * as ns_nips_nip46 from "../../src/nips/nip46.ts";
import * as ns_nips_nip47 from "../../src/nips/nip47.ts";
import * as ns_nips_nip49 from "../../src/nips/nip49.ts";
import * as ns_nips_nip51 from "../../src/nips/nip51.ts";
import * as ns_nips_nip57 from "../../src/nips/nip57.ts";
import * as ns_nips_nip59 from "../../src/nips/nip59.ts";
import * as ns_nips_nip65 from "../../src/nips/nip65.ts";
import * as ns_nips_nip77 from "../../src/nips/nip77.ts";
import * as ns_nips_nip98 from "../../src/nips/nip98.ts";
import * as ns_relay from "../../src/relay/index.ts";
import * as ns_signer from "../../src/signer/index.ts";
import * as ns_storage from "../../src/storage/index.ts";
import * as ns_store from "../../src/store/index.ts";

/**
 * Namespace import of every runtime-neutral subpath export of `@qntx/nostr`, keyed by the
 * package.json `exports` key. `./testing` is excluded: its index re-exports `src/testing/serve.ts`,
 * the declared Node-only lint exception, which cannot load on a platform-neutral runtime.
 * `./package.json` is not a module. The smoke bundle statically links this table, so every export
 * the SDK ships is proven to evaluate on the Hermes runtime under test.
 */
export const entryPoints: {
  ".": typeof ns_index;
  "./client": typeof ns_client;
  "./core": typeof ns_core;
  "./gossip": typeof ns_gossip;
  "./loaders": typeof ns_loaders;
  "./nips/blossom": typeof ns_nips_blossom;
  "./nips/nip04": typeof ns_nips_nip04;
  "./nips/nip05": typeof ns_nips_nip05;
  "./nips/nip10": typeof ns_nips_nip10;
  "./nips/nip11": typeof ns_nips_nip11;
  "./nips/nip13": typeof ns_nips_nip13;
  "./nips/nip17": typeof ns_nips_nip17;
  "./nips/nip19": typeof ns_nips_nip19;
  "./nips/nip21": typeof ns_nips_nip21;
  "./nips/nip27": typeof ns_nips_nip27;
  "./nips/nip42": typeof ns_nips_nip42;
  "./nips/nip44": typeof ns_nips_nip44;
  "./nips/nip46": typeof ns_nips_nip46;
  "./nips/nip47": typeof ns_nips_nip47;
  "./nips/nip49": typeof ns_nips_nip49;
  "./nips/nip51": typeof ns_nips_nip51;
  "./nips/nip57": typeof ns_nips_nip57;
  "./nips/nip59": typeof ns_nips_nip59;
  "./nips/nip65": typeof ns_nips_nip65;
  "./nips/nip77": typeof ns_nips_nip77;
  "./nips/nip98": typeof ns_nips_nip98;
  "./relay": typeof ns_relay;
  "./signer": typeof ns_signer;
  "./storage": typeof ns_storage;
  "./store": typeof ns_store;
} = {
  ".": ns_index,
  "./client": ns_client,
  "./core": ns_core,
  "./gossip": ns_gossip,
  "./loaders": ns_loaders,
  "./nips/blossom": ns_nips_blossom,
  "./nips/nip04": ns_nips_nip04,
  "./nips/nip05": ns_nips_nip05,
  "./nips/nip10": ns_nips_nip10,
  "./nips/nip11": ns_nips_nip11,
  "./nips/nip13": ns_nips_nip13,
  "./nips/nip17": ns_nips_nip17,
  "./nips/nip19": ns_nips_nip19,
  "./nips/nip21": ns_nips_nip21,
  "./nips/nip27": ns_nips_nip27,
  "./nips/nip42": ns_nips_nip42,
  "./nips/nip44": ns_nips_nip44,
  "./nips/nip46": ns_nips_nip46,
  "./nips/nip47": ns_nips_nip47,
  "./nips/nip49": ns_nips_nip49,
  "./nips/nip51": ns_nips_nip51,
  "./nips/nip57": ns_nips_nip57,
  "./nips/nip59": ns_nips_nip59,
  "./nips/nip65": ns_nips_nip65,
  "./nips/nip77": ns_nips_nip77,
  "./nips/nip98": ns_nips_nip98,
  "./relay": ns_relay,
  "./signer": ns_signer,
  "./storage": ns_storage,
  "./store": ns_store,
};
