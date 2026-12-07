import { NOSTR_WASM_INTEGRITY } from "@qntx/nostr-wasm";

// Same URL, now serving the artifact copied from @qntx/nostr-wasm 0.19.0.
const response = await fetch("/static/nostr_wasm.wasm", {
  integrity: NOSTR_WASM_INTEGRITY,
});
void response;
