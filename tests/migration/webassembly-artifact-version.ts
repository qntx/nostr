import { NOSTR_WASM_INTEGRITY } from "@qntx/nostr-wasm";

const response = await fetch("/nostr_wasm.wasm", {
  integrity: NOSTR_WASM_INTEGRITY,
});
void response;
