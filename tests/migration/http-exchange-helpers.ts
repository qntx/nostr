/* oxlint-disable typescript/require-await -- compile-only prebuffered adapter example. */
import type { ManualFetch } from "@qntx/nostr/nips/http";

const fetchImpl: ManualFetch = async () => ({
  ok: true,
  status: 200,
  headers: { get: () => null },
  arrayBuffer: async () => new TextEncoder().encode('{"names":{}}').buffer,
});
void fetchImpl;
