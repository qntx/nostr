/* oxlint-disable typescript/require-await -- the migration fixture only demonstrates the asynchronous response shape */
import type { Nip05Fetch } from "@qntx/nostr/nips/nip05";

const fetchImpl: Nip05Fetch = async () => ({
  ok: true,
  status: 200,
  headers: { get: () => null },
  arrayBuffer: async () => new TextEncoder().encode('{"names":{}}').buffer,
});
void fetchImpl;
