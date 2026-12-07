/* oxlint-disable typescript/require-await -- the migration fixture only demonstrates the asynchronous response shape */
import type { Nip05Fetch } from "@qntx/nostr/nips/nip05";

const bytes = new TextEncoder().encode('{"names":{}}');
const fetchImpl: Nip05Fetch = async () => ({
  ok: true,
  status: 200,
  headers: {
    get: (name) => (name.toLowerCase() === "content-length" ? String(bytes.length) : null),
  },
  arrayBuffer: async () => {
    const buffer = new ArrayBuffer(bytes.length);
    new Uint8Array(buffer).set(bytes);
    return buffer;
  },
});
void fetchImpl;
