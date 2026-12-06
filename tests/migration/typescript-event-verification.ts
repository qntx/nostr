import { createEventVerifier, finalizeEvent, nobleBackend, SecretKey } from "@qntx/nostr/core";

const verify = createEventVerifier(nobleBackend);
const event = finalizeEvent(
  { kind: 1, created_at: 1_700_000_000, tags: [], content: "gm" },
  SecretKey.generate(),
);
if (!verify(event)) {
  throw new Error("signature verification failed");
}
