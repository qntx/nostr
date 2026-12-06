import { finalizeEvent, SecretKey, verifyEvent } from "@qntx/nostr/core";

const event = finalizeEvent(
  { kind: 1, created_at: 1_700_000_000, tags: [], content: "gm" },
  SecretKey.generate(),
);
if (!verifyEvent(event)) {
  throw new Error("signature verification failed");
}
