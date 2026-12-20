import { sha256 } from "@noble/hashes/sha2.js";

import { touchKey, trimOldest } from "./collections.ts";
import { serializeValidatedEvent, validateSignedEvent } from "./event.ts";
import type { Event } from "./event.ts";
import { nobleBackend } from "./key.ts";
import type { NostrBackend } from "./key.ts";
import { hexToBytes, utf8Encoder } from "./util.ts";

/** Whole-event verifier: return true iff the event's id and BIP-340 signature verify. */
export type EventVerifier = (event: Event) => boolean;

/**
 * Maximum successful `(id, pubkey, sig)` verdicts retained by one verifier. The key is fixed-size
 * hex, so 4096 entries bound the key payload at 1,048,576 UTF-16 code units plus Map overhead while
 * covering large multi-relay fan-outs.
 */
export const EVENT_VERIFIER_CACHE_SIZE = 4096;

/**
 * Build an event verifier delegating the signature check to `backend`. Each verifier owns its
 * verified/failed WeakSet pair and its content-addressed true-verdict cache: a verdict is cached
 * only after this verifier's own backend checked the event, and is never shared with
 * {@link verifyEvent} or another verifier. Exactly `true` is a successful verification; a throw or
 * any other value is a failed verification.
 *
 * Successful Schnorr verdicts are cached by `(id, pubkey, sig)`, concatenated without separators
 * because signed-event validation fixes the three hex lengths. A cache miss goes to
 * `verifySerialized`, whose contract already requires the canonical serialization hash to match
 * `id` before it may return true. Before a cached verdict is reused, the new object's canonical
 * serialization is hashed and compared with `id`; therefore reuse happens only when the object
 * commits to the same event id whose signature the backend already verified. This is sound under
 * the same SHA-256 second-preimage assumption that makes a Nostr event id name its canonical
 * content. False verdicts stay object-local in the failed WeakSet and are never shared across
 * distinct wire copies.
 */
export function createEventVerifier(backend: NostrBackend): EventVerifier {
  const verifiedEvents = new WeakSet<Event>();
  const failedEvents = new WeakSet<Event>();
  const verifiedByContent = new Map<string, true>();
  return (event) => {
    if (verifiedEvents.has(event)) {
      return true;
    }
    if (failedEvents.has(event)) {
      return false;
    }
    if (!validateSignedEvent(event)) {
      failedEvents.add(event);
      return false;
    }
    let serializedUtf8: Uint8Array;
    let id: Uint8Array;
    let contentKey: string;
    let contentHit: boolean;
    try {
      contentKey = event.id + event.pubkey + event.sig;
      contentHit = verifiedByContent.get(contentKey) === true;
      serializedUtf8 = utf8Encoder.encode(serializeValidatedEvent(event));
      id = hexToBytes(event.id);
    } catch {
      failedEvents.add(event);
      return false;
    }
    if (contentHit) {
      const digest = sha256(serializedUtf8);
      if (!digest.every((byte, index) => byte === id[index])) {
        failedEvents.add(event);
        return false;
      }
      touchKey(verifiedByContent, contentKey, true);
      verifiedEvents.add(event);
      return true;
    }
    let ok: unknown;
    try {
      ok = backend.verifySerialized(
        serializedUtf8,
        id,
        hexToBytes(event.pubkey),
        hexToBytes(event.sig),
      );
    } catch {
      failedEvents.add(event);
      return false;
    }
    if (ok === true) {
      verifiedEvents.add(event);
      verifiedByContent.set(contentKey, true);
      trimOldest(verifiedByContent, EVENT_VERIFIER_CACHE_SIZE);
      return true;
    }
    failedEvents.add(event);
    return false;
  };
}

/**
 * Verify event id and BIP-340 signature. Uses per-object and content-keyed caches without mutating
 * the event.
 */
export const verifyEvent: EventVerifier = createEventVerifier(nobleBackend);
