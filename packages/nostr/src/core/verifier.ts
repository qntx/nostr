import { serializeValidatedEvent, validateSignedEvent } from "./event.ts";
import type { Event } from "./event.ts";
import { nobleBackend } from "./key.ts";
import type { NostrBackend } from "./key.ts";
import { hexToBytes, utf8Encoder } from "./util.ts";

/** Whole-event verifier: return true iff the event's id and BIP-340 signature verify. */
export type EventVerifier = (event: Event) => boolean;

/**
 * Build an event verifier delegating the hash and signature check to `backend`. Each verifier owns
 * its verified/failed WeakSet pair: a verdict is cached only after this verifier's own backend
 * checked the event, and is never shared with {@link verifyEvent} or another verifier. Exactly
 * `true` is a successful verification; a throw or any other value is a failed verification.
 */
export function createEventVerifier(backend: NostrBackend): EventVerifier {
  const verifiedEvents = new WeakSet<Event>();
  const failedEvents = new WeakSet<Event>();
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
    let ok: unknown;
    try {
      ok = backend.verifySerialized(
        utf8Encoder.encode(serializeValidatedEvent(event)),
        hexToBytes(event.id),
        hexToBytes(event.pubkey),
        hexToBytes(event.sig),
      );
    } catch {
      failedEvents.add(event);
      return false;
    }
    if (ok === true) {
      verifiedEvents.add(event);
      return true;
    }
    failedEvents.add(event);
    return false;
  };
}

/** Verify event id and BIP-340 signature. Uses a WeakSet cache (does not mutate the event). */
export const verifyEvent: EventVerifier = createEventVerifier(nobleBackend);
