import { sha256 } from "@noble/hashes/sha2.js";

import { EventValidationError } from "./error.ts";
import type { Tag } from "./tag.ts";
import { isTag } from "./tag.ts";
import { bytesToHex, hasLoneSurrogate, isHex32, isHex64, isRecord, utf8Encoder } from "./util.ts";

/** Wire event template before pubkey/id/sig. */
export type EventTemplate = {
  readonly kind: number;
  readonly tags: ReadonlyArray<Tag>;
  readonly content: string;
  readonly created_at: number;
};

/** Event with pubkey, ready to hash and sign. */
export type UnsignedEvent = EventTemplate & {
  readonly pubkey: string;
};

/**
 * Fully formed NIP-01 event (JSON-friendly plain object). Fields are readonly at the type level;
 * wire interop remains plain JSON.
 */
export type Event = UnsignedEvent & {
  readonly id: string;
  readonly sig: string;
};

/** Cache of events whose signatures have been verified successfully. */
const verifiedEvents = new WeakSet<Event>();

/** Cache of events known to fail verification. */
const failedEvents = new WeakSet<Event>();

/** Cache of object identities that already passed {@link validateSignedEvent}. */
const validatedEvents = new WeakSet<Record<string, unknown>>();

export function markVerified(event: Event): void {
  verifiedEvents.add(event);
  failedEvents.delete(event);
}

export function markUnverified(event: Event): void {
  failedEvents.add(event);
  verifiedEvents.delete(event);
}

export function isMarkedVerified(event: Event): boolean {
  return verifiedEvents.has(event);
}

export function isMarkedFailed(event: Event): boolean {
  return failedEvents.has(event);
}

/**
 * Structural validation of an unsigned event, without the surrogate scans. {@link validateEvent}
 * adds the surrogate scans for objects that never were JSON text; {@link acceptWireEvent} is the
 * frame-path counterpart.
 */
function isEventShape(event: unknown): event is UnsignedEvent {
  if (!isRecord(event)) {
    return false;
  }
  if (
    typeof event["kind"] !== "number" ||
    !Number.isSafeInteger(event["kind"]) ||
    event["kind"] < 0 ||
    event["kind"] > 65535
  ) {
    return false;
  }
  if (typeof event["content"] !== "string") {
    return false;
  }
  if (
    typeof event["created_at"] !== "number" ||
    !Number.isSafeInteger(event["created_at"]) ||
    event["created_at"] < 0
  ) {
    return false;
  }
  if (typeof event["pubkey"] !== "string" || !isHex32(event["pubkey"])) {
    return false;
  }
  if (!Array.isArray(event["tags"])) {
    return false;
  }
  for (const tag of event["tags"]) {
    if (!isTag(tag)) {
      return false;
    }
  }
  return true;
}

/** Structural validation of an unsigned event (no crypto). */
export function validateEvent(event: unknown): event is UnsignedEvent {
  if (!isEventShape(event)) {
    return false;
  }
  // Lone surrogates are rejected per NIP-01: after JSON.parse they differ from
  // what serde_json (and thus Rust) can express, so the event id would diverge.
  if (hasLoneSurrogate(event.content)) {
    return false;
  }
  for (const tag of event.tags) {
    for (const item of tag) {
      if (hasLoneSurrogate(item)) {
        return false;
      }
    }
  }
  return true;
}

/** Shape of a full event including id and sig hex, without the surrogate scans. */
function isSignedEventShape(event: unknown): event is Event {
  if (!isEventShape(event)) {
    return false;
  }
  const e = event as Record<string, unknown>;
  return (
    typeof e["id"] === "string" &&
    isHex32(e["id"]) &&
    typeof e["sig"] === "string" &&
    isHex64(e["sig"])
  );
}

/**
 * Wire-frame event acceptance for the frame parsers, which already proved every string in the frame
 * well-formed by rejecting the raw text on any lone surrogate: the surrogate scans of
 * {@link validateSignedEvent} would re-check what the frame check covers, so the object is fully
 * validated here and enters the same identity cache, making the verifier's later
 * {@link validateSignedEvent} call a cache hit instead of a re-scan.
 */
export function acceptWireEvent(event: unknown): event is Event {
  if (!isSignedEventShape(event)) {
    return false;
  }
  validatedEvents.add(event);
  return true;
}

/** Structural validation of a full event including id and sig hex shape. */
export function validateSignedEvent(event: unknown): event is Event {
  if (isRecord(event) && validatedEvents.has(event)) {
    return true;
  }
  if (!validateEvent(event)) {
    return false;
  }
  const e = event as Record<string, unknown>;
  if (typeof e["id"] !== "string" || !isHex32(e["id"])) {
    return false;
  }
  if (typeof e["sig"] !== "string" || !isHex64(e["sig"])) {
    return false;
  }
  validatedEvents.add(e);
  return true;
}

/**
 * Canonical NIP-01 serialization used for hashing: JSON array `[0, pubkey, created_at, kind, tags,
 * content]` with no extra whitespace.
 */
export function serializeEvent(event: UnsignedEvent): string {
  if (!validateEvent(event)) {
    throw new EventValidationError("cannot serialize event with invalid shape");
  }
  return serializeValidatedEvent(event);
}

/**
 * Canonical serialization for an event already known valid (after {@link validateEvent} or
 * {@link validateSignedEvent}); identical output to {@link serializeEvent} without re-walking the
 * structural checks.
 */
export function serializeValidatedEvent(event: UnsignedEvent): string {
  return JSON.stringify([0, event.pubkey, event.created_at, event.kind, event.tags, event.content]);
}

/** SHA-256 of the canonical serialization, lowercase hex. */
export function getEventHash(event: UnsignedEvent): string {
  const serialized = serializeEvent(event);
  return bytesToHex(sha256(utf8Encoder.encode(serialized)));
}

/** Id tie-break: plain code-unit order (ids are canonical lowercase hex, so `<` is lexical). */
function compareIds(a: { id: string }, b: { id: string }): number {
  if (a.id < b.id) {
    return -1;
  }
  if (a.id > b.id) {
    return 1;
  }
  return 0;
}

/**
 * NIP-01 newest-first order: `created_at` descending, then `id` in plain code-unit order (ids are
 * canonical lowercase hex, so `<` is lexical order).
 */
export function compareEventsDesc(
  a: { id: string; created_at: number },
  b: { id: string; created_at: number },
): number {
  if (a.created_at !== b.created_at) {
    return b.created_at - a.created_at;
  }
  return compareIds(a, b);
}

/**
 * Sort events reverse-chronologically by `created_at`, then by `id` lexicographically. Mutates and
 * returns the array.
 */
export function sortEvents(events: Event[]): Event[] {
  return events.sort(compareEventsDesc);
}

/** Non-mutating sort; returns a new array. */
export function sortedEvents(events: ReadonlyArray<Event>): Event[] {
  return [...events].sort(compareEventsDesc);
}

/**
 * Negentropy item order: `created_at` ascending, then `id` lexicographic (`<`/`>`). Time axis is
 * opposite {@link sortEvents}; id tie-break is the same direction.
 */
export function itemCompare(
  a: { id: string; created_at: number },
  b: { id: string; created_at: number },
): number {
  if (a.created_at !== b.created_at) {
    return a.created_at - b.created_at;
  }
  return compareIds(a, b);
}

/**
 * NIP-01 replaceable/addressable winner: higher `created_at`, or equal timestamp and
 * lexicographically lower `id`.
 */
export function isReplaceableWinner(
  candidate: { created_at: number; id: string },
  incumbent: { created_at: number; id: string },
): boolean {
  if (candidate.created_at !== incumbent.created_at) {
    return candidate.created_at > incumbent.created_at;
  }
  return candidate.id < incumbent.id;
}

/** True when a signed event is the signed form of `unsigned` (kind/tags/content/time/pubkey). */
export function signedMatchesUnsigned(signed: Event, unsigned: UnsignedEvent): boolean {
  if (signed.kind !== unsigned.kind) {
    return false;
  }
  if (signed.content !== unsigned.content) {
    return false;
  }
  if (signed.created_at !== unsigned.created_at) {
    return false;
  }
  if (JSON.stringify(signed.tags) !== JSON.stringify(unsigned.tags)) {
    return false;
  }
  if (unsigned.pubkey && signed.pubkey !== unsigned.pubkey) {
    return false;
  }
  return true;
}
