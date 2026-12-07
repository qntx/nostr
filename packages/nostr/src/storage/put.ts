import type { Event } from "../core/event.ts";
import { isReplaceableWinner, validateSignedEvent } from "../core/event.ts";
import { isEphemeralKind, Kind } from "../core/kind.ts";
import { eventAddress, eventExpiration } from "../core/tag.ts";
import { coordinateRemovals, planDeletion } from "./deletion.ts";
import type { DeletionPlan, DeletionState } from "./deletion.ts";
import type { PutResult } from "./types.ts";

/** Expiry is inclusive: an event is expired when its expiration is `<= now` unix seconds. */
export function isExpired(event: Event, now: number): boolean {
  const expiration = eventExpiration(event);
  return expiration !== undefined && expiration <= now;
}

export function outboxBoundKey(pubkey: string, kind: number): string {
  return `${pubkey.toLowerCase()}:${kind}`;
}

export type PutDecision =
  | {
      readonly action: "skip";
      readonly result: "duplicate" | "ephemeral" | "rejected" | "invalid" | "expired";
      readonly event: Event;
    }
  | { readonly action: "tombstone"; readonly result: "duplicate"; readonly event: Event }
  | {
      readonly action: "delete";
      readonly result: "deleted";
      readonly event: Event;
      readonly plan: DeletionPlan;
      readonly coordIds: ReadonlyArray<string>;
    }
  | {
      readonly action: "insert";
      readonly result: "accepted" | "replaced";
      readonly event: Event;
      readonly address?: string | undefined;
      readonly replaceId?: string | undefined;
    };

export type PutLookup = {
  /** True when an id tombstone already covers this id. */
  isDeleted: (id: string) => boolean;
  /** True when this exact `(target id, deleter pubkey)` pending entry exists. */
  isPending: (id: string, pubkey: string) => boolean;
  /** Maximum coordinate tombstone timestamp for a canonical event address. */
  coordinateUntil: (address: string) => number | undefined;
  getById: (
    id: string,
  ) => Pick<Event, "id" | "pubkey" | "kind" | "created_at" | "tags"> | undefined;
  /**
   * Current replaceable winner for an address. `evicted: true` marks an eviction watermark: the
   * winning event body was dropped, but its id/created_at still reject older versions, and a re-put
   * of the watermarked id re-inserts it.
   */
  getReplaceable: (
    address: string,
  ) => (Pick<Event, "id" | "created_at"> & { evicted?: boolean }) | undefined;
};

function covers(event: Event, lookup: PutLookup): boolean {
  if (lookup.isDeleted(event.id)) {
    return true;
  }
  if (event.kind === Kind.EventDeletion) {
    return false;
  }
  if (lookup.isPending(event.id, event.pubkey)) {
    return true;
  }
  const address = eventAddress(event);
  if (address === undefined) {
    return false;
  }
  const until = lookup.coordinateUntil(address);
  return until !== undefined && event.created_at <= until;
}

export function decidePut(raw: Event, lookup: PutLookup, now: number): PutDecision {
  // Canonical-input precondition: non-canonical events are never indexed.
  if (!validateSignedEvent(raw)) {
    return { action: "skip", result: "invalid", event: raw };
  }
  const event = raw;
  if (isExpired(event, now)) {
    return { action: "skip", result: "expired", event };
  }
  if (lookup.isDeleted(event.id) || lookup.getById(event.id)) {
    return { action: "skip", result: "duplicate", event };
  }
  if (event.kind === Kind.EventDeletion) {
    const plan = planDeletion(event, lookup.getById);
    const coordIds = coordinateRemovals(plan.coordinates, lookup.getReplaceable);
    return { action: "delete", result: "deleted", event, plan, coordIds };
  }
  if (covers(event, lookup)) {
    return { action: "tombstone", result: "duplicate", event };
  }
  if (isEphemeralKind(event.kind)) {
    return { action: "skip", result: "ephemeral", event };
  }
  const address = eventAddress(event);
  if (address !== undefined) {
    const prev = lookup.getReplaceable(address);
    // A stored incumbent rejects stale versions; an eviction watermark does
    // the same, except a re-put of the watermarked id re-inserts it.
    if (prev && prev.id !== event.id && !isReplaceableWinner(event, prev)) {
      return { action: "skip", result: "rejected", event };
    }
    if (prev !== undefined && prev.evicted !== true) {
      return { action: "insert", result: "replaced", event, address, replaceId: prev.id };
    }
    return { action: "insert", result: "accepted", event, address };
  }
  return { action: "insert", result: "accepted", event };
}

export function applyPutMemory(
  s: {
    deletion: DeletionState;
    indexInsert: (event: Event) => void;
    indexRemove: (id: string) => boolean;
  },
  d: PutDecision,
): PutResult {
  if (d.action === "skip") {
    return d.result;
  }
  if (d.action === "tombstone") {
    s.deletion.addIdTombstone(d.event.id, d.event.pubkey);
    s.deletion.consumePending(d.event.id);
    return "duplicate";
  }
  if (d.action === "delete") {
    s.deletion.consumePending(d.event.id);
    s.deletion.absorb(d.plan, d.event.pubkey);
    for (const id of d.plan.removeIds) {
      s.indexRemove(id);
    }
    for (const id of d.coordIds) {
      s.deletion.addIdTombstone(id, d.event.pubkey);
      s.deletion.consumePending(id);
      s.indexRemove(id);
    }
    s.indexInsert(d.event);
    return "deleted";
  }
  if (d.replaceId !== undefined) {
    s.indexRemove(d.replaceId);
  }
  s.deletion.consumePending(d.event.id);
  s.indexInsert(d.event);
  return d.result;
}
