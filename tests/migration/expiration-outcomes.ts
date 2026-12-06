/* oxlint-disable typescript/consistent-return -- the migration example relies on exhaustive-switch checking */
import type { SyncSummary } from "@qntx/nostr/client";
import type { PutResult } from "@qntx/nostr/storage";

function describe(result: PutResult): string {
  switch (result) {
    case "accepted":
      return "stored";
    case "duplicate":
      return "already stored";
    case "replaced":
      return "replaced an older event";
    case "rejected":
      return "stale or deleted";
    case "ephemeral":
      return "not stored";
    case "deleted":
      return "deletion processed";
    case "invalid":
      return "invalid";
    case "expired":
      return "expired";
  }
}

function report(summary: SyncSummary) {
  void summary.sent.length;
  void summary.received.length;
  void summary.expired.length;
  void summary.deferred.length;
}
void describe;
void report;
