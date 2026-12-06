import type { SyncSummary } from "@qntx/nostr/client";

function report(summary: SyncSummary) {
  void summary.sent.length;
  void summary.received.length;
  void summary.expired.length;
  void summary.deferred.length;
}
void report;
