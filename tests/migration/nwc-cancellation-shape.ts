import { NwcCancelledError } from "@qntx/nostr/nips/nip47";
import type { NwcClient } from "@qntx/nostr/nips/nip47";

declare const client: NwcClient;
try {
  await client.payInvoice({ invoice: "lnbc1example" });
} catch (error) {
  if (!(error instanceof NwcCancelledError)) {
    throw error;
  }
  if (error.code === "outcome-unknown") {
    const lookup = await client.lookupInvoice({ invoice: "lnbc1example" });
    void lookup;
  }
}
