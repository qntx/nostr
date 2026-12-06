import { isRegularKind } from "@qntx/nostr/core";

if (!isRegularKind(40_000)) {
  throw new Error("kinds 40000 and above are regular");
}
