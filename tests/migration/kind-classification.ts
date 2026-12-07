import { isRegularKind } from "@qntx/nostr/core";

function isPersistentKind(kind: number): boolean {
  return isRegularKind(kind);
}
void isPersistentKind;
