import { createEventVerifier, nobleBackend } from "@qntx/nostr/core";
import type { NostrBackend } from "@qntx/nostr/core";

declare const legacyVerifySerialized: (
  ...args: Parameters<NostrBackend["verifySerialized"]>
) => unknown;
const backend: NostrBackend = {
  ...nobleBackend,
  verifySerialized: (...args) => legacyVerifySerialized(...args) === true,
};
const verify = createEventVerifier(backend);
void verify;
