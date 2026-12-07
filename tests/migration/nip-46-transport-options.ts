import type { Nip46SignerOptions, NostrSigner } from "@qntx/nostr/signer";

declare const clientSigner: NostrSigner;
const options: Nip46SignerOptions = {
  clientSigner,
  timeoutMs: 120_000,
};
void options;
