import { HttpError } from "@qntx/nostr/nips/blossom";

declare const upload: () => Promise<unknown>;
try {
  await upload();
} catch (error) {
  if (error instanceof HttpError && error.code === "bad-status") {
    void error.status;
    void error.serverText;
  }
}
