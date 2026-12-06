import { HttpError } from "@qntx/nostr/nips/http";

try {
  throw new HttpError("bad-status", { status: 500 });
} catch (error) {
  if (error instanceof HttpError && error.code === "bad-status") {
    void error.status;
  }
}
