import { getFilterLimit } from "@qntx/nostr/core";

const author = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";
const limit = getFilterLimit({ kinds: [30023], authors: [author] });
if (limit !== Number.POSITIVE_INFINITY) {
  throw new Error("addressable kinds without #d are unbounded");
}
