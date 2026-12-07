import type { Event, EventTemplate } from "@qntx/nostr/core";
import { getToken } from "@qntx/nostr/nips/nip98";

declare const sign: (template: EventTemplate) => Promise<Event>;
const token = await getToken("https://api.example.com/upload", "POST", sign, {
  payload: JSON.stringify({ arbitrary: "object" }),
});
void token;
