import { SqliteEventStore } from "@qntx/nostr/storage";
import type { SqlDriver } from "@qntx/nostr/storage";

declare const driver: SqlDriver;
const store = await SqliteEventStore.open(driver);
// Export important local data before upgrading; an old cache is recreated.
void store;
