import { SqliteEventStore, StorageError } from "@qntx/nostr/storage";
import type { SqlDriver } from "@qntx/nostr/storage";

declare const driver: SqlDriver;
let store: SqliteEventStore;
try {
  store = await SqliteEventStore.open(driver);
} catch (error) {
  if (error instanceof StorageError && error.code === "unsupported-schema") {
    throw new Error("the cache database was written by a newer version", { cause: error });
  }
  throw error;
}
void store;
