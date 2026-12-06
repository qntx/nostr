import type { CreateLoadersOptions } from "@qntx/nostr/loaders";
import { Pool } from "@qntx/nostr/relay";
import type { RelayDialer } from "@qntx/nostr/relay";

const pool = new Pool();
const dialer: RelayDialer = pool;
declare const base: Omit<CreateLoadersOptions, "dialer">;
const options: CreateLoadersOptions = { ...base, dialer };
void options;
