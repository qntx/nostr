import type { Event, UnsignedEvent } from "../core/event.ts";
import type { NostrBackend, SecretKeyInput } from "../core/key.ts";
import { Keys, nobleBackend, signEvent } from "../core/key.ts";
import * as nip04 from "../nips/nip04.ts";
import * as nip44 from "../nips/nip44.ts";
import type { Nip44DecryptOptions } from "../nips/nip44.ts";
import * as nip59 from "../nips/nip59.ts";
import type { Rumor } from "../nips/nip59.ts";
import { ConversationKeyCache } from "./conversation-keys.ts";
import { SignerDisposedError } from "./error.ts";
import type { NostrSigner } from "./types.ts";

/** Local secret-key signer with NIP-04 (legacy) and NIP-44 support. */
export class KeysSigner implements NostrSigner {
  readonly #keys: Keys;
  readonly #convKeys = new ConversationKeyCache();
  #disposed = false;

  constructor(secretKey: SecretKeyInput | Keys, options?: { backend?: NostrBackend | undefined }) {
    this.#keys =
      secretKey instanceof Keys
        ? secretKey
        : Keys.fromSecretKey(secretKey, options?.backend ?? nobleBackend);
  }

  /**
   * The live {@link Keys} instance holding the secret material. {@link KeysSigner.dispose} zeroizes
   * it, so a reference obtained earlier reports a zeroized secret afterwards.
   */
  get keys(): Keys {
    return this.#keys;
  }

  #assertUsable(): void {
    if (this.#disposed) {
      throw new SignerDisposedError("signer has been disposed");
    }
  }

  async getPublicKey(): Promise<string> {
    this.#assertUsable();
    return this.#keys.publicKey;
  }

  async signEvent(unsigned: UnsignedEvent): Promise<Event> {
    this.#assertUsable();
    return signEvent(unsigned, this.#keys);
  }

  async nip04Encrypt(peer: string, plaintext: string): Promise<string> {
    this.#assertUsable();
    const secret = this.#keys.secretKey.bytes;
    try {
      return nip04.encryptToPubkey(plaintext, secret, peer, this.#keys.backend);
    } finally {
      secret.fill(0);
    }
  }

  async nip04Decrypt(peer: string, ciphertext: string): Promise<string> {
    this.#assertUsable();
    const secret = this.#keys.secretKey.bytes;
    try {
      return nip04.decryptFromPubkey(ciphertext, secret, peer, this.#keys.backend);
    } finally {
      secret.fill(0);
    }
  }

  #deriveConversationKey(pk: string): Uint8Array {
    const secret = this.#keys.secretKey.bytes;
    try {
      return nip44.getConversationKey(secret, pk, this.#keys.backend);
    } finally {
      secret.fill(0);
    }
  }

  async nip44Encrypt(peer: string, plaintext: string): Promise<string> {
    this.#assertUsable();
    const pk = peer.toLowerCase();
    return this.#convKeys.use(
      pk,
      () => this.#deriveConversationKey(pk),
      (key) => nip44.encrypt(plaintext, key),
      true,
    );
  }

  async nip44Decrypt(
    peer: string,
    payload: string,
    options?: Nip44DecryptOptions,
  ): Promise<string> {
    this.#assertUsable();
    const pk = peer.toLowerCase();
    return this.#convKeys.use(
      pk,
      () => this.#deriveConversationKey(pk),
      (key) => nip44.decrypt(payload, key),
      options?.cache !== false,
    );
  }

  /** Unwraps each gift wrap independently — a bad wrap yields an Error, never fails the batch. */
  async unwrapGiftWraps(events: ReadonlyArray<Event>): Promise<ReadonlyArray<Rumor | Error>> {
    this.#assertUsable();
    const results: Array<Rumor | Error> = [];
    for (const event of events) {
      try {
        // oxlint-disable-next-line eslint/no-await-in-loop -- per-wrap order is the contract
        results.push(await nip59.unwrap(this, event));
      } catch (error) {
        results.push(error instanceof Error ? error : new Error(String(error)));
      }
    }
    return results;
  }

  /**
   * Zeroize the wrapped secret key and every cached NIP-44 conversation key. All later calls reject
   * with {@link SignerDisposedError}. Idempotent.
   */
  dispose(): void {
    this.#keys.secretKey.zeroize();
    this.#convKeys.clear();
    this.#disposed = true;
  }
}
