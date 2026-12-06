import { touchKey, trimOldest } from "../core/collections.ts";

/**
 * Maximum NIP-44 conversation keys one signer retains. Bounds the secret material held per signer
 * and the memory a remote party can make it spend by messaging it from fresh keys; 256 covers a
 * busy client's active peers.
 */
export const CONVERSATION_KEY_CACHE_SIZE = 256;

/**
 * Bounded LRU of NIP-44 conversation keys in recency order. Evicted and cleared keys are
 * zero-filled. Shared by {@link KeysSigner} and {@link DelegatedSigner}; not part of the public
 * package surface.
 */
export class ConversationKeyCache {
  readonly #keys = new Map<string, Uint8Array>();

  /**
   * Run the synchronous `op` with the peer's conversation key, deriving it on a miss. `op` is
   * synchronous, so an eviction cannot race a use. A failed `op` zero-fills a freshly derived key
   * and never inserts it. The key is retained only when `cache` is true; inserting beyond
   * {@link CONVERSATION_KEY_CACHE_SIZE} evicts and zero-fills the least-recently-used key.
   */
  async use<T>(
    peer: string,
    derive: () => Uint8Array | Promise<Uint8Array>,
    op: (key: Uint8Array) => T,
    cache: boolean,
  ): Promise<T> {
    const cached = this.#keys.get(peer);
    if (cached !== undefined) {
      touchKey(this.#keys, peer, cached);
      return op(cached);
    }
    const key = await derive();
    let result: T;
    try {
      result = op(key);
    } catch (error) {
      key.fill(0);
      throw error;
    }
    if (!cache) {
      key.fill(0);
      return result;
    }
    // A concurrent miss may have inserted this peer while derive() was awaited; the entries hold
    // the same key material, so the fresh copy is redundant either way.
    if (this.#keys.has(peer)) {
      key.fill(0);
      return result;
    }
    this.#keys.set(peer, key);
    trimOldest(this.#keys, CONVERSATION_KEY_CACHE_SIZE, (evicted) => {
      this.#keys.get(evicted)?.fill(0);
    });
    return result;
  }

  /** Zero-fill every key and empty the cache. */
  clear(): void {
    for (const key of this.#keys.values()) {
      key.fill(0);
    }
    this.#keys.clear();
  }
}
