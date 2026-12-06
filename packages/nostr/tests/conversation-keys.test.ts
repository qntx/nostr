import { describe, expect, test } from "vite-plus/test";

import { CryptoError } from "../src/core/error.ts";
import { Keys, nobleBackend } from "../src/core/key.ts";
import type { NostrBackend } from "../src/core/key.ts";
import { hexToBytes } from "../src/core/util.ts";
import * as nip44 from "../src/nips/nip44.ts";
import * as nip59 from "../src/nips/nip59.ts";
import {
  CONVERSATION_KEY_CACHE_SIZE,
  ConversationKeyCache,
} from "../src/signer/conversation-keys.ts";
import { DelegatedSigner } from "../src/signer/delegated.ts";
import type { NostrKeyOperations } from "../src/signer/delegated.ts";
import { KeysSigner } from "../src/signer/keys.ts";

function countingBackend(): { backend: NostrBackend; count: () => number } {
  let n = 0;
  const backend: NostrBackend = {
    ...nobleBackend,
    ecdhX: (sk, pk) => {
      n += 1;
      return nobleBackend.ecdhX(sk, pk);
    },
  };
  return { backend, count: () => n };
}

/** A valid NIP-44 payload from `secret`'s owner to `peer`, derived outside any counting backend. */
function validPayload(secret: Uint8Array, peer: string): string {
  const key = nip44.getConversationKey(secret, peer, nobleBackend);
  try {
    return nip44.encrypt("hello", key);
  } finally {
    key.fill(0);
  }
}

describe("ConversationKeyCache", () => {
  test("evicts beyond capacity and zero-fills evicted keys", async () => {
    const cache = new ConversationKeyCache();
    const first = new Uint8Array(32).fill(1);
    const peers: string[] = [];
    await cache.use(
      "peer0",
      () => first,
      () => "ok",
      true,
    );
    for (let i = 0; i < CONVERSATION_KEY_CACHE_SIZE; i++) {
      const peer = `peer${i + 1}`;
      peers.push(peer);
      const key = new Uint8Array(32).fill(2);
      // oxlint-disable-next-line eslint/no-await-in-loop -- sequential cache-fill loop
      await cache.use(
        peer,
        () => key,
        () => "ok",
        true,
      );
    }
    // peer0 was the least-recently-used entry and the capacity is exactly exhausted.
    expect(first).toStrictEqual(new Uint8Array(32));
    // a retained key is untouched
    const retained = new Uint8Array(32).fill(3);
    await cache.use(
      "last",
      () => retained,
      () => "ok",
      true,
    );
    expect(retained).toStrictEqual(new Uint8Array(32).fill(3));
  });

  test("a failed op zero-fills the fresh key and never inserts it", async () => {
    const cache = new ConversationKeyCache();
    const key = new Uint8Array(32).fill(9);
    let derivations = 0;
    const failing = cache.use(
      "peer",
      () => {
        derivations += 1;
        return key;
      },
      () => {
        throw new Error("bad payload");
      },
      true,
    );
    await expect(failing).rejects.toThrow("bad payload");
    expect(key).toStrictEqual(new Uint8Array(32));
    // not inserted: the next use derives again
    const key2 = new Uint8Array(32).fill(9);
    await cache.use(
      "peer",
      () => {
        derivations += 1;
        return key2;
      },
      () => "ok",
      true,
    );
    expect(derivations).toBe(2);
  });

  test("cache: false uses the key once, zero-fills it, and retains nothing", async () => {
    const cache = new ConversationKeyCache();
    const key = new Uint8Array(32).fill(5);
    let derivations = 0;
    const result = await cache.use(
      "ephemeral",
      () => {
        derivations += 1;
        return key;
      },
      () => "ok",
      false,
    );
    expect(result).toBe("ok");
    expect(key).toStrictEqual(new Uint8Array(32));
    const key2 = new Uint8Array(32).fill(5);
    await cache.use(
      "ephemeral",
      () => {
        derivations += 1;
        return key2;
      },
      () => "ok",
      false,
    );
    expect(derivations).toBe(2);
  });

  test("clear zero-fills every retained key", async () => {
    const cache = new ConversationKeyCache();
    const keys: Uint8Array[] = [];
    for (let i = 0; i < 4; i++) {
      const key = new Uint8Array(32).fill(i + 1);
      keys.push(key);
      // oxlint-disable-next-line eslint/no-await-in-loop -- sequential fill
      await cache.use(
        `peer${i}`,
        () => key,
        () => "ok",
        true,
      );
    }
    cache.clear();
    for (const key of keys) {
      expect(key).toStrictEqual(new Uint8Array(32));
    }
  });

  test("a hit does not derive", async () => {
    const cache = new ConversationKeyCache();
    let derivations = 0;
    const derive = () => {
      derivations += 1;
      return new Uint8Array(32).fill(1);
    };
    await cache.use("peer", derive, () => 1, true);
    await cache.use("peer", derive, () => 2, true);
    expect(derivations).toBe(1);
  });
});

describe("signer conversation-key caches (audit F6)", () => {
  test("KeysSigner evicts an early peer after 5000 distinct successful decrypts", async () => {
    const { backend, count } = countingBackend();
    const secret = Keys.generate(backend).secretKey.bytes;
    const signer = new KeysSigner(Keys.fromSecretKey(secret, backend));
    const peer0 = Keys.generate().publicKey;
    const payload0 = validPayload(secret, peer0);
    await expect(signer.nip44Decrypt(peer0, payload0)).resolves.toBe("hello");
    expect(count()).toBe(1);
    let lastPeer = peer0;
    let lastPayload = payload0;
    for (let i = 0; i < 5000; i++) {
      const peer = Keys.generate().publicKey;
      const payload = validPayload(secret, peer);
      // oxlint-disable-next-line eslint/no-await-in-loop -- sequential cache-fill loop
      await expect(signer.nip44Decrypt(peer, payload)).resolves.toBe("hello");
      lastPeer = peer;
      lastPayload = payload;
    }
    const before = count();
    // the most recent peer is still cached: no new derivation
    await expect(signer.nip44Decrypt(lastPeer, lastPayload)).resolves.toBe("hello");
    expect(count()).toBe(before);
    // peer0 was evicted long ago: decrypting it derives again
    await expect(signer.nip44Decrypt(peer0, payload0)).resolves.toBe("hello");
    expect(count()).toBe(before + 1);
    signer.dispose();
  }, 180_000);

  test("KeysSigner does not insert a failed decrypt", async () => {
    const { backend, count } = countingBackend();
    const signer = new KeysSigner(Keys.generate(backend));
    const peer = Keys.generate().publicKey;
    await expect(signer.nip44Decrypt(peer, "A".repeat(200))).rejects.toThrow(CryptoError);
    const before = count();
    expect(before).toBe(1);
    await expect(signer.nip44Decrypt(peer, "A".repeat(200))).rejects.toThrow(CryptoError);
    expect(count()).toBe(2);
    signer.dispose();
  });

  test("KeysSigner dispose zero-fills retained keys (via a disposed reuse rejection)", async () => {
    const signer = new KeysSigner(Keys.generate());
    const peer = Keys.generate().publicKey;
    await signer.nip44Encrypt(peer, "x");
    signer.dispose();
    await expect(signer.nip44Decrypt(peer, "A".repeat(200))).rejects.toThrow(
      "signer has been disposed",
    );
  });

  test("DelegatedSigner evicts an early peer after 5000 distinct successful decrypts", async () => {
    const self = Keys.generate();
    let sharedCalls = 0;
    const operations: NostrKeyOperations = {
      getPublicKey: async () => {
        await Promise.resolve();
        return self.publicKey;
      },
      signEventId: async (id) => {
        await Promise.resolve();
        return nobleBackend.sign(id, self.secretKey.bytes, new Uint8Array(32));
      },
      sharedSecret: async (peer) => {
        sharedCalls += 1;
        await Promise.resolve();
        const sk = self.secretKey.bytes;
        try {
          return nobleBackend.ecdhX(sk, hexToBytes(peer));
        } finally {
          sk.fill(0);
        }
      },
    };
    const signer = new DelegatedSigner(operations);
    const secret = self.secretKey.bytes;
    const peer0 = Keys.generate().publicKey;
    const payload0 = validPayload(secret, peer0);
    await expect(signer.nip44Decrypt(peer0, payload0)).resolves.toBe("hello");
    expect(sharedCalls).toBe(1);
    let lastPeer = peer0;
    let lastPayload = payload0;
    for (let i = 0; i < 5000; i++) {
      const peer = Keys.generate().publicKey;
      const payload = validPayload(secret, peer);
      // oxlint-disable-next-line eslint/no-await-in-loop -- sequential cache-fill loop
      await expect(signer.nip44Decrypt(peer, payload)).resolves.toBe("hello");
      lastPeer = peer;
      lastPayload = payload;
    }
    const before = sharedCalls;
    await expect(signer.nip44Decrypt(lastPeer, lastPayload)).resolves.toBe("hello");
    expect(sharedCalls).toBe(before);
    await expect(signer.nip44Decrypt(peer0, payload0)).resolves.toBe("hello");
    expect(sharedCalls).toBe(before + 1);
    signer.dispose();
  }, 180_000);
});

describe("NIP-59 one-off peers are never cached (audit F6)", () => {
  test("300 gift wraps derive the sender once and no ephemeral key is retained", async () => {
    const { backend, count } = countingBackend();
    const recipient = new KeysSigner(Keys.generate(backend));
    const recipientPub = await recipient.getPublicKey();
    const sender = new KeysSigner(Keys.generate());
    const rumor = nip59.createRumor(await sender.getPublicKey(), {
      kind: 1,
      content: "secret",
      tags: [],
      created_at: 1_700_000_000,
    });
    const wraps = [];
    for (let i = 0; i < 300; i++) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- sequential wrap construction
      wraps.push(await nip59.wrap(sender, recipientPub, rumor));
    }
    const before = count();
    for (const wrap of wraps) {
      // oxlint-disable-next-line eslint/no-await-in-loop -- unwraps are independent but order keeps counts deterministic
      await nip59.unwrap(recipient, wrap);
    }
    // per wrap: one ephemeral gift-layer derivation; the sender's seal layer derives exactly once
    // overall (cached from the first unwrap on).
    expect(count()).toBe(before + 300 + 1);
    // re-unwrapping the first wrap derives its ephemeral key again (never cached) while the
    // sender's key is still a cache hit.
    await nip59.unwrap(recipient, wraps[0]!);
    expect(count()).toBe(before + 300 + 1 + 1);
    recipient.dispose();
    sender.dispose();
  }, 120_000);
});
