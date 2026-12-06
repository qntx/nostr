import { describe, expect, test } from "vite-plus/test";

import { CryptoError } from "../src/core/error.ts";
import { verifyEvent } from "../src/core/verifier.ts";
import { Kind, Keys, KeysSigner, finalizeEvent, hexToBytes } from "../src/index.ts";
import { encryptToPubkey } from "../src/nips/nip44.ts";
import {
  Nip59Error,
  TWO_DAYS_SECS,
  createGiftWrap,
  createRumor,
  createSeal,
  eventToJson,
  isGiftWrapKind,
  randomPastTimestamp,
  requireNip44Decryptor,
  requireNip59Crypto,
  unwrap,
  wrap,
} from "../src/nips/nip59.ts";
import type { SealOptions, WrapOptions } from "../src/nips/nip59.ts";

const ALICE_SK = "000000000000000000000000000000000000000000000000000000000000a1ce";
const BOB_SK = "00000000000000000000000000000000000000000000000000000000000000b0";
const MALLORY_SK = "0000000000000000000000000000000000000000000000000000000000000bad";

function pair() {
  const alice = new KeysSigner(ALICE_SK);
  const bob = new KeysSigner(BOB_SK);
  return {
    alice,
    bob,
    aliceKeys: Keys.fromSecretKey(ALICE_SK),
    bobKeys: Keys.fromSecretKey(BOB_SK),
  };
}

describe("nip59", () => {
  test("createRumor sets pubkey, id, and has no sig", () => {
    const { aliceKeys } = pair();
    const rumor = createRumor(aliceKeys.publicKey, {
      kind: Kind.PrivateDirectMessage,
      content: "hi",
      created_at: 1_700_000_000,
    });
    expect(rumor.pubkey).toBe(aliceKeys.publicKey);
    expect(rumor.id).toHaveLength(64);
    expect(rumor.kind).toBe(Kind.PrivateDirectMessage);
    expect("sig" in rumor).toBe(false);
  });

  test("wrap / unwrap round-trip", async () => {
    const { alice, bob, aliceKeys, bobKeys } = pair();
    const rumor = createRumor(aliceKeys.publicKey, {
      kind: Kind.PrivateDirectMessage,
      content: "secret hello",
      tags: [["p", bobKeys.publicKey]],
      created_at: 1_700_000_000,
    });
    const gift = await wrap(alice, bobKeys.publicKey, rumor);
    expect(gift.kind).toBe(Kind.GiftWrap);
    expect(gift.pubkey).not.toBe(aliceKeys.publicKey);
    expect(gift.pubkey).not.toBe(bobKeys.publicKey);
    expect(verifyEvent(gift)).toBe(true);

    const inner = await unwrap(bob, gift);
    expect(inner.content).toBe("secret hello");
    expect(inner.kind).toBe(Kind.PrivateDirectMessage);
    expect(inner.created_at).toBe(1_700_000_000);
    expect(inner.pubkey).toBe(aliceKeys.publicKey);
    expect(inner.tags).toStrictEqual([["p", bobKeys.publicKey]]);
    expect(inner.id).toBe(rumor.id);
  });

  test("unwrap rejects when the injected verifier returns a non-boolean", async () => {
    const { alice, bob, aliceKeys, bobKeys } = pair();
    const rumor = createRumor(aliceKeys.publicKey, {
      kind: Kind.PrivateDirectMessage,
      content: "secret hello",
      tags: [["p", bobKeys.publicKey]],
      created_at: 1_700_000_000,
    });
    const gift = await wrap(alice, bobKeys.publicKey, rumor);
    const promiseVerifier = (async () => Promise.resolve(true)) as unknown as () => boolean;
    await expect(unwrap(bob, gift, { verify: promiseVerifier })).rejects.toThrow(Nip59Error);
    const truthyVerifier = (() => 1) as unknown as () => boolean;
    await expect(unwrap(bob, gift, { verify: truthyVerifier })).rejects.toThrow(Nip59Error);
  });

  test("injected timestamps appear on seal and wrap", async () => {
    const { alice, bob, aliceKeys, bobKeys } = pair();
    const rumor = createRumor(aliceKeys.publicKey, {
      kind: 1,
      content: "timed",
      created_at: 1_700_000_000,
    });
    const timestamps = { seal: 1_699_900_000, wrap: 1_699_800_000 };
    const gift = await wrap(alice, bobKeys.publicKey, rumor, { timestamps });
    expect(gift.created_at).toBe(timestamps.wrap);

    const sealJson = await bob.nip44Decrypt(gift.pubkey, gift.content);
    const seal = JSON.parse(sealJson) as { created_at: number; kind: number };
    expect(seal.kind).toBe(Kind.Seal);
    expect(seal.created_at).toBe(timestamps.seal);
  });

  const be32 = (n: number) => {
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, n);
    return b;
  };

  // Stub entropy stream: 4-byte draws yield the fixed u32 offset, longer draws yield a
  // deterministic nonzero pattern (valid as a secret key and as a nonce/aux).
  const stubRandomBytes = (offset: number) => {
    let tick = 0;
    return (n: number): Uint8Array => {
      if (n === 4) {
        return be32(offset);
      }
      const b = new Uint8Array(n);
      tick += 1;
      b.fill(tick);
      return b;
    };
  };

  test("randomPastTimestamp is deterministic with stub rng", () => {
    expect(randomPastTimestamp({ now: 1000, randomBytes: () => be32(0) })).toBe(1000);
    expect(randomPastTimestamp({ now: 1000, randomBytes: () => be32(TWO_DAYS_SECS - 1) })).toBe(
      1000 - (TWO_DAYS_SECS - 1),
    );
  });

  test("createGiftWrap zeroes the ephemeral-key candidate draws", () => {
    const { aliceKeys, bobKeys } = pair();
    const seal = finalizeEvent(
      { kind: Kind.Seal, content: "cipher", tags: [], created_at: 1 },
      aliceKeys.secretKey,
    );
    // Entropy tape: [invalid all-zero candidate][valid candidate][nonce][aux].
    const tape = new Uint8Array(4 * 32);
    tape.set(hexToBytes(BOB_SK), 32);
    tape.fill(0x2a, 64);
    const draws: Uint8Array[] = [];
    let pos = 0;
    const randomBytes = (n: number): Uint8Array => {
      const b = tape.slice(pos, pos + n);
      pos += n;
      draws.push(b);
      return b;
    };
    const wrap = createGiftWrap(seal, bobKeys.publicKey, {
      timestamps: { seal: 1, wrap: 1_700_000_300 },
      randomBytes,
    });
    expect(verifyEvent(wrap)).toBe(true);
    // Fixed timestamps → draws are exactly: invalid candidate, valid candidate, nonce, aux.
    expect(draws).toHaveLength(4);
    // Both candidate draws (the rejected zero scalar and the accepted key) are zero-filled.
    expect(draws.slice(0, 2).every((d) => d.every((x) => x === 0))).toBe(true);
    // The NIP-44 nonce and BIP-340 aux draws are not secrets and keep their content.
    expect(draws.slice(2).every((d) => d.some((x) => x !== 0))).toBe(true);
  });

  test("unwrap of a non-gift-wrap throws", async () => {
    const { bob, aliceKeys } = pair();
    const note = finalizeEvent(
      { kind: Kind.TextNote, content: "nope", tags: [], created_at: 1 },
      aliceKeys.secretKey,
    );
    await expect(unwrap(bob, note)).rejects.toThrow(/expected gift wrap/);
  });

  test("wrong recipient cannot unwrap", async () => {
    const { alice, aliceKeys, bobKeys } = pair();
    const mallory = new KeysSigner(MALLORY_SK);
    const rumor = createRumor(aliceKeys.publicKey, { kind: 14, content: "x" });
    const gift = await wrap(alice, bobKeys.publicKey, rumor);
    await expect(unwrap(mallory, gift)).rejects.toThrow(/failed to decrypt/);
  });

  test("Mallory cannot impersonate Alice by rewriting rumor pubkey", async () => {
    const { bob, aliceKeys, bobKeys } = pair();
    const mallory = new KeysSigner(MALLORY_SK);
    const forged = createRumor(aliceKeys.publicKey, { kind: 14, content: "i am alice" });
    const gift = await wrap(mallory, bobKeys.publicKey, forged);
    await expect(unwrap(bob, gift)).rejects.toThrow(/seal pubkey does not match rumor pubkey/);
  });

  test("tampered gift wrap signature is rejected", async () => {
    const { alice, bob, aliceKeys, bobKeys } = pair();
    const rumor = createRumor(aliceKeys.publicKey, { kind: 14, content: "x" });
    const gift = await wrap(alice, bobKeys.publicKey, rumor);
    const bad = { ...gift, sig: "00".repeat(64) };
    await expect(unwrap(bob, bad)).rejects.toThrow(/gift wrap signature/);
  });

  test("tampered seal signature is rejected", async () => {
    const { alice, bob, aliceKeys, bobKeys } = pair();
    const rumor = createRumor(aliceKeys.publicKey, { kind: 14, content: "x" });
    const seal = await createSeal(alice, bobKeys.publicKey, rumor);
    const badSeal = { ...seal, sig: "00".repeat(64) };
    const wrap = createGiftWrap(badSeal, bobKeys.publicKey);
    await expect(unwrap(bob, wrap)).rejects.toThrow(/seal signature/);
  });

  test("rumor carrying a sig is rejected", async () => {
    const { alice, bob, aliceKeys, bobKeys } = pair();
    const rumor = createRumor(aliceKeys.publicKey, { kind: 14, content: "x" });
    const signed = { ...rumor, sig: "11".repeat(64) };
    const content = await alice.nip44Encrypt(bobKeys.publicKey, JSON.stringify(signed));
    const seal = await alice.signEvent({
      kind: Kind.Seal,
      content,
      created_at: 1,
      tags: [],
      pubkey: aliceKeys.publicKey,
    });
    const wrap = createGiftWrap(seal, bobKeys.publicKey);
    await expect(unwrap(bob, wrap)).rejects.toThrow(/rumor must be unsigned/);
  });

  test("createGiftWrap uses an ephemeral pubkey and kind 1059", () => {
    const { aliceKeys, bobKeys } = pair();
    const seal = finalizeEvent(
      { kind: Kind.Seal, content: "cipher", tags: [], created_at: 1 },
      aliceKeys.secretKey,
    );
    const wrap = createGiftWrap(seal, bobKeys.publicKey);
    expect(wrap.kind).toBe(Kind.GiftWrap);
    expect(wrap.kind).not.toBe(Kind.GiftWrapEphemeral);
    expect(isGiftWrapKind(wrap.kind)).toBe(true);
    expect(isGiftWrapKind(Kind.GiftWrapEphemeral)).toBe(true);
    expect(isGiftWrapKind(Kind.Seal)).toBe(false);
    expect(wrap.pubkey).not.toBe(aliceKeys.publicKey);
    expect(wrap.pubkey).not.toBe(bobKeys.publicKey);
  });

  test("unwrap accepts kind 21059", async () => {
    const { alice, bob, aliceKeys, bobKeys } = pair();
    const rumor = createRumor(aliceKeys.publicKey, { kind: 14, content: "ephemeral" });
    const seal = await createSeal(alice, bobKeys.publicKey, rumor);
    const ephemeral = Keys.generate();
    const wrap = finalizeEvent(
      {
        kind: Kind.GiftWrapEphemeral,
        content: encryptToPubkey(eventToJson(seal), ephemeral.secretKey.bytes, bobKeys.publicKey),
        created_at: 1,
        tags: [["p", bobKeys.publicKey]],
      },
      ephemeral.secretKey,
    );
    const inner = await unwrap(bob, wrap);
    expect(inner.content).toBe("ephemeral");
  });

  test("createGiftWrap extraTags appear after the required p tag", () => {
    const { aliceKeys, bobKeys } = pair();
    const malloryKeys = Keys.fromSecretKey(MALLORY_SK);
    const seal = finalizeEvent(
      { kind: Kind.Seal, content: "cipher", tags: [], created_at: 1 },
      aliceKeys.secretKey,
    );
    const wrap = createGiftWrap(seal, bobKeys.publicKey, {
      extraTags: [
        ["p", malloryKeys.publicKey],
        ["n", malloryKeys.publicKey],
      ],
    });
    expect(wrap.tags).toStrictEqual([
      ["p", bobKeys.publicKey],
      ["p", malloryKeys.publicKey],
      ["n", malloryKeys.publicKey],
    ]);
  });

  test("unwrap rejects a signed seal with non-empty tags", async () => {
    const { alice, bob, aliceKeys, bobKeys } = pair();
    const rumor = createRumor(aliceKeys.publicKey, { kind: 14, content: "leaky" });
    const seal = await createSeal(alice, bobKeys.publicKey, rumor);
    expect(seal.tags).toStrictEqual([]);
    const taggedSeal = finalizeEvent(
      {
        kind: Kind.Seal,
        content: seal.content,
        created_at: seal.created_at,
        tags: [["p", bobKeys.publicKey]],
      },
      aliceKeys.secretKey,
    );
    expect(taggedSeal.tags).toStrictEqual([["p", bobKeys.publicKey]]);
    expect(verifyEvent(taggedSeal)).toBe(true);
    const wrap = createGiftWrap(taggedSeal, bobKeys.publicKey);
    await expect(unwrap(bob, wrap)).rejects.toThrow(Nip59Error);
    await expect(unwrap(bob, wrap)).rejects.toThrow(/seal tags must be empty/);
  });

  test("unwrap accepts a seal whose only tag is expiration", async () => {
    const { alice, bob, aliceKeys, bobKeys } = pair();
    const rumor = createRumor(aliceKeys.publicKey, { kind: 14, content: "ephemeral dm" });
    const rumorJson = await alice.nip44Encrypt(bobKeys.publicKey, JSON.stringify(rumor));
    const seal = finalizeEvent(
      {
        kind: Kind.Seal,
        content: rumorJson,
        created_at: Math.floor(Date.now() / 1000),
        tags: [["expiration", "1893456000"]],
      },
      aliceKeys.secretKey,
    );
    expect(seal.tags).toStrictEqual([["expiration", "1893456000"]]);
    const wrap = createGiftWrap(seal, bobKeys.publicKey);
    const inner = await unwrap(bob, wrap);
    expect(inner.content).toBe("ephemeral dm");
    expect(inner.pubkey).toBe(aliceKeys.publicKey);
  });

  test("unwrap rejects a seal expiration tag with a non-numeric value", async () => {
    const { alice, bob, aliceKeys, bobKeys } = pair();
    const rumor = createRumor(aliceKeys.publicKey, { kind: 14, content: "bad exp" });
    const rumorJson = await alice.nip44Encrypt(bobKeys.publicKey, JSON.stringify(rumor));
    const seal = finalizeEvent(
      {
        kind: Kind.Seal,
        content: rumorJson,
        created_at: Math.floor(Date.now() / 1000),
        tags: [["expiration", "soon"]],
      },
      aliceKeys.secretKey,
    );
    const wrap = createGiftWrap(seal, bobKeys.publicKey);
    await expect(unwrap(bob, wrap)).rejects.toThrow(/seal tags must be empty/);
  });

  test("wrap extraTags land only on the wrap; seal tags stay empty", async () => {
    const { alice, bob, aliceKeys, bobKeys } = pair();
    const malloryKeys = Keys.fromSecretKey(MALLORY_SK);
    const rumor = createRumor(aliceKeys.publicKey, { kind: 14, content: "x" });
    const gift = await wrap(alice, bobKeys.publicKey, rumor, {
      extraTags: [["p", malloryKeys.publicKey]],
    });
    expect(gift.tags).toStrictEqual([
      ["p", bobKeys.publicKey],
      ["p", malloryKeys.publicKey],
    ]);

    const sealJson = await bob.nip44Decrypt(gift.pubkey, gift.content);
    const seal = JSON.parse(sealJson) as { tags: unknown; kind: number };
    expect(seal.kind).toBe(Kind.Seal);
    expect(seal.tags).toStrictEqual([]);

    const inner = await unwrap(bob, gift);
    expect(inner.content).toBe("x");
  });

  test("createSeal always signs empty tags; ciphertext is for the recipient", async () => {
    const { alice, bob, aliceKeys, bobKeys } = pair();
    const mallory = new KeysSigner(MALLORY_SK);
    const rumor = createRumor(aliceKeys.publicKey, { kind: 14, content: "sealed" });
    const seal = await createSeal(alice, bobKeys.publicKey, rumor);
    expect(seal.kind).toBe(Kind.Seal);
    expect(seal.tags).toStrictEqual([]);
    expect(seal.pubkey).toBe(aliceKeys.publicKey);

    const rumorJson = await bob.nip44Decrypt(aliceKeys.publicKey, seal.content);
    expect(JSON.parse(rumorJson).content).toBe("sealed");
    await expect(mallory.nip44Decrypt(aliceKeys.publicKey, seal.content)).rejects.toThrow(
      CryptoError,
    );
  });

  test("wrap ciphertext decrypts only for the p-tag recipient", async () => {
    const { alice, bob, aliceKeys, bobKeys } = pair();
    const mallory = new KeysSigner(MALLORY_SK);
    const rumor = createRumor(aliceKeys.publicKey, { kind: 14, content: "for bob" });
    const gift = await wrap(alice, bobKeys.publicKey, rumor);
    expect(gift.tags[0]).toStrictEqual(["p", bobKeys.publicKey]);

    const inner = await unwrap(bob, gift);
    expect(inner.content).toBe("for bob");
    await expect(unwrap(mallory, gift)).rejects.toThrow(/failed to decrypt/);
  });

  test("encryptTo and seal extraTags are not wrap/seal options; emit stays 1059", () => {
    const wrapNoEncryptTo: "encryptTo" extends keyof WrapOptions ? never : true = true;
    const wrapHasExtraTags: "extraTags" extends keyof WrapOptions ? true : never = true;
    const wrapNoKind: "kind" extends keyof WrapOptions ? never : true = true;
    const sealNoEncryptTo: "encryptTo" extends keyof SealOptions ? never : true = true;
    const sealNoExtraTags: "extraTags" extends keyof SealOptions ? never : true = true;
    expect(wrapNoEncryptTo).toBe(true);
    expect(wrapHasExtraTags).toBe(true);
    expect(wrapNoKind).toBe(true);
    expect(sealNoEncryptTo).toBe(true);
    expect(sealNoExtraTags).toBe(true);
  });

  test("createSeal and createGiftWrap reject an invalid recipient", async () => {
    const { alice, aliceKeys, bobKeys } = pair();
    const rumor = createRumor(aliceKeys.publicKey, { kind: 14, content: "x" });
    await expect(createSeal(alice, "not-a-pubkey", rumor)).rejects.toThrow(/invalid public key/);
    const seal = await createSeal(alice, bobKeys.publicKey, rumor);
    expect(() => createGiftWrap(seal, "not-a-pubkey")).toThrow(/invalid public key/);
  });

  test("createSeal wraps encrypt failures as Nip59Error", async () => {
    const { alice, aliceKeys, bobKeys } = pair();
    const rumor = createRumor(aliceKeys.publicKey, { kind: 14, content: "x" });
    const broken = {
      getPublicKey: async () => alice.getPublicKey(),
      signEvent: async (unsigned: Parameters<KeysSigner["signEvent"]>[0]) =>
        alice.signEvent(unsigned),
      nip44Encrypt: () => {
        throw new Error("boom");
      },
      nip44Decrypt: async (peer: string, payload: string) => alice.nip44Decrypt(peer, payload),
    };
    await expect(createSeal(broken, bobKeys.publicKey, rumor)).rejects.toThrow(Nip59Error);
    await expect(createSeal(broken, bobKeys.publicKey, rumor)).rejects.toThrow(/failed to encrypt/);
  });

  test("requireNip59Crypto and requireNip44Decryptor reject missing nip44", () => {
    expect(() =>
      requireNip59Crypto({
        getPublicKey: async () => {
          await Promise.resolve();
          return "00".repeat(32);
        },
        signEvent: async () => {
          await Promise.resolve();
          throw new Error("unused");
        },
      }),
    ).toThrow(/NIP-44 is required/);
    expect(() => requireNip44Decryptor({})).toThrow(/NIP-44 is required/);
  });

  test('randomize: "wrap" keeps seal.created_at equal to rumor.created_at', async () => {
    const { alice, bob, aliceKeys, bobKeys } = pair();
    const rumor = createRumor(aliceKeys.publicKey, {
      kind: 14,
      content: "jitter wrap only",
      created_at: 1_700_000_000,
    });
    const now = 1_710_000_000;
    const gift = await wrap(alice, bobKeys.publicKey, rumor, {
      now,
      randomize: "wrap",
      randomBytes: stubRandomBytes(42),
    });
    expect(gift.created_at).toBe(now - 42);
    expect(gift.created_at).toBeGreaterThanOrEqual(now - TWO_DAYS_SECS);
    expect(gift.created_at).toBeLessThanOrEqual(now);

    const sealJson = await bob.nip44Decrypt(gift.pubkey, gift.content);
    const seal = JSON.parse(sealJson) as { created_at: number };
    expect(seal.created_at).toBe(rumor.created_at);
  });

  test.each([
    { name: "default", extra: {} },
    { name: "seal+wrap", extra: { randomize: "seal+wrap" as const } },
  ])("randomize $name jitters both timestamps", async ({ extra }) => {
    const { alice, bob, aliceKeys, bobKeys } = pair();
    const rumor = createRumor(aliceKeys.publicKey, {
      kind: 14,
      content: "jitter both",
      created_at: 1_700_000_000,
    });
    const now = 1_710_000_000;
    const offset = 42;
    const gift = await wrap(alice, bobKeys.publicKey, rumor, {
      now,
      randomBytes: stubRandomBytes(offset),
      ...extra,
    });
    expect(gift.created_at).toBe(now - offset);
    expect(gift.created_at).not.toBe(rumor.created_at);
    const sealJson = await bob.nip44Decrypt(gift.pubkey, gift.content);
    const seal = JSON.parse(sealJson) as { created_at: number };
    expect(seal.created_at).toBe(now - offset);
    expect(seal.created_at).not.toBe(rumor.created_at);
  });

  test("unwrap NIP-59 spec example wrap", async () => {
    const recipient = new KeysSigner(
      "e108399bd8424357a710b606ae0c13166d853d327e47a6e5e038197346bdbf45",
    );
    const wrap = {
      content:
        "AhC3Qj/QsKJFWuf6xroiYip+2yK95qPwJjVvFujhzSguJWb/6TlPpBW0CGFwfufCs2Zyb0JeuLmZhNlnqecAAalC4ZCugB+I9ViA5pxLyFfQjs1lcE6KdX3euCHBLAnE9GL/+IzdV9vZnfJH6atVjvBkNPNzxU+OLCHO/DAPmzmMVx0SR63frRTCz6Cuth40D+VzluKu1/Fg2Q1LSst65DE7o2efTtZ4Z9j15rQAOZfE9jwMCQZt27rBBK3yVwqVEriFpg2mHXc1DDwHhDADO8eiyOTWF1ghDds/DxhMcjkIi/o+FS3gG1dG7gJHu3KkGK5UXpmgyFKt+421m5o++RMD/BylS3iazS1S93IzTLeGfMCk+7IKxuSCO06k1+DaasJJe8RE4/rmismUvwrHu/HDutZWkvOAhd4z4khZo7bJLtiCzZCZ74lZcjOB4CYtuAX2ZGpc4I1iOKkvwTuQy9BWYpkzGg3ZoSWRD6ty7U+KN+fTTmIS4CelhBTT15QVqD02JxfLF7nA6sg3UlYgtiGw61oH68lSbx16P3vwSeQQpEB5JbhofW7t9TLZIbIW/ODnI4hpwj8didtk7IMBI3Ra3uUP7ya6vptkd9TwQkd/7cOFaSJmU+BIsLpOXbirJACMn+URoDXhuEtiO6xirNtrPN8jYqpwvMUm5lMMVzGT3kMMVNBqgbj8Ln8VmqouK0DR+gRyNb8fHT0BFPwsHxDskFk5yhe5c/2VUUoKCGe0kfCcX/EsHbJLUUtlHXmTqaOJpmQnW1tZ/siPwKRl6oEsIJWTUYxPQmrM2fUpYZCuAo/29lTLHiHMlTbarFOd6J/ybIbICy2gRRH/LFSryty3Cnf6aae+A9uizFBUdCwTwffc3vCBae802+R92OL78bbqHKPbSZOXNC+6ybqziezwG+OPWHx1Qk39RYaF0aFsM4uZWrFic97WwVrH5i+/Nsf/OtwWiuH0gV/SqvN1hnkxCTF/+XNn/laWKmS3e7wFzBsG8+qwqwmO9aVbDVMhOmeUXRMkxcj4QreQkHxLkCx97euZpC7xhvYnCHarHTDeD6nVK+xzbPNtzeGzNpYoiMqxZ9bBJwMaHnEoI944Vxoodf51cMIIwpTmmRvAzI1QgrfnOLOUS7uUjQ/IZ1Qa3lY08Nqm9MAGxZ2Ou6R0/Z5z30ha/Q71q6meAs3uHQcpSuRaQeV29IASmye2A2Nif+lmbhV7w8hjFYoaLCRsdchiVyNjOEM4VmxUhX4VEvw6KoCAZ/XvO2eBF/SyNU3Of4SO",
      kind: 1059,
      created_at: 1703021488,
      pubkey: "18b1a75918f1f2c90c23da616bce317d36e348bcf5f7ba55e75949319210c87c",
      id: "5c005f3ccf01950aa8d131203248544fb1e41a0d698e846bd419cec3890903ac",
      sig: "35fabdae4634eb630880a1896a886e40fd6ea8a60958e30b89b33a93e6235df750097b04f9e13053764251b8bc5dd7e8e0794a3426a90b6bcc7e5ff660f54259",
      tags: [["p", "166bf3765ebd1fc55decfe395beff2ea3b2a4e0a8946e7eb578512b555737c99"]] as const,
    };
    const rumor = await unwrap(recipient, wrap);
    expect(rumor.content).toBe("Are you going to the party tonight?");
    expect(rumor.kind).toBe(1);
    expect(rumor.pubkey).toBe("611df01bfcf85c26ae65453b772d8f1dfd25c264621c0277e1fc1518686faef9");
  });

  test("expiration sets the tag on seal and gift wrap and still unwraps", async () => {
    const { alice, bob, aliceKeys, bobKeys } = pair();
    const rumor = createRumor(aliceKeys.publicKey, {
      kind: Kind.PrivateDirectMessage,
      content: "burn after reading",
      created_at: 1_700_000_000,
    });
    const gift = await wrap(alice, bobKeys.publicKey, rumor, { expiration: 1_800_000_000 });
    expect(gift.tags).toStrictEqual([
      ["p", bobKeys.publicKey],
      ["expiration", "1800000000"],
    ]);

    const sealJson = await bob.nip44Decrypt(gift.pubkey, gift.content);
    const seal = JSON.parse(sealJson) as { tags: unknown };
    expect(seal.tags).toStrictEqual([["expiration", "1800000000"]]);

    const inner = await unwrap(bob, gift);
    expect(inner.content).toBe("burn after reading");
  });

  test("expiration lands after the p tag and before extraTags", async () => {
    const { alice, aliceKeys, bobKeys } = pair();
    const rumor = createRumor(aliceKeys.publicKey, { kind: 14, content: "x" });
    const gift = await wrap(alice, bobKeys.publicKey, rumor, {
      expiration: 1_800_000_000,
      extraTags: [["r", "wss://inbox.example"]],
    });
    expect(gift.tags).toStrictEqual([
      ["p", bobKeys.publicKey],
      ["expiration", "1800000000"],
      ["r", "wss://inbox.example"],
    ]);
  });

  test("ephemeral option produces kind 21059 and still unwraps", async () => {
    const { alice, bob, aliceKeys, bobKeys } = pair();
    const rumor = createRumor(aliceKeys.publicKey, {
      kind: Kind.PrivateDirectMessage,
      content: "gone",
    });
    const gift = await wrap(alice, bobKeys.publicKey, rumor, { ephemeral: true });
    expect(gift.kind).toBe(Kind.GiftWrapEphemeral);
    expect(isGiftWrapKind(gift.kind)).toBe(true);
    expect(verifyEvent(gift)).toBe(true);

    const inner = await unwrap(bob, gift);
    expect(inner.content).toBe("gone");
  });

  test.each([
    { value: -1 },
    { value: 1.5 },
    { value: Number.NaN },
    { value: Number.MAX_SAFE_INTEGER + 1 },
  ])("invalid expiration $value throws Nip59Error", async ({ value }) => {
    const { alice, aliceKeys, bobKeys } = pair();
    const rumor = createRumor(aliceKeys.publicKey, { kind: 14, content: "x" });
    await expect(wrap(alice, bobKeys.publicKey, rumor, { expiration: value })).rejects.toThrow(
      Nip59Error,
    );
    await expect(
      createSeal(alice, bobKeys.publicKey, rumor, { expiration: value }),
    ).rejects.toThrow(Nip59Error);
  });
});

describe("lone surrogate JSON rejection", () => {
  test("rumor JSON containing an escaped lone surrogate is rejected", async () => {
    const { alice, bob, aliceKeys, bobKeys } = pair();
    const rumor = createRumor(aliceKeys.publicKey, { kind: 14, content: "x" });
    const json = JSON.stringify(rumor);
    const withLoneSurrogate = `${json.slice(0, -1)},"x":"\\ud800"}`;
    const rumorJson = await alice.nip44Encrypt(bobKeys.publicKey, withLoneSurrogate);
    const seal = finalizeEvent(
      {
        kind: Kind.Seal,
        content: rumorJson,
        created_at: Math.floor(Date.now() / 1000),
        tags: [],
      },
      aliceKeys.secretKey,
    );
    const gift = createGiftWrap(seal, bobKeys.publicKey);
    await expect(unwrap(bob, gift)).rejects.toThrow("invalid JSON");
  });
});
