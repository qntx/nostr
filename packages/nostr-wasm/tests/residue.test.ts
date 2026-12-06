import { describe, expect, test } from "vite-plus/test";

import { hexToBytes, nobleBackend } from "@qntx/nostr/core";

import { instantiateCryptoWasm, wasmEcdhX, wasmPublicKey, wasmSign } from "../src/abi.ts";
import type { CryptoWasmExports } from "../src/abi.ts";
import { readBuiltWasm } from "./read-wasm.ts";

const SK_HEX = "d217c1ff2f8a65c3e3a1740db3b9f58b8c848bb45e26d00ed4714e4a0f4ceecf";
const SK = hexToBytes(SK_HEX);
const AUX = hexToBytes("c87aa53824b4d7ae2eb035a2b5bbbccc080e76cdc6d1692c4b0b62d798e6d906");
const ID = hexToBytes("0000000000000000000000000000000000000000000000000000000000000001");
const ZERO_SK = new Uint8Array(32);
// x coordinate that does not lift to a curve point is hard to construct deterministically;
// an all-zero x is not a valid public key for ECDH purposes in practice — use the vectors'
// invalid case instead: a garbage x that fails ec_pubkey_parse.
const BAD_PUB = new Uint8Array(32).fill(0xff);

function scan(memory: WebAssembly.Memory, needle: Uint8Array): number {
  const haystack = new Uint8Array(memory.buffer);
  outer: for (let i = 0; i + needle.length <= haystack.length; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) {
        continue outer;
      }
    }
    return i;
  }
  return -1;
}

function expectResidueFree(exports: CryptoWasmExports, label: string, needles: Uint8Array[]): void {
  for (const needle of needles) {
    const at = scan(exports.memory, needle);
    expect(
      at,
      `${label}: found ${needle.length}-byte secret residue at memory offset ${String(at)}`,
    ).toBe(-1);
  }
}

const bytes = await readBuiltWasm();

describe("wasm secret residue (audit F15)", () => {
  test("sign success leaves no secret key or aux bytes in linear memory", async () => {
    const exports = await instantiateCryptoWasm(bytes);
    const sig = wasmSign(exports, ID, SK, AUX);
    expect(sig).toHaveLength(64);
    expectResidueFree(exports, "sign", [SK, AUX]);
  });

  test("sign failure (zero secret) leaves no aux bytes in linear memory", async () => {
    const exports = await instantiateCryptoWasm(bytes);
    const sig = wasmSign(exports, ID, ZERO_SK, AUX);
    expect(sig).toHaveLength(0);
    expectResidueFree(exports, "sign failure", [AUX]);
  });

  test("publicKey success and failure leave no secret bytes in linear memory", async () => {
    const exports = await instantiateCryptoWasm(bytes);
    const pk = wasmPublicKey(exports, SK);
    expect(pk).toHaveLength(32);
    expectResidueFree(exports, "publicKey", [SK]);
    const none = wasmPublicKey(exports, ZERO_SK);
    expect(none).toHaveLength(0);
  });

  test("ecdhX success leaves neither the secret nor the shared x in linear memory", async () => {
    const exports = await instantiateCryptoWasm(bytes);
    const peer = nobleBackend.publicKey(
      hexToBytes("0000000000000000000000000000000000000000000000000000000000000002"),
    );
    const x = wasmEcdhX(exports, SK, peer);
    expect(x).toHaveLength(32);
    expectResidueFree(exports, "ecdhX", [SK, x]);
  });

  test("ecdhX failure (invalid peer point) leaves no secret bytes in linear memory", async () => {
    const exports = await instantiateCryptoWasm(bytes);
    const x = wasmEcdhX(exports, SK, BAD_PUB);
    expect(x).toHaveLength(0);
    expectResidueFree(exports, "ecdhX failure", [SK]);
  });
});
