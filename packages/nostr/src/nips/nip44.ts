import { chacha20 } from "@noble/ciphers/chacha.js";
import { equalBytes } from "@noble/ciphers/utils.js";
import { extract as hkdf_extract, expand as hkdf_expand } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { concatBytes, randomBytes } from "@noble/hashes/utils.js";
import { base64 } from "@scure/base";

import { CryptoError } from "../core/error.ts";
import { nobleBackend } from "../core/key.ts";
import type { NostrBackend } from "../core/key.ts";
import {
  assertHex32,
  assertSecretKeyBytes,
  hexToBytes,
  utf8Decoder,
  utf8Encoder,
  lowerAscii,
} from "../core/util.ts";

const minPlaintextSize = 0x0001;
const maxPlaintextSize = 0xffffffff;
const extendedPrefixThreshold = 0x10000;

/**
 * Default decode-side payload cap: the base64 length of a payload carrying exactly 1 MiB (0x100000
 * bytes) of plaintext — version(1) + nonce(32) + extended prefix(6) + calcPaddedLen(1 MiB) +
 * mac(32) bytes. NIP-44 asks implementations to enforce their own maximum payload size; relays cap
 * events far below this. Raise it via `opts.maxPayloadChars` in `decrypt`/ `decryptFromPubkey` for
 * large local payloads.
 */
export const DEFAULT_MAX_PAYLOAD_CHARS: number = Math.ceil((71 + calcPaddedLen(0x100000)) / 3) * 4;

function assert32(bytes: Uint8Array, label: string): void {
  if (bytes.length !== 32) {
    throw new CryptoError(`${label} must be 32 bytes`);
  }
}

/**
 * Decode-side options for signer-level `nip44Decrypt`. `cache: false` marks a one-off peer — a
 * NIP-59 gift-wrap ephemeral key — whose conversation key must not be retained by signers that
 * cache (see `CONVERSATION_KEY_CACHE_SIZE`).
 */
export type Nip44DecryptOptions = {
  readonly cache?: boolean | undefined;
};

export function getConversationKey(
  privkeyA: Uint8Array,
  pubkeyB: string,
  backend: NostrBackend = nobleBackend,
): Uint8Array {
  assertSecretKeyBytes(privkeyA);
  assertHex32(pubkeyB, "public key");
  const sharedX = backend.ecdhX(privkeyA, hexToBytes(lowerAscii(pubkeyB)));
  return getConversationKeyFromSharedSecret(sharedX);
}

/**
 * NIP-44 conversation key from the raw 32-byte ECDH x-coordinate instead of a secret key, for key
 * holders that only expose ECDH ({@link NostrKeyOperations}).
 */
export function getConversationKeyFromSharedSecret(sharedX: Uint8Array): Uint8Array {
  assert32(sharedX, "shared secret");
  return hkdf_extract(sha256, sharedX, utf8Encoder.encode("nip44-v2"));
}

/** NIP-44 `get_message_keys`: HKDF-expand the 76-byte key material. */
export function getMessageKeys(
  conversationKey: Uint8Array,
  nonce: Uint8Array,
): { chacha_key: Uint8Array; chacha_nonce: Uint8Array; hmac_key: Uint8Array } {
  assert32(conversationKey, "conversation_key");
  assert32(nonce, "nonce");
  const keys = hkdf_expand(sha256, conversationKey, nonce, 76);
  return {
    chacha_key: keys.subarray(0, 32),
    chacha_nonce: keys.subarray(32, 44),
    hmac_key: keys.subarray(44, 76),
  };
}

export function calcPaddedLen(len: number): number {
  if (!Number.isSafeInteger(len) || len < 1) {
    throw new CryptoError("expected positive integer");
  }
  if (len <= 32) {
    return 32;
  }
  const nextPower = 2 ** (Math.floor(Math.log2(len - 1)) + 1);
  const chunk = nextPower <= 256 ? 32 : nextPower / 8;
  return chunk * (Math.floor((len - 1) / chunk) + 1);
}

function writeU16BE(num: number): Uint8Array {
  if (!Number.isSafeInteger(num) || num < minPlaintextSize || num > 0xffff) {
    throw new CryptoError("invalid plaintext size: must be between 1 and 65535 bytes");
  }
  const arr = new Uint8Array(2);
  new DataView(arr.buffer).setUint16(0, num, false);
  return arr;
}

function writeU32BE(num: number): Uint8Array {
  if (!Number.isSafeInteger(num) || num < extendedPrefixThreshold || num > maxPlaintextSize) {
    throw new CryptoError("invalid plaintext size: must be between 65536 and 4294967295 bytes");
  }
  const arr = new Uint8Array(4);
  new DataView(arr.buffer).setUint32(0, num, false);
  return arr;
}

function pad(plaintext: string): Uint8Array {
  const unpadded = utf8Encoder.encode(plaintext);
  const unpaddedLen = unpadded.length;
  if (unpaddedLen < minPlaintextSize || unpaddedLen > maxPlaintextSize) {
    throw new CryptoError("invalid plaintext size: must be between 1 and 4294967295 bytes");
  }
  const prefix =
    unpaddedLen >= extendedPrefixThreshold
      ? concatBytes(new Uint8Array([0, 0]), writeU32BE(unpaddedLen))
      : writeU16BE(unpaddedLen);
  const suffix = new Uint8Array(calcPaddedLen(unpaddedLen) - unpaddedLen);
  return concatBytes(prefix, unpadded, suffix);
}

function unpad(padded: Uint8Array): string {
  const dv = new DataView(padded.buffer, padded.byteOffset, padded.byteLength);
  const firstTwo = dv.getUint16(0);
  let unpaddedLen: number;
  let prefixLen: number;
  if (firstTwo === 0) {
    unpaddedLen = dv.getUint32(2);
    if (unpaddedLen < extendedPrefixThreshold) {
      throw new CryptoError("invalid padding");
    }
    prefixLen = 6;
  } else {
    unpaddedLen = firstTwo;
    prefixLen = 2;
  }
  const unpadded = padded.subarray(prefixLen, prefixLen + unpaddedLen);
  if (
    unpaddedLen < minPlaintextSize ||
    unpaddedLen > maxPlaintextSize ||
    unpadded.length !== unpaddedLen ||
    padded.length !== prefixLen + calcPaddedLen(unpaddedLen)
  ) {
    throw new CryptoError("invalid padding");
  }
  return utf8Decoder.decode(unpadded);
}

function hmacAad(key: Uint8Array, message: Uint8Array, aad: Uint8Array): Uint8Array {
  if (aad.length !== 32) {
    throw new CryptoError("AAD associated data must be 32 bytes");
  }
  return hmac(sha256, key, concatBytes(aad, message));
}

function decodePayload(
  payload: string,
  maxPayloadChars: number,
): {
  nonce: Uint8Array;
  ciphertext: Uint8Array;
  mac: Uint8Array;
} {
  if (typeof payload !== "string") {
    throw new CryptoError("payload must be a valid string");
  }
  if (payload.startsWith("#")) {
    throw new CryptoError("unknown encryption version");
  }
  if (payload.length < 132 || payload.length > maxPayloadChars) {
    throw new CryptoError(`invalid payload length: ${payload.length}`);
  }
  let data: Uint8Array;
  try {
    data = base64.decode(payload);
  } catch (error) {
    throw new CryptoError("invalid base64", { cause: error });
  }
  if (data.length < 99) {
    throw new CryptoError(`invalid data length: ${data.length}`);
  }
  const version = data.at(0);
  if (version === undefined) {
    throw new CryptoError("invalid data length");
  }
  if (version !== 2) {
    throw new CryptoError(`unknown encryption version ${version}`);
  }
  return {
    nonce: data.subarray(1, 33),
    ciphertext: data.subarray(33, -32),
    mac: data.subarray(-32),
  };
}

export function encrypt(
  plaintext: string,
  conversationKey: Uint8Array,
  nonce: Uint8Array = randomBytes(32),
): string {
  const { chacha_key, chacha_nonce, hmac_key } = getMessageKeys(conversationKey, nonce);
  const padded = pad(plaintext);
  const ciphertext = chacha20(chacha_key, chacha_nonce, padded);
  const mac = hmacAad(hmac_key, ciphertext, nonce);
  return base64.encode(concatBytes(new Uint8Array([2]), nonce, ciphertext, mac));
}

export function decrypt(
  payload: string,
  conversationKey: Uint8Array,
  opts?: { maxPayloadChars?: number },
): string {
  const { nonce, ciphertext, mac } = decodePayload(
    payload,
    opts?.maxPayloadChars ?? DEFAULT_MAX_PAYLOAD_CHARS,
  );
  const { chacha_key, chacha_nonce, hmac_key } = getMessageKeys(conversationKey, nonce);
  const calculatedMac = hmacAad(hmac_key, ciphertext, nonce);
  if (!equalBytes(calculatedMac, mac)) {
    throw new CryptoError("invalid MAC");
  }
  const padded = chacha20(chacha_key, chacha_nonce, ciphertext);
  return unpad(padded);
}

/** Convenience: derive conversation key from secret/public pair and encrypt. */
export function encryptToPubkey(
  plaintext: string,
  secretKey: Uint8Array,
  peerPubkey: string,
): string {
  return encrypt(plaintext, getConversationKey(secretKey, peerPubkey));
}

/** Convenience: decrypt a payload from a peer pubkey. */
export function decryptFromPubkey(
  payload: string,
  secretKey: Uint8Array,
  peerPubkey: string,
  opts?: { maxPayloadChars?: number },
): string {
  return decrypt(payload, getConversationKey(secretKey, peerPubkey), opts);
}
