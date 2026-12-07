/**
 * Shared test doubles for the Hermes smoke harness: the UTF-8 TextDecoder stand-in and the xorshift
 * PRNG behind every test `getRandomValues`. Used by both the default-pass globals (globals.ts) and
 * the hardened-pass prelude (hardened.ts), so the two passes exercise the SDK against
 * byte-identical shims.
 */

/**
 * TextDecoder — production: Expo ships a UTF-8 TextDecoder on native (Hermes itself ships
 * TextEncoder only). Minimal UTF-8 decoder: invalid, truncated, overlong, surrogate, and
 * out-of-range sequences each decode to U+FFFD, consuming the longest well-formed prefix of the
 * ill-formed subpart.
 */
export class TestTextDecoder {
  readonly encoding = "utf8";
  // oxlint-disable-next-line typescript/no-restricted-types -- decode(null) is part of the WebIDL signature
  decode(input?: ArrayBuffer | ArrayBufferView | null): string {
    if (input === undefined || input === null) {
      return "";
    }
    const bytes =
      input instanceof ArrayBuffer
        ? new Uint8Array(input)
        : new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
    let out = "";
    let i = 0;
    while (i < bytes.length) {
      const b0 = bytes[i];
      if (b0 === undefined) {
        break;
      }
      if (b0 < 0x80) {
        out += String.fromCodePoint(b0);
        i += 1;
        continue;
      }
      // Sequence length and valid range for the second byte (the range also
      // encodes the overlong / surrogate / >U+10FFFF restrictions).
      let len: number;
      let lo = 0x80;
      let hi = 0xbf;
      if (b0 >= 0xc2 && b0 <= 0xdf) {
        len = 2;
      } else if (b0 === 0xe0) {
        len = 3;
        lo = 0xa0;
      } else if (b0 === 0xed) {
        len = 3;
        hi = 0x9f;
      } else if (b0 >= 0xe1 && b0 <= 0xef) {
        len = 3;
      } else if (b0 === 0xf0) {
        len = 4;
        lo = 0x90;
      } else if (b0 === 0xf4) {
        len = 4;
        hi = 0x8f;
      } else if (b0 >= 0xf1 && b0 <= 0xf3) {
        len = 4;
      } else {
        // C0/C1, F5..FF, or a stray continuation byte.
        out += "\uFFFD";
        i += 1;
        continue;
      }
      const b1 = bytes[i + 1];
      if (b1 === undefined || b1 < lo || b1 > hi) {
        out += "\uFFFD";
        i += 1;
        continue;
      }
      let cp: number;
      if (len === 2) {
        cp = ((b0 & 0x1f) << 6) | (b1 & 0x3f);
      } else {
        const b2 = bytes[i + 2];
        if (b2 === undefined || b2 < 0x80 || b2 > 0xbf) {
          out += "\uFFFD";
          i += 2;
          continue;
        }
        if (len === 3) {
          cp = ((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f);
        } else {
          const b3 = bytes[i + 3];
          if (b3 === undefined || b3 < 0x80 || b3 > 0xbf) {
            out += "\uFFFD";
            i += 3;
            continue;
          }
          cp = ((b0 & 0x07) << 18) | ((b1 & 0x3f) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f);
        }
      }
      out += String.fromCodePoint(cp);
      i += len;
    }
    return out;
  }
}

// crypto.getRandomValues — production: react-native-quick-crypto / expo-crypto
// polyfill. xorshift PRNG: test-grade only, not cryptographic.
let s0 = 0x9e3779b9 ^ Date.now();

export function fillTestRandom<T extends { length: number; [k: number]: number }>(arr: T): T {
  for (let i = 0; i < arr.length; i++) {
    s0 ^= s0 << 13;
    s0 ^= s0 >>> 17;
    s0 ^= s0 << 5;
    arr[i] = s0 >>> 0;
  }
  return arr;
}
