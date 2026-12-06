import { hasLoneSurrogateJson } from "./util.ts";

/**
 * Parse strict JSON text for every SDK codec. Returns `undefined` when `text` is not JSON or when
 * it contains an unpaired UTF-16 surrogate, literal or escaped. `undefined` always means rejected;
 * JSON cannot itself produce that value.
 *
 * NIP-01 requires interoperability with serde_json: RFC 8259 §8.2 classifies lone surrogates as
 * malformed Unicode text, so the whole document is rejected. The rule applies to every consumer,
 * including NIP-05/NIP-11/Blossom/LNURL documents and NWC/NIP-46 RPC payloads: these values are
 * either re-serialized into events or parsed by both SDKs. This is the only `JSON.parse` entry
 * point in package source.
 */
export function parseJson(text: string): unknown {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return undefined;
  }
  if (hasLoneSurrogateJson(text, parsed)) {
    return undefined;
  }
  return parsed;
}
