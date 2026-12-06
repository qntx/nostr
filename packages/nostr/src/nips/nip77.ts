/**
 * NIP-77: Negentropy Syncing. Transport-free V1 algorithm. Does not import relay or client.
 *
 * @see https://github.com/nostr-protocol/nips/blob/master/77.md
 */
import { sha256 } from "@noble/hashes/sha2.js";

import { NostrError } from "../core/error.ts";
import type { Event } from "../core/event.ts";
import { assertHex32, bytesToHex, hexToBytes } from "../core/util.ts";

export const PROTOCOL_VERSION = 0x61;
export const DEFAULT_FRAME_SIZE_LIMIT = 60_000;
export const MAX_NEG_ROUNDS = 1024;

const ID_SIZE = 32;
const FINGERPRINT_SIZE = 16;
const INFINITY = Number.MAX_VALUE;
const BUCKETS = 16;
const ID_LIST_THRESHOLD = BUCKETS * 2;

const Mode = {
  Skip: 0,
  Fingerprint: 1,
  IdList: 2,
} as const;

export class Nip77Error extends NostrError {
  override name = "Nip77Error";
}

export type NegItem = {
  readonly timestamp: number;
  readonly id: Uint8Array;
};

export type ReconcileOutcome = {
  /** Event ids the local side holds that the peer does not. */
  readonly have: ReadonlyArray<string>;
  /** Event ids the peer holds that the local side does not. */
  readonly need: ReadonlyArray<string>;
  /** Next NEG-MSG hex, or undefined when the session converged. */
  readonly nextMessage: string | undefined;
};

/**
 * Byte buffer that is either an append target (`extend`/`unwrap`, `#pos` stays 0) or a read cursor
 * (`read`/`readN` advance `#pos`). `length` is bytes remaining ahead of `#pos`.
 */
class EncodedBuf {
  #raw: Uint8Array;
  #pos = 0;
  #end = 0;

  constructor(buffer?: Uint8Array | number) {
    if (typeof buffer === "number") {
      this.#raw = new Uint8Array(buffer);
    } else if (buffer) {
      this.#raw = new Uint8Array(buffer);
      this.#end = buffer.length;
    } else {
      this.#raw = new Uint8Array(512);
    }
  }

  get length(): number {
    return this.#end - this.#pos;
  }

  /** Unread (or written) bytes — never a live view for appends after reads. */
  unwrap(): Uint8Array {
    return this.#raw.subarray(this.#pos, this.#end);
  }

  get capacity(): number {
    return this.#raw.byteLength;
  }

  /** Reset to empty for reuse as a write buffer. */
  clear(): void {
    this.#pos = 0;
    this.#end = 0;
  }

  extend(buf: Uint8Array | EncodedBuf): void {
    const bytes = buf instanceof EncodedBuf ? buf.unwrap() : buf;
    const targetSize = bytes.length + this.#end;
    if (this.capacity < targetSize) {
      const old = this.#raw;
      const next = new Uint8Array(Math.max(this.capacity * 2, targetSize));
      next.set(old);
      this.#raw = next;
    }
    this.#raw.set(bytes, this.#end);
    this.#end += bytes.length;
  }

  read(): number {
    if (this.length === 0) {
      throw new Nip77Error("parse ends prematurely");
    }
    const first = this.#raw[this.#pos];
    if (first === undefined) {
      throw new Nip77Error("parse ends prematurely");
    }
    this.#pos += 1;
    return first;
  }

  readN(n: number): Uint8Array {
    if (this.length < n) {
      throw new Nip77Error("parse ends prematurely");
    }
    const head = this.#raw.subarray(this.#pos, this.#pos + n);
    this.#pos += n;
    return head;
  }
}

function decodeVarInt(buf: EncodedBuf): number {
  let res = 0;
  for (;;) {
    const byte = buf.read();
    res = res * 128 + (byte & 0x7f);
    if (res > Number.MAX_SAFE_INTEGER) {
      throw new Nip77Error("varint exceeds max safe integer");
    }
    if ((byte & 0x80) === 0) {
      break;
    }
  }
  return res;
}

function encodeVarInt(n: number): EncodedBuf {
  if (!Number.isSafeInteger(n) || n < 0) {
    throw new Nip77Error("varint must be a non-negative safe integer");
  }
  if (n === 0) {
    return new EncodedBuf(new Uint8Array([0]));
  }
  const digits: number[] = [];
  let value = n;
  while (value !== 0) {
    digits.push(value % 128);
    value = Math.floor(value / 128);
  }
  digits.reverse();
  const encoded = digits.map((digit, i) => (i === digits.length - 1 ? digit : digit | 0x80));
  return new EncodedBuf(new Uint8Array(encoded));
}

function getBytes(buf: EncodedBuf, n: number): Uint8Array {
  return buf.readN(n);
}

class Accumulator {
  readonly #buf: Uint8Array;

  constructor() {
    this.#buf = new Uint8Array(ID_SIZE);
  }

  add(other: Uint8Array): void {
    const view = new DataView(this.#buf.buffer, this.#buf.byteOffset, this.#buf.byteLength);
    const otherView = new DataView(other.buffer, other.byteOffset, other.byteLength);
    let carry = 0;
    for (let i = 0; i < 8; i++) {
      const offset = i * 4;
      const next = view.getUint32(offset, true) + carry + otherView.getUint32(offset, true);
      carry = next > 0xffffffff ? 1 : 0;
      view.setUint32(offset, next >>> 0, true);
    }
  }

  fingerprint(n: number): Uint8Array {
    const input = new EncodedBuf();
    input.extend(this.#buf);
    input.extend(encodeVarInt(n));
    return sha256(input.unwrap()).subarray(0, FINGERPRINT_SIZE);
  }
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.byteLength, b.byteLength);
  for (let i = 0; i < n; i++) {
    const x = a[i];
    const y = b[i];
    if (x === undefined || y === undefined) {
      break;
    }
    if (x < y) {
      return -1;
    }
    if (x > y) {
      return 1;
    }
  }
  if (a.byteLength > b.byteLength) {
    return 1;
  }
  if (a.byteLength < b.byteLength) {
    return -1;
  }
  return 0;
}

function compareNegItems(a: NegItem, b: NegItem): number {
  if (a.timestamp !== b.timestamp) {
    return a.timestamp - b.timestamp;
  }
  return compareBytes(a.id, b.id);
}

export class NegentropyStorageVector {
  readonly #items: NegItem[] = [];
  #sealed = false;

  insert(timestamp: number, id: string): void {
    if (this.#sealed) {
      throw new Nip77Error("already sealed");
    }
    if (timestamp === INFINITY) {
      throw new Nip77Error("timestamp is reserved infinity");
    }
    const idb = hexToBytes(assertHex32(id, "event id"));
    this.#items.push({ timestamp, id: idb });
  }

  seal(): void {
    if (this.#sealed) {
      throw new Nip77Error("already sealed");
    }
    this.#sealed = true;
    this.#items.sort(compareNegItems);
    for (let i = 1; i < this.#items.length; i++) {
      const prev = this.#items[i - 1];
      const item = this.#items[i];
      if (prev !== undefined && item !== undefined && compareNegItems(prev, item) === 0) {
        throw new Nip77Error("duplicate item inserted");
      }
    }
  }

  size(): number {
    this.#checkSealed();
    return this.#items.length;
  }

  iterate(begin: number, end: number, cb: (item: NegItem, i: number) => boolean): void {
    this.#checkSealed();
    this.#checkBounds(begin, end);
    for (let i = begin; i < end; i++) {
      const item = this.#items[i];
      if (item === undefined || !cb(item, i)) {
        break;
      }
    }
  }

  findLowerBound(begin: number, end: number, bound: NegItem): number {
    this.#checkSealed();
    this.#checkBounds(begin, end);
    let first = begin;
    let count = end - begin;
    while (count > 0) {
      const step = Math.floor(count / 2);
      const it = first + step;
      const item = this.#items[it];
      if (item === undefined) {
        break;
      }
      if (compareNegItems(item, bound) < 0) {
        first = it + 1;
        count -= step + 1;
      } else {
        count = step;
      }
    }
    return first;
  }

  fingerprint(begin: number, end: number): Uint8Array {
    const acc = new Accumulator();
    this.iterate(begin, end, (item) => {
      acc.add(item.id);
      return true;
    });
    return acc.fingerprint(end - begin);
  }

  #checkSealed(): void {
    if (!this.#sealed) {
      throw new Nip77Error("not sealed");
    }
  }

  #checkBounds(begin: number, end: number): void {
    if (begin > end || end > this.#items.length) {
      throw new Nip77Error("bad range");
    }
  }
}

export function storageFromItems(
  items: ReadonlyArray<{ id: string; created_at: number }>,
): NegentropyStorageVector {
  const storage = new NegentropyStorageVector();
  const seen = new Set<string>();
  for (const item of items) {
    const { id } = item;
    if (seen.has(id)) {
      continue;
    }
    seen.add(id);
    storage.insert(item.created_at, id);
  }
  storage.seal();
  return storage;
}

export function storageFromEvents(
  events: ReadonlyArray<Pick<Event, "id" | "created_at">>,
): NegentropyStorageVector {
  return storageFromItems(events);
}

type Bound = { timestamp: number; id: Uint8Array };

export class Negentropy {
  readonly #storage: NegentropyStorageVector;
  readonly #frameSizeLimit: number;
  #initiator = false;
  #lastTimestampIn = 0;
  #lastTimestampOut = 0;

  constructor(storage: NegentropyStorageVector, frameSizeLimit: number = DEFAULT_FRAME_SIZE_LIMIT) {
    if (frameSizeLimit !== 0 && frameSizeLimit < 4096) {
      throw new Nip77Error("frameSizeLimit too small");
    }
    this.#storage = storage;
    this.#frameSizeLimit = frameSizeLimit;
  }

  initiate(): string {
    this.#initiator = true;
    const output = new EncodedBuf();
    output.extend(new Uint8Array([PROTOCOL_VERSION]));
    this.#splitRange(0, this.#storage.size(), this.#bound(INFINITY), output);
    return bytesToHex(output.unwrap());
  }

  reconcile(queryMsg: string): ReconcileOutcome {
    const have: string[] = [];
    const need: string[] = [];
    const query = new EncodedBuf(hexToBytes(queryMsg));

    this.#lastTimestampIn = 0;
    this.#lastTimestampOut = 0;

    const fullOutput = new EncodedBuf();
    fullOutput.extend(new Uint8Array([PROTOCOL_VERSION]));

    const protocolVersion = query.read();
    if (protocolVersion < 0x60 || protocolVersion > 0x6f) {
      throw new Nip77Error("invalid negentropy protocol version byte");
    }
    if (protocolVersion !== PROTOCOL_VERSION) {
      // The initiator is the client: nobody downgrades on its behalf, so a mismatched
      // version is a hard failure. The responder answers with its highest version so the
      // peer can downgrade (NIP-77).
      if (this.#initiator) {
        throw new Nip77Error(
          `unsupported negentropy protocol version ${protocolVersion - 0x60} (peer), we speak ${PROTOCOL_VERSION - 0x60}`,
        );
      }
      return { have, need, nextMessage: bytesToHex(fullOutput.unwrap()) };
    }

    const storageSize = this.#storage.size();
    let prevBound = this.#bound(0);
    let prevIndex = 0;
    let skip = false;
    // Items below the last bound written to fullOutput end here.
    let emittedIndex = 0;

    while (query.length > 0) {
      const o = new EncodedBuf();

      const currBound = this.#decodeBound(query);
      const mode = decodeVarInt(query);
      const lower = prevIndex;
      let upper = this.#storage.findLowerBound(prevIndex, storageSize, currBound);

      if (mode === Mode.Skip) {
        skip = true;
      } else if (mode === Mode.Fingerprint) {
        const theirFingerprint = getBytes(query, FINGERPRINT_SIZE);
        const ourFingerprint = this.#storage.fingerprint(lower, upper);
        if (compareBytes(theirFingerprint, ourFingerprint) === 0) {
          skip = true;
        } else {
          if (skip) {
            skip = false;
            this.#encodeSkipInto(o, prevBound);
          }
          this.#splitRange(lower, upper, currBound, o);
        }
      } else if (mode === Mode.IdList) {
        const numIds = decodeVarInt(query);
        const theirElems = new Map<string, Uint8Array>();
        for (let i = 0; i < numIds; i++) {
          const e = getBytes(query, ID_SIZE);
          theirElems.set(bytesToHex(e), e);
        }

        if (this.#initiator) {
          skip = true;
          this.#storage.iterate(lower, upper, (item) => {
            const id = bytesToHex(item.id);
            if (theirElems.has(id)) {
              theirElems.delete(id);
            } else {
              have.push(id);
            }
            return true;
          });
          for (const id of theirElems.keys()) {
            need.push(id);
          }
        } else {
          if (skip) {
            skip = false;
            this.#encodeSkipInto(o, prevBound);
          }
          // Emit as many ids as fit the frame, matching hoytech/negentropy cpp reconcileAux: when
          // the list would overflow it is truncated at the first item that does not fit,
          // that item becomes the end bound and `upper` shrinks to the truncation index so
          // the remainder fingerprint and the next range both start there — a large
          // divergence converges one frame of ids per round.
          let endBound = currBound;
          const ourIds: Uint8Array[] = [];
          this.#storage.iterate(lower, upper, (item, index) => {
            if (this.#exceededFrameSizeLimit(fullOutput.length + ourIds.length * ID_SIZE)) {
              endBound = { timestamp: item.timestamp, id: item.id };
              upper = index;
              return false;
            }
            ourIds.push(item.id);
            return true;
          });
          o.extend(this.#encodeBound(endBound));
          o.extend(encodeVarInt(Mode.IdList));
          o.extend(encodeVarInt(ourIds.length));
          for (const id of ourIds) {
            o.extend(id);
          }
          // Already frame-sized by construction: emit directly, bypassing the
          // whole-range overflow check below.
          fullOutput.extend(o);
          o.clear();
          emittedIndex = upper;
        }
      } else {
        throw new Nip77Error("unexpected mode");
      }

      if (this.#exceededFrameSizeLimit(fullOutput.length + o.length)) {
        // Stop range processing and return a fingerprint for the remaining range.
        // The receiver reads that range as starting at the last bound written, so
        // the fingerprint starts at the last emitted index.
        const remainingFingerprint = this.#storage.fingerprint(emittedIndex, storageSize);
        fullOutput.extend(this.#encodeBound(this.#bound(INFINITY)));
        fullOutput.extend(encodeVarInt(Mode.Fingerprint));
        fullOutput.extend(remainingFingerprint);
        break;
      }
      if (o.length > 0) {
        fullOutput.extend(o);
        // oxlint-disable-next-line eslint/no-useless-assignment -- read by the overflow branch of a later loop iteration
        emittedIndex = upper;
      }
      prevIndex = upper;
      prevBound = currBound;
    }

    return {
      have,
      need,
      nextMessage: fullOutput.length === 1 ? undefined : bytesToHex(fullOutput.unwrap()),
    };
  }

  #bound(timestamp: number, id?: Uint8Array): Bound {
    return { timestamp, id: id ?? new Uint8Array(0) };
  }

  #splitRange(lower: number, upper: number, upperBound: Bound, o: EncodedBuf): void {
    const numElems = upper - lower;
    if (numElems < ID_LIST_THRESHOLD) {
      o.extend(this.#encodeBound(upperBound));
      o.extend(encodeVarInt(Mode.IdList));
      o.extend(encodeVarInt(numElems));
      this.#storage.iterate(lower, upper, (item) => {
        o.extend(item.id);
        return true;
      });
      return;
    }

    const itemsPerBucket = Math.floor(numElems / BUCKETS);
    const bucketsWithExtra = numElems % BUCKETS;
    let curr = lower;
    for (let i = 0; i < BUCKETS; i++) {
      const bucketSize = itemsPerBucket + (i < bucketsWithExtra ? 1 : 0);
      const ourFingerprint = this.#storage.fingerprint(curr, curr + bucketSize);
      curr += bucketSize;
      let nextBound: Bound;
      if (curr === upper) {
        nextBound = upperBound;
      } else {
        const at = curr - 1;
        let prevItem: NegItem | undefined;
        let currItem: NegItem | undefined;
        this.#storage.iterate(at, at + 2, (item, index) => {
          if (index === at) {
            prevItem = item;
          } else {
            currItem = item;
          }
          return true;
        });
        if (prevItem === undefined || currItem === undefined) {
          throw new Nip77Error("missing bound items");
        }
        nextBound = this.#minimalBound(prevItem, currItem);
      }
      o.extend(this.#encodeBound(nextBound));
      o.extend(encodeVarInt(Mode.Fingerprint));
      o.extend(ourFingerprint);
    }
  }

  #exceededFrameSizeLimit(n: number): boolean {
    if (this.#frameSizeLimit === 0) {
      return false;
    }
    return n > this.#frameSizeLimit - 200;
  }

  #decodeTimestampIn(encoded: EncodedBuf): number {
    let timestamp = decodeVarInt(encoded);
    timestamp = timestamp === 0 ? INFINITY : timestamp - 1;
    if (this.#lastTimestampIn === INFINITY || timestamp === INFINITY) {
      this.#lastTimestampIn = INFINITY;
      return INFINITY;
    }
    timestamp += this.#lastTimestampIn;
    this.#lastTimestampIn = timestamp;
    return timestamp;
  }

  #decodeBound(encoded: EncodedBuf): Bound {
    const timestamp = this.#decodeTimestampIn(encoded);
    const len = decodeVarInt(encoded);
    if (len > ID_SIZE) {
      throw new Nip77Error("bound key too long");
    }
    return { timestamp, id: getBytes(encoded, len) };
  }

  #encodeTimestampOut(timestamp: number): EncodedBuf {
    if (timestamp === INFINITY) {
      this.#lastTimestampOut = INFINITY;
      return encodeVarInt(0);
    }
    const delta = timestamp - this.#lastTimestampOut;
    this.#lastTimestampOut = timestamp;
    return encodeVarInt(delta + 1);
  }

  #encodeSkipInto(o: EncodedBuf, bound: Bound): void {
    o.extend(this.#encodeBound(bound));
    o.extend(encodeVarInt(Mode.Skip));
  }

  #encodeBound(key: Bound): EncodedBuf {
    const output = new EncodedBuf();
    output.extend(this.#encodeTimestampOut(key.timestamp));
    output.extend(encodeVarInt(key.id.length));
    output.extend(key.id);
    return output;
  }

  #minimalBound(prev: NegItem, curr: NegItem): Bound {
    if (curr.timestamp !== prev.timestamp) {
      return this.#bound(curr.timestamp);
    }
    let shared = 0;
    for (let i = 0; i < ID_SIZE; i++) {
      if (curr.id[i] !== prev.id[i]) {
        break;
      }
      shared += 1;
    }
    return this.#bound(curr.timestamp, curr.id.subarray(0, shared + 1));
  }
}

/** Drive initiate/reconcile until nextMessage is null. Transport-free. */
export async function runNegSession(opts: {
  storage: NegentropyStorageVector;
  frameSizeLimit?: number;
  openingSend: (hex: string) => void;
  msgSend: (hex: string) => void;
  next: () => Promise<string>;
}): Promise<{ have: string[]; need: string[] }> {
  const neg = new Negentropy(opts.storage, opts.frameSizeLimit);
  const have = new Set<string>();
  const need = new Set<string>();
  opts.openingSend(neg.initiate());
  for (let round = 0; round < MAX_NEG_ROUNDS; round++) {
    // oxlint-disable-next-line eslint/no-await-in-loop -- protocol rounds are sequential by definition
    const out = neg.reconcile(await opts.next());
    for (const id of out.have) {
      have.add(id);
    }
    for (const id of out.need) {
      need.add(id);
    }
    if (out.nextMessage === undefined) {
      return { have: [...have], need: [...need] };
    }
    opts.msgSend(out.nextMessage);
  }
  throw new Nip77Error("negentropy exceeded max rounds");
}
