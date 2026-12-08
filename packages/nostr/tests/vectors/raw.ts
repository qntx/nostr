export type VectorRawSegment = string | { readonly repeat: readonly [string, number] };
export type VectorRaw = string | ReadonlyArray<VectorRawSegment>;

/** Expand a vector raw string written as literal segments and `{repeat: [text, count]}` runs. */
export function expandVectorRaw(raw: VectorRaw): string {
  if (typeof raw === "string") {
    return raw;
  }
  let out = "";
  for (const segment of raw) {
    if (typeof segment === "string") {
      out += segment;
      continue;
    }
    const [text, count] = segment.repeat;
    if (!Number.isSafeInteger(count) || count < 0) {
      throw new Error("vector repeat count must be a non-negative safe integer");
    }
    out += text.repeat(count);
  }
  return out;
}
