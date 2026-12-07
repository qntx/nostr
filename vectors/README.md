# vectors/

Shared cross-language test vectors. The TypeScript tests (`tests/vectors/`,
`tests/nip44.test.ts`) are the reference run; `crates/nk-core` runs the
same files through the shared-vector tests in `tests/it/` (in-crate tests for
internals). Both sides must match exactly: the only permitted platform
difference is Rust's strict rejection of non-canonical JSON forms that
`JSON.parse` accepts. Capabilities with no Rust counterpart are marked
`rust: null` in
`parity.json`.

## Layout

```text
vectors/<area>/<name>.json    one file per capability, name = capability id
                              without the "<area>." prefix, dots as hyphens
vectors/<area>/<name>.<ext>   official external vectors keep their original
                              format (e.g. bip340/official.csv)
```

`scripts/parity/check.ts` asserts that every file here is referenced by at
least one capability in `parity.json`.

## Schema

JSON files share a single envelope:

```json
{
  "schema": 1,
  "capability": "core.event.serialize",
  "source": { "kind": "generated", "generator": "@qntx/nostr", "version": "0.9.0" },
  "cases": []
}
```

- `schema` — envelope version, currently always `1`.
- `capability` — the `parity.json` capability id this file exercises.
- `source.kind` — `official` (upstream vector, verbatim), `reference`
  (produced by an independent reference implementation; record its name and
  version in `source`), or `generated` (frozen output of the TS
  implementation; `generator` names the producing script/package and
  `version` the package version that produced it).
- `cases` — always an array. Success cases carry inputs and expected outputs;
  failure cases carry an `error` field naming the expected error class
  (`MessageError`, `EventValidationError`) or a null expectation field
  (`parsed: null`, `output: null`). Runners branch on the case fields; a file
  may mix case shapes (e.g. `tag-address.json` uses `op: "parse" | "format"`).
- `raw` — when a case carries raw JSON text, the field is either the text
  itself or an array of segments concatenated in order. A segment is either
  a literal string or `{ "repeat": [text, count] }`, which expands to
  `count` repetitions of `text`. The segmented form keeps deep-nesting
  vectors compact; it does not change any other case field.
- `nonCanonicalJson` — when `true`, the case's raw JSON input uses a form
  `JSON.parse` accepts but strict parsers must reject: an integral-valued
  number spelled with a fraction or exponent (`1e3`, `1.0`,
  `9007199254740991.0`), the spelling `-0`, or a duplicate object key.
  TypeScript accepts the input (`JSON.parse` normalizes
  it, last duplicate wins); Rust must reject it. The flag only appears on
  raw-text inputs; the field is absent otherwise.
- Unpaired UTF-16 surrogates are NOT a platform-difference class: both
  languages reject any wire text carrying one, literal or as a `\uXXXX`
  escape, in keys or values, known or unknown members. Vector raw texts
  always write them as ASCII `\uXXXX` escapes — a literal lone surrogate
  cannot be stored in a UTF-8 file (and Rust strings cannot hold one);
  literal-surrogate coverage lives in language-specific unit tests.

`vectors/core/*.json` are generated deterministically by
`bun packages/nostr/scripts/parity/gen/all.ts` (`gen/core.ts`, `gen/nip19.ts`); never edit them by hand.

`vectors/core/shared-limits.json` intentionally uses a top-level `limits`
object rather than the usual `cases` array: it pins implementation limits by
neutral name. TS-only implementation limits are deliberately absent — the
conversation-key cache size and the TS pool `maxRelays` soft cap (64,
configurable) versus nk `MAX_ROUTED_RELAYS` (256, hard) are different
mechanisms by design, not shared protocol constants.
