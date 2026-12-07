import { describe, expect, test } from "vite-plus/test";

import { checkTag, checkVersion } from "./check-version.ts";

const NOSTR = {
  path: "packages/nostr/package.json",
  pkg: { name: "@qntx/nostr", version: "0.9.0" },
};

const NOSTR_WASM = {
  path: "packages/nostr-wasm/package.json",
  pkg: {
    name: "@qntx/nostr-wasm",
    version: "0.9.0",
    peerDependencies: { "@qntx/nostr": "^0.9.0" } as Record<string, string>,
    devDependencies: { "@qntx/nostr": "0.9.0" } as Record<string, string>,
  },
};

const PACKAGES = [NOSTR, NOSTR_WASM];

const CARGO_TOML = `[workspace]
[workspace.package]
version = "0.9.0"
[workspace.dependencies]
nk-core = { path = "crates/nk-core", version = "=0.9.0", default-features = false }
sha2 = "0.9"
`;

const PARSED = {
  workspace: {
    package: { version: "0.9.0" },
    dependencies: {
      "nk-core": { version: "=0.9.0", path: "crates/nk-core", "default-features": false },
      sha2: "0.9",
    },
  },
};

const MEMBERS = {
  "crates/nk-core/Cargo.toml": { package: { version: { workspace: true } } },
};

const CARGO_TOML_11 = CARGO_TOML.replaceAll("0.9.0", "0.11.0");
const PARSED_11 = {
  workspace: {
    package: { version: "0.11.0" },
    dependencies: {
      "nk-core": { version: "=0.11.0", path: "crates/nk-core", "default-features": false },
      sha2: "0.9",
    },
  },
};
const LOCK_11 = {
  package: [
    { name: "nk-core", version: "0.11.0" },
    {
      name: "sha2",
      version: "0.10.0",
      source: "registry+https://github.com/rust-lang/crates.io-index",
    },
  ],
};

const LOCK = {
  package: [
    { name: "nk-core", version: "0.9.0" },
    {
      name: "sha2",
      version: "0.10.0",
      source: "registry+https://github.com/rust-lang/crates.io-index",
    },
  ],
};

const FUZZ_LOCK = {
  package: [
    { name: "nk-core", version: "0.9.0" },
    { name: "nk-fuzz", version: "0.0.0" },
    {
      name: "libfuzzer-sys",
      version: "0.4.13",
      source: "registry+https://github.com/rust-lang/crates.io-index",
    },
  ],
};

const FUZZ_LOCK_11 = {
  package: [
    { name: "nk-core", version: "0.11.0" },
    { name: "nk-fuzz", version: "0.0.0" },
  ],
};

// bun.lock mirrors the workspace manifests under `workspaces` keyed by
// directory; the root entry ("") has no version and is skipped.
const BUN_LOCK = {
  workspaces: {
    "": { name: "@qntx/nostr-monorepo" },
    "packages/nostr": { name: "@qntx/nostr", version: "0.9.0" },
    "packages/nostr-wasm": { name: "@qntx/nostr-wasm", version: "0.9.0" },
  },
};

const BUN_LOCK_11 = {
  workspaces: {
    "packages/nostr": { name: "@qntx/nostr", version: "0.11.0" },
    "packages/nostr-wasm": { name: "@qntx/nostr-wasm", version: "0.11.0" },
  },
};

const STALE_BUN_LOCK = {
  workspaces: {
    "packages/nostr": { name: "@qntx/nostr", version: "0.10.1" },
    "packages/nostr-wasm": { name: "@qntx/nostr-wasm", version: "0.10.1" },
  },
};

const PACKAGES_11 = [
  { path: "packages/nostr/package.json", pkg: { name: "@qntx/nostr", version: "0.11.0" } },
  {
    path: "packages/nostr-wasm/package.json",
    pkg: {
      name: "@qntx/nostr-wasm",
      version: "0.11.0",
      peerDependencies: { "@qntx/nostr": "^0.11.0" },
      devDependencies: { "@qntx/nostr": "0.11.0" },
    },
  },
];

describe("check-version", () => {
  test("accepts synced versions", () => {
    expect(
      checkVersion(PACKAGES, PARSED, CARGO_TOML, MEMBERS, LOCK, FUZZ_LOCK, BUN_LOCK),
    ).toStrictEqual([]);
  });

  test("rejects a missing version", () => {
    const errors = checkVersion(
      [NOSTR, { ...NOSTR_WASM, pkg: { name: "@qntx/nostr-wasm" } }],
      PARSED,
      CARGO_TOML,
      MEMBERS,
      LOCK,
      FUZZ_LOCK,
      BUN_LOCK,
    );
    expect(errors).toStrictEqual([
      'packages/nostr-wasm/package.json: missing string "version"',
      'bun.lock: workspaces["packages/nostr-wasm"] has version "0.9.0", expected undefined',
    ]);
  });

  test("rejects a peer range without a caret", () => {
    const pkg = structuredClone(NOSTR_WASM.pkg);
    pkg.peerDependencies["@qntx/nostr"] = "0.9.0";
    const errors = checkVersion(
      [NOSTR, { ...NOSTR_WASM, pkg }],
      PARSED,
      CARGO_TOML,
      MEMBERS,
      LOCK,
      FUZZ_LOCK,
      BUN_LOCK,
    );
    expect(errors).toStrictEqual([
      'packages/nostr-wasm/package.json: peerDependencies["@qntx/nostr"] must be "^0.9.0", got "0.9.0"',
    ]);
  });

  test("rejects a dev range with a caret", () => {
    const pkg = structuredClone(NOSTR_WASM.pkg);
    pkg.devDependencies["@qntx/nostr"] = "^0.9.0";
    const errors = checkVersion(
      [NOSTR, { ...NOSTR_WASM, pkg }],
      PARSED,
      CARGO_TOML,
      MEMBERS,
      LOCK,
      FUZZ_LOCK,
      BUN_LOCK,
    );
    expect(errors).toStrictEqual([
      'packages/nostr-wasm/package.json: devDependencies["@qntx/nostr"] must be "0.9.0", got "^0.9.0"',
    ]);
  });

  test("ignores ranges on external packages", () => {
    const pkg = structuredClone(NOSTR_WASM.pkg);
    pkg.devDependencies["typescript"] = "^7.0.2";
    expect(
      checkVersion(
        [NOSTR, { ...NOSTR_WASM, pkg }],
        PARSED,
        CARGO_TOML,
        MEMBERS,
        LOCK,
        FUZZ_LOCK,
        BUN_LOCK,
      ),
    ).toStrictEqual([]);
  });

  test("rejects a stale bun.lock workspace version", () => {
    // The drift this check guards: manifests moved on while bun.lock still
    // records the old workspace versions.
    const errors = checkVersion(
      PACKAGES_11,
      PARSED_11,
      CARGO_TOML_11,
      MEMBERS,
      LOCK_11,
      FUZZ_LOCK_11,
      STALE_BUN_LOCK,
    );
    expect(errors).toStrictEqual([
      'bun.lock: workspaces["packages/nostr"] has version "0.10.1", expected "0.11.0"',
      'bun.lock: workspaces["packages/nostr-wasm"] has version "0.10.1", expected "0.11.0"',
    ]);
  });

  test("rejects a bun.lock workspace entry that is missing", () => {
    const errors = checkVersion(PACKAGES, PARSED, CARGO_TOML, MEMBERS, LOCK, FUZZ_LOCK, {
      workspaces: {},
    });
    expect(errors).toStrictEqual([
      'bun.lock: missing workspaces["packages/nostr"] entry',
      'bun.lock: missing workspaces["packages/nostr-wasm"] entry',
    ]);
  });

  test("accepts a bumped pair with a synced lock", () => {
    expect(
      checkVersion(
        PACKAGES_11,
        PARSED_11,
        CARGO_TOML_11,
        MEMBERS,
        LOCK_11,
        FUZZ_LOCK_11,
        BUN_LOCK_11,
      ),
    ).toStrictEqual([]);
  });

  test("rejects a package.json/Cargo.toml version mismatch", () => {
    const errors = checkVersion(
      [NOSTR, { ...NOSTR_WASM, pkg: { ...NOSTR_WASM.pkg, version: "0.9.1" } }],
      PARSED,
      CARGO_TOML,
      MEMBERS,
      LOCK,
      FUZZ_LOCK,
      BUN_LOCK,
    );
    expect(errors).toStrictEqual([
      "version mismatch: packages/nostr-wasm/package.json has 0.9.1, Cargo.toml has 0.9.0",
      'bun.lock: workspaces["packages/nostr-wasm"] has version "0.9.0", expected "0.9.1"',
    ]);
  });

  test("rejects a member that does not inherit the workspace version", () => {
    const errors = checkVersion(
      PACKAGES,
      PARSED,
      CARGO_TOML,
      { "crates/nk-core/Cargo.toml": { package: { version: "0.9.0" } } },
      LOCK,
      FUZZ_LOCK,
      BUN_LOCK,
    );
    expect(errors).toStrictEqual([
      "crates/nk-core/Cargo.toml: must inherit version via version.workspace = true",
    ]);
  });

  test("rejects an internal dependency without an exact pin", () => {
    const parsed = structuredClone(PARSED);
    parsed.workspace.dependencies["nk-core"].version = "^0.9.0";
    const errors = checkVersion(PACKAGES, parsed, CARGO_TOML, MEMBERS, LOCK, FUZZ_LOCK, BUN_LOCK);
    expect(errors).toStrictEqual([
      'Cargo.toml: internal dependency "nk-core" must use version "=0.9.0", got "^0.9.0"',
    ]);
  });

  test("rejects a stray version string in Cargo.toml", () => {
    const errors = checkVersion(
      PACKAGES,
      PARSED,
      `${CARGO_TOML}\n# pinned at 0.9.0 for the release\n`,
      MEMBERS,
      LOCK,
      FUZZ_LOCK,
      BUN_LOCK,
    );
    expect(errors).toStrictEqual([
      'Cargo.toml: "0.9.0" appears 3 times, expected 2 ([workspace.package] plus internal path dependencies)',
    ]);
  });

  test("rejects a stale Cargo.lock member version", () => {
    const lock = structuredClone(LOCK);
    lock.package[0] = { name: "nk-core", version: "0.9.1" };
    const errors = checkVersion(PACKAGES, PARSED, CARGO_TOML, MEMBERS, lock, FUZZ_LOCK, BUN_LOCK);
    expect(errors).toStrictEqual([
      'Cargo.lock: workspace member "nk-core" has version "0.9.1", expected "0.9.0"',
    ]);
  });

  test("rejects a stale fuzz lock internal crate version", () => {
    const fuzzLock = structuredClone(FUZZ_LOCK);
    fuzzLock.package[0] = { name: "nk-core", version: "0.8.0" };
    const errors = checkVersion(PACKAGES, PARSED, CARGO_TOML, MEMBERS, LOCK, fuzzLock, BUN_LOCK);
    expect(errors).toStrictEqual([
      'fuzz/Cargo.lock: internal crate "nk-core" has version "0.8.0", expected "0.9.0"',
    ]);
  });

  test("accepts the private fuzz crate and sourced packages in the fuzz lock", () => {
    expect(
      checkVersion(PACKAGES, PARSED, CARGO_TOML, MEMBERS, LOCK, FUZZ_LOCK, BUN_LOCK),
    ).toStrictEqual([]);
  });
});

describe("check-version --tag", () => {
  test("accepts the tag of the workspace version", () => {
    expect(checkTag("v0.9.0", PARSED)).toStrictEqual([]);
  });

  test("rejects a tag that names another version", () => {
    expect(checkTag("v0.9.1", PARSED)).toStrictEqual([
      'tag "v0.9.1" does not match the workspace version "0.9.0"',
    ]);
    expect(checkTag("0.9.0", PARSED)).toHaveLength(1);
  });
});
