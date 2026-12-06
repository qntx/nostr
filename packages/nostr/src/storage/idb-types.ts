// oxlint-disable typescript/no-restricted-types -- the *Like types mirror IndexedDB, whose request/transaction fields and event handlers are null-valued
export const EVENTS = "events";
export const TAG_REFS = "tag_refs";
export const ADDRESSES = "addresses";
export const TOMBSTONES = "tombstones";
export const OUTBOX_BOUNDS = "outbox_bounds";
export const FIRST_SEEN = "first_seen";
export const EXPIRATIONS = "expirations";
export const WRITE_STORES: string[] = [
  EVENTS,
  TAG_REFS,
  ADDRESSES,
  TOMBSTONES,
  FIRST_SEEN,
  EXPIRATIONS,
];

export type IDBCursorDirectionLike = "next" | "prev";

export type IDBKeyRangeLike = {
  lower: unknown;
  upper: unknown;
  lowerOpen: boolean;
  upperOpen: boolean;
};

export type IDBCursorLike = {
  value?: unknown;
  key: unknown;
  primaryKey: unknown;
  continue: () => void;
};

export type IDBIndexLike = {
  openCursor: (range?: IDBKeyRangeLike, direction?: IDBCursorDirectionLike) => IDBRequestLike;
  openKeyCursor: (range?: IDBKeyRangeLike, direction?: IDBCursorDirectionLike) => IDBRequestLike;
};

export type IDBRequestLike = {
  result: unknown;
  error: Error | null;
  onsuccess: ((ev: unknown) => void) | null;
  onerror: ((ev: unknown) => void) | null;
};

export type IDBObjectStoreLike = {
  put: (value: unknown) => unknown;
  get: (key: string) => IDBRequestLike;
  delete: (key: string) => unknown;
  clear: () => unknown;
  getAll: () => IDBRequestLike;
  createIndex: (name: string, keyPath: string | string[]) => IDBIndexLike;
  index: (name: string) => IDBIndexLike;
  openCursor: (range?: IDBKeyRangeLike, direction?: IDBCursorDirectionLike) => IDBRequestLike;
};

export type IDBTransactionLike = {
  objectStore: (name: string) => IDBObjectStoreLike;
  oncomplete: ((ev: unknown) => void) | null;
  onerror: ((ev: unknown) => void) | null;
  onabort: ((ev: unknown) => void) | null;
  error: Error | null;
  abort: () => void;
};

export type IDBDatabaseLike = {
  objectStoreNames: { contains: (name: string) => boolean };
  createObjectStore: (name: string, options?: { keyPath?: string }) => IDBObjectStoreLike;
  deleteObjectStore: (name: string) => void;
  transaction: (
    storeNames: string | string[],
    mode?: "readonly" | "readwrite",
  ) => IDBTransactionLike;
  onversionchange: ((ev: unknown) => void) | null;
  close: () => void;
};

export type IDBVersionChangeEventLike = {
  oldVersion: number;
  newVersion: number | null;
  target: { result: IDBDatabaseLike; transaction: IDBTransactionLike };
};

export type IDBFactoryLike = {
  open: (name: string, version?: number) => IDBOpenRequestLike;
};

export type IDBOpenRequestLike = IDBRequestLike & {
  onupgradeneeded: ((ev: IDBVersionChangeEventLike) => void) | null;
  onblocked: ((ev: unknown) => void) | null;
  result: IDBDatabaseLike;
};

export type TagRef = {
  readonly key: string;
  readonly name: string;
  readonly value: string;
  readonly id: string;
  readonly created_at: number;
};

export type AddressRow = {
  readonly address: string;
  readonly id: string;
  readonly created_at: number;
};

export type Tombstone =
  | {
      readonly key: `id:${string}`;
      readonly type: "id";
      readonly deleter: string;
      readonly seq: number;
    }
  | {
      readonly key: `pending:${string}:${string}`;
      readonly type: "pending";
      readonly id: string;
      readonly pubkey: string;
      readonly seq: number;
    }
  | {
      readonly key: `coord:${string}`;
      readonly type: "coord";
      readonly until: number;
      readonly deleter: string;
      readonly seq: number;
    };

export type OutboxBoundRow = {
  readonly key: string;
  readonly oldest: number;
  readonly newest: number;
};

export type FirstSeenRow = {
  readonly id: string;
  readonly at: number;
};

export type ExpirationRow = {
  readonly id: string;
  readonly at: number;
};
