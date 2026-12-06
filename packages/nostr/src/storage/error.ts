import { NostrError } from "../core/error.ts";

/** Machine-readable classification of a {@link StorageError}. */
export type StorageErrorCode = "backend" | "unsupported-schema" | "filter-too-complex";

/** Event-store I/O or admission failure. Message must not include event content. */
export class StorageError extends NostrError {
  override name = "StorageError";
  readonly code: StorageErrorCode;

  constructor(message: string, options?: ErrorOptions & { code?: StorageErrorCode }) {
    super(message, options);
    this.code = options?.code ?? "backend";
  }
}

export function toStorageError(err: unknown): StorageError {
  if (err instanceof StorageError) {
    return err;
  }
  if (err instanceof Error) {
    return new StorageError(err.message, { cause: err });
  }
  return new StorageError(String(err));
}
