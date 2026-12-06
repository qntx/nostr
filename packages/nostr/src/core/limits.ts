/** NIP-01 event id length in bytes. */
export const EVENT_ID_BYTES = 32;

/** BIP-340 signature length in bytes. */
export const SIGNATURE_BYTES = 64;

/** BIP-340 public key length in bytes (x-only). */
export const PUBLIC_KEY_BYTES = 32;

/** BIP-340 secret key length in bytes. */
export const SECRET_KEY_BYTES = 32;

/** NIP-01 subscription id max character length. */
export const SUBSCRIPTION_ID_MAX_CHARS = 64;

/**
 * Maximum length of a peer-supplied protocol message in Unicode scalar values. Relay
 * OK/CLOSED/NOTICE reasons and remote-signer error strings are kept as data, truncated to this many
 * scalar values at the session boundary. NIP-01 reasons are short human messages; 512 leaves room
 * for prefix + detail while bounding what a peer can make the client store.
 */
export const MAX_PEER_MESSAGE_CHARS = 512;
