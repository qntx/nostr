//! Protocol byte/character limits shared by the wire types.

/// Maximum length of a subscription id in characters (NIP-01: 1–64 chars).
pub const SUBSCRIPTION_ID_MAX_CHARS: usize = 64;

/// `Number.MAX_SAFE_INTEGER` — the inclusive upper bound for wire integers.
pub const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// Maximum length of a peer-supplied protocol message in Unicode scalar
/// values.
///
/// Relay OK/CLOSED/NOTICE reasons and remote-signer error strings are kept
/// as data, truncated to this length at the session boundary. NIP-01 reasons
/// are short human messages; 512 leaves room for the prefix plus detail
/// while bounding what a peer can make the client store.
pub const MAX_PEER_MESSAGE_CHARS: usize = 512;
