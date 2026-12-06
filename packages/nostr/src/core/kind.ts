/**
 * Stored like a regular event: everything outside the replaceable, ephemeral and addressable
 * ranges, including kinds 45–999 and 40000+. {@link classifyKind} is the single decision.
 */
export function isRegularKind(kind: number): boolean {
  return classifyKind(kind) === "regular";
}

/** Replaceable: latest per (pubkey, kind) wins. */
export function isReplaceableKind(kind: number): boolean {
  return kind === 0 || kind === 3 || (kind >= 10000 && kind < 20000);
}

/** Ephemeral: not expected to be stored. */
export function isEphemeralKind(kind: number): boolean {
  return kind >= 20000 && kind < 30000;
}

/** Addressable (parameterized replaceable): latest per (pubkey, kind, d-tag) wins. */
export function isAddressableKind(kind: number): boolean {
  return kind >= 30000 && kind < 40000;
}

/** NIP-01 kind classes: regular / replaceable / ephemeral / addressable. */
export type KindClassification = "regular" | "replaceable" | "ephemeral" | "addressable";

/**
 * Classify a kind number into its NIP-01 storage class, decided by the ranges alone: replaceable 0,
 * 3, 10000–19999; ephemeral 20000–29999; addressable 30000–39999; everything else (including kinds
 * 45–999 and 40000+, which NIP-01 leaves undefined rather than forbidden) is stored like a regular
 * event.
 */
export function classifyKind(kind: number): KindClassification {
  if (isReplaceableKind(kind)) {
    return "replaceable";
  }
  if (isEphemeralKind(kind)) {
    return "ephemeral";
  }
  if (isAddressableKind(kind)) {
    return "addressable";
  }
  return "regular";
}

/** Kind numbers used by this package. */
export const Kind = {
  Metadata: 0,
  TextNote: 1,
  Contacts: 3,
  EventDeletion: 5,
  Repost: 6,
  Reaction: 7,
  Seal: 13,
  PrivateDirectMessage: 14,
  GenericRepost: 16,
  GiftWrap: 1059,
  ZapRequest: 9734,
  Zap: 9735,
  MuteList: 10000,
  PinList: 10001,
  RelayList: 10002,
  BookmarkList: 10003,
  FavoriteRelays: 10012,
  UserEmojiList: 10030,
  DirectMessageRelaysList: 10050,
  BlossomServerList: 10063,
  GiftWrapEphemeral: 21059,
  ClientAuth: 22242,
  NostrConnect: 24133,
  BlobsAuth: 24242,
  HttpAuth: 27235,
  RelaySets: 30002,
  EmojiSet: 30030,
  StarterPack: 39089,
} as const;

/** Name of a kind constant on {@link Kind}. */
export type KindName = keyof typeof Kind;
/** Union of the numeric kind values on {@link Kind}. */
export type KnownKind = (typeof Kind)[KindName];
