//! Relay → client messages.

use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use serde::de::DeserializeSeed;
use serde::de::{Error as DeError, SeqAccess, Visitor};
use serde::ser::SerializeSeq;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::{
    CountResult, Error, Result, SubscriptionId, drain, event_item, parse_neg_hex, read_type,
    string_item, sub_id,
};
use crate::event::{Event, EventId, canonical};

/// Relay → client messages.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayMessage<'a> {
    /// `["EVENT", <id>, <event>]` — an event matching a subscription.
    Event {
        /// Subscription id.
        subscription_id: Cow<'a, SubscriptionId>,
        /// The signed event.
        event: Cow<'a, Event>,
    },
    /// `["OK", <event id>, <accepted>, <message>, <params>?]`.
    Ok {
        /// The acknowledged event id (64 lowercase hex on the wire).
        event_id: EventId,
        /// Whether the relay stored the event.
        accepted: bool,
        /// The machine-readable prefix + human-readable detail.
        message: Cow<'a, str>,
        /// The NIP-01 `<params>` string, when the relay sent one; its meaning
        /// depends on the message prefix (`rate-limited:` → retry-after ms).
        params: Option<Cow<'a, str>>,
    },
    /// `["EOSE", <id>, <hints>?]` — end of stored events.
    Eose {
        /// Subscription id.
        subscription_id: Cow<'a, SubscriptionId>,
        /// NIP-67 EOSE completeness hints, when the relay sent an all-string array.
        hints: Option<Vec<String>>,
    },
    /// `["CLOSED", <id>, <message>, <params>?]` — subscription closed by the relay.
    Closed {
        /// Subscription id.
        subscription_id: Cow<'a, SubscriptionId>,
        /// The machine-readable prefix + human-readable detail.
        message: Cow<'a, str>,
        /// The NIP-01 `<params>` string, when the relay sent one; its meaning
        /// depends on the message prefix (`rate-limited:` → retry-after ms).
        params: Option<Cow<'a, str>>,
    },
    /// `["NOTICE", <message>]` — a free-form notice.
    Notice(Cow<'a, str>),
    /// `["AUTH", <challenge>]` — a NIP-42 auth challenge.
    Auth {
        /// The challenge string.
        challenge: Cow<'a, str>,
    },
    /// `["COUNT", <id>, <result>]` — a NIP-45 count reply.
    Count {
        /// Subscription id.
        subscription_id: Cow<'a, SubscriptionId>,
        /// The count payload.
        result: CountResult,
    },
    /// `["NEG-MSG", <id>, <hex>]` — a NIP-77 sync answer.
    NegMsg {
        /// Subscription id.
        subscription_id: Cow<'a, SubscriptionId>,
        /// The negentropy message (non-empty, even-length hex).
        message: Cow<'a, str>,
    },
    /// `["NEG-ERR", <id>, <message>]` — a NIP-77 sync failure.
    NegErr {
        /// Subscription id.
        subscription_id: Cow<'a, SubscriptionId>,
        /// The error detail.
        message: Cow<'a, str>,
    },
}

const TYPES: &[&str] = &[
    "EVENT", "OK", "EOSE", "CLOSED", "NOTICE", "AUTH", "COUNT", "NEG-MSG", "NEG-ERR",
];

const fn bool_str(value: bool) -> &'static str {
    if value { "true" } else { "false" }
}

/// `,["a","b"]` — the optional NIP-67 hints array of an EOSE frame.
fn push_hints(hints: &[String], out: &mut String) {
    out.push_str(",[");
    for (i, hint) in hints.iter().enumerate() {
        out.push_str(if i == 0 { "" } else { "," });
        canonical::push_json_string(hint, out);
    }
    out.push(']');
}

impl RelayMessage<'_> {
    /// The canonical NIP-01 JSON wire form.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        match self {
            Self::Event {
                subscription_id,
                event,
            } => {
                out.push_str("[\"EVENT\",");
                canonical::push_json_string(subscription_id.as_str(), &mut out);
                out.push(',');
                canonical::write_signed(event, &mut out);
                out.push(']');
            }
            Self::Ok {
                event_id,
                accepted,
                message,
                params,
            } => {
                out.push_str("[\"OK\",\"");
                canonical::push_hex(event_id.as_bytes(), &mut out);
                out.push_str("\",");
                out.push_str(bool_str(*accepted));
                out.push(',');
                canonical::push_json_string(message, &mut out);
                if let Some(params) = params {
                    out.push(',');
                    canonical::push_json_string(params, &mut out);
                }
                out.push(']');
            }
            Self::Eose {
                subscription_id,
                hints,
            } => {
                out.push_str("[\"EOSE\",");
                canonical::push_json_string(subscription_id.as_str(), &mut out);
                if let Some(hints) = hints {
                    push_hints(hints, &mut out);
                }
                out.push(']');
            }
            Self::Closed {
                subscription_id,
                message,
                params,
            } => {
                out.push_str("[\"CLOSED\",");
                canonical::push_json_string(subscription_id.as_str(), &mut out);
                out.push(',');
                canonical::push_json_string(message, &mut out);
                if let Some(params) = params {
                    out.push(',');
                    canonical::push_json_string(params, &mut out);
                }
                out.push(']');
            }
            Self::Notice(message) => {
                out.push_str("[\"NOTICE\",");
                canonical::push_json_string(message, &mut out);
                out.push(']');
            }
            Self::Auth { challenge } => {
                out.push_str("[\"AUTH\",");
                canonical::push_json_string(challenge, &mut out);
                out.push(']');
            }
            Self::Count {
                subscription_id,
                result,
            } => {
                out.push_str("[\"COUNT\",");
                canonical::push_json_string(subscription_id.as_str(), &mut out);
                out.push_str(",{\"count\":");
                canonical::push_u64(result.count, &mut out);
                if let Some(approximate) = result.approximate {
                    out.push_str(",\"approximate\":");
                    out.push_str(bool_str(approximate));
                }
                if let Some(hll) = &result.hll {
                    out.push_str(",\"hll\":\"");
                    canonical::push_hex(&hll.0, &mut out);
                    out.push('"');
                }
                out.push_str("}]");
            }
            Self::NegMsg {
                subscription_id,
                message,
            } => {
                out.push_str("[\"NEG-MSG\",");
                canonical::push_json_string(subscription_id.as_str(), &mut out);
                out.push(',');
                canonical::push_json_string(message, &mut out);
                out.push(']');
            }
            Self::NegErr {
                subscription_id,
                message,
            } => {
                out.push_str("[\"NEG-ERR\",");
                canonical::push_json_string(subscription_id.as_str(), &mut out);
                out.push(',');
                canonical::push_json_string(message, &mut out);
                out.push(']');
            }
        }
        out
    }

    /// Parses a relay → client JSON message.
    ///
    /// Every type requires its minimum arity and its required elements'
    /// types; spec-defined optional elements (NIP-01 `<params>` on OK/CLOSED,
    /// NIP-67 hints on EOSE, the NIP-77 NEG-ERR 4th element which is tolerated
    /// but not surfaced) are kept when well-typed and treated as absent when
    /// mistyped — the same policy COUNT applies to a bad `approximate`/`hll`.
    /// Any further trailing elements are ignored.
    ///
    /// # Errors
    ///
    /// The same errors as [`crate::message::ClientMessage::from_json`].
    /// `OK` requires a 64-char lowercase hex event id; `COUNT` ignores
    /// non-bool `approximate` and non-512-hex `hll` instead of failing.
    pub fn from_json(raw: &str) -> Result<RelayMessage<'static>> {
        crate::json::from_strict_str_seed(raw, FrameSeed { raw })
            .map_err(|source| Error::InvalidJson { source })
    }

    /// Converts every borrowed field to owned, giving a `'static` message.
    #[must_use]
    pub fn into_owned(self) -> RelayMessage<'static> {
        match self {
            Self::Event {
                subscription_id,
                event,
            } => RelayMessage::Event {
                subscription_id: Cow::Owned(subscription_id.into_owned()),
                event: Cow::Owned(event.into_owned()),
            },
            Self::Ok {
                event_id,
                accepted,
                message,
                params,
            } => RelayMessage::Ok {
                event_id,
                accepted,
                message: Cow::Owned(message.into_owned()),
                params: params.map(|p| Cow::Owned(p.into_owned())),
            },
            Self::Eose {
                subscription_id,
                hints,
            } => RelayMessage::Eose {
                subscription_id: Cow::Owned(subscription_id.into_owned()),
                hints,
            },
            Self::Closed {
                subscription_id,
                message,
                params,
            } => RelayMessage::Closed {
                subscription_id: Cow::Owned(subscription_id.into_owned()),
                message: Cow::Owned(message.into_owned()),
                params: params.map(|p| Cow::Owned(p.into_owned())),
            },
            Self::Notice(message) => RelayMessage::Notice(Cow::Owned(message.into_owned())),
            Self::Auth { challenge } => RelayMessage::Auth {
                challenge: Cow::Owned(challenge.into_owned()),
            },
            Self::Count {
                subscription_id,
                result,
            } => RelayMessage::Count {
                subscription_id: Cow::Owned(subscription_id.into_owned()),
                result,
            },
            Self::NegMsg {
                subscription_id,
                message,
            } => RelayMessage::NegMsg {
                subscription_id: Cow::Owned(subscription_id.into_owned()),
                message: Cow::Owned(message.into_owned()),
            },
            Self::NegErr {
                subscription_id,
                message,
            } => RelayMessage::NegErr {
                subscription_id: Cow::Owned(subscription_id.into_owned()),
                message: Cow::Owned(message.into_owned()),
            },
        }
    }
}

impl Serialize for RelayMessage<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Event {
                subscription_id,
                event,
            } => {
                let mut seq = serializer.serialize_seq(Some(3))?;
                seq.serialize_element("EVENT")?;
                seq.serialize_element(&**subscription_id)?;
                seq.serialize_element(&**event)?;
                seq.end()
            }
            Self::Ok {
                event_id,
                accepted,
                message,
                params,
            } => {
                let mut seq =
                    serializer.serialize_seq(Some(if params.is_some() { 5 } else { 4 }))?;
                seq.serialize_element("OK")?;
                seq.serialize_element(event_id)?;
                seq.serialize_element(accepted)?;
                seq.serialize_element(&**message)?;
                if let Some(params) = params {
                    seq.serialize_element(&**params)?;
                }
                seq.end()
            }
            Self::Eose {
                subscription_id,
                hints,
            } => {
                let mut seq =
                    serializer.serialize_seq(Some(if hints.is_some() { 3 } else { 2 }))?;
                seq.serialize_element("EOSE")?;
                seq.serialize_element(&**subscription_id)?;
                if let Some(hints) = hints {
                    seq.serialize_element(hints)?;
                }
                seq.end()
            }
            Self::Closed {
                subscription_id,
                message,
                params,
            } => {
                let mut seq =
                    serializer.serialize_seq(Some(if params.is_some() { 4 } else { 3 }))?;
                seq.serialize_element("CLOSED")?;
                seq.serialize_element(&**subscription_id)?;
                seq.serialize_element(&**message)?;
                if let Some(params) = params {
                    seq.serialize_element(&**params)?;
                }
                seq.end()
            }
            Self::Notice(message) => {
                let mut seq = serializer.serialize_seq(Some(2))?;
                seq.serialize_element("NOTICE")?;
                seq.serialize_element(&**message)?;
                seq.end()
            }
            Self::Auth { challenge } => {
                let mut seq = serializer.serialize_seq(Some(2))?;
                seq.serialize_element("AUTH")?;
                seq.serialize_element(&**challenge)?;
                seq.end()
            }
            Self::Count {
                subscription_id,
                result,
            } => {
                let mut seq = serializer.serialize_seq(Some(3))?;
                seq.serialize_element("COUNT")?;
                seq.serialize_element(&**subscription_id)?;
                seq.serialize_element(result)?;
                seq.end()
            }
            Self::NegMsg {
                subscription_id,
                message,
            } => {
                let mut seq = serializer.serialize_seq(Some(3))?;
                seq.serialize_element("NEG-MSG")?;
                seq.serialize_element(&**subscription_id)?;
                seq.serialize_element(&**message)?;
                seq.end()
            }
            Self::NegErr {
                subscription_id,
                message,
            } => {
                let mut seq = serializer.serialize_seq(Some(3))?;
                seq.serialize_element("NEG-ERR")?;
                seq.serialize_element(&**subscription_id)?;
                seq.serialize_element(&**message)?;
                seq.end()
            }
        }
    }
}

/// Consumes one lenient element lexically — any depth, any number spelling,
/// exactly like serde's `IgnoredAny` — and, when the element exists, reads
/// its value from the element's raw text. This reproduces the pre-1.0.157
/// raw-capture lenience a typed read cannot: `serde_json` materializes numbers
/// before dispatching to any visitor, so `1e400` in the element itself is a
/// hard error there, while the wire contract (and the shared vectors) pin it
/// as tolerated-and-absent. `index` is the element's position in the frame.
fn lenient<'de, A, T>(seq: &mut A, raw: &str, index: usize) -> Result<Option<T>, A::Error>
where
    A: SeqAccess<'de>,
    T: for<'x> Deserialize<'x>,
{
    if seq.next_element::<serde::de::IgnoredAny>()?.is_none() {
        return Ok(None);
    }
    Ok(crate::json::top_level_element(raw, index)
        .and_then(|slice| crate::json::from_checked_slice::<T>(slice).ok()))
}

/// The seed driving a relay-frame parse: carries the raw frame text so the
/// lenient positions can re-read their elements lexically.
pub(crate) struct FrameSeed<'a> {
    /// The exact frame text being parsed.
    raw: &'a str,
}

impl<'de> DeserializeSeed<'de> for FrameSeed<'_> {
    type Value = RelayMessage<'static>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct MessageVisitor<'a> {
            raw: &'a str,
        }

        impl<'de> Visitor<'de> for MessageVisitor<'_> {
            type Value = RelayMessage<'static>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a relay message array")
            }

            #[allow(
                clippy::excessive_nesting,
                reason = "a message is a labelled seq of variants"
            )]
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let raw = self.raw;
                let ty = read_type(&mut seq, TYPES)?;
                match ty {
                    "EVENT" => {
                        let subscription_id = sub_id(&mut seq, ty)?;
                        let event = event_item(&mut seq, ty)?;
                        drain(&mut seq)?;
                        Ok(RelayMessage::Event {
                            subscription_id: Cow::Owned(subscription_id),
                            event: Cow::Owned(event),
                        })
                    }
                    "OK" => {
                        let event_id = seq
                            .next_element::<EventId>()?
                            .ok_or_else(|| DeError::custom(Error::InvalidMessage { ty }))?;
                        let accepted = seq
                            .next_element::<bool>()?
                            .ok_or_else(|| DeError::custom(Error::InvalidMessage { ty }))?;
                        let message = string_item(&mut seq, ty)?;
                        let params = lenient::<A, String>(&mut seq, raw, 4)?;
                        drain(&mut seq)?;
                        Ok(RelayMessage::Ok {
                            event_id,
                            accepted,
                            message: Cow::Owned(message),
                            params: params.map(Cow::Owned),
                        })
                    }
                    "EOSE" => {
                        let id = sub_id(&mut seq, ty)?;
                        let hints = lenient::<A, Vec<String>>(&mut seq, raw, 2)?;
                        drain(&mut seq)?;
                        Ok(RelayMessage::Eose {
                            subscription_id: Cow::Owned(id),
                            hints,
                        })
                    }
                    "CLOSED" => {
                        let subscription_id = sub_id(&mut seq, ty)?;
                        let message = string_item(&mut seq, ty)?;
                        let params = lenient::<A, String>(&mut seq, raw, 3)?;
                        drain(&mut seq)?;
                        Ok(RelayMessage::Closed {
                            subscription_id: Cow::Owned(subscription_id),
                            message: Cow::Owned(message),
                            params: params.map(Cow::Owned),
                        })
                    }
                    "NOTICE" => {
                        let message = string_item(&mut seq, ty)?;
                        drain(&mut seq)?;
                        Ok(RelayMessage::Notice(Cow::Owned(message)))
                    }
                    "AUTH" => {
                        let challenge = string_item(&mut seq, ty)?;
                        drain(&mut seq)?;
                        Ok(RelayMessage::Auth {
                            challenge: Cow::Owned(challenge),
                        })
                    }
                    "COUNT" => {
                        let subscription_id = sub_id(&mut seq, ty)?;
                        let result = seq
                            .next_element::<CountResult>()?
                            .ok_or_else(|| DeError::custom(Error::InvalidMessage { ty }))?;
                        drain(&mut seq)?;
                        Ok(RelayMessage::Count {
                            subscription_id: Cow::Owned(subscription_id),
                            result,
                        })
                    }
                    "NEG-MSG" => {
                        let subscription_id = sub_id(&mut seq, ty)?;
                        let message =
                            parse_neg_hex(&string_item(&mut seq, ty)?).map_err(DeError::custom)?;
                        drain(&mut seq)?;
                        Ok(RelayMessage::NegMsg {
                            subscription_id: Cow::Owned(subscription_id),
                            message: Cow::Owned(message),
                        })
                    }
                    "NEG-ERR" => {
                        // NIP-77 allows an optional 4th element; tolerated, not surfaced.
                        let subscription_id = sub_id(&mut seq, ty)?;
                        let message = string_item(&mut seq, ty)?;
                        drain(&mut seq)?;
                        Ok(RelayMessage::NegErr {
                            subscription_id: Cow::Owned(subscription_id),
                            message: Cow::Owned(message),
                        })
                    }
                    _ => Err(DeError::custom(Error::InvalidMessage { ty })),
                }
            }
        }

        deserializer.deserialize_seq(MessageVisitor { raw: self.raw })
    }
}
