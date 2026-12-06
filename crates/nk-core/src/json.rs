//! Strict wire-JSON helpers shared by the event, filter and message
//! visitors, plus the public [`JsonError`] wrapper.
//!
//! The wire profile: integers are plain JSON integers in
//! `0..=2^53-1` (`1e3`, `1.0`, `-0` and negative spellings are rejected —
//! `serde_json` itself reports them as floats or negatives), object keys
//! are unique, unknown fields are ignored, and an unpaired UTF-16
//! surrogate — only expressible as a `\uXXXX` escape, since `&str`
//! cannot hold a literal one — invalidates the whole text
//! ([`JsonErrorKind::LoneSurrogate`]) before the parser runs.
//!
//! The rule applies to every JSON text document the crate parses, not only
//! events and frames: NIP-05, NIP-11 and Blossom documents plus NIP-46/NWC
//! RPC payloads are re-serialized into events or shared by both SDKs, and a
//! lone surrogate is malformed JSON text under RFC 8259 §8.2.

use alloc::borrow::Cow;
use alloc::boxed::Box;
use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use serde::de::{DeserializeOwned, Error as DeError, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};

use crate::event::{Tag, Tags};
use crate::limits::MAX_SAFE_INTEGER;

/// A `serde_json` parse/validation failure, wrapped so no `serde_json`
/// type — and no input text — leaks into the public API.
///
/// `serde_json` messages quote input values, so only the category and
/// position are kept; the message is dropped.
#[derive(Debug, Clone, Copy)]
pub struct JsonError {
    kind: JsonErrorKind,
    line: usize,
    column: usize,
}

impl JsonError {
    /// The failure category.
    #[must_use]
    pub const fn kind(&self) -> JsonErrorKind {
        self.kind
    }

    /// The 1-based line of the failure.
    #[must_use]
    pub const fn line(&self) -> usize {
        self.line
    }

    /// The 1-based column of the failure.
    #[must_use]
    pub const fn column(&self) -> usize {
        self.column
    }
}

/// The failure category of a [`JsonError`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JsonErrorKind {
    /// The input is not valid JSON.
    Syntax,
    /// The JSON is valid but does not fit the target type.
    Data,
    /// The input ended mid-value.
    Eof,
    /// A `\uXXXX` escape decodes to an unpaired UTF-16 surrogate.
    LoneSurrogate,
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self.kind {
            JsonErrorKind::Syntax => "syntax error",
            JsonErrorKind::Data => "data error",
            JsonErrorKind::Eof => "end of input",
            JsonErrorKind::LoneSurrogate => "lone surrogate escape",
        };
        if self.line == 0 {
            write!(f, "invalid JSON ({kind})")
        } else {
            write!(
                f,
                "invalid JSON ({kind}) at line {}, column {}",
                self.line, self.column
            )
        }
    }
}

impl core::error::Error for JsonError {}

impl From<serde_json::Error> for JsonError {
    fn from(error: serde_json::Error) -> Self {
        use serde_json::error::Category;
        let kind = match error.classify() {
            Category::Syntax => JsonErrorKind::Syntax,
            Category::Eof => JsonErrorKind::Eof,
            // `Io` cannot occur for in-memory input.
            Category::Data | Category::Io => JsonErrorKind::Data,
        };
        Self {
            kind,
            line: error.line(),
            column: error.column(),
        }
    }
}

/// Rejects the raw text when any `\uXXXX` escape decodes to an unpaired
/// UTF-16 surrogate. Literal lone surrogates cannot exist in `&str`, so
/// only escapes matter. Runs before serde so every text entry point fails
/// with [`JsonErrorKind::LoneSurrogate`] consistently — including ignored
/// members, which serde decodes through `IgnoredAny` without decoding
/// escapes.
pub(crate) fn check_surrogates(raw: &str) -> Result<()> {
    // Scans bytes, not `str` slices: an escape's length is counted in bytes
    // and may end past the text or inside a multi-byte character, where a
    // `str` index would panic. `\\` is ASCII, so it never occurs inside one.
    let bytes = raw.as_bytes();
    let mut index = 0;
    while let Some(offset) = bytes
        .get(index..)
        .and_then(|rest| rest.iter().position(|byte| *byte == b'\\'))
    {
        index += offset;
        let step = scan_escape(bytes, index).map_err(|()| surrogate_error(raw, index))?;
        index += step;
    }
    Ok(())
}

/// The length of the escape sequence at `index` (a `\\`), erroring when it
/// decodes to an unpaired surrogate.
fn scan_escape(bytes: &[u8], index: usize) -> core::result::Result<usize, ()> {
    if bytes.get(index + 1) != Some(&b'u') {
        // `\\`-escaped backslashes and every other escape skip two bytes —
        // `\\ud800` never decodes to a surrogate.
        return Ok(2);
    }
    let Some(unit) = hex4(bytes, index + 2) else {
        // Malformed escape — the parser reports it.
        return Ok(2);
    };
    if (0xD800..=0xDBFF).contains(&unit) {
        // A high surrogate must be immediately followed by a low-surrogate
        // escape, consumed with it.
        return if is_low_escape(bytes, index + 6) {
            Ok(12)
        } else {
            Err(())
        };
    }
    if (0xDC00..=0xDFFF).contains(&unit) {
        return Err(());
    }
    Ok(6)
}

fn hex4(bytes: &[u8], start: usize) -> Option<u16> {
    let mut unit: u16 = 0;
    for i in 0..4 {
        let byte = *bytes.get(start + i)?;
        let digit = u8::try_from((byte as char).to_digit(16)?).ok()?;
        unit = (unit << 4) | u16::from(digit);
    }
    Some(unit)
}

fn is_low_escape(bytes: &[u8], index: usize) -> bool {
    bytes.get(index) == Some(&b'\\')
        && bytes.get(index + 1) == Some(&b'u')
        && hex4(bytes, index + 2).is_some_and(|low| (0xDC00..=0xDFFF).contains(&low))
}

fn surrogate_error(raw: &str, index: usize) -> JsonError {
    let prefix = &raw[..index];
    let line = prefix.bytes().filter(|byte| *byte == b'\n').count() + 1;
    let column = prefix
        .rsplit('\n')
        .next()
        .map_or(index + 1, |tail| tail.len() + 1);
    JsonError {
        kind: JsonErrorKind::LoneSurrogate,
        line,
        column,
    }
}

/// The result type for `from_json` entry points.
pub(crate) type Result<T> = core::result::Result<T, JsonError>;

/// Parses JSON text after enforcing the crate-wide lone-surrogate rule.
///
/// This is the only non-test JSON text entry point in the crate. The error
/// is deliberately the shared [`JsonError`], so no serde message can quote
/// input text into a public error.
#[expect(
    clippy::disallowed_methods,
    reason = "this module is the single JSON text entry point"
)]
pub(crate) fn from_str<'a, T: Deserialize<'a>>(raw: &'a str) -> Result<T> {
    check_surrogates(raw)?;
    serde_json::from_str(raw).map_err(JsonError::from)
}

/// Creates a streaming deserializer after enforcing the lone-surrogate
/// rule. Used only where the caller needs `Deserializer::end` trailing-text
/// validation rather than a plain typed parse.
#[expect(
    clippy::disallowed_methods,
    reason = "this module is the single JSON text entry point"
)]
pub(crate) fn deserializer_from_str(
    raw: &str,
) -> Result<serde_json::Deserializer<serde_json::de::StrRead<'_>>> {
    check_surrogates(raw)?;
    Ok(serde_json::Deserializer::from_str(raw))
}

/// Parses a raw sub-element whose containing JSON text already passed the
/// surrogate scan. The precondition is necessary because the sub-element
/// text is not scanned a second time here.
#[expect(
    clippy::disallowed_methods,
    reason = "the complete frame text was already checked by the JSON entry point"
)]
pub(crate) fn from_checked_raw<T: DeserializeOwned>(
    raw: &serde_json::value::RawValue,
) -> Option<T> {
    serde_json::from_str(raw.get()).ok()
}

/// Ignored JSON value with the wire profile still enforced recursively:
/// every object key is unique at every depth. serde's own `IgnoredAny`
/// skips object members without inspecting them, so a duplicate key hidden
/// inside an unknown member would escape the strict parser.
#[derive(Debug)]
pub(crate) struct StrictIgnoredAny;

struct IgnoredScanner<'a> {
    raw: &'a str,
    pos: usize,
}

impl IgnoredScanner<'_> {
    fn skip_ws(&mut self) {
        while self
            .raw
            .as_bytes()
            .get(self.pos)
            .is_some_and(u8::is_ascii_whitespace)
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.raw.as_bytes().get(self.pos).copied()
    }

    /// Scans a string token and returns its raw start/end. The input has
    /// already been validated as JSON by `RawValue`; this scan only needs to
    /// find the closing quote exactly (`"` and `\` are ASCII, never UTF-8
    /// continuation bytes).
    fn string_token(&mut self) -> Option<(usize, usize)> {
        if self.peek() != Some(b'"') {
            return None;
        }
        let start = self.pos;
        self.pos += 1;
        while let Some(byte) = self.peek() {
            match byte {
                b'\\' => self.pos += 2,
                b'"' => {
                    self.pos += 1;
                    return Some((start, self.pos));
                }
                _ => self.pos += 1,
            }
        }
        None
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "the complete document was already validated and surrogate-checked; this decodes one captured key token"
    )]
    fn decoded_key(&self, start: usize, end: usize) -> Option<String> {
        serde_json::from_str::<String>(&self.raw[start..end]).ok()
    }

    fn object(&mut self) -> bool {
        self.pos += 1; // `{`
        let mut seen = BTreeSet::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return true;
        }
        loop {
            self.skip_ws();
            let Some((start, end)) = self.string_token() else {
                return false;
            };
            let Some(key) = self.decoded_key(start, end) else {
                return false;
            };
            if !seen.insert(key) {
                return false;
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return false;
            }
            self.pos += 1;
            if !self.value() {
                return false;
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return true;
                }
                _ => return false,
            }
        }
    }

    fn array(&mut self) -> bool {
        self.pos += 1; // `[`
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return true;
        }
        loop {
            if !self.value() {
                return false;
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return true;
                }
                _ => return false,
            }
        }
    }

    fn value(&mut self) -> bool {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => self.string_token().is_some(),
            Some(_) => {
                // RawValue has already validated the primitive. Skip it
                // lexically so out-of-range numbers such as `1e400` remain
                // ignorable exactly as they are for serde's `IgnoredAny`.
                while self.peek().is_some_and(|byte| {
                    !matches!(byte, b',' | b']' | b'}' | b' ' | b'\t' | b'\n' | b'\r')
                }) {
                    self.pos += 1;
                }
                true
            }
            None => false,
        }
    }
}

impl<'de> Deserialize<'de> for StrictIgnoredAny {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> core::result::Result<Self, D::Error> {
        let raw = <Box<serde_json::value::RawValue>>::deserialize(deserializer)?;
        let mut scanner = IgnoredScanner {
            raw: raw.get(),
            pos: 0,
        };
        if !scanner.value() {
            return Err(DeError::custom("duplicate key"));
        }
        Ok(Self)
    }
}

/// Records `key` in `seen`, failing on a duplicate object key — known and
/// unknown keys share the one set (objects have unique keys). The set is a
/// `BTreeSet` so duplicate detection stays linear-log in the key count.
pub(crate) fn unique_key<'de, E: DeError>(
    seen: &mut BTreeSet<Cow<'de, str>>,
    key: Cow<'de, str>,
) -> core::result::Result<(), E> {
    if !seen.insert(key) {
        return Err(E::custom("duplicate key"));
    }
    Ok(())
}

/// Finalizes a required field: `None` → `missing_field`.
pub(crate) fn required<T, E: DeError>(
    slot: Option<T>,
    field: &'static str,
) -> core::result::Result<T, E> {
    slot.ok_or_else(|| E::missing_field(field))
}

/// A wire integer in `0..=MAX`: only a plain non-negative JSON integer is
/// accepted (`visit_u64`); floats, exponents, negatives and other types are
/// deserialization errors.
#[derive(Debug)]
pub(crate) struct WireInt<const MAX: u64>(pub u64);

struct IntVisitor {
    max: u64,
}

impl Visitor<'_> for IntVisitor {
    type Value = u64;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a non-negative integer of at most {}", self.max)
    }

    fn visit_u64<E: DeError>(self, value: u64) -> core::result::Result<u64, E> {
        if value <= self.max {
            Ok(value)
        } else {
            Err(E::custom("integer out of range"))
        }
    }
}

impl<'de, const MAX: u64> Deserialize<'de> for WireInt<MAX> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> core::result::Result<Self, D::Error> {
        deserializer
            .deserialize_any(IntVisitor { max: MAX })
            .map(Self)
    }
}

/// Deserializes a `0..=MAX_SAFE_INTEGER` wire integer for `Deserialize`
/// field attributes.
pub(crate) fn de_safe_int<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> core::result::Result<u64, D::Error> {
    deserializer.deserialize_any(IntVisitor {
        max: MAX_SAFE_INTEGER,
    })
}

/// A strict-lowercase wire hex string decoded into `N` bytes (events'
/// `id`/`pubkey`/`sig`); `STRICT == false` accepts any case (filter
/// `ids`/`authors`).
#[derive(Debug)]
pub(crate) struct WireHex<const N: usize, const STRICT: bool>(pub [u8; N]);

struct HexVisitor<const N: usize, const STRICT: bool>;

impl<const N: usize, const STRICT: bool> Visitor<'_> for HexVisitor<N, STRICT> {
    type Value = [u8; N];

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a {}-character hex string", N * 2)
    }

    fn visit_str<E: DeError>(self, v: &str) -> core::result::Result<Self::Value, E> {
        let decoded = if STRICT {
            crate::hex::decode_wire::<N>(v)
        } else {
            crate::hex::decode_caller::<N>(v)
        };
        decoded.map_err(|_| E::custom("invalid hex"))
    }
}

impl<'de, const N: usize, const STRICT: bool> Deserialize<'de> for WireHex<N, STRICT> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> core::result::Result<Self, D::Error> {
        deserializer
            .deserialize_any(HexVisitor::<N, STRICT>)
            .map(Self)
    }
}

/// A list of `N`-byte hex strings (`ids`, `authors`).
#[derive(Debug)]
pub(crate) struct WireHexList<const N: usize, const STRICT: bool>(pub Vec<[u8; N]>);

impl<'de, const N: usize, const STRICT: bool> Deserialize<'de> for WireHexList<N, STRICT> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> core::result::Result<Self, D::Error> {
        Vec::<WireHex<N, STRICT>>::deserialize(deserializer)
            .map(|items| Self(items.into_iter().map(|item| item.0).collect()))
    }
}

/// A `kinds` list (`0..=65535` elements).
#[derive(Debug)]
pub(crate) struct WireU16List(pub Vec<u16>);

impl<'de> Deserialize<'de> for WireU16List {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> core::result::Result<Self, D::Error> {
        Vec::<WireInt<{ u16::MAX as u64 }>>::deserialize(deserializer).and_then(|items| {
            items
                .into_iter()
                .map(|item| {
                    u16::try_from(item.0).map_err(|_| D::Error::custom("kind out of range"))
                })
                .collect::<core::result::Result<Vec<u16>, D::Error>>()
                .map(Self)
        })
    }
}

/// A `tags` field: a sequence of non-empty string sequences.
#[derive(Debug)]
pub(crate) struct WireTags(pub Tags);

impl<'de> Deserialize<'de> for WireTags {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> core::result::Result<Self, D::Error> {
        Vec::<Tag>::deserialize(deserializer).map(|tags| Self(tags.into_iter().collect()))
    }
}

/// Reads the next map key and rejects it as a duplicate before the value
/// is read (unique keys only; the error fires on the key, not the value).
pub(crate) fn next_key<'de, M: MapAccess<'de>>(
    map: &mut M,
    seen: &mut BTreeSet<Cow<'de, str>>,
) -> core::result::Result<Option<Cow<'de, str>>, M::Error> {
    match map.next_key::<Cow<'de, str>>()? {
        Some(key) => {
            unique_key::<M::Error>(seen, Cow::clone(&key))?;
            Ok(Some(key))
        }
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::JsonErrorKind;

    use alloc::string::ToString;

    use super::*;

    #[test]
    fn strict_ignored_rejects_nested_duplicate_keys() {
        assert!(serde_json::from_str::<StrictIgnoredAny>("{\"a\":1,\"a\":2}").is_err());
        assert!(serde_json::from_str::<StrictIgnoredAny>("[{\"a\":1,\"a\":2}]").is_err());
        assert!(serde_json::from_str::<StrictIgnoredAny>("{\"a\":1}").is_ok());
        assert!(serde_json::from_str::<StrictIgnoredAny>("[1e400]").is_ok());
    }

    #[test]
    fn wire_int_accepts_only_plain_integers() {
        assert_eq!(serde_json::from_str::<WireInt<5>>("5").unwrap().0, 5);
        for bad in ["6", "-1", "-0", "1.0", "1e3", "\"5\"", "null", "true", "[]"] {
            assert!(serde_json::from_str::<WireInt<5>>(bad).is_err(), "{bad}");
        }
        assert_eq!(
            serde_json::from_str::<WireInt<{ MAX_SAFE_INTEGER }>>("9007199254740991")
                .unwrap()
                .0,
            MAX_SAFE_INTEGER
        );
        assert!(serde_json::from_str::<WireInt<{ MAX_SAFE_INTEGER }>>("9007199254740992").is_err());
    }

    #[test]
    fn wire_hex_respects_case_mode() {
        assert_eq!(
            serde_json::from_str::<WireHex<2, true>>("\"00ff\"")
                .unwrap()
                .0,
            [0x00, 0xff]
        );
        assert!(serde_json::from_str::<WireHex<2, true>>("\"00FF\"").is_err());
        assert_eq!(
            serde_json::from_str::<WireHex<2, false>>("\"00FF\"")
                .unwrap()
                .0,
            [0x00, 0xff]
        );
        assert!(serde_json::from_str::<WireHex<2, true>>("5").is_err());
    }

    #[test]
    fn json_error_reports_kind_and_position_only() {
        let error = serde_json::from_str::<u64>("\"x\"")
            .map_err(JsonError::from)
            .unwrap_err();
        assert_eq!(error.kind(), JsonErrorKind::Data);
        assert!(error.to_string().starts_with("invalid JSON (data error)"));
        assert!(!error.to_string().contains('x'));
        assert!(core::error::Error::source(&error).is_none());
    }
}
