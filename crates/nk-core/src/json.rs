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
//!
//! Two entry points split the profile. [`from_strict_str`] — events,
//! filters and the message frames carrying them — re-scans the accepted
//! text iteratively so every object at every depth has unique keys, even
//! inside ignored members. [`from_str`] — tags, NIP-46/NWC derive types and
//! the document codecs — skips that scan: those types either carry no
//! security-relevant key lookup or read their documents through
//! [`Shallow`], a depth-bounded tree that cannot cascade into unbounded
//! recursion the way `serde_json::Value` did (RUSTSEC-2026-0650).

use alloc::borrow::Cow;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use serde::de::{DeserializeSeed, Error as DeError, MapAccess, Visitor};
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
    check_surrogates_from(raw, 0)
}

fn check_surrogates_from(raw: &str, from: usize) -> Result<()> {
    // Scans bytes, not `str` slices: an escape's length is counted in bytes
    // and may end past the text or inside a multi-byte character, where a
    // `str` index would panic. `\\` is ASCII, so it never occurs inside one.
    let bytes = raw.as_bytes();
    let mut index = from;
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

/// The 1-based line and column of byte `index`, counted in bytes like
/// `serde_json`'s own positions. Byte-wise on purpose: the scan offsets
/// this feeds it are always ASCII token positions, but the helper itself
/// never slices the text.
#[allow(
    clippy::naive_bytecount,
    reason = "positions are cold error paths; bytecount is not a dependency"
)]
fn position(raw: &str, index: usize) -> (usize, usize) {
    let prefix = raw.as_bytes().get(..index).unwrap_or(raw.as_bytes());
    let line = prefix.iter().filter(|byte| **byte == b'\n').count() + 1;
    let column = prefix
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map_or(index + 1, |newline| index - newline);
    (line, column)
}

fn surrogate_error(raw: &str, index: usize) -> JsonError {
    let (line, column) = position(raw, index);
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

/// Parses JSON text under the strict wire profile: one iterative lexical
/// scan enforcing the lone-surrogate rule and proving every object at every
/// depth has unique keys (compared after unescaping), then a typed
/// `serde_json` parse. Unknown members are skipped by `serde`'s own
/// `IgnoredAny`, which is iterative and unbounded in depth — so the scan,
/// not the parser, carries the unique-key rule for ignored positions.
#[expect(
    clippy::disallowed_methods,
    reason = "this module is the single JSON text entry point"
)]
pub(crate) fn from_strict_str<'a, T: Deserialize<'a>>(raw: &'a str) -> Result<T> {
    let duplicate = scan_strict(raw)?;
    let value = serde_json::from_str(raw).map_err(JsonError::from)?;
    if let Some(error) = duplicate {
        return Err(error);
    }
    Ok(value)
}

/// The [`from_strict_str`] profile for a caller-owned [`DeserializeSeed`]:
/// the seed carries context no `Deserialize` type can (the relay-message
/// visitor needs the raw text for its lexical lenient positions). The parse
/// validates trailing text through `Deserializer::end`, exactly like
/// `serde_json::from_str`.
#[expect(
    clippy::disallowed_methods,
    reason = "this module is the single JSON text entry point"
)]
pub(crate) fn from_strict_str_seed<'a, S: DeserializeSeed<'a>>(
    raw: &'a str,
    seed: S,
) -> Result<S::Value> {
    let duplicate = scan_strict(raw)?;
    let mut deserializer = serde_json::Deserializer::from_str(raw);
    let value = seed
        .deserialize(&mut deserializer)
        .map_err(JsonError::from)?;
    deserializer.end().map_err(JsonError::from)?;
    if let Some(error) = duplicate {
        return Err(error);
    }
    Ok(value)
}

/// Re-parses one sub-slice of a frame that already passed the surrogate
/// scan and the strict parse: the lenient `<params>`/hints positions of a
/// relay frame. The slice is a complete JSON element of an already-valid
/// document, so the lone-surrogate rule is inherited, not re-checked; a
/// mistyped element simply fails the typed parse and reads as absent.
#[expect(
    clippy::disallowed_methods,
    reason = "sub-slice of a frame that already passed the surrogate scan"
)]
pub(crate) fn from_checked_slice<'a, T: Deserialize<'a>>(slice: &'a str) -> Result<T> {
    serde_json::from_str(slice).map_err(JsonError::from)
}

/// The exact whitespace-trimmed slice of element `index` of the top-level
/// JSON array `raw`, or `None` when the array has fewer elements. Iterative
/// and string-aware — a depth counter only, no stack — and total on any
/// input: every index goes through `get`, never a panicking slice.
///
/// Reproduces what a raw capture gave the lenient message positions: the
/// element text regardless of whether the element is representable (an
/// out-of-range float such as `1e400`) or how deep it nests.
#[allow(
    clippy::excessive_nesting,
    reason = "a lexical scanner is a flat loop over token types"
)]
pub(crate) fn top_level_element(raw: &str, index: usize) -> Option<&str> {
    let bytes = raw.as_bytes();
    let mut pos = 0;
    while bytes
        .get(pos)
        .is_some_and(|byte| matches!(byte, b' ' | b'\t' | b'\n' | b'\r'))
    {
        pos += 1;
    }
    if bytes.get(pos) != Some(&b'[') {
        return None;
    }
    pos += 1;
    let mut element = 0;
    let mut start = pos;
    // Depth of the outer array is 1; only its direct commas delimit.
    let mut depth = 1_usize;
    loop {
        let byte = *bytes.get(pos)?;
        match byte {
            b'"' => {
                pos += 1;
                while let Some(&inner) = bytes.get(pos) {
                    match inner {
                        b'\\' => pos += 2,
                        b'"' => {
                            pos += 1;
                            break;
                        }
                        _ => pos += 1,
                    }
                }
            }
            b'[' | b'{' => {
                depth += 1;
                pos += 1;
            }
            b']' | b'}' => {
                depth = depth.checked_sub(1)?;
                pos += 1;
                if depth == 0 {
                    return if element == index {
                        // `pos - 1` is the closing bracket; both endpoints
                        // follow ASCII structure, but `get` keeps even a
                        // malformed input panic-free.
                        raw.get(start..pos - 1).map(str::trim)
                    } else {
                        None
                    };
                }
            }
            b',' if depth == 1 => {
                if element == index {
                    return raw.get(start..pos).map(str::trim);
                }
                element += 1;
                pos += 1;
                start = pos;
            }
            _ => pos += 1,
        }
    }
}

/// One open container of the unique-key scan.
enum Frame {
    /// Consecutive array levels share one frame — `[`xN costs O(1) memory.
    Arrays(usize),
    /// An object; its keys are `keys[keys_from..]` of the shared vector.
    Object { keys_from: usize, expect_key: bool },
}

/// Finds the next string-significant byte (`"` or `\`) without a
/// per-byte match. Eight bytes are compared at once with the usual
/// zero-byte bit trick; positions still count exact input bytes and the
/// conversion is endianness-independent because the array is loaded in
/// little-endian order explicitly.
fn find_quote_or_backslash(bytes: &[u8], from: usize) -> Option<usize> {
    const ONES: u64 = 0x0101_0101_0101_0101;
    const HIGHS: u64 = 0x8080_8080_8080_8080;
    let quote = ONES * u64::from(b'"');
    let backslash = ONES * u64::from(b'\\');
    let mut pos = from;
    while pos.checked_add(8)? <= bytes.len() {
        let chunk: [u8; 8] = bytes.get(pos..pos + 8)?.try_into().ok()?;
        let word = u64::from_le_bytes(chunk);
        let quotes = word ^ quote;
        let backslashes = word ^ backslash;
        let mask = (quotes.wrapping_sub(ONES) & !quotes & HIGHS)
            | (backslashes.wrapping_sub(ONES) & !backslashes & HIGHS);
        if mask != 0 {
            return Some(pos + usize::try_from(mask.trailing_zeros()).ok()? / 8);
        }
        pos += 8;
    }
    bytes
        .get(pos..)?
        .iter()
        .position(|byte| matches!(byte, b'"' | b'\\'))
        .map(|offset| pos + offset)
}

/// Iteratively scans `raw` once for the strict-text rules serde does not
/// enforce inside ignored members: unpaired surrogate escapes and duplicate
/// object keys. A surrogate error returns immediately. The first duplicate
/// is reported as `Some` after the rest of the text has been surrogate
/// scanned, because [`JsonErrorKind::LoneSurrogate`] precedes both serde
/// parse errors and duplicate-key errors. Runs before serde, so it is total
/// on any input: every index goes through `get`, never a panicking slice.
#[allow(
    clippy::excessive_nesting,
    reason = "a lexical scanner is a flat loop over token types"
)]
fn scan_strict(raw: &str) -> Result<Option<JsonError>> {
    let bytes = raw.as_bytes();
    let mut pos = 0;
    let mut stack: Vec<Frame> = Vec::new();
    let mut keys: Vec<(Cow<'_, str>, usize)> = Vec::new();
    while let Some(&byte) = bytes.get(pos) {
        match byte {
            b'{' => {
                stack.push(Frame::Object {
                    keys_from: keys.len(),
                    expect_key: true,
                });
                pos += 1;
            }
            b'[' => {
                match stack.last_mut() {
                    Some(Frame::Arrays(levels)) => *levels += 1,
                    _ => stack.push(Frame::Arrays(1)),
                }
                pos += 1;
            }
            b']' => {
                // Malformed input is serde's to report, but a lone
                // surrogate anywhere in the text still precedes it.
                if let Some(Frame::Arrays(levels)) = stack.last_mut() {
                    *levels -= 1;
                    if *levels == 0 {
                        stack.pop();
                    }
                } else {
                    check_surrogates_from(raw, pos)?;
                    return Ok(None);
                }
                pos += 1;
            }
            b'}' => {
                // Mismatched or missing opener: malformed input is
                // serde's to report, but a lone surrogate anywhere in
                // the text still precedes it.
                if let Some(Frame::Object { keys_from, .. }) = stack.pop() {
                    if let Some(error) = duplicate_key(raw, &mut keys, keys_from) {
                        check_surrogates_from(raw, pos)?;
                        return Ok(Some(error));
                    }
                    keys.truncate(keys_from);
                    if let Some(Frame::Object { expect_key, .. }) = stack.last_mut() {
                        *expect_key = false;
                    }
                } else {
                    check_surrogates_from(raw, pos)?;
                    return Ok(None);
                }
                pos += 1;
            }
            b',' => {
                if let Some(Frame::Object { expect_key, .. }) = stack.last_mut() {
                    *expect_key = true;
                }
                pos += 1;
            }
            b'"' => {
                let start = pos;
                pos += 1;
                while pos < bytes.len() {
                    let Some(found) = find_quote_or_backslash(bytes, pos) else {
                        pos = bytes.len();
                        break;
                    };
                    pos = found;
                    match bytes.get(pos) {
                        Some(b'"') => {
                            pos += 1;
                            break;
                        }
                        Some(b'\\') => {
                            let step =
                                scan_escape(bytes, pos).map_err(|()| surrogate_error(raw, pos))?;
                            pos += step;
                        }
                        _ => break,
                    }
                }
                let token = bytes.get(start..pos).unwrap_or(&[]);
                let is_key = matches!(
                    stack.last_mut(),
                    Some(Frame::Object { expect_key, .. }) if *expect_key
                );
                if is_key {
                    if let Some(Frame::Object { expect_key, .. }) = stack.last_mut() {
                        *expect_key = false;
                    }
                    let key = decode_key(token);
                    keys.push((key, start));
                }
            }
            b'\\' => {
                // Impossible in valid JSON outside a string, but malformed
                // text still follows the same escape-validation steps as
                // the standalone surrogate scan.
                let step = scan_escape(bytes, pos).map_err(|()| surrogate_error(raw, pos))?;
                pos += step;
            }
            _ => {
                // Whitespace, colons and primitives: primitives are skipped
                // lexically so out-of-range numbers such as `1e400` remain
                // ignorable exactly as they are for serde's `IgnoredAny`.
                pos += 1;
                while bytes.get(pos).is_some_and(|next| {
                    !matches!(
                        next,
                        b',' | b']'
                            | b'}'
                            | b'"'
                            | b'{'
                            | b'['
                            | b'\\'
                            | b' '
                            | b'\t'
                            | b'\n'
                            | b'\r'
                    )
                }) {
                    pos += 1;
                }
            }
        }
    }
    Ok(None)
}

/// Decodes one object-key token (quotes included): borrowed when no escape
/// is present, decoded through serde otherwise — the same unescaping
/// `serde_json` applies, so `"a"` and `"\u0061"` compare equal.
#[expect(
    clippy::disallowed_methods,
    reason = "the complete document was already validated and surrogate-checked; this decodes one key token"
)]
fn decode_key(token: &[u8]) -> Cow<'_, str> {
    let text = core::str::from_utf8(token).unwrap_or("");
    let inner = text
        .strip_prefix('"')
        .and_then(|t| t.strip_suffix('"'))
        .unwrap_or("");
    if inner.bytes().any(|byte| byte == b'\\') {
        Cow::Owned(serde_json::from_str::<String>(text).unwrap_or_default())
    } else {
        Cow::Borrowed(inner)
    }
}

/// Sorts `keys[keys_from..]` and reports the first adjacent duplicate as a
/// data error positioned at the later offset of the pair.
fn duplicate_key(
    raw: &str,
    keys: &mut [(Cow<'_, str>, usize)],
    keys_from: usize,
) -> Option<JsonError> {
    let slice = keys.get_mut(keys_from..)?;
    if slice.len() < 2 {
        return None;
    }
    if slice.windows(2).any(|pair| {
        let (Some(first), Some(second)) = (pair.first(), pair.get(1)) else {
            return false;
        };
        first.0 > second.0
    }) {
        slice.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    }
    for pair in slice.windows(2) {
        let (Some(first), Some(second)) = (pair.first(), pair.get(1)) else {
            continue;
        };
        if first.0 == second.0 {
            let later = first.1.max(second.1);
            let (line, column) = position(raw, later);
            return Some(JsonError {
                kind: JsonErrorKind::Data,
                line,
                column,
            });
        }
    }
    None
}

/// A depth-bounded JSON tree with `serde_json::Value`'s semantics for
/// everything the document codecs inspect: numbers split into
/// unsigned/negative/float exactly like `Value` (a non-negative integer is
/// unsigned, a non-finite float is impossible in JSON text), object keys
/// deduplicate last-wins, and strings are owned. Containers nested deeper
/// than [`SHALLOW_DEPTH`] levels are skipped unread as [`Shallow::Deep`],
/// so parsing is bounded in stack regardless of input depth — unlike
/// `Value`, whose recursive parse made deep documents a stack-overflow
/// vector (RUSTSEC-2026-0650).
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Shallow {
    /// JSON `null`.
    Null,
    /// A JSON boolean.
    Bool(bool),
    /// A non-negative JSON integer.
    U64(u64),
    /// A negative JSON integer.
    I64(i64),
    /// A non-integral JSON number.
    F64(f64),
    /// A JSON string.
    Str(String),
    /// A JSON array.
    Array(Vec<Self>),
    /// A JSON object; duplicate keys keep the last value, like `Value`.
    Object(BTreeMap<String, Self>),
    /// A container nested deeper than [`SHALLOW_DEPTH`], skipped unread.
    Deep,
}

/// Containers at levels 1..=4 are materialized — the deepest container any
/// document codec inspects is level 4 (Blossom list → descriptor → nip94 →
/// tag).
const SHALLOW_DEPTH: usize = 4;

impl Shallow {
    /// The string slice of a [`Shallow::Str`], like `Value::as_str`.
    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(text) => Some(text),
            _ => None,
        }
    }

    /// The unsigned integer of a [`Shallow::U64`], like `Value::as_u64`.
    pub(crate) const fn as_u64(&self) -> Option<u64> {
        match self {
            Self::U64(value) => Some(*value),
            _ => None,
        }
    }

    /// The boolean of a [`Shallow::Bool`], like `Value::as_bool`.
    pub(crate) const fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            _ => None,
        }
    }

    /// The elements of a [`Shallow::Array`], like `Value::as_array`.
    pub(crate) const fn as_array(&self) -> Option<&Vec<Self>> {
        match self {
            Self::Array(items) => Some(items),
            _ => None,
        }
    }

    /// The members of a [`Shallow::Object`], like `Value::as_object`.
    pub(crate) const fn as_object(&self) -> Option<&BTreeMap<String, Self>> {
        match self {
            Self::Object(map) => Some(map),
            _ => None,
        }
    }
}

/// A seed carrying the nesting level: scalars materialize at any level,
/// containers deeper than [`SHALLOW_DEPTH`] drain into [`Shallow::Deep`].
struct ShallowSeed(usize);

impl<'de> DeserializeSeed<'de> for ShallowSeed {
    type Value = Shallow;

    fn deserialize<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> core::result::Result<Shallow, D::Error> {
        deserializer.deserialize_any(ShallowVisitor(self.0))
    }
}

struct ShallowVisitor(usize);

impl<'de> Visitor<'de> for ShallowVisitor {
    type Value = Shallow;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_bool<E: DeError>(self, v: bool) -> core::result::Result<Shallow, E> {
        Ok(Shallow::Bool(v))
    }

    fn visit_i64<E: DeError>(self, v: i64) -> core::result::Result<Shallow, E> {
        // `Value` stores non-negative integers as unsigned.
        Ok(if v >= 0 {
            Shallow::U64(u64::try_from(v).unwrap_or(0))
        } else {
            Shallow::I64(v)
        })
    }

    fn visit_u64<E: DeError>(self, v: u64) -> core::result::Result<Shallow, E> {
        Ok(Shallow::U64(v))
    }

    fn visit_f64<E: DeError>(self, v: f64) -> core::result::Result<Shallow, E> {
        Ok(if v.is_finite() {
            Shallow::F64(v)
        } else {
            Shallow::Null
        })
    }

    fn visit_str<E: DeError>(self, v: &str) -> core::result::Result<Shallow, E> {
        Ok(Shallow::Str(String::from(v)))
    }

    fn visit_borrowed_str<E: DeError>(self, v: &'de str) -> core::result::Result<Shallow, E> {
        self.visit_str(v)
    }

    fn visit_string<E: DeError>(self, v: String) -> core::result::Result<Shallow, E> {
        Ok(Shallow::Str(v))
    }

    fn visit_unit<E: DeError>(self) -> core::result::Result<Shallow, E> {
        Ok(Shallow::Null)
    }

    fn visit_none<E: DeError>(self) -> core::result::Result<Shallow, E> {
        Ok(Shallow::Null)
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(
        self,
        mut seq: A,
    ) -> core::result::Result<Shallow, A::Error> {
        if self.0 > SHALLOW_DEPTH {
            while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
            return Ok(Shallow::Deep);
        }
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(ShallowSeed(self.0 + 1))? {
            items.push(item);
        }
        Ok(Shallow::Array(items))
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> core::result::Result<Shallow, M::Error> {
        if self.0 > SHALLOW_DEPTH {
            while map
                .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                .is_some()
            {}
            return Ok(Shallow::Deep);
        }
        let mut object = BTreeMap::new();
        while let Some(key) = map.next_key::<String>()? {
            let value = map.next_value_seed(ShallowSeed(self.0 + 1))?;
            object.insert(key, value);
        }
        Ok(Shallow::Object(object))
    }
}

impl<'de> Deserialize<'de> for Shallow {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> core::result::Result<Self, D::Error> {
        deserializer.deserialize_any(ShallowVisitor(1))
    }
}

/// A `serde` deserializer over a materialized [`Shallow`] tree, mirroring
/// `serde_json`'s `Value` deserializer so a strict type can be read out of
/// a document without a second text parse. Scalars dispatch to the same
/// `visit_*` methods `Value` would; [`Shallow::Deep`] is unreadable — the
/// containers it stands for were never materialized.
impl<'de> Deserializer<'de> for &'de Shallow {
    type Error = serde::de::value::Error;

    fn deserialize_any<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> core::result::Result<V::Value, Self::Error> {
        match self {
            Shallow::Null => visitor.visit_unit(),
            Shallow::Bool(value) => visitor.visit_bool(*value),
            Shallow::U64(value) => visitor.visit_u64(*value),
            Shallow::I64(value) => visitor.visit_i64(*value),
            Shallow::F64(value) => visitor.visit_f64(*value),
            Shallow::Str(text) => visitor.visit_borrowed_str(text),
            Shallow::Array(items) => {
                visitor.visit_seq(serde::de::value::SeqDeserializer::new(items.iter()))
            }
            Shallow::Object(map) => visitor.visit_map(serde::de::value::MapDeserializer::new(
                map.iter().map(|(key, value)| (key.as_str(), value)),
            )),
            Shallow::Deep => Err(serde::de::Error::invalid_type(
                serde::de::Unexpected::Other("deeply nested container"),
                &"a readable value",
            )),
        }
    }

    fn deserialize_option<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> core::result::Result<V::Value, Self::Error> {
        if matches!(self, Shallow::Null) {
            visitor.visit_none()
        } else {
            visitor.visit_some(self)
        }
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> core::result::Result<V::Value, Self::Error> {
        visitor.visit_unit()
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> core::result::Result<V::Value, Self::Error> {
        visitor.visit_newtype_struct(self)
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf unit unit_struct seq tuple tuple_struct map struct enum
        identifier
    }
}

impl<'de> serde::de::IntoDeserializer<'de, serde::de::value::Error> for &'de Shallow {
    type Deserializer = Self;

    fn into_deserializer(self) -> Self {
        self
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
    fn strict_scan_accepts_and_rejects() {
        fn duplicate(raw: &str) -> bool {
            scan_strict(raw).expect("scan").is_some()
        }

        // Duplicates — adjacent, separated, escaped vs plain, at depth.
        assert!(duplicate("{\"a\":1,\"a\":2}"));
        assert!(duplicate("{\"a\":1,\"b\":0,\"a\":2}"));
        assert!(duplicate("{\"a\":1,\"\\u0061\":2}"));
        assert!(duplicate("{\"o\":{\"o\":{\"a\":1,\"a\":2}}}"));
        // The same key in sibling objects is fine; the empty key is a key.
        assert!(!duplicate("{\"a\":{\"k\":1},\"b\":{\"k\":2}}"));
        assert!(!duplicate("[{\"k\":1},{\"k\":2}]"));
        assert!(duplicate("{\"\":1,\"\":2}"));
        assert!(!duplicate("{\"\":1}"));
        // Brackets, braces, quotes and backslashes inside strings are not
        // structure; escaped forms inside keys decode before comparison.
        assert!(!duplicate("{\"a\":\"}[[{\\\\\"\"}"));
        assert!(!duplicate("{\"}\":1,\"a\":2}"));
        assert!(!duplicate("{\"a\\\"\":1,\"a\":2}"));
        assert!(!duplicate("{\"a\":\"x\\\\\\\"y\"}"));
        assert!(duplicate("{\"\\\"a\":1,\"\\\"a\":2}"));
        // An escaped backslash makes the following text ordinary characters,
        // not a surrogate escape.
        assert!(
            scan_strict("{\"a\":\"\\\\ud800\"}")
                .expect("scan")
                .is_none()
        );
        assert!(scan_strict("\"\\\\ud800\"").expect("scan").is_none());
        // A wide object with distinct keys passes.
        let wide = alloc::format!(
            "{{{}}}",
            (0..1_000)
                .map(|i| alloc::format!("\"k{i}\":0"))
                .collect::<Vec<_>>()
                .join(",")
        );
        assert!(!duplicate(&wide));
        // Deep nesting stays iterative: depth far past serde's 128.
        let deep = alloc::format!(
            "{}{}{}",
            "[".repeat(10_000),
            "{\"a\":1}",
            "]".repeat(10_000)
        );
        assert!(!duplicate(&deep));
        // Out-of-range numbers in ignored positions scan lexically.
        assert!(!duplicate("{\"a\":1e400}"));
    }

    #[test]
    fn strict_scan_error_precedence_inputs() {
        // A surrogate before a duplicate wins immediately.
        let error = scan_strict("{\"x\":\"\\ud800\",\"a\":1,\"a\":2}").unwrap_err();
        assert_eq!(error.kind(), JsonErrorKind::LoneSurrogate);
        // A duplicate does not end the scan: a later lone surrogate still wins.
        let later_error = scan_strict("{\"o\":{\"a\":1,\"a\":2},\"x\":\"\\ud800\"}").unwrap_err();
        assert_eq!(later_error.kind(), JsonErrorKind::LoneSurrogate);
        // Without the surrogate, the duplicate is carried out for the caller.
        let duplicate = scan_strict("{\"o\":{\"a\":1,\"a\":2},\"x\":1}")
            .expect("scan")
            .expect("duplicate");
        assert_eq!(duplicate.kind(), JsonErrorKind::Data);
        // A structural mismatch ends the scan early, but a lone surrogate
        // in the un-scanned rest still precedes the serde error.
        let mismatch = scan_strict("{\"a\":1]\"\\ud800\"").unwrap_err();
        assert_eq!(mismatch.kind(), JsonErrorKind::LoneSurrogate);
        let mismatch_close = scan_strict("[1}\"\\udc00\"").unwrap_err();
        assert_eq!(mismatch_close.kind(), JsonErrorKind::LoneSurrogate);
        // The same precedence holds through the public entry point.
        let public = from_strict_str::<serde_json::Value>("{\"a\":1]\"\\ud800\"").unwrap_err();
        assert_eq!(public.kind(), JsonErrorKind::LoneSurrogate);
        // A serde error precedes the duplicate result in the public entry.
        let serde_error =
            from_strict_str::<serde_json::Value>("{\"a\":1,\"a\":2} trailing").unwrap_err();
        assert_eq!(serde_error.kind(), JsonErrorKind::Syntax);
    }

    #[test]
    fn top_level_element_splits_lexically() {
        // Plain positions, whitespace trimmed.
        let frame = r#"[ "OK" , "id" , true, "" , "p" ]"#;
        assert_eq!(top_level_element(frame, 0), Some("\"OK\""));
        assert_eq!(top_level_element(frame, 4), Some("\"p\""));
        assert_eq!(top_level_element(frame, 5), None);
        // Brackets, braces, commas and escaped quotes inside strings are
        // not structure.
        let tricky = r#"["a,b]\"}[",{"k":1},[1,2],3]"#;
        assert_eq!(top_level_element(tricky, 0), Some(r#""a,b]\"}[""#));
        assert_eq!(top_level_element(tricky, 1), Some(r#"{"k":1}"#));
        assert_eq!(top_level_element(tricky, 2), Some("[1,2]"));
        assert_eq!(top_level_element(tricky, 3), Some("3"));
        assert_eq!(top_level_element(tricky, 4), None);
        // Nested containers count once; deep nesting stays iterative.
        let inner = "[".repeat(5_000) + &"]".repeat(5_000);
        let deep = alloc::format!("[{inner},1]");
        assert_eq!(top_level_element(&deep, 0), Some(inner.as_str()));
        assert_eq!(top_level_element(&deep, 1), Some("1"));
        // Out-of-range numbers slice out verbatim.
        assert_eq!(top_level_element(r#"["EOSE","s",1e400]"#, 2), Some("1e400"));
        // Out-of-range index, non-array input and truncation return None;
        // malformed input never panics.
        assert_eq!(top_level_element("[1]", 1), None);
        assert_eq!(top_level_element("{\"a\":1}", 0), None);
        assert_eq!(top_level_element("[1", 0), None);
        for malformed in ["[", "['',", "[\"abc", "[1,", "[]", "[,]", "[{\"]", ""] {
            for index in 0..3 {
                let _ = top_level_element(malformed, index);
            }
        }
    }

    #[test]
    fn shallow_mirrors_value_typing() {
        #[expect(
            clippy::disallowed_methods,
            reason = "the test compares Shallow against serde_json::Value directly"
        )]
        fn pair(text: &str) -> (Option<u64>, Option<u64>) {
            let shallow = serde_json::from_str::<Shallow>(text).unwrap();
            let value = serde_json::from_str::<serde_json::Value>(text).unwrap();
            (shallow.as_u64(), value.as_u64())
        }
        // `-0`, negative, float and large-integer mapping matches Value.
        assert_eq!(pair("-0"), (None, None));
        assert_eq!(pair("-3"), (None, None));
        assert_eq!(pair("1.5"), (None, None));
        assert_eq!(pair("0"), (Some(0), Some(0)));
        assert_eq!(
            pair("18446744073709551615").0,
            pair("18446744073709551615").1
        );
        // Last duplicate wins, exactly like Value without preserve_order.
        let shallow = serde_json::from_str::<Shallow>("{\"k\":1,\"k\":2}").unwrap();
        assert_eq!(
            shallow
                .as_object()
                .unwrap()
                .get("k")
                .and_then(Shallow::as_u64),
            Some(2)
        );
        // Level-5 containers are Deep; level 4 is materialized.
        let deep = serde_json::from_str::<Shallow>("[[[[[1]]]]]").unwrap();
        let level2 = deep.as_array().unwrap().first().unwrap();
        let level3 = level2.as_array().unwrap().first().unwrap();
        let level4 = level3.as_array().unwrap().first().unwrap();
        assert!(matches!(level4, Shallow::Array(_)));
        let level5 = level4.as_array().unwrap().first().unwrap();
        assert!(matches!(level5, Shallow::Deep));
        assert_eq!(level5.as_u64(), None);
        assert_eq!(level5.as_object(), None);
        // Non-finite cannot occur in text, but the visitor maps it to Null
        // for completeness; a float is an F64.
        let float = serde_json::from_str::<Shallow>("1.5").unwrap();
        assert!(matches!(float, Shallow::F64(_)));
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
