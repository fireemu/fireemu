//! The text of a request body or import file as the official emulator reads its bytes.
//!
//! The official emulator decodes a body with Java's UTF-8 decoder, replacing each malformed
//! sequence with one U+FFFD, before it reads the JSON (measured on loopback against
//! firebase-database-emulator v4.11.2, 2026-12-07, rows in
//! `tests/invalid-utf8.official-4.11.2.tsv`). Its malformed sequences are the standard library's
//! maximal subparts except one: a surrogate code point encoded in three bytes (`ED A0..BF xx`)
//! is one sequence for Java, where the standard library replaces each of its bytes.

use std::borrow::Cow;

/// `bytes` decoded as the official emulator decodes a body: each malformed sequence is one
/// U+FFFD.
pub fn decode_as_official(bytes: &[u8]) -> Cow<'_, str> {
    let first = match std::str::from_utf8(bytes) {
        Ok(text) => return Cow::Borrowed(text),
        Err(err) => err,
    };
    let mut text = String::with_capacity(bytes.len() + 2);
    let mut rest = bytes;
    let mut error = Some(first);
    while let Some(err) = error {
        let (valid, malformed) = rest.split_at(err.valid_up_to());
        text.push_str(std::str::from_utf8(valid).unwrap_or_default());
        text.push(char::REPLACEMENT_CHARACTER);
        rest = &malformed[malformed_length(malformed, err.error_len())..];
        error = std::str::from_utf8(rest).err();
    }
    text.push_str(std::str::from_utf8(rest).unwrap_or_default());
    Cow::Owned(text)
}

/// The length of the malformed sequence `malformed` begins with, as Java's decoder reads it;
/// `standard` is the standard library's length (`None` for a sequence cut by the end).
fn malformed_length(malformed: &[u8], standard: Option<usize>) -> usize {
    let continuation = |at: usize| malformed.get(at).is_some_and(|b| b & 0xc0 == 0x80);
    match malformed {
        [0xed, 0xa0..=0xbf, ..] if continuation(2) => 3,
        [0xed, 0xa0..=0xbf, ..] => 2,
        _ => standard.unwrap_or(malformed.len()),
    }
}
