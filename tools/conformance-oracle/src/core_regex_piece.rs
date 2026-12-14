//! `Piece` and `pieces` copied from the Rust fireemu 0.79.3 reference, crates/fireemu-core-rules/src/value.rs.
#![allow(dead_code)]
/// One position of a Rules string: a character, or a surrogate unit that no pair holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Piece {
    Char(char),
    Lone(u16),
}

impl Piece {
    pub(crate) fn push_units(self, units: &mut Vec<u16>) {
        match self {
            Self::Char(c) => {
                let mut buffer = [0u16; 2];
                units.extend_from_slice(c.encode_utf16(&mut buffer));
            }
            Self::Lone(unit) => units.push(unit),
        }
    }
}

/// The pieces of a UTF-16 sequence: a pair is one character, an unpaired surrogate is `Lone`.
pub(crate) fn pieces(units: &[u16]) -> Vec<Piece> {
    char::decode_utf16(units.iter().copied())
        .map(|decoded| match decoded {
            Ok(c) => Piece::Char(c),
            Err(error) => Piece::Lone(error.unpaired_surrogate()),
        })
        .collect()
}
