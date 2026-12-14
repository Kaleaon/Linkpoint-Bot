//! A minimal 128-bit UUID type (the protocol's `LLUUID`).
//!
//! Wire form is the 16 raw bytes in the same order as the canonical
//! hyphenated text form. Text parsing accepts the canonical
//! `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` form, with or without hyphens.

use core::fmt;

/// A 128-bit universally unique identifier.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Uuid(pub [u8; 16]);

impl Uuid {
    /// The all-zero UUID.
    pub const NIL: Uuid = Uuid([0; 16]);

    /// Parse the canonical hyphenated form (hyphens optional).
    pub fn parse(text: &str) -> Option<Uuid> {
        let mut bytes = [0u8; 16];
        let mut nibbles = 0usize;
        for ch in text.chars() {
            if ch == '-' {
                continue;
            }
            let value = ch.to_digit(16)? as u8;
            if nibbles >= 32 {
                return None;
            }
            if nibbles % 2 == 0 {
                bytes[nibbles / 2] = value << 4;
            } else {
                bytes[nibbles / 2] |= value;
            }
            nibbles += 1;
        }
        if nibbles == 32 {
            Some(Uuid(bytes))
        } else {
            None
        }
    }

    /// True if this is the all-zero UUID.
    pub fn is_nil(&self) -> bool {
        self.0 == [0; 16]
    }
}

impl fmt::Display for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = &self.0;
        write!(
            f,
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-\
             {:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            b[0],
            b[1],
            b[2],
            b[3],
            b[4],
            b[5],
            b[6],
            b[7],
            b[8],
            b[9],
            b[10],
            b[11],
            b[12],
            b[13],
            b[14],
            b[15]
        )
    }
}

impl fmt::Debug for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Uuid({self})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_format_round_trip() {
        let text = "123e4567-e89b-12d3-a456-426614174000";
        let uuid = Uuid::parse(text).expect("valid uuid");
        assert_eq!(uuid.to_string(), text);
        assert_eq!(uuid.0[0], 0x12);
        assert_eq!(uuid.0[15], 0x00);
    }

    #[test]
    fn parse_without_hyphens_and_reject_garbage() {
        assert!(Uuid::parse("123e4567e89b12d3a456426614174000").is_some());
        assert!(Uuid::parse("not-a-uuid").is_none());
        assert!(Uuid::parse("123e4567-e89b-12d3-a456").is_none());
        assert!(Uuid::NIL.is_nil());
    }
}
