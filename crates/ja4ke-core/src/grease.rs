//! GREASE values (RFC 8701): 0x0a0a, 0x1a1a, ... 0xfafa.
//!
//! Browsers send a random GREASE value in several lists. In profile files any GREASE
//! value means "a random GREASE value goes here"; [`PLACEHOLDER`] is the canonical one.

/// The value written into profiles wherever the browser puts a GREASE value.
pub const PLACEHOLDER: u16 = 0x0a0a;

/// True for the 16 two-byte GREASE values.
pub fn is_grease(v: u16) -> bool {
    (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0xff)
}

/// True for the one-byte GREASE values used in single-byte lists (e.g. PSK modes).
pub fn is_grease_u8(v: u8) -> bool {
    (v & 0x0f) == 0x0a
}

/// Replaces every GREASE value with [`PLACEHOLDER`].
pub fn normalize(values: &[u16]) -> Vec<u16> {
    values
        .iter()
        .map(|&v| if is_grease(v) { PLACEHOLDER } else { v })
        .collect()
}

/// Drops GREASE values.
pub fn strip(values: &[u16]) -> Vec<u16> {
    values.iter().copied().filter(|&v| !is_grease(v)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_all_grease_values() {
        let all: Vec<u16> = (0..16u16).map(|i| (i << 12) | 0x0a00 | (i << 4) | 0x0a).collect();
        assert_eq!(all.len(), 16);
        assert!(all.iter().all(|&v| is_grease(v)));
        assert!(!is_grease(0x1301));
        assert!(!is_grease(0x0a1a));
    }
}
