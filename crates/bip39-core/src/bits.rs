//! The 11-bit windowing primitive, isolated and separately tested.
//!
//! Plan reference: `docs/plans/bip39-offline-mnemonic-tool.md` §3.1, §16.
//!
//! This is where the classic BIP-39 bug lives: an off-by-one or an LSB/MSB mixup
//! here produces mnemonics that look perfectly valid and that no other wallet
//! can restore. So the windowing is a standalone pair of functions with
//! hand-computed unit tests, wired to SHA-256 only after it is proven correct.
//!
//! Everything is MSB-first. Bit 0 is the most significant bit of byte 0.
//!
//! # Layout
//!
//! The working buffer is `entropy || checksum_byte || padding`. Only the first
//! `ENT + CS` bits are ever read or written; the padding exists so the 24-bit
//! read window never runs off the end of the array on the final word.

use crate::types::MAX_ENTROPY_BYTES;

/// Bits encoded by one mnemonic word.
pub const BITS_PER_WORD: usize = 11;

/// Mask for an 11-bit value.
const INDEX_MASK: u32 = 0x7FF;

/// Working buffer size: max entropy + one checksum byte + two bytes of slack so
/// the three-byte read window is always in bounds on the last word.
pub const BUFFER_BYTES: usize = MAX_ENTROPY_BYTES + 1 + 2;

/// Reads the 11-bit big-endian value starting at bit offset `bit_offset`.
///
/// Returns 0 if the window would run past the end of `buf`, which cannot happen
/// for buffers sized [`BUFFER_BYTES`] with valid offsets.
/// # Bounds
///
/// `rem = bit_offset % 8` is in `0..=7`, so `shift = 24 - rem - 11` is in
/// `6..=13` and can never underflow. Release builds keep `overflow-checks = on`,
/// so if that reasoning is ever wrong the process aborts rather than silently
/// producing the wrong word.
#[allow(clippy::arithmetic_side_effects)]
#[must_use]
pub fn read_index(buf: &[u8], bit_offset: usize) -> u16 {
    let base = bit_offset / 8;
    let rem = bit_offset % 8;

    // A 24-bit window always fully contains an 11-bit field at any bit offset
    // within its first byte (rem <= 7, so 7 + 11 = 18 <= 24).
    let b0 = *buf.get(base).unwrap_or(&0) as u32;
    let b1 = *buf.get(base.saturating_add(1)).unwrap_or(&0) as u32;
    let b2 = *buf.get(base.saturating_add(2)).unwrap_or(&0) as u32;
    let window = (b0 << 16) | (b1 << 8) | b2;

    // Bits to the right of our field inside the 24-bit window.
    let shift = 24 - rem - BITS_PER_WORD;
    ((window >> shift) & INDEX_MASK) as u16
}

/// Writes an 11-bit value at bit offset `bit_offset`, OR-ing into `buf`.
///
/// The caller must supply a zeroed buffer; this does not clear the target bits
/// first, because in this crate it is only ever used to fill a fresh buffer
/// left to right.
/// # Bounds
///
/// `rem = bit_offset % 8` is in `0..=7`, so `shift = 24 - rem - 11` is in
/// `6..=13` and can never underflow. Release builds keep `overflow-checks = on`,
/// so if that reasoning is ever wrong the process aborts rather than silently
/// producing the wrong word.
#[allow(clippy::arithmetic_side_effects)]
pub fn write_index(buf: &mut [u8], bit_offset: usize, index: u16) {
    let base = bit_offset / 8;
    let rem = bit_offset % 8;
    let shift = 24 - rem - BITS_PER_WORD;
    let placed = (u32::from(index) & INDEX_MASK) << shift;

    if let Some(b) = buf.get_mut(base) {
        *b |= (placed >> 16) as u8;
    }
    if let Some(b) = buf.get_mut(base.saturating_add(1)) {
        *b |= (placed >> 8) as u8;
    }
    if let Some(b) = buf.get_mut(base.saturating_add(2)) {
        *b |= placed as u8;
    }
}

#[cfg(test)]
mod tests {
    // Library-robustness lints, relaxed for tests only: here a panic IS the
    // failure signal, and indexing a fixed-size fixture cannot surprise anyone.
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::useless_vec,
        clippy::assertions_on_constants
    )]

    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn reads_hand_computed_windows() {
        // 0b11111111_11100000_00000000
        // First 11 bits are all ones; the next 11 are all zeros.
        let buf = [0xFF, 0xE0, 0x00, 0x00];
        assert_eq!(read_index(&buf, 0), 0x7FF);
        assert_eq!(read_index(&buf, 11), 0);

        // A single set bit walked across a byte boundary.
        // 0b00000000_00010000_00000000: bit 11 is set.
        let buf = [0x00, 0x10, 0x00, 0x00];
        assert_eq!(read_index(&buf, 0), 0);
        assert_eq!(read_index(&buf, 11), 0x400); // MSB of the second field
    }

    #[test]
    fn reads_are_msb_first() {
        // 0x80 = 0b10000000. Bit 0 is the MSB, so an 11-bit read from offset 0
        // must yield 0b100_00000000 = 0x400, not 1.
        let buf = [0x80, 0x00, 0x00, 0x00];
        assert_eq!(read_index(&buf, 0), 0x400);
    }

    #[test]
    fn write_then_read_round_trips_at_every_offset() {
        // Covers all eight bit alignments, which is where off-by-one bugs hide.
        for offset in 0..64 {
            for value in [0u16, 1, 0x2AA, 0x555, 0x7FE, 0x7FF] {
                let mut buf = [0u8; BUFFER_BYTES];
                write_index(&mut buf, offset, value);
                assert_eq!(read_index(&buf, offset), value, "offset {offset}");
            }
        }
    }

    #[test]
    fn adjacent_fields_do_not_overlap() {
        let mut buf = [0u8; BUFFER_BYTES];
        let values: Vec<u16> = (0..24).map(|i| (i * 89) & 0x7FF).collect();
        for (i, v) in values.iter().enumerate() {
            write_index(&mut buf, i * BITS_PER_WORD, *v);
        }
        for (i, v) in values.iter().enumerate() {
            assert_eq!(read_index(&buf, i * BITS_PER_WORD), *v, "field {i}");
        }
    }

    #[test]
    fn all_zero_and_all_one_buffers_decode_as_expected() {
        let zero = [0u8; BUFFER_BYTES];
        let ones = [0xFFu8; BUFFER_BYTES];
        for i in 0..24 {
            assert_eq!(read_index(&zero, i * BITS_PER_WORD), 0);
            assert_eq!(read_index(&ones, i * BITS_PER_WORD), 0x7FF);
        }
    }

    #[test]
    fn last_field_of_a_24_word_phrase_stays_in_bounds() {
        // 24 words = 264 bits; the final field starts at bit 253 and the read
        // window touches byte 33. This is the case that overflows a naive
        // 33-byte buffer.
        let mut buf = [0u8; BUFFER_BYTES];
        write_index(&mut buf, 23 * BITS_PER_WORD, 0x7FF);
        assert_eq!(read_index(&buf, 23 * BITS_PER_WORD), 0x7FF);
        assert!(BUFFER_BYTES * 8 >= 264 + BITS_PER_WORD);
    }
}
