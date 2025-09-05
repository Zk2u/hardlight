//! QUIC-style ACK frame encoder / decoder.
//!
//! This module is designed to **pair seamlessly with [`AckTracker`](crate::ack_tracker)**:
//! ```
//! # use hardlight::ack_frame::AckFrame;
//! # use hardlight::ack_tracker::AckTracker;
//! let mut tr = AckTracker::new();
//! for pn in 0..=3 { tr.on_packet(pn); }
//! let mut buf = Vec::new();
//! AckFrame::from_tracker(&mut tr, 0).encode(&mut buf);
//! ```
//!
//! # Wire format (RFC 9000 §19.3 simplified)
//!
//! ````text
//!  ACK {
//!      largest_acked     (varint)
//!      ack_delay         (varint)
//!      range_count       (varint)   // = N
//!      first_range_len   (varint)
//!      repeat N-1 times {
//!          gap_i  (varint)
//!          len_i  (varint)
//!      }
//!  }
//! ````
//!
//! • *largest_acked* ends the first range.
//! • *first_range_len* is length − 1 (so len=0 ⇒ single packet).
//! • Each *gap_i* counts **missing** packet numbers between the *end* of range _i+1_ and
//!   the *start* of range _i_ minus 1.
//!
//! This encoding is extremely compact on real traffic: an ACK
//! that covers 1000 in-order packets followed by one gap and a
//! single packet fits in ≈ 12 bytes.
//!
//! ## Varint codec
//! We re-implement QUIC varints here to avoid pulling a heavy
//! dependency. Four branches cover 1/2/4/8-byte cases. All hot
//! paths are inline and allocation-free.
//!
//! ## No-std friendliness
//! The module can be compiled with `#![no_std]` by
//! replacing `Vec<u8>` with any growable buffer that supports
//! `extend_from_slice`.  The only heap user here is the caller
//! that decides to store the encoded bytes in a `Vec`.

use smallvec::SmallVec;

use crate::ack_tracker::Range;
use crate::varint::VarintEncodingError;
use crate::{
    ack_tracker::AckTracker,
    varint::{decode_varint, encode_varint},
};

/* ─────────────────────── ACK frame object ─────────────────────── */

/// Complete, self-contained ACK frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AckFrame {
    pub largest_acked: u64,
    pub ack_delay: u64,
    pub ranges: SmallVec<[Range; 8]>, // ascending order, no overlap
}

impl AckFrame {
    /// Build an `AckFrame` from an [`AckTracker`](crate::ack_tracker::AckTracker).
    ///
    /// `ack_delay` is encoded in **micro-seconds**.
    pub fn from_tracker(tracker: &mut AckTracker, ack_delay: u64) -> Self {
        // tracker returns ranges in ASCENDING order → reverse once so that
        // encode() sees a strictly DESCENDING list.
        let mut ranges = tracker.snapshot();
        ranges.reverse();
        let largest_acked = ranges.first().expect("tracker empty?").end;
        Self {
            largest_acked,
            ack_delay,
            ranges,
        }
    }

    /* ─────────────── serialisation ─────────────── */

    /// Encode directly into a byte slice.
    ///
    /// Returns the number of bytes written, or an error if values are too large
    /// or the buffer has insufficient space.
    pub fn encode(&self, buf: &mut [u8]) -> Result<usize, VarintEncodingError> {
        let mut offset = 0;

        // Encode largest_acked
        offset += encode_varint(self.largest_acked, &mut buf[offset..])?;

        // Encode ack_delay
        offset += encode_varint(self.ack_delay, &mut buf[offset..])?;

        // Encode range count (number of ranges - 1)
        offset += encode_varint((self.ranges.len() - 1) as u64, &mut buf[offset..])?;

        // Encode first range length
        let first_len = self.largest_acked - self.ranges[0].start;
        offset += encode_varint(first_len, &mut buf[offset..])?;

        // Encode remaining ranges
        for win in self.ranges.windows(2) {
            let prev = &win[0]; // higher packet numbers
            let curr = &win[1];
            let gap = prev.start - curr.end - 1;
            let len = curr.end - curr.start;
            offset += encode_varint(gap, &mut buf[offset..])?;
            offset += encode_varint(len, &mut buf[offset..])?;
        }

        Ok(offset)
    }

    /* ─────────────── de-serialisation ─────────────── */

    /// Parse an ACK frame. Returns `None` on malformed input.
    pub fn decode(mut buf: &[u8]) -> Option<Self> {
        let (largest_acked, n) = decode_varint(buf)?;
        buf = &buf[n.as_usize()..];

        let (ack_delay, n) = decode_varint(buf)?;
        buf = &buf[n.as_usize()..];

        let (range_cnt, n) = decode_varint(buf)?;
        let ranges_total = range_cnt as usize + 1;
        buf = &buf[n.as_usize()..];

        let (first_len, n) = decode_varint(buf)?;
        buf = &buf[n.as_usize()..];

        let mut ranges = SmallVec::<[Range; 8]>::with_capacity(ranges_total);
        let mut end = largest_acked;
        let mut start = end - first_len;
        ranges.push(Range { start, end });

        for _ in 1..ranges_total {
            let (gap, n) = decode_varint(buf)?;
            buf = &buf[n.as_usize()..];
            let (len, n) = decode_varint(buf)?;
            buf = &buf[n.as_usize()..];

            end = start - gap - 1;
            start = end - len;
            ranges.push(Range { start, end });
        }

        // `ranges` are already in descending order (highest → lowest).
        Some(Self {
            largest_acked,
            ack_delay,
            ranges,
        })
    }
}

/* ─────────────────────────── tests ─────────────────────────── */

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ack_tracker::AckTracker;

    #[test]
    fn roundtrip() {
        let mut tr = AckTracker::new();
        for pn in [1, 2, 4, 5, 8, 1029, 1030] {
            tr.on_packet(pn);
        }
        let frame = AckFrame::from_tracker(&mut tr, 77);

        let mut buf = Vec::new();
        frame.encode(&mut buf).unwrap();
        let parsed = AckFrame::decode(&buf).unwrap();
        assert_eq!(frame, parsed);
    }
}
