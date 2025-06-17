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

use crate::ack_tracker::AckTracker;
pub use crate::ack_tracker::Range; // re-export for convenience

/* ───────────────────────── Varint codec ───────────────────────── */

/// Encodes a QUIC variable-length integer into `out`.
#[inline]
pub fn encode_varint(v: u64, out: &mut Vec<u8>) {
    match v {
        0..=0x3f => out.push(v as u8), // 00xxxxxx
        0x40..=0x3fff => {
            out.extend_from_slice(&[
                0x40 | ((v >> 8) as u8), // 01xxxxxx
                (v & 0xff) as u8,
            ]);
        }
        0x4000..=0x3fff_ffff => {
            out.extend_from_slice(&[
                0x80 | ((v >> 24) as u8), // 10xxxxxx
                ((v >> 16) as u8),
                ((v >> 8) as u8),
                (v & 0xff) as u8,
            ]);
        }
        _ => {
            out.extend_from_slice(&[
                0xc0 | ((v >> 56) as u8), // 11xxxxxx
                ((v >> 48) as u8),
                ((v >> 40) as u8),
                ((v >> 32) as u8),
                ((v >> 24) as u8),
                ((v >> 16) as u8),
                ((v >> 8) as u8),
                (v & 0xff) as u8,
            ]);
        }
    }
}

/// Decodes a varint and returns `(value, bytes_consumed)`.
#[inline]
pub fn decode_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    match first >> 6 {
        0b00 => Some((first as u64, 1)),
        0b01 => {
            let v = ((first as u64 & 0x3f) << 8) | *buf.get(1)? as u64;
            Some((v, 2))
        }
        0b10 => {
            let v = ((first as u64 & 0x3f) << 24)
                | (*buf.get(1)? as u64) << 16
                | (*buf.get(2)? as u64) << 8
                | *buf.get(3)? as u64;
            Some((v, 4))
        }
        0b11 => {
            let v = ((first as u64 & 0x3f) << 56)
                | (*buf.get(1)? as u64) << 48
                | (*buf.get(2)? as u64) << 40
                | (*buf.get(3)? as u64) << 32
                | (*buf.get(4)? as u64) << 24
                | (*buf.get(5)? as u64) << 16
                | (*buf.get(6)? as u64) << 8
                | *buf.get(7)? as u64;
            Some((v, 8))
        }
        _ => unreachable!(),
    }
}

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

    /// Append the wire representation to `out`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        encode_varint(self.largest_acked, out);
        encode_varint(self.ack_delay, out);
        encode_varint((self.ranges.len() - 1) as u64, out);

        // first range finishes at largest_acked
        let first_len = self.largest_acked - self.ranges[0].start;
        encode_varint(first_len, out);

        for win in self.ranges.windows(2) {
            let prev = &win[0]; // higher packet numbers
            let curr = &win[1];
            let gap = prev.start - curr.end - 1;
            let len = curr.end - curr.start;
            encode_varint(gap, out);
            encode_varint(len, out);
        }
    }

    /* ─────────────── de-serialisation ─────────────── */

    /// Parse an ACK frame. Returns `None` on malformed input.
    pub fn decode(mut buf: &[u8]) -> Option<Self> {
        let (largest_acked, n) = decode_varint(buf)?;
        buf = &buf[n..];

        let (ack_delay, n) = decode_varint(buf)?;
        buf = &buf[n..];

        let (range_cnt, n) = decode_varint(buf)?;
        let ranges_total = range_cnt as usize + 1;
        buf = &buf[n..];

        let (first_len, n) = decode_varint(buf)?;
        buf = &buf[n..];

        let mut ranges = SmallVec::<[Range; 8]>::with_capacity(ranges_total);
        let mut end = largest_acked;
        let mut start = end - first_len;
        ranges.push(Range { start, end });

        for _ in 1..ranges_total {
            let (gap, n) = decode_varint(buf)?;
            buf = &buf[n..];
            let (len, n) = decode_varint(buf)?;
            buf = &buf[n..];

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
        frame.encode(&mut buf);
        let parsed = AckFrame::decode(&buf).unwrap();
        assert_eq!(frame, parsed);
    }

    #[test]
    fn varint_codec() {
        for &v in &[0, 63, 64, 1234, 0x3fff, 0x4000, 1 << 32, (1 << 62) - 1] {
            let mut buf = Vec::new();
            encode_varint(v, &mut buf);
            let (got, n) = decode_varint(&buf).unwrap();
            assert_eq!(got, v);
            assert_eq!(n, buf.len());
        }
    }
}
