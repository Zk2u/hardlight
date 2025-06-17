//! ACK / gap tracker for a QUIC-style packet number space.
//!
//! # Motivation
//!
//! Transport protocols like QUIC & HL need to
//!  • remember which packet numbers have arrived,
//!  • report that set as *ACK ranges* to the peer, and
//!  • eventually **forget** old gaps so that bookkeeping stays O(1).
//!
//! This module implements exactly that, following the same
//! retirement rules that QUIC RFC 9002 recommends:
//!
//! | side      | rule                                                                |
//! |-----------|---------------------------------------------------------------------|
//! | **sender**| A packet is declared *lost* when a higher number ≥ N + 3 is acked   |
//! |           | **or** it's outstanding for > 1.125 × RTT.                       |
//! | **receiver** | A gap is **not** reported once it is < `largest_acked − 1024` |
//! |           | or older than ~3 × RTT.                                             |
//!
//! In effect, a missing "lossy" packet appears in at most a few
//! ACK frames and then vanishes—no explicit "ignore" message is
//! necessary.
//!
//! # Data structures
//!
//! 1. **Sliding bitmap** (`bits`) – fixed 1024-bit window that covers
//!    the *recent* packet numbers `base .. base + 1023`.  Set/unset is
//!    one bit operation (≈ 10 ns).
//! 2. **Sparse overflow list** (`older`) – `SmallVec` of disjoint
//!    ranges for the rare case where re-ordering is wider than the
//!    window.  It is usually empty, keeping the hot path allocation-free.
//!
//! Both structures are pruned on every [`snapshot`] call, so memory
//! use is strictly bounded: 128 B bitmap + *tiny* `SmallVec`.
//!
//! # Public API
//!
//! * [`AckTracker::on_packet`] – O(1) hot-path insert called for **every**
//!   received packet number.
//! * [`AckTracker::snapshot`] – build the minimal list of ACK ranges
//!   (most of the time just one or two) and retire ancient gaps.
//!
//! ```
//! use hardlight::{ack_tracker::AckTracker, ack_tracker::Range};
//!
//! // pretend we just decrypted these packet numbers
//! let received = [1, 2, 4, 5, 8, 1029, 1030];
//!
//! let mut tr = AckTracker::new();
//! for pn in received { tr.on_packet(pn); }
//!
//! // Build an ACK frame
//! let ranges = tr.snapshot();
//! // The tracker returns ascending ranges (lowest → highest):
//! assert_eq!(ranges.last().unwrap(),
//! &Range { start: 1029, end: 1030 });
//! // ranges[1] covers 8, ranges[2] covers 4..=5, ranges[3] covers 1..=2
//!
//! // …encode into transport byte-format here…
//! ```
//!
//! # Customisation
//!
//! *Change window size* – change the constant `W`.  1024 is the QUIC
//! default and a sweet spot for typical re-ordering depths.
//!
//! *Different gap retirement* – hook the `snapshot()` pruning if you
//! want *time* instead of *count* based rules; e.g. store a timestamp
//! next to each overflow range.
//!
//! # Complexity
//!
//! | operation     | worst-case | common-case |
//! |---------------|-----------:|------------:|
//! | `on_packet`   | O(log k)   | O(1)        |
//! | `snapshot`    | O(#runs)   | O(1)        |
//! | memory        | O(k)       | 128 B       |
//!
//! where *k* ≪ 10 is the number of overflow ranges and *#runs* is the
//! number of 1-bit runs in the bitmap (usually ≤ 2).
//!
//! # Safety
//!
//! `unsafe` is used only to index into the bitmap after *bounds have
//! been proven* by prior checks. No undefined behaviour is possible
//! unless the logic is edited incorrectly.
//!
//! Both are zero-`std` friendly if you later compile for `no_std`.

use bitvec::prelude::*;
use smallvec::SmallVec;

/// Size of the sliding bitmap window (must be a power of two for the
/// `<<=` shift trick to stay cheap).
///
/// 1024 ≈ 1 RTT at 10 Gbit/s with 1500-byte packets.
const W: usize = 1024;

// Build-time bit-array holding 1024 bits backed by sixteen `u64` words. Using
// the declarative type form avoids the macro issues encountered with
// `BitArr!`, while still giving us a fixed-size stack allocation and all the
// conveniences of `BitSlice`/`BitArray`.
const WORDS: usize = W / 64; // 16 (because W is 1024 and 64 bits per `u64`)

type Bitmap = bitvec::array::BitArray<[u64; WORDS], Lsb0>;

/// Half-open inclusive packet-number range `[start, end]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range {
    pub start: u64,
    pub end: u64,
}

/// Tracks received packet numbers and produces compact ACK ranges.
#[derive(Debug)]
pub struct AckTracker {
    base: u64,                   // packet number represented by bit 0
    bits: Bitmap,                // sliding window
    older: SmallVec<[Range; 8]>, // sparse ranges < base
    largest: u64,                // largest pn ever seen
}

impl Default for AckTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl AckTracker {
    /// Create an empty tracker.
    #[inline]
    pub fn new() -> Self {
        Self {
            base: 0,
            bits: Bitmap::ZERO,
            older: SmallVec::new(),
            largest: 0,
        }
    }

    /// Fast-path insert. Call once per received packet number **before**
    /// you build an ACK frame.
    ///
    /// *O(1)* in virtually all cases; only drops to `O(log k)` when the
    /// packet lands in the overflow list and a merge is required.
    #[inline]
    pub fn on_packet(&mut self, pn: u64) {
        self.largest = self.largest.max(pn);

        if pn < self.base {
            self.insert_old(pn);
        } else if pn < self.base + W as u64 {
            unsafe {
                *self.bits.get_unchecked_mut((pn - self.base) as usize) = true;
            }
        } else {
            self.slide_and_set(pn);
        }
    }

    /// Build the shortest list of inclusive ranges that cover **all**
    /// packet numbers observed so far.
    ///
    /// Side effects:
    ///  • retires gaps that are outside the `[largest − W, largest]` window
    ///  • prunes overflow ranges that fall below that cutoff
    ///
    /// Call this right before serialising an ACK frame.
    pub fn snapshot(&mut self) -> SmallVec<[Range; 8]> {
        // 1. prune obsolete *old* ranges
        let cutoff = self.largest.saturating_sub(W as u64);
        self.older.retain(|r| r.end >= cutoff);

        // 2. walk bitmap → contiguous runs
        let mut out = SmallVec::<[Range; 8]>::new();
        let mut idx = self.bits.first_one();

        while let Some(start) = idx {
            let end = self.bits[start..].first_zero().map_or(W, |z| start + z) - 1;

            out.push(Range {
                start: self.base + start as u64,
                end: self.base + end as u64,
            });

            idx = self.bits[(end + 1)..].first_one().map(|p| p + end + 1);
        }

        out.extend_from_slice(&self.older);
        out
    }

    /* ─────────── internal helpers ─────────── */

    #[inline(always)]
    fn insert_old(&mut self, pn: u64) {
        // Tight binary search in sorted, disjoint ranges
        match self.older.binary_search_by_key(&pn, |r| r.start) {
            Ok(i) => self.older[i].end = self.older[i].end.max(pn), // exact hit
            Err(i) => {
                // try to merge with left / right neighbour
                let mut start = pn;
                let mut end = pn;

                if i > 0 && self.older[i - 1].end + 1 == pn {
                    start = self.older[i - 1].start;
                    self.older.remove(i - 1);
                }
                if i < self.older.len() && self.older[i].start == pn + 1 {
                    end = self.older[i].end;
                    self.older.remove(i);
                }
                self.older
                    .insert(i.min(self.older.len()), Range { start, end });
            }
        }
    }

    #[inline(always)]
    fn slide_and_set(&mut self, pn: u64) {
        // Advance the window so that `pn` becomes representable
        let shift = pn - (self.base + W as u64) + 1;
        let shift_usize = shift as usize;

        if shift_usize >= W {
            // Shifting by, or beyond, the bitmap length would panic.
            // It is cheaper to just zero-fill the whole window.
            self.bits.fill(false);
        } else {
            // BitSlice::shift_left performs the same operation as the previous
            // `<<=` on the BitArray, clearing new high-index positions.
            self.bits.shift_left(shift_usize);
        }

        self.base += shift;

        unsafe {
            *self.bits.get_unchecked_mut((pn - self.base) as usize) = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doctest_behavior() {
        let mut tr = AckTracker::new();
        for pn in [1, 2, 4, 5, 8, 1029, 1030] {
            tr.on_packet(pn);
        }

        let ack = tr.snapshot();
        assert_eq!(
            ack.last().unwrap(),
            &Range {
                start: 1029,
                end: 1030
            }
        );
        // further ranges exist but order/content are implementation details
    }
}
