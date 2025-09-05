/// Maximum value that can be encoded as a QUIC varint (2^62 - 1).
pub const VARINT_MAX: u64 = (1 << 62) - 1;

/// Trait for types that can be encoded as a varint.
pub trait ToU64 {
    /// Convert to u64 for varint encoding.
    fn to_u64(&self) -> u64;
}

impl<T> ToU64 for T
where
    T: Into<u64> + Copy,
{
    fn to_u64(&self) -> u64 {
        (*self).into()
    }
}

/// Size of a decoded varint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VarintSize {
    One = 1,
    Two = 2,
    Four = 4,
    Eight = 8,
}

impl VarintSize {
    /// Get the size as a usize.
    #[inline]
    pub fn as_usize(self) -> usize {
        self as usize
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VarintEncodingError {
    /// Error indicating that a value is above the maximum varint value (2^62 - 1).
    TooBig,
    /// Error indicating insufficient space in buffer for encoding.
    InsufficientSpace,
}

/// Encodes a QUIC variable-length integer directly into a byte slice.
///
/// Returns the number of bytes written, or an error if the value is too big
/// or there's insufficient space in the buffer.
#[inline]
pub fn encode_varint<V: ToU64>(v: V, buf: &mut [u8]) -> Result<usize, VarintEncodingError> {
    let v = v.to_u64();
    if v > VARINT_MAX {
        return Err(VarintEncodingError::TooBig);
    }

    match v {
        0..=0x3f => {
            if buf.is_empty() {
                return Err(VarintEncodingError::InsufficientSpace);
            }
            buf[0] = v as u8;
            Ok(1)
        }
        0x40..=0x3fff => {
            if buf.len() < 2 {
                return Err(VarintEncodingError::InsufficientSpace);
            }
            buf[0] = 0x40 | ((v >> 8) as u8);
            buf[1] = (v & 0xff) as u8;
            Ok(2)
        }
        0x4000..=0x3fff_ffff => {
            if buf.len() < 4 {
                return Err(VarintEncodingError::InsufficientSpace);
            }
            buf[0] = 0x80 | ((v >> 24) as u8);
            buf[1] = (v >> 16) as u8;
            buf[2] = (v >> 8) as u8;
            buf[3] = (v & 0xff) as u8;
            Ok(4)
        }
        _ => {
            if buf.len() < 8 {
                return Err(VarintEncodingError::InsufficientSpace);
            }
            buf[0] = 0xc0 | ((v >> 56) as u8);
            buf[1] = (v >> 48) as u8;
            buf[2] = (v >> 40) as u8;
            buf[3] = (v >> 32) as u8;
            buf[4] = (v >> 24) as u8;
            buf[5] = (v >> 16) as u8;
            buf[6] = (v >> 8) as u8;
            buf[7] = (v & 0xff) as u8;
            Ok(8)
        }
    }
}

/// Decodes a varint and returns `(value, bytes_consumed)`.
#[inline]
pub fn decode_varint(buf: &[u8]) -> Option<(u64, VarintSize)> {
    let first = *buf.first()?;
    match first >> 6 {
        0b00 => Some((first as u64, VarintSize::One)),
        0b01 => {
            let v = ((first as u64 & 0x3f) << 8) | *buf.get(1)? as u64;
            Some((v, VarintSize::Two))
        }
        0b10 => {
            let v = ((first as u64 & 0x3f) << 24)
                | (*buf.get(1)? as u64) << 16
                | (*buf.get(2)? as u64) << 8
                | *buf.get(3)? as u64;
            Some((v, VarintSize::Four))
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
            Some((v, VarintSize::Eight))
        }
        _ => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_codec() {
        for &v in &[0, 63, 64, 1234, 0x3fff, 0x4000, 1 << 32, (1 << 62) - 1] {
            let mut buf = Vec::new();
            encode_varint(v, &mut buf).unwrap();
            let (got, n) = decode_varint(&buf).unwrap();
            assert_eq!(got, v);
            assert_eq!(n.as_usize(), buf.len());
        }
    }

    #[test]
    fn varint_overflow() {
        let mut buf = Vec::new();
        assert!(encode_varint(VARINT_MAX, &mut buf).is_ok());
        assert!(encode_varint(VARINT_MAX + 1, &mut buf).is_err());
    }

    #[test]
    fn varint_different_types() {
        let mut buf = Vec::new();

        // Test with different integer types
        encode_varint(42u8, &mut buf).unwrap();
        encode_varint(1000u16, &mut buf).unwrap();
        encode_varint(100000u32, &mut buf).unwrap();
        encode_varint(1000000u64, &mut buf).unwrap();

        // Verify we can decode them all
        let mut cursor = &buf[..];
        for expected in &[42u64, 1000, 100000, 1000000] {
            let (val, size) = decode_varint(cursor).unwrap();
            assert_eq!(val, *expected);
            cursor = &cursor[size.as_usize()..];
        }
    }
}
