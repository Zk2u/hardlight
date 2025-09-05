use crate::ack_frame::AckFrame;
use crate::proto::MIN_ENVELOPE_SIZE;
use crate::varint::{VarintEncodingError, decode_varint, encode_varint};

/// Envelope data that can be written to or read from a buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Envelope<'a> {
    Ack {
        seq_no: u64,
        frame: AckFrame,
    },
    Datagram {
        seq_no: u64,
        payload: &'a [u8],
    },
    StreamPayload {
        seq_no: u64,
        stream_id: u64,
        payload: &'a [u8],
    },
}

/// Errors that can occur when reading an envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadError {
    /// Buffer is too small to contain a valid envelope
    BufferTooSmall,
    /// Payload length exceeds remaining buffer size
    InvalidPayloadLength { stated: usize, available: usize },
    /// Failed to decode varint
    VarintDecodeFailed,
    /// Failed to decode ACK frame
    AckDecodeFailed,
}

/// Errors that can occur when writing an envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteError {
    /// Payload exceeds 14-bit length limit (16383 bytes)
    PayloadExceedsProtocolLimit { payload_size: usize },
    /// Varint value exceeds maximum (2^62 - 1)
    VarintTooBig { thing: &'static str },
    /// ACK frame encoding failed
    NotEnoughSpaceForAck,
    /// Buffer was below [`MIN_ENVELOPE_SIZE`]
    BufTooSmall,
}

// impl From<TooBig> for WriteError {
//     fn from(_: TooBig) -> Self {
//         WriteError::VarintTooBig
//     }
// }

impl<'a> Envelope<'a> {
    /// Create a new ACK envelope.
    pub fn new_ack(seq_no: u64, frame: AckFrame) -> Self {
        Envelope::Ack { seq_no, frame }
    }

    /// Create a new datagram envelope.
    pub fn new_datagram(seq_no: u64, payload: &'a [u8]) -> Self {
        Envelope::Datagram { seq_no, payload }
    }

    /// Create a new stream payload envelope.
    pub fn new_stream_payload(seq_no: u64, stream_id: u64, payload: &'a [u8]) -> Self {
        Envelope::StreamPayload {
            seq_no,
            stream_id,
            payload,
        }
    }

    /// Write an envelope to a buffer.
    ///
    /// # Format
    /// - Byte 0: [ack_bit][datagram_bit][6 high bits of length]
    /// - Byte 1: [8 low bits of length]
    /// - Varint: sequence number
    /// - If payload && !datagram: varint stream_id
    /// - Payload data
    /// - Padding (0xDE) to fill remaining space
    ///
    /// # Arguments
    /// - `envelope`: The envelope contents to write
    /// - `buf`: Buffer (already sized as MTU - ZFP header - AES tag)
    ///
    /// # Returns
    /// The number of payload bytes successfully written. For large payloads that
    /// don't fit in the buffer, only the bytes that fit are written and returned.
    pub fn write(envelope: &Envelope, buf: &mut [u8]) -> Result<usize, WriteError> {
        let total_size = buf.len();

        if total_size < MIN_ENVELOPE_SIZE {
            return Err(WriteError::BufTooSmall);
        }

        // Determine flags based on envelope type
        let is_ack = matches!(envelope, Envelope::Ack { .. });
        let is_datagram = matches!(envelope, Envelope::Datagram { .. });

        // Skip flag bytes for now, we'll write them after we know the length
        buf[0] = 0;
        buf[1] = 0;
        let mut offset = 2;

        // Extract and write sequence number
        let seq_no = match envelope {
            Envelope::Ack { seq_no, .. } => *seq_no,
            Envelope::Datagram { seq_no, .. } => *seq_no,
            Envelope::StreamPayload { seq_no, .. } => *seq_no,
        };
        let seq_bytes = encode_varint(seq_no, &mut buf[offset..]).map_err(|e| match e {
            VarintEncodingError::TooBig => WriteError::VarintTooBig { thing: "seq no" },
            VarintEncodingError::InsufficientSpace => {
                unreachable!("we checked min envelope size earlier")
            }
        })?;
        offset += seq_bytes;

        // Write stream ID if needed
        if let Envelope::StreamPayload { stream_id, .. } = envelope {
            let stream_bytes =
                encode_varint(*stream_id, &mut buf[offset..]).map_err(|e| match e {
                    VarintEncodingError::TooBig => WriteError::VarintTooBig { thing: "stream id" },
                    VarintEncodingError::InsufficientSpace => {
                        unreachable!("we checked min envelope size earlier")
                    }
                })?;
            offset += stream_bytes;
        }

        // Calculate header size and handle payload
        let header_end = offset;

        let payload_len = match envelope {
            Envelope::Ack { frame, .. } => {
                // Encode ACK frame directly into buffer
                let ack_bytes = frame.encode(&mut buf[offset..]).map_err(|e| match e {
                    VarintEncodingError::TooBig => WriteError::VarintTooBig { thing: "ack frame" },
                    VarintEncodingError::InsufficientSpace => WriteError::NotEnoughSpaceForAck,
                })?;
                offset += ack_bytes;
                ack_bytes
            }
            Envelope::Datagram { payload, .. } | Envelope::StreamPayload { payload, .. } => {
                // Calculate how many bytes we can actually write
                let available_space = total_size.saturating_sub(header_end);
                let bytes_to_write = payload.len().min(available_space).min(0x3FFF);

                // Copy as much payload data as fits
                buf[offset..offset + bytes_to_write].copy_from_slice(&payload[..bytes_to_write]);
                offset += bytes_to_write;
                bytes_to_write
            }
        };

        // Note: payload_len is already capped at 0x3FFF in the match above

        // Now write the flags and length at the beginning
        // Byte 0: [ack_bit][datagram_bit][6 high bits of length]
        let flags = if is_ack {
            0x80 | ((payload_len >> 8) as u8 & 0x3F) // ack_bit = 1
        } else if is_datagram {
            0x40 | ((payload_len >> 8) as u8 & 0x3F) // ack_bit = 0, datagram_bit = 1
        } else {
            (payload_len >> 8) as u8 & 0x3F // ack_bit = 0, datagram_bit = 0
        };

        buf[0] = flags;
        buf[1] = (payload_len & 0xFF) as u8; // 8 low bits of length

        // Pad the rest with 0xDE
        buf[offset..total_size].fill(0xDE);

        Ok(payload_len)
    }

    /// Read an envelope from a buffer.
    ///
    /// Returns the parsed envelope data and the total number of bytes consumed
    /// (including padding). Payload references point into the original buffer.
    ///
    /// # Arguments
    /// - `buf`: Buffer containing the envelope (without ZFP header or AES tag)
    pub fn read(buf: &'_ [u8]) -> Result<(Envelope<'_>, usize), ReadError> {
        if buf.len() < 2 {
            return Err(ReadError::BufferTooSmall);
        }

        // Parse flags and length
        let flags = buf[0];
        let is_ack = (flags & 0x80) != 0;
        let is_datagram = (flags & 0x40) != 0;
        let length_high = (flags & 0x3F) as usize;
        let length_low = buf[1] as usize;
        let payload_len = (length_high << 8) | length_low;

        let mut offset = 2;

        // Decode sequence number
        let (seq_no, size) = decode_varint(&buf[offset..]).ok_or(ReadError::VarintDecodeFailed)?;
        offset += size.as_usize();

        // Handle different envelope types
        let envelope_data = if is_ack {
            // Decode ACK frame
            if offset + payload_len > buf.len() {
                return Err(ReadError::InvalidPayloadLength {
                    stated: payload_len,
                    available: buf.len() - offset,
                });
            }

            let ack_frame = AckFrame::decode(&buf[offset..offset + payload_len])
                .ok_or(ReadError::AckDecodeFailed)?;

            Envelope::Ack {
                seq_no,
                frame: ack_frame,
            }
        } else if is_datagram {
            // Datagram: no stream ID
            if offset + payload_len > buf.len() {
                return Err(ReadError::InvalidPayloadLength {
                    stated: payload_len,
                    available: buf.len() - offset,
                });
            }

            let payload = &buf[offset..offset + payload_len];

            Envelope::Datagram { seq_no, payload }
        } else {
            // Stream payload: has stream ID
            let (stream_id, size) =
                decode_varint(&buf[offset..]).ok_or(ReadError::VarintDecodeFailed)?;
            offset += size.as_usize();

            if offset + payload_len > buf.len() {
                return Err(ReadError::InvalidPayloadLength {
                    stated: payload_len,
                    available: buf.len() - offset,
                });
            }

            let payload = &buf[offset..offset + payload_len];

            Envelope::StreamPayload {
                seq_no,
                stream_id,
                payload,
            }
        };

        // Find where padding ends (skip over 0xDE bytes)
        let total_consumed = buf.len(); // Assume entire buffer was for this envelope

        Ok((envelope_data, total_consumed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ack_tracker::{AckTracker, Range};

    #[test]
    fn roundtrip_ack() {
        let mut tracker = AckTracker::new();
        for pn in [1, 2, 5, 6, 10, 11, 12] {
            tracker.on_packet(pn);
        }
        let ack_frame = AckFrame::from_tracker(&mut tracker, 42);

        let envelope = Envelope::new_ack(123, ack_frame.clone());

        let mut buffer = vec![0u8; 1468]; // typical MTU - headers
        Envelope::write(&envelope, &mut buffer).expect("write failed");

        let (read_envelope, bytes_consumed) = Envelope::read(&buffer).expect("read failed");
        assert_eq!(bytes_consumed, buffer.len());

        match read_envelope {
            Envelope::Ack { seq_no, frame } => {
                assert_eq!(seq_no, 123);
                assert_eq!(frame, ack_frame);
            }
            _ => panic!("Expected ACK envelope"),
        }
    }

    #[test]
    fn roundtrip_datagram() {
        let payload_data = b"Hello, datagram world!";
        let envelope = Envelope::new_datagram(456, payload_data);

        let mut buffer = vec![0u8; 128]; // minimum MTU
        Envelope::write(&envelope, &mut buffer).expect("write failed");

        let (read_envelope, bytes_consumed) = Envelope::read(&buffer).expect("read failed");
        assert_eq!(bytes_consumed, buffer.len());

        match read_envelope {
            Envelope::Datagram { seq_no, payload } => {
                assert_eq!(seq_no, 456);
                assert_eq!(payload, payload_data);
            }
            _ => panic!("Expected Datagram envelope"),
        }
    }

    #[test]
    fn roundtrip_stream_payload() {
        let payload_data = b"Stream data goes here";
        let envelope = Envelope::new_stream_payload(789, 42, payload_data);

        let mut buffer = vec![0u8; 256];
        Envelope::write(&envelope, &mut buffer).expect("write failed");

        let (read_envelope, bytes_consumed) = Envelope::read(&buffer).expect("read failed");
        assert_eq!(bytes_consumed, buffer.len());

        match read_envelope {
            Envelope::StreamPayload {
                seq_no,
                stream_id,
                payload,
            } => {
                assert_eq!(seq_no, 789);
                assert_eq!(stream_id, 42);
                assert_eq!(payload, payload_data);
            }
            _ => panic!("Expected StreamPayload envelope"),
        }
    }

    #[test]
    fn large_sequence_numbers() {
        // Test with maximum varint values
        let large_seq_no = (1u64 << 62) - 1;
        let large_stream_id = (1u64 << 40) - 1;
        let payload_data = b"test";

        let envelope = Envelope::new_stream_payload(large_seq_no, large_stream_id, payload_data);

        let mut buffer = vec![0u8; 256];
        Envelope::write(&envelope, &mut buffer).expect("write failed");

        let (read_envelope, _) = Envelope::read(&buffer).expect("read failed");

        match read_envelope {
            Envelope::StreamPayload {
                seq_no,
                stream_id,
                payload,
            } => {
                assert_eq!(seq_no, large_seq_no);
                assert_eq!(stream_id, large_stream_id);
                assert_eq!(payload, payload_data);
            }
            _ => panic!("Expected StreamPayload envelope"),
        }
    }

    #[test]
    fn padding_verification() {
        // Verify that padding is correctly written as 0xDE
        let payload_data = b"short";
        let envelope = Envelope::new_datagram(1, payload_data);

        let mut buffer = vec![0u8; 128];
        Envelope::write(&envelope, &mut buffer).expect("write failed");

        // Find where payload ends (2 bytes flags + varint seq_no + payload)
        // For seq_no = 1 (1 byte varint), total header is 3 bytes
        let header_and_payload_size = 2 + 1 + payload_data.len(); // 8 bytes

        // Check that padding starts after payload and is all 0xDE
        for i in header_and_payload_size..buffer.len() {
            assert_eq!(buffer[i], 0xDE, "Padding at position {} is not 0xDE", i);
        }
    }

    #[test]
    fn payload_truncation() {
        let huge_payload = vec![0x42u8; 16384]; // Exceeds 14-bit max (16383)
        let envelope = Envelope::new_datagram(1, &huge_payload);

        let mut buffer = vec![0u8; 20000];
        let result = Envelope::write(&envelope, &mut buffer);

        // Should succeed but only write 16383 bytes (14-bit max)
        assert_eq!(result.unwrap(), 16383);

        // Verify we can read back the truncated payload
        let (read_envelope, _) = Envelope::read(&buffer).expect("read failed");
        match read_envelope {
            Envelope::Datagram { payload, .. } => {
                assert_eq!(payload.len(), 16383);
                assert!(payload.iter().all(|&b| b == 0x42));
            }
            _ => panic!("Expected Datagram"),
        }
    }

    #[test]
    fn buffer_too_small_for_payload() {
        let payload_data = vec![0x42u8; 100];
        let envelope = Envelope::new_datagram(1, &payload_data);

        let mut buffer = vec![0u8; 50]; // Too small for full payload
        let result = Envelope::write(&envelope, &mut buffer);

        // Should succeed but write less than requested
        let bytes_written = result.unwrap();
        assert!(bytes_written < 100);

        // Verify we can read back the truncated payload
        let (read_envelope, _) = Envelope::read(&buffer).expect("read failed");
        match read_envelope {
            Envelope::Datagram { payload, .. } => {
                assert_eq!(payload.len(), bytes_written);
                assert!(payload.iter().all(|&b| b == 0x42));
            }
            _ => panic!("Expected Datagram"),
        }
    }

    #[test]
    fn empty_payload() {
        // Test with empty payloads
        let envelope = Envelope::new_datagram(999, b"");

        let mut buffer = vec![0u8; 128];
        Envelope::write(&envelope, &mut buffer).expect("write failed");

        let (read_envelope, _) = Envelope::read(&buffer).expect("read failed");

        match read_envelope {
            Envelope::Datagram { seq_no, payload } => {
                assert_eq!(seq_no, 999);
                assert_eq!(payload, b"");
            }
            _ => panic!("Expected Datagram envelope"),
        }
    }

    #[test]
    fn complex_ack_with_multiple_ranges() {
        // Create an ACK frame with multiple disjoint ranges
        // ACK frame expects ranges in descending order (highest packet numbers first)
        let mut ranges = smallvec::SmallVec::<[Range; 8]>::new();
        ranges.push(Range {
            start: 100,
            end: 105,
        });
        ranges.push(Range { start: 90, end: 95 });
        ranges.push(Range { start: 80, end: 82 });
        ranges.push(Range { start: 70, end: 70 });

        // Ranges are already in descending order

        let ack_frame = AckFrame {
            largest_acked: 105,
            ack_delay: 12345,
            ranges,
        };

        let envelope = Envelope::new_ack(555, ack_frame.clone());

        let mut buffer = vec![0u8; 512];
        Envelope::write(&envelope, &mut buffer).expect("write failed");

        let (read_envelope, _) = Envelope::read(&buffer).expect("read failed");

        match read_envelope {
            Envelope::Ack { seq_no, frame } => {
                assert_eq!(seq_no, 555);
                assert_eq!(frame.largest_acked, ack_frame.largest_acked);
                assert_eq!(frame.ack_delay, ack_frame.ack_delay);
                assert_eq!(frame.ranges.len(), ack_frame.ranges.len());
                for (a, b) in frame.ranges.iter().zip(ack_frame.ranges.iter()) {
                    assert_eq!(a, b);
                }
            }
            _ => panic!("Expected ACK envelope"),
        }
    }

    #[test]
    fn all_envelope_types_in_sequence() {
        // Test writing and reading different envelope types to ensure
        // the flag bits are correctly handled

        let test_cases: Vec<(Envelope, &str)> = vec![
            (
                Envelope::new_ack(
                    1,
                    AckFrame {
                        largest_acked: 10,
                        ack_delay: 5,
                        ranges: smallvec::smallvec![Range { start: 8, end: 10 }],
                    },
                ),
                "ACK",
            ),
            (Envelope::new_datagram(2, b"datagram"), "Datagram"),
            (
                Envelope::new_stream_payload(3, 100, b"stream"),
                "StreamPayload",
            ),
        ];

        for (envelope, expected_type) in test_cases {
            let mut buffer = vec![0u8; 256];
            Envelope::write(&envelope, &mut buffer).expect("write failed");

            let (read_envelope, _) = Envelope::read(&buffer).expect("read failed");

            match (&envelope, &read_envelope) {
                (Envelope::Ack { .. }, Envelope::Ack { .. }) => {}
                (Envelope::Datagram { .. }, Envelope::Datagram { .. }) => {}
                (Envelope::StreamPayload { .. }, Envelope::StreamPayload { .. }) => {}
                _ => panic!("Type mismatch for {}", expected_type),
            }
        }
    }
}
