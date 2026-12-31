//! `FARS` binary serialization primitives for Logi Options+ Flow LAN.
//!
//! Fixed-width integers are big-endian. Variable-length unsigned integers
//! (`SizeT`) use the little-endian prefix-varint encoding where the index of
//! the lowest set bit in the first byte gives the byte width (`1..=8`).

use thiserror::Error;

/// Four-byte magic prefix of every `Serializable` envelope (`"FARS"`).
pub const FARS_MAGIC: [u8; 4] = *b"FARS";

/// Standard allocator name written inside wire `Buffer` values.
pub const DEFAULT_ALLOCATOR_NAME: &str = "DefaultAllocator";

/// Maximum accepted `Serializable` `type_name` length in bytes.
pub const MAX_TYPE_NAME_LEN: usize = 64;

/// Maximum accepted `host_id` length in bytes on receive.
pub const MAX_HOST_ID_LEN: usize = 255;

/// Maximum `SizeT` value emitted in the 1..=8-byte prefix-varint form (`2^56 - 1`).
pub const MAX_PREFIX_SIZE_T: u64 = (1u64 << 56) - 1;

/// Endianness tag carried by a wire `Buffer`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BufferEndianness {
    /// Unknown endianness (`0`).
    Unknown,
    /// Little-endian (`1`), used in device master key derivation preimages.
    Little,
    /// Big-endian (`2`), used in session packet wrappers.
    Big,
    /// Any other raw tag value accepted on receive.
    Other(u8),
}

impl BufferEndianness {
    /// Converts this endianness tag to its single wire byte.
    #[must_use]
    pub const fn to_wire(self) -> u8 {
        match self {
            Self::Unknown => 0,
            Self::Little => 1,
            Self::Big => 2,
            Self::Other(raw) => raw,
        }
    }

    /// Parses a raw wire byte into a [`BufferEndianness`].
    #[must_use]
    pub const fn from_wire(raw: u8) -> Self {
        match raw {
            0 => Self::Unknown,
            1 => Self::Little,
            2 => Self::Big,
            other => Self::Other(other),
        }
    }
}

/// Errors returned when encoding or decoding `FARS` wire structures.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum FarsError {
    /// The input slice ended before the expected field could be read.
    #[error("unexpected end of FARS input (needed {needed} bytes, {remaining} remaining)")]
    UnexpectedEof {
        /// Number of bytes required.
        needed: usize,
        /// Number of bytes remaining in the slice.
        remaining: usize,
    },
    /// A `SizeT` value exceeded the 56-bit prefix-varint range on encode.
    #[error("SizeT value {0} exceeds 56-bit prefix-varint maximum")]
    SizeTOverflow(u64),
    /// A decoded length could not fit in `usize` on this platform.
    #[error("length {0} overflows platform usize")]
    LengthOverflow(u64),
    /// A wire string was not valid UTF-8.
    #[error("invalid UTF-8 in FARS string")]
    InvalidUtf8,
    /// A wire boolean byte was neither `0` nor `1`.
    #[error("invalid boolean byte {0:#04x} (expected 0 or 1)")]
    InvalidBool(u8),
    /// A wire `Buffer` had inconsistent `read_offset`, `write_offset`, or `length`.
    #[error(
        "invalid FARS buffer bounds (read_offset={read_offset}, write_offset={write_offset}, length={length})"
    )]
    InvalidBufferBounds {
        /// Decoded `read_offset`.
        read_offset: usize,
        /// Decoded `write_offset`.
        write_offset: usize,
        /// Decoded total `length`.
        length: usize,
    },
    /// The four-byte envelope magic did not equal `"FARS"`.
    #[error("invalid FARS magic {0:02x?}")]
    InvalidMagic([u8; 4]),
    /// A `Serializable` envelope carried an overly long `type_name`.
    #[error("FARS type_name length {len} exceeds maximum {max}")]
    TypeNameTooLong {
        /// Decoded byte length.
        len: usize,
        /// Maximum allowed length.
        max: usize,
    },
    /// A known `Serializable` body had unconsumed trailing bytes.
    #[error("FARS body had {0} unconsumed trailing bytes")]
    TrailingBytes(usize),
    /// An unexpected `Serializable` type name or version was encountered.
    #[error("unexpected FARS type {type_name:?} v{version}")]
    UnexpectedType {
        /// Wire type name.
        type_name: String,
        /// Wire version number.
        version: u16,
    },
}

/// A decoded wire `Buffer`, retaining only the active `read_offset..write_offset`
/// payload slice and discarding any trailing slack bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedBuffer {
    /// Endianness tag carried by the buffer header.
    pub endianness: BufferEndianness,
    /// Allocator name carried by the buffer header.
    pub allocator_name: String,
    /// Active payload bytes (`data[read_offset..write_offset]`).
    pub data: Vec<u8>,
}

/// A decoded `FARS` `Serializable` envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SerializableEnvelope {
    /// Wire type name (for example `"PingPacket"`).
    pub type_name: String,
    /// Wire packet version.
    pub version: u16,
    /// Exact serialized body bytes.
    pub body: Vec<u8>,
}

impl SerializableEnvelope {
    /// Constructs a new envelope from its components.
    #[must_use]
    pub fn new(type_name: impl Into<String>, version: u16, body: Vec<u8>) -> Self {
        Self {
            type_name: type_name.into(),
            version,
            body,
        }
    }

    /// Encodes this envelope into a freshly allocated byte vector.
    pub fn encode(&self) -> Result<Vec<u8>, FarsError> {
        let mut writer = Writer::with_capacity(16 + self.type_name.len() + self.body.len());
        writer.write_envelope(&self.type_name, self.version, &self.body)?;
        Ok(writer.into_bytes())
    }

    /// Decodes one envelope from the complete slice, rejecting trailing bytes.
    pub fn decode_exact(bytes: &[u8]) -> Result<Self, FarsError> {
        let mut reader = Reader::new(bytes);
        let envelope = reader.read_envelope()?;
        reader.finish()?;
        Ok(envelope)
    }
}

/// Encodes an unsigned integer using the `FARS` prefix-varint `SizeT` layout.
pub fn encode_size_t(value: u64, out: &mut Vec<u8>) -> Result<(), FarsError> {
    if value > MAX_PREFIX_SIZE_T {
        return Err(FarsError::SizeTOverflow(value));
    }
    for n in 1u32..=8 {
        if value < (1u64 << (7 * n)) {
            let word = (value << n) | (1u64 << (n - 1));
            let bytes = word.to_le_bytes();
            out.extend_from_slice(&bytes[..n as usize]);
            return Ok(());
        }
    }
    Err(FarsError::SizeTOverflow(value))
}

/// Appending encoder for `FARS` wire primitives and envelopes.
#[derive(Clone, Debug, Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    /// Creates an empty writer.
    #[must_use]
    pub const fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Creates an empty writer with preallocated capacity.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity),
        }
    }

    /// Consumes the writer and returns the encoded bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    /// Returns the currently encoded byte slice.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    /// Appends a single byte.
    pub fn write_u8(&mut self, value: u8) {
        self.buf.push(value);
    }

    /// Appends a boolean encoded as `0` or `1`.
    pub fn write_bool(&mut self, value: bool) {
        self.buf.push(u8::from(value));
    }

    /// Appends a big-endian `u16`.
    pub fn write_u16(&mut self, value: u16) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    /// Appends a big-endian `u32`.
    pub fn write_u32(&mut self, value: u32) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    /// Appends a big-endian `i32`.
    pub fn write_i32(&mut self, value: i32) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    /// Appends a big-endian `u64`.
    pub fn write_u64(&mut self, value: u64) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    /// Appends a big-endian `i64`.
    pub fn write_i64(&mut self, value: i64) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    /// Appends a big-endian IEEE-754 `f32`.
    pub fn write_f32(&mut self, value: f32) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    /// Appends raw unprefixed bytes.
    pub fn write_raw(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Appends a `SizeT` prefix-varint.
    pub fn write_size_t(&mut self, value: u64) -> Result<(), FarsError> {
        encode_size_t(value, &mut self.buf)
    }

    /// Appends a `SizeT`-length-prefixed UTF-8 string.
    pub fn write_string(&mut self, value: &str) -> Result<(), FarsError> {
        self.write_byte_vector(value.as_bytes())
    }

    /// Appends a `SizeT`-length-prefixed byte vector.
    pub fn write_byte_vector(&mut self, bytes: &[u8]) -> Result<(), FarsError> {
        let len = u64::try_from(bytes.len()).map_err(|_| FarsError::SizeTOverflow(u64::MAX))?;
        self.write_size_t(len)?;
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    /// Appends a `thekogans::util::Buffer` with `read_offset = 0`,
    /// `write_offset = data.len()`, and allocator `"DefaultAllocator"`.
    pub fn write_buffer(
        &mut self,
        endianness: BufferEndianness,
        data: &[u8],
    ) -> Result<(), FarsError> {
        let len = u64::try_from(data.len()).map_err(|_| FarsError::SizeTOverflow(u64::MAX))?;
        self.write_u8(endianness.to_wire());
        self.write_size_t(len)?;
        self.write_size_t(0)?;
        self.write_size_t(len)?;
        self.write_string(DEFAULT_ALLOCATOR_NAME)?;
        self.buf.extend_from_slice(data);
        Ok(())
    }

    /// Appends a `FARS` `Serializable` envelope.
    pub fn write_envelope(
        &mut self,
        type_name: &str,
        version: u16,
        body: &[u8],
    ) -> Result<(), FarsError> {
        if type_name.len() > MAX_TYPE_NAME_LEN {
            return Err(FarsError::TypeNameTooLong {
                len: type_name.len(),
                max: MAX_TYPE_NAME_LEN,
            });
        }
        let body_len = u64::try_from(body.len()).map_err(|_| FarsError::SizeTOverflow(u64::MAX))?;
        self.write_raw(&FARS_MAGIC);
        self.write_string(type_name)?;
        self.write_u16(version);
        self.write_size_t(body_len)?;
        self.write_raw(body);
        Ok(())
    }
}

/// Bounds-checked cursor for decoding `FARS` wire primitives and envelopes.
#[derive(Clone, Debug)]
pub struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// Creates a reader positioned at the beginning of `bytes`.
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    /// Returns the number of unread bytes remaining in the slice.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }

    /// Returns the current byte offset from the start of the slice.
    #[must_use]
    pub const fn position(&self) -> usize {
        self.pos
    }

    /// Returns the unread tail slice without advancing the cursor.
    #[must_use]
    pub fn rest(&self) -> &'a [u8] {
        &self.bytes[self.pos..]
    }

    /// Verifies that no trailing bytes remain in the slice.
    pub const fn finish(&self) -> Result<(), FarsError> {
        let rem = self.remaining();
        if rem == 0 {
            Ok(())
        } else {
            Err(FarsError::TrailingBytes(rem))
        }
    }

    /// Reads an exact slice of `len` bytes without allocating.
    pub fn read_slice(&mut self, len: usize) -> Result<&'a [u8], FarsError> {
        let rem = self.remaining();
        if len > rem {
            return Err(FarsError::UnexpectedEof {
                needed: len,
                remaining: rem,
            });
        }
        let slice = &self.bytes[self.pos..self.pos + len];
        self.pos += len;
        Ok(slice)
    }

    /// Reads a fixed-size byte array.
    pub fn read_fixed<const N: usize>(&mut self) -> Result<[u8; N], FarsError> {
        let slice = self.read_slice(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(slice);
        Ok(out)
    }

    /// Reads a single `u8`.
    pub fn read_u8(&mut self) -> Result<u8, FarsError> {
        Ok(self.read_fixed::<1>()?[0])
    }

    /// Reads a boolean byte (`0` or `1`), rejecting any other value.
    pub fn read_bool(&mut self) -> Result<bool, FarsError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(FarsError::InvalidBool(other)),
        }
    }

    /// Reads a big-endian `u16`.
    pub fn read_u16(&mut self) -> Result<u16, FarsError> {
        Ok(u16::from_be_bytes(self.read_fixed::<2>()?))
    }

    /// Reads a big-endian `u32`.
    pub fn read_u32(&mut self) -> Result<u32, FarsError> {
        Ok(u32::from_be_bytes(self.read_fixed::<4>()?))
    }

    /// Reads a big-endian `i32`.
    pub fn read_i32(&mut self) -> Result<i32, FarsError> {
        Ok(i32::from_be_bytes(self.read_fixed::<4>()?))
    }

    /// Reads a big-endian `u64`.
    pub fn read_u64(&mut self) -> Result<u64, FarsError> {
        Ok(u64::from_be_bytes(self.read_fixed::<8>()?))
    }

    /// Reads a big-endian `i64`.
    pub fn read_i64(&mut self) -> Result<i64, FarsError> {
        Ok(i64::from_be_bytes(self.read_fixed::<8>()?))
    }

    /// Reads a big-endian IEEE-754 `f32`.
    pub fn read_f32(&mut self) -> Result<f32, FarsError> {
        Ok(f32::from_be_bytes(self.read_fixed::<4>()?))
    }

    /// Reads a `SizeT` prefix-varint.
    ///
    /// Handles the 1..=8-byte prefix-varint forms as well as the 9-byte `0x00`
    /// escape form (`0x00 || u64 BE`) specified in `thekogans::util`.
    pub fn read_size_t(&mut self) -> Result<u64, FarsError> {
        let first = self.read_u8()?;
        if first == 0 {
            return self.read_u64();
        }
        let width = first.trailing_zeros() + 1;
        let extra = (width - 1) as usize;
        let tail = self.read_slice(extra)?;
        let mut word_bytes = [0u8; 8];
        word_bytes[0] = first;
        word_bytes[1..=extra].copy_from_slice(tail);
        let word = u64::from_le_bytes(word_bytes);
        Ok(word >> width)
    }

    /// Reads a `SizeT` and converts it to `usize` before any allocation.
    pub fn read_len(&mut self) -> Result<usize, FarsError> {
        let raw = self.read_size_t()?;
        usize::try_from(raw).map_err(|_| FarsError::LengthOverflow(raw))
    }

    /// Reads a `SizeT`-length-prefixed byte vector, verifying bounds before
    /// allocating.
    pub fn read_byte_vector(&mut self) -> Result<Vec<u8>, FarsError> {
        let len = self.read_len()?;
        Ok(self.read_slice(len)?.to_vec())
    }

    /// Reads a `SizeT`-length-prefixed UTF-8 string.
    pub fn read_string(&mut self) -> Result<String, FarsError> {
        let len = self.read_len()?;
        let slice = self.read_slice(len)?;
        std::str::from_utf8(slice)
            .map(ToOwned::to_owned)
            .map_err(|_| FarsError::InvalidUtf8)
    }

    /// Reads a wire `Buffer`, validating bounds and returning only the active
    /// `read_offset..write_offset` slice (discarding any trailing slack bytes
    /// between `write_offset` and `length`).
    pub fn read_buffer(&mut self) -> Result<DecodedBuffer, FarsError> {
        let endianness = BufferEndianness::from_wire(self.read_u8()?);
        let length = self.read_len()?;
        let read_offset = self.read_len()?;
        let write_offset = self.read_len()?;
        let allocator_name = self.read_string()?;
        if read_offset > write_offset || write_offset > length {
            return Err(FarsError::InvalidBufferBounds {
                read_offset,
                write_offset,
                length,
            });
        }
        let raw = self.read_slice(length)?;
        Ok(DecodedBuffer {
            endianness,
            allocator_name,
            data: raw[read_offset..write_offset].to_vec(),
        })
    }

    /// Reads one `FARS` `Serializable` envelope.
    ///
    /// Unknown types are skipped cleanly because this method consumes exactly
    /// `body_length` bytes after verifying `body_length <= remaining()`.
    pub fn read_envelope(&mut self) -> Result<SerializableEnvelope, FarsError> {
        let magic = self.read_fixed::<4>()?;
        if magic != FARS_MAGIC {
            return Err(FarsError::InvalidMagic(magic));
        }
        let type_name = self.read_string()?;
        if type_name.len() > MAX_TYPE_NAME_LEN {
            return Err(FarsError::TypeNameTooLong {
                len: type_name.len(),
                max: MAX_TYPE_NAME_LEN,
            });
        }
        let version = self.read_u16()?;
        let body_len = self.read_len()?;
        let body = self.read_slice(body_len)?.to_vec();
        Ok(SerializableEnvelope {
            type_name,
            version,
            body,
        })
    }

    /// Reads one `FARS` `Serializable` envelope and returns both the parsed
    /// envelope and its exact wire byte slice.
    pub fn read_envelope_with_raw(
        &mut self,
    ) -> Result<(SerializableEnvelope, &'a [u8]), FarsError> {
        let start = self.pos;
        let envelope = self.read_envelope()?;
        let raw = &self.bytes[start..self.pos];
        Ok((envelope, raw))
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BufferEndianness, FarsError, MAX_PREFIX_SIZE_T, Reader, SerializableEnvelope, Writer,
        encode_size_t,
    };

    #[test]
    fn size_t_matches_spec_vectors() {
        let vectors = [
            (0u64, "01"),
            (1, "03"),
            (5, "0b"),
            (127, "ff"),
            (128, "0202"),
            (16383, "feff"),
            (16384, "040002"),
            (260, "1204"),
            (336, "4205"),
            (365, "b605"),
        ];

        for (value, expected_hex) in vectors {
            let mut out = Vec::new();
            encode_size_t(value, &mut out).unwrap();
            assert_eq!(hex::encode(&out), expected_hex, "encode {value}");

            let mut reader = Reader::new(&out);
            assert_eq!(reader.read_size_t().unwrap(), value, "decode {value}");
            reader.finish().unwrap();
        }
    }

    #[test]
    fn size_t_round_trips_multi_byte_boundaries_and_rejects_overflow() {
        for value in [
            (1u64 << 21) - 1,
            1u64 << 21,
            (1u64 << 28) - 1,
            1u64 << 35,
            MAX_PREFIX_SIZE_T,
        ] {
            let mut out = Vec::new();
            encode_size_t(value, &mut out).unwrap();
            let mut reader = Reader::new(&out);
            assert_eq!(reader.read_size_t().unwrap(), value);
            reader.finish().unwrap();
        }

        let mut out = Vec::new();
        assert_eq!(
            encode_size_t(MAX_PREFIX_SIZE_T + 1, &mut out),
            Err(FarsError::SizeTOverflow(MAX_PREFIX_SIZE_T + 1))
        );
    }

    #[test]
    fn buffer_matches_spec_vector_and_respects_read_and_write_offsets() {
        let mut writer = Writer::new();
        writer
            .write_buffer(BufferEndianness::Big, &[0x01, 0x02, 0x03])
            .unwrap();
        assert_eq!(
            hex::encode(writer.as_slice()),
            "020701072144656661756c74416c6c6f6361746f72010203"
        );

        // Slack bytes after write_offset and prefix bytes before read_offset are ignored.
        let mut slack_buf = Writer::new();
        slack_buf.write_u8(BufferEndianness::Big.to_wire());
        slack_buf.write_size_t(6).unwrap(); // length = 6
        slack_buf.write_size_t(1).unwrap(); // read_offset = 1
        slack_buf.write_size_t(4).unwrap(); // write_offset = 4
        slack_buf.write_string("DefaultAllocator").unwrap();
        slack_buf.write_raw(&[0xaa, 0x11, 0x22, 0x33, 0xde, 0xad]);

        let mut reader = Reader::new(slack_buf.as_slice());
        let decoded = reader.read_buffer().unwrap();
        reader.finish().unwrap();
        assert_eq!(decoded.data, vec![0x11, 0x22, 0x33]);

        // Reject write_offset > length and read_offset > write_offset.
        let mut bad = Writer::new();
        bad.write_u8(2);
        bad.write_size_t(3).unwrap();
        bad.write_size_t(0).unwrap();
        bad.write_size_t(4).unwrap();
        bad.write_string("DefaultAllocator").unwrap();
        bad.write_raw(&[1, 2, 3]);
        assert!(matches!(
            Reader::new(bad.as_slice()).read_buffer(),
            Err(FarsError::InvalidBufferBounds { .. })
        ));
    }

    #[test]
    fn unknown_serializable_is_skipped_by_body_length() {
        let first =
            SerializableEnvelope::new("UnknownVendorPacket", 9, vec![0xde, 0xad, 0xbe, 0xef]);
        let second = SerializableEnvelope::new("TestPacket", 1, vec![0x01, 0x02, 0x03]);
        let mut stream = first.encode().unwrap();
        stream.extend_from_slice(&second.encode().unwrap());

        let mut reader = Reader::new(&stream);
        let skipped = reader.read_envelope().unwrap();
        assert_eq!(skipped.type_name, "UnknownVendorPacket");
        assert_eq!(skipped.version, 9);
        assert_eq!(skipped.body, vec![0xde, 0xad, 0xbe, 0xef]);

        let next = reader.read_envelope().unwrap();
        assert_eq!(next, second);
        reader.finish().unwrap();
    }

    #[test]
    fn truncated_length_is_rejected_without_allocation() {
        // Claims a huge ByteVector length (16384 bytes) with only 2 bytes remaining.
        let bad = [0x04, 0x00, 0x02, 0xaa, 0xbb];
        let mut reader = Reader::new(&bad);
        assert_eq!(
            reader.read_byte_vector(),
            Err(FarsError::UnexpectedEof {
                needed: 16384,
                remaining: 2,
            })
        );
    }
}
