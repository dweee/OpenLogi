//! Clipboard and file transfer packets (`GlobalDataPacket` plain inner
//! `Serializable`s) for Options+ Flow LAN.
//!
//! All 9 packet types are wire version `1` and travel unencrypted inside
//! `GlobalDataPacket.payload` (protected solely by the outer session-key
//! AES-256-GCM frame).
//!
//! - `FormatDataPacket` and `FileDataPacket` carry zlib-deflated `Buffer`
//!   payloads; decompression is strictly bounded by a configurable ceiling to
//!   prevent decompression bombs.
//! - File transfers request at most [`FILE_CHUNK_SIZE`] (`0x800000` = 8 MiB)
//!   per `GetFileDataPacket` and use a 300-second synchronous request timeout
//!   ([`SYNC_OP_TIMEOUT`]).
//! - Receiver path handling enforces [`is_safe_relative_path`] and
//!   [`resolve_confined_path`] to reject absolute paths, `..`, NUL bytes,
//!   empty segments, and symlink escapes.

use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};

use flate2::{Compression, read::ZlibDecoder, write::ZlibEncoder};
use thiserror::Error;

use super::{
    crypto::{CryptoError, fill_random},
    fars::{BufferEndianness, FarsError, Reader, SerializableEnvelope, Writer},
};

/// Maximum byte length requested per `GetFileDataPacket` (`0x800000` = 8 MiB).
pub const FILE_CHUNK_SIZE: u32 = 0x0080_0000;

/// Synchronous request timeout used by native Options+ clipboard/file ops (300 s).
pub const SYNC_OP_TIMEOUT: Duration = Duration::from_secs(300);

/// Default upper bound for inflated `FormatDataPacket`/`FileDataPacket` buffers (16 MiB).
pub const DEFAULT_MAX_DECOMPRESSED_SIZE: usize = 16 * 1024 * 1024;

/// Conservative default maximum directory nesting depth for peer relative paths.
pub const DEFAULT_MAX_PATH_DEPTH: usize = 64;

/// Conservative default maximum number of entries accepted in one file descriptor list.
pub const DEFAULT_MAX_DESCRIPTOR_ENTRIES: usize = 10_000;

/// Observed `SystemInfo` OS identifier byte for macOS (`3`).
pub const SOURCE_OS_MACOS: u8 = 3;

/// High-level MIME string for file/folder clipboard items.
pub const MIME_FILE: &str = "file";
/// High-level MIME string for generic image clipboard items.
pub const MIME_IMAGE: &str = "image";
/// High-level MIME string for RTF clipboard items.
pub const MIME_TEXT_RTF: &str = "text/rtf";
/// High-level MIME string for HTML clipboard items.
pub const MIME_TEXT_HTML: &str = "text/html";
/// High-level MIME string for XML clipboard items.
pub const MIME_TEXT_XML: &str = "text/xml";
/// High-level MIME string for plain-text clipboard items.
pub const MIME_TEXT_PLAIN: &str = "text/plain";
/// Additional macOS image MIME string for GIF clipboard items.
pub const MIME_IMAGE_GIF: &str = "image/gif";

/// Canonical high-level MIME types in Options+ `FormatMapper` priority order.
pub const HIGH_LEVEL_MIME_TYPES: &[&str] = &[
    MIME_FILE,
    MIME_IMAGE,
    MIME_TEXT_RTF,
    MIME_TEXT_HTML,
    MIME_TEXT_XML,
    MIME_TEXT_PLAIN,
];

/// Wire version shared by all clipboard packets and `Directory::Entry` (`1`).
pub const CLIPBOARD_PACKET_VERSION: u16 = 1;

/// Wire type name of `Directory::Entry`.
pub const TYPE_DIRECTORY_ENTRY: &str = "Directory::Entry";
/// Wire type name of `thekogans::util::Exception`.
pub const TYPE_THEKOGANS_EXCEPTION: &str = "thekogans::util::Exception";
/// Wire type name of `ClipboardUpdatePacket`.
pub const TYPE_CLIPBOARD_UPDATE: &str = "ClipboardUpdatePacket";
/// Wire type name of `GetFormatDataPacket`.
pub const TYPE_GET_FORMAT_DATA: &str = "GetFormatDataPacket";
/// Wire type name of `FormatDataPacket`.
pub const TYPE_FORMAT_DATA: &str = "FormatDataPacket";
/// Wire type name of `GetFileDescriptorsPacket`.
pub const TYPE_GET_FILE_DESCRIPTORS: &str = "GetFileDescriptorsPacket";
/// Wire type name of `GetFolderFileDescriptorsPacket`.
pub const TYPE_GET_FOLDER_FILE_DESCRIPTORS: &str = "GetFolderFileDescriptorsPacket";
/// Wire type name of `FileDescriptorsPacket`.
pub const TYPE_FILE_DESCRIPTORS: &str = "FileDescriptorsPacket";
/// Wire type name of `GetFileDataPacket`.
pub const TYPE_GET_FILE_DATA: &str = "GetFileDataPacket";
/// Wire type name of `FileDataPacket`.
pub const TYPE_FILE_DATA: &str = "FileDataPacket";
/// Wire type name of `ErrorPacket`.
pub const TYPE_ERROR: &str = "ErrorPacket";

/// Errors returned by clipboard/file packet encoding, decompression, or path safety checks.
#[derive(Debug, Error)]
pub enum ClipboardError {
    /// FARS encoding or decoding error.
    #[error("FARS error in clipboard packet: {0}")]
    Fars(#[from] FarsError),
    /// Random GUID generation failed.
    #[error("crypto error generating clipboard GUID: {0}")]
    Crypto(#[from] CryptoError),
    /// Unknown `Directory::Entry` type byte (expected `1`, `2`, or `3`).
    #[error("unknown Directory::Entry type {0}")]
    UnknownDirectoryEntryType(u8),
    /// Zlib compression or decompression failed.
    #[error("zlib codec error: {0}")]
    Zlib(std::io::Error),
    /// Inflating a peer-supplied buffer exceeded the configured size ceiling.
    #[error("decompressed payload exceeds configured limit of {limit} bytes")]
    DecompressedSizeLimitExceeded {
        /// Configured maximum decompressed byte length.
        limit: usize,
    },
    /// Peer supplied a relative path that failed safety validation.
    #[error("unsafe peer relative path {0:?}")]
    UnsafeRelativePath(String),
    /// Peer path attempted to traverse through a symlink under the destination root.
    #[error("refusing to traverse symlink component at {}", .0.display())]
    SymlinkEscape(PathBuf),
    /// File descriptor list exceeded the configured entry limit.
    #[error("file descriptor count {count} exceeds configured limit {limit}")]
    TooManyDescriptors {
        /// Decoded count.
        count: usize,
        /// Configured limit.
        limit: usize,
    },
    /// File chunk request exceeded [`FILE_CHUNK_SIZE`] (8 MiB).
    #[error("requested file chunk length {length} exceeds maximum {max}")]
    ChunkLengthExceedsMax {
        /// Requested byte length.
        length: u32,
        /// Maximum allowed (`FILE_CHUNK_SIZE`).
        max: u32,
    },
    /// Filesystem I/O error while inspecting destination path confinement.
    #[error("filesystem error checking path confinement: {0}")]
    Io(#[from] std::io::Error),
}

/// Generates a fresh 32-character lowercase hexadecimal GUID string matching
/// `thekogans::util::GUID::FromRandom().ToString(false)`.
pub fn generate_guid_hex() -> Result<String, ClipboardError> {
    let mut bytes = [0u8; 16];
    fill_random(&mut bytes)?;
    Ok(hex::encode(bytes))
}

/// Compresses `input` into a single zlib stream (`Buffer::Deflate`).
pub fn deflate_zlib(input: &[u8]) -> Result<Vec<u8>, ClipboardError> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(input).map_err(ClipboardError::Zlib)?;
    encoder.finish().map_err(ClipboardError::Zlib)
}

/// Inflates a single zlib stream (`Buffer::Inflate`), aborting immediately if
/// the decompressed output exceeds `max_decompressed_len` bytes.
pub fn inflate_zlib_bounded(
    compressed: &[u8],
    max_decompressed_len: usize,
) -> Result<Vec<u8>, ClipboardError> {
    let decoder = ZlibDecoder::new(compressed);
    let limit_plus_one = u64::try_from(max_decompressed_len)
        .unwrap_or(u64::MAX - 1)
        .saturating_add(1);
    let mut limited = decoder.take(limit_plus_one);
    let mut out = Vec::new();
    limited
        .read_to_end(&mut out)
        .map_err(ClipboardError::Zlib)?;
    if out.len() > max_decompressed_len {
        return Err(ClipboardError::DecompressedSizeLimitExceeded {
            limit: max_decompressed_len,
        });
    }
    Ok(out)
}

/// Returns whether `path` is a strictly safe relative path supplied by a peer.
///
/// Rejects:
/// - empty strings and NUL bytes (`'\0'`)
/// - leading or trailing path separators (`'/'` or `'\\'`)
/// - empty path segments (`"a//b"`, `"a\\\\b"`, `"a/\\b"`)
/// - `"."` and `".."` traversal segments
/// - Windows drive prefixes (`"C:..."`) or colons in the first segment
/// - paths deeper than [`DEFAULT_MAX_PATH_DEPTH`] components
#[must_use]
pub fn is_safe_relative_path(path: &str) -> bool {
    if path.is_empty() || path.contains('\0') {
        return false;
    }
    if path.starts_with('/')
        || path.starts_with('\\')
        || path.ends_with('/')
        || path.ends_with('\\')
    {
        return false;
    }

    let mut depth = 0usize;
    for segment in path.split(['/', '\\']) {
        if segment.is_empty() || segment == "." || segment == ".." {
            return false;
        }
        // Reject Windows drive-letter prefixes such as "C:" or "c:foo".
        if depth == 0 && segment.len() >= 2 && segment.as_bytes()[1] == b':' {
            return false;
        }
        depth += 1;
        if depth > DEFAULT_MAX_PATH_DEPTH {
            return false;
        }
    }
    depth > 0
}

/// Normalizes a peer relative path to the local OS path separator when
/// `source_os != local_os`, mirroring `Path::ToNativePathSeparator`.
#[must_use]
pub fn normalize_peer_relative_path(path: &str, source_os: u8, local_os: u8) -> String {
    if source_os == local_os {
        return path.to_owned();
    }
    let sep = std::path::MAIN_SEPARATOR;
    path.chars()
        .map(|ch| if ch == '/' || ch == '\\' { sep } else { ch })
        .collect()
}

/// Resolves `relative_path` under `root`, enforcing [`is_safe_relative_path`]
/// and verifying that no existing path component under `root` is a symbolic
/// link (preventing symlink escapes outside the paste destination).
pub fn resolve_confined_path(root: &Path, relative_path: &str) -> Result<PathBuf, ClipboardError> {
    if !is_safe_relative_path(relative_path) {
        return Err(ClipboardError::UnsafeRelativePath(relative_path.to_owned()));
    }

    let mut current = root.to_path_buf();
    for segment in relative_path.split(['/', '\\']) {
        current.push(segment);
        match std::fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(ClipboardError::SymlinkEscape(current));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(ClipboardError::Io(err)),
        }
    }
    Ok(current)
}

/// Computes the next `(offset, length)` range for reading a file of
/// `total_size` bytes in chunks capped at [`FILE_CHUNK_SIZE`] (8 MiB).
#[must_use]
pub fn next_file_chunk_range(total_size: u64, offset: u64) -> Option<(u64, u32)> {
    if offset >= total_size {
        return None;
    }
    let remaining = total_size - offset;
    let chunk_len = remaining.min(u64::from(FILE_CHUNK_SIZE));
    // `chunk_len <= FILE_CHUNK_SIZE` which fits in `u32`.
    let chunk_len_u32 = u32::try_from(chunk_len).unwrap_or(FILE_CHUNK_SIZE);
    Some((offset, chunk_len_u32))
}

/// Iterator yielding `(offset, length)` slices of at most [`FILE_CHUNK_SIZE`]
/// (8 MiB) covering `0..total_size`.
#[derive(Clone, Debug)]
pub struct FileChunkPlanner {
    total_size: u64,
    offset: u64,
}

impl FileChunkPlanner {
    /// Creates a chunk planner for a file of `total_size` bytes.
    #[must_use]
    pub const fn new(total_size: u64) -> Self {
        Self {
            total_size,
            offset: 0,
        }
    }
}

impl Iterator for FileChunkPlanner {
    type Item = (u64, u32);

    fn next(&mut self) -> Option<Self::Item> {
        let (offset, len) = next_file_chunk_range(self.total_size, self.offset)?;
        self.offset = self.offset.saturating_add(u64::from(len));
        Some((offset, len))
    }
}

/// Filesystem tag inside `Directory::Entry` v1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DirectoryFileSystem {
    /// POSIX filesystem (`1`): carries `i32 mode`.
    Posix,
    /// Non-POSIX filesystem (for example Windows): carries `u32 attributes`.
    Other(u8),
}

impl DirectoryFileSystem {
    /// Encodes the filesystem tag as its wire byte.
    #[must_use]
    pub const fn to_wire(self) -> u8 {
        match self {
            Self::Posix => 1,
            Self::Other(raw) => raw,
        }
    }

    /// Decodes a wire byte into [`DirectoryFileSystem`].
    #[must_use]
    pub const fn from_wire(raw: u8) -> Self {
        if raw == 1 {
            Self::Posix
        } else {
            Self::Other(raw)
        }
    }
}

/// Entry kind inside `Directory::Entry` v1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum DirectoryEntryType {
    /// Regular file (`1`).
    File = 1,
    /// Directory / folder (`2`).
    Folder = 2,
    /// Symbolic link (`3`).
    Symlink = 3,
}

impl TryFrom<u8> for DirectoryEntryType {
    type Error = ClipboardError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::File),
            2 => Ok(Self::Folder),
            3 => Ok(Self::Symlink),
            other => Err(ClipboardError::UnknownDirectoryEntryType(other)),
        }
    }
}

/// Filesystem-specific permissions field in `Directory::Entry` v1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DirectoryEntryPermissions {
    /// POSIX `st_mode` (`i32` big-endian) when `filesystem == Posix`.
    PosixMode(i32),
    /// Non-POSIX attribute bitmask (`u32` big-endian) when `filesystem != Posix`.
    Attributes(u32),
}

/// `Directory::Entry` v1 nested `Serializable` carried inside [`FileDescriptor`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryEntry {
    /// Filesystem kind (`1` = POSIX).
    pub filesystem: DirectoryFileSystem,
    /// Entry kind (`1` = File, `2` = Folder, `3` = Symlink).
    pub entry_type: DirectoryEntryType,
    /// Entry name (leaf filename).
    pub name: String,
    /// POSIX mode (`i32`) or non-POSIX attributes (`u32`).
    pub permissions: DirectoryEntryPermissions,
    /// Three big-endian `i64` timestamps (creation, last access, last modified).
    pub timestamps: [i64; 3],
    /// File size in bytes (`SizeT`).
    pub size: u64,
}

impl DirectoryEntry {
    /// Encodes this `Directory::Entry` as a complete `FARS` `Serializable`.
    pub fn encode(&self) -> Result<Vec<u8>, ClipboardError> {
        let mut body = Writer::with_capacity(48 + self.name.len());
        body.write_u8(self.filesystem.to_wire());
        body.write_u8(self.entry_type as u8);
        body.write_string(&self.name)?;
        match (self.filesystem, self.permissions) {
            (DirectoryFileSystem::Posix, DirectoryEntryPermissions::PosixMode(mode)) => {
                body.write_i32(mode);
            }
            (DirectoryFileSystem::Posix, DirectoryEntryPermissions::Attributes(attrs)) => {
                body.write_i32(attrs.cast_signed());
            }
            (DirectoryFileSystem::Other(_), DirectoryEntryPermissions::Attributes(attrs)) => {
                body.write_u32(attrs);
            }
            (DirectoryFileSystem::Other(_), DirectoryEntryPermissions::PosixMode(mode)) => {
                body.write_u32(mode.cast_unsigned());
            }
        }
        for ts in self.timestamps {
            body.write_i64(ts);
        }
        body.write_size_t(self.size)?;
        Ok(SerializableEnvelope::new(
            TYPE_DIRECTORY_ENTRY,
            CLIPBOARD_PACKET_VERSION,
            body.into_bytes(),
        )
        .encode()?)
    }

    /// Decodes a nested `Directory::Entry` v1 `Serializable` from `reader`.
    pub fn decode_from(reader: &mut Reader<'_>) -> Result<Self, ClipboardError> {
        let env = reader.read_envelope()?;
        if env.type_name != TYPE_DIRECTORY_ENTRY || env.version != CLIPBOARD_PACKET_VERSION {
            return Err(FarsError::UnexpectedType {
                type_name: env.type_name,
                version: env.version,
            }
            .into());
        }
        let mut body = Reader::new(&env.body);
        let filesystem = DirectoryFileSystem::from_wire(body.read_u8()?);
        let entry_type = DirectoryEntryType::try_from(body.read_u8()?)?;
        let name = body.read_string()?;
        let permissions = match filesystem {
            DirectoryFileSystem::Posix => DirectoryEntryPermissions::PosixMode(body.read_i32()?),
            DirectoryFileSystem::Other(_) => {
                DirectoryEntryPermissions::Attributes(body.read_u32()?)
            }
        };
        let timestamps = [body.read_i64()?, body.read_i64()?, body.read_i64()?];
        let size = body.read_size_t()?;
        body.finish()?;
        Ok(Self {
            filesystem,
            entry_type,
            name,
            permissions,
            timestamps,
            size,
        })
    }
}

/// Wire file descriptor pairing a source-native relative path with its
/// [`DirectoryEntry`] metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileDescriptor {
    /// Source-native relative path.
    pub relative_path: String,
    /// Nested `Directory::Entry` v1 metadata.
    pub entry: DirectoryEntry,
}

impl FileDescriptor {
    /// Writes this descriptor directly into `writer`.
    pub fn write_to(&self, writer: &mut Writer) -> Result<(), ClipboardError> {
        writer.write_string(&self.relative_path)?;
        let entry_bytes = self.entry.encode()?;
        writer.write_raw(&entry_bytes);
        Ok(())
    }

    /// Reads one [`FileDescriptor`] from `reader`.
    pub fn read_from(reader: &mut Reader<'_>) -> Result<Self, ClipboardError> {
        let relative_path = reader.read_string()?;
        let entry = DirectoryEntry::decode_from(reader)?;
        Ok(Self {
            relative_path,
            entry,
        })
    }
}

/// 1. `ClipboardUpdatePacket` v1 (owner → peers: clipboard changed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClipboardUpdatePacket {
    /// Clipboard owner's host identifier.
    pub host_id: String,
    /// Fresh 32-char lowercase hex GUID identifying this clipboard snapshot.
    pub content_id: String,
    /// Advertised MIME types (preserving unknown strings alongside standard ones).
    pub mime_types: Vec<String>,
}

impl ClipboardUpdatePacket {
    /// Encodes this packet as a `FARS` `Serializable` envelope.
    pub fn encode(&self) -> Result<Vec<u8>, ClipboardError> {
        let mut body = Writer::with_capacity(64);
        body.write_string(&self.host_id)?;
        body.write_string(&self.content_id)?;
        let count =
            u64::try_from(self.mime_types.len()).map_err(|_| FarsError::SizeTOverflow(u64::MAX))?;
        body.write_size_t(count)?;
        for mime in &self.mime_types {
            body.write_string(mime)?;
        }
        Ok(SerializableEnvelope::new(
            TYPE_CLIPBOARD_UPDATE,
            CLIPBOARD_PACKET_VERSION,
            body.into_bytes(),
        )
        .encode()?)
    }

    /// Decodes a `ClipboardUpdatePacket` v1 body.
    pub fn decode_body(body: &[u8]) -> Result<Self, ClipboardError> {
        let mut reader = Reader::new(body);
        let host_id = reader.read_string()?;
        let content_id = reader.read_string()?;
        let count = reader.read_len()?;
        // Bound preallocation by remaining bytes (each string needs at least 1 byte for SizeT).
        let mut mime_types = Vec::with_capacity(count.min(reader.remaining()));
        for _ in 0..count {
            mime_types.push(reader.read_string()?);
        }
        reader.finish()?;
        Ok(Self {
            host_id,
            content_id,
            mime_types,
        })
    }
}

/// 2. `GetFormatDataPacket` v1 (requester → owner: fetch one MIME representation).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetFormatDataPacket {
    /// Clipboard owner's host identifier.
    pub host_id: String,
    /// Clipboard content GUID from `ClipboardUpdatePacket`.
    pub content_id: String,
    /// Fresh request correlation GUID.
    pub request_id: String,
    /// Requested MIME type string.
    pub mime_type: String,
}

impl GetFormatDataPacket {
    /// Encodes this packet as a `FARS` `Serializable` envelope.
    pub fn encode(&self) -> Result<Vec<u8>, ClipboardError> {
        let mut body = Writer::with_capacity(96);
        body.write_string(&self.host_id)?;
        body.write_string(&self.content_id)?;
        body.write_string(&self.request_id)?;
        body.write_string(&self.mime_type)?;
        Ok(SerializableEnvelope::new(
            TYPE_GET_FORMAT_DATA,
            CLIPBOARD_PACKET_VERSION,
            body.into_bytes(),
        )
        .encode()?)
    }

    /// Decodes a `GetFormatDataPacket` v1 body.
    pub fn decode_body(body: &[u8]) -> Result<Self, ClipboardError> {
        let mut reader = Reader::new(body);
        let host_id = reader.read_string()?;
        let content_id = reader.read_string()?;
        let request_id = reader.read_string()?;
        let mime_type = reader.read_string()?;
        reader.finish()?;
        Ok(Self {
            host_id,
            content_id,
            request_id,
            mime_type,
        })
    }
}

/// 3. `FormatDataPacket` v1 (owner → requester: zlib-compressed clipboard data).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormatDataPacket {
    /// Clipboard owner's host identifier.
    pub host_id: String,
    /// Clipboard content GUID.
    pub content_id: String,
    /// Echoed request correlation GUID.
    pub request_id: String,
    /// MIME type string of `data`.
    pub mime_type: String,
    /// Uncompressed payload bytes (deflated with zlib on the wire).
    pub data: Vec<u8>,
}

impl FormatDataPacket {
    /// Encodes this packet with `data` zlib-deflated inside the wire `Buffer`.
    pub fn encode(&self) -> Result<Vec<u8>, ClipboardError> {
        let deflated = deflate_zlib(&self.data)?;
        let mut body = Writer::with_capacity(128 + deflated.len());
        body.write_string(&self.host_id)?;
        body.write_string(&self.content_id)?;
        body.write_string(&self.request_id)?;
        body.write_string(&self.mime_type)?;
        body.write_buffer(BufferEndianness::Big, &deflated)?;
        Ok(SerializableEnvelope::new(
            TYPE_FORMAT_DATA,
            CLIPBOARD_PACKET_VERSION,
            body.into_bytes(),
        )
        .encode()?)
    }

    /// Decodes a `FormatDataPacket` v1 body, inflating the wire `Buffer` with
    /// a strict `max_decompressed_len` cap.
    pub fn decode_body(body: &[u8], max_decompressed_len: usize) -> Result<Self, ClipboardError> {
        let mut reader = Reader::new(body);
        let host_id = reader.read_string()?;
        let content_id = reader.read_string()?;
        let request_id = reader.read_string()?;
        let mime_type = reader.read_string()?;
        let buffer = reader.read_buffer()?;
        reader.finish()?;
        let data = inflate_zlib_bounded(&buffer.data, max_decompressed_len)?;
        Ok(Self {
            host_id,
            content_id,
            request_id,
            mime_type,
            data,
        })
    }
}

/// 4. `GetFileDescriptorsPacket` v1 (requester → owner: list clipboard files/folders).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetFileDescriptorsPacket {
    /// Clipboard owner's host identifier.
    pub host_id: String,
    /// Clipboard content GUID.
    pub content_id: String,
    /// Fresh request correlation GUID.
    pub request_id: String,
    /// `false` = expand folders recursively; `true` = top-level entries only.
    pub top_level_only: bool,
}

impl GetFileDescriptorsPacket {
    /// Encodes this packet as a `FARS` `Serializable` envelope.
    pub fn encode(&self) -> Result<Vec<u8>, ClipboardError> {
        let mut body = Writer::with_capacity(96);
        body.write_string(&self.host_id)?;
        body.write_string(&self.content_id)?;
        body.write_string(&self.request_id)?;
        body.write_bool(self.top_level_only);
        Ok(SerializableEnvelope::new(
            TYPE_GET_FILE_DESCRIPTORS,
            CLIPBOARD_PACKET_VERSION,
            body.into_bytes(),
        )
        .encode()?)
    }

    /// Decodes a `GetFileDescriptorsPacket` v1 body.
    pub fn decode_body(body: &[u8]) -> Result<Self, ClipboardError> {
        let mut reader = Reader::new(body);
        let host_id = reader.read_string()?;
        let content_id = reader.read_string()?;
        let request_id = reader.read_string()?;
        let top_level_only = reader.read_bool()?;
        reader.finish()?;
        Ok(Self {
            host_id,
            content_id,
            request_id,
            top_level_only,
        })
    }
}

/// 5. `GetFolderFileDescriptorsPacket` v1 (requester → owner: list one folder).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetFolderFileDescriptorsPacket {
    /// Clipboard owner's host identifier.
    pub host_id: String,
    /// Clipboard content GUID.
    pub content_id: String,
    /// Fresh request correlation GUID.
    pub request_id: String,
    /// Relative folder path to enumerate.
    pub folder_path: String,
    /// `false` = expand subfolders recursively; `true` = top-level entries only.
    pub top_level_only: bool,
}

impl GetFolderFileDescriptorsPacket {
    /// Encodes this packet as a `FARS` `Serializable` envelope.
    pub fn encode(&self) -> Result<Vec<u8>, ClipboardError> {
        let mut body = Writer::with_capacity(96 + self.folder_path.len());
        body.write_string(&self.host_id)?;
        body.write_string(&self.content_id)?;
        body.write_string(&self.request_id)?;
        body.write_string(&self.folder_path)?;
        body.write_bool(self.top_level_only);
        Ok(SerializableEnvelope::new(
            TYPE_GET_FOLDER_FILE_DESCRIPTORS,
            CLIPBOARD_PACKET_VERSION,
            body.into_bytes(),
        )
        .encode()?)
    }

    /// Decodes a `GetFolderFileDescriptorsPacket` v1 body.
    pub fn decode_body(body: &[u8]) -> Result<Self, ClipboardError> {
        let mut reader = Reader::new(body);
        let host_id = reader.read_string()?;
        let content_id = reader.read_string()?;
        let request_id = reader.read_string()?;
        let folder_path = reader.read_string()?;
        let top_level_only = reader.read_bool()?;
        reader.finish()?;
        Ok(Self {
            host_id,
            content_id,
            request_id,
            folder_path,
            top_level_only,
        })
    }
}

/// 6. `FileDescriptorsPacket` v1 (owner → requester: list of file/folder descriptors).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileDescriptorsPacket {
    /// Clipboard owner's host identifier.
    pub host_id: String,
    /// Clipboard content GUID.
    pub content_id: String,
    /// Echoed request correlation GUID.
    pub request_id: String,
    /// Enumerated file and folder descriptors.
    pub descriptors: Vec<FileDescriptor>,
    /// Sender's `SystemInfo` OS byte (`3` on macOS).
    pub source_os: u8,
}

impl FileDescriptorsPacket {
    /// Encodes this packet as a `FARS` `Serializable` envelope.
    pub fn encode(&self) -> Result<Vec<u8>, ClipboardError> {
        let mut body = Writer::with_capacity(128 + self.descriptors.len() * 64);
        body.write_string(&self.host_id)?;
        body.write_string(&self.content_id)?;
        body.write_string(&self.request_id)?;
        let count = u64::try_from(self.descriptors.len())
            .map_err(|_| FarsError::SizeTOverflow(u64::MAX))?;
        body.write_size_t(count)?;
        for desc in &self.descriptors {
            desc.write_to(&mut body)?;
        }
        body.write_u8(self.source_os);
        Ok(SerializableEnvelope::new(
            TYPE_FILE_DESCRIPTORS,
            CLIPBOARD_PACKET_VERSION,
            body.into_bytes(),
        )
        .encode()?)
    }

    /// Decodes a `FileDescriptorsPacket` v1 body, enforcing
    /// [`DEFAULT_MAX_DESCRIPTOR_ENTRIES`].
    pub fn decode_body(body: &[u8]) -> Result<Self, ClipboardError> {
        Self::decode_body_with_limit(body, DEFAULT_MAX_DESCRIPTOR_ENTRIES)
    }

    /// Decodes a `FileDescriptorsPacket` v1 body with a custom entry cap.
    pub fn decode_body_with_limit(body: &[u8], max_entries: usize) -> Result<Self, ClipboardError> {
        let mut reader = Reader::new(body);
        let host_id = reader.read_string()?;
        let content_id = reader.read_string()?;
        let request_id = reader.read_string()?;
        let count = reader.read_len()?;
        if count > max_entries {
            return Err(ClipboardError::TooManyDescriptors {
                count,
                limit: max_entries,
            });
        }
        let mut descriptors = Vec::with_capacity(count.min(reader.remaining()));
        for _ in 0..count {
            descriptors.push(FileDescriptor::read_from(&mut reader)?);
        }
        let source_os = reader.read_u8()?;
        reader.finish()?;
        Ok(Self {
            host_id,
            content_id,
            request_id,
            descriptors,
            source_os,
        })
    }
}

/// 7. `GetFileDataPacket` v1 (requester → owner: fetch a byte range of a file).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetFileDataPacket {
    /// Clipboard owner's host identifier.
    pub host_id: String,
    /// Clipboard content GUID.
    pub content_id: String,
    /// Fresh request correlation GUID.
    pub request_id: String,
    /// Target file descriptor.
    pub descriptor: FileDescriptor,
    /// Starting byte offset into the file.
    pub offset: u64,
    /// Requested byte length (capped at [`FILE_CHUNK_SIZE`] = 8 MiB).
    pub length: u32,
}

impl GetFileDataPacket {
    /// Encodes this packet as a `FARS` `Serializable` envelope, rejecting
    /// `length > FILE_CHUNK_SIZE`.
    pub fn encode(&self) -> Result<Vec<u8>, ClipboardError> {
        if self.length > FILE_CHUNK_SIZE {
            return Err(ClipboardError::ChunkLengthExceedsMax {
                length: self.length,
                max: FILE_CHUNK_SIZE,
            });
        }
        let mut body = Writer::with_capacity(160);
        body.write_string(&self.host_id)?;
        body.write_string(&self.content_id)?;
        body.write_string(&self.request_id)?;
        self.descriptor.write_to(&mut body)?;
        body.write_u64(self.offset);
        body.write_u32(self.length);
        Ok(SerializableEnvelope::new(
            TYPE_GET_FILE_DATA,
            CLIPBOARD_PACKET_VERSION,
            body.into_bytes(),
        )
        .encode()?)
    }

    /// Decodes a `GetFileDataPacket` v1 body.
    pub fn decode_body(body: &[u8]) -> Result<Self, ClipboardError> {
        let mut reader = Reader::new(body);
        let host_id = reader.read_string()?;
        let content_id = reader.read_string()?;
        let request_id = reader.read_string()?;
        let descriptor = FileDescriptor::read_from(&mut reader)?;
        let offset = reader.read_u64()?;
        let length = reader.read_u32()?;
        reader.finish()?;
        Ok(Self {
            host_id,
            content_id,
            request_id,
            descriptor,
            offset,
            length,
        })
    }
}

/// 8. `FileDataPacket` v1 (owner → requester: zlib-compressed file chunk).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileDataPacket {
    /// Clipboard owner's host identifier.
    pub host_id: String,
    /// Clipboard content GUID.
    pub content_id: String,
    /// Echoed request correlation GUID.
    pub request_id: String,
    /// Target file descriptor.
    pub descriptor: FileDescriptor,
    /// Starting byte offset of this chunk.
    pub offset: u64,
    /// Uncompressed chunk length.
    pub length: u32,
    /// Uncompressed file chunk bytes (deflated with zlib on the wire).
    pub data: Vec<u8>,
}

impl FileDataPacket {
    /// Encodes this packet with `data` zlib-deflated inside the wire `Buffer`.
    pub fn encode(&self) -> Result<Vec<u8>, ClipboardError> {
        let deflated = deflate_zlib(&self.data)?;
        let mut body = Writer::with_capacity(192 + deflated.len());
        body.write_string(&self.host_id)?;
        body.write_string(&self.content_id)?;
        body.write_string(&self.request_id)?;
        self.descriptor.write_to(&mut body)?;
        body.write_u64(self.offset);
        body.write_u32(self.length);
        body.write_buffer(BufferEndianness::Big, &deflated)?;
        Ok(
            SerializableEnvelope::new(TYPE_FILE_DATA, CLIPBOARD_PACKET_VERSION, body.into_bytes())
                .encode()?,
        )
    }

    /// Decodes a `FileDataPacket` v1 body, inflating the wire `Buffer` with a
    /// strict `max_decompressed_len` ceiling.
    pub fn decode_body(body: &[u8], max_decompressed_len: usize) -> Result<Self, ClipboardError> {
        let mut reader = Reader::new(body);
        let host_id = reader.read_string()?;
        let content_id = reader.read_string()?;
        let request_id = reader.read_string()?;
        let descriptor = FileDescriptor::read_from(&mut reader)?;
        let offset = reader.read_u64()?;
        let length = reader.read_u32()?;
        let buffer = reader.read_buffer()?;
        reader.finish()?;
        let data = inflate_zlib_bounded(&buffer.data, max_decompressed_len)?;
        Ok(Self {
            host_id,
            content_id,
            request_id,
            descriptor,
            offset,
            length,
            data,
        })
    }
}

/// `ErrorPacket` v1 (owner/requester error response carrying a nested
/// `thekogans::util::Exception` `Serializable`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ErrorPacket {
    /// Clipboard owner's host identifier.
    pub host_id: String,
    /// Clipboard content GUID.
    pub content_id: String,
    /// Echoed request correlation GUID.
    pub request_id: String,
    /// Nested `Serializable` (`"thekogans::util::Exception"`).
    pub exception: SerializableEnvelope,
}

impl ErrorPacket {
    /// Constructs an `ErrorPacket` with a `thekogans::util::Exception` v1
    /// envelope carrying raw body bytes.
    #[must_use]
    pub fn with_exception_body(
        host_id: impl Into<String>,
        content_id: impl Into<String>,
        request_id: impl Into<String>,
        exception_body: Vec<u8>,
    ) -> Self {
        Self {
            host_id: host_id.into(),
            content_id: content_id.into(),
            request_id: request_id.into(),
            exception: SerializableEnvelope::new(TYPE_THEKOGANS_EXCEPTION, 1, exception_body),
        }
    }

    /// Encodes this packet as a `FARS` `Serializable` envelope.
    pub fn encode(&self) -> Result<Vec<u8>, ClipboardError> {
        let exc_bytes = self.exception.encode()?;
        let mut body = Writer::with_capacity(96 + exc_bytes.len());
        body.write_string(&self.host_id)?;
        body.write_string(&self.content_id)?;
        body.write_string(&self.request_id)?;
        body.write_raw(&exc_bytes);
        Ok(
            SerializableEnvelope::new(TYPE_ERROR, CLIPBOARD_PACKET_VERSION, body.into_bytes())
                .encode()?,
        )
    }

    /// Decodes an `ErrorPacket` v1 body.
    pub fn decode_body(body: &[u8]) -> Result<Self, ClipboardError> {
        let mut reader = Reader::new(body);
        let host_id = reader.read_string()?;
        let content_id = reader.read_string()?;
        let request_id = reader.read_string()?;
        let exception = reader.read_envelope()?;
        reader.finish()?;
        Ok(Self {
            host_id,
            content_id,
            request_id,
            exception,
        })
    }
}

/// Union of all 9 Options+ Flow clipboard and file transfer packets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClipboardPacket {
    /// `ClipboardUpdatePacket` v1.
    Update(ClipboardUpdatePacket),
    /// `GetFormatDataPacket` v1.
    GetFormatData(GetFormatDataPacket),
    /// `FormatDataPacket` v1.
    FormatData(FormatDataPacket),
    /// `GetFileDescriptorsPacket` v1.
    GetFileDescriptors(GetFileDescriptorsPacket),
    /// `GetFolderFileDescriptorsPacket` v1.
    GetFolderFileDescriptors(GetFolderFileDescriptorsPacket),
    /// `FileDescriptorsPacket` v1.
    FileDescriptors(FileDescriptorsPacket),
    /// `GetFileDataPacket` v1.
    GetFileData(GetFileDataPacket),
    /// `FileDataPacket` v1.
    FileData(FileDataPacket),
    /// `ErrorPacket` v1.
    Error(ErrorPacket),
}

impl ClipboardPacket {
    /// Encodes this clipboard packet as a `FARS` `Serializable` envelope.
    pub fn encode(&self) -> Result<Vec<u8>, ClipboardError> {
        match self {
            Self::Update(pkt) => pkt.encode(),
            Self::GetFormatData(pkt) => pkt.encode(),
            Self::FormatData(pkt) => pkt.encode(),
            Self::GetFileDescriptors(pkt) => pkt.encode(),
            Self::GetFolderFileDescriptors(pkt) => pkt.encode(),
            Self::FileDescriptors(pkt) => pkt.encode(),
            Self::GetFileData(pkt) => pkt.encode(),
            Self::FileData(pkt) => pkt.encode(),
            Self::Error(pkt) => pkt.encode(),
        }
    }

    /// Attempts to decode a `GlobalDataPacket` inner envelope into one of the
    /// 9 clipboard/file packet variants. Returns `Ok(None)` for non-clipboard
    /// envelopes (such as `SetOwnerPacket` or unknown future types).
    pub fn try_from_envelope(
        env: &SerializableEnvelope,
        max_decompressed_len: usize,
    ) -> Result<Option<Self>, ClipboardError> {
        if env.version != CLIPBOARD_PACKET_VERSION {
            return Ok(None);
        }
        let packet = match env.type_name.as_str() {
            TYPE_CLIPBOARD_UPDATE => Self::Update(ClipboardUpdatePacket::decode_body(&env.body)?),
            TYPE_GET_FORMAT_DATA => {
                Self::GetFormatData(GetFormatDataPacket::decode_body(&env.body)?)
            }
            TYPE_FORMAT_DATA => Self::FormatData(FormatDataPacket::decode_body(
                &env.body,
                max_decompressed_len,
            )?),
            TYPE_GET_FILE_DESCRIPTORS => {
                Self::GetFileDescriptors(GetFileDescriptorsPacket::decode_body(&env.body)?)
            }
            TYPE_GET_FOLDER_FILE_DESCRIPTORS => Self::GetFolderFileDescriptors(
                GetFolderFileDescriptorsPacket::decode_body(&env.body)?,
            ),
            TYPE_FILE_DESCRIPTORS => {
                Self::FileDescriptors(FileDescriptorsPacket::decode_body(&env.body)?)
            }
            TYPE_GET_FILE_DATA => Self::GetFileData(GetFileDataPacket::decode_body(&env.body)?),
            TYPE_FILE_DATA => Self::FileData(FileDataPacket::decode_body(
                &env.body,
                max_decompressed_len,
            )?),
            TYPE_ERROR => Self::Error(ErrorPacket::decode_body(&env.body)?),
            _ => return Ok(None),
        };
        Ok(Some(packet))
    }

    /// Returns the correlation `request_id` for request/response packets, or
    /// `None` for `ClipboardUpdatePacket`.
    #[must_use]
    pub fn request_id(&self) -> Option<&str> {
        match self {
            Self::Update(_) => None,
            Self::GetFormatData(p) => Some(&p.request_id),
            Self::FormatData(p) => Some(&p.request_id),
            Self::GetFileDescriptors(p) => Some(&p.request_id),
            Self::GetFolderFileDescriptors(p) => Some(&p.request_id),
            Self::FileDescriptors(p) => Some(&p.request_id),
            Self::GetFileData(p) => Some(&p.request_id),
            Self::FileData(p) => Some(&p.request_id),
            Self::Error(p) => Some(&p.request_id),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ClipboardError, ClipboardPacket, ClipboardUpdatePacket, DEFAULT_MAX_DECOMPRESSED_SIZE,
        DirectoryEntry, DirectoryEntryPermissions, DirectoryEntryType, DirectoryFileSystem,
        ErrorPacket, FILE_CHUNK_SIZE, FileChunkPlanner, FileDataPacket, FileDescriptor,
        FileDescriptorsPacket, FormatDataPacket, GetFileDataPacket, GetFileDescriptorsPacket,
        GetFolderFileDescriptorsPacket, GetFormatDataPacket, HIGH_LEVEL_MIME_TYPES, MIME_FILE,
        MIME_IMAGE, MIME_IMAGE_GIF, MIME_TEXT_HTML, MIME_TEXT_PLAIN, MIME_TEXT_RTF, MIME_TEXT_XML,
        SOURCE_OS_MACOS, SYNC_OP_TIMEOUT, deflate_zlib, generate_guid_hex, inflate_zlib_bounded,
        is_safe_relative_path, normalize_peer_relative_path,
    };
    use crate::optionsplus::fars::SerializableEnvelope;

    fn sample_descriptor(path: &str, size: u64) -> FileDescriptor {
        FileDescriptor {
            relative_path: path.to_owned(),
            entry: DirectoryEntry {
                filesystem: DirectoryFileSystem::Posix,
                entry_type: DirectoryEntryType::File,
                name: path.rsplit('/').next().unwrap_or(path).to_owned(),
                permissions: DirectoryEntryPermissions::PosixMode(0o100_644),
                timestamps: [1_700_000_000, 1_700_000_100, 1_700_000_200],
                size,
            },
        }
    }

    fn assert_round_trip(packets: Vec<ClipboardPacket>) {
        for pkt in packets {
            let encoded = pkt.encode().unwrap();
            let env = SerializableEnvelope::decode_exact(&encoded).unwrap();
            let decoded = ClipboardPacket::try_from_envelope(&env, DEFAULT_MAX_DECOMPRESSED_SIZE)
                .unwrap()
                .unwrap();
            assert_eq!(decoded, pkt);
        }
    }

    #[test]
    fn clipboard_format_and_error_packets_round_trip() {
        assert_eq!(
            HIGH_LEVEL_MIME_TYPES,
            &[
                MIME_FILE,
                MIME_IMAGE,
                MIME_TEXT_RTF,
                MIME_TEXT_HTML,
                MIME_TEXT_XML,
                MIME_TEXT_PLAIN,
            ]
        );
        assert_eq!(MIME_IMAGE_GIF, "image/gif");
        assert_eq!(FILE_CHUNK_SIZE, 8 * 1024 * 1024);
        assert_eq!(SYNC_OP_TIMEOUT.as_secs(), 300);

        let content_id = generate_guid_hex().unwrap();
        let request_id = generate_guid_hex().unwrap();
        assert_eq!(content_id.len(), 32);
        assert_eq!(request_id.len(), 32);

        assert_round_trip(vec![
            ClipboardPacket::Update(ClipboardUpdatePacket {
                host_id: "hostA".to_owned(),
                content_id: content_id.clone(),
                mime_types: vec![
                    MIME_TEXT_PLAIN.to_owned(),
                    MIME_IMAGE_GIF.to_owned(),
                    "application/x-custom".to_owned(),
                ],
            }),
            ClipboardPacket::GetFormatData(GetFormatDataPacket {
                host_id: "hostA".to_owned(),
                content_id: content_id.clone(),
                request_id: request_id.clone(),
                mime_type: MIME_TEXT_PLAIN.to_owned(),
            }),
            ClipboardPacket::FormatData(FormatDataPacket {
                host_id: "hostA".to_owned(),
                content_id: content_id.clone(),
                request_id: request_id.clone(),
                mime_type: MIME_TEXT_PLAIN.to_owned(),
                data: b"hello from Options+ Flow clipboard!".to_vec(),
            }),
            ClipboardPacket::Error(ErrorPacket::with_exception_body(
                "hostA",
                content_id,
                request_id,
                vec![0x01, 0x02, 0x03],
            )),
        ]);
    }

    #[test]
    fn file_transfer_packets_and_8_mib_boundary_round_trip() {
        let content_id = generate_guid_hex().unwrap();
        let request_id = generate_guid_hex().unwrap();
        let desc_posix = sample_descriptor("docs/report.txt", u64::from(FILE_CHUNK_SIZE));
        let desc_win = FileDescriptor {
            relative_path: "sub\\photo.gif".to_owned(),
            entry: DirectoryEntry {
                filesystem: DirectoryFileSystem::Other(2),
                entry_type: DirectoryEntryType::File,
                name: "photo.gif".to_owned(),
                permissions: DirectoryEntryPermissions::Attributes(0x20),
                timestamps: [10, 20, 30],
                size: 4096,
            },
        };

        assert_round_trip(vec![
            ClipboardPacket::GetFileDescriptors(GetFileDescriptorsPacket {
                host_id: "hostA".to_owned(),
                content_id: content_id.clone(),
                request_id: request_id.clone(),
                top_level_only: false,
            }),
            ClipboardPacket::GetFolderFileDescriptors(GetFolderFileDescriptorsPacket {
                host_id: "hostA".to_owned(),
                content_id: content_id.clone(),
                request_id: request_id.clone(),
                folder_path: "docs".to_owned(),
                top_level_only: true,
            }),
            ClipboardPacket::FileDescriptors(FileDescriptorsPacket {
                host_id: "hostA".to_owned(),
                content_id: content_id.clone(),
                request_id: request_id.clone(),
                descriptors: vec![desc_posix.clone(), desc_win],
                source_os: SOURCE_OS_MACOS,
            }),
            ClipboardPacket::GetFileData(GetFileDataPacket {
                host_id: "hostA".to_owned(),
                content_id: content_id.clone(),
                request_id: request_id.clone(),
                descriptor: desc_posix.clone(),
                offset: 0,
                length: FILE_CHUNK_SIZE,
            }),
            ClipboardPacket::FileData(FileDataPacket {
                host_id: "hostA".to_owned(),
                content_id,
                request_id,
                descriptor: desc_posix,
                offset: 0,
                length: FILE_CHUNK_SIZE,
                // Full 8 MiB chunk boundary round-trip.
                data: vec![0x42; FILE_CHUNK_SIZE as usize],
            }),
        ]);
    }

    #[test]
    fn zlib_decompression_cap_rejects_decompression_bomb() {
        // 1 MiB of zeros compresses to ~1 KiB, simulating a decompression bomb.
        let huge = vec![0u8; 1024 * 1024];
        let compressed = deflate_zlib(&huge).unwrap();
        assert!(compressed.len() < 4096);

        assert!(matches!(
            inflate_zlib_bounded(&compressed, 64 * 1024),
            Err(ClipboardError::DecompressedSizeLimitExceeded { limit: 65_536 })
        ));

        // FormatDataPacket decode enforces the same decompression cap.
        let pkt = FormatDataPacket {
            host_id: "hostA".to_owned(),
            content_id: "00000000000000000000000000000001".to_owned(),
            request_id: "00000000000000000000000000000002".to_owned(),
            mime_type: MIME_TEXT_PLAIN.to_owned(),
            data: huge,
        };
        let encoded = pkt.encode().unwrap();
        let env = SerializableEnvelope::decode_exact(&encoded).unwrap();
        assert!(matches!(
            ClipboardPacket::try_from_envelope(&env, 64 * 1024),
            Err(ClipboardError::DecompressedSizeLimitExceeded { limit: 65_536 })
        ));
    }

    #[test]
    fn file_chunk_planner_splits_files_at_8_mib_boundaries() {
        let total = u64::from(FILE_CHUNK_SIZE) * 2 + 123_456;
        let chunks: Vec<(u64, u32)> = FileChunkPlanner::new(total).collect();
        assert_eq!(
            chunks,
            vec![
                (0, FILE_CHUNK_SIZE),
                (u64::from(FILE_CHUNK_SIZE), FILE_CHUNK_SIZE),
                (u64::from(FILE_CHUNK_SIZE) * 2, 123_456),
            ]
        );
        assert!(FileChunkPlanner::new(0).next().is_none());

        // Rejects GetFileDataPacket exceeding 8 MiB.
        let oversized = GetFileDataPacket {
            host_id: "hostA".to_owned(),
            content_id: "c".to_owned(),
            request_id: "r".to_owned(),
            descriptor: sample_descriptor("big.bin", total),
            offset: 0,
            length: FILE_CHUNK_SIZE + 1,
        };
        assert!(matches!(
            oversized.encode(),
            Err(ClipboardError::ChunkLengthExceedsMax { .. })
        ));
    }

    #[test]
    fn path_safety_rejects_traversal_absolute_nul_empty_and_symlink_escapes() {
        // Safe relative paths
        assert!(is_safe_relative_path("report.txt"));
        assert!(is_safe_relative_path("folder/sub/file.bin"));
        assert!(is_safe_relative_path("folder\\sub\\file.bin"));
        assert!(is_safe_relative_path("..hidden"));

        // Unsafe paths
        for bad in [
            "",
            "/",
            "\\",
            "/etc/passwd",
            "\\Windows\\System32",
            "../secret",
            "a/../secret",
            "a/..",
            "./file",
            "a/./b",
            "a//b",
            "a/b/",
            "C:foo",
            "C:\\Windows\\win.ini",
            "bad\0name.txt",
        ] {
            assert!(!is_safe_relative_path(bad), "path {bad:?} must be rejected");
        }

        // Cross-OS separator normalization
        let normalized = normalize_peer_relative_path("dir\\file.txt", 1, SOURCE_OS_MACOS);
        assert_eq!(
            normalized,
            format!("dir{}file.txt", std::path::MAIN_SEPARATOR)
        );

        // Symlink confinement test on Unix.
        #[cfg(unix)]
        {
            use super::resolve_confined_path;

            let tmp_base = std::env::temp_dir()
                .join(format!("openlogi-flow-confinement-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp_base);
            let paste_root = tmp_base.join("paste");
            let outside = tmp_base.join("outside");
            std::fs::create_dir_all(&paste_root).unwrap();
            std::fs::create_dir_all(&outside).unwrap();

            let link = paste_root.join("escape");
            std::os::unix::fs::symlink(&outside, &link).unwrap();

            // Safe non-symlink path succeeds.
            let ok_path = resolve_confined_path(&paste_root, "safe/nested.txt").unwrap();
            assert_eq!(ok_path, paste_root.join("safe").join("nested.txt"));

            // Traversing through symlink fails.
            assert!(matches!(
                resolve_confined_path(&paste_root, "escape/pwned.txt"),
                Err(ClipboardError::SymlinkEscape(_))
            ));

            let _ = std::fs::remove_dir_all(&tmp_base);
        }
    }
}
