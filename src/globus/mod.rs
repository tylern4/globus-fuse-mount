//! Shared contracts for talking to a Globus collection.
//!
//! This module deliberately contains no HTTP implementation so that the FUSE
//! layer can be tested against in-memory fakes.

use std::fmt::Debug;
use std::path::Path;
use std::time::SystemTime;

pub mod auth;
pub mod client;

/// The kind of object returned by a Globus `stat` or `ls` operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteKind {
    File,
    Directory,
    Symlink,
}

/// `S_IFMT` as `u32` on every target. The cast is needed on macOS, where the
/// libc constants are narrower, but redundant on Linux.
#[allow(clippy::unnecessary_cast)]
pub(crate) const S_IFMT: u32 = libc::S_IFMT as u32;

impl RemoteKind {
    /// POSIX mode bits for the object type (without permission bits).
    #[allow(clippy::unnecessary_cast)]
    pub fn type_bits(self) -> u32 {
        match self {
            RemoteKind::File => libc::S_IFREG as u32,
            RemoteKind::Directory => libc::S_IFDIR as u32,
            RemoteKind::Symlink => libc::S_IFLNK as u32,
        }
    }
}

/// Metadata for a single remote object.
#[derive(Debug, Clone)]
pub struct RemoteMetadata {
    /// Absolute path within the mounted collection root. Always starts with `/`.
    pub path: String,
    /// Basename of `path`.
    pub name: String,
    pub kind: RemoteKind,
    pub size: u64,
    pub mtime: SystemTime,
    pub atime: Option<SystemTime>,
    /// Full POSIX mode including type bits (e.g. `0o100644`).
    pub mode: u32,
    pub link_target: Option<String>,
}

/// One entry from a directory listing.
#[derive(Debug, Clone)]
pub struct RemoteEntry {
    /// Basename only (never contains `/`).
    pub name: String,
    pub kind: RemoteKind,
    pub size: u64,
    pub mtime: SystemTime,
    /// Full POSIX mode including type bits.
    pub mode: u32,
}

/// Errors produced by a remote implementation.
#[derive(Debug, thiserror::Error)]
pub enum RemoteError {
    #[error("not found: {0}")]
    NotFound(String),
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    #[error("already exists: {0}")]
    AlreadyExists(String),
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("unsupported operation: {0}")]
    Unsupported(String),
    #[error("remote returned HTTP {status}: {message}")]
    Http { status: u16, message: String },
    #[error("transport error: {0}")]
    Transport(#[from] reqwest::Error),
    #[error("authentication failed: {0}")]
    Auth(String),
    #[error("response decode error: {0}")]
    Decode(#[from] serde_json::Error),
    #[error("local I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("operation timed out: {0}")]
    Timeout(String),
    #[error("{0}")]
    Other(String),
}

impl RemoteError {
    /// Raw OS errno suitable for a FUSE reply.
    pub fn errno(&self) -> i32 {
        match self {
            Self::NotFound(_) => libc::ENOENT,
            Self::PermissionDenied(_) | Self::Auth(_) => libc::EACCES,
            Self::AlreadyExists(_) => libc::EEXIST,
            Self::InvalidArgument(_) => libc::EINVAL,
            Self::Unsupported(_) => libc::ENOSYS,
            Self::Http { status, .. } => match *status {
                400 => libc::EINVAL,
                401 | 403 => libc::EACCES,
                404 => libc::ENOENT,
                409 => libc::EEXIST,
                408 | 504 => libc::ETIMEDOUT,
                _ => libc::EIO,
            },
            Self::Timeout(_) => libc::ETIMEDOUT,
            _ => libc::EIO,
        }
    }
}

/// Operations the FUSE layer needs from a Globus collection.
///
/// All paths are absolute paths relative to the configured collection root and
/// always begin with `/`. Implementations must be safe to call concurrently.
pub trait GlobusRemote: Send + Sync + Debug {
    /// Get metadata for `path`.
    fn stat(&self, path: &str) -> Result<RemoteMetadata, RemoteError>;

    /// List the direct children of a directory. Must not include `.` or `..`.
    fn ls(&self, path: &str) -> Result<Vec<RemoteEntry>, RemoteError>;

    /// Download the full contents of `path` into the local file `dest`.
    fn download(&self, path: &str, dest: &Path) -> Result<(), RemoteError>;

    /// Upload the local file `src` to `path`, replacing it if it exists.
    fn upload(&self, src: &Path, path: &str) -> Result<(), RemoteError>;

    /// Create a directory (and any missing parents if the API permits).
    fn mkdir(&self, path: &str) -> Result<(), RemoteError>;

    /// Rename/move an object.
    fn rename(&self, from: &str, to: &str) -> Result<(), RemoteError>;

    /// Remove an object. `recursive` is true for a non-empty directory.
    fn remove(&self, path: &str, recursive: bool) -> Result<(), RemoteError>;
}
