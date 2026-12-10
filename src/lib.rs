//! A FUSE filesystem backed by Globus collections.
//!
//! Metadata operations (`stat`, `readdir`) use the Globus Transfer REST API.
//! File bytes are staged in a local cache through the collection's HTTPS
//! interface and synced back on close.

pub mod cache;
pub mod config;
pub mod fs;
pub mod globus;
pub mod inode;

pub use globus::client::GlobusClient;
pub use globus::{GlobusRemote, RemoteEntry, RemoteError, RemoteKind, RemoteMetadata};
