//! Reusable in-memory `GlobusRemote` for the contract tests.
//!
//! Nothing here talks to Globus: the tree of nodes and file bytes is kept in
//! memory, and the four metadata/byte operations are counted so tests can
//! assert how the FUSE-facing contract was exercised.

#![allow(dead_code)] // shared helpers are not all used by every test binary

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::SystemTime;

use globus_fuse_mount::globus::{
    GlobusRemote, RemoteEntry, RemoteError, RemoteKind, RemoteMetadata,
};

const FILE_MODE: u32 = 0o100644;
const DIR_MODE: u32 = 0o040755;
const SYMLINK_MODE: u32 = 0o120777;

#[derive(Debug, Clone)]
struct Node {
    kind: RemoteKind,
    mode: u32,
    mtime: SystemTime,
    link_target: Option<String>,
}

impl Node {
    fn new(kind: RemoteKind) -> Self {
        let mode = match kind {
            RemoteKind::File => FILE_MODE,
            RemoteKind::Directory => DIR_MODE,
            RemoteKind::Symlink => SYMLINK_MODE,
        };
        Self {
            kind,
            mode,
            mtime: SystemTime::UNIX_EPOCH,
            link_target: None,
        }
    }
}

/// Snapshot of the operation counters, taken with `FakeRemote::counts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallCounts {
    pub stat: usize,
    pub ls: usize,
    pub download: usize,
    pub upload: usize,
}

/// Put paths in the canonical form used by `GlobusRemote`: absolute, no
/// trailing slash, and no `.`/`..` components. `/` stays `/`.
fn normalize(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    format!("/{}", parts.join("/"))
}

fn basename(path: &str) -> String {
    path.rsplit('/')
        .find(|part| !part.is_empty())
        .unwrap_or("")
        .to_owned()
}

fn ensure_parents(nodes: &mut HashMap<String, Node>, path: &str) {
    let mut current: Vec<&str> = Vec::new();
    for part in path.split('/').filter(|part| !part.is_empty()) {
        current.push(part);
        let candidate = format!("/{}", current.join("/"));
        nodes
            .entry(candidate)
            .or_insert_with(|| Node::new(RemoteKind::Directory));
    }
}

fn read_lock<T>(lock: &RwLock<T>) -> Result<RwLockReadGuard<'_, T>, RemoteError> {
    lock.read()
        .map_err(|_| RemoteError::Other("fake remote lock poisoned".to_owned()))
}

fn write_lock<T>(lock: &RwLock<T>) -> Result<RwLockWriteGuard<'_, T>, RemoteError> {
    lock.write()
        .map_err(|_| RemoteError::Other("fake remote lock poisoned".to_owned()))
}

/// An in-memory `GlobusRemote`. Safe to share across threads; all state is
/// behind `RwLock`s and the call counters are atomics.
#[derive(Debug)]
pub struct FakeRemote {
    files: RwLock<HashMap<String, Vec<u8>>>,
    nodes: RwLock<HashMap<String, Node>>,
    pub stat_calls: Arc<AtomicUsize>,
    pub ls_calls: Arc<AtomicUsize>,
    pub download_calls: Arc<AtomicUsize>,
    pub upload_calls: Arc<AtomicUsize>,
}

impl Default for FakeRemote {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeRemote {
    pub fn new() -> Self {
        let mut nodes = HashMap::new();
        nodes.insert("/".to_owned(), Node::new(RemoteKind::Directory));
        Self {
            files: RwLock::new(HashMap::new()),
            nodes: RwLock::new(nodes),
            stat_calls: Arc::new(AtomicUsize::new(0)),
            ls_calls: Arc::new(AtomicUsize::new(0)),
            download_calls: Arc::new(AtomicUsize::new(0)),
            upload_calls: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Seed a file and its contents. Missing parent directories are created.
    pub fn seed_file(&self, path: &str, contents: &[u8]) {
        let path = normalize(path);
        {
            let mut nodes = write_lock(&self.nodes).expect("fake remote lock poisoned");
            ensure_parents(&mut nodes, &path);
            nodes.insert(path.clone(), Node::new(RemoteKind::File));
        }
        write_lock(&self.files)
            .expect("fake remote lock poisoned")
            .insert(path, contents.to_vec());
    }

    /// Seed a directory and any missing parents.
    pub fn seed_dir(&self, path: &str) {
        let path = normalize(path);
        let mut nodes = write_lock(&self.nodes).expect("fake remote lock poisoned");
        ensure_parents(&mut nodes, &path);
        nodes.insert(path, Node::new(RemoteKind::Directory));
    }

    /// Seed a symlink pointing at `target`.
    pub fn seed_symlink(&self, path: &str, target: &str) {
        let path = normalize(path);
        let mut node = Node::new(RemoteKind::Symlink);
        node.link_target = Some(target.to_owned());
        let mut nodes = write_lock(&self.nodes).expect("fake remote lock poisoned");
        ensure_parents(&mut nodes, &path);
        nodes.insert(path, node);
    }

    /// Current values of all recorded call counters.
    pub fn counts(&self) -> CallCounts {
        CallCounts {
            stat: self.stat_calls.load(Ordering::SeqCst),
            ls: self.ls_calls.load(Ordering::SeqCst),
            download: self.download_calls.load(Ordering::SeqCst),
            upload: self.upload_calls.load(Ordering::SeqCst),
        }
    }

    /// Read the seeded bytes of a file directly (bypasses the `download`
    /// counter, for assertions only).
    pub fn bytes(&self, path: &str) -> Option<Vec<u8>> {
        read_lock(&self.files)
            .expect("fake remote lock poisoned")
            .get(&normalize(path))
            .cloned()
    }
}

impl GlobusRemote for FakeRemote {
    fn stat(&self, path: &str) -> Result<RemoteMetadata, RemoteError> {
        self.stat_calls.fetch_add(1, Ordering::SeqCst);
        let path = normalize(path);
        let nodes = read_lock(&self.nodes)?;
        let node = nodes
            .get(&path)
            .ok_or_else(|| RemoteError::NotFound(path.clone()))?;
        let size = if node.kind == RemoteKind::File {
            read_lock(&self.files)?.get(&path).map_or(0, Vec::len) as u64
        } else {
            0
        };
        Ok(RemoteMetadata {
            path: path.clone(),
            name: basename(&path),
            kind: node.kind,
            size,
            mtime: node.mtime,
            atime: None,
            mode: node.mode,
            link_target: node.link_target.clone(),
        })
    }

    fn ls(&self, path: &str) -> Result<Vec<RemoteEntry>, RemoteError> {
        self.ls_calls.fetch_add(1, Ordering::SeqCst);
        let path = normalize(path);
        let nodes = read_lock(&self.nodes)?;
        let dir = nodes
            .get(&path)
            .ok_or_else(|| RemoteError::NotFound(path.clone()))?;
        if dir.kind != RemoteKind::Directory {
            return Err(RemoteError::InvalidArgument(format!(
                "{path} is not a directory"
            )));
        }

        let prefix = if path == "/" {
            "/".to_owned()
        } else {
            format!("{path}/")
        };
        let files = read_lock(&self.files)?;
        let mut entries = Vec::new();
        for (node_path, node) in nodes.iter() {
            if !node_path.starts_with(&prefix) {
                continue;
            }
            let name = &node_path[prefix.len()..];
            if name.is_empty() || name.contains('/') || name == "." || name == ".." {
                continue;
            }
            let size = if node.kind == RemoteKind::File {
                files.get(node_path).map_or(0, Vec::len) as u64
            } else {
                0
            };
            entries.push(RemoteEntry {
                name: name.to_owned(),
                kind: node.kind,
                size,
                mtime: node.mtime,
                mode: node.mode,
            });
        }
        entries.sort_by(|left, right| left.name.cmp(&right.name));
        Ok(entries)
    }

    fn download(&self, path: &str, dest: &Path) -> Result<(), RemoteError> {
        self.download_calls.fetch_add(1, Ordering::SeqCst);
        let path = normalize(path);
        let bytes = {
            let nodes = read_lock(&self.nodes)?;
            let node = nodes
                .get(&path)
                .ok_or_else(|| RemoteError::NotFound(path.clone()))?;
            if node.kind != RemoteKind::File {
                return Err(RemoteError::InvalidArgument(format!(
                    "{path} is not a file"
                )));
            }
            read_lock(&self.files)?
                .get(&path)
                .cloned()
                .ok_or_else(|| RemoteError::NotFound(path.clone()))?
        };
        fs::write(dest, bytes)?;
        Ok(())
    }

    fn upload(&self, src: &Path, path: &str) -> Result<(), RemoteError> {
        self.upload_calls.fetch_add(1, Ordering::SeqCst);
        let path = normalize(path);
        let bytes = fs::read(src)?;
        {
            let mut nodes = write_lock(&self.nodes)?;
            ensure_parents(&mut nodes, &path);
            let existing = nodes.get(&path).map(|node| node.kind);
            match existing {
                Some(RemoteKind::File) | None => {
                    nodes.insert(path.clone(), Node::new(RemoteKind::File));
                }
                Some(_) => {
                    return Err(RemoteError::InvalidArgument(format!(
                        "{path} is not a file"
                    )));
                }
            }
        }
        write_lock(&self.files)?.insert(path, bytes);
        Ok(())
    }

    fn mkdir(&self, path: &str) -> Result<(), RemoteError> {
        let path = normalize(path);
        let mut nodes = write_lock(&self.nodes)?;
        ensure_parents(&mut nodes, &path);
        let existing = nodes.get(&path).map(|node| node.kind);
        match existing {
            Some(RemoteKind::Directory) => Ok(()),
            Some(_) => Err(RemoteError::AlreadyExists(format!("{path} already exists"))),
            None => {
                nodes.insert(path, Node::new(RemoteKind::Directory));
                Ok(())
            }
        }
    }

    fn rename(&self, from: &str, to: &str) -> Result<(), RemoteError> {
        let from = normalize(from);
        let to = normalize(to);
        if from == to {
            return Ok(());
        }
        if from == "/" {
            return Err(RemoteError::InvalidArgument(
                "cannot rename root".to_owned(),
            ));
        }

        let prefix = format!("{from}/");
        {
            let mut nodes = write_lock(&self.nodes)?;
            let moved = nodes
                .get(&from)
                .cloned()
                .ok_or_else(|| RemoteError::NotFound(from.clone()))?;
            if nodes.contains_key(&to) {
                return Err(RemoteError::AlreadyExists(format!("{to} already exists")));
            }
            let descendants: Vec<(String, Node)> = nodes
                .iter()
                .filter(|(key, _)| key.starts_with(&prefix))
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect();
            ensure_parents(&mut nodes, &to);
            for (old, child) in descendants {
                let new = format!("{to}/{}", &old[prefix.len()..]);
                nodes.remove(&old);
                nodes.insert(new, child);
            }
            nodes.remove(&from);
            nodes.insert(to.clone(), moved);
        }

        let mut files = write_lock(&self.files)?;
        if let Some(bytes) = files.remove(&from) {
            files.insert(to.clone(), bytes);
        }
        let moves: Vec<(String, Vec<u8>)> = files
            .iter()
            .filter(|(key, _)| key.starts_with(&prefix))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        for (old, bytes) in moves {
            files.remove(&old);
            files.insert(format!("{to}/{}", &old[prefix.len()..]), bytes);
        }

        Ok(())
    }

    fn remove(&self, path: &str, recursive: bool) -> Result<(), RemoteError> {
        let path = normalize(path);
        if path == "/" {
            return Err(RemoteError::InvalidArgument(
                "cannot remove root".to_owned(),
            ));
        }
        let prefix = format!("{path}/");
        let mut nodes = write_lock(&self.nodes)?;
        let node = nodes
            .get(&path)
            .cloned()
            .ok_or_else(|| RemoteError::NotFound(path.clone()))?;
        if node.kind == RemoteKind::Directory {
            let has_children = nodes.keys().any(|key| key.starts_with(&prefix));
            if has_children && !recursive {
                return Err(RemoteError::InvalidArgument(format!("{path} is not empty")));
            }
        }
        let mut removed = vec![path];
        removed.extend(nodes.keys().filter(|key| key.starts_with(&prefix)).cloned());
        for key in &removed {
            nodes.remove(key);
        }
        let mut files = write_lock(&self.files)?;
        for key in &removed {
            files.remove(key);
        }
        Ok(())
    }
}
