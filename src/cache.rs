//! Local staging cache for remote files.
//!
//! Each remote path maps to a fixed, hashed filename under the cache root. A
//! sibling `.meta` file records the remote mtime and size that the cached bytes
//! correspond to, so reads only re-download when the remote object changed.
//! Local edits are marked dirty and uploaded on flush/release.

use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::UNIX_EPOCH;

use anyhow::Context;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::globus::{GlobusRemote, RemoteError, RemoteMetadata};
use crate::inode::normalize;

/// Metadata stored next to a cached file so we can detect remote changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CacheMeta {
    mtime_secs: i64,
    mtime_nanos: u32,
    size: u64,
}

impl CacheMeta {
    fn from_remote(metadata: &RemoteMetadata) -> Self {
        let duration = metadata
            .mtime
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        Self {
            mtime_secs: duration.as_secs() as i64,
            mtime_nanos: duration.subsec_nanos(),
            size: metadata.size,
        }
    }
}

/// Hashed, thread-safe staging area.
#[derive(Debug)]
pub struct CacheManager {
    root: PathBuf,
    dirty: RwLock<HashSet<String>>,
    paths: RwLock<HashMap<String, PathBuf>>,
    sequence: AtomicU64,
}

impl CacheManager {
    /// Create (if needed) and return a cache rooted at `root`.
    pub fn new(root: PathBuf) -> anyhow::Result<Self> {
        std::fs::create_dir_all(&root)
            .with_context(|| format!("creating cache directory {}", root.display()))?;
        set_private_dir_mode(&root)?;
        Ok(Self {
            root,
            dirty: RwLock::new(HashSet::new()),
            paths: RwLock::new(HashMap::new()),
            sequence: AtomicU64::new(0),
        })
    }

    /// Deterministic local filename for a remote path.
    pub fn local_path(&self, remote_path: &str) -> PathBuf {
        let path = normalize(remote_path);
        let digest = Sha256::digest(path.as_bytes());
        let mut name = String::with_capacity(digest.len() * 2);
        for byte in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut name, "{byte:02x}");
        }
        self.root.join(name)
    }

    /// Return cached bytes for `remote_path`, downloading them if missing or stale.
    pub fn ensure_cached(
        &self,
        remote: &dyn GlobusRemote,
        remote_path: &str,
    ) -> Result<PathBuf, RemoteError> {
        let path = normalize(remote_path);
        let metadata = remote.stat(&path)?;
        let local = self.local_path(&path);

        // Never overwrite locally edited bytes with a fresh download; those
        // edits have to be uploaded by sync() first.
        if self.is_dirty(&path) && local.is_file() {
            self.register(&path, local.clone());
            return Ok(local);
        }

        if self.is_fresh(&local, &metadata) {
            self.register(&path, local.clone());
            return Ok(local);
        }

        let temp = self.temp_path(&local, "download");
        // Pre-create the destination so even the remote's own File::create
        // inherits a private mode instead of the process umask.
        drop(private_create_new(&temp)?);
        if let Err(err) = remote.download(&path, &temp) {
            let _ = std::fs::remove_file(&temp);
            return Err(err);
        }
        if let Err(err) = std::fs::rename(&temp, &local) {
            let _ = std::fs::remove_file(&temp);
            return Err(RemoteError::Io(err));
        }
        set_private_file_mode(&local)?;
        if let Err(err) = self.write_meta(&local, &CacheMeta::from_remote(&metadata)) {
            // Do not leave a downloaded file without a matching sidecar: the
            // next read would not know whether the bytes are current.
            let _ = std::fs::remove_file(&local);
            return Err(err);
        }
        self.register(&path, local.clone());
        Ok(local)
    }

    /// Create a zero-length cached file for a newly created remote path.
    pub fn create_empty(&self, remote_path: &str) -> Result<PathBuf, RemoteError> {
        let path = normalize(remote_path);
        let local = self.local_path(&path);
        drop(private_create(&local)?);
        self.write_meta(
            &local,
            &CacheMeta {
                mtime_secs: 0,
                mtime_nanos: 0,
                size: 0,
            },
        )?;
        self.register(&path, local.clone());
        Ok(local)
    }

    /// Record that the cached bytes for `remote_path` differ from the remote.
    pub fn mark_dirty(&self, remote_path: &str) {
        self.dirty.write().unwrap().insert(normalize(remote_path));
    }

    /// Whether the cached bytes for `remote_path` have unsaved changes.
    pub fn is_dirty(&self, remote_path: &str) -> bool {
        self.dirty.read().unwrap().contains(&normalize(remote_path))
    }

    /// Upload a dirty file. The dirty bit is cleared only on success.
    pub fn sync(&self, remote: &dyn GlobusRemote, remote_path: &str) -> Result<(), RemoteError> {
        let path = normalize(remote_path);
        if !self.is_dirty(&path) {
            return Ok(());
        }
        let local = self.local_path(&path);
        if !local.is_file() {
            return Err(RemoteError::NotFound(format!("no cached file for {path}")));
        }
        remote.upload(&local, &path)?;
        // Best effort: refresh the sidecar so a later read does not need to
        // re-download the bytes we just uploaded. A failure here is harmless:
        // a stale sidecar simply triggers a re-download next time.
        if let Ok(metadata) = remote.stat(&path) {
            let _ = self.write_meta(&local, &CacheMeta::from_remote(&metadata));
        }
        self.dirty.write().unwrap().remove(&path);
        Ok(())
    }

    /// Remove cached bytes and metadata for a path (and any descendants).
    pub fn forget(&self, remote_path: &str) -> Result<(), RemoteError> {
        let path = normalize(remote_path);
        if path == "/" {
            return Ok(());
        }
        let prefix = format!("{path}/");
        let known: Vec<(String, PathBuf)> = self
            .paths
            .read()
            .unwrap()
            .iter()
            .filter(|(p, _)| **p == path || p.starts_with(&prefix))
            .map(|(p, local)| (p.clone(), local.clone()))
            .collect();
        for (_, local) in &known {
            remove_if_present(local)?;
            remove_if_present(&self.meta_path(local))?;
        }
        let mut paths = self.paths.write().unwrap();
        let mut dirty = self.dirty.write().unwrap();
        for (cached_path, _) in known {
            paths.remove(&cached_path);
            dirty.remove(&cached_path);
        }
        Ok(())
    }

    /// Move cached bytes (and dirty state) for a rename, including descendants.
    pub fn rename(&self, from: &str, to: &str) -> Result<(), RemoteError> {
        let from = normalize(from);
        let to = normalize(to);
        if from == to || from == "/" || to.starts_with(&format!("{from}/")) {
            return Ok(());
        }
        let prefix = format!("{from}/");
        let moves: Vec<(String, String, PathBuf, PathBuf)> = {
            let paths = self.paths.read().unwrap();
            paths
                .iter()
                .filter(|(p, _)| **p == from || p.starts_with(&prefix))
                .map(|(p, old_local)| {
                    let new_remote = format!("{}{}", to, &p[from.len()..]);
                    let new_local = self.local_path(&new_remote);
                    (p.clone(), new_remote, old_local.clone(), new_local)
                })
                .collect()
        };

        for (_, _, old_local, new_local) in &moves {
            if old_local == new_local {
                continue;
            }
            if old_local.is_file() {
                std::fs::rename(old_local, new_local)?;
                set_private_file_mode(new_local)?;
            }
            let old_meta = self.meta_path(old_local);
            let new_meta = self.meta_path(new_local);
            if old_meta.is_file() {
                std::fs::rename(&old_meta, &new_meta)?;
                set_private_file_mode(&new_meta)?;
            }
        }

        let mut paths = self.paths.write().unwrap();
        let mut dirty = self.dirty.write().unwrap();
        for (old_remote, new_remote, old_local, new_local) in moves {
            paths.remove(&old_remote);
            if let Some(existing) = paths.remove(&new_remote) {
                // A rename that replaces an existing object drops its cache.
                let _ = remove_if_present(&existing);
                let _ = remove_if_present(&self.meta_path(&existing));
                dirty.remove(&new_remote);
            }
            paths.insert(new_remote.clone(), new_local);
            if dirty.remove(&old_remote) {
                dirty.insert(new_remote);
            }
            let _ = old_local;
        }
        Ok(())
    }

    /// Paths with unsaved local changes. Used to best-effort sync on unmount.
    pub fn dirty_paths(&self) -> Vec<String> {
        let dirty = self.dirty.read().unwrap();
        let mut paths: Vec<String> = dirty.iter().cloned().collect();
        paths.sort();
        paths
    }

    fn register(&self, remote_path: &str, local: PathBuf) {
        self.paths
            .write()
            .unwrap()
            .insert(remote_path.to_owned(), local);
    }

    fn is_fresh(&self, local: &Path, metadata: &RemoteMetadata) -> bool {
        let Ok(bytes) = std::fs::read(self.meta_path(local)) else {
            return false;
        };
        let Ok(meta) = serde_json::from_slice::<CacheMeta>(&bytes) else {
            return false;
        };
        meta == CacheMeta::from_remote(metadata)
            && std::fs::metadata(local).is_ok_and(|m| m.len() == meta.size)
    }

    fn meta_path(&self, local: &Path) -> PathBuf {
        let mut name = local.file_name().unwrap_or_default().to_os_string();
        name.push(".meta");
        local.with_file_name(name)
    }

    fn temp_path(&self, destination: &Path, purpose: &str) -> PathBuf {
        let seq = self.sequence.fetch_add(1, Ordering::Relaxed);
        let name = format!(
            "{}.{}-{}-{purpose}.tmp",
            destination
                .file_name()
                .unwrap_or_default()
                .to_string_lossy(),
            std::process::id(),
            seq
        );
        destination.with_file_name(name)
    }

    fn write_meta(&self, local: &Path, meta: &CacheMeta) -> Result<(), RemoteError> {
        let bytes = serde_json::to_vec(meta)?;
        let destination = self.meta_path(local);
        let temp = self.temp_path(&destination, "meta");
        let mut file = private_create_new(&temp)?;
        if let Err(err) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = std::fs::remove_file(&temp);
            return Err(RemoteError::Io(err));
        }
        drop(file);
        if let Err(err) = std::fs::rename(&temp, &destination) {
            let _ = std::fs::remove_file(&temp);
            return Err(RemoteError::Io(err));
        }
        Ok(())
    }
}

fn remove_if_present(path: &Path) -> Result<(), RemoteError> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(RemoteError::Io(err)),
    }
}

fn private_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

fn private_create(path: &Path) -> Result<File, RemoteError> {
    Ok(private_options().create(true).truncate(true).open(path)?)
}

fn private_create_new(path: &Path) -> Result<File, RemoteError> {
    Ok(private_options().create_new(true).open(path)?)
}

#[cfg(unix)]
fn set_private_file_mode(path: &Path) -> Result<(), RemoteError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_private_file_mode(_path: &Path) -> Result<(), RemoteError> {
    Ok(())
}

#[cfg(unix)]
fn set_private_dir_mode(path: &Path) -> Result<(), RemoteError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_private_dir_mode(_path: &Path) -> Result<(), RemoteError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    #[derive(Debug, Default)]
    struct FakeRemote {
        files: Mutex<HashMap<String, Vec<u8>>>,
        versions: Mutex<HashMap<String, u64>>,
        downloads: AtomicUsize,
        uploads: AtomicUsize,
        fail_downloads: AtomicBool,
    }

    impl FakeRemote {
        fn with_file(path: &str, bytes: &[u8], version: u64) -> Self {
            let mut files = HashMap::new();
            files.insert(path.to_owned(), bytes.to_vec());
            let mut versions = HashMap::new();
            versions.insert(path.to_owned(), version);
            Self {
                files: Mutex::new(files),
                versions: Mutex::new(versions),
                ..Self::default()
            }
        }

        fn set_file(&self, path: &str, bytes: &[u8], version: u64) {
            self.files
                .lock()
                .unwrap()
                .insert(path.to_owned(), bytes.to_vec());
            self.versions
                .lock()
                .unwrap()
                .insert(path.to_owned(), version);
        }

        fn download_count(&self) -> usize {
            self.downloads.load(Ordering::SeqCst)
        }

        fn upload_count(&self) -> usize {
            self.uploads.load(Ordering::SeqCst)
        }
    }

    impl GlobusRemote for FakeRemote {
        fn stat(&self, path: &str) -> Result<RemoteMetadata, RemoteError> {
            let files = self.files.lock().unwrap();
            let bytes = files
                .get(path)
                .ok_or_else(|| RemoteError::NotFound(path.to_owned()))?;
            let version = self
                .versions
                .lock()
                .unwrap()
                .get(path)
                .copied()
                .unwrap_or(1);
            Ok(RemoteMetadata {
                path: path.to_owned(),
                name: path.rsplit('/').next().unwrap_or("").to_owned(),
                kind: crate::globus::RemoteKind::File,
                size: bytes.len() as u64,
                mtime: UNIX_EPOCH + Duration::from_secs(version),
                atime: None,
                mode: 0o100600,
                link_target: None,
            })
        }

        fn ls(&self, _path: &str) -> Result<Vec<crate::globus::RemoteEntry>, RemoteError> {
            Ok(Vec::new())
        }

        fn download(&self, path: &str, dest: &Path) -> Result<(), RemoteError> {
            self.downloads.fetch_add(1, Ordering::SeqCst);
            if self.fail_downloads.load(Ordering::SeqCst) {
                let mut file = File::create(dest)?;
                file.write_all(b"partial")?;
                return Err(RemoteError::Other("download failed".into()));
            }
            let files = self.files.lock().unwrap();
            let bytes = files
                .get(path)
                .ok_or_else(|| RemoteError::NotFound(path.to_owned()))?;
            let mut file = File::create(dest)?;
            file.write_all(bytes)?;
            Ok(())
        }

        fn upload(&self, src: &Path, path: &str) -> Result<(), RemoteError> {
            self.uploads.fetch_add(1, Ordering::SeqCst);
            let bytes = std::fs::read(src)?;
            self.files.lock().unwrap().insert(path.to_owned(), bytes);
            let version = self
                .versions
                .lock()
                .unwrap()
                .get(path)
                .copied()
                .unwrap_or(1)
                + 1;
            self.versions
                .lock()
                .unwrap()
                .insert(path.to_owned(), version);
            Ok(())
        }

        fn mkdir(&self, _path: &str) -> Result<(), RemoteError> {
            Ok(())
        }

        fn rename(&self, from: &str, to: &str) -> Result<(), RemoteError> {
            let file = self
                .files
                .lock()
                .unwrap()
                .remove(from)
                .ok_or_else(|| RemoteError::NotFound(from.to_owned()))?;
            self.files.lock().unwrap().insert(to.to_owned(), file);
            Ok(())
        }

        fn remove(&self, path: &str, _recursive: bool) -> Result<(), RemoteError> {
            self.files.lock().unwrap().remove(path);
            Ok(())
        }
    }

    #[test]
    fn local_path_is_hashed_and_stable() {
        let dir = tempfile::tempdir().unwrap();
        let cache = CacheManager::new(dir.path().join("cache")).unwrap();
        let a = cache.local_path("//dir//file.txt");
        let b = cache.local_path("/dir/file.txt");
        assert_eq!(a, b);
        assert_eq!(a.parent().unwrap(), cache.root.as_path());
        assert_ne!(a, cache.local_path("/dir/other.txt"));
    }

    #[test]
    fn cache_hit_and_stale_redownload() {
        let dir = tempfile::tempdir().unwrap();
        let cache = CacheManager::new(dir.path().join("cache")).unwrap();
        let remote = FakeRemote::with_file("/dir/f.txt", b"v1", 1);

        let local = cache.ensure_cached(&remote, "/dir//f.txt").unwrap();
        assert_eq!(std::fs::read(&local).unwrap(), b"v1");
        assert_eq!(remote.download_count(), 1);

        cache.ensure_cached(&remote, "/dir/f.txt").unwrap();
        assert_eq!(
            remote.download_count(),
            1,
            "unchanged remote must be a cache hit"
        );

        remote.set_file("/dir/f.txt", b"v2-longer", 2);
        let local = cache.ensure_cached(&remote, "/dir/f.txt").unwrap();
        assert_eq!(std::fs::read(&local).unwrap(), b"v2-longer");
        assert_eq!(remote.download_count(), 2);
    }

    #[test]
    fn failed_download_leaves_no_cache_file() {
        let dir = tempfile::tempdir().unwrap();
        let cache = CacheManager::new(dir.path().join("cache")).unwrap();
        let remote = FakeRemote::with_file("/bad", b"payload", 1);
        remote.fail_downloads.store(true, Ordering::SeqCst);

        assert!(cache.ensure_cached(&remote, "/bad").is_err());
        assert!(!cache.local_path("/bad").exists());
        assert!(!cache.meta_path(&cache.local_path("/bad")).exists());
        let leftovers: Vec<_> = std::fs::read_dir(&cache.root)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        assert!(
            leftovers.is_empty(),
            "temp files must be cleaned up: {leftovers:?}"
        );
    }

    #[test]
    fn dirty_sync_and_forget() {
        let dir = tempfile::tempdir().unwrap();
        let cache = CacheManager::new(dir.path().join("cache")).unwrap();
        let remote = FakeRemote::with_file("/f", b"old", 1);
        let local = cache.ensure_cached(&remote, "/f").unwrap();

        std::fs::write(&local, b"new bytes").unwrap();
        cache.mark_dirty("/f");
        assert!(cache.is_dirty("/f"));
        cache.sync(&remote, "/f").unwrap();
        assert!(!cache.is_dirty("/f"));
        assert_eq!(remote.upload_count(), 1);
        assert_eq!(
            remote.files.lock().unwrap().get("/f").unwrap(),
            b"new bytes"
        );

        cache.mark_dirty("/f");
        cache.forget("/f").unwrap();
        assert!(!local.exists());
        assert!(!cache.meta_path(&local).exists());
        assert!(!cache.is_dirty("/f"));
    }

    #[test]
    fn failed_sync_keeps_dirty_bit() {
        #[derive(Debug)]
        struct FailingRemote;
        impl GlobusRemote for FailingRemote {
            fn stat(&self, _p: &str) -> Result<RemoteMetadata, RemoteError> {
                Err(RemoteError::Other("no stat".into()))
            }
            fn ls(&self, _p: &str) -> Result<Vec<crate::globus::RemoteEntry>, RemoteError> {
                Ok(Vec::new())
            }
            fn download(&self, _p: &str, _d: &Path) -> Result<(), RemoteError> {
                Ok(())
            }
            fn upload(&self, _s: &Path, _p: &str) -> Result<(), RemoteError> {
                Err(RemoteError::PermissionDenied("read-only".into()))
            }
            fn mkdir(&self, _p: &str) -> Result<(), RemoteError> {
                Ok(())
            }
            fn rename(&self, _f: &str, _t: &str) -> Result<(), RemoteError> {
                Ok(())
            }
            fn remove(&self, _p: &str, _r: bool) -> Result<(), RemoteError> {
                Ok(())
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let cache = CacheManager::new(dir.path().join("cache")).unwrap();
        let local = cache.create_empty("/new").unwrap();
        std::fs::write(&local, b"data").unwrap();
        cache.mark_dirty("/new");

        let err = cache.sync(&FailingRemote, "/new").unwrap_err();
        assert_eq!(err.errno(), libc::EACCES);
        assert!(cache.is_dirty("/new"));
    }

    #[test]
    fn rename_moves_cache_and_dirty_flag() {
        let dir = tempfile::tempdir().unwrap();
        let cache = CacheManager::new(dir.path().join("cache")).unwrap();
        let remote = FakeRemote::with_file("/a/f", b"one", 1);
        let one = cache.ensure_cached(&remote, "/a/f").unwrap();
        cache.mark_dirty("/a/f");

        cache.rename("/a", "/b").unwrap();

        assert!(!one.exists());
        assert!(!cache.is_dirty("/a/f"));
        assert!(cache.is_dirty("/b/f"));
        assert_eq!(std::fs::read(cache.local_path("/b/f")).unwrap(), b"one");
        assert!(cache.meta_path(&cache.local_path("/b/f")).is_file());
    }
}
