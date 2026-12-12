//! FUSE filesystem implementation backed by a [`GlobusRemote`].
//!
//! Metadata comes from the remote; file contents are staged in the local
//! [`CacheManager`] and uploaded when the last writer closes the file.

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

use fuser::{
    AccessFlags, BsdFileFlags, Config as MountConfig, Errno, FileAttr, FileHandle, FileType,
    Filesystem, FopenFlags, Generation, INodeNo, KernelConfig, LockOwner, MountOption, OpenAccMode,
    OpenFlags, Owner, RenameFlags, ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory, ReplyEmpty,
    ReplyEntry, ReplyOpen, ReplyStatfs, ReplyWrite, ReplyXattr, Request, SessionACL, TimeOrNow,
    WriteFlags,
};

use crate::cache::CacheManager;
use crate::config::Config;
use crate::globus::{GlobusRemote, RemoteEntry, RemoteError, RemoteKind, RemoteMetadata};
use crate::inode::InodeTable;

/// An open file handle and the path (and flags) it was opened for.
#[derive(Debug, Clone)]
struct OpenHandle {
    path: String,
    flags: i32,
}

#[derive(Debug, Default)]
struct Handles {
    next: u64,
    by_id: HashMap<u64, OpenHandle>,
}

/// Short-lived cache for `stat` and `ls` results. Disabled when TTL is zero.
#[derive(Debug, Default)]
struct MetadataCache {
    ttl: Duration,
    stats: RwLock<HashMap<String, (Instant, RemoteMetadata)>>,
    listings: RwLock<HashMap<String, (Instant, Vec<RemoteEntry>)>>,
}

impl MetadataCache {
    fn new(ttl_secs: u64) -> Self {
        Self {
            ttl: Duration::from_secs(ttl_secs),
            ..Self::default()
        }
    }

    fn fresh(&self, at: Instant) -> bool {
        !self.ttl.is_zero() && at.elapsed() <= self.ttl
    }

    fn stat(&self, path: &str) -> Option<RemoteMetadata> {
        if self.ttl.is_zero() {
            return None;
        }
        self.stats
            .read()
            .unwrap()
            .get(path)
            .filter(|(at, _)| self.fresh(*at))
            .map(|(_, value)| value.clone())
    }

    fn listing(&self, path: &str) -> Option<Vec<RemoteEntry>> {
        if self.ttl.is_zero() {
            return None;
        }
        self.listings
            .read()
            .unwrap()
            .get(path)
            .filter(|(at, _)| self.fresh(*at))
            .map(|(_, value)| value.clone())
    }

    fn put_stat(&self, path: &str, value: &RemoteMetadata) {
        if self.ttl.is_zero() {
            return;
        }
        self.stats
            .write()
            .unwrap()
            .insert(path.to_owned(), (Instant::now(), value.clone()));
    }

    fn put_listing(&self, path: &str, value: &[RemoteEntry]) {
        if self.ttl.is_zero() {
            return;
        }
        self.listings
            .write()
            .unwrap()
            .insert(path.to_owned(), (Instant::now(), value.to_vec()));
    }

    fn invalidate(&self, path: &str) {
        self.stats.write().unwrap().remove(path);
        self.listings.write().unwrap().remove(path);
    }

    fn invalidate_prefix(&self, prefix: &str) {
        self.stats
            .write()
            .unwrap()
            .retain(|path, _| !path.starts_with(prefix));
        self.listings
            .write()
            .unwrap()
            .retain(|path, _| !path.starts_with(prefix));
    }

    fn invalidate_parent(&self, path: &str) {
        let parent = match path.rsplit_once('/') {
            Some(("", _)) | None => "/",
            Some((parent, _)) => parent,
        };
        self.invalidate(parent);
    }
}

/// The FUSE filesystem exposed to the kernel.
pub struct GlobusFs {
    remote: Arc<dyn GlobusRemote>,
    config: Arc<Config>,
    inodes: InodeTable,
    cache: CacheManager,
    metadata: MetadataCache,
    handles: RwLock<Handles>,
    // One mutex per path serializes writes against uploads of that path.
    path_locks: RwLock<HashMap<String, Arc<Mutex<()>>>>,
}

impl GlobusFs {
    /// Construct a filesystem from a remote implementation and mount configuration.
    pub fn new(remote: Arc<dyn GlobusRemote>, config: Arc<Config>) -> anyhow::Result<Self> {
        let cache = CacheManager::new(config.cache_dir.clone())?;
        let metadata_ttl = config.metadata_cache_ttl_secs;
        Ok(Self {
            remote,
            config,
            inodes: InodeTable::new(),
            cache,
            metadata: MetadataCache::new(metadata_ttl),
            handles: RwLock::new(Handles::default()),
            path_locks: RwLock::new(HashMap::new()),
        })
    }

    fn ttl(&self) -> Duration {
        Duration::from_secs(self.config.metadata_ttl_secs)
    }

    fn remote_stat(&self, path: &str) -> Result<RemoteMetadata, RemoteError> {
        if let Some(metadata) = self.metadata.stat(path) {
            return Ok(metadata);
        }
        let metadata = self.remote.stat(path)?;
        self.metadata.put_stat(path, &metadata);
        Ok(metadata)
    }

    fn remote_ls(&self, path: &str) -> Result<Vec<RemoteEntry>, RemoteError> {
        if let Some(entries) = self.metadata.listing(path) {
            return Ok(entries);
        }
        let entries = self.remote.ls(path)?;
        self.metadata.put_listing(path, &entries);
        Ok(entries)
    }

    fn invalidate_path(&self, path: &str) {
        self.metadata.invalidate(path);
        self.metadata.invalidate_parent(path);
    }

    fn path_of(&self, ino: INodeNo) -> Result<String, Errno> {
        self.inodes.path(ino.into()).ok_or(Errno::ENOENT)
    }

    fn child_path(&self, parent: INodeNo, name: &OsStr) -> Result<String, Errno> {
        let name = name.to_str().ok_or(Errno::EINVAL)?;
        if name.is_empty() || name == "." || name == ".." || name.contains('/') {
            return Err(Errno::EINVAL);
        }
        let parent = self.path_of(parent)?;
        Ok(if parent == "/" {
            format!("/{name}")
        } else {
            format!("{parent}/{name}")
        })
    }

    fn attr_from_metadata(&self, ino: INodeNo, metadata: &RemoteMetadata) -> FileAttr {
        let kind = file_type(metadata.kind);
        FileAttr {
            ino,
            size: metadata.size,
            blocks: metadata.size.div_ceil(512),
            atime: metadata.atime.unwrap_or(metadata.mtime),
            mtime: metadata.mtime,
            ctime: metadata.mtime,
            crtime: metadata.mtime,
            kind,
            perm: (metadata.mode & 0o7777) as u16,
            nlink: 1,
            uid: self.config.uid,
            gid: self.config.gid,
            rdev: 0,
            blksize: 4096,
            flags: 0,
        }
    }

    /// Attributes for a file that exists only locally (not yet uploaded).
    fn local_attr(&self, ino: INodeNo, path: &str, kind: FileType, perm: u16) -> FileAttr {
        let local = self.cache.local_path(path);
        let metadata = std::fs::metadata(&local).ok();
        let size = metadata.as_ref().map_or(0, |m| m.len());
        let modified = metadata
            .as_ref()
            .and_then(|m| m.modified().ok())
            .unwrap_or_else(SystemTime::now);
        FileAttr {
            ino,
            size,
            blocks: size.div_ceil(512),
            atime: modified,
            mtime: modified,
            ctime: modified,
            crtime: modified,
            kind,
            perm,
            nlink: 1,
            uid: self.config.uid,
            gid: self.config.gid,
            rdev: 0,
            blksize: 4096,
            flags: 0,
        }
    }

    fn path_lock(&self, path: &str) -> Arc<Mutex<()>> {
        let mut locks = self.path_locks.write().unwrap();
        locks
            .entry(path.to_owned())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    fn alloc_handle(&self, path: String, flags: i32) -> u64 {
        let mut handles = self.handles.write().unwrap();
        let id = handles.next + 1;
        handles.next = id;
        handles.by_id.insert(id, OpenHandle { path, flags });
        id
    }

    fn handle_path(&self, fh: FileHandle) -> Result<(String, i32), Errno> {
        let handles = self.handles.read().unwrap();
        let handle = handles.by_id.get(&fh.0).ok_or(Errno::EBADF)?;
        Ok((handle.path.clone(), handle.flags))
    }

    fn sync_path(&self, path: &str) -> Result<(), RemoteError> {
        let lock = self.path_lock(path);
        let _guard = lock.lock().unwrap();
        if let Err(err) = self.cache.sync(self.remote.as_ref(), path) {
            // Never hide an upload failure: the kernel may ignore errors from
            // RELEASE, so this is the user's only signal that data was lost.
            tracing::error!("failed to upload cached file {path}: {err}");
            return Err(err);
        }
        self.invalidate_path(path);
        Ok(())
    }
}

fn file_type(kind: RemoteKind) -> FileType {
    match kind {
        RemoteKind::File => FileType::RegularFile,
        RemoteKind::Directory => FileType::Directory,
        RemoteKind::Symlink => FileType::Symlink,
    }
}

fn reply_errno(err: &RemoteError) -> Errno {
    let errno = err.errno();
    // Negative lookups are normal: macOS Finder probes for `._.` AppleDouble
    // files constantly. Log real failures only.
    if errno != libc::ENOENT {
        tracing::warn!("globus operation failed: {err}");
    }
    Errno::from_i32(errno)
}

impl Filesystem for GlobusFs {
    fn init(&mut self, _req: &Request, _config: &mut KernelConfig) -> Result<(), std::io::Error> {
        tracing::info!("globus filesystem initialized");
        Ok(())
    }

    fn destroy(&self) {
        // Best effort: flush anything still dirty if the mount goes away
        // without the kernel closing every file first.
        for path in self.cache.dirty_paths() {
            if let Err(err) = self.sync_path(&path) {
                tracing::warn!("failed to sync {path} on unmount: {err}");
            }
        }
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        let path = match self.path_of(ino) {
            Ok(path) => path,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        match self.remote_stat(&path) {
            Ok(metadata) => {
                let mut attr = self.attr_from_metadata(ino, &metadata);
                // The cached copy is authoritative for size and for timestamps
                // set locally (e.g. by rsync after an upload).
                if let Ok(local) = std::fs::metadata(self.cache.local_path(&path)) {
                    attr.size = local.len();
                    attr.blocks = attr.size.div_ceil(512);
                    if let Ok(accessed) = local.accessed() {
                        attr.atime = accessed;
                    }
                    if let Ok(modified) = local.modified() {
                        attr.mtime = modified;
                    }
                }
                reply.attr(&self.ttl(), &attr);
            }
            // A file created locally but not yet uploaded exists only in the cache.
            Err(RemoteError::NotFound(_)) if self.cache.is_dirty(&path) => {
                let attr = self.local_attr(ino, &path, FileType::RegularFile, 0o600);
                reply.attr(&self.ttl(), &attr);
            }
            Err(err) => reply.error(reply_errno(&err)),
        }
    }

    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let path = match self.child_path(parent, name) {
            Ok(path) => path,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        match self.remote_stat(&path) {
            Ok(metadata) => {
                let ino = INodeNo(self.inodes.get_or_insert(&path));
                let attr = self.attr_from_metadata(ino, &metadata);
                reply.entry(&self.ttl(), &attr, Generation(0));
            }
            Err(RemoteError::NotFound(_)) if self.cache.is_dirty(&path) => {
                let ino = INodeNo(self.inodes.get_or_insert(&path));
                let attr = self.local_attr(ino, &path, FileType::RegularFile, 0o600);
                reply.entry(&self.ttl(), &attr, Generation(0));
            }
            Err(err) => reply.error(reply_errno(&err)),
        }
    }

    fn readdir(
        &self,
        _req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        let path = match self.path_of(ino) {
            Ok(path) => path,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        let entries = match self.remote_ls(&path) {
            Ok(entries) => entries,
            Err(err) => {
                reply.error(reply_errno(&err));
                return;
            }
        };

        let mut list: Vec<(INodeNo, FileType, OsString)> = Vec::with_capacity(entries.len() + 2);
        list.push((ino, FileType::Directory, OsString::from(".")));
        let parent = if path == "/" {
            INodeNo::ROOT
        } else {
            let trimmed = path.trim_end_matches('/');
            let parent_path = trimmed
                .rsplit_once('/')
                .map_or("/", |(p, _)| if p.is_empty() { "/" } else { p });
            INodeNo(self.inodes.get_or_insert(parent_path))
        };
        list.push((parent, FileType::Directory, OsString::from("..")));
        for entry in entries {
            let child = if path == "/" {
                format!("/{}", entry.name)
            } else {
                format!("{}/{}", path, entry.name)
            };
            let child_ino = INodeNo(self.inodes.get_or_insert(&child));
            list.push((child_ino, file_type(entry.kind), OsString::from(entry.name)));
        }

        for (index, (child_ino, kind, name)) in list.into_iter().enumerate() {
            let next_offset = index as u64 + 1;
            if next_offset <= offset {
                continue;
            }
            if reply.add(child_ino, next_offset, kind, name) {
                break;
            }
        }
        reply.ok();
    }

    fn open(
        &self,
        _req: &Request,
        ino: INodeNo,
        flags: OpenFlags,
        _kill_suid_gid: bool,
        reply: ReplyOpen,
    ) {
        let path = match self.path_of(ino) {
            Ok(path) => path,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        let writing = matches!(
            flags.acc_mode(),
            OpenAccMode::O_WRONLY | OpenAccMode::O_RDWR
        );
        match self.cache.ensure_cached(self.remote.as_ref(), &path) {
            Ok(local) => {
                if writing && flags.0 & libc::O_TRUNC != 0 {
                    if let Err(err) = File::options().write(true).truncate(true).open(&local) {
                        reply.error(Errno::from(err));
                        return;
                    }
                    self.cache.mark_dirty(&path);
                }
            }
            Err(RemoteError::NotFound(_)) if writing => {
                if let Err(err) = self.cache.create_empty(&path) {
                    reply.error(reply_errno(&err));
                    return;
                }
                self.cache.mark_dirty(&path);
            }
            Err(err) => {
                reply.error(reply_errno(&err));
                return;
            }
        }
        let fh = self.alloc_handle(path, flags.0);
        reply.opened(FileHandle(fh), FopenFlags::empty());
    }

    fn read(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyData,
    ) {
        let (path, _) = match self.handle_path(fh) {
            Ok(handle) => handle,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        let local = self.cache.local_path(&path);
        let mut file = match File::open(&local) {
            Ok(file) => file,
            Err(err) => {
                reply.error(Errno::from(err));
                return;
            }
        };
        if let Err(err) = file.seek(SeekFrom::Start(offset)) {
            reply.error(Errno::from(err));
            return;
        }
        let mut buffer = vec![0u8; size as usize];
        let mut filled = 0usize;
        while filled < buffer.len() {
            match file.read(&mut buffer[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(ref err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    reply.error(Errno::from(err));
                    return;
                }
            }
        }
        reply.data(&buffer[..filled]);
    }

    fn write(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        data: &[u8],
        _write_flags: WriteFlags,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
        let (path, flags) = match self.handle_path(fh) {
            Ok(handle) => handle,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        let lock = self.path_lock(&path);
        let _guard = lock.lock().unwrap();
        let local = self.cache.local_path(&path);
        let mut file = match OpenOptions::new().write(true).open(&local) {
            Ok(file) => file,
            Err(err) => {
                reply.error(Errno::from(err));
                return;
            }
        };
        let position = if flags & libc::O_APPEND != 0 {
            SeekFrom::End(0)
        } else {
            SeekFrom::Start(offset)
        };
        if let Err(err) = file.seek(position).and_then(|_| file.write_all(data)) {
            reply.error(Errno::from(err));
            return;
        }
        self.cache.mark_dirty(&path);
        reply.written(data.len() as u32);
    }

    fn flush(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _lock_owner: LockOwner,
        reply: ReplyEmpty,
    ) {
        let (path, _) = match self.handle_path(fh) {
            Ok(handle) => handle,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        match self.sync_path(&path) {
            Ok(()) => reply.ok(),
            Err(err) => reply.error(reply_errno(&err)),
        }
    }

    fn fsync(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _datasync: bool,
        reply: ReplyEmpty,
    ) {
        let (path, _) = match self.handle_path(fh) {
            Ok(handle) => handle,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        match self.sync_path(&path) {
            Ok(()) => reply.ok(),
            Err(err) => reply.error(reply_errno(&err)),
        }
    }

    fn release(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        let (path, _) = match self.handle_path(fh) {
            Ok(handle) => handle,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        let result = self.sync_path(&path);
        self.handles.write().unwrap().by_id.remove(&fh.0);
        match result {
            Ok(()) => reply.ok(),
            Err(err) => reply.error(reply_errno(&err)),
        }
    }

    fn create(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        _umask: u32,
        flags: i32,
        _kill_suid_gid: bool,
        _owner: Owner,
        reply: ReplyCreate,
    ) {
        let path = match self.child_path(parent, name) {
            Ok(path) => path,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        let remote_meta = match self.remote_stat(&path) {
            Ok(metadata) => Some(metadata),
            Err(RemoteError::NotFound(_)) => None,
            Err(err) => {
                reply.error(reply_errno(&err));
                return;
            }
        };
        let existed = remote_meta.is_some();
        let local = if existed {
            match self.cache.ensure_cached(self.remote.as_ref(), &path) {
                Ok(local) => local,
                Err(err) => {
                    reply.error(reply_errno(&err));
                    return;
                }
            }
        } else {
            match self.cache.create_empty(&path) {
                Ok(local) => local,
                Err(err) => {
                    reply.error(reply_errno(&err));
                    return;
                }
            }
        };
        if flags & libc::O_TRUNC != 0 || !existed {
            if let Err(err) = File::options().write(true).truncate(true).open(&local) {
                reply.error(Errno::from(err));
                return;
            }
            self.cache.mark_dirty(&path);
        }
        self.invalidate_path(&path);
        let ino = INodeNo(self.inodes.get_or_insert(&path));
        // Keep the remote mode for an existing file opened with O_CREAT.
        let perm = remote_meta.map_or((mode & 0o7777) as u16, |m| (m.mode & 0o7777) as u16);
        let attr = self.local_attr(ino, &path, FileType::RegularFile, perm);
        let fh = self.alloc_handle(path.clone(), flags);
        reply.created(
            &self.ttl(),
            &attr,
            Generation(0),
            FileHandle(fh),
            FopenFlags::empty(),
        );
    }

    /// macFUSE's FSKit backend creates new files with `mknod` followed by
    /// `open`, rather than the `create` request Linux sends.
    fn mknod(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        _umask: u32,
        _rdev: u32,
        _owner: Owner,
        reply: ReplyEntry,
    ) {
        if mode & crate::globus::S_IFMT != RemoteKind::File.type_bits() {
            reply.error(Errno::ENOSYS);
            return;
        }
        let path = match self.child_path(parent, name) {
            Ok(path) => path,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        match self.remote_stat(&path) {
            Ok(_) => {
                reply.error(Errno::EEXIST);
                return;
            }
            Err(RemoteError::NotFound(_)) => {}
            Err(err) => {
                reply.error(reply_errno(&err));
                return;
            }
        }
        if let Err(err) = self.cache.create_empty(&path) {
            reply.error(reply_errno(&err));
            return;
        }
        self.cache.mark_dirty(&path);
        self.invalidate_path(&path);
        let ino = INodeNo(self.inodes.get_or_insert(&path));
        let attr = self.local_attr(ino, &path, FileType::RegularFile, (mode & 0o7777) as u16);
        reply.entry(&self.ttl(), &attr, Generation(0));
    }

    fn mkdir(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        _umask: u32,
        _owner: Owner,
        reply: ReplyEntry,
    ) {
        let path = match self.child_path(parent, name) {
            Ok(path) => path,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        if let Err(err) = self.remote.mkdir(&path) {
            reply.error(reply_errno(&err));
            return;
        }
        self.invalidate_path(&path);
        let ino = INodeNo(self.inodes.get_or_insert(&path));
        let attr = self.local_attr(ino, &path, FileType::Directory, (mode & 0o7777) as u16);
        reply.entry(&self.ttl(), &attr, Generation(0));
    }

    fn unlink(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let path = match self.child_path(parent, name) {
            Ok(path) => path,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        if let Err(err) = self.remote.remove(&path, false) {
            reply.error(reply_errno(&err));
            return;
        }
        if let Err(err) = self.cache.forget(&path) {
            tracing::warn!("failed to drop cache for {path}: {err}");
        }
        self.inodes.remove(&path);
        self.invalidate_path(&path);
        reply.ok();
    }

    fn rmdir(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let path = match self.child_path(parent, name) {
            Ok(path) => path,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        // rmdir must not delete a non-empty directory; recursive removal is
        // reserved for explicit recursive deletes, not this FUSE operation.
        if let Err(err) = self.remote.remove(&path, false) {
            reply.error(reply_errno(&err));
            return;
        }
        if let Err(err) = self.cache.forget(&path) {
            tracing::warn!("failed to drop cache for {path}: {err}");
        }
        self.inodes.remove(&path);
        self.invalidate_path(&path);
        reply.ok();
    }

    fn rename(
        &self,
        _req: &Request,
        parent: INodeNo,
        name: &OsStr,
        newparent: INodeNo,
        newname: &OsStr,
        flags: RenameFlags,
        _owner: Option<Owner>,
        reply: ReplyEmpty,
    ) {
        // rsync uses renamex_np with RENAME_EXCL on macOS. Atomic swap has no
        // equivalent in the Globus API, so report it as unsupported.
        #[cfg(target_os = "macos")]
        if flags.contains(RenameFlags::RENAME_SWAP) {
            reply.error(Errno::ENOTSUP);
            return;
        }
        #[cfg(target_os = "linux")]
        if flags.contains(RenameFlags::RENAME_EXCHANGE) {
            reply.error(Errno::ENOTSUP);
            return;
        }
        #[cfg(target_os = "macos")]
        let exclusive = flags.contains(RenameFlags::RENAME_EXCL);
        #[cfg(target_os = "linux")]
        let exclusive = flags.contains(RenameFlags::RENAME_NOREPLACE);
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        let exclusive = false;

        let from = match self.child_path(parent, name) {
            Ok(path) => path,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        let to = match self.child_path(newparent, newname) {
            Ok(path) => path,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        if from == to {
            reply.ok();
            return;
        }
        if exclusive && self.remote_stat(&to).is_ok() {
            reply.error(Errno::EEXIST);
            return;
        }
        let source_on_remote = match self.remote_stat(&from) {
            Ok(_) => true,
            Err(RemoteError::NotFound(_)) => false,
            Err(err) => {
                reply.error(reply_errno(&err));
                return;
            }
        };
        if source_on_remote {
            if let Err(err) = self.remote.rename(&from, &to) {
                reply.error(reply_errno(&err));
                return;
            }
        } else if !self.cache.is_dirty(&from) {
            reply.error(Errno::ENOENT);
            return;
        }
        // A dirty file that is not on the remote yet is renamed only in the
        // cache; it will be uploaded to the new path on flush/release.
        // Serialize against writes to either path while moving local state.
        // Locks are acquired in a fixed order to avoid deadlocks.
        let (first, second) = if from <= to {
            (from.as_str(), to.as_str())
        } else {
            (to.as_str(), from.as_str())
        };
        let first_lock = self.path_lock(first);
        let second_lock = self.path_lock(second);
        let _first_guard = first_lock.lock().unwrap();
        let _second_guard = second_lock.lock().unwrap();
        if let Err(err) = self.cache.rename(&from, &to) {
            tracing::warn!("failed to move cached bytes from {from} to {to}: {err}");
        }
        self.inodes.rename(&from, &to);
        // Open handles keep working at their new path.
        let prefix = format!("{from}/");
        let mut handles = self.handles.write().unwrap();
        for handle in handles.by_id.values_mut() {
            if handle.path == from {
                handle.path = to.clone();
            } else if handle.path.starts_with(&prefix) {
                handle.path = format!("{}{}", to, &handle.path[from.len()..]);
            }
        }
        drop(handles);
        self.invalidate_path(&from);
        self.invalidate_path(&to);
        self.metadata.invalidate_prefix(&format!("{from}/"));
        reply.ok();
    }

    fn setattr(
        &self,
        _req: &Request,
        ino: INodeNo,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        ctime: Option<SystemTime>,
        _fh: Option<FileHandle>,
        crtime: Option<SystemTime>,
        chgtime: Option<SystemTime>,
        bkuptime: Option<SystemTime>,
        flags: Option<BsdFileFlags>,
        _kill_suid_gid: bool,
        reply: ReplyAttr,
    ) {
        // Globus has no chmod/chown operation and FSKit sends uid/gid after
        // CREATE, so accept those as no-ops. The extra BSD timestamps and
        // non-zero file flags are not supported either.
        if ctime.is_some()
            || chgtime.is_some()
            || bkuptime.is_some()
            || flags.is_some_and(|f| !f.is_empty())
        {
            reply.error(Errno::ENOSYS);
            return;
        }
        if let Some(mode) = mode {
            tracing::debug!("chmod to {mode:o} ignored: Globus has no chmod operation");
        }
        let _ = (uid, gid, crtime);
        let path = match self.path_of(ino) {
            Ok(path) => path,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        let lock = self.path_lock(&path);
        let _guard = lock.lock().unwrap();
        let local = self.cache.local_path(&path);
        if !local.is_file() {
            // Truncate/timestamp changes need a local file to operate on.
            if let Err(err) = self.cache.ensure_cached(self.remote.as_ref(), &path) {
                reply.error(reply_errno(&err));
                return;
            }
        }
        if let Some(size) = size {
            if let Err(err) = OpenOptions::new()
                .write(true)
                .open(&local)
                .and_then(|f| f.set_len(size))
            {
                reply.error(Errno::from(err));
                return;
            }
            self.cache.mark_dirty(&path);
        }
        if atime.is_some() || mtime.is_some() {
            let current = match std::fs::metadata(&local) {
                Ok(meta) => meta,
                Err(err) => {
                    reply.error(Errno::from(err));
                    return;
                }
            };
            let resolve =
                |value: Option<TimeOrNow>, fallback: std::io::Result<SystemTime>| match value {
                    Some(TimeOrNow::Now) => Ok(SystemTime::now()),
                    Some(TimeOrNow::SpecificTime(time)) => Ok(time),
                    None => fallback,
                };
            let resolved = (|| -> std::io::Result<(SystemTime, SystemTime)> {
                let accessed = resolve(atime, current.accessed())?;
                let modified = resolve(mtime, current.modified())?;
                Ok((accessed, modified))
            })();
            let (accessed, modified) = match resolved {
                Ok(times) => times,
                Err(err) => {
                    reply.error(Errno::from(err));
                    return;
                }
            };
            let times = std::fs::FileTimes::new()
                .set_accessed(accessed)
                .set_modified(modified);
            if let Err(err) = OpenOptions::new()
                .write(true)
                .open(&local)
                .and_then(|f| f.set_times(times))
            {
                reply.error(Errno::from(err));
                return;
            }
        }
        let mut attr = match self.remote_stat(&path) {
            Ok(metadata) => self.attr_from_metadata(ino, &metadata),
            Err(RemoteError::NotFound(_)) if self.cache.is_dirty(&path) => {
                self.local_attr(ino, &path, FileType::RegularFile, 0o600)
            }
            Err(err) => {
                reply.error(reply_errno(&err));
                return;
            }
        };
        // The cached file is authoritative for size and locally set timestamps.
        if let Ok(local_meta) = std::fs::metadata(&local) {
            attr.size = local_meta.len();
            attr.blocks = attr.size.div_ceil(512);
            if let Ok(accessed) = local_meta.accessed() {
                attr.atime = accessed;
            }
            if let Ok(modified) = local_meta.modified() {
                attr.mtime = modified;
            }
        }
        reply.attr(&self.ttl(), &attr);
    }

    fn statfs(&self, _req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
        reply.statfs(0, 0, 0, 0, 0, 4096, 255, 4096);
    }

    fn getxattr(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _name: &OsStr,
        _size: u32,
        reply: ReplyXattr,
    ) {
        // Globus has no extended attributes. Report the attribute as absent
        // rather than leaving fuser's "Not Implemented" warning in the log.
        reply.error(Errno::NO_XATTR);
    }

    fn listxattr(&self, _req: &Request, _ino: INodeNo, size: u32, reply: ReplyXattr) {
        if size == 0 {
            reply.size(0);
        } else {
            reply.data(&[]);
        }
    }

    fn setxattr(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _name: &OsStr,
        _value: &[u8],
        _flags: i32,
        _position: u32,
        reply: ReplyEmpty,
    ) {
        reply.error(Errno::ENOTSUP);
    }

    fn removexattr(&self, _req: &Request, _ino: INodeNo, _name: &OsStr, reply: ReplyEmpty) {
        reply.error(Errno::ENOTSUP);
    }

    fn access(&self, _req: &Request, ino: INodeNo, _mask: AccessFlags, reply: ReplyEmpty) {
        let path = match self.path_of(ino) {
            Ok(path) => path,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        match self.remote_stat(&path) {
            Ok(_) => reply.ok(),
            Err(RemoteError::NotFound(_)) if self.cache.is_dirty(&path) => reply.ok(),
            Err(err) => reply.error(reply_errno(&err)),
        }
    }

    fn readlink(&self, _req: &Request, ino: INodeNo, reply: ReplyData) {
        let path = match self.path_of(ino) {
            Ok(path) => path,
            Err(errno) => {
                reply.error(errno);
                return;
            }
        };
        match self.remote_stat(&path) {
            Ok(metadata) if metadata.kind == RemoteKind::Symlink => match metadata.link_target {
                Some(target) => reply.data(target.as_bytes()),
                None => reply.error(Errno::ENOSYS),
            },
            Ok(_) => reply.error(Errno::ENOSYS),
            Err(err) => reply.error(reply_errno(&err)),
        }
    }
}

/// Mount the filesystem. Blocks until the filesystem is unmounted.
pub fn mount(remote: Arc<dyn GlobusRemote>, config: Config) -> anyhow::Result<()> {
    let mount_point = config.mount_point.clone();
    let filesystem = GlobusFs::new(remote, Arc::new(config))?;

    let mut options = MountConfig::default();
    options
        .mount_options
        .push(MountOption::FSName("globus".into()));
    if filesystem.config.allow_other {
        options.acl = SessionACL::All;
    }
    // fuser 0.19 rejects AutoUnmount unless the ACL is All or RootAndOwner.
    if options.acl != SessionACL::Owner {
        options.mount_options.push(MountOption::AutoUnmount);
    }
    fuser::mount(filesystem, &mount_point, &options)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_kinds_map_to_fuse_file_types() {
        assert_eq!(file_type(RemoteKind::File), FileType::RegularFile);
        assert_eq!(file_type(RemoteKind::Directory), FileType::Directory);
        assert_eq!(file_type(RemoteKind::Symlink), FileType::Symlink);
    }

    #[test]
    fn metadata_cache_stores_invalidates_and_can_be_disabled() {
        let cache = MetadataCache::new(60);
        let metadata = RemoteMetadata {
            path: "/f".into(),
            name: "f".into(),
            kind: RemoteKind::File,
            size: 7,
            mtime: SystemTime::UNIX_EPOCH,
            atime: None,
            mode: 0o100644,
            link_target: None,
        };
        assert!(cache.stat("/f").is_none());
        cache.put_stat("/f", &metadata);
        assert_eq!(cache.stat("/f").unwrap().size, 7);

        let entry = RemoteEntry {
            name: "f".into(),
            kind: RemoteKind::File,
            size: 7,
            mtime: SystemTime::UNIX_EPOCH,
            mode: 0o100644,
        };
        cache.put_listing("/", &[entry]);
        assert_eq!(cache.listing("/").unwrap().len(), 1);

        cache.invalidate_parent("/f");
        assert!(cache.listing("/").is_none());
        cache.invalidate("/f");
        assert!(cache.stat("/f").is_none());

        let disabled = MetadataCache::new(0);
        disabled.put_stat("/f", &metadata);
        assert!(disabled.stat("/f").is_none());
    }

    #[test]
    fn errno_from_remote_error_uses_contract() {
        assert_eq!(
            reply_errno(&RemoteError::NotFound("x".into())),
            Errno::ENOENT
        );
        assert_eq!(
            reply_errno(&RemoteError::PermissionDenied("x".into())),
            Errno::EACCES
        );
        assert_eq!(
            reply_errno(&RemoteError::Unsupported("x".into())),
            Errno::ENOSYS
        );
    }
}
