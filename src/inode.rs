//! Mapping between collection paths and FUSE inode numbers.
//!
//! Inodes are stable for the lifetime of the process: looking up the same path
//! twice always returns the same number, and renaming a directory preserves the
//! inode numbers of all of its descendants (only their paths change).

use std::collections::HashMap;
use std::sync::RwLock;

/// Inode reserved for the root of the mounted collection.
pub(crate) const ROOT_INODE: u64 = 1;

/// Normalize a collection-relative path lexically.
///
/// Repeated separators and `.` components are collapsed, `..` components pop
/// the previous component (clamping at the root), and trailing slashes are
/// removed. The result is always absolute and begins with `/` (or is exactly
/// `/` for the root).
pub(crate) fn normalize(path: &str) -> String {
    let mut components: Vec<&str> = Vec::new();
    for component in path.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                components.pop();
            }
            part => components.push(part),
        }
    }
    if components.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", components.join("/"))
    }
}

#[derive(Debug)]
struct Maps {
    path_to_ino: HashMap<String, u64>,
    ino_to_path: HashMap<u64, String>,
    next_ino: u64,
}

/// Thread-safe inode/path mapping.
#[derive(Debug)]
pub struct InodeTable {
    inner: RwLock<Maps>,
}

impl Default for InodeTable {
    fn default() -> Self {
        Self::new()
    }
}

impl InodeTable {
    /// Create a table whose root inode (1) maps to `/`.
    pub fn new() -> Self {
        let mut path_to_ino = HashMap::new();
        let mut ino_to_path = HashMap::new();
        path_to_ino.insert("/".to_owned(), ROOT_INODE);
        ino_to_path.insert(ROOT_INODE, "/".to_owned());
        Self {
            inner: RwLock::new(Maps {
                path_to_ino,
                ino_to_path,
                next_ino: ROOT_INODE + 1,
            }),
        }
    }

    /// Return the inode for `path`, creating a new mapping if necessary.
    pub fn get_or_insert(&self, path: &str) -> u64 {
        let path = normalize(path);
        if let Some(ino) = self.inner.read().unwrap().path_to_ino.get(&path) {
            return *ino;
        }
        let mut maps = self.inner.write().unwrap();
        // Another thread may have inserted the path while we waited for the lock.
        if let Some(ino) = maps.path_to_ino.get(&path) {
            return *ino;
        }
        let ino = maps.next_ino;
        maps.next_ino += 1;
        maps.path_to_ino.insert(path.clone(), ino);
        maps.ino_to_path.insert(ino, path);
        ino
    }

    /// Return the path for `ino`, if the inode is known.
    pub fn path(&self, ino: u64) -> Option<String> {
        self.inner.read().unwrap().ino_to_path.get(&ino).cloned()
    }

    /// Forget `path` and, if it is a directory, all paths beneath it.
    pub fn remove(&self, path: &str) {
        let path = normalize(path);
        if path == "/" {
            return;
        }
        let mut maps = self.inner.write().unwrap();
        let prefix = format!("{path}/");
        let removed: Vec<(u64, String)> = maps
            .path_to_ino
            .iter()
            .filter(|(p, _)| **p == path || p.starts_with(&prefix))
            .map(|(p, ino)| (*ino, p.clone()))
            .collect();
        for (ino, old_path) in removed {
            maps.path_to_ino.remove(&old_path);
            maps.ino_to_path.remove(&ino);
        }
    }

    /// Reassign a subtree from `from` to `to`, preserving inode numbers.
    ///
    /// The inode for `from` (and for every descendant) keeps its number; the
    /// stored paths are updated. Any previously existing mapping at a
    /// destination path is dropped, matching the replace semantics of rename.
    pub fn rename(&self, from: &str, to: &str) {
        let from = normalize(from);
        let to = normalize(to);
        if from == to || from == "/" || to.starts_with(&format!("{from}/")) {
            return;
        }
        let mut maps = self.inner.write().unwrap();
        let prefix = format!("{from}/");
        let affected: Vec<(u64, String)> = maps
            .path_to_ino
            .iter()
            .filter(|(p, _)| **p == from || p.starts_with(&prefix))
            .map(|(p, ino)| (*ino, p.clone()))
            .collect();
        if affected.is_empty() {
            return;
        }
        // Drop old entries first so the destination can overlap the source
        // subtree without aliasing an inode to two paths.
        for (ino, old_path) in &affected {
            maps.path_to_ino.remove(old_path);
            maps.ino_to_path.remove(ino);
        }
        for (ino, old_path) in affected {
            let new_path = format!("{}{}", to, &old_path[from.len()..]);
            if let Some(existing) = maps.path_to_ino.remove(&new_path) {
                maps.ino_to_path.remove(&existing);
            }
            maps.path_to_ino.insert(new_path.clone(), ino);
            maps.ino_to_path.insert(ino, new_path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_paths() {
        assert_eq!(normalize(""), "/");
        assert_eq!(normalize("/"), "/");
        assert_eq!(normalize("//a///b/./"), "/a/b");
        assert_eq!(normalize("a/b"), "/a/b");
        assert_eq!(normalize("/a/b/../c"), "/a/c");
        assert_eq!(normalize("/../a/../../b"), "/b");
        assert_eq!(normalize("/a/b/.."), "/a");
    }

    #[test]
    fn root_and_repeated_lookup() {
        let table = InodeTable::new();
        assert_eq!(table.path(ROOT_INODE).as_deref(), Some("/"));
        assert_eq!(table.get_or_insert("/"), ROOT_INODE);
        let a = table.get_or_insert("//dir//file.txt/");
        assert_eq!(table.get_or_insert("/dir/file.txt"), a);
        assert_eq!(table.path(a).as_deref(), Some("/dir/file.txt"));
    }

    #[test]
    fn remove_subtree() {
        let table = InodeTable::new();
        let dir = table.get_or_insert("/dir");
        let child = table.get_or_insert("/dir/child");
        let other = table.get_or_insert("/other");
        table.remove("/dir/");
        assert_eq!(table.path(dir), None);
        assert_eq!(table.path(child), None);
        assert_eq!(table.path(other).as_deref(), Some("/other"));
        // The removed inode number is never reused for the root.
        assert_eq!(table.path(ROOT_INODE).as_deref(), Some("/"));
    }

    #[test]
    fn rename_propagates_to_children() {
        let table = InodeTable::new();
        let dir = table.get_or_insert("/old");
        let child = table.get_or_insert("/old/child");
        let grandchild = table.get_or_insert("/old/sub/deep");
        let outside = table.get_or_insert("/keep");

        table.rename("/old", "/new/name");

        assert_eq!(table.path(dir).as_deref(), Some("/new/name"));
        assert_eq!(table.path(child).as_deref(), Some("/new/name/child"));
        assert_eq!(
            table.path(grandchild).as_deref(),
            Some("/new/name/sub/deep")
        );
        assert_eq!(table.path(outside).as_deref(), Some("/keep"));
        assert_eq!(table.get_or_insert("/new/name/child"), child);
        // The old name is gone; looking it up again yields a fresh inode.
        assert_ne!(table.get_or_insert("/old"), dir);
    }

    #[test]
    fn rename_replaces_destination() {
        let table = InodeTable::new();
        let source = table.get_or_insert("/src");
        let source_child = table.get_or_insert("/src/x");
        let dest = table.get_or_insert("/dst");
        let dest_child = table.get_or_insert("/dst/x");

        table.rename("/src", "/dst");

        assert_eq!(table.path(source).as_deref(), Some("/dst"));
        assert_eq!(table.path(source_child).as_deref(), Some("/dst/x"));
        assert_eq!(table.path(dest), None);
        assert_eq!(table.path(dest_child), None);
        assert_eq!(table.get_or_insert("/dst/x"), source_child);
    }

    #[test]
    fn rename_into_own_subtree_is_ignored() {
        let table = InodeTable::new();
        let dir = table.get_or_insert("/a");
        table.rename("/a", "/a/b");
        assert_eq!(table.path(dir).as_deref(), Some("/a"));
    }
}
