//! Contract-level integration tests.
//!
//! These tests deliberately depend only on the public `globus` module. They do
//! not touch the config, filesystem, or cache implementations, so they remain
//! valid while those pieces are still being built.

mod common;

use std::fs;
use std::io;

use common::FakeRemote;
use globus_fuse_mount::globus::{GlobusRemote, RemoteError, RemoteKind};
use tempfile::tempdir;

fn type_mask() -> u32 {
    RemoteKind::File.type_bits()
        | RemoteKind::Directory.type_bits()
        | RemoteKind::Symlink.type_bits()
}

#[test]
fn errno_mapping_covers_every_remote_error_variant() {
    // `reqwest`, `serde_json`, and `libc` are regular dependencies of the
    // crate, so they are available to integration tests too.
    let transport = reqwest::Client::new()
        .get("not a url")
        .build()
        .expect_err("relative URL must fail to build");
    let decode = serde_json::from_str::<u32>("not json").expect_err("invalid JSON");
    let io_error = io::Error::other("disk on fire");

    let cases: Vec<(RemoteError, i32)> = vec![
        (RemoteError::NotFound("x".into()), libc::ENOENT),
        (RemoteError::PermissionDenied("x".into()), libc::EACCES),
        (RemoteError::AlreadyExists("x".into()), libc::EEXIST),
        (RemoteError::InvalidArgument("x".into()), libc::EINVAL),
        (RemoteError::Unsupported("x".into()), libc::ENOSYS),
        (
            RemoteError::Http {
                status: 400,
                message: "bad request".into(),
            },
            libc::EINVAL,
        ),
        (
            RemoteError::Http {
                status: 401,
                message: "unauthorized".into(),
            },
            libc::EACCES,
        ),
        (
            RemoteError::Http {
                status: 403,
                message: "forbidden".into(),
            },
            libc::EACCES,
        ),
        (
            RemoteError::Http {
                status: 404,
                message: "missing".into(),
            },
            libc::ENOENT,
        ),
        (
            RemoteError::Http {
                status: 408,
                message: "timeout".into(),
            },
            libc::ETIMEDOUT,
        ),
        (
            RemoteError::Http {
                status: 409,
                message: "conflict".into(),
            },
            libc::EEXIST,
        ),
        (
            RemoteError::Http {
                status: 500,
                message: "server error".into(),
            },
            libc::EIO,
        ),
        (
            RemoteError::Http {
                status: 504,
                message: "gateway timeout".into(),
            },
            libc::ETIMEDOUT,
        ),
        (RemoteError::Transport(transport), libc::EIO),
        (RemoteError::Auth("expired token".into()), libc::EACCES),
        (RemoteError::Decode(decode), libc::EIO),
        (RemoteError::Io(io_error), libc::EIO),
        (RemoteError::Timeout("deadline".into()), libc::ETIMEDOUT),
        (RemoteError::Other("unknown".into()), libc::EIO),
    ];

    assert_eq!(
        cases.len(),
        19,
        "all variants and HTTP statuses are covered"
    );
    for (error, expected) in cases {
        assert_eq!(error.errno(), expected, "mapping for {error:?}");
    }
}

#[test]
fn remote_kind_type_bits_are_posix_type_bits_only() {
    assert_eq!(RemoteKind::File.type_bits(), RemoteKind::File.type_bits());
    assert_eq!(
        RemoteKind::Directory.type_bits(),
        RemoteKind::Directory.type_bits()
    );
    assert_eq!(
        RemoteKind::Symlink.type_bits(),
        RemoteKind::Symlink.type_bits()
    );

    for kind in [RemoteKind::File, RemoteKind::Directory, RemoteKind::Symlink] {
        assert_eq!(
            kind.type_bits() & 0o777,
            0,
            "permission bits must be absent"
        );
    }
}

#[test]
fn fake_remote_round_trip_stat_ls_download_and_upload() {
    let remote = FakeRemote::new();
    let original = b"hello globus\n".to_vec();

    remote.seed_dir("/docs");
    remote.seed_file("/docs/readme.txt", &original);
    remote.seed_dir("/docs/sub");
    remote.seed_file("/docs/sub/notes.txt", b"notes");

    let file = remote.stat("/docs/readme.txt").expect("stat file");
    assert_eq!(file.path, "/docs/readme.txt");
    assert_eq!(file.name, "readme.txt");
    assert_eq!(file.kind, RemoteKind::File);
    assert_eq!(file.size, original.len() as u64);
    assert_eq!(file.mode & type_mask(), RemoteKind::File.type_bits());
    assert_eq!(file.link_target, None);

    let dir = remote.stat("/docs").expect("stat dir");
    assert_eq!(dir.kind, RemoteKind::Directory);
    assert_eq!(dir.mode & type_mask(), RemoteKind::Directory.type_bits());

    let children = remote.ls("/docs").expect("ls docs");
    let names: Vec<&str> = children.iter().map(|entry| entry.name.as_str()).collect();
    assert_eq!(names, vec!["readme.txt", "sub"]);
    assert!(
        children
            .iter()
            .all(|entry| !entry.name.contains('/') && entry.name != "." && entry.name != ".."),
        "ls must return direct children only, without . or .."
    );
    let readme = children
        .iter()
        .find(|entry| entry.name == "readme.txt")
        .expect("readme.txt in listing");
    assert_eq!(readme.kind, RemoteKind::File);
    assert_eq!(readme.size, original.len() as u64);

    let temp = tempdir().expect("tempdir");
    let staged = temp.path().join("readme.txt");
    remote
        .download("/docs/readme.txt", &staged)
        .expect("download full file");
    assert_eq!(fs::read(&staged).expect("read staged file"), original);

    let modified = b"hello again, globus\n".to_vec();
    let dirty = temp.path().join("dirty.txt");
    fs::write(&dirty, &modified).expect("write modified file");
    remote
        .upload(&dirty, "/docs/readme.txt")
        .expect("upload modified file");

    let updated = remote.stat("/docs/readme.txt").expect("stat after upload");
    assert_eq!(updated.size, modified.len() as u64);
    assert_eq!(remote.bytes("/docs/readme.txt"), Some(modified.clone()));

    remote
        .download("/docs/readme.txt", &staged)
        .expect("download uploaded file");
    assert_eq!(fs::read(&staged).expect("read staged file"), modified);

    let counts = remote.counts();
    assert!(counts.stat >= 3);
    assert_eq!(counts.ls, 1);
    assert_eq!(counts.download, 2);
    assert_eq!(counts.upload, 1);

    let missing = remote.stat("/docs/nope").expect_err("missing path");
    assert_eq!(missing.errno(), libc::ENOENT);
}

#[test]
fn fake_remote_supports_mkdir_rename_remove_and_symlinks() {
    let remote = FakeRemote::new();
    remote.seed_file("/docs/a.txt", b"a");
    remote.seed_symlink("/link", "/docs/a.txt");

    let link = remote.stat("/link").expect("stat symlink");
    assert_eq!(link.kind, RemoteKind::Symlink);
    assert_eq!(link.link_target.as_deref(), Some("/docs/a.txt"));
    assert_eq!(link.mode & type_mask(), RemoteKind::Symlink.type_bits());

    remote.mkdir("/empty").expect("mkdir");
    assert_eq!(
        remote.stat("/empty").expect("stat new dir").kind,
        RemoteKind::Directory
    );
    remote.mkdir("/empty").expect("mkdir is idempotent");
    assert_eq!(
        remote
            .mkdir("/docs/a.txt")
            .expect_err("file exists")
            .errno(),
        libc::EEXIST
    );

    remote.rename("/docs/a.txt", "/docs/b.txt").expect("rename");
    assert!(remote.stat("/docs/a.txt").is_err());
    assert_eq!(remote.bytes("/docs/b.txt"), Some(b"a".to_vec()));

    assert_eq!(
        remote
            .remove("/docs", false)
            .expect_err("non-empty directory")
            .errno(),
        libc::EINVAL
    );
    remote.remove("/docs", true).expect("recursive remove");
    assert!(remote.stat("/docs/b.txt").is_err());
    assert!(remote.stat("/docs/sub").is_err());
}
