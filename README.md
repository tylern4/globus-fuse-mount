# globus-fuse-mount

A cross-platform FUSE filesystem that mounts a [Globus](https://www.globus.org/) collection as a local directory.

Metadata comes from the Globus Transfer API (`GET /operation/endpoint/{id}/stat` and `/ls`, plus `POST .../mkdir`, `POST .../rename`, and `POST /delete`). File bytes are staged in a local cache through the collection's HTTPS interface (`GET`/`PUT {collection_url}/{collection-path}`). By default there is no `/data` segment; set `https_data_prefix = true` only for collections that require the legacy `/data/{collection-path}` form.

## Limitations

Read these before relying on the mount for real work:

- **Whole-file cache.** A file is downloaded in full on first read and staged locally. Modified files are uploaded on flush/release, not on every write.
- **No concurrent writers.** This is a whole-file consistency model, not a multi-writer filesystem. Two clients editing the same file will overwrite each other; the last upload wins.
- **No directory listing over HTTPS.** The HTTPS data interface only serves file bytes. Directory listings always come from the Transfer API `/ls` endpoint.
- **Asynchronous deletes.** `POST /delete` starts a Globus task; removal completes asynchronously, so a deleted object may briefly still appear remotely.
- **Not a general POSIX filesystem.** Symlinks are reported as metadata; there is no locking and no support for special files. `chmod`/`chown` are accepted but not persisted on the remote; timestamps set by tools like `rsync -a` are kept on the local cached copy.

## Prerequisites

### Linux

- libfuse3 and pkg-config: `sudo apt install libfuse3-dev pkg-config`
- A working FUSE setup: the `fuse` kernel module must be available and your user must be allowed to mount (typically membership in the `fuse` group, or root).
- For `allow_other`, add `user_allow_other` to `/etc/fuse.conf`.

### macOS

- macFUSE with its FSKit backend: `brew install --cask macfuse` (5.5.0 is known to work). No third-party kernel extension is needed.
- Enable the macFUSE **File System Extension**: open **System Settings > General > Login Items & Extensions**, scroll to the **Extensions** section, select the **By Category** tab (not *By Application*), open the **File System Extensions** row, and switch on **macFUSE** (and **macFUSE (local)** if listed). This is a one-time, per-user action macOS does not allow an app to perform for you. If it is off, mounting fails with `MFMount() failed: macFUSE's file system extension needs to be enabled`.
- To register the extensions if they are absent from that list, launch `/Library/Filesystems/macfuse.fs/Contents/Resources/macfuse.app` once, or run `/Library/Filesystems/macfuse.fs/Contents/Resources/macfuse.app/Contents/MacOS/macfuse install --force`. Verify with `pluginkit -m -A -D -v -p com.apple.fskit.fsmodule | grep macfuse`.
- FSKit mounts must be directly under `/Volumes` (for example `/Volumes/globus`), not in a home directory or `/tmp`. macOS creates/removes the volume; a mount point elsewhere fails.
- macOS 27 or newer is required by the `fuser` revision pinned in `Cargo.toml`.
- Mount as the logged-in user; **do not use `sudo`**.
- The pinned `fuser` git revision is intentional: the crates.io `fuser` 0.19.0 release only supports macFUSE's kernel-extension backend and cannot use FSKit.

## Globus setup

1. **Register a client** with Globus Auth (for example through the Globus Developer Portal) and note its client ID and secret.
2. **Grant the client access to the collection.** The identity/client must have permission on the collection. For a mapped collection, make sure it may request the `data_access` scope needed to read and write file bytes.
3. **Find the collection UUID** in the Globus web app or with `globus gcs collection list`. That is the only collection value you need in the config: at startup the client reads the collection's endpoint document and uses its `https_server` URL for file data. You can optionally set `collection_url` yourself to override discovery; use the bare base URL with no trailing path.

## Build and install

```sh
git clone https://github.com/tylern4/globus-fuse-mount.git
cd globus-fuse-mount
cargo build --release
```

The binary is written to `target/release/globus-fuse-mount`. Put it on your `PATH` if you want to invoke it by name.

## Configuration

Copy [examples/config.toml](examples/config.toml) to `~/.config/globus-fuse-mount/config.toml`, uncomment the fields you need, and fill in your values. This is the default path on all platforms (`$XDG_CONFIG_HOME/globus-fuse-mount/config.toml` if set) — it is not `~/Library/Application Support` on macOS. Pass another location with `-c/--config <FILE>`. Every field has an environment variable override, and the environment wins over the file. A missing default config file is allowed as long as the environment supplies everything.

Defaults: `remote_root = "/"`, `metadata_ttl_secs = 30` (kernel attribute TTL), `metadata_cache_ttl_secs = 30` (in-process `stat`/`ls` cache TTL; `0` disables it), `allow_other = false`, `task_notifications = false` (no Globus task emails), `require_data_access_scope = false`, `uid`/`gid` are the current process identity, and `cache_dir` is the platform cache directory plus `globus-fuse-mount`. `auth_url` defaults to `https://auth.globus.org/v2/oauth2/token` and `transfer_url` to `https://transfer.api.globus.org/v0.10`. `collection_id`, `mount_point`, and one credential are required. `collection_url` is optional: it is discovered from the collection ID via the Transfer API at startup. `https_data_prefix = false` (the default) means file bytes are fetched from `https://<collection-host>/<collection-path>`, as in the Globus SDK's `GCSDownloader`; set it to `true` only for deployments that require the legacy `/data/<collection-path>` form. A plain `ls` issues one Transfer API `ls` request per 1,000 entries; `ls -l` can additionally issue one `stat` per entry. Results are held in the metadata cache for `metadata_cache_ttl_secs` and invalidated by local mutations.

Minimal example using client credentials:

```toml
client_id = "00000000-0000-0000-0000-000000000000"
client_secret = "replace-me"
collection_id = "00000000-0000-0000-0000-000000000000"
remote_root = "/"
mount_point = "/path/to/mountpoint"
cache_dir = "/path/to/cache"
require_data_access_scope = true
```

Available fields and their environment overrides:

| Field | Environment variable |
| --- | --- |
| `client_id` | `GLOBUS_CLIENT_ID` |
| `client_secret` | `GLOBUS_CLIENT_SECRET` |
| `refresh_token` (path to token file; default `~/.config/globus-fuse-mount/token.json`) | `GLOBUS_REFRESH_TOKEN` |
| `collection_id` | `GLOBUS_COLLECTION_ID` |
| `collection_url` (optional; discovered from `collection_id`) | `GLOBUS_COLLECTION_URL` |
| `https_data_prefix` (optional; default `false`) | `GLOBUS_HTTPS_DATA_PREFIX` |
| `remote_root` | `GLOBUS_REMOTE_ROOT` |
| `mount_point` | `GLOBUS_MOUNT_POINT` |
| `cache_dir` | `GLOBUS_CACHE_DIR` |
| `require_data_access_scope` | `GLOBUS_DATA_ACCESS` |
| `allow_other` | `GLOBUS_ALLOW_OTHER` |
| `task_notifications` (optional; default `false`) | `GLOBUS_TASK_NOTIFICATIONS` |
| `uid` | `GLOBUS_UID` |
| `gid` | `GLOBUS_GID` |
| `metadata_ttl_secs` (kernel attribute TTL) | `GLOBUS_METADATA_TTL_SECS` |
| `metadata_cache_ttl_secs` (0 disables) | `GLOBUS_METADATA_CACHE_TTL_SECS` |
| `auth_url` | `GLOBUS_AUTH_URL` |
| `transfer_url` | `GLOBUS_TRANSFER_URL` |
| `login_redirect_uri` (optional) | `GLOBUS_LOGIN_REDIRECT_URI` |

## Authentication

Two flows are supported. Pick one.

**Client credentials.** Set `client_id` and `client_secret` (or `GLOBUS_CLIENT_ID` / `GLOBUS_CLIENT_SECRET`). This is the usual choice for services and non-interactive jobs. The client must be authorized on the collection.

**Refresh token (interactive PKCE).** Run:

```sh
globus-fuse-mount login --config /path/to/config.toml
```

On a local machine this opens the browser and waits for a loopback redirect. Over SSH, headless mode is selected automatically (or force it with `--no-local-server`): the CLI prints an authorization URL, you open it in a browser on your own machine, and paste the authorization code back into the terminal. The redirect URI defaults to `https://auth.globus.org/v2/web/auth-code`; set `login_redirect_uri` / `GLOBUS_LOGIN_REDIRECT_URI` if your client registered a different one.

Complete the login, including the consent screen for the collection's `data_access` scope. The refresh token is saved to `~/.config/globus-fuse-mount/token.json` with mode `0600` (its parent directory is `0700`). That default path is used automatically when no client secret is configured. To use another file, set `refresh_token` in the config or `GLOBUS_REFRESH_TOKEN` to the **file path** (not the token string). While mounted, the client refreshes access tokens before they expire and writes any rotated refresh token back to that file. Set `require_data_access_scope = true` (or `GLOBUS_DATA_ACCESS=1`) for mapped collections: the login then requests both the `https` scope and the `data_access` scope as a dependency of the Transfer scope, which is the consent Globus requires for user logins.

## Mounting and unmounting

The CLI is `globus-fuse-mount [OPTIONS] <COMMAND>`. Global options are `-c, --config <FILE>` and `-v, --verbose` (repeatable). Commands are `mount [MOUNTPOINT] [--allow-other]`, `ls <PATH>`, `stat <PATH>`, `check`, and `login [--no-local-server]`.

**Linux:**

```sh
globus-fuse-mount --config ~/.config/globus-fuse-mount/config.toml mount ~/mnt/globus
fusermount3 -u ~/mnt/globus
```

**macOS** (as the logged-in user, without `sudo`). FSKit requires the mount point to be directly under `/Volumes`; the directory does not need to exist beforehand:

```sh
globus-fuse-mount --config ~/.config/globus-fuse-mount/config.toml mount /Volumes/globus
umount /Volumes/globus
```

The mount point can be given as the positional `MOUNTPOINT` argument or set as `mount_point` in the config. On Linux it may be any empty directory; on macOS it must be directly under `/Volumes`.

## CLI examples

```sh
# Validate configuration, credentials, and collection reachability.
globus-fuse-mount check --config ~/.config/globus-fuse-mount/config.toml

# Inspect remote paths without mounting.
globus-fuse-mount ls /docs
globus-fuse-mount stat /docs/readme.txt

# Interactive login (stores a refresh token); headless over SSH.
globus-fuse-mount login
globus-fuse-mount login --no-local-server

# Mount with an explicit mount point and verbose logging (Linux; on macOS use /Volumes/globus).
globus-fuse-mount -vv --config config.toml mount /mnt/globus

# Mount with allow_other (Linux also needs user_allow_other in /etc/fuse.conf).
globus-fuse-mount --config config.toml mount /mnt/globus --allow-other
```

`ls` and `stat` take paths inside the collection root (absolute paths beginning with `/`). `check` stats the configured root and fails if it is not a directory.

## Troubleshooting

- **`Transport endpoint is not connected`** — the FUSE process exited. Unmount (`fusermount3 -u` or `umount`), then remount and inspect the logs.
- **`fuse: device not found` / `permission denied` on Linux** — install libfuse3, load the `fuse` module, and ensure your user can mount FUSE filesystems.
- **`MFMount() failed` or `File system extension not enabled` on macOS** — use the **By Category** tab in **System Settings > General > Login Items & Extensions**, open **File System Extensions**, and switch on **macFUSE**. The *By Application* view is affected by a macOS bug where the toggle silently fails. If it is not listed, register it with `macfuse install --force` (see Prerequisites). No kernel extension or reboot is needed.
- **The File System Extensions toggle does nothing** — known macOS 27 issue. The modules are registered but absent from FSKit's per-user enabled list. As a workaround, quit System Settings, back up `~/Library/Group Containers/group.com.apple.fskit.settings/enabledModules.plist`, append `io.macfuse.app.fsmodule.macfuse` and `io.macfuse.app.fsmodule.macfuse-local` to that array, then run `sudo killall fskitd` to reload it. Verify with `plutil -p ~/Library/Group Containers/group.com.apple.fskit.settings/enabledModules.plist`. The System Settings switches may still display off even though mounting works.
- **Mount fails with an invalid mount point on macOS** — use a path directly under `/Volumes`; FSKit does not support other locations.
- **`allow_other` is rejected on Linux** — add `user_allow_other` to `/etc/fuse.conf`.
- **Metadata works but reads/writes fail with permission denied** — the token is missing the `data_access` scope; enable `require_data_access_scope` for mapped collections and re-login.
- **Deleted files reappear briefly** — deletes are asynchronous Globus tasks; wait for the task to finish.
- **`408`/`504`/`429` or timeouts** — the Transfer API or HTTPS endpoint was temporarily unavailable; retry. Raise `metadata_ttl_secs` to reduce API traffic.
- For verbose diagnostics, set `RUST_LOG=debug` (or `trace`) in the environment, or pass `-v` / `-vv` to the CLI.

## Security notes

- Keep any token file at mode `0600`. Never commit credentials; prefer environment variables in CI.
- The cache directory holds **plaintext file contents**. Use a private directory and remove it when you decommission the mount.
- `allow_other` exposes the mount to other local users; enable it only when that is intended.
- Bytes are transferred over the collection's HTTPS interface, but the local cache and mount are only as secure as the host and its permissions.
- Because there is no concurrent-writer safety, do not use the mount as shared storage for multiple simultaneous editors.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).
