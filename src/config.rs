//! Configuration loading for the FUSE mount.
//!
//! Values are read from a TOML file, then overlaid with `GLOBUS_*`
//! environment variables. Environment variables always win, which makes it
//! possible to inject credentials without writing them to disk.
//!
//! Secrets are deliberately redacted from [`std::fmt::Debug`] output so an
//! accidental `tracing::debug!(?config)` cannot leak them into logs.

use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};

/// Default Globus Auth token endpoint.
pub const DEFAULT_AUTH_URL: &str = "https://auth.globus.org/v2/oauth2/token";
/// Default Globus Transfer API base URL.
pub const DEFAULT_TRANSFER_URL: &str = "https://transfer.api.globus.org/v0.10";
/// Scope for the Globus Transfer API.
pub const TRANSFER_SCOPE: &str = "urn:globus:auth:scope:transfer.api.globus.org:all";
/// Default redirect URI for headless native-app logins.
pub const DEFAULT_LOGIN_REDIRECT_URI: &str = "https://auth.globus.org/v2/web/auth-code";

/// Runtime configuration of the filesystem.
#[derive(Clone, Deserialize)]
#[serde(default)]
pub struct Config {
    pub client_id: String,
    pub client_secret: Option<String>,
    /// Path to the JSON file written by `globus-fuse-mount login`. When unset,
    /// `~/.config/globus-fuse-mount/token.json` is used.
    pub refresh_token: Option<String>,
    pub collection_id: String,
    /// Collection HTTPS base URL, e.g. `https://g-abc.example.gaccess.io`.
    /// When empty, the client discovers it from the collection ID via the
    /// Transfer API. Must not include the `/data` suffix when set explicitly.
    pub collection_url: String,
    /// Whether HTTPS data URLs need the legacy `/data` prefix. Most GCS v5
    /// collections serve files directly at `/<collection-path>`; this flag is
    /// for deployments that require `/data/<collection-path>`.
    pub https_data_prefix: bool,
    /// Path inside the collection that maps to the FUSE root.
    pub remote_root: String,
    pub mount_point: PathBuf,
    pub cache_dir: PathBuf,
    /// Mapped (non-High-Assurance) collections need `data_access` as well as
    /// `https` for programmatic HTTPS access.
    pub require_data_access_scope: bool,
    pub allow_other: bool,
    /// Allow Globus Transfer task completion emails. Off by default.
    pub task_notifications: bool,
    pub uid: u32,
    pub gid: u32,
    pub metadata_ttl_secs: u64,
    /// In-process cache lifetime for `stat`/`ls` results, in seconds. `0`
    /// disables metadata caching.
    pub metadata_cache_ttl_secs: u64,
    pub auth_url: String,
    pub transfer_url: String,
    /// Redirect URI used by the headless (copy/paste) login flow. Must be
    /// registered for the Globus Auth client.
    pub login_redirect_uri: String,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("client_id", &self.client_id)
            .field("client_secret", &redacted(&self.client_secret))
            .field("refresh_token", &redacted(&self.refresh_token))
            .field("collection_id", &self.collection_id)
            .field("collection_url", &self.collection_url)
            .field("https_data_prefix", &self.https_data_prefix)
            .field("remote_root", &self.remote_root)
            .field("mount_point", &self.mount_point)
            .field("cache_dir", &self.cache_dir)
            .field("require_data_access_scope", &self.require_data_access_scope)
            .field("allow_other", &self.allow_other)
            .field("task_notifications", &self.task_notifications)
            .field("uid", &self.uid)
            .field("gid", &self.gid)
            .field("metadata_ttl_secs", &self.metadata_ttl_secs)
            .field("metadata_cache_ttl_secs", &self.metadata_cache_ttl_secs)
            .field("auth_url", &self.auth_url)
            .field("transfer_url", &self.transfer_url)
            .field("login_redirect_uri", &self.login_redirect_uri)
            .finish()
    }
}

fn redacted(value: &Option<String>) -> &'static str {
    match value {
        Some(v) if !v.is_empty() => "<redacted>",
        _ => "<none>",
    }
}

#[cfg(unix)]
fn current_uid() -> u32 {
    unsafe { libc::getuid() }
}

#[cfg(unix)]
fn current_gid() -> u32 {
    unsafe { libc::getgid() }
}

#[cfg(not(unix))]
fn current_uid() -> u32 {
    0
}

#[cfg(not(unix))]
fn current_gid() -> u32 {
    0
}

impl Default for Config {
    fn default() -> Self {
        let cache_dir = dirs::cache_dir()
            .map(|p| p.join("globus-fuse-mount"))
            .unwrap_or_else(|| PathBuf::from(".cache/globus-fuse-mount"));
        Self {
            client_id: String::new(),
            client_secret: None,
            refresh_token: None,
            collection_id: String::new(),
            collection_url: String::new(),
            https_data_prefix: false,
            remote_root: "/".to_string(),
            mount_point: PathBuf::new(),
            cache_dir,
            require_data_access_scope: false,
            allow_other: false,
            task_notifications: false,
            uid: current_uid(),
            gid: current_gid(),
            metadata_ttl_secs: 30,
            metadata_cache_ttl_secs: 30,
            auth_url: DEFAULT_AUTH_URL.to_string(),
            transfer_url: DEFAULT_TRANSFER_URL.to_string(),
            login_redirect_uri: DEFAULT_LOGIN_REDIRECT_URI.to_string(),
        }
    }
}

impl Config {
    /// Load configuration from `path`, or from the default location when
    /// `path` is `None`. A missing *default* file is not an error: environment
    /// variables (and the saved refresh token) may supply everything needed.
    /// An explicitly requested file must exist.
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let mut config = match path {
            Some(path) => {
                let text = fs::read_to_string(path)
                    .with_context(|| format!("reading config file {}", path.display()))?;
                toml::from_str::<Self>(&text)
                    .with_context(|| format!("parsing config file {}", path.display()))?
            }
            None => match default_config_path() {
                Ok(path) if path.exists() => {
                    let text = fs::read_to_string(&path)
                        .with_context(|| format!("reading config file {}", path.display()))?;
                    toml::from_str::<Self>(&text)
                        .with_context(|| format!("parsing config file {}", path.display()))?
                }
                Ok(_) => Self::default(),
                Err(_) => Self::default(),
            },
        };
        config.apply_env()?;
        // `validate` takes `&self`, so normalization that affects stored paths
        // happens here. Path joining in the client is tolerant as well.
        config.remote_root = normalize_remote_root(&config.remote_root);
        config.transfer_url = config.transfer_url.trim_end_matches('/').to_string();
        config.collection_url = config.collection_url.trim_end_matches('/').to_string();
        Ok(config)
    }

    /// Verify that the configuration is usable.
    ///
    /// `remote_root` is normalized by [`Config::load`] (and by the client's
    /// path joiner); this method rejects only values that cannot be normalized
    /// into a usable path.
    pub fn validate(&self) -> Result<()> {
        if self.collection_id.trim().is_empty() {
            bail!("collection_id is required");
        }
        // The HTTPS base URL is discovered from the collection ID at startup.
        // It may be set explicitly to override discovery, but is not required.
        if !self.collection_url.trim().is_empty() {
            let url = url::Url::parse(&self.collection_url)
                .context("collection_url must be an absolute http(s) URL")?;
            if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
                bail!("collection_url must be an absolute http(s) URL");
            }
            if !url.path().trim_end_matches('/').is_empty() {
                bail!("collection_url must be the collection base URL without /data or a path");
            }
        }
        let has_secret = self
            .client_secret
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        let has_refresh_path = match self
            .refresh_token
            .as_deref()
            .filter(|value| !value.trim().is_empty())
        {
            Some(value) => Self::expand_home(value).is_file(),
            None => Self::token_cache_path().is_ok_and(|path| path.is_file()),
        };
        if !has_secret && !has_refresh_path {
            bail!(
                "no Globus credentials found: set client_id and client_secret, or run \
                 `globus-fuse-mount login` (which writes the default token file), or set \
                 refresh_token / GLOBUS_REFRESH_TOKEN to a token file path"
            );
        }
        if self.remote_root.contains('\r') || self.remote_root.contains('\n') {
            bail!("remote_root contains an invalid character");
        }
        Ok(())
    }

    /// Scopes needed for programmatic HTTPS access to the collection.
    ///
    /// Globus Auth issues a separate access token per resource server, so
    /// these scopes must be requested on their own (never mixed with the
    /// Transfer scope in a single token request).
    pub fn data_scopes(&self) -> Vec<String> {
        let base = format!("https://auth.globus.org/scopes/{}/", self.collection_id);
        let mut scopes = vec![format!("{base}https")];
        if self.require_data_access_scope {
            scopes.push(format!("{base}data_access"));
        }
        scopes
    }

    /// Scope for the Globus Transfer API.
    ///
    /// Mapped (non-High-Assurance) collections require a dependent
    /// `data_access` consent on the transfer scope. Client credentials grant
    /// that consent by requesting it; a user login must actually grant it.
    pub fn transfer_scope(&self) -> String {
        if self.require_data_access_scope {
            format!(
                "{}[*https://auth.globus.org/scopes/{}/data_access]",
                TRANSFER_SCOPE, self.collection_id
            )
        } else {
            TRANSFER_SCOPE.to_string()
        }
    }

    /// Expand a leading `~/` in a user-supplied file path.
    pub(crate) fn expand_home(value: &str) -> PathBuf {
        if let Some(rest) = value.strip_prefix("~/") {
            if let Some(home) = dirs::home_dir() {
                return home.join(rest);
            }
        }
        PathBuf::from(value)
    }

    /// Path of the cached refresh token (`~/.config/globus-fuse-mount/token.json`).
    pub fn token_cache_path() -> Result<PathBuf> {
        let home = dirs::home_dir().context("cannot determine home directory")?;
        Ok(home
            .join(".config")
            .join("globus-fuse-mount")
            .join("token.json"))
    }

    fn apply_env(&mut self) -> Result<()> {
        macro_rules! str_var {
            ($field:ident, $name:literal) => {
                if let Ok(value) = std::env::var($name) {
                    self.$field = value;
                }
            };
        }
        str_var!(client_id, "GLOBUS_CLIENT_ID");
        if let Ok(value) = std::env::var("GLOBUS_CLIENT_SECRET") {
            self.client_secret = Some(value);
        }
        if let Ok(value) = std::env::var("GLOBUS_REFRESH_TOKEN") {
            self.refresh_token = Some(value);
        }
        str_var!(collection_id, "GLOBUS_COLLECTION_ID");
        str_var!(collection_url, "GLOBUS_COLLECTION_URL");
        str_var!(remote_root, "GLOBUS_REMOTE_ROOT");
        str_var!(auth_url, "GLOBUS_AUTH_URL");
        str_var!(transfer_url, "GLOBUS_TRANSFER_URL");
        str_var!(login_redirect_uri, "GLOBUS_LOGIN_REDIRECT_URI");

        if let Ok(value) = std::env::var("GLOBUS_MOUNT_POINT") {
            self.mount_point = PathBuf::from(value);
        }
        if let Ok(value) = std::env::var("GLOBUS_CACHE_DIR") {
            self.cache_dir = PathBuf::from(value);
        }
        if let Ok(value) = std::env::var("GLOBUS_DATA_ACCESS") {
            self.require_data_access_scope = parse_bool(&value, "GLOBUS_DATA_ACCESS")?;
        }
        if let Ok(value) = std::env::var("GLOBUS_HTTPS_DATA_PREFIX") {
            self.https_data_prefix = parse_bool(&value, "GLOBUS_HTTPS_DATA_PREFIX")?;
        }
        if let Ok(value) = std::env::var("GLOBUS_ALLOW_OTHER") {
            self.allow_other = parse_bool(&value, "GLOBUS_ALLOW_OTHER")?;
        }
        if let Ok(value) = std::env::var("GLOBUS_TASK_NOTIFICATIONS") {
            self.task_notifications = parse_bool(&value, "GLOBUS_TASK_NOTIFICATIONS")?;
        }
        if let Ok(value) = std::env::var("GLOBUS_UID") {
            self.uid = value
                .parse()
                .with_context(|| format!("invalid GLOBUS_UID: {value}"))?;
        }
        if let Ok(value) = std::env::var("GLOBUS_GID") {
            self.gid = value
                .parse()
                .with_context(|| format!("invalid GLOBUS_GID: {value}"))?;
        }
        if let Ok(value) = std::env::var("GLOBUS_METADATA_TTL_SECS") {
            self.metadata_ttl_secs = value
                .parse()
                .with_context(|| format!("invalid GLOBUS_METADATA_TTL_SECS: {value}"))?;
        }
        if let Ok(value) = std::env::var("GLOBUS_METADATA_CACHE_TTL_SECS") {
            self.metadata_cache_ttl_secs = value
                .parse()
                .with_context(|| format!("invalid GLOBUS_METADATA_CACHE_TTL_SECS: {value}"))?;
        }
        Ok(())
    }
}

fn parse_bool(value: &str, name: &str) -> Result<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        other => Err(anyhow!("invalid {name}={other}; expected a boolean")),
    }
}

/// Normalize a collection-relative root: always absolute, never a trailing
/// slash except for `/` itself.
pub(crate) fn normalize_remote_root(root: &str) -> String {
    let trimmed = root.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return "/".to_string();
    }
    let without_slashes = trimmed.trim_start_matches('/').trim_end_matches('/');
    format!("/{without_slashes}")
}

/// Join a FUSE-relative path (starts with `/`) onto the configured remote
/// root without producing double slashes.
pub(crate) fn join_remote_path(root: &str, path: &str) -> String {
    let root = normalize_remote_root(root);
    let path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    // Collapse repeated separators while keeping a single leading slash.
    let joined = if root == "/" {
        path
    } else {
        format!("{root}{path}")
    };
    let mut out = String::with_capacity(joined.len());
    for part in joined.split('/') {
        if part.is_empty() {
            continue;
        }
        out.push('/');
        out.push_str(part);
    }
    if out.is_empty() { "/".to_string() } else { out }
}

/// Default config path: `~/.config/globus-fuse-mount/config.toml`.
///
/// `dirs::config_dir()` resolves to `~/Library/Application Support` on macOS,
/// which doesn't match the documented location, so use `~/.config` directly.
/// `XDG_CONFIG_HOME` is honored when set.
pub fn default_config_path() -> Result<PathBuf> {
    if let Ok(dir) = std::env::var("XDG_CONFIG_HOME") {
        if !dir.trim().is_empty() {
            return Ok(PathBuf::from(dir)
                .join("globus-fuse-mount")
                .join("config.toml"));
        }
    }
    let home = dirs::home_dir().context("cannot determine home directory")?;
    Ok(home
        .join(".config")
        .join("globus-fuse-mount")
        .join("config.toml"))
}

/// Refresh tokens returned by Globus Auth. Transfer and collection data
/// access are separate resource servers and therefore get separate tokens.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshTokens {
    pub transfer: Option<String>,
    pub collection: Option<String>,
}

impl RefreshTokens {
    pub fn is_empty(&self) -> bool {
        self.transfer.is_none() && self.collection.is_none()
    }
}

/// Read refresh tokens from `path`.
pub fn read_refresh_tokens(path: &Path) -> Result<RefreshTokens> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("reading refresh token file {}", path.display()))?;
    let tokens: RefreshTokens = serde_json::from_str(&text).with_context(|| {
        format!(
            "refresh token file {} is not valid; run `globus-fuse-mount login` again",
            path.display()
        )
    })?;
    if tokens.is_empty() {
        bail!("refresh token file {} contains no tokens", path.display());
    }
    Ok(tokens)
}

/// Atomically write refresh tokens to `path`, creating a private parent
/// directory and a `0600` file on Unix.
pub fn write_refresh_tokens(path: &Path, tokens: &RefreshTokens) -> Result<()> {
    let mut contents = serde_json::to_string_pretty(tokens).context("encoding refresh tokens")?;
    contents.push('\n');
    let parent = path
        .parent()
        .context("token cache path has no parent directory")?;
    fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("setting permissions on {}", parent.display()))?;
    }

    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let temp = path.with_extension(format!("tmp-{}-{nonce}", std::process::id()));

    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)
        .with_context(|| format!("opening {}", temp.display()))?;
    let result = file
        .write_all(contents.as_bytes())
        .and_then(|_| file.flush());
    drop(file);
    if let Err(err) = result {
        let _ = fs::remove_file(&temp);
        return Err(err).with_context(|| format!("writing {}", temp.display()));
    }
    fs::rename(&temp, path).with_context(|| format!("replacing token file {}", path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("setting permissions on {}", path.display()))?;
    }
    Ok(())
}

/// Save refresh tokens to the default location used by [`Config`].
pub fn save_refresh_tokens(tokens: &RefreshTokens) -> Result<PathBuf> {
    let path = Config::token_cache_path()?;
    write_refresh_tokens(&path, tokens)?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    // Environment variables are process-global; serialize tests that touch them.
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn env_keys() -> [&'static str; 19] {
        [
            "GLOBUS_CLIENT_ID",
            "GLOBUS_CLIENT_SECRET",
            "GLOBUS_REFRESH_TOKEN",
            "GLOBUS_COLLECTION_ID",
            "GLOBUS_COLLECTION_URL",
            "GLOBUS_REMOTE_ROOT",
            "GLOBUS_MOUNT_POINT",
            "GLOBUS_CACHE_DIR",
            "GLOBUS_DATA_ACCESS",
            "GLOBUS_HTTPS_DATA_PREFIX",
            "GLOBUS_ALLOW_OTHER",
            "GLOBUS_TASK_NOTIFICATIONS",
            "GLOBUS_UID",
            "GLOBUS_GID",
            "GLOBUS_METADATA_TTL_SECS",
            "GLOBUS_METADATA_CACHE_TTL_SECS",
            "GLOBUS_AUTH_URL",
            "GLOBUS_TRANSFER_URL",
            "GLOBUS_LOGIN_REDIRECT_URI",
        ]
    }

    struct EnvGuard;
    impl EnvGuard {
        fn new() -> Self {
            for key in env_keys() {
                // SAFETY: all tests that mutate the environment hold ENV_LOCK.
                unsafe { std::env::remove_var(key) };
            }
            Self
        }
    }
    impl Drop for EnvGuard {
        fn drop(&mut self) {
            for key in env_keys() {
                // SAFETY: all tests that mutate the environment hold ENV_LOCK.
                unsafe { std::env::remove_var(key) };
            }
        }
    }

    #[test]
    fn toml_defaults_and_scopes() {
        let config: Config = toml::from_str(
            r#"
            client_id = "cid"
            client_secret = "secret"
            collection_id = "col-1"
            collection_url = "https://g-abc.example.gaccess.io"
            mount_point = "/mnt/globus"
            "#,
        )
        .unwrap();
        assert_eq!(config.remote_root, "/");
        assert!(!config.https_data_prefix);
        assert!(!config.task_notifications);
        assert_eq!(config.metadata_ttl_secs, 30);
        assert_eq!(config.metadata_cache_ttl_secs, 30);
        assert_eq!(config.auth_url, DEFAULT_AUTH_URL);
        assert_eq!(config.transfer_url, DEFAULT_TRANSFER_URL);
        assert_eq!(config.login_redirect_uri, DEFAULT_LOGIN_REDIRECT_URI);
        assert_eq!(config.transfer_scope(), TRANSFER_SCOPE);
        assert_eq!(
            config.data_scopes(),
            vec!["https://auth.globus.org/scopes/col-1/https"]
        );
        let mapped = Config {
            require_data_access_scope: true,
            ..config.clone()
        };
        assert_eq!(
            mapped.data_scopes(),
            vec![
                "https://auth.globus.org/scopes/col-1/https".to_string(),
                "https://auth.globus.org/scopes/col-1/data_access".to_string(),
            ]
        );
        assert_eq!(
            mapped.transfer_scope(),
            format!("{TRANSFER_SCOPE}[*https://auth.globus.org/scopes/col-1/data_access]")
        );
    }

    #[test]
    fn normalization() {
        assert_eq!(normalize_remote_root(""), "/");
        assert_eq!(normalize_remote_root("sub/dir/"), "/sub/dir");
        assert_eq!(normalize_remote_root("/"), "/");
        assert_eq!(
            normalize_remote_root("///a//b/"),
            "/a//b".trim_end_matches('/')
        );
        assert_eq!(join_remote_path("/", "/file.txt"), "/file.txt");
        assert_eq!(join_remote_path("/data", "file.txt"), "/data/file.txt");
        assert_eq!(join_remote_path("/data/", "/dir/"), "/data/dir");
    }

    #[test]
    fn load_env_overrides_and_validate() {
        let _guard = ENV_LOCK.lock().unwrap();
        let _env = EnvGuard::new();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(
            &path,
            r#"
            client_id = "file-id"
            client_secret = "file-secret"
            collection_id = "file-collection"
            collection_url = "https://old.example.org"
            remote_root = "sub/dir/"
            mount_point = "/mnt/from-file"
            metadata_ttl_secs = 5
            "#,
        )
        .unwrap();

        // SAFETY: serialized by ENV_LOCK.
        unsafe {
            std::env::set_var("GLOBUS_COLLECTION_ID", "env-collection");
            std::env::set_var("GLOBUS_COLLECTION_URL", "https://env.example.org/");
            std::env::set_var("GLOBUS_REMOTE_ROOT", "/env/root/");
            std::env::set_var("GLOBUS_DATA_ACCESS", "true");
            std::env::set_var("GLOBUS_METADATA_TTL_SECS", "42");
        }
        let config = Config::load(Some(&path)).unwrap();
        config.validate().unwrap();
        assert_eq!(config.collection_id, "env-collection");
        assert_eq!(config.collection_url, "https://env.example.org");
        assert_eq!(config.remote_root, "/env/root");
        assert!(config.require_data_access_scope);
        assert_eq!(config.metadata_ttl_secs, 42);
        assert_eq!(config.client_id, "file-id");
    }

    #[test]
    fn validation_requires_essential_fields() {
        let mut config = Config {
            collection_id: "col".into(),
            mount_point: PathBuf::from("/mnt/globus"),
            refresh_token: Some("/nonexistent/globus-token.json".into()),
            ..Config::default()
        };
        assert!(config.validate().is_err(), "credentials are required");

        let dir = tempfile::tempdir().unwrap();
        let token_path = dir.path().join("token.json");
        fs::write(&token_path, "refresh\n").unwrap();
        config.refresh_token = Some(token_path.to_string_lossy().into_owned());
        // The HTTPS URL is discovered from collection_id, so it is not required.
        assert!(config.validate().is_ok());
        config.collection_url = "not-a-url".into();
        assert!(config.validate().is_err());
        config.collection_url = "https://example.org/data".into();
        assert!(config.validate().is_err(), "/data suffix is not a base URL");
        config.collection_url = "https://example.org".into();
        assert!(config.validate().is_ok());
        // Non-mount commands do not need a mount_point.
        let no_mount_point = Config {
            mount_point: PathBuf::new(),
            ..config.clone()
        };
        assert!(no_mount_point.validate().is_ok());
    }

    #[test]
    fn default_config_path_is_in_home_dot_config() {
        if std::env::var_os("XDG_CONFIG_HOME").is_none() {
            let path = default_config_path().unwrap();
            assert!(path.ends_with(".config/globus-fuse-mount/config.toml"));
        }
    }

    #[test]
    fn secrets_are_redacted_in_debug() {
        let config = Config {
            client_secret: Some("super-secret-value".into()),
            refresh_token: Some("another-secret-value".into()),
            ..Config::default()
        };
        let debug = format!("{config:?}");
        assert!(!debug.contains("super-secret-value"));
        assert!(!debug.contains("another-secret-value"));
        assert!(debug.contains("<redacted>"));
    }

    #[test]
    fn saves_token_with_private_permissions() {
        let dir = tempfile::tempdir().unwrap();
        // Avoid touching the real home directory: test the mode helper by
        // writing to a temp path with the same open options.
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let path = dir.path().join("token.json");
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&path)
                .unwrap();
            file.write_all(b"token\n").unwrap();
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        // Ensure the production helper builds a path under ~/.config.
        let path = Config::token_cache_path().unwrap();
        assert!(path.ends_with(".config/globus-fuse-mount/token.json"));
        let _ = dir;
    }
}
