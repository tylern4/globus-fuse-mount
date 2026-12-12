//! Synchronous Globus Transport client used inside FUSE callbacks.
//!
//! Metadata operations use the Transfer REST API; file bytes go through the
//! collection's HTTPS `/data` interface. All HTTP uses `reqwest::blocking` so
//! no async runtime is needed in the filesystem callbacks.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use anyhow::anyhow;
use reqwest::blocking::{Client, RequestBuilder, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use super::auth::TokenProvider;
use super::{GlobusRemote, RemoteEntry, RemoteError, RemoteKind, RemoteMetadata};
use crate::config::{Config, join_remote_path};

const PAGE_SIZE: u64 = 1000;
const MAX_PAGES: usize = 100;
const DELETE_POLL_INTERVAL: Duration = Duration::from_millis(250);
const DELETE_TIMEOUT: Duration = Duration::from_secs(60);
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Which resource server a request needs a bearer token for.
#[derive(Debug, Clone, Copy)]
enum TokenKind {
    Transfer,
    Https,
}

/// A Globus collection implementing the shared [`GlobusRemote`] contract.
#[derive(Clone)]
pub struct GlobusClient {
    config: Config,
    provider: Arc<TokenProvider>,
    http: Client,
    transfer_url: String,
    collection_url: String,
    remote_root: String,
    endpoint_id: String,
}

impl fmt::Debug for GlobusClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GlobusClient")
            .field("transfer_url", &self.transfer_url)
            .field("collection_url", &self.collection_url)
            .field("remote_root", &self.remote_root)
            .field("collection_id", &self.endpoint_id)
            .finish_non_exhaustive()
    }
}

impl GlobusClient {
    /// Validate configuration and build a client with its own token provider.
    pub fn new(config: &Config) -> anyhow::Result<Self> {
        config.validate().map_err(|e| anyhow!("{e}"))?;
        let provider = Arc::new(TokenProvider::new(config)?);
        Self::with_provider(provider, config)
    }

    /// Build a client using a caller-supplied provider. Useful for tests and
    /// for sharing a token cache between several clients.
    pub fn with_provider(provider: Arc<TokenProvider>, config: &Config) -> anyhow::Result<Self> {
        let http = Client::builder()
            .timeout(Duration::from_secs(300))
            .build()
            .expect("building reqwest blocking client");
        let collection_url = if config.collection_url.trim().is_empty() {
            discover_collection_url(&provider, config)?
        } else {
            config.collection_url.trim_end_matches('/').to_string()
        };
        Ok(Self {
            config: config.clone(),
            provider,
            http,
            transfer_url: config.transfer_url.trim_end_matches('/').to_string(),
            collection_url,
            remote_root: config.remote_root.clone(),
            endpoint_id: config.collection_id.clone(),
        })
    }

    /// The configuration this client was built with.
    pub fn config(&self) -> &Config {
        &self.config
    }

    fn endpoint_url(&self) -> String {
        format!(
            "{}/operation/endpoint/{}",
            self.transfer_url, self.endpoint_id
        )
    }

    /// Full path in the collection for a FUSE-root-relative path.
    fn full_path(&self, path: &str) -> String {
        join_remote_path(&self.remote_root, path)
    }

    /// Build the HTTPS URL for a full collection path. Most GCS collections
    /// serve files at `/<collection-path>`; `https_data_prefix` adds the
    /// legacy `/data` segment for deployments that require it. `url`'s path
    /// segment API percent-encodes each component without losing `/`.
    fn data_url(&self, full_path: &str) -> Result<url::Url, RemoteError> {
        let mut url = url::Url::parse(&self.collection_url)
            .map_err(|error| RemoteError::Other(format!("invalid collection_url: {error}")))?;
        {
            let mut segments = url.path_segments_mut().map_err(|_| {
                RemoteError::Other("collection_url cannot be used as a base URL".to_string())
            })?;
            segments.pop_if_empty();
            if self.config.https_data_prefix {
                segments.push("data");
            }
            for part in full_path.split('/').filter(|part| !part.is_empty()) {
                segments.push(part);
            }
        }
        Ok(url)
    }

    fn operation_url(&self, operation: &str) -> Result<url::Url, RemoteError> {
        url::Url::parse(&format!("{}/{operation}", self.endpoint_url()))
            .map_err(|error| RemoteError::Other(format!("invalid transfer URL: {error}")))
    }

    fn root_url(&self, path: &str) -> Result<url::Url, RemoteError> {
        url::Url::parse(&format!("{}/{path}", self.transfer_url))
            .map_err(|error| RemoteError::Other(format!("invalid transfer URL: {error}")))
    }

    /// Attach a bearer token, send, and map HTTP errors. On 401 the token
    /// cache is invalidated and the request retried once.
    fn send_with_auth<F>(&self, kind: TokenKind, build: F) -> Result<Response, RemoteError>
    where
        F: Fn(&str) -> Result<RequestBuilder, RemoteError>,
    {
        let first_token = match kind {
            TokenKind::Transfer => self.provider.transfer_token()?,
            TokenKind::Https => self.provider.https_token()?,
        };
        let response = build(&first_token)?.send()?;
        if response.status().as_u16() == 401 {
            self.provider.refresh()?;
            let token = match kind {
                TokenKind::Transfer => self.provider.transfer_token()?,
                TokenKind::Https => self.provider.https_token()?,
            };
            return checked(build(&token)?.send()?);
        }
        checked(response)
    }
}

impl GlobusRemote for GlobusClient {
    fn stat(&self, path: &str) -> Result<RemoteMetadata, RemoteError> {
        let mut url = self.operation_url("stat")?;
        url.query_pairs_mut()
            .append_pair("path", &self.full_path(path));
        let response = self.send_with_auth(TokenKind::Transfer, |token| {
            Ok(self.http.get(url.clone()).bearer_auth(token))
        })?;
        let body = response.text()?;
        let document: FileDocument = serde_json::from_str(&body)?;
        let kind = document.kind();
        let name = document
            .name
            .clone()
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| basename(path));
        Ok(RemoteMetadata {
            path: path.to_string(),
            name,
            kind,
            size: document.size.unwrap_or(0),
            mtime: parse_globus_time(document.last_modified.as_deref()),
            atime: None,
            mode: document.mode(kind),
            link_target: document.link_target.filter(|target| !target.is_empty()),
        })
    }

    fn ls(&self, path: &str) -> Result<Vec<RemoteEntry>, RemoteError> {
        let mut entries = Vec::new();
        let mut offset = 0u64;
        for _ in 0..MAX_PAGES {
            let mut url = self.operation_url("ls")?;
            url.query_pairs_mut()
                .append_pair("path", &self.full_path(path))
                .append_pair("limit", &PAGE_SIZE.to_string())
                .append_pair("offset", &offset.to_string());
            let response = self.send_with_auth(TokenKind::Transfer, |token| {
                Ok(self.http.get(url.clone()).bearer_auth(token))
            })?;
            let listing: FileList = response.json()?;
            let count = listing.data.len() as u64;
            for document in listing.data {
                let name = match document.name.as_deref() {
                    Some(".") | Some("..") | None => continue,
                    Some(name) if name.contains('/') => continue,
                    Some(name) => name.to_string(),
                };
                let kind = document.kind();
                entries.push(RemoteEntry {
                    name,
                    kind,
                    size: document.size.unwrap_or(0),
                    mtime: parse_globus_time(document.last_modified.as_deref()),
                    mode: document.mode(kind),
                });
            }
            if count == 0 {
                break;
            }
            let has_next = match listing.has_next_page {
                Some(value) => value,
                // The current Transfer API uses offset paging without an
                // explicit `has_next_page`; a full page means try the next.
                None => count == PAGE_SIZE,
            };
            if !has_next {
                break;
            }
            offset += match listing.next_offset {
                Some(next) if next > offset => next,
                _ => offset + count,
            };
        }
        Ok(entries)
    }

    fn download(&self, path: &str, dest: &Path) -> Result<(), RemoteError> {
        let url = self.data_url(&self.full_path(path))?;
        let parent = dest
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let file_name = dest
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "download".to_string());
        let temp = parent.join(format!(
            ".{file_name}.{}.{}.tmp",
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        #[cfg(unix)]
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        #[cfg(not(unix))]
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;

        let result = (|| -> Result<(), RemoteError> {
            let mut response = self.send_with_auth(TokenKind::Https, |token| {
                Ok(self.http.get(url.clone()).bearer_auth(token))
            })?;
            response.copy_to(&mut file)?;
            file.flush()?;
            Ok(())
        })();
        drop(file);
        if result.is_err() {
            let _ = fs::remove_file(&temp);
            return result;
        }
        if let Err(error) = fs::rename(&temp, dest) {
            let _ = fs::remove_file(&temp);
            return Err(error.into());
        }
        Ok(())
    }

    fn upload(&self, src: &Path, path: &str) -> Result<(), RemoteError> {
        let url = self.data_url(&self.full_path(path))?;
        // An explicit Content-Length avoids chunked transfer encoding, which
        // some HTTPS endpoints (and simple servers) do not accept.
        let length = std::fs::metadata(src)?.len();
        self.send_with_auth(TokenKind::Https, |token| {
            let file = File::open(src)?;
            Ok(self
                .http
                .put(url.clone())
                .bearer_auth(token)
                .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                .header(reqwest::header::CONTENT_LENGTH, length)
                .body(reqwest::blocking::Body::new(file)))
        })?;
        Ok(())
    }

    fn mkdir(&self, path: &str) -> Result<(), RemoteError> {
        let url = self.operation_url("mkdir")?;
        let body = json!({ "DATA_TYPE": "mkdir", "path": self.full_path(path) });
        let response = self.send_with_auth(TokenKind::Transfer, |token| {
            Ok(self.http.post(url.clone()).bearer_auth(token).json(&body))
        })?;
        let text = response.text()?;
        if response_code(&text).is_some_and(|code| code.contains("Exists")) {
            return Err(RemoteError::AlreadyExists(text));
        }
        Ok(())
    }

    fn rename(&self, from: &str, to: &str) -> Result<(), RemoteError> {
        let url = self.operation_url("rename")?;
        let body = json!({
            "DATA_TYPE": "rename",
            "old_path": self.full_path(from),
            "new_path": self.full_path(to),
        });
        let response = self.send_with_auth(TokenKind::Transfer, |token| {
            Ok(self.http.post(url.clone()).bearer_auth(token).json(&body))
        })?;
        let text = response.text()?;
        if response_code(&text).is_some_and(|code| code == "Exists") {
            return Err(RemoteError::AlreadyExists(text));
        }
        Ok(())
    }

    fn remove(&self, path: &str, recursive: bool) -> Result<(), RemoteError> {
        // Transfer requires a submission id for every delete task.
        let submission_url = self.root_url("submission_id")?;
        let submission = self.send_with_auth(TokenKind::Transfer, |token| {
            Ok(self.http.get(submission_url.clone()).bearer_auth(token))
        })?;
        let submission: Value = submission.json()?;
        let submission_id = submission
            .get("value")
            .and_then(Value::as_str)
            .ok_or_else(|| RemoteError::Decode(serde_json::from_str::<Value>("{").unwrap_err()))?
            .to_string();

        let delete_url = self.root_url("delete")?;
        let body = json!({
            "DATA_TYPE": "delete",
            "submission_id": submission_id,
            "endpoint": self.endpoint_id,
            "DATA": [{
                "DATA_TYPE": "delete_item",
                "path": self.full_path(path),
            }],
            "recursive": recursive,
            "notify_on_succeeded": self.config.task_notifications,
            "notify_on_failed": self.config.task_notifications,
        });
        let submitted = self.send_with_auth(TokenKind::Transfer, |token| {
            Ok(self
                .http
                .post(delete_url.clone())
                .bearer_auth(token)
                .json(&body))
        })?;
        let submitted: Value = submitted.json()?;
        let task_id = submitted
            .get("task_id")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                RemoteError::Other("delete submission did not include a task_id".to_string())
            })?
            .to_string();

        let task_url = self.root_url(&format!("task/{task_id}"))?;
        let deadline = Instant::now() + DELETE_TIMEOUT;
        loop {
            let response = self.send_with_auth(TokenKind::Transfer, |token| {
                Ok(self.http.get(task_url.clone()).bearer_auth(token))
            })?;
            let task: Value = response.json()?;
            match task.get("status").and_then(Value::as_str) {
                Some("SUCCEEDED") => return Ok(()),
                Some("FAILED") => {
                    let detail = task
                        .get("fatal_error")
                        .and_then(|error| error.get("description"))
                        .and_then(Value::as_str)
                        .unwrap_or("delete task failed");
                    return Err(RemoteError::Other(format!(
                        "delete task {task_id} failed: {detail}"
                    )));
                }
                _ => {}
            }
            if Instant::now() >= deadline {
                return Err(RemoteError::Timeout(format!(
                    "delete task {task_id} did not finish within {:?}",
                    DELETE_TIMEOUT
                )));
            }
            thread::sleep(DELETE_POLL_INTERVAL);
        }
    }
}

/// Look up the collection's HTTPS data interface from the Transfer API.
///
/// The only identifier needed in the config is the collection UUID; its
/// `https_server` is part of the endpoint document returned by Globus.
fn discover_collection_url(
    provider: &TokenProvider,
    config: &Config,
) -> Result<String, RemoteError> {
    let http = Client::builder().timeout(Duration::from_secs(30)).build()?;
    let url = format!(
        "{}/endpoint/{}",
        config.transfer_url.trim_end_matches('/'),
        config.collection_id
    );
    let send = |token: &str| {
        http.get(&url)
            .bearer_auth(token)
            .send()
            .map_err(RemoteError::from)
    };
    let response = send(&provider.transfer_token()?)?;
    let response = if response.status().as_u16() == 401 {
        provider.refresh()?;
        send(&provider.transfer_token()?)?
    } else {
        response
    };
    let document: Value = checked(response)?.json()?;
    let https_server = document
        .get("https_server")
        .or_else(|| document.get("https_url"))
        .and_then(Value::as_str)
        .filter(|url| !url.trim().is_empty())
        .ok_or_else(|| {
            RemoteError::Other(format!(
                "collection {} does not advertise an HTTPS data interface",
                config.collection_id
            ))
        })?;
    tracing::info!(
        "discovered HTTPS base URL {https_server} for collection {}",
        config.collection_id
    );
    Ok(https_server.trim_end_matches('/').to_string())
}

/// Map a non-success HTTP response into a remote error, preserving the
/// Globus `request_id` where the server supplied one.
fn checked(response: Response) -> Result<Response, RemoteError> {
    if response.status().is_success() {
        return Ok(response);
    }
    let status = response.status().as_u16();
    let body = response.text().unwrap_or_default();
    Err(http_error(status, &body))
}

fn http_error(status: u16, body: &str) -> RemoteError {
    let detail = error_detail(body);
    match status {
        400 => RemoteError::InvalidArgument(detail),
        401 => RemoteError::Auth(format!("HTTP 401: {detail}")),
        403 => RemoteError::PermissionDenied(format!("HTTP 403: {detail}")),
        404 => RemoteError::NotFound(detail),
        409 => RemoteError::AlreadyExists(detail),
        408 | 504 => RemoteError::Timeout(detail),
        _ => RemoteError::Http {
            status,
            message: detail,
        },
    }
}

fn error_detail(body: &str) -> String {
    let mut detail = body.trim().to_string();
    if let Ok(value) = serde_json::from_str::<Value>(body) {
        let mut parts = Vec::new();
        for key in ["code", "message", "detail", "request_id"] {
            if let Some(text) = value.get(key).and_then(Value::as_str) {
                parts.push(format!("{key}={text}"));
            }
        }
        if !parts.is_empty() {
            detail = parts.join(", ");
        }
    }
    if detail.chars().count() > 500 {
        detail = detail.chars().take(500).collect::<String>() + "...";
    }
    detail
}

fn response_code(body: &str) -> Option<String> {
    serde_json::from_str::<Value>(body)
        .ok()?
        .get("code")
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn basename(path: &str) -> String {
    Path::new(path)
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

#[derive(Debug, Deserialize)]
struct FileDocument {
    #[serde(default)]
    name: Option<String>,
    #[serde(rename = "type", default)]
    kind: Value,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    last_modified: Option<String>,
    #[serde(default)]
    permissions: Option<Value>,
    #[serde(default)]
    link_target: Option<String>,
}

impl FileDocument {
    fn kind(&self) -> RemoteKind {
        if self.link_target.as_deref().is_some_and(|t| !t.is_empty()) {
            return RemoteKind::Symlink;
        }
        match &self.kind {
            Value::String(kind) => match kind.to_ascii_lowercase().as_str() {
                "dir" | "directory" => RemoteKind::Directory,
                "symlink" | "link" => RemoteKind::Symlink,
                _ => RemoteKind::File,
            },
            // Older Transfer responses used numeric type codes.
            Value::Number(number) => match number.as_u64() {
                Some(2) => RemoteKind::Directory,
                Some(3) => RemoteKind::Symlink,
                _ => RemoteKind::File,
            },
            _ => RemoteKind::File,
        }
    }

    fn mode(&self, kind: RemoteKind) -> u32 {
        let default = match kind {
            RemoteKind::File => 0o644,
            RemoteKind::Directory => 0o755,
            RemoteKind::Symlink => 0o777,
        };
        let permissions = match &self.permissions {
            Some(Value::String(text)) => u32::from_str_radix(text.trim(), 8).unwrap_or(default),
            Some(Value::Number(number)) => number.as_u64().unwrap_or(default as u64) as u32,
            _ => default,
        };
        kind.type_bits() | (permissions & 0o7777)
    }
}

#[derive(Debug, Deserialize)]
struct FileList {
    #[serde(rename = "DATA", default)]
    data: Vec<FileDocument>,
    #[serde(default)]
    has_next_page: Option<bool>,
    #[serde(default)]
    next_offset: Option<u64>,
}

/// Parse Globus timestamps. The Transfer API uses a modified ISO 8601 form
/// with a space separator (`2024-01-02 03:45:06+00:00`); accept RFC 3339 too.
fn parse_globus_time(value: Option<&str>) -> SystemTime {
    let Some(value) = value else {
        return SystemTime::UNIX_EPOCH;
    };
    let value = value.trim();
    // Split off the timezone before parsing the date/time fields.
    let (main, offset_seconds) = if let Some(stripped) = value.strip_suffix('Z') {
        (stripped, 0i64)
    } else if value.len() >= 6 {
        let split = value.len() - 6;
        let (main, zone) = value.split_at(split);
        if (zone.starts_with('+') || zone.starts_with('-'))
            && zone.as_bytes()[3] == b':'
            && zone[1..3].bytes().all(|b| b.is_ascii_digit())
            && zone[4..6].bytes().all(|b| b.is_ascii_digit())
        {
            let hours = zone[1..3].parse::<i64>().unwrap_or(0);
            let minutes = zone[4..6].parse::<i64>().unwrap_or(0);
            let offset = hours * 3600 + minutes * 60;
            (
                main,
                if zone.starts_with('-') {
                    -offset
                } else {
                    offset
                },
            )
        } else {
            (value, 0)
        }
    } else {
        (value, 0)
    };
    let main = main.replace('T', " ");
    let mut fields = main.split_whitespace();
    let date = fields.next().unwrap_or_default();
    let time = fields.next().unwrap_or_default();
    let mut date_parts = date.split('-');
    let year = date_parts.next().and_then(|s| s.parse::<i64>().ok());
    let month = date_parts.next().and_then(|s| s.parse::<u32>().ok());
    let day = date_parts.next().and_then(|s| s.parse::<u32>().ok());
    let (Some(year), Some(month), Some(day)) = (year, month, day) else {
        return SystemTime::UNIX_EPOCH;
    };
    let mut time_parts = time.split(':');
    let hour = time_parts.next().and_then(|s| s.parse::<i64>().ok());
    let minute = time_parts.next().and_then(|s| s.parse::<i64>().ok());
    let second = time_parts
        .next()
        .and_then(|s| s.split('.').next())
        .and_then(|s| s.parse::<i64>().ok());
    let (Some(hour), Some(minute), Some(second)) = (hour, minute, second) else {
        return SystemTime::UNIX_EPOCH;
    };
    if !(1..=12).contains(&month) || day == 0 || day > 31 {
        return SystemTime::UNIX_EPOCH;
    }
    // Days from 1970-01-01 ( Howard Hinnant's civil_from_days inverse ).
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = i64::from(month) + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    let seconds = days * 86400 + hour * 3600 + minute * 60 + second - offset_seconds;
    if seconds >= 0 {
        SystemTime::UNIX_EPOCH + Duration::from_secs(seconds as u64)
    } else {
        SystemTime::UNIX_EPOCH - Duration::from_secs(seconds.unsigned_abs())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Stub servers bind ephemeral ports and read from threads; serialize
    // these tests so a busy CI runner cannot introduce timing flakes.
    static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize};

    struct StubServer {
        url: String,
        requests: Arc<Mutex<Vec<String>>>,
        stop: Arc<AtomicBool>,
    }

    impl StubServer {
        fn start<F>(handler: F) -> Self
        where
            F: Fn(&str) -> (u16, String) + Send + 'static,
        {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let requests = Arc::new(Mutex::new(Vec::new()));
            let stop = Arc::new(AtomicBool::new(false));
            let thread_requests = Arc::clone(&requests);
            let thread_stop = Arc::clone(&stop);
            thread::spawn(move || {
                while !thread_stop.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                            let mut buffer = Vec::new();
                            let mut chunk = [0u8; 4096];
                            let mut content_length = 0usize;
                            loop {
                                match stream.read(&mut chunk) {
                                    Ok(0) => break,
                                    Ok(n) => {
                                        buffer.extend_from_slice(&chunk[..n]);
                                        let head = String::from_utf8_lossy(&buffer).into_owned();
                                        if content_length == 0 {
                                            for line in head.lines() {
                                                if let Some(value) = line
                                                    .to_ascii_lowercase()
                                                    .strip_prefix("content-length:")
                                                {
                                                    content_length =
                                                        value.trim().parse().unwrap_or(0);
                                                }
                                            }
                                        }
                                        if let Some(index) =
                                            buffer.windows(4).position(|w| w == b"\r\n\r\n")
                                        {
                                            if buffer.len() >= index + 4 + content_length {
                                                break;
                                            }
                                        }
                                    }
                                    Err(ref err)
                                        if err.kind() == std::io::ErrorKind::Interrupted =>
                                    {
                                        continue;
                                    }
                                    Err(_) => break,
                                }
                            }
                            if buffer.is_empty() || !buffer.windows(4).any(|w| w == b"\r\n\r\n") {
                                continue;
                            }
                            let request = String::from_utf8_lossy(&buffer).into_owned();
                            thread_requests.lock().unwrap().push(request.clone());
                            let (status, body) = handler(&request);
                            let response = format!(
                                "HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = stream.write_all(response.as_bytes());
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(2));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                url,
                requests,
                stop,
            }
        }

        fn logged(&self) -> Vec<String> {
            self.requests.lock().unwrap().clone()
        }
    }

    impl Drop for StubServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
        }
    }

    fn config_for(stub: &StubServer, data_access: bool) -> Config {
        Config {
            client_id: "client".into(),
            client_secret: Some("secret".into()),
            collection_id: "collection".into(),
            collection_url: stub.url.clone(),
            https_data_prefix: true,
            remote_root: "/base/".into(),
            mount_point: PathBuf::from("/mnt/globus"),
            require_data_access_scope: data_access,
            auth_url: format!("{}/token", stub.url),
            transfer_url: format!("{}/v0.10", stub.url),
            ..Config::default()
        }
    }

    fn token_handler(request: &str) -> Option<(u16, String)> {
        if request.starts_with("POST /token") {
            let token = if request.contains("transfer.api.globus.org") {
                "transfer-token"
            } else {
                "https-token"
            };
            return Some((
                200,
                json!({"access_token": token, "expires_in": 3600, "token_type": "bearer"})
                    .to_string(),
            ));
        }
        None
    }

    #[test]
    fn discovers_collection_url_from_endpoint_document() {
        let _test_guard = TEST_LOCK.lock().unwrap();
        let stub = StubServer::start(|request| {
            if let Some(response) = token_handler(request) {
                return response;
            }
            assert!(
                request.starts_with("GET /v0.10/endpoint/collection"),
                "request was {request:?}"
            );
            assert!(
                request
                    .to_ascii_lowercase()
                    .contains("authorization: bearer transfer-token")
            );
            (
                200,
                json!({
                    "DATA_TYPE": "endpoint",
                    "display_name": "Test Collection",
                    "https_server": "https://discovered.example.org/"
                })
                .to_string(),
            )
        });
        let mut config = config_for(&stub, false);
        config.collection_url = String::new();
        let client = GlobusClient::new(&config).unwrap();
        assert_eq!(client.collection_url, "https://discovered.example.org");
    }

    #[test]
    fn stat_parses_metadata_and_caches_token() {
        let _test_guard = TEST_LOCK.lock().unwrap();
        let stub = StubServer::start(|request| {
            if let Some(response) = token_handler(request) {
                return response;
            }
            assert!(request.starts_with("GET /v0.10/operation/endpoint/collection/stat?"));
            assert!(
                request
                    .to_ascii_lowercase()
                    .contains("authorization: bearer transfer-token")
            );
            assert!(request.contains("path=%2Fbase%2Fdir%2Ffile.txt"));
            (
                200,
                json!({
                    "DATA_TYPE": "file",
                    "name": "file.txt",
                    "type": "dir",
                    "size": 4096,
                    "permissions": "0750",
                    "last_modified": "2024-01-02 03:45:06+00:00",
                    "link_target": null
                })
                .to_string(),
            )
        });
        let config = config_for(&stub, false);
        let client = GlobusClient::new(&config).unwrap();
        let metadata = client.stat("/dir/file.txt").unwrap();
        assert_eq!(metadata.path, "/dir/file.txt");
        assert_eq!(metadata.name, "file.txt");
        assert_eq!(metadata.kind, RemoteKind::Directory);
        assert_eq!(metadata.mode, RemoteKind::Directory.type_bits() | 0o750);
        assert_eq!(metadata.size, 4096);
        assert_eq!(
            metadata.mtime,
            SystemTime::UNIX_EPOCH + Duration::from_secs(1_704_167_106)
        );
        client.stat("/dir/file.txt").unwrap();
        let token_requests = stub
            .logged()
            .iter()
            .filter(|request| request.starts_with("POST /token"))
            .count();
        assert_eq!(token_requests, 1, "token should be cached");
    }

    #[test]
    fn errors_are_mapped_with_request_id() {
        let _test_guard = TEST_LOCK.lock().unwrap();
        let stub = StubServer::start(|request| {
            if let Some(response) = token_handler(request) {
                return response;
            }
            (
                404,
                json!({"code": "ClientError.NotFound", "message": "no such path", "request_id": "req-42"}).to_string(),
            )
        });
        let client = GlobusClient::new(&config_for(&stub, false)).unwrap();
        match client.stat("/missing") {
            Err(RemoteError::NotFound(detail)) => {
                assert!(detail.contains("req-42"));
                assert!(detail.contains("no such path"));
            }
            other => panic!("unexpected result: {other:?}"),
        }
    }

    #[test]
    fn ls_paginates_and_skips_dot_entries() {
        let _test_guard = TEST_LOCK.lock().unwrap();
        let stub = StubServer::start(|request| {
            if let Some(response) = token_handler(request) {
                return response;
            }
            assert!(request.contains("limit=1000"));
            if request.contains("offset=0") {
                (
                    200,
                    json!({
                        "DATA_TYPE": "file_list",
                        "has_next_page": true,
                        "DATA": [
                            {"name": ".", "type": "dir", "permissions": "0755"},
                            {"name": "..", "type": "dir", "permissions": "0755"},
                            {"name": "one", "type": "file", "size": 1,
                             "permissions": "0644", "last_modified": "2020-01-01 00:00:00+00:00"}
                        ]
                    })
                    .to_string(),
                )
            } else {
                (
                    200,
                    json!({
                        "DATA_TYPE": "file_list",
                        "has_next_page": false,
                        "DATA": [
                            {"name": "two", "type": "dir", "size": 2,
                             "permissions": "0700", "last_modified": "2021-01-01T00:00:00Z"}
                        ]
                    })
                    .to_string(),
                )
            }
        });
        let client = GlobusClient::new(&config_for(&stub, false)).unwrap();
        let entries = client.ls("/").unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, "one");
        assert_eq!(entries[0].kind, RemoteKind::File);
        assert_eq!(entries[0].mode, RemoteKind::File.type_bits() | 0o644);
        assert_eq!(entries[1].name, "two");
        assert_eq!(entries[1].kind, RemoteKind::Directory);
        assert_eq!(entries[1].mode, RemoteKind::Directory.type_bits() | 0o700);
    }

    #[test]
    fn download_is_atomic_and_uses_https_token() {
        let _test_guard = TEST_LOCK.lock().unwrap();
        let stub = StubServer::start(|request| {
            if let Some(response) = token_handler(request) {
                return response;
            }
            assert!(
                request.starts_with("GET /data/base/file.txt"),
                "request was {request:?}"
            );
            assert!(
                request
                    .to_ascii_lowercase()
                    .contains("authorization: bearer https-token")
            );
            (200, "hello world".to_string())
        });
        let config = config_for(&stub, true);
        let client = GlobusClient::new(&config).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("nested").join("file.txt");
        client.download("/file.txt", &dest).unwrap();
        assert_eq!(fs::read_to_string(&dest).unwrap(), "hello world");
        assert_eq!(fs::read_dir(dir.path().join("nested")).unwrap().count(), 1);
    }

    #[test]
    fn upload_streams_to_https_endpoint() {
        let _test_guard = TEST_LOCK.lock().unwrap();
        let stub = StubServer::start(|request| {
            if let Some(response) = token_handler(request) {
                return response;
            }
            assert!(request.starts_with("PUT /data/base/file.txt"));
            assert!(
                request
                    .to_ascii_lowercase()
                    .contains("authorization: bearer https-token")
            );
            // reqwest streams a `File` body using chunked transfer encoding.
            assert!(request.contains("payload"));
            (200, "ok".to_string())
        });
        let client = GlobusClient::new(&config_for(&stub, true)).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source.txt");
        fs::write(&source, "payload").unwrap();
        client.upload(&source, "/file.txt").unwrap();
    }

    #[test]
    fn unauthorized_response_retries_with_fresh_tokens() {
        let _test_guard = TEST_LOCK.lock().unwrap();
        let stat_calls = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&stat_calls);
        let stub = StubServer::start(move |request| {
            if let Some(response) = token_handler(request) {
                return response;
            }
            if request.starts_with("GET /v0.10/operation/endpoint/collection/stat?") {
                if seen.fetch_add(1, Ordering::Relaxed) == 0 {
                    return (401, json!({"code": "AuthFailed"}).to_string());
                }
                return (
                    200,
                    json!({"type": "file", "permissions": "0644", "size": 1}).to_string(),
                );
            }
            (500, "unexpected request".to_string())
        });
        let client = GlobusClient::new(&config_for(&stub, false)).unwrap();
        let metadata = client.stat("/file.txt").unwrap();
        assert_eq!(metadata.size, 1);
        let requests = stub.logged();
        assert_eq!(
            requests
                .iter()
                .filter(|request| request.starts_with("GET /v0.10/operation/endpoint"))
                .count(),
            2,
            "stat should be retried once"
        );
        assert!(
            requests
                .iter()
                .filter(|request| request.starts_with("POST /token"))
                .count()
                >= 2,
            "tokens should be refreshed on 401"
        );
    }

    #[test]
    fn mkdir_rename_and_remove_use_globus_resources() {
        let _test_guard = TEST_LOCK.lock().unwrap();
        let stub = StubServer::start(|request| {
            if let Some(response) = token_handler(request) {
                return response;
            }
            if request.starts_with("GET /v0.10/submission_id") {
                return (
                    200,
                    json!({"DATA_TYPE": "submission_id", "value": "sub-1"}).to_string(),
                );
            }
            if request.starts_with("POST /v0.10/delete") {
                assert!(request.contains("\"submission_id\":\"sub-1\""));
                assert!(request.contains("\"path\":\"/base/old\""));
                assert!(request.contains("\"recursive\":true"));
                assert!(request.contains("\"notify_on_succeeded\":false"));
                assert!(request.contains("\"notify_on_failed\":false"));
                return (
                    202,
                    json!({"DATA_TYPE": "delete_result", "task_id": "task-1"}).to_string(),
                );
            }
            if request.starts_with("GET /v0.10/task/task-1") {
                return (
                    200,
                    json!({"DATA_TYPE": "task", "status": "SUCCEEDED"}).to_string(),
                );
            }
            if request.starts_with("POST /v0.10/operation/endpoint/collection/mkdir") {
                assert!(request.contains("\"DATA_TYPE\":\"mkdir\""));
                assert!(request.contains("\"path\":\"/base/newdir\""));
                return (
                    202,
                    json!({"DATA_TYPE": "mkdir_result", "code": "DirectoryCreated"}).to_string(),
                );
            }
            if request.starts_with("POST /v0.10/operation/endpoint/collection/rename") {
                assert!(request.contains("\"old_path\":\"/base/old\""));
                assert!(request.contains("\"new_path\":\"/base/new\""));
                return (
                    200,
                    json!({"DATA_TYPE": "result", "code": "FileRenamed"}).to_string(),
                );
            }
            (500, "unexpected request".to_string())
        });
        let client = GlobusClient::new(&config_for(&stub, false)).unwrap();
        client.mkdir("/newdir").unwrap();
        client.rename("/old", "/new").unwrap();
        client.remove("/old", true).unwrap();
    }

    #[test]
    fn timestamps_and_modes_parse() {
        let _test_guard = TEST_LOCK.lock().unwrap();
        let document: FileDocument = serde_json::from_str(
            r#"{"type":"file", "permissions":"0600", "last_modified":"1970-01-01T00:00:01Z"}"#,
        )
        .unwrap();
        assert_eq!(
            document.mode(RemoteKind::File),
            RemoteKind::File.type_bits() | 0o600
        );
        assert_eq!(
            parse_globus_time(document.last_modified.as_deref()),
            SystemTime::UNIX_EPOCH + Duration::from_secs(1)
        );
        assert_eq!(
            parse_globus_time(Some("not a date")),
            SystemTime::UNIX_EPOCH
        );
    }
}
