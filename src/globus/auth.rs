//! Globus Auth OAuth2 helper.
//!
//! Two *independent* access tokens are needed: one for the Transfer API and
//! one (or two, when `data_access` is required) for the collection's HTTPS
//! interface. Globus Auth issues a token per resource server, so each scope
//! group is requested in its own token request. Tokens are cached with a
//! 60-second safety margin and refreshed lazily.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use rand::RngCore;
use sha2::Digest;

use crate::config::Config;
use crate::globus::RemoteError;

/// Which credentials to use for token acquisition.
#[derive(Debug, Clone)]
pub enum AuthConfig {
    ClientCredentials {
        client_id: String,
        client_secret: String,
    },
    RefreshToken {
        client_id: String,
        refresh_token: String,
    },
}

impl AuthConfig {
    fn client_id(&self) -> &str {
        match self {
            Self::ClientCredentials { client_id, .. } | Self::RefreshToken { client_id, .. } => {
                client_id
            }
        }
    }

    fn secrets(&self) -> Vec<&str> {
        match self {
            Self::ClientCredentials { client_secret, .. } => vec![client_secret],
            Self::RefreshToken { refresh_token, .. } => vec![refresh_token],
        }
    }
}

impl From<&Config> for AuthConfig {
    fn from(config: &Config) -> Self {
        if let Some(secret) = config
            .client_secret
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            Self::ClientCredentials {
                client_id: config.client_id.clone(),
                client_secret: secret.to_string(),
            }
        } else {
            Self::RefreshToken {
                client_id: config.client_id.clone(),
                refresh_token: config.refresh_token.clone().unwrap_or_default(),
            }
        }
    }
}

#[derive(Debug, Clone)]
struct TokenResponse {
    access_token: Option<String>,
    refresh_token: Option<String>,
    expires_in: Option<u64>,
    scope: Option<String>,
    other_tokens: Option<Vec<TokenResponse>>,
}

// `TokenResponse` is parsed manually (below) because Globus returns a nested
// `other_tokens` array with slightly different fields per resource server.
impl TokenResponse {
    fn from_json(value: &serde_json::Value) -> Option<Self> {
        let obj = value.as_object()?;
        Some(Self {
            access_token: obj
                .get("access_token")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string),
            refresh_token: obj
                .get("refresh_token")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string),
            expires_in: obj.get("expires_in").and_then(serde_json::Value::as_u64),
            scope: obj
                .get("scope")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string),
            other_tokens: obj
                .get("other_tokens")
                .and_then(|v| v.as_array())
                .map(|items| items.iter().filter_map(Self::from_json).collect::<Vec<_>>()),
        })
    }

    fn all(&self) -> Vec<&TokenResponse> {
        let mut tokens = vec![self];
        if let Some(other) = &self.other_tokens {
            tokens.extend(other.iter());
        }
        tokens
    }

    fn matches_scopes(&self, scopes: &[String]) -> bool {
        match &self.scope {
            Some(actual) => scopes
                .iter()
                .all(|wanted| actual.split([' ', '+']).any(|s| s == wanted)),
            None => false,
        }
    }
}

#[derive(Debug, Clone)]
struct CachedToken {
    value: String,
    expires_at: Instant,
}

impl CachedToken {
    fn is_expired(&self) -> bool {
        Instant::now() >= self.expires_at
    }
}

#[derive(Default)]
struct TokenCache {
    transfer: Option<CachedToken>,
    https: Option<CachedToken>,
}

impl TokenCache {
    fn get(&self, group: TokenGroup) -> Option<&CachedToken> {
        match group {
            TokenGroup::Transfer => self.transfer.as_ref(),
            TokenGroup::Https => self.https.as_ref(),
        }
    }

    fn put(&mut self, group: TokenGroup, token: CachedToken) {
        match group {
            TokenGroup::Transfer => self.transfer = Some(token),
            TokenGroup::Https => self.https = Some(token),
        }
    }

    fn clear(&mut self) {
        self.transfer = None;
        self.https = None;
    }
}

#[derive(Debug, Clone, Copy)]
enum TokenGroup {
    Transfer,
    Https,
}

struct TokenProviderInner {
    auth: AuthConfig,
    auth_url: String,
    http: reqwest::blocking::Client,
    transfer_scope: String,
    data_scopes: Vec<String>,
    cache: Mutex<TokenCache>,
}

/// Thread-safe, cheaply cloneable provider of Transfer and HTTPS tokens.
#[derive(Clone)]
pub struct TokenProvider {
    inner: Arc<TokenProviderInner>,
}

impl fmt::Debug for TokenProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenProvider")
            .field("auth_url", &self.inner.auth_url)
            .field("transfer_scope", &self.inner.transfer_scope)
            .field("data_scopes", &self.inner.data_scopes)
            .finish_non_exhaustive()
    }
}

impl TokenProvider {
    /// Build a provider from configuration. Does not contact Globus Auth;
    /// tokens are fetched on first use.
    pub fn new(config: &Config) -> Result<Self> {
        let auth = AuthConfig::from(config);
        if auth.client_id().trim().is_empty() {
            bail!("client_id is required for authentication");
        }
        match &auth {
            AuthConfig::ClientCredentials { client_secret, .. } => {
                if client_secret.trim().is_empty() {
                    bail!("client_secret is required for client_credentials authentication");
                }
            }
            AuthConfig::RefreshToken { refresh_token, .. } => {
                if refresh_token.trim().is_empty() {
                    bail!("refresh_token is required for refresh_token authentication");
                }
            }
        }
        let http = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .context("building Globus Auth HTTP client")?;
        Ok(Self {
            inner: Arc::new(TokenProviderInner {
                auth,
                auth_url: config.auth_url.clone(),
                http,
                transfer_scope: config.transfer_scope(),
                data_scopes: config.data_scopes(),
                cache: Mutex::new(TokenCache::default()),
            }),
        })
    }

    /// Access token for the Globus Transfer API.
    pub fn transfer_token(&self) -> Result<String, RemoteError> {
        self.token(TokenGroup::Transfer)
    }

    /// Access token for the collection HTTPS interface.
    pub fn https_token(&self) -> Result<String, RemoteError> {
        self.token(TokenGroup::Https)
    }

    /// Drop all cached tokens and fetch fresh ones immediately.
    ///
    /// This is used after a 401 from a resource server; ordinary expiry is
    /// handled lazily by [`Self::transfer_token`] / [`Self::https_token`].
    pub fn refresh(&self) -> Result<(), RemoteError> {
        self.inner.cache.lock().unwrap().clear();
        self.fetch(TokenGroup::Transfer)?;
        self.fetch(TokenGroup::Https)?;
        Ok(())
    }

    fn token(&self, group: TokenGroup) -> Result<String, RemoteError> {
        let cached = self
            .inner
            .cache
            .lock()
            .unwrap()
            .get(group)
            .filter(|token| !token.is_expired())
            .map(|token| token.value.clone());
        if let Some(token) = cached {
            return Ok(token);
        }
        self.fetch(group)
    }

    fn fetch(&self, group: TokenGroup) -> Result<String, RemoteError> {
        let (scopes, mut form) = match group {
            TokenGroup::Transfer => (
                vec![self.inner.transfer_scope.clone()],
                BTreeMap::from([
                    ("grant_type".to_string(), "client_credentials".to_string()),
                    ("scope".to_string(), self.inner.transfer_scope.clone()),
                ]),
            ),
            TokenGroup::Https => (
                self.inner.data_scopes.clone(),
                BTreeMap::from([
                    ("grant_type".to_string(), "client_credentials".to_string()),
                    ("scope".to_string(), self.inner.data_scopes.join(" ")),
                ]),
            ),
        };

        let basic = match &self.inner.auth {
            AuthConfig::ClientCredentials {
                client_id,
                client_secret,
            } => {
                // Globus Auth expects Basic client authentication for this grant.
                Some((client_id.clone(), Some(client_secret.clone())))
            }
            AuthConfig::RefreshToken {
                client_id,
                refresh_token,
            } => {
                form.insert("client_id".to_string(), client_id.clone());
                form.insert("refresh_token".to_string(), refresh_token.clone());
                form.insert("grant_type".to_string(), "refresh_token".to_string());
                None
            }
        };

        let mut request = self.inner.http.post(&self.inner.auth_url);
        if let Some((id, secret)) = basic {
            request = request.basic_auth(id, secret);
        }
        let response = request.form(&form).send()?;
        let status = response.status();
        let body = response.text().unwrap_or_default();
        if !status.is_success() {
            return Err(map_auth_error(status.as_u16(), &body, &self.inner.auth));
        }
        let parsed: serde_json::Value = serde_json::from_str(&body)?;
        let token_response = TokenResponse::from_json(&parsed).ok_or_else(|| {
            RemoteError::Other("token response was not a JSON object".to_string())
        })?;
        let selected = select_token(&token_response, &scopes).ok_or_else(|| {
            RemoteError::Auth("token response contained no usable access token".into())
        })?;
        let value = selected
            .access_token
            .clone()
            .filter(|t| !t.is_empty())
            .ok_or_else(|| {
                RemoteError::Auth("token response contained an empty access token".into())
            })?;
        // A small safety margin avoids using a token that expires in flight.
        let lifetime = selected.expires_in.unwrap_or(3600);
        let expires_at =
            Instant::now() + Duration::from_secs(lifetime.saturating_sub(SAFETY_MARGIN_SECS));
        let cached = CachedToken {
            value: value.clone(),
            expires_at,
        };
        self.inner.cache.lock().unwrap().put(group, cached);
        Ok(value)
    }
}

const SAFETY_MARGIN_SECS: u64 = 60;
const CALLBACK_TIMEOUT: Duration = Duration::from_secs(5 * 60);
const PKCE_BYTES: usize = 32;
const STATE_BYTES: usize = 16;

fn select_token<'a>(response: &'a TokenResponse, scopes: &[String]) -> Option<&'a TokenResponse> {
    let tokens = response.all();
    tokens
        .iter()
        .copied()
        .find(|token| token.matches_scopes(scopes))
        .or_else(|| {
            tokens
                .into_iter()
                .find(|token| token.access_token.as_deref().is_some_and(|t| !t.is_empty()))
        })
}

/// Truncate details and remove known secret values before putting them in an
/// error message. Error bodies come from remote servers and must never be
/// allowed to carry credentials back into logs.
fn safe_detail(body: &str, auth: &AuthConfig) -> String {
    let mut detail = body.trim().to_string();
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(body) {
        let keys = [
            "message",
            "error_description",
            "error",
            "code",
            "request_id",
        ];
        let mut parts = Vec::new();
        for key in keys {
            if let Some(text) = value.get(key).and_then(serde_json::Value::as_str) {
                parts.push(format!("{key}={text}"));
            }
        }
        if !parts.is_empty() {
            detail = parts.join(", ");
        }
    }
    for secret in auth.secrets() {
        if !secret.is_empty() {
            detail = detail.replace(secret, "[redacted]");
        }
    }
    if detail.chars().count() > 500 {
        detail = detail.chars().take(500).collect::<String>() + "...";
    }
    detail
}

fn map_auth_error(status: u16, body: &str, auth: &AuthConfig) -> RemoteError {
    let detail = safe_detail(body, auth);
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

fn random_urlsafe(bytes: usize) -> String {
    let mut rng = rand::rng();
    let mut buffer = vec![0u8; bytes];
    rng.fill_bytes(&mut buffer);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buffer)
}

/// Derive the authorize URL from the token URL. Handles the default
/// `.../v2/oauth2/token` and any test override ending in `/token`.
fn authorize_url(token_url: &str) -> Result<url::Url> {
    let mut url = url::Url::parse(token_url).context("auth_url must be an absolute URL")?;
    let path = url.path().to_string();
    let new_path = if let Some(prefix) = path.strip_suffix("/token") {
        format!("{prefix}/authorize")
    } else {
        format!("{}/authorize", path.trim_end_matches('/'))
    };
    url.set_path(&new_path);
    Ok(url)
}

/// Perform a PKCE authorization-code flow with a loopback redirect.
///
/// The browser is opened at the Globus Auth consent page. A temporary
/// `127.0.0.1` listener receives the callback; the client validates `state`,
/// exchanges the code (with the PKCE verifier) for tokens, and returns the
/// refresh token so it can be stored with [`crate::config::save_refresh_token`].
///
/// Note: the chosen loopback port is ephemeral. The registered Globus client
/// must permit a redirect URI of the form `http://127.0.0.1:<port>/callback`
/// (as allowed for native apps by RFC 8252).
pub fn interactive_login(config: &Config) -> Result<String> {
    if config.client_id.trim().is_empty() {
        bail!("client_id is required for interactive login");
    }
    let verifier = random_urlsafe(PKCE_BYTES);
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(sha2::Sha256::digest(verifier.as_bytes()));
    let state = random_urlsafe(STATE_BYTES);

    let listener =
        TcpListener::bind("127.0.0.1:0").context("binding loopback callback listener")?;
    listener
        .set_nonblocking(true)
        .context("setting callback listener non-blocking")?;
    let redirect_uri = format!("http://{}/callback", listener.local_addr()?);

    let mut authorize = authorize_url(&config.auth_url)?;
    let mut scopes = vec![config.transfer_scope()];
    scopes.extend(config.data_scopes());
    authorize
        .query_pairs_mut()
        .clear()
        .append_pair("response_type", "code")
        .append_pair("client_id", &config.client_id)
        .append_pair("redirect_uri", &redirect_uri)
        .append_pair("scope", &scopes.join(" "))
        .append_pair("state", &state)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256")
        // Required to receive a refresh token.
        .append_pair("access_type", "offline");

    eprintln!("Opening browser for Globus login. If it does not open, visit:\n{authorize}");
    if let Err(error) = open::that(authorize.as_str()) {
        eprintln!("Could not open a browser automatically ({error}); use the URL above.");
    }

    let code = wait_for_callback(&listener, &state)?;
    exchange_code(config, &code, &redirect_uri, &verifier)
}

fn wait_for_callback(listener: &TcpListener, expected_state: &str) -> Result<String> {
    let deadline = Instant::now() + CALLBACK_TIMEOUT;
    loop {
        if Instant::now() >= deadline {
            bail!("timed out waiting for the Globus Auth callback");
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                stream.set_read_timeout(Some(Duration::from_secs(5)))?;
                let request = read_request_head(&mut stream)?;
                let first_line = request.lines().next().unwrap_or_default();
                let mut fields = first_line.split_whitespace();
                let method = fields.next().unwrap_or_default();
                let target = fields.next().unwrap_or_default();
                if method != "GET" {
                    let _ = stream
                        .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n");
                    continue;
                }
                let callback = url::Url::parse(&format!("http://localhost{target}"))
                    .context("invalid OAuth callback URL")?;
                let params: BTreeMap<String, String> = callback
                    .query_pairs()
                    .map(|(k, v)| (k.into_owned(), v.into_owned()))
                    .collect();

                if params.get("state").map(String::as_str) != Some(expected_state) {
                    let _ = stream.write_all(
                        b"HTTP/1.1 400 Bad Request\r\nContent-Length: 19\r\n\r\nInvalid OAuth state",
                    );
                    bail!("OAuth state mismatch; refusing callback");
                }
                if let Some(error) = params.get("error") {
                    let description = params
                        .get("error_description")
                        .map(String::as_str)
                        .unwrap_or("");
                    let _ =
                        stream.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
                    bail!("Globus authorization failed: {error}: {description}");
                }
                let code = params
                    .get("code")
                    .cloned()
                    .context("OAuth callback did not include an authorization code")?;
                const PAGE: &str = "<html><body><h1>Globus login complete</h1><p>You can close this window.</p></body></html>";
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{PAGE}",
                    PAGE.len()
                );
                let _ = stream.write_all(response.as_bytes());
                return Ok(code);
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(error) => return Err(error).context("accepting OAuth callback"),
        }
    }
}

fn read_request_head(stream: &mut std::net::TcpStream) -> Result<String> {
    use std::io::ErrorKind;
    let mut bytes = Vec::with_capacity(1024);
    let mut buffer = [0u8; 1024];
    while bytes.len() < 16 * 1024 {
        match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => {
                bytes.extend_from_slice(&buffer[..n]);
                if bytes.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            Err(error)
                if error.kind() == ErrorKind::WouldBlock || error.kind() == ErrorKind::TimedOut =>
            {
                break;
            }
            Err(error) => return Err(error).context("reading OAuth callback"),
        }
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn exchange_code(
    config: &Config,
    code: &str,
    redirect_uri: &str,
    verifier: &str,
) -> Result<String> {
    let http = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()?;
    let mut form = BTreeMap::new();
    form.insert("grant_type".to_string(), "authorization_code".to_string());
    form.insert("code".to_string(), code.to_string());
    form.insert("redirect_uri".to_string(), redirect_uri.to_string());
    form.insert("client_id".to_string(), config.client_id.clone());
    form.insert("code_verifier".to_string(), verifier.to_string());

    let mut request = http.post(&config.auth_url);
    if let Some(secret) = config.client_secret.as_deref().filter(|s| !s.is_empty()) {
        request = request.basic_auth(&config.client_id, Some(secret));
    }
    let response = request
        .form(&form)
        .send()
        .context("exchanging authorization code")?;
    let status = response.status();
    let body = response.text().unwrap_or_default();
    if !status.is_success() {
        return Err(anyhow!(
            "token exchange failed: HTTP {status}: {}",
            safe_detail(&body, &AuthConfig::from(config))
        ));
    }
    let parsed: serde_json::Value =
        serde_json::from_str(&body).context("decoding token response")?;
    let response = TokenResponse::from_json(&parsed)
        .ok_or_else(|| anyhow!("token response was not a JSON object"))?;
    let data_scopes = config.data_scopes();
    let refresh = response
        .all()
        .into_iter()
        .find(|token| {
            token
                .refresh_token
                .as_deref()
                .is_some_and(|t| !t.is_empty())
                && data_scopes
                    .iter()
                    .any(|scope| token.matches_scopes(std::slice::from_ref(scope)))
        })
        .or_else(|| {
            response.all().into_iter().find(|token| {
                token
                    .refresh_token
                    .as_deref()
                    .is_some_and(|t| !t.is_empty())
            })
        })
        .and_then(|token| token.refresh_token.clone())
        .context("token response did not contain a refresh token")?;
    Ok(refresh)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn config() -> Config {
        Config {
            client_id: "client".into(),
            client_secret: Some("secret".into()),
            collection_id: "collection".into(),
            collection_url: "https://example.org".into(),
            require_data_access_scope: true,
            auth_url: "https://auth.globus.org/v2/oauth2/token".into(),
            ..Config::default()
        }
    }

    #[test]
    fn auth_config_prefers_client_credentials() {
        let config = config();
        assert!(matches!(
            AuthConfig::from(&config),
            AuthConfig::ClientCredentials { .. }
        ));
        let refresh_only = Config {
            client_secret: None,
            refresh_token: Some("refresh".into()),
            ..config.clone()
        };
        assert!(matches!(
            AuthConfig::from(&refresh_only),
            AuthConfig::RefreshToken { .. }
        ));
    }

    #[test]
    fn authorize_url_derivation() {
        assert_eq!(
            authorize_url("https://auth.globus.org/v2/oauth2/token")
                .unwrap()
                .as_str(),
            "https://auth.globus.org/v2/oauth2/authorize"
        );
        assert_eq!(
            authorize_url("http://127.0.0.1:1234/token")
                .unwrap()
                .as_str(),
            "http://127.0.0.1:1234/authorize"
        );
    }

    #[test]
    fn pkce_and_state_are_random_urlsafe() {
        let v1 = random_urlsafe(PKCE_BYTES);
        let v2 = random_urlsafe(PKCE_BYTES);
        assert_ne!(v1, v2);
        assert_eq!(v1.len(), 43);
        assert!(
            v1.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        );
        assert_eq!(random_urlsafe(STATE_BYTES).len(), 22);
        assert_eq!(
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(sha2::Sha256::digest(v1.as_bytes()))
                .len(),
            43
        );
    }

    #[test]
    fn token_selection_prefers_matching_scope() {
        let json: serde_json::Value = serde_json::from_str(
            r#"{
                "access_token": "auth-token",
                "resource_server": "auth.globus.org",
                "other_tokens": [
                    {"access_token": "transfer-token", "expires_in": 3600,
                     "scope": "urn:globus:auth:scope:transfer.api.globus.org:all"},
                    {"access_token": "https-token", "expires_in": 3600,
                     "scope": "https://auth.globus.org/scopes/col/https"}
                ]
            }"#,
        )
        .unwrap();
        let response = TokenResponse::from_json(&json).unwrap();
        let transfer = select_token(
            &response,
            &["urn:globus:auth:scope:transfer.api.globus.org:all".to_string()],
        )
        .unwrap();
        assert_eq!(transfer.access_token.as_deref(), Some("transfer-token"));
        let https = select_token(
            &response,
            &["https://auth.globus.org/scopes/col/https".to_string()],
        )
        .unwrap();
        assert_eq!(https.access_token.as_deref(), Some("https-token"));
        // Unknown scopes fall back to any usable token.
        let fallback = select_token(&response, &["urn:unknown".to_string()]).unwrap();
        assert_eq!(fallback.access_token.as_deref(), Some("auth-token"));
    }

    #[test]
    fn error_details_are_truncated_and_redacted() {
        let auth = AuthConfig::ClientCredentials {
            client_id: "id".into(),
            client_secret: "TOPSECRET".into(),
        };
        let body = r#"{"code":"BAD","message":"TOPSECRET failed","request_id":"req-1"}"#;
        let detail = safe_detail(body, &auth);
        assert!(!detail.contains("TOPSECRET"));
        assert!(detail.contains("[redacted]"));
        assert!(detail.contains("req-1"));
        match map_auth_error(401, body, &auth) {
            RemoteError::Auth(message) => assert!(message.contains("HTTP 401")),
            other => panic!("unexpected error: {other:?}"),
        }
        let huge = format!("{{\"message\":\"{}\"}}", "x".repeat(1000));
        assert!(safe_detail(&huge, &auth).chars().count() <= 504);
    }

    #[test]
    fn cached_token_expiry_margin() {
        let fresh = CachedToken {
            value: "t".into(),
            expires_at: Instant::now() + Duration::from_secs(SAFETY_MARGIN_SECS + 1),
        };
        assert!(!fresh.is_expired());
        let expiring = CachedToken {
            value: "t".into(),
            expires_at: Instant::now() + Duration::from_secs(0),
        };
        assert!(expiring.is_expired());
        // expires_in == safety margin must be treated as immediately expired.
        let expires_at =
            Instant::now() + Duration::from_secs(60u64.saturating_sub(SAFETY_MARGIN_SECS));
        assert!(Instant::now() >= expires_at);
    }
}
