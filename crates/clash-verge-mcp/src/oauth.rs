//! Minimal OAuth 2.1 authorization server, so cloud MCP clients that only
//! support OAuth (ChatGPT workspace connectors) can connect through a tunnel.
//!
//! The static bearer token in `mcp.json` keeps working unchanged; OAuth-issued
//! access tokens are accepted alongside it. One user consent (a local HTML
//! page) gates every issued token. State persists to `oauth.json` next to the
//! audit log so restarts do not invalidate sessions.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context as _, Result};
use axum::{
    body::Body,
    extract::State,
    http::{header, Request, StatusCode},
    response::{Html, IntoResponse as _, Response},
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// Access tokens live one hour.
const ACCESS_TOKEN_TTL_SECS: u64 = 3600;
/// Refresh tokens live 30 days from the original grant and rotate on use.
const REFRESH_TOKEN_TTL_SECS: u64 = 30 * 24 * 3600;
/// Authorization codes are single-use and expire quickly.
const CODE_TTL_SECS: u64 = 600;
/// CSRF tokens for the consent form are single-use and expire quickly.
const CSRF_TTL_SECS: u64 = 600;
/// Upper bound on dynamically registered clients; the oldest is evicted past it.
const MAX_REGISTERED_CLIENTS: usize = 32;

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn random_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RegisteredClient {
    client_name: Option<String>,
    redirect_uris: Vec<String>,
    issued_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AuthCode {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    expires_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TokenRecord {
    client_id: String,
    issued_at: u64,
    expires_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RefreshRecord {
    client_id: String,
    expires_at: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct OAuthStore {
    #[serde(default)]
    clients: HashMap<String, RegisteredClient>,
    #[serde(default)]
    codes: HashMap<String, AuthCode>,
    #[serde(default)]
    access_tokens: HashMap<String, TokenRecord>,
    #[serde(default)]
    refresh_records: HashMap<String, RefreshRecord>,
    /// SHA-256 of the static token the stored OAuth tokens were issued under.
    /// A mismatch on load revokes everything (manual mcp.json edits included).
    #[serde(default)]
    token_fingerprint: String,
}

/// Shared OAuth state; persisted as JSON after every mutation.
pub struct OAuthServer {
    store: Mutex<OAuthStore>,
    path: Option<PathBuf>,
    /// Live single-use CSRF tokens for the consent form (never persisted).
    csrf: Mutex<HashMap<String, u64>>,
    /// The local static bearer token; approving consent requires re-entering it.
    expected_token: Option<std::sync::Arc<str>>,
    /// Wrong consent-token attempts: (consecutive failures, locked-until epoch secs).
    token_failures: Mutex<(u32, u64)>,
}

/// Consecutive wrong consent tokens that trigger a lockout.
const MAX_TOKEN_FAILURES: u32 = 5;
/// How long the consent form stays locked after MAX_TOKEN_FAILURES misses.
const TOKEN_LOCKOUT_SECS: u64 = 60;

impl OAuthServer {
    /// Load state from `path` (missing file starts empty).
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let store = match path {
            Some(p) if p.exists() => {
                let raw = std::fs::read_to_string(p).with_context(|| format!("read {}", p.display()))?;
                serde_json::from_str(&raw).with_context(|| format!("parse {}", p.display()))?
            }
            _ => OAuthStore::default(),
        };
        let server = Self {
            store: Mutex::new(store),
            path: path.map(Path::to_path_buf),
            csrf: Mutex::new(HashMap::new()),
            expected_token: None,
            token_failures: Mutex::new((0, 0)),
        };
        server.prune_expired();
        server.persist();
        Ok(server)
    }

    /// Arm the consent gate with the local static bearer token. When the token
    /// differs from the one the persisted OAuth state was issued under, every
    /// stored code and token is revoked.
    pub fn set_expected_token(&mut self, token: std::sync::Arc<str>) {
        let fingerprint = URL_SAFE_NO_PAD.encode(Sha256::digest(token.as_bytes()));
        let revoked = if let Ok(mut store) = self.store.lock() {
            if store.token_fingerprint != fingerprint {
                store.codes.clear();
                store.access_tokens.clear();
                store.refresh_records.clear();
                store.token_fingerprint = fingerprint;
                true
            } else {
                false
            }
        } else {
            false
        };
        if revoked {
            self.persist();
        }
        self.expected_token = Some(token);
    }

    /// Remove expired codes and tokens.
    fn prune_expired(&self) {
        let t = now();
        if let Ok(mut store) = self.store.lock() {
            store.codes.retain(|_, c| c.expires_at > t);
            store.access_tokens.retain(|_, r| r.expires_at > t);
            store.refresh_records.retain(|_, r| r.expires_at > t);
        }
    }

    /// Issue a single-use CSRF token for the consent form.
    fn new_csrf(&self) -> String {
        let token = random_id();
        let t = now();
        if let Ok(mut csrf) = self.csrf.lock() {
            csrf.retain(|_, exp| *exp > t);
            csrf.insert(token.clone(), t + CSRF_TTL_SECS);
        }
        token
    }

    /// Consume a CSRF token; true when it was live.
    fn take_csrf(&self, token: &str) -> bool {
        let Ok(mut csrf) = self.csrf.lock() else {
            return false;
        };
        csrf.remove(token).is_some_and(|exp| exp > now())
    }

    /// True when the consent form's token field matches the static token.
    /// True while the consent form is locked out after repeated wrong tokens.
    fn token_locked(&self) -> bool {
        let guard = self.token_failures.lock().unwrap_or_else(|e| e.into_inner());
        guard.1 > now()
    }

    /// Record one wrong consent token; locks the form for TOKEN_LOCKOUT_SECS
    /// after MAX_TOKEN_FAILURES consecutive misses.
    fn record_token_failure(&self) {
        let mut guard = self.token_failures.lock().unwrap_or_else(|e| e.into_inner());
        guard.0 += 1;
        if guard.0 >= MAX_TOKEN_FAILURES {
            guard.0 = 0;
            guard.1 = now() + TOKEN_LOCKOUT_SECS;
        }
    }

    /// Snapshot of registered clients for the management tools: id, name,
    /// redirect URIs, registration time and live token counts.
    pub fn list_clients(&self) -> serde_json::Value {
        let mut clients: Vec<serde_json::Value> = {
            // Lock poisoning must not panic the server; report it instead.
            let Ok(store) = self.store.lock() else {
                return serde_json::json!({ "error": "oauth store unavailable (lock poisoned)" });
            };
            store
                .clients
                .iter()
                .map(|(id, c)| {
                    let active_access = store.access_tokens.values().filter(|t| t.client_id == *id).count();
                    let active_refresh = store.refresh_records.values().filter(|r| r.client_id == *id).count();
                    serde_json::json!({
                        "client_id": id,
                        "client_name": c.client_name,
                        "redirect_uris": c.redirect_uris,
                        "issued_at": c.issued_at,
                        "active_access_tokens": active_access,
                        "active_refresh_tokens": active_refresh,
                    })
                })
                .collect()
        };
        clients.sort_by(|a, b| {
            a.get("issued_at")
                .and_then(serde_json::Value::as_u64)
                .cmp(&b.get("issued_at").and_then(serde_json::Value::as_u64))
        });
        serde_json::Value::Array(clients)
    }

    /// Revoke a client: drop its registration, pending auth codes and every
    /// access/refresh token it was ever issued. Returns false when the
    /// client id is unknown.
    pub fn revoke_client(&self, client_id: &str) -> bool {
        // Lock poisoning must not panic the server; report failure instead.
        let Ok(mut store) = self.store.lock() else {
            return false;
        };
        if store.clients.remove(client_id).is_none() {
            return false;
        }
        store.codes.retain(|_, c| c.client_id != client_id);
        store.access_tokens.retain(|_, t| t.client_id != client_id);
        store.refresh_records.retain(|_, r| r.client_id != client_id);
        drop(store);
        self.persist();
        true
    }

    fn clear_token_failures(&self) {
        let mut guard = self.token_failures.lock().unwrap_or_else(|e| e.into_inner());
        *guard = (0, 0);
    }

    fn consent_token_ok(&self, given: &str) -> bool {
        match &self.expected_token {
            Some(expected) => crate::auth::constant_time_eq(given.as_bytes(), expected.as_bytes()),
            None => false,
        }
    }

    fn persist(&self) {
        let Some(path) = &self.path else { return };
        self.prune_expired();
        let Ok(store) = self.store.lock() else { return };
        if let Ok(raw) = serde_json::to_string_pretty(&*store) {
            let _ = std::fs::write(path, raw);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
            }
        }
    }

    /// True when `token` is a live OAuth-issued access token.
    /// The OAuth client a live access token was issued to, for audit
    /// attribution. Returns None for unknown or expired tokens.
    pub fn access_token_client(&self, token: &str) -> Option<String> {
        let store = self.store.lock().ok()?;
        store
            .access_tokens
            .get(token)
            .filter(|rec| rec.expires_at > now())
            .map(|rec| rec.client_id.clone())
    }

    pub fn is_valid_access_token(&self, token: &str) -> bool {
        let Ok(store) = self.store.lock() else {
            return false;
        };
        store.access_tokens.get(token).is_some_and(|rec| rec.expires_at > now())
    }

    fn register_client(&self, client_name: Option<String>, redirect_uris: Vec<String>) -> Result<String, &'static str> {
        let client_id = random_id();
        if let Ok(mut store) = self.store.lock() {
            // Cap dynamic registrations: codes and tokens are pruned by expiry
            // but clients never were, so an open DCR endpoint could grow
            // oauth.json without bound. Past the cap, evict the oldest client
            // that holds NO live tokens (a registration flood must not kick
            // clients with active sessions); when every client is in use,
            // refuse the registration instead. Eviction revokes every code
            // and token issued to that client.
            while store.clients.len() >= MAX_REGISTERED_CLIENTS {
                let t = now();
                let Some(oldest) = store
                    .clients
                    .iter()
                    .filter(|(id, _)| {
                        !store
                            .access_tokens
                            .values()
                            .any(|r| r.client_id == **id && r.expires_at > t)
                            && !store
                                .refresh_records
                                .values()
                                .any(|r| r.client_id == **id && r.expires_at > t)
                    })
                    .min_by_key(|(_, c)| c.issued_at)
                    .map(|(id, _)| id.clone())
                else {
                    return Err("client cap reached and all clients have active tokens");
                };
                store.clients.remove(&oldest);
                store.codes.retain(|_, c| c.client_id != oldest);
                store.access_tokens.retain(|_, r| r.client_id != oldest);
                store.refresh_records.retain(|_, r| r.client_id != oldest);
            }
            store.clients.insert(
                client_id.clone(),
                RegisteredClient {
                    client_name,
                    redirect_uris,
                    issued_at: now(),
                },
            );
        }
        self.persist();
        Ok(client_id)
    }

    fn create_code(&self, client_id: &str, redirect_uri: &str, code_challenge: &str) -> Result<String, &'static str> {
        let Ok(mut store) = self.store.lock() else {
            return Err("store unavailable");
        };
        let Some(client) = store.clients.get(client_id) else {
            return Err("unknown client_id");
        };
        if !client.redirect_uris.iter().any(|u| u == redirect_uri) {
            return Err("redirect_uri not registered");
        }
        // Sweep expired codes while we hold the lock.
        let t = now();
        store.codes.retain(|_, c| c.expires_at > t);
        let code = random_id();
        store.codes.insert(
            code.clone(),
            AuthCode {
                client_id: client_id.to_string(),
                redirect_uri: redirect_uri.to_string(),
                code_challenge: code_challenge.to_string(),
                expires_at: t + CODE_TTL_SECS,
            },
        );
        drop(store);
        self.persist();
        Ok(code)
    }

    fn exchange_code(
        &self,
        code: &str,
        code_verifier: &str,
        redirect_uri: &str,
    ) -> Result<serde_json::Value, &'static str> {
        let entry = {
            let Ok(mut store) = self.store.lock() else {
                return Err("store unavailable");
            };
            store.codes.remove(code)
        };
        let Some(auth) = entry else {
            return Err("invalid or expired code");
        };
        if auth.expires_at <= now() || auth.redirect_uri != redirect_uri {
            return Err("invalid or expired code");
        }
        let digest = Sha256::digest(code_verifier.as_bytes());
        if URL_SAFE_NO_PAD.encode(digest) != auth.code_challenge {
            return Err("PKCE verification failed");
        }
        // A client evicted by the DCR cap must not mint new tokens.
        {
            let Ok(store) = self.store.lock() else {
                return Err("store unavailable");
            };
            if !store.clients.contains_key(&auth.client_id) {
                return Err("client registration revoked");
            }
        }
        Ok(self.issue_tokens(&auth.client_id, now() + REFRESH_TOKEN_TTL_SECS))
    }

    fn refresh(&self, refresh_token: &str) -> Result<serde_json::Value, &'static str> {
        let record = {
            let Ok(mut store) = self.store.lock() else {
                return Err("store unavailable");
            };
            store.refresh_records.remove(refresh_token)
        };
        let Some(record) = record else {
            return Err("invalid refresh token");
        };
        if record.expires_at <= now() {
            return Err("refresh token expired");
        }
        // A client evicted by the DCR cap must not mint new tokens.
        {
            let Ok(store) = self.store.lock() else {
                return Err("store unavailable");
            };
            if !store.clients.contains_key(&record.client_id) {
                return Err("client registration revoked");
            }
        }
        // Rotation keeps the absolute expiry of the original grant.
        Ok(self.issue_tokens(&record.client_id, record.expires_at))
    }

    fn issue_tokens(&self, client_id: &str, refresh_expires_at: u64) -> serde_json::Value {
        let access = random_id();
        let refresh = random_id();
        let t = now();
        if let Ok(mut store) = self.store.lock() {
            // Drop previous tokens of this client to keep the file small.
            store.access_tokens.retain(|_, r| r.client_id != client_id);
            store.access_tokens.insert(
                access.clone(),
                TokenRecord {
                    client_id: client_id.to_string(),
                    issued_at: t,
                    expires_at: t + ACCESS_TOKEN_TTL_SECS,
                },
            );
            store.refresh_records.insert(
                refresh.clone(),
                RefreshRecord {
                    client_id: client_id.to_string(),
                    expires_at: refresh_expires_at,
                },
            );
        }
        self.persist();
        serde_json::json!({
            "access_token": access,
            "token_type": "Bearer",
            "expires_in": ACCESS_TOKEN_TTL_SECS,
            "refresh_token": refresh,
            "scope": "offline_access",
        })
    }
}

/// Derive the externally visible issuer URL from request headers.
pub(crate) fn issuer_from(req: &Request<Body>) -> String {
    issuer_from_headers(req.headers())
}

/// Header-only form of [`issuer_from`], for handlers that receive the header
/// map instead of the full request.
pub(crate) fn issuer_from_headers(headers: &axum::http::HeaderMap) -> String {
    let raw_host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("127.0.0.1:39127");
    // The Host header is attacker-controlled on a direct request. Reject
    // anything that is not a plain host[:port] so a crafted header cannot
    // smuggle userinfo, paths or whitespace into the issuer we advertise.
    let host = if raw_host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'))
    {
        raw_host
    } else {
        "127.0.0.1:39127"
    };
    // Honor X-Forwarded-Proto (reverse-tunnel setups need it) but only its
    // two legal values; anything else falls back to the loopback heuristic.
    let forwarded = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|p| *p == "http" || *p == "https");
    let scheme = match forwarded {
        Some(p) => p,
        None => {
            if host.starts_with("127.0.0.1") || host.starts_with("localhost") || host.starts_with("[::1]") {
                "http"
            } else {
                "https"
            }
        }
    };
    format!("{scheme}://{host}")
}

/// Redirect URIs must be https, or http on a loopback host (native/dev clients).
fn redirect_uri_allowed(uri: &str) -> bool {
    if let Some(rest) = uri.strip_prefix("https://") {
        return !rest.is_empty();
    }
    if let Some(rest) = uri.strip_prefix("http://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        return is_loopback_authority(authority);
    }
    false
}

/// True when an authority (host[:port]) names a loopback host. Handles
/// bracketed IPv6 and strips any userinfo.
pub(crate) fn is_loopback_authority(authority: &str) -> bool {
    let authority = authority.rsplit('@').next().unwrap_or("");
    let host = if let Some(rest) = authority.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

/// Percent-encode everything outside the URI unreserved set.
fn url_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Append query parameters to a redirect URI without breaking an existing
/// query string or leaking a fragment.
fn build_redirect(uri: &str, params: &[(&str, &str)]) -> String {
    let base = uri.split('#').next().unwrap_or(uri);
    let separator = if base.contains('?') { '&' } else { '?' };
    let query = params
        .iter()
        .map(|(k, v)| format!("{k}={}", url_encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    format!("{base}{separator}{query}")
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn oauth_error(err: &str, desc: &str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        [(header::CONTENT_TYPE, "application/json")],
        serde_json::json!({"error": err, "error_description": desc}).to_string(),
    )
        .into_response()
}

/// GET /.well-known/oauth-authorization-server
pub(crate) async fn authorization_server_metadata(req: Request<Body>) -> Response {
    let issuer = issuer_from(&req);
    axum::Json(serde_json::json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/oauth/authorize"),
        "token_endpoint": format!("{issuer}/oauth/token"),
        "registration_endpoint": format!("{issuer}/oauth/register"),
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "response_types_supported": ["code"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "scopes_supported": ["offline_access"],
    }))
    .into_response()
}

/// GET /.well-known/oauth-protected-resource
pub(crate) async fn protected_resource_metadata(req: Request<Body>) -> Response {
    let issuer = issuer_from(&req);
    axum::Json(serde_json::json!({
        "resource": format!("{issuer}/mcp"),
        "authorization_servers": [issuer],
        "bearer_methods_supported": ["header"],
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
pub(crate) struct RegisterRequest {
    client_name: Option<String>,
    redirect_uris: Option<Vec<String>>,
    #[serde(flatten)]
    _rest: serde_json::Value,
}

/// POST /oauth/register — RFC 7591 dynamic client registration (public clients).
pub(crate) async fn register(State(oauth): State<std::sync::Arc<OAuthServer>>, body: String) -> Response {
    let parsed: Result<RegisterRequest, _> = serde_json::from_str(&body);
    let Ok(req) = parsed else {
        return oauth_error("invalid_client_metadata", "request body must be JSON");
    };
    let redirect_uris = req.redirect_uris.unwrap_or_default();
    if redirect_uris.is_empty() {
        return oauth_error("invalid_redirect_uri", "redirect_uris is required");
    }
    if let Some(bad) = redirect_uris.iter().find(|u| !redirect_uri_allowed(u)) {
        return oauth_error(
            "invalid_redirect_uri",
            &format!("redirect_uri must be https, or http on a loopback host: {bad}"),
        );
    }
    let Ok(client_id) = oauth.register_client(req.client_name.clone(), redirect_uris.clone()) else {
        return oauth_error("invalid_client_metadata", "registration refused: client cap reached");
    };
    (
        StatusCode::CREATED,
        axum::Json(serde_json::json!({
            "client_id": client_id,
            "client_id_issued_at": now(),
            "client_name": req.client_name,
            "redirect_uris": redirect_uris,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
pub(crate) struct AuthorizeQuery {
    response_type: Option<String>,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    state: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    /// Accepted for forward compatibility; all tokens carry full scope.
    #[allow(dead_code)]
    scope: Option<String>,
    /// RFC 8707 resource indicator; accepted but not enforced (single audience).
    #[allow(dead_code)]
    resource: Option<String>,
}

fn consent_page(q: &AuthorizeQuery, client_name: &str, csrf: &str) -> String {
    let hidden = |name: &str, value: &Option<String>| {
        value
            .as_deref()
            .map(|v| format!(r#"<input type="hidden" name="{name}" value="{}">"#, escape_html(v)))
            .unwrap_or_default()
    };
    format!(
        r#"<!DOCTYPE html><html><head><meta charset="utf-8"><title>Clash Verge MCP - Authorize</title>
<style>body{{font-family:system-ui,sans-serif;max-width:32rem;margin:4rem auto;padding:0 1rem}}
button{{font-size:1rem;padding:.6rem 1.4rem;margin-right:.8rem;border-radius:6px;border:1px solid #888;cursor:pointer}}
.ok{{background:#2563eb;color:#fff;border-color:#2563eb}}</style></head><body>
<h2>Authorize MCP access</h2>
<p><b>{}</b> wants to control this Clash Verge instance through its MCP server (44 tools: proxies, profiles, core control).</p>
<p>Callback: <code>{}</code></p>
<form method="post" action="/oauth/authorize">
{}{}{}{}{}{}{}
<p><label for="token">Local MCP token / 本地 MCP 令牌 (required 必填):</label><br>
<input type="password" id="token" name="token" required autocomplete="off"
 style="width:100%;padding:.5rem;margin:.4rem 0 1rem;box-sizing:border-box"></p>
<button class="ok" type="submit" name="decision" value="approve">Approve</button>
<button type="submit" name="decision" value="deny">Deny</button>
</form>
<p style="color:#666;font-size:.85rem">Approving issues an access token valid for 1 hour (refresh 30 days). Regenerating the MCP token in settings revokes everything.</p>
</body></html>"#,
        escape_html(client_name),
        escape_html(q.redirect_uri.as_deref().unwrap_or("")),
        hidden("client_id", &q.client_id),
        hidden("redirect_uri", &q.redirect_uri),
        hidden("state", &q.state),
        hidden("code_challenge", &q.code_challenge),
        hidden("code_challenge_method", &q.code_challenge_method),
        hidden("scope", &q.scope),
        hidden("csrf", &Some(csrf.to_string())),
    )
}

/// GET /oauth/authorize — show the consent page.
pub(crate) async fn authorize_get(
    State(oauth): State<std::sync::Arc<OAuthServer>>,
    axum::extract::Query(q): axum::extract::Query<AuthorizeQuery>,
) -> Response {
    if q.response_type.as_deref() != Some("code") {
        return oauth_error("unsupported_response_type", "response_type must be code");
    }
    let (Some(client_id), Some(redirect_uri)) = (&q.client_id, &q.redirect_uri) else {
        return oauth_error("invalid_request", "client_id and redirect_uri are required");
    };
    let Some(challenge) = &q.code_challenge else {
        return oauth_error("invalid_request", "code_challenge is required (PKCE)");
    };
    if challenge.is_empty() {
        return oauth_error("invalid_request", "code_challenge is required (PKCE)");
    }
    if q.code_challenge_method.as_deref().unwrap_or("S256") != "S256" {
        return oauth_error("invalid_request", "only S256 code_challenge_method is supported");
    }
    let client_name = {
        let Ok(store) = oauth.store.lock() else {
            return oauth_error("server_error", "store unavailable");
        };
        match store.clients.get(client_id) {
            Some(c) if c.redirect_uris.iter().any(|u| u == redirect_uri) => {
                c.client_name.clone().unwrap_or_else(|| "An MCP client".to_string())
            }
            Some(_) => return oauth_error("invalid_request", "redirect_uri not registered"),
            None => return oauth_error("invalid_request", "unknown client_id"),
        }
    };
    let csrf = oauth.new_csrf();
    // The consent page collects the local token: never allow it to be framed.
    (
        [
            (header::CONTENT_SECURITY_POLICY, "frame-ancestors 'none'"),
            (header::X_FRAME_OPTIONS, "DENY"),
        ],
        Html(consent_page(&q, &client_name, &csrf)),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
pub(crate) struct AuthorizeForm {
    decision: Option<String>,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    state: Option<String>,
    code_challenge: Option<String>,
    /// Accepted for forward compatibility; all tokens carry full scope.
    #[allow(dead_code)]
    scope: Option<String>,
    /// Single-use CSRF token issued with the consent form.
    csrf: Option<String>,
    /// The local static bearer token, re-entered by the operator.
    token: Option<String>,
}

/// POST /oauth/authorize — consent decision, redirects back with a code.
///
/// Defense in depth against drive-by form posts from web pages:
/// - Origin, when present, must be this server's own origin: loopback on
///   direct access, or the tunnel origin (Host + X-Forwarded-Proto) when the
///   consent page is reached through a reverse tunnel;
/// - the consent form carries a single-use CSRF token;
/// - approval requires re-entering the local static bearer token.
pub(crate) async fn authorize_post(
    State(oauth): State<std::sync::Arc<OAuthServer>>,
    headers: axum::http::HeaderMap,
    body: String,
) -> Response {
    if let Some(origin) = headers.get(axum::http::header::ORIGIN).and_then(|v| v.to_str().ok()) {
        if !consent_origin_allowed(origin, &headers) {
            return oauth_error("invalid_request", "cross-origin consent is not allowed");
        }
    }
    let form: AuthorizeForm = match serde_urlencoded::from_bytes(body.as_bytes()) {
        Ok(f) => f,
        Err(_) => return oauth_error("invalid_request", "invalid form body"),
    };
    let Some(csrf) = form.csrf.as_deref() else {
        return oauth_error("invalid_request", "missing csrf token");
    };
    if !oauth.take_csrf(csrf) {
        return oauth_error("invalid_request", "invalid or expired csrf token");
    }
    let (Some(client_id), Some(redirect_uri)) = (&form.client_id, &form.redirect_uri) else {
        return oauth_error("invalid_request", "missing client_id or redirect_uri");
    };
    // Never redirect to a URI the client did not register (deny path included).
    {
        let Ok(store) = oauth.store.lock() else {
            return oauth_error("server_error", "store unavailable");
        };
        match store.clients.get(client_id) {
            Some(c) if c.redirect_uris.iter().any(|u| u == redirect_uri) => {}
            Some(_) => return oauth_error("invalid_request", "redirect_uri not registered"),
            None => return oauth_error("invalid_request", "unknown client_id"),
        }
    }
    if form.decision.as_deref() != Some("approve") {
        return redirect_with(redirect_uri, &[("error", "access_denied")], form.state.as_deref());
    }
    match form.token.as_deref() {
        _ if oauth.token_locked() => {
            return oauth_error(
                "access_denied",
                "too many incorrect token attempts; the consent form is locked temporarily",
            );
        }
        Some(token) if oauth.consent_token_ok(token) => oauth.clear_token_failures(),
        _ => {
            oauth.record_token_failure();
            return oauth_error("access_denied", "incorrect local MCP token");
        }
    }
    let Some(challenge) = &form.code_challenge else {
        return oauth_error("invalid_request", "missing code_challenge");
    };
    match oauth.create_code(client_id, redirect_uri, challenge) {
        Ok(code) => redirect_with(redirect_uri, &[("code", &code)], form.state.as_deref()),
        Err(e) => oauth_error("invalid_request", e),
    }
}

/// True when an Origin header points at this loopback server (any port/scheme on
/// localhost, 127.0.0.1 or [::1]).
fn is_loopback_origin(origin: &str) -> bool {
    let rest = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"));
    let Some(rest) = rest else { return false };
    let authority = rest.split('/').next().unwrap_or("");
    is_loopback_authority(authority)
}

/// The consent POST must come from the page this server itself served. The
/// Origin is accepted when it is loopback (direct access) or when it equals
/// the issuer these headers imply — so a browser sitting on a tunnel domain
/// (Host + X-Forwarded-Proto) can approve, while a cross-site form post from
/// any other origin is still refused.
fn consent_origin_allowed(origin: &str, headers: &axum::http::HeaderMap) -> bool {
    if is_loopback_origin(origin) {
        return true;
    }
    origin == issuer_from_headers(headers)
}

fn redirect_with(uri: &str, params: &[(&str, &str)], state: Option<&str>) -> Response {
    let mut all: Vec<(&str, &str)> = params.to_vec();
    if let Some(state) = state {
        all.push(("state", state));
    }
    axum::response::Redirect::to(&build_redirect(uri, &all)).into_response()
}

#[derive(Debug, Deserialize)]
pub(crate) struct TokenForm {
    grant_type: Option<String>,
    code: Option<String>,
    redirect_uri: Option<String>,
    code_verifier: Option<String>,
    refresh_token: Option<String>,
}

/// POST /oauth/token — authorization_code and refresh_token grants.
pub(crate) async fn token(State(oauth): State<std::sync::Arc<OAuthServer>>, body: String) -> Response {
    let form: TokenForm = match serde_urlencoded::from_bytes(body.as_bytes()) {
        Ok(f) => f,
        Err(_) => return oauth_error("invalid_request", "invalid form body"),
    };
    match form.grant_type.as_deref() {
        Some("authorization_code") => {
            let (Some(code), Some(verifier), Some(redirect_uri)) =
                (&form.code, &form.code_verifier, &form.redirect_uri)
            else {
                return oauth_error("invalid_request", "code, code_verifier and redirect_uri are required");
            };
            match oauth.exchange_code(code, verifier, redirect_uri) {
                Ok(tokens) => axum::Json(tokens).into_response(),
                Err(e) => oauth_error("invalid_grant", e),
            }
        }
        Some("refresh_token") => {
            let Some(refresh_token) = &form.refresh_token else {
                return oauth_error("invalid_request", "refresh_token is required");
            };
            match oauth.refresh(refresh_token) {
                Ok(tokens) => axum::Json(tokens).into_response(),
                Err(e) => oauth_error("invalid_grant", e),
            }
        }
        _ => oauth_error(
            "unsupported_grant_type",
            "grant_type must be authorization_code or refresh_token",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_s256_roundtrip() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        let digest = Sha256::digest(verifier.as_bytes());
        assert_eq!(URL_SAFE_NO_PAD.encode(digest), expected);
    }

    #[test]
    fn dcr_eviction_revokes_codes_and_tokens() {
        let oauth = OAuthServer::load(None).expect("load");
        let first = oauth
            .register_client(None, vec!["https://example.com/cb".into()])
            .expect("register first");
        let code = oauth
            .create_code(&first, "https://example.com/cb", "challenge")
            .expect("code");
        // An expired refresh record keeps the client idle under the eviction
        // policy, but the record must still be removed on eviction. Backdate
        // the registration so it is unambiguously the oldest client (issued_at
        // has second granularity and the flood below lands in the same second).
        {
            let mut store = oauth.store.lock().expect("lock");
            store.refresh_records.insert(
                "stale-refresh".to_string(),
                RefreshRecord {
                    client_id: first.clone(),
                    expires_at: now() - 1,
                },
            );
            store.clients.get_mut(&first).expect("first client").issued_at = now() - 100;
        }
        // Flood registrations past the cap: the first client is the oldest
        // idle one and gets evicted.
        for _ in 0..MAX_REGISTERED_CLIENTS {
            oauth
                .register_client(None, vec!["https://example.com/cb".into()])
                .expect("register flood");
        }
        {
            let store = oauth.store.lock().expect("lock");
            let evicted = !store.clients.contains_key(&first);
            drop(store);
            assert!(evicted, "first client not evicted");
        }
        // Its outstanding code and refresh record are revoked with it.
        let err = oauth
            .exchange_code(&code, "whatever", "https://example.com/cb")
            .expect_err("evicted client's code must fail");
        assert_eq!(err, "invalid or expired code");
        let err = oauth
            .refresh("stale-refresh")
            .expect_err("evicted client's refresh must fail");
        assert_eq!(err, "invalid refresh token");
    }

    #[test]
    fn dcr_eviction_spares_active_clients_and_refuses_when_all_active() {
        let oauth = OAuthServer::load(None).expect("load");
        let first = oauth
            .register_client(None, vec!["https://example.com/cb".into()])
            .expect("register first");
        // A live refresh token makes the client active.
        let tokens = oauth.issue_tokens(&first, now() + REFRESH_TOKEN_TTL_SECS);
        let refresh = tokens["refresh_token"].as_str().expect("refresh").to_string();
        // Fill the remaining capacity with idle clients.
        for _ in 0..MAX_REGISTERED_CLIENTS - 1 {
            oauth
                .register_client(None, vec!["https://example.com/cb".into()])
                .expect("register idle");
        }
        // One more: evicts an idle client, not the active first one.
        oauth
            .register_client(None, vec!["https://example.com/cb".into()])
            .expect("register overflow");
        {
            let store = oauth.store.lock().expect("lock");
            let present = store.clients.contains_key(&first);
            drop(store);
            assert!(present, "active client evicted");
        }
        oauth.refresh(&refresh).expect("active client refresh survives");
        // When every client holds active tokens, registration is refused.
        let clients: Vec<String> = {
            let store = oauth.store.lock().expect("lock");
            store.clients.keys().cloned().collect()
        };
        for c in &clients {
            oauth.issue_tokens(c, now() + REFRESH_TOKEN_TTL_SECS);
        }
        let err = oauth
            .register_client(None, vec!["https://example.com/cb".into()])
            .expect_err("registration must be refused when all clients are active");
        assert_eq!(err, "client cap reached and all clients have active tokens");
    }

    #[test]
    fn full_code_flow() {
        let oauth = OAuthServer::load(None).expect("load");
        let client_id = oauth
            .register_client(
                Some("test".into()),
                vec!["https://chatgpt.com/connector_platform_oauth_redirect".into()],
            )
            .expect("register");
        let code = oauth
            .create_code(
                &client_id,
                "https://chatgpt.com/connector_platform_oauth_redirect",
                "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            )
            .expect("code");
        let tokens = oauth
            .exchange_code(
                &code,
                "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
                "https://chatgpt.com/connector_platform_oauth_redirect",
            )
            .expect("exchange");
        let access = tokens["access_token"].as_str().expect("access").to_string();
        assert!(oauth.is_valid_access_token(&access));
        // Codes are single-use.
        assert!(oauth
            .exchange_code(
                &code,
                "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
                "https://chatgpt.com/connector_platform_oauth_redirect"
            )
            .is_err());
        // Refresh rotates.
        let refresh = tokens["refresh_token"].as_str().expect("refresh").to_string();
        let tokens2 = oauth.refresh(&refresh).expect("refresh exchange");
        assert!(tokens2["access_token"].as_str().is_some());
        assert!(oauth.refresh(&refresh).is_err());
    }

    #[test]
    fn redirect_uri_rules() {
        assert!(redirect_uri_allowed("https://chatgpt.com/cb"));
        assert!(redirect_uri_allowed("http://localhost:8765/callback"));
        assert!(redirect_uri_allowed("http://127.0.0.1/cb"));
        assert!(redirect_uri_allowed("http://[::1]:9000/cb"));
        assert!(!redirect_uri_allowed("http://evil.example.com/cb"));
        assert!(!redirect_uri_allowed("javascript:alert(1)"));
        assert!(!redirect_uri_allowed("ftp://localhost/x"));
        assert!(!redirect_uri_allowed("http://localhost@evil.example.com/cb"));
    }

    #[test]
    fn build_redirect_encodes_and_separates() {
        assert_eq!(
            build_redirect("https://app.example/cb", &[("code", "abc"), ("state", "x y&z")]),
            "https://app.example/cb?code=abc&state=x%20y%26z"
        );
        assert_eq!(
            build_redirect("http://localhost:1/cb?foo=bar#frag", &[("code", "abc")]),
            "http://localhost:1/cb?foo=bar&code=abc"
        );
    }

    #[test]
    fn loopback_origin_rules() {
        assert!(is_loopback_origin("http://127.0.0.1:39127"));
        assert!(is_loopback_origin("http://localhost:39127"));
        assert!(is_loopback_origin("https://[::1]:8443"));
        assert!(!is_loopback_origin("https://evil.example.com"));
        assert!(!is_loopback_origin("null"));
    }

    #[test]
    fn consent_origin_accepts_tunnel_origin() {
        // Behind a reverse tunnel the browser sits on the tunnel domain:
        // Host carries that domain and X-Forwarded-Proto marks it https.
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(header::HOST, "abc-def.trycloudflare.com".parse().expect("host"));
        headers.insert("x-forwarded-proto", "https".parse().expect("xfp"));
        assert!(consent_origin_allowed("https://abc-def.trycloudflare.com", &headers));
        // Any other origin is still a cross-site post, even a lookalike.
        assert!(!consent_origin_allowed("https://evil.example.com", &headers));
        assert!(!consent_origin_allowed(
            "https://abc-def.trycloudflare.com.evil.com",
            &headers
        ));
        assert!(!consent_origin_allowed("http://abc-def.trycloudflare.com", &headers));
        // Loopback stays allowed without tunnel headers.
        let plain = axum::http::HeaderMap::new();
        assert!(consent_origin_allowed("http://127.0.0.1:39127", &plain));
        assert!(!consent_origin_allowed("https://evil.example.com", &plain));
    }

    #[test]
    fn deleting_store_file_revokes_everything() {
        // Mirrors the production revocation path: regenerate_mcp_token and a
        // changed static token both delete oauth.json, after which a freshly
        // loaded server must accept nothing from before.
        let dir = std::env::temp_dir().join(format!("mcp-oauth-revoke-{}", random_id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("oauth.json");
        let (access, refresh) = {
            let oauth = OAuthServer::load(Some(&path)).expect("load");
            let client_id = oauth
                .register_client(None, vec!["https://example.com/cb".into()])
                .expect("register");
            let code = oauth
                .create_code(
                    &client_id,
                    "https://example.com/cb",
                    "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                )
                .expect("code");
            let tokens = oauth
                .exchange_code(
                    &code,
                    "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
                    "https://example.com/cb",
                )
                .expect("exchange");
            let access = tokens["access_token"].as_str().expect("access").to_string();
            let refresh = tokens["refresh_token"].as_str().expect("refresh").to_string();
            assert!(oauth.is_valid_access_token(&access));
            (access, refresh)
        };
        assert!(path.exists(), "store should have been persisted");
        std::fs::remove_file(&path).expect("delete store");
        let oauth = OAuthServer::load(Some(&path)).expect("reload");
        assert!(!oauth.is_valid_access_token(&access), "access token must be revoked");
        assert!(oauth.refresh(&refresh).is_err(), "refresh token must be revoked");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn token_change_revokes_persisted_oauth_tokens() {
        let dir = std::env::temp_dir().join(format!("mcp-oauth-fp-{}", random_id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("oauth.json");
        let access = {
            let mut oauth = OAuthServer::load(Some(&path)).expect("load");
            oauth.set_expected_token(std::sync::Arc::from("token-a"));
            let client_id = oauth
                .register_client(None, vec!["https://example.com/cb".into()])
                .expect("register");
            let code = oauth
                .create_code(
                    &client_id,
                    "https://example.com/cb",
                    "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                )
                .expect("code");
            let tokens = oauth
                .exchange_code(
                    &code,
                    "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
                    "https://example.com/cb",
                )
                .expect("exchange");
            tokens["access_token"].as_str().expect("access").to_string()
        };
        // Same static token across a restart: token stays valid.
        let mut oauth = OAuthServer::load(Some(&path)).expect("reload");
        oauth.set_expected_token(std::sync::Arc::from("token-a"));
        assert!(oauth.is_valid_access_token(&access));
        // Changed static token: everything issued under the old one is revoked.
        let mut oauth = OAuthServer::load(Some(&path)).expect("reload 2");
        oauth.set_expected_token(std::sync::Arc::from("token-b"));
        assert!(!oauth.is_valid_access_token(&access));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn legacy_store_file_without_refresh_records_loads() {
        let dir = std::env::temp_dir().join(format!("mcp-oauth-legacy-{}", random_id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("oauth.json");
        // Old builds wrote refresh_tokens as token -> client_id; it must be
        // ignored (revoking old refresh tokens) without breaking the load.
        std::fs::write(
            &path,
            r#"{"clients":{},"codes":{},"access_tokens":{},"refresh_tokens":{"old":"cid"}}"#,
        )
        .expect("write");
        let oauth = OAuthServer::load(Some(&path)).expect("legacy load");
        assert!(oauth.refresh("old").is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn wrong_verifier_rejected() {
        let oauth = OAuthServer::load(None).expect("load");
        let client_id = oauth
            .register_client(None, vec!["https://example.com/cb".into()])
            .expect("register");
        let code = oauth
            .create_code(
                &client_id,
                "https://example.com/cb",
                "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            )
            .expect("code");
        assert!(oauth.exchange_code(&code, "wrong", "https://example.com/cb").is_err());
    }
}
