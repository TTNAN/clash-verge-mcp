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

/// Access tokens live this long; refresh tokens do not expire but rotate.
const ACCESS_TOKEN_TTL_SECS: u64 = 30 * 24 * 3600;
/// Authorization codes are single-use and expire quickly.
const CODE_TTL_SECS: u64 = 600;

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

#[derive(Debug, Default, Serialize, Deserialize)]
struct OAuthStore {
    #[serde(default)]
    clients: HashMap<String, RegisteredClient>,
    #[serde(default)]
    codes: HashMap<String, AuthCode>,
    #[serde(default)]
    access_tokens: HashMap<String, TokenRecord>,
    #[serde(default)]
    refresh_tokens: HashMap<String, String>, // refresh_token -> client_id
}

/// Shared OAuth state; persisted as JSON after every mutation.
pub struct OAuthServer {
    store: Mutex<OAuthStore>,
    path: Option<PathBuf>,
}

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
        Ok(Self {
            store: Mutex::new(store),
            path: path.map(Path::to_path_buf),
        })
    }

    fn persist(&self) {
        let Some(path) = &self.path else { return };
        let Ok(store) = self.store.lock() else { return };
        if let Ok(raw) = serde_json::to_string_pretty(&*store) {
            let _ = std::fs::write(path, raw);
        }
    }

    /// True when `token` is a live OAuth-issued access token.
    pub fn is_valid_access_token(&self, token: &str) -> bool {
        let Ok(store) = self.store.lock() else {
            return false;
        };
        store.access_tokens.get(token).is_some_and(|rec| rec.expires_at > now())
    }

    fn register_client(&self, client_name: Option<String>, redirect_uris: Vec<String>) -> String {
        let client_id = random_id();
        if let Ok(mut store) = self.store.lock() {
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
        client_id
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
        Ok(self.issue_tokens(&auth.client_id))
    }

    fn refresh(&self, refresh_token: &str) -> Result<serde_json::Value, &'static str> {
        let client_id = {
            let Ok(mut store) = self.store.lock() else {
                return Err("store unavailable");
            };
            store.refresh_tokens.remove(refresh_token)
        };
        let Some(client_id) = client_id else {
            return Err("invalid refresh token");
        };
        Ok(self.issue_tokens(&client_id))
    }

    fn issue_tokens(&self, client_id: &str) -> serde_json::Value {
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
            store.refresh_tokens.insert(refresh.clone(), client_id.to_string());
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
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("127.0.0.1:39127");
    let forwarded = req.headers().get("x-forwarded-proto").and_then(|v| v.to_str().ok());
    let scheme = match forwarded {
        Some(p) => p.to_string(),
        None => {
            if host.starts_with("127.0.0.1") || host.starts_with("localhost") || host.starts_with("[::1]") {
                "http".to_string()
            } else {
                "https".to_string()
            }
        }
    };
    format!("{scheme}://{host}")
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
pub async fn authorization_server_metadata(req: Request<Body>) -> Response {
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
pub async fn protected_resource_metadata(req: Request<Body>) -> Response {
    let issuer = issuer_from(&req);
    axum::Json(serde_json::json!({
        "resource": format!("{issuer}/mcp"),
        "authorization_servers": [issuer],
        "bearer_methods_supported": ["header"],
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
pub struct RegisterRequest {
    client_name: Option<String>,
    redirect_uris: Option<Vec<String>>,
    #[serde(flatten)]
    _rest: serde_json::Value,
}

/// POST /oauth/register — RFC 7591 dynamic client registration (public clients).
pub async fn register(State(oauth): State<std::sync::Arc<OAuthServer>>, body: String) -> Response {
    let parsed: Result<RegisterRequest, _> = serde_json::from_str(&body);
    let Ok(req) = parsed else {
        return oauth_error("invalid_client_metadata", "request body must be JSON");
    };
    let redirect_uris = req.redirect_uris.unwrap_or_default();
    if redirect_uris.is_empty() {
        return oauth_error("invalid_redirect_uri", "redirect_uris is required");
    }
    let client_id = oauth.register_client(req.client_name.clone(), redirect_uris.clone());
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
pub struct AuthorizeQuery {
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

fn consent_page(q: &AuthorizeQuery, client_name: &str) -> String {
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
<p><b>{}</b> wants to control this Clash Verge instance through its MCP server (34 tools: proxies, profiles, core control).</p>
<p>Callback: <code>{}</code></p>
<form method="post" action="/oauth/authorize">
{}{}{}{}{}{}
<button class="ok" type="submit" name="decision" value="approve">Approve</button>
<button type="submit" name="decision" value="deny">Deny</button>
</form>
<p style="color:#666;font-size:.85rem">Approving issues a long-lived token. Regenerate or revoke by restarting with a new MCP token.</p>
</body></html>"#,
        escape_html(client_name),
        escape_html(q.redirect_uri.as_deref().unwrap_or("")),
        hidden("client_id", &q.client_id),
        hidden("redirect_uri", &q.redirect_uri),
        hidden("state", &q.state),
        hidden("code_challenge", &q.code_challenge),
        hidden("code_challenge_method", &q.code_challenge_method),
        hidden("scope", &q.scope),
    )
}

/// GET /oauth/authorize — show the consent page.
pub async fn authorize_get(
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
    Html(consent_page(&q, &client_name)).into_response()
}

#[derive(Debug, Deserialize)]
pub struct AuthorizeForm {
    decision: Option<String>,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    state: Option<String>,
    code_challenge: Option<String>,
    /// Accepted for forward compatibility; all tokens carry full scope.
    #[allow(dead_code)]
    scope: Option<String>,
}

/// POST /oauth/authorize — consent decision, redirects back with a code.
pub async fn authorize_post(State(oauth): State<std::sync::Arc<OAuthServer>>, body: String) -> Response {
    let form: AuthorizeForm = match serde_urlencoded::from_bytes(body.as_bytes()) {
        Ok(f) => f,
        Err(_) => return oauth_error("invalid_request", "invalid form body"),
    };
    let (Some(client_id), Some(redirect_uri)) = (&form.client_id, &form.redirect_uri) else {
        return oauth_error("invalid_request", "missing client_id or redirect_uri");
    };
    if form.decision.as_deref() != Some("approve") {
        let mut url = format!("{redirect_uri}?error=access_denied");
        if let Some(state) = &form.state {
            url.push_str(&format!("&state={state}"));
        }
        return axum::response::Redirect::to(&url).into_response();
    }
    let Some(challenge) = &form.code_challenge else {
        return oauth_error("invalid_request", "missing code_challenge");
    };
    match oauth.create_code(client_id, redirect_uri, challenge) {
        Ok(code) => {
            let mut url = format!("{redirect_uri}?code={code}");
            if let Some(state) = &form.state {
                url.push_str(&format!("&state={state}"));
            }
            axum::response::Redirect::to(&url).into_response()
        }
        Err(e) => oauth_error("invalid_request", e),
    }
}

#[derive(Debug, Deserialize)]
pub struct TokenForm {
    grant_type: Option<String>,
    code: Option<String>,
    redirect_uri: Option<String>,
    code_verifier: Option<String>,
    refresh_token: Option<String>,
}

/// POST /oauth/token — authorization_code and refresh_token grants.
pub async fn token(State(oauth): State<std::sync::Arc<OAuthServer>>, body: String) -> Response {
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
    fn full_code_flow() {
        let oauth = OAuthServer::load(None).expect("load");
        let client_id = oauth.register_client(
            Some("test".into()),
            vec!["https://chatgpt.com/connector_platform_oauth_redirect".into()],
        );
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
    fn wrong_verifier_rejected() {
        let oauth = OAuthServer::load(None).expect("load");
        let client_id = oauth.register_client(None, vec!["https://example.com/cb".into()]);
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
