//! Constant-time bearer-token authentication middleware.
//!
//! Accepts either the static token from `mcp.json` or a live OAuth-issued
//! access token. 401 responses carry `WWW-Authenticate` pointing at the
//! protected-resource metadata so OAuth-capable clients (ChatGPT) can start
//! their sign-in flow.

use std::sync::Arc;

use axum::{
    body::Body,
    extract::State,
    http::{header, Request, StatusCode},
    middleware::Next,
    response::{IntoResponse as _, Response},
};

use crate::oauth::{is_loopback_authority, issuer_from, OAuthServer};

/// Auth inputs shared by the middleware.
#[derive(Clone)]
pub(crate) struct AuthState {
    /// Static bearer token from `mcp.json`.
    pub token: Arc<str>,
    /// OAuth-issued access tokens.
    pub oauth: Arc<OAuthServer>,
}

/// State for the Host whitelist guard.
#[derive(Clone)]
pub(crate) struct HostGuardState {
    /// Reverse-tunnel domains (lowercased) beyond loopback, from `mcp.json`.
    pub allowed_hosts: Arc<[String]>,
}

/// The host part of an authority (`host[:port]`, userinfo and brackets
/// stripped), lowercased by the caller.
fn host_part(authority: &str) -> &str {
    let authority = authority.rsplit('@').next().unwrap_or("");
    if let Some(rest) = authority.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    }
}

/// True when `authority` (host[:port]) is loopback or matches an
/// `allowed_hosts` entry by host name (any port).
pub(crate) fn host_allowed(authority: &str, allowed_hosts: &[String]) -> bool {
    if is_loopback_authority(authority) {
        return true;
    }
    let lower = authority.to_ascii_lowercase();
    let host = host_part(&lower).to_string();
    allowed_hosts
        .iter()
        .any(|entry| host_part(&entry.to_ascii_lowercase()) == host)
}

/// Normalize one user-supplied `allowed_hosts` entry to the bare host form
/// the Host-header guard compares against: scheme, userinfo, port, path and
/// query stripped, lowercased; IPv6 literals bracketed so `host_part` still
/// parses them. Entries that yield no usable host are rejected, naming the
/// original text.
pub fn normalize_allowed_host(entry: &str) -> Result<String, String> {
    let invalid = || format!("invalid allowed_hosts entry: {entry}");
    let trimmed = entry.trim();
    // Strip the scheme ("https://host/path" -> "host/path").
    let without_scheme = trimmed.split_once("://").map_or(trimmed, |(_, rest)| rest);
    // Strip path/query/fragment ("host/path" -> "host").
    let authority = without_scheme.split(['/', '?', '#']).next().unwrap_or("").trim();
    // Strip userinfo ("user@host" -> "host").
    let authority = authority.rsplit('@').next().unwrap_or("").trim();
    // Strip the port; bracketed IPv6 keeps its inner literal.
    let host = if let Some(rest) = authority.strip_prefix('[') {
        rest.split(']').next().unwrap_or("").trim().to_string()
    } else if authority.matches(':').count() > 1 {
        authority.to_string()
    } else {
        authority.split(':').next().unwrap_or("").trim().to_string()
    };
    let host = host.to_ascii_lowercase();
    if host.is_empty()
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
    {
        return Err(invalid());
    }
    // Bracket IPv6 literals: `host_part` splits bare v6 on ':' and would
    // otherwise never match the Host header.
    if host.contains(':') {
        Ok(format!("[{host}]"))
    } else {
        Ok(host)
    }
}

/// DNS-rebinding defense: every request must name a Host this server
/// actually serves — a loopback authority, or a configured `allowed_hosts`
/// entry (reverse-tunnel domains). A rebound browser page sends its own
/// domain as Host and gets a 403 before any route runs. Requests without a
/// Host header (HTTP/1.0-style API clients) pass through to bearer auth.
pub(crate) async fn host_guard(State(state): State<HostGuardState>, req: Request<Body>, next: Next) -> Response {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !host.is_empty() && !host_allowed(host, &state.allowed_hosts) {
        return (
            StatusCode::FORBIDDEN,
            "host not allowed (DNS rebinding protection): if you reach this server through a reverse tunnel, add its domain to allowed_hosts in mcp.json",
        )
            .into_response();
    }
    next.run(req).await
}

/// Authenticated caller identity, inserted into request extensions by the
/// bearer middleware and read by the MCP layer for audit attribution.
#[derive(Debug, Clone)]
pub(crate) struct CallerIdentity(pub(crate) String);

/// MCP spec hardening against DNS rebinding: when a browser-grade request
/// carries an Origin header, that origin must be this server itself — a
/// loopback origin, or the same authority the request's Host header names
/// (which is what a reverse-tunnel deployment looks like). Requests without
/// an Origin header (every normal MCP client) still need the bearer token.
fn rebinding_rejection(req: &Request<Body>) -> Option<Response> {
    let origin = req.headers().get(header::ORIGIN).and_then(|v| v.to_str().ok())?;
    let rest = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))?;
    let authority = rest.split('/').next().unwrap_or("");
    if is_loopback_authority(authority) {
        return None;
    }
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !host.is_empty() && authority.eq_ignore_ascii_case(host) {
        return None;
    }
    Some(
        (
            StatusCode::FORBIDDEN,
            "cross-origin request rejected (DNS rebinding protection)",
        )
            .into_response(),
    )
}

/// Reject requests whose `Authorization: Bearer <token>` matches neither the
/// static token nor a live OAuth access token. On success, tag the request
/// with a [`CallerIdentity`] (`static-token` or `oauth:<client_id>`) so the
/// audit log can attribute every tool call to its caller.
pub(crate) async fn require_bearer(State(state): State<AuthState>, mut req: Request<Body>, next: Next) -> Response {
    if let Some(rejection) = rebinding_rejection(&req) {
        return rejection;
    }
    let token = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::to_owned);
    let ok = token.as_deref().is_some_and(|given| {
        constant_time_eq(given.as_bytes(), state.token.as_bytes()) || state.oauth.is_valid_access_token(given)
    });

    if ok {
        let identity = match token.as_deref() {
            Some(given) if constant_time_eq(given.as_bytes(), state.token.as_bytes()) => {
                CallerIdentity("static-token".to_string())
            }
            Some(given) => CallerIdentity(match state.oauth.access_token_client(given) {
                Some(client_id) => format!("oauth:{client_id}"),
                None => "unknown".to_string(),
            }),
            None => CallerIdentity("unknown".to_string()),
        };
        req.extensions_mut().insert(identity);
        next.run(req).await
    } else {
        let issuer = issuer_from(&req);
        (
            StatusCode::UNAUTHORIZED,
            [(
                header::WWW_AUTHENTICATE,
                format!(r#"Bearer resource_metadata="{issuer}/.well-known/oauth-protected-resource""#),
            )],
            "missing or invalid bearer token",
        )
            .into_response()
    }
}

pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::{constant_time_eq, host_allowed, normalize_allowed_host, rebinding_rejection};
    use axum::http::Request;

    #[test]
    fn host_whitelist_accepts_loopback_and_listed_domains() {
        let allowed = vec!["tunnel.example.com".to_string(), "ABC.trycloudflare.com".to_string()];
        // Loopback always passes, any port, bracketed IPv6 included.
        assert!(host_allowed("127.0.0.1:39127", &allowed));
        assert!(host_allowed("localhost", &allowed));
        assert!(host_allowed("[::1]:39127", &allowed));
        // Listed domains pass by host name, case-insensitively, any port.
        assert!(host_allowed("tunnel.example.com", &allowed));
        assert!(host_allowed("tunnel.example.com:8443", &allowed));
        assert!(host_allowed("abc.trycloudflare.com", &allowed));
        // Anything else is a rebind attempt: rejected.
        assert!(!host_allowed("evil.example.com", &allowed));
        assert!(!host_allowed("tunnel.example.com.evil.com", &allowed));
        assert!(!host_allowed("192.168.1.1", &allowed));
        assert!(!host_allowed("127.0.0.1.evil.com", &allowed));
    }

    fn req_with(origin: Option<&str>, host: Option<&str>) -> Request<axum::body::Body> {
        let mut builder = Request::builder().method("POST").uri("/mcp");
        if let Some(origin) = origin {
            builder = builder.header("origin", origin);
        }
        if let Some(host) = host {
            builder = builder.header("host", host);
        }
        builder.body(axum::body::Body::empty()).expect("request")
    }

    #[test]
    fn rebinding_rules() {
        // No Origin header: not a browser post, bearer auth decides.
        assert!(rebinding_rejection(&req_with(None, Some("127.0.0.1:39127"))).is_none());
        // Loopback origins are always fine.
        assert!(rebinding_rejection(&req_with(Some("http://127.0.0.1:39127"), Some("127.0.0.1:39127"))).is_none());
        // Tunnel: origin authority matching the Host header is same-origin.
        assert!(rebinding_rejection(&req_with(
            Some("https://abc.trycloudflare.com"),
            Some("abc.trycloudflare.com")
        ))
        .is_none());
        // A foreign origin is a cross-site post: rejected.
        assert!(rebinding_rejection(&req_with(Some("https://evil.example.com"), Some("127.0.0.1:39127"))).is_some());
        assert!(rebinding_rejection(&req_with(
            Some("https://abc.trycloudflare.com.evil.com"),
            Some("abc.trycloudflare.com")
        ))
        .is_some());
        // Non-http(s) origins carry no authority; they fall through to the
        // bearer check, which rejects them without a token all the same.
        assert!(rebinding_rejection(&req_with(Some("null"), Some("127.0.0.1:39127"))).is_none());
    }

    #[test]
    fn constant_time_compare() {
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"Secret"));
        assert!(!constant_time_eq(b"secret", b"secre"));
        assert!(!constant_time_eq(b"", b"x"));
    }

    #[test]
    fn normalizes_allowed_host_entries() {
        // Full pasted URLs from tunnel providers collapse to the bare host.
        assert_eq!(
            normalize_allowed_host("https://Tunnel.Example.com/").unwrap(),
            "tunnel.example.com"
        );
        assert_eq!(
            normalize_allowed_host("https://abc.trycloudflare.com/some/path?q=1").unwrap(),
            "abc.trycloudflare.com"
        );
        // Ports, userinfo and whitespace go away.
        assert_eq!(normalize_allowed_host(" host.com:8443 ").unwrap(), "host.com");
        assert_eq!(normalize_allowed_host("user@host.com").unwrap(), "host.com");
        // IPv6 literals end up bracketed so `host_part` parses them back.
        assert_eq!(normalize_allowed_host("[2001:db8::1]:8080").unwrap(), "[2001:db8::1]");
        assert_eq!(normalize_allowed_host("2001:db8::1").unwrap(), "[2001:db8::1]");
        // Normalized entries match the Host header through `host_allowed`.
        let entries = vec![normalize_allowed_host("https://Tunnel.Example.com/").unwrap()];
        assert!(host_allowed("tunnel.example.com", &entries));
        assert!(host_allowed("tunnel.example.com:443", &entries));
        // Garbage is rejected, naming the original entry.
        assert!(normalize_allowed_host("https://").is_err());
        assert!(normalize_allowed_host("   ").is_err());
        assert!(normalize_allowed_host("evil host.com").is_err());
    }
}
