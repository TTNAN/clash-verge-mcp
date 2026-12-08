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

use crate::oauth::{issuer_from, OAuthServer};

/// Auth inputs shared by the middleware.
#[derive(Clone)]
pub struct AuthState {
    /// Static bearer token from `mcp.json`.
    pub token: Arc<str>,
    /// OAuth-issued access tokens.
    pub oauth: Arc<OAuthServer>,
}

/// Reject requests whose `Authorization: Bearer <token>` matches neither the
/// static token nor a live OAuth access token.
pub async fn require_bearer(State(state): State<AuthState>, req: Request<Body>, next: Next) -> Response {
    let ok = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|given| {
            constant_time_eq(given.as_bytes(), state.token.as_bytes()) || state.oauth.is_valid_access_token(given)
        });

    if ok {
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
    use super::constant_time_eq;

    #[test]
    fn constant_time_compare() {
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"Secret"));
        assert!(!constant_time_eq(b"secret", b"secre"));
        assert!(!constant_time_eq(b"", b"x"));
    }
}
