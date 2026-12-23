use axum::{
    async_trait,
    extract::FromRequestParts,
    http::{header::AUTHORIZATION, request::Parts, StatusCode},
    response::{IntoResponse, Redirect, Response},
};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::AppState;

pub const AUTH_COOKIE: &str = "swuw_token";
const TOKEN_TTL_DAYS: i64 = 7;

#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    /// Subject: the user id.
    pub sub: Uuid,
    /// Issued at (unix seconds).
    pub iat: i64,
    /// Expiry (unix seconds). Validated on every decode.
    pub exp: i64,
}

#[derive(Clone)]
pub struct JwtConfig {
    enc: EncodingKey,
    dec: DecodingKey,
    secure_cookie: bool,
}

impl JwtConfig {
    pub fn new(secret: &str, secure_cookie: bool) -> Self {
        Self {
            enc: EncodingKey::from_secret(secret.as_bytes()),
            dec: DecodingKey::from_secret(secret.as_bytes()),
            secure_cookie,
        }
    }

    pub fn issue(&self, user_id: Uuid) -> String {
        let now = chrono::Utc::now().timestamp();
        let claims = Claims {
            sub: user_id,
            iat: now,
            exp: now + TOKEN_TTL_DAYS * 24 * 3600,
        };
        encode(&Header::default(), &claims, &self.enc).expect("jwt encoding failed")
    }

    pub fn verify(&self, token: &str) -> Option<Claims> {
        // Default validation: HS256 only, `exp` required and checked.
        decode::<Claims>(token, &self.dec, &Validation::default())
            .ok()
            .map(|d| d.claims)
    }

    /// Cookie carrying a freshly issued token for `user_id`.
    pub fn login_cookie(&self, user_id: Uuid) -> Cookie<'static> {
        Cookie::build((AUTH_COOKIE, self.issue(user_id)))
            .http_only(true)
            .secure(self.secure_cookie)
            .same_site(SameSite::Lax)
            .path("/")
            .max_age(time::Duration::days(TOKEN_TTL_DAYS))
            .build()
    }

    /// Expired cookie that makes the browser drop the token.
    pub fn logout_cookie(&self) -> Cookie<'static> {
        Cookie::build((AUTH_COOKIE, ""))
            .http_only(true)
            .secure(self.secure_cookie)
            .same_site(SameSite::Lax)
            .path("/")
            .max_age(time::Duration::ZERO)
            .build()
    }
}

/// Authenticated user. Add it as a handler argument to require login.
///
/// The token is read from `Authorization: Bearer <jwt>` or the `swuw_token` cookie.
/// On failure, API-style requests (Bearer header sent) get `401`; browsers are
/// redirected to `/login`.
pub struct AuthUser(pub Uuid);

pub enum AuthRejection {
    Redirect,
    Unauthorized,
}

impl IntoResponse for AuthRejection {
    fn into_response(self) -> Response {
        match self {
            AuthRejection::Redirect => Redirect::to("/login").into_response(),
            AuthRejection::Unauthorized => StatusCode::UNAUTHORIZED.into_response(),
        }
    }
}

#[async_trait]
impl FromRequestParts<AppState> for AuthUser {
    type Rejection = AuthRejection;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let bearer = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(str::to_owned);

        let (token, is_api) = match bearer {
            Some(t) => (Some(t), true),
            None => (
                CookieJar::from_headers(&parts.headers)
                    .get(AUTH_COOKIE)
                    .map(|c| c.value().to_owned()),
                parts.headers.contains_key(AUTHORIZATION),
            ),
        };

        let fail = || if is_api { AuthRejection::Unauthorized } else { AuthRejection::Redirect };

        let token = token.ok_or_else(fail)?;
        let claims = state.jwt.verify(&token).ok_or_else(fail)?;
        Ok(AuthUser(claims.sub))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn roundtrip() {
        let cfg = JwtConfig::new(SECRET, true);
        let id = Uuid::new_v4();
        assert_eq!(cfg.verify(&cfg.issue(id)).unwrap().sub, id);
    }

    #[test]
    fn rejects_wrong_secret_garbage_and_tampering() {
        let cfg = JwtConfig::new(SECRET, true);
        let other = JwtConfig::new("ffffffffffffffffffffffffffffffff", true);
        let token = cfg.issue(Uuid::new_v4());
        assert!(other.verify(&token).is_none());
        assert!(cfg.verify("not-a-jwt").is_none());
        let mut parts: Vec<&str> = token.split('.').collect();
        parts[1] = "eyJzdWIiOiJ4In0"; // swapped payload
        assert!(cfg.verify(&parts.join(".")).is_none());
    }

    #[test]
    fn rejects_expired() {
        let cfg = JwtConfig::new(SECRET, true);
        let claims = Claims { sub: Uuid::new_v4(), iat: 0, exp: 1000 };
        let token = encode(&Header::default(), &claims, &cfg.enc).unwrap();
        assert!(cfg.verify(&token).is_none());
    }
}
