//! Endpoints for the end-to-end encryption key material.
//!
//! The server only ever stores *wrapped* (encrypted) data keys. The passphrase and the
//! recovery key are never sent here, so none of these endpoints can decrypt an entry.

use askama_axum::Template;
use axum::{extract::State, http::StatusCode, response::IntoResponse, Json};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::Deserialize;
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

use crate::{jwt::AuthUser, AppState};

/// AES-GCM wrapped 256-bit key: 12-byte IV + 32-byte key + 16-byte tag.
const WRAPPED_LEN: usize = 12 + 32 + 16;
const SALT_LEN: usize = 16;
const MIN_ITERATIONS: i32 = 300_000;
const MAX_ITERATIONS: i32 = 5_000_000;

#[derive(Template)] #[template(path = "setup_encryption.html")]
struct SetupTemplate { uid: Uuid }

#[derive(Template)] #[template(path = "unlock.html")]
struct UnlockTemplate { uid: Uuid }

#[derive(Template)] #[template(path = "recover.html")]
struct RecoverTemplate { uid: Uuid }

pub async fn setup_page(AuthUser(uid): AuthUser) -> impl IntoResponse { SetupTemplate { uid } }
pub async fn unlock_page(AuthUser(uid): AuthUser) -> impl IntoResponse { UnlockTemplate { uid } }
pub async fn recover_page(AuthUser(uid): AuthUser) -> impl IntoResponse { RecoverTemplate { uid } }

#[derive(Deserialize)]
pub struct NewKeys {
    kdf_salt: String,
    kdf_iterations: i32,
    wrapped_dek: String,
    recovery_wrapped_dek: String,
}

#[derive(Deserialize)]
pub struct Rewrap {
    kdf_salt: String,
    kdf_iterations: i32,
    wrapped_dek: String,
}

fn decode_exact(s: &str, len: usize) -> Option<Vec<u8>> {
    B64.decode(s).ok().filter(|v| v.len() == len)
}

fn bad_request(msg: &str) -> axum::response::Response {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response()
}

pub async fn get_keys(State(state): State<AppState>, AuthUser(uid): AuthUser) -> axum::response::Response {
    let Ok(row) = sqlx::query(
        "SELECT kdf_salt, kdf_iterations, wrapped_dek, recovery_wrapped_dek FROM users WHERE id = $1",
    )
    .bind(uid)
    .fetch_one(&state.db)
    .await
    else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let wrapped: Option<Vec<u8>> = row.get("wrapped_dek");
    let (Some(wrapped), Some(salt), Some(iters), Some(rec)) = (
        wrapped,
        row.get::<Option<Vec<u8>>, _>("kdf_salt"),
        row.get::<Option<i32>, _>("kdf_iterations"),
        row.get::<Option<Vec<u8>>, _>("recovery_wrapped_dek"),
    ) else {
        // Encryption not set up yet.
        return (StatusCode::NOT_FOUND, Json(json!({ "error": "no keys" }))).into_response();
    };

    Json(json!({
        "user_id": uid,
        "kdf_salt": B64.encode(salt),
        "kdf_iterations": iters,
        "wrapped_dek": B64.encode(wrapped),
        "recovery_wrapped_dek": B64.encode(rec),
    }))
    .into_response()
}

/// First-time setup. Refused if keys already exist, so a stolen session can't swap them out.
pub async fn create_keys(
    State(state): State<AppState>,
    AuthUser(uid): AuthUser,
    Json(body): Json<NewKeys>,
) -> axum::response::Response {
    if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&body.kdf_iterations) {
        return bad_request("bad iteration count");
    }
    let (Some(salt), Some(wrapped), Some(rec)) = (
        decode_exact(&body.kdf_salt, SALT_LEN),
        decode_exact(&body.wrapped_dek, WRAPPED_LEN),
        decode_exact(&body.recovery_wrapped_dek, WRAPPED_LEN),
    ) else {
        return bad_request("malformed key material");
    };

    let res = sqlx::query(
        "UPDATE users SET kdf_salt = $2, kdf_iterations = $3, wrapped_dek = $4, recovery_wrapped_dek = $5
         WHERE id = $1 AND wrapped_dek IS NULL",
    )
    .bind(uid)
    .bind(salt)
    .bind(body.kdf_iterations)
    .bind(wrapped)
    .bind(rec)
    .execute(&state.db)
    .await;

    match res {
        Ok(r) if r.rows_affected() == 1 => StatusCode::NO_CONTENT.into_response(),
        Ok(_) => (StatusCode::CONFLICT, Json(json!({ "error": "already set up" }))).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// Replace the passphrase wrap (used after recovering with the recovery key).
pub async fn rewrap_keys(
    State(state): State<AppState>,
    AuthUser(uid): AuthUser,
    Json(body): Json<Rewrap>,
) -> axum::response::Response {
    if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&body.kdf_iterations) {
        return bad_request("bad iteration count");
    }
    let (Some(salt), Some(wrapped)) = (
        decode_exact(&body.kdf_salt, SALT_LEN),
        decode_exact(&body.wrapped_dek, WRAPPED_LEN),
    ) else {
        return bad_request("malformed key material");
    };

    let res = sqlx::query(
        "UPDATE users SET kdf_salt = $2, kdf_iterations = $3, wrapped_dek = $4
         WHERE id = $1 AND wrapped_dek IS NOT NULL",
    )
    .bind(uid)
    .bind(salt)
    .bind(body.kdf_iterations)
    .bind(wrapped)
    .execute(&state.db)
    .await;

    match res {
        Ok(r) if r.rows_affected() == 1 => StatusCode::NO_CONTENT.into_response(),
        Ok(_) => StatusCode::CONFLICT.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}
