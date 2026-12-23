use askama_axum::Template;
use axum::{
    extract::{Path, State},
    response::{IntoResponse, Redirect},
    Form,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::Deserialize;
use uuid::Uuid;

use crate::{jwt::AuthUser, AppState};

/// Entry blob layout (see static/e2ee.js): version byte 1, 12-byte IV, AES-GCM ciphertext+tag.
const ENTRY_VERSION: u8 = 1;
const MIN_ENTRY_LEN: usize = 1 + 12 + 16;
const MAX_ENTRY_LEN: usize = 256 * 1024;

#[derive(Template)]
#[template(path = "write.html")]
struct WriteTemplate {
    uid: Uuid,
    error: Option<String>,
}

#[derive(Deserialize)]
pub struct PostForm {
    #[serde(default)]
    ciphertext: String,
}

/// Accepts only well-formed browser-encrypted blobs. The server cannot check that the
/// ciphertext is genuine, only its shape; it never receives plaintext.
fn decode_entry(b64: &str) -> Option<Vec<u8>> {
    let bytes = B64.decode(b64.trim()).ok()?;
    (bytes.len() >= MIN_ENTRY_LEN && bytes.len() <= MAX_ENTRY_LEN && bytes[0] == ENTRY_VERSION).then_some(bytes)
}

pub async fn write_page(AuthUser(uid): AuthUser) -> impl IntoResponse {
    WriteTemplate { uid, error: None }
}

pub async fn create_post(
    State(state): State<AppState>,
    AuthUser(user_id): AuthUser,
    Form(form): Form<PostForm>,
) -> impl IntoResponse {
    let Some(blob) = decode_entry(&form.ciphertext) else {
        return WriteTemplate {
            uid: user_id,
            error: Some("Your entry could not be encrypted in the browser. Please unlock your journal and try again.".into()),
        }
        .into_response();
    };

    sqlx::query("INSERT INTO posts (author_id, content) VALUES ($1, $2)")
        .bind(user_id)
        .bind(&blob)
        .execute(&state.db)
        .await
        .unwrap();

    Redirect::to("/me").into_response()
}

pub async fn delete_post(
    State(state): State<AppState>,
    AuthUser(user_id): AuthUser,
    Path(id): Path<Uuid>,
) -> impl IntoResponse {
    sqlx::query("DELETE FROM posts WHERE id = $1 AND author_id = $2")
        .bind(id)
        .bind(user_id)
        .execute(&state.db)
        .await
        .unwrap();

    Redirect::to("/me").into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blob(v: u8, len: usize) -> String {
        let mut b = vec![0u8; len];
        b[0] = v;
        B64.encode(b)
    }

    #[test]
    fn decode_entry_checks_shape() {
        assert!(decode_entry(&blob(1, 40)).is_some());
        assert!(decode_entry(&blob(2, 40)).is_none()); // unknown version
        assert!(decode_entry(&blob(1, 10)).is_none()); // too short
        assert!(decode_entry(&blob(1, MAX_ENTRY_LEN + 1)).is_none());
        assert!(decode_entry("not base64!!").is_none());
        assert!(decode_entry("").is_none());
    }
}
