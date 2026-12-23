use askama_axum::Template;
use axum::{extract::State, response::IntoResponse};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chrono::{DateTime, Utc};
use sqlx::Row;
use uuid::Uuid;

use crate::{jwt::AuthUser, AppState};

pub struct PostRow {
    pub id: Uuid,
    /// Base64 ciphertext; the browser decrypts it.
    pub content: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Template)]
#[template(path = "me.html")]
struct MeTemplate {
    uid: Uuid,
    username: String,
    posts: Vec<PostRow>,
}

pub async fn my_profile(State(state): State<AppState>, AuthUser(user_id): AuthUser) -> impl IntoResponse {
    let username: String = sqlx::query_scalar("SELECT username FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(&state.db)
        .await
        .unwrap();

    let rows = sqlx::query("SELECT id, content, created_at FROM posts WHERE author_id = $1 ORDER BY created_at DESC")
        .bind(user_id)
        .fetch_all(&state.db)
        .await
        .unwrap_or_default();

    let posts = rows
        .into_iter()
        .map(|r| PostRow {
            id: r.get("id"),
            content: B64.encode(r.get::<Vec<u8>, _>("content")),
            created_at: r.get("created_at"),
        })
        .collect();

    MeTemplate { uid: user_id, username, posts }
}
