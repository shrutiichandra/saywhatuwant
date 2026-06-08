use askama_axum::Template;
use axum::{extract::State, response::IntoResponse};
use chrono::{DateTime, Utc};
use sqlx::Row;
use tower_sessions::Session;
use uuid::Uuid;

use crate::{AppState, crypto::{self, EncKey}};
use super::auth::get_session_user_id;

#[allow(dead_code)]
pub struct PostRow {
    pub id: Uuid,
    pub content: String,
    pub author_username: String,
    pub created_at: DateTime<Utc>,
    pub is_private: bool,
}

#[derive(Template)]
#[template(path = "feed.html")]
struct FeedTemplate {
    posts: Vec<PostRow>,
    current_user_id: Option<Uuid>,
}

pub fn map_post_row(r: sqlx::postgres::PgRow, key: &EncKey) -> PostRow {
    let is_private: bool = r.get("is_private");
    let raw: Vec<u8> = r.get("content");
    let decoded = crypto::decrypt(key, &raw);
    PostRow {
        id: r.get("id"),
        content: String::from_utf8_lossy(&decoded).into_owned(),
        author_username: r.get("author_username"),
        created_at: r.get("created_at"),
        is_private,
    }
}

pub async fn feed(State(state): State<AppState>, session: Session) -> impl IntoResponse {
    let current_user_id = get_session_user_id(&session).await;

    if current_user_id.is_none() {
        return axum::response::Redirect::to("/login").into_response();
    }

    let rows = sqlx::query(
        r#"
        SELECT p.id, p.content, p.is_private, u.username as author_username, p.created_at
        FROM posts p
        JOIN users u ON u.id = p.author_id
        WHERE p.is_private = FALSE
        ORDER BY p.created_at DESC
        LIMIT 50
        "#
    )
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    let posts = rows.into_iter().map(|r| map_post_row(r, &state.enc_key)).collect();
    FeedTemplate { posts, current_user_id }.into_response()
}
