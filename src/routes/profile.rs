use askama_axum::Template;
use axum::{extract::State, response::IntoResponse};
use chrono::{DateTime, Utc};
use sqlx::Row;
use tower_sessions::Session;
use uuid::Uuid;

use crate::{AppState, crypto::{self, EncKey}};
use super::auth::get_session_user_id;

pub struct PostRow {
    pub id: Uuid,
    pub content: String,
    pub created_at: DateTime<Utc>,
}

pub fn map_post_row(r: sqlx::postgres::PgRow, key: &EncKey) -> PostRow {
    let raw: Vec<u8> = r.get("content");
    let decoded = crypto::decrypt(key, &raw);
    PostRow {
        id: r.get("id"),
        content: String::from_utf8_lossy(&decoded).into_owned(),
        created_at: r.get("created_at"),
    }
}

#[allow(dead_code)]
#[derive(Template)]
#[template(path = "me.html")]
struct MeTemplate {
    username: String,
    posts: Vec<PostRow>,
}

pub async fn my_profile(State(state): State<AppState>, session: Session) -> impl IntoResponse {
    let Some(user_id) = get_session_user_id(&session).await else {
        return axum::response::Redirect::to("/login").into_response();
    };

    let user_row = sqlx::query("SELECT username FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(&state.db)
        .await
        .unwrap();
    let username: String = user_row.get("username");

    let rows = sqlx::query(
        r#"
        SELECT p.id, p.content, p.created_at
        FROM posts p
        WHERE p.author_id = $1
        ORDER BY p.created_at DESC
        "#
    )
    .bind(user_id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    let posts = rows.into_iter().map(|r| map_post_row(r, &state.enc_key)).collect();

    MeTemplate { username, posts }.into_response()
}
