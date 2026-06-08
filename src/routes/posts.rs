use askama_axum::Template;
use axum::{
    extract::{Path, State},
    response::{IntoResponse, Redirect},
    Form,
};
use serde::Deserialize;
use tower_sessions::Session;
use uuid::Uuid;

use crate::{AppState, crypto};
use super::auth::get_session_user_id;

#[derive(Template)]
#[template(path = "write.html")]
struct WriteTemplate {
    error: Option<String>,
}

#[derive(Deserialize)]
pub struct PostForm {
    content: String,
}

pub async fn write_page(session: Session) -> impl IntoResponse {
    if get_session_user_id(&session).await.is_none() {
        return Redirect::to("/login").into_response();
    }
    WriteTemplate { error: None }.into_response()
}

pub async fn create_post(
    State(state): State<AppState>,
    session: Session,
    Form(form): Form<PostForm>,
) -> impl IntoResponse {
    let Some(user_id) = get_session_user_id(&session).await else {
        return Redirect::to("/login").into_response();
    };

    let content = form.content.trim().to_string();
    if content.is_empty() {
        return WriteTemplate { error: Some("Post cannot be empty.".into()) }.into_response();
    }

    let stored = crypto::encrypt(&state.enc_key, content.as_bytes());

    sqlx::query(
        "INSERT INTO posts (author_id, content, is_private) VALUES ($1, $2, TRUE)"
    )
    .bind(user_id)
    .bind(&stored)
    .execute(&state.db)
    .await
    .unwrap();

    Redirect::to("/me").into_response()
}

pub async fn delete_post(
    State(state): State<AppState>,
    session: Session,
    Path(id): Path<Uuid>,
) -> impl IntoResponse {
    let Some(user_id) = get_session_user_id(&session).await else {
        return Redirect::to("/login").into_response();
    };

    sqlx::query("DELETE FROM posts WHERE id = $1 AND author_id = $2")
        .bind(id)
        .bind(user_id)
        .execute(&state.db)
        .await
        .unwrap();

    Redirect::to("/me").into_response()
}
