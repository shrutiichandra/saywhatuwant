use askama_axum::Template;
use axum::{
    extract::{Path, State},
    response::{IntoResponse, Redirect},
    Form,
};
use serde::Deserialize;
use uuid::Uuid;

use crate::{AppState, crypto};
use crate::jwt::AuthUser;

#[derive(Template)]
#[template(path = "write.html")]
struct WriteTemplate {
    error: Option<String>,
}

#[derive(Deserialize)]
pub struct PostForm {
    content: String,
}

pub async fn write_page(_user: AuthUser) -> impl IntoResponse {
    WriteTemplate { error: None }
}

pub async fn create_post(
    State(state): State<AppState>,
    AuthUser(user_id): AuthUser,
    Form(form): Form<PostForm>,
) -> impl IntoResponse {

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
