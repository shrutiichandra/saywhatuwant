use askama_axum::Template;
use axum::{
    extract::State,
    response::{IntoResponse, Redirect},
    Form,
};
use serde::Deserialize;
use sqlx::Row;
use tower_sessions::Session;
use uuid::Uuid;

use crate::AppState;
use super::auth::get_session_user_id;

#[allow(dead_code)]
#[derive(Template)]
#[template(path = "account.html")]
struct AccountTemplate {
    username: String,
    email: String,
    message: Option<String>,
    error: Option<String>,
}

#[derive(Deserialize)]
pub struct UpdateEmailForm {
    email: String,
}

pub async fn account_page(State(state): State<AppState>, session: Session) -> impl IntoResponse {
    let Some(user_id) = get_session_user_id(&session).await else {
        return Redirect::to("/login").into_response();
    };
    render_account(&state, user_id, None, None).await.into_response()
}

pub async fn update_email(
    State(state): State<AppState>,
    session: Session,
    Form(form): Form<UpdateEmailForm>,
) -> impl IntoResponse {
    let Some(user_id) = get_session_user_id(&session).await else {
        return Redirect::to("/login").into_response();
    };

    let new_email = form.email.trim().to_lowercase();
    if new_email.is_empty() {
        return render_account(&state, user_id, None, Some("Email cannot be empty.".into())).await.into_response();
    }

    let taken: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM users WHERE email = $1 AND id != $2)"
    )
    .bind(&new_email).bind(user_id)
    .fetch_one(&state.db).await.unwrap_or(false);

    if taken {
        return render_account(&state, user_id, None, Some("Email already in use.".into())).await.into_response();
    }

    sqlx::query("UPDATE users SET email = $1 WHERE id = $2")
        .bind(&new_email).bind(user_id)
        .execute(&state.db).await.unwrap();

    render_account(&state, user_id, Some("Email updated.".into()), None).await.into_response()
}

pub async fn delete_account(
    State(state): State<AppState>,
    session: Session,
) -> impl IntoResponse {
    let Some(user_id) = get_session_user_id(&session).await else {
        return Redirect::to("/login").into_response();
    };

    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(user_id)
        .execute(&state.db).await.unwrap();

    session.flush().await.unwrap();
    Redirect::to("/register").into_response()
}

async fn render_account(
    state: &AppState,
    user_id: Uuid,
    message: Option<String>,
    error: Option<String>,
) -> impl IntoResponse {
    let row = sqlx::query("SELECT username, email FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(&state.db).await.unwrap();

    AccountTemplate {
        username: row.get("username"),
        email: row.get("email"),
        message,
        error,
    }
}
