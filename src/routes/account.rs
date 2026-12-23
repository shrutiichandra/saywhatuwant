use askama_axum::Template;
use axum::{
    extract::State,
    response::{IntoResponse, Redirect},
    Form,
};
use axum_extra::extract::cookie::CookieJar;
use serde::Deserialize;
use sqlx::Row;
use uuid::Uuid;

use super::auth::{is_valid_email, issue_verification, lock_key_for_user};
use crate::{jwt::AuthUser, AppState};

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

pub async fn account_page(State(state): State<AppState>, AuthUser(user_id): AuthUser) -> impl IntoResponse {
    render_account(&state, user_id, None, None).await
}

/// The address only changes once the owner of the *new* address clicks the emailed link.
pub async fn update_email(
    State(state): State<AppState>,
    AuthUser(user_id): AuthUser,
    Form(form): Form<UpdateEmailForm>,
) -> impl IntoResponse {
    let new_email = form.email.trim().to_lowercase();
    if !is_valid_email(&new_email) {
        return render_account(&state, user_id, None, Some("Please enter a valid email address.".into())).await;
    }

    let taken: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE email = $1 AND id != $2)")
        .bind(&new_email)
        .bind(user_id)
        .fetch_one(&state.db)
        .await
        .unwrap_or(false);

    // Same answer whether or not the address belongs to someone else.
    if !taken {
        issue_verification(&state.db, user_id, &new_email).await;
    }
    render_account(
        &state,
        user_id,
        Some("If that address can be used, we've sent a verification link to it. Your email changes once you open the link.".into()),
        None,
    )
    .await
}

pub async fn delete_account(
    State(state): State<AppState>,
    AuthUser(user_id): AuthUser,
    jar: CookieJar,
) -> impl IntoResponse {
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(user_id)
        .execute(&state.db)
        .await
        .unwrap();
    let _ = sqlx::query("DELETE FROM login_lockouts WHERE key = $1")
        .bind(lock_key_for_user(user_id))
        .execute(&state.db)
        .await;

    (jar.add(state.jwt.logout_cookie()), Redirect::to("/register")).into_response()
}

async fn render_account(
    state: &AppState,
    user_id: Uuid,
    message: Option<String>,
    error: Option<String>,
) -> axum::response::Response {
    let row = sqlx::query("SELECT username, email FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(&state.db)
        .await
        .unwrap();

    AccountTemplate { username: row.get("username"), email: row.get("email"), message, error }.into_response()
}
