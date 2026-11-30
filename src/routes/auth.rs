use askama_axum::Template;
use axum::{
    extract::{Query, State},
    response::{IntoResponse, Redirect},
    Form,
};
use serde::Deserialize;
use sqlx::Row;
use tower_sessions::Session;
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use argon2::password_hash::{SaltString, rand_core::OsRng};
use chrono::{Utc, Duration};
use lettre::{
    Message, SmtpTransport, Transport,
    transport::smtp::authentication::Credentials,
    message::header::ContentType,
};
use rand::distributions::Alphanumeric;
use rand::Rng;
use uuid::Uuid;

use crate::AppState;

const SESSION_USER_KEY: &str = "user_id";

#[derive(Template)] #[template(path = "register.html")]
struct RegisterTemplate { error: Option<String> }

#[derive(Template)] #[template(path = "login.html")]
struct LoginTemplate { error: Option<String> }

#[derive(Template)] #[template(path = "forgot_password.html")]
struct ForgotPasswordTemplate { message: Option<String>, error: Option<String> }

#[derive(Template)] #[template(path = "reset_password.html")]
struct ResetPasswordTemplate { token: String, error: Option<String> }

#[derive(Deserialize)]
pub struct RegisterForm { email: String, username: String, password: String }

#[derive(Deserialize)]
pub struct LoginForm { email: String, password: String }

#[derive(Deserialize)]
pub struct ForgotPasswordForm { email: String }

#[derive(Deserialize)]
pub struct ResetPasswordForm { token: String, password: String }

#[derive(Deserialize)]
pub struct TokenQuery { token: String }

pub async fn register_page() -> impl IntoResponse {
    RegisterTemplate { error: None }
}

pub async fn register(
    State(state): State<AppState>,
    session: Session,
    Form(form): Form<RegisterForm>,
) -> impl IntoResponse {
    let email = form.email.trim().to_lowercase();
    let username = form.username.trim().to_lowercase();

    if email.is_empty() || username.is_empty() || form.password.is_empty() {
        return RegisterTemplate { error: Some("All fields are required.".into()) }.into_response();
    }

    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM users WHERE email = $1 OR username = $2)"
    )
    .bind(&email).bind(&username)
    .fetch_one(&state.db).await.unwrap_or(false);

    if exists {
        return RegisterTemplate { error: Some("Email or username already taken.".into()) }.into_response();
    }

    let salt = SaltString::generate(&mut OsRng);
    let Ok(password_hash) = Argon2::default()
        .hash_password(form.password.as_bytes(), &salt)
        .map(|h| h.to_string()) else {
        return RegisterTemplate { error: Some("Something went wrong.".into()) }.into_response();
    };

    let user_id: Uuid = sqlx::query_scalar(
        "INSERT INTO users (email, username, password_hash) VALUES ($1, $2, $3) RETURNING id"
    )
    .bind(&email).bind(&username).bind(&password_hash)
    .fetch_one(&state.db).await.unwrap();

    session.insert(SESSION_USER_KEY, user_id).await.unwrap();
    Redirect::to("/me").into_response()
}

pub async fn login_page() -> impl IntoResponse {
    LoginTemplate { error: None }
}

pub async fn login(
    State(state): State<AppState>,
    session: Session,
    Form(form): Form<LoginForm>,
) -> impl IntoResponse {
    let identifier = form.email.trim().to_lowercase();

    let row = sqlx::query(
        "SELECT id, password_hash FROM users WHERE email = $1 OR username = $1"
    )
    .bind(&identifier)
    .fetch_optional(&state.db).await.unwrap();

    let Some(row) = row else {
        return LoginTemplate { error: Some("Invalid email or password.".into()) }.into_response();
    };

    let password_hash: String = row.get("password_hash");
    let user_id: Uuid = row.get("id");

    let parsed = PasswordHash::new(&password_hash).unwrap();
    if Argon2::default().verify_password(form.password.as_bytes(), &parsed).is_err() {
        return LoginTemplate { error: Some("Invalid email or password.".into()) }.into_response();
    }

    session.insert(SESSION_USER_KEY, user_id).await.unwrap();
    Redirect::to("/me").into_response()
}

pub async fn logout(session: Session) -> impl IntoResponse {
    session.flush().await.unwrap();
    Redirect::to("/login")
}

pub async fn forgot_password_page() -> impl IntoResponse {
    ForgotPasswordTemplate { message: None, error: None }
}

pub async fn forgot_password(
    State(state): State<AppState>,
    Form(form): Form<ForgotPasswordForm>,
) -> impl IntoResponse {
    let email = form.email.trim().to_lowercase();

    let row = sqlx::query("SELECT id FROM users WHERE email = $1")
        .bind(&email)
        .fetch_optional(&state.db).await.unwrap();

    // Always show success to avoid user enumeration
    let Some(row) = row else {
        return ForgotPasswordTemplate {
            message: Some("If that email exists, a reset link has been sent.".into()),
            error: None,
        }.into_response();
    };

    let user_id: Uuid = row.get("id");
    let token: String = rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(48)
        .map(char::from)
        .collect();

    let expires_at = Utc::now() + Duration::hours(1);

    sqlx::query(
        "INSERT INTO password_reset_tokens (token, user_id, expires_at) VALUES ($1, $2, $3)"
    )
    .bind(&token).bind(user_id).bind(expires_at)
    .execute(&state.db).await.unwrap();

    let base_url = std::env::var("BASE_URL").unwrap_or_else(|_| "http://localhost:3000".into());
    let reset_link = format!("{}/reset-password?token={}", base_url, token);

    if let Err(e) = send_reset_email(&email, &reset_link) {
        tracing::error!("Failed to send reset email: {e}");
        return ForgotPasswordTemplate {
            message: None,
            error: Some("Failed to send email. Please try again.".into()),
        }.into_response();
    }

    ForgotPasswordTemplate {
        message: Some("If that email exists, a reset link has been sent.".into()),
        error: None,
    }.into_response()
}

pub async fn reset_password_page(Query(q): Query<TokenQuery>) -> impl IntoResponse {
    ResetPasswordTemplate { token: q.token, error: None }
}

pub async fn reset_password(
    State(state): State<AppState>,
    Form(form): Form<ResetPasswordForm>,
) -> impl IntoResponse {
    let now = Utc::now();

    let row = sqlx::query(
        "SELECT user_id FROM password_reset_tokens WHERE token = $1 AND used = FALSE AND expires_at > $2"
    )
    .bind(&form.token).bind(now)
    .fetch_optional(&state.db).await.unwrap();

    let Some(row) = row else {
        return ResetPasswordTemplate {
            token: form.token,
            error: Some("Invalid or expired reset link.".into()),
        }.into_response();
    };

    let user_id: Uuid = row.get("user_id");

    let salt = SaltString::generate(&mut OsRng);
    let password_hash = Argon2::default()
        .hash_password(form.password.as_bytes(), &salt)
        .unwrap()
        .to_string();

    sqlx::query("UPDATE users SET password_hash = $1 WHERE id = $2")
        .bind(&password_hash).bind(user_id)
        .execute(&state.db).await.unwrap();

    sqlx::query("UPDATE password_reset_tokens SET used = TRUE WHERE token = $1")
        .bind(&form.token)
        .execute(&state.db).await.unwrap();

    Redirect::to("/login").into_response()
}

fn send_reset_email(to: &str, link: &str) -> Result<(), Box<dyn std::error::Error>> {
    let smtp_host = std::env::var("SMTP_HOST")?;
    let smtp_port: u16 = std::env::var("SMTP_PORT").unwrap_or_else(|_| "587".into()).parse()?;
    let smtp_user = std::env::var("SMTP_USER")?;
    let smtp_pass = std::env::var("SMTP_PASS")?;
    let smtp_from = std::env::var("SMTP_FROM").unwrap_or_else(|_| smtp_user.clone());

    let email = Message::builder()
        .from(smtp_from.parse()?)
        .to(to.parse()?)
        .subject("Reset your SayWhatUWant password")
        .header(ContentType::TEXT_PLAIN)
        .body(format!("Click this link to reset your password (expires in 1 hour):\n\n{}", link))?;

    let creds = Credentials::new(smtp_user, smtp_pass);
    let mailer = SmtpTransport::starttls_relay(&smtp_host)?
        .port(smtp_port)
        .credentials(creds)
        .build();

    mailer.send(&email)?;
    Ok(())
}

pub async fn get_session_user_id(session: &Session) -> Option<Uuid> {
    session.get::<Uuid>(SESSION_USER_KEY).await.unwrap_or(None)
}
