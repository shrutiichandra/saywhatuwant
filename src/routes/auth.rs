use std::sync::OnceLock;

use argon2::password_hash::{rand_core::OsRng, SaltString};
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use askama_axum::Template;
use axum::{
    extract::{Query, State},
    response::{IntoResponse, Redirect, Response},
    Form,
};
use axum_extra::extract::cookie::CookieJar;
use chrono::{Duration, Utc};
use rand::distributions::Alphanumeric;
use rand::Rng;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::{mail, password_rules, AppState};

// ---- Policy -------------------------------------------------------------------------------

/// Wrong passwords allowed before the account is locked.
const MAX_FAILED_ATTEMPTS: i32 = 3;
const LOCK_HOURS: i64 = 24;
const VERIFY_TTL_HOURS: i64 = 24;
const RESEND_COOLDOWN_SECS: i64 = 60;
const MAX_VERIFICATIONS_PER_10_MIN: i64 = 5;

const MSG_INVALID_LOGIN: &str = "Invalid email, username or password.";
const MSG_LOCKED: &str = "Too many failed attempts. This account is locked for up to 24 hours. \
Password reset is not available while an account is locked.";
const MSG_CHECK_EMAIL: &str = "If this address can be used, we've sent a verification link to it. \
The link is valid for 24 hours.";

// ---- Templates ----------------------------------------------------------------------------

#[derive(Template)] #[template(path = "register.html")]
struct RegisterTemplate { error: Option<String> }

#[derive(Template)] #[template(path = "login.html")]
struct LoginTemplate { error: Option<String>, resend_email: Option<String> }

#[derive(Template)] #[template(path = "forgot_password.html")]
struct ForgotPasswordTemplate { message: Option<String>, error: Option<String> }

#[derive(Template)] #[template(path = "reset_password.html")]
struct ResetPasswordTemplate { token: String, error: Option<String> }

#[derive(Template)] #[template(path = "resend_verification.html")]
struct ResendTemplate { message: Option<String> }

#[derive(Template)] #[template(path = "notice.html")]
pub struct NoticeTemplate {
    pub title: String,
    pub message: String,
    pub link_href: String,
    pub link_text: String,
}

fn notice(title: &str, message: &str, href: &str, text: &str) -> Response {
    NoticeTemplate {
        title: title.into(),
        message: message.into(),
        link_href: href.into(),
        link_text: text.into(),
    }
    .into_response()
}

// ---- Forms --------------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct RegisterForm { email: String, username: String, password: String }

#[derive(Deserialize)]
pub struct LoginForm { email: String, password: String }

#[derive(Deserialize)]
pub struct ForgotPasswordForm { email: String }

#[derive(Deserialize)]
pub struct ResetPasswordForm { token: String, password: String }

#[derive(Deserialize)]
pub struct ResendForm { email: String }

#[derive(Deserialize)]
pub struct TokenQuery { token: String }

// ---- Helpers ------------------------------------------------------------------------------

pub fn is_valid_email(e: &str) -> bool {
    e.len() <= 254
        && !e.chars().any(|c| c.is_whitespace() || c.is_control())
        && e.split_once('@')
            .map(|(l, d)| !l.is_empty() && d.contains('.') && !d.starts_with('.') && !d.ends_with('.') && !d.contains('@'))
            .unwrap_or(false)
}

fn is_valid_username(u: &str) -> bool {
    (3..=30).contains(&u.len()) && u.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

fn random_token() -> String {
    rand::thread_rng().sample_iter(&Alphanumeric).take(48).map(char::from).collect()
}

fn hash_token(token: &str) -> String {
    format!("{:x}", Sha256::digest(token.as_bytes()))
}

fn hash_password(password: &str) -> Option<String> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default().hash_password(password.as_bytes(), &salt).ok().map(|h| h.to_string())
}

/// Verified against when the login identifier doesn't exist, so that unknown and known
/// accounts take the same time to reject.
fn dummy_hash() -> &'static str {
    static HASH: OnceLock<String> = OnceLock::new();
    HASH.get_or_init(|| hash_password("swuw-dummy-password-for-timing").expect("dummy hash"))
}

pub fn lock_key_for_user(id: Uuid) -> String { format!("user:{id}") }
fn lock_key_for_ident(ident: &str) -> String { format!("ident:{ident}") }

// ---- Login lockout ------------------------------------------------------------------------

/// True while the key is locked. Expired locks and stale failure counts are cleared here.
pub async fn is_locked(db: &PgPool, key: &str) -> bool {
    let Ok(Some(row)) = sqlx::query(
        "SELECT locked_until, updated_at FROM login_lockouts WHERE key = $1",
    )
    .bind(key)
    .fetch_optional(db)
    .await
    else {
        return false;
    };

    let now = Utc::now();
    let locked_until: Option<chrono::DateTime<Utc>> = row.get("locked_until");
    let updated_at: chrono::DateTime<Utc> = row.get("updated_at");

    let stale = match locked_until {
        Some(t) if t > now => return true,
        Some(_) => true,                                           // lock expired
        None => updated_at < now - Duration::hours(LOCK_HOURS),    // old, unfinished streak
    };
    if stale {
        let _ = sqlx::query("DELETE FROM login_lockouts WHERE key = $1").bind(key).execute(db).await;
    }
    false
}

/// Records a wrong password. Returns true if this attempt locked the account.
async fn record_failure(db: &PgPool, key: &str) -> bool {
    let attempts: i32 = sqlx::query_scalar(
        "INSERT INTO login_lockouts (key, failed_attempts, updated_at) VALUES ($1, 1, NOW())
         ON CONFLICT (key) DO UPDATE
           SET failed_attempts = login_lockouts.failed_attempts + 1, updated_at = NOW()
         RETURNING failed_attempts",
    )
    .bind(key)
    .fetch_one(db)
    .await
    .unwrap_or(1);

    // Opportunistic cleanup of rows created by guesses against unknown identifiers.
    let _ = sqlx::query("DELETE FROM login_lockouts WHERE updated_at < NOW() - INTERVAL '2 days'")
        .execute(db)
        .await;

    if attempts >= MAX_FAILED_ATTEMPTS {
        let until = Utc::now() + Duration::hours(LOCK_HOURS);
        let _ = sqlx::query("UPDATE login_lockouts SET locked_until = $2 WHERE key = $1")
            .bind(key)
            .bind(until)
            .execute(db)
            .await;
        return true;
    }
    false
}

pub async fn clear_failures(db: &PgPool, key: &str) {
    let _ = sqlx::query("DELETE FROM login_lockouts WHERE key = $1").bind(key).execute(db).await;
}

// ---- Email verification -------------------------------------------------------------------

/// Creates a verification token for `email` and mails the link. Silently does nothing when
/// throttled (see below), so the caller's response never depends on whether a mail was sent.
pub async fn issue_verification(db: &PgPool, user_id: Uuid, email: &str) {
    // Throttle: one link per address per minute, and a small cap per account, so the forms
    // can't be used to flood an inbox (including other people's, via email change).
    let throttled: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM email_verifications
                       WHERE user_id = $1 AND email = $2 AND created_at > NOW() - make_interval(secs => $3))
             OR (SELECT COUNT(*) FROM email_verifications
                 WHERE user_id = $1 AND created_at > NOW() - INTERVAL '10 minutes') >= $4",
    )
    .bind(user_id)
    .bind(email)
    .bind(RESEND_COOLDOWN_SECS as f64)
    .bind(MAX_VERIFICATIONS_PER_10_MIN)
    .fetch_one(db)
    .await
    .unwrap_or(true);
    if throttled {
        return;
    }

    let token = random_token();
    let expires_at = Utc::now() + Duration::hours(VERIFY_TTL_HOURS);
    let inserted = sqlx::query(
        "INSERT INTO email_verifications (token_hash, user_id, email, expires_at) VALUES ($1, $2, $3, $4)",
    )
    .bind(hash_token(&token))
    .bind(user_id)
    .bind(email)
    .bind(expires_at)
    .execute(db)
    .await;
    if inserted.is_err() {
        return;
    }

    let link = format!("{}/verify-email?token={}", mail::base_url(), token);
    mail::send(
        email.to_string(),
        "Verify your email for SayWhatUWant".into(),
        format!(
            "Confirm this email address by opening the link below (valid for {VERIFY_TTL_HOURS} hours):\n\n{link}\n\n\
             If you didn't request this, you can ignore this email."
        ),
    );
}

pub async fn verify_email(State(state): State<AppState>, Query(q): Query<TokenQuery>) -> Response {
    let invalid = || {
        notice(
            "Link invalid or expired",
            "This verification link is invalid or has expired.",
            "/resend-verification",
            "Send a new link",
        )
    };

    let row = sqlx::query(
        "UPDATE email_verifications SET used = TRUE
         WHERE token_hash = $1 AND used = FALSE AND expires_at > NOW()
         RETURNING user_id, email",
    )
    .bind(hash_token(&q.token))
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();
    let Some(row) = row else { return invalid() };

    let user_id: Uuid = row.get("user_id");
    let email: String = row.get("email");
    let updated = sqlx::query("UPDATE users SET email = $2, email_verified_at = NOW() WHERE id = $1")
        .bind(user_id)
        .bind(&email)
        .execute(&state.db)
        .await;
    match updated {
        Ok(r) if r.rows_affected() == 1 => {
            notice("Email verified", "Your email address is verified.", "/login", "Log in")
        }
        _ => invalid(), // e.g. the address was taken by another account in the meantime
    }
}

pub async fn resend_verification_page() -> impl IntoResponse {
    ResendTemplate { message: None }
}

pub async fn resend_verification(State(state): State<AppState>, Form(form): Form<ResendForm>) -> Response {
    let email = form.email.trim().to_lowercase();
    if let Ok(Some(row)) = sqlx::query("SELECT id FROM users WHERE email = $1 AND email_verified_at IS NULL")
        .bind(&email)
        .fetch_optional(&state.db)
        .await
    {
        issue_verification(&state.db, row.get("id"), &email).await;
    }
    // Identical answer whether or not the address exists / needs verification.
    ResendTemplate { message: Some(MSG_CHECK_EMAIL.into()) }.into_response()
}

// ---- Register -----------------------------------------------------------------------------

pub async fn register_page() -> impl IntoResponse {
    RegisterTemplate { error: None }
}

pub async fn register(State(state): State<AppState>, Form(form): Form<RegisterForm>) -> Response {
    let email = form.email.trim().to_lowercase();
    let username = form.username.trim().to_lowercase();
    let err = |m: &str| RegisterTemplate { error: Some(m.into()) }.into_response();

    if !is_valid_email(&email) {
        return err("Please enter a valid email address.");
    }
    if !is_valid_username(&username) {
        return err("Username must be 3-30 characters: lowercase letters, numbers and underscores.");
    }
    if let Err(e) = password_rules::validate(&form.password, &email, &username) {
        return err(&e);
    }

    // Hash before looking anything up so the response time doesn't reveal whether the
    // email is already registered.
    let Some(password_hash) = hash_password(&form.password) else {
        return err("Something went wrong. Please try again.");
    };

    let generic = || notice("Check your email", MSG_CHECK_EMAIL, "/login", "Back to login");

    let existing = sqlx::query("SELECT id, email_verified_at IS NOT NULL AS verified FROM users WHERE email = $1")
        .bind(&email)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten();

    if let Some(row) = existing {
        let id: Uuid = row.get("id");
        let verified: bool = row.get("verified");
        if verified {
            mail::send(
                email,
                "Someone tried to register with your email".into(),
                format!(
                    "Someone tried to create a SayWhatUWant account with this email address, which already has one.\n\n\
                     If it was you, log in here: {}/login\n\
                     If not, you can ignore this email; nothing was changed.",
                    mail::base_url()
                ),
            );
        } else {
            issue_verification(&state.db, id, &email).await;
        }
        return generic();
    }

    let username_taken: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE username = $1)")
        .bind(&username)
        .fetch_one(&state.db)
        .await
        .unwrap_or(false);
    if username_taken {
        return err("That username is taken.");
    }

    let inserted: Result<Uuid, _> = sqlx::query_scalar(
        "INSERT INTO users (email, username, password_hash) VALUES ($1, $2, $3) RETURNING id",
    )
    .bind(&email)
    .bind(&username)
    .bind(&password_hash)
    .fetch_one(&state.db)
    .await;

    if let Ok(user_id) = inserted {
        issue_verification(&state.db, user_id, &email).await;
    }
    generic()
}

// ---- Login / logout -----------------------------------------------------------------------

pub async fn login_page() -> impl IntoResponse {
    LoginTemplate { error: None, resend_email: None }
}

pub async fn login(State(state): State<AppState>, jar: CookieJar, Form(form): Form<LoginForm>) -> Response {
    let ident = form.email.trim().to_lowercase();
    let fail = |m: &str| LoginTemplate { error: Some(m.into()), resend_email: None }.into_response();

    if ident.is_empty() || ident.len() > 254 || form.password.len() > 1024 {
        return fail(MSG_INVALID_LOGIN);
    }

    let row = sqlx::query(
        "SELECT id, password_hash, email, email_verified_at IS NOT NULL AS verified
         FROM users WHERE email = $1 OR username = $1",
    )
    .bind(&ident)
    .fetch_optional(&state.db)
    .await
    .unwrap_or(None);

    // Unknown identifiers get a lock record too, so lockout looks the same for every input.
    let key = match &row {
        Some(r) => lock_key_for_user(r.get("id")),
        None => lock_key_for_ident(&ident),
    };

    if is_locked(&state.db, &key).await {
        return fail(MSG_LOCKED);
    }

    let stored = row
        .as_ref()
        .map(|r| r.get::<String, _>("password_hash"))
        .unwrap_or_else(|| dummy_hash().to_string());
    let password_ok = PasswordHash::new(&stored)
        .map(|p| Argon2::default().verify_password(form.password.as_bytes(), &p).is_ok())
        .unwrap_or(false)
        && row.is_some();

    if !password_ok {
        return if record_failure(&state.db, &key).await { fail(MSG_LOCKED) } else { fail(MSG_INVALID_LOGIN) };
    }

    let row = row.expect("password_ok implies the user exists");
    clear_failures(&state.db, &key).await;

    // The password was correct, so telling this person their email is unverified leaks nothing.
    if !row.get::<bool, _>("verified") {
        let email: String = row.get("email");
        return LoginTemplate {
            error: Some("Please verify your email address before logging in.".into()),
            resend_email: Some(email),
        }
        .into_response();
    }

    let user_id: Uuid = row.get("id");
    // /unlock asks for the encryption passphrase (or sets encryption up on first use).
    (jar.add(state.jwt.login_cookie(user_id)), Redirect::to("/unlock")).into_response()
}

pub async fn logout(State(state): State<AppState>, jar: CookieJar) -> impl IntoResponse {
    (jar.add(state.jwt.logout_cookie()), Redirect::to("/login"))
}

// ---- Password reset -----------------------------------------------------------------------

pub async fn forgot_password_page() -> impl IntoResponse {
    ForgotPasswordTemplate { message: None, error: None }
}

pub async fn forgot_password(State(state): State<AppState>, Form(form): Form<ForgotPasswordForm>) -> Response {
    let email = form.email.trim().to_lowercase();
    let generic = || {
        ForgotPasswordTemplate {
            message: Some("If that email exists, a reset link has been sent.".into()),
            error: None,
        }
        .into_response()
    };

    let Ok(Some(row)) = sqlx::query("SELECT id FROM users WHERE email = $1")
        .bind(&email)
        .fetch_optional(&state.db)
        .await
    else {
        return generic();
    };
    let user_id: Uuid = row.get("id");

    // A locked account cannot be reset: otherwise the email link would be a way around the lock.
    if is_locked(&state.db, &lock_key_for_user(user_id)).await {
        return generic();
    }

    let token = random_token();
    let expires_at = Utc::now() + Duration::hours(1);
    let _ = sqlx::query("INSERT INTO password_reset_tokens (token, user_id, expires_at) VALUES ($1, $2, $3)")
        .bind(&token)
        .bind(user_id)
        .bind(expires_at)
        .execute(&state.db)
        .await;

    let link = format!("{}/reset-password?token={}", mail::base_url(), token);
    mail::send(
        email,
        "Reset your SayWhatUWant password".into(),
        format!(
            "Click this link to reset your password (expires in 1 hour):\n\n{link}\n\n\
             Resetting your password does not change your encryption passphrase, and it cannot \
             unlock your journal entries."
        ),
    );
    generic()
}

pub async fn reset_password_page(Query(q): Query<TokenQuery>) -> impl IntoResponse {
    ResetPasswordTemplate { token: q.token, error: None }
}

pub async fn reset_password(State(state): State<AppState>, Form(form): Form<ResetPasswordForm>) -> Response {
    let invalid = |token: String| {
        ResetPasswordTemplate { token, error: Some("Invalid or expired reset link.".into()) }.into_response()
    };

    let row = sqlx::query(
        "SELECT user_id FROM password_reset_tokens WHERE token = $1 AND used = FALSE AND expires_at > $2",
    )
    .bind(&form.token)
    .bind(Utc::now())
    .fetch_optional(&state.db)
    .await
    .unwrap_or(None);
    let Some(row) = row else { return invalid(form.token) };
    let user_id: Uuid = row.get("user_id");

    // A token issued before the account got locked must not work afterwards.
    if is_locked(&state.db, &lock_key_for_user(user_id)).await {
        return invalid(form.token);
    }

    let Ok(user) = sqlx::query("SELECT email, username FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(&state.db)
        .await
    else {
        return invalid(form.token);
    };
    let (email, username): (String, String) = (user.get("email"), user.get("username"));

    if let Err(e) = password_rules::validate(&form.password, &email, &username) {
        return ResetPasswordTemplate { token: form.token, error: Some(e) }.into_response();
    }
    let Some(password_hash) = hash_password(&form.password) else {
        return ResetPasswordTemplate { token: form.token, error: Some("Something went wrong.".into()) }.into_response();
    };

    let _ = sqlx::query("UPDATE users SET password_hash = $1 WHERE id = $2")
        .bind(&password_hash)
        .bind(user_id)
        .execute(&state.db)
        .await;
    // Burn every outstanding reset link for this account, not just the one used.
    let _ = sqlx::query("UPDATE password_reset_tokens SET used = TRUE WHERE user_id = $1")
        .bind(user_id)
        .execute(&state.db)
        .await;

    Redirect::to("/login").into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_validation() {
        assert!(is_valid_email("a@b.co"));
        assert!(!is_valid_email("nope"));
        assert!(!is_valid_email("a@b"));
        assert!(!is_valid_email("a b@c.com"));
        assert!(!is_valid_email("@c.com"));
        assert!(!is_valid_email("a@@c.com"));
    }

    #[test]
    fn username_validation() {
        assert!(is_valid_username("abc_123"));
        assert!(!is_valid_username("ab"));
        assert!(!is_valid_username("Has Caps"));
        assert!(!is_valid_username(&"a".repeat(31)));
    }

    #[test]
    fn tokens_are_hashed_and_distinct() {
        let t = random_token();
        assert_eq!(t.len(), 48);
        assert_ne!(hash_token(&t), t);
        assert_eq!(hash_token(&t).len(), 64);
    }
}
