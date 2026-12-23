pub mod auth;
pub mod posts;
pub mod profile;
pub mod account;
pub mod keys;
pub mod pages;

use axum::{Router, routing::{get, post}};
use crate::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        // Public
        .route("/security", get(pages::security_page))
        .route("/register", get(auth::register_page).post(auth::register))
        .route("/login", get(auth::login_page).post(auth::login))
        .route("/logout", post(auth::logout))
        .route("/verify-email", get(auth::verify_email))
        .route("/resend-verification", get(auth::resend_verification_page).post(auth::resend_verification))
        .route("/forgot-password", get(auth::forgot_password_page).post(auth::forgot_password))
        .route("/reset-password", get(auth::reset_password_page).post(auth::reset_password))
        // Everything below takes an `AuthUser` extractor and so requires a valid JWT
        .route("/", get(profile::my_profile))
        .route("/me", get(profile::my_profile))
        .route("/write", get(posts::write_page).post(posts::create_post))
        .route("/posts/:id/delete", post(posts::delete_post))
        .route("/account", get(account::account_page).post(account::update_email))
        .route("/account/delete", post(account::delete_account))
        .route("/setup-encryption", get(keys::setup_page))
        .route("/unlock", get(keys::unlock_page))
        .route("/recover", get(keys::recover_page))
        .route("/api/keys", get(keys::get_keys).post(keys::create_keys))
        .route("/api/keys/rewrap", post(keys::rewrap_keys))
}
