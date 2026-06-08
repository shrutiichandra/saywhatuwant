pub mod auth;
pub mod posts;
pub mod profile;
pub mod account;

use axum::{Router, routing::{get, post}};
use crate::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/", get(profile::my_profile))
        .route("/register", get(auth::register_page).post(auth::register))
        .route("/login", get(auth::login_page).post(auth::login))
        .route("/logout", post(auth::logout))
        .route("/forgot-password", get(auth::forgot_password_page).post(auth::forgot_password))
        .route("/reset-password", get(auth::reset_password_page).post(auth::reset_password))
        .route("/write", get(posts::write_page).post(posts::create_post))
        .route("/me", get(profile::my_profile))
        .route("/posts/{id}/delete", post(posts::delete_post))
        .route("/account", get(account::account_page).post(account::update_email))
        .route("/account/delete", post(account::delete_account))
}
