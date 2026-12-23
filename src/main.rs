mod routes;
mod crypto;
mod jwt;
mod mail;
mod password_rules;

use axum::Router;
use dotenvy::dotenv;
use sqlx::postgres::PgPoolOptions;
use tower_http::services::ServeDir;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};
use std::env;

use crypto::EncKey;

#[derive(Clone)]
pub struct AppState {
    pub db: sqlx::PgPool,
    pub enc_key: EncKey,
    pub jwt: jwt::JwtConfig,
}

#[tokio::main]
async fn main() {
    dotenv().ok();
    tracing_subscriber::registry()
        .with(tracing_subscriber::fmt::layer())
        .init();

    let database_url = env::var("DATABASE_URL").expect("DATABASE_URL must be set");
    let db = PgPoolOptions::new()
        .max_connections(10)
        .connect(&database_url)
        .await
        .expect("Failed to connect to database");

    sqlx::migrate!("./migrations").run(&db).await.expect("Migration failed");

    let jwt_secret = env::var("JWT_SECRET").expect("JWT_SECRET must be set");
    assert!(jwt_secret.len() >= 32, "JWT_SECRET must be at least 32 characters");
    // Secure cookies by default; set COOKIE_SECURE=false only for plain-HTTP local dev.
    let cookie_secure = env::var("COOKIE_SECURE").map(|v| v != "false").unwrap_or(true);
    let jwt = jwt::JwtConfig::new(&jwt_secret, cookie_secure);

    let encryption_key_secret = env::var("ENCRYPTION_KEY")
        .expect("ENCRYPTION_KEY must be set");
    let enc_key = crypto::derive_key(&encryption_key_secret);

    let state = AppState { db, enc_key, jwt };

    let app = Router::new()
        .merge(routes::router())
        .nest_service("/static", ServeDir::new("static"))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await.unwrap();
    tracing::info!("Listening on http://0.0.0.0:3000");
    axum::serve(listener, app).await.unwrap();
}
