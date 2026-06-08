mod routes;
mod crypto;

use axum::Router;
use dotenvy::dotenv;
use sqlx::postgres::PgPoolOptions;
use tower_sessions::{SessionManagerLayer, cookie::SameSite, Expiry};
use time::Duration;
use tower_sessions_sqlx_store::PostgresStore;
use tower_http::services::ServeDir;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};
use std::env;

use crypto::EncKey;

#[derive(Clone)]
pub struct AppState {
    pub db: sqlx::PgPool,
    pub enc_key: EncKey,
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

    let session_store = PostgresStore::new(db.clone());
    session_store.migrate().await.expect("Session store migration failed");

    let session_layer = SessionManagerLayer::new(session_store)
        .with_secure(false)
        .with_same_site(SameSite::Lax)
        .with_name("swuw_session")
        .with_expiry(Expiry::OnInactivity(Duration::days(30)));

    let encryption_key_secret = env::var("ENCRYPTION_KEY")
        .expect("ENCRYPTION_KEY must be set");
    let enc_key = crypto::derive_key(&encryption_key_secret);

    let state = AppState { db, enc_key };

    let app = Router::new()
        .merge(routes::router())
        .nest_service("/static", ServeDir::new("static"))
        .layer(session_layer)
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await.unwrap();
    tracing::info!("Listening on http://0.0.0.0:3000");
    axum::serve(listener, app).await.unwrap();
}
