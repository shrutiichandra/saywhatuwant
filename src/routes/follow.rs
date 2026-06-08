use axum::{
    extract::{Path, State},
    response::{IntoResponse, Redirect},
};
use sqlx::Row;
use tower_sessions::Session;
use uuid::Uuid;

use crate::AppState;
use super::auth::get_session_user_id;

async fn get_user_id_by_username(db: &sqlx::PgPool, username: &str) -> Option<Uuid> {
    sqlx::query("SELECT id FROM users WHERE username = $1")
        .bind(username)
        .fetch_optional(db)
        .await
        .ok()
        .flatten()
        .map(|r| r.get("id"))
}

pub async fn follow_user(
    State(state): State<AppState>,
    session: Session,
    Path(username): Path<String>,
) -> impl IntoResponse {
    let Some(user_id) = get_session_user_id(&session).await else {
        return Redirect::to("/login").into_response();
    };

    if let Some(target_id) = get_user_id_by_username(&state.db, &username).await {
        if target_id != user_id {
            sqlx::query(
                "INSERT INTO follows (follower_id, following_id) VALUES ($1, $2) ON CONFLICT DO NOTHING"
            )
            .bind(user_id)
            .bind(target_id)
            .execute(&state.db)
            .await
            .unwrap();
        }
    }

    Redirect::to(&format!("/u/{username}")).into_response()
}

pub async fn unfollow_user(
    State(state): State<AppState>,
    session: Session,
    Path(username): Path<String>,
) -> impl IntoResponse {
    let Some(user_id) = get_session_user_id(&session).await else {
        return Redirect::to("/login").into_response();
    };

    if let Some(target_id) = get_user_id_by_username(&state.db, &username).await {
        sqlx::query("DELETE FROM follows WHERE follower_id = $1 AND following_id = $2")
            .bind(user_id)
            .bind(target_id)
            .execute(&state.db)
            .await
            .unwrap();
    }

    Redirect::to(&format!("/u/{username}")).into_response()
}
