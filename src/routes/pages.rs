use askama_axum::Template;
use axum::response::IntoResponse;

#[derive(Template)]
#[template(path = "security.html")]
struct SecurityTemplate;

pub async fn security_page() -> impl IntoResponse {
    SecurityTemplate
}
