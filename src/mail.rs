use lettre::{
    message::header::ContentType, transport::smtp::authentication::Credentials, Message,
    SmtpTransport, Transport,
};

pub fn base_url() -> String {
    std::env::var("BASE_URL")
        .unwrap_or_else(|_| "http://localhost:3000".into())
        .trim_end_matches('/')
        .to_string()
}

/// Send an email in the background and return immediately.
///
/// Callers never see success or failure. That is deliberate: it keeps response time and
/// content identical whether or not an email was actually sent, which prevents account
/// enumeration through the register / forgot-password / resend flows.
pub fn send(to: String, subject: String, body: String) {
    tokio::task::spawn_blocking(move || {
        if std::env::var("SMTP_HOST").map(|v| v.trim().is_empty()).unwrap_or(true) {
            if base_url().starts_with("http://localhost") {
                tracing::warn!("SMTP not configured; would send to {to}: {subject}\n{body}");
            } else {
                tracing::error!("SMTP not configured; email to a user was not sent");
            }
            return;
        }
        if let Err(e) = send_blocking(&to, &subject, &body) {
            tracing::error!("Failed to send email: {e}");
        }
    });
}

fn send_blocking(to: &str, subject: &str, body: &str) -> Result<(), Box<dyn std::error::Error>> {
    let smtp_host = std::env::var("SMTP_HOST")?;
    let smtp_port: u16 = std::env::var("SMTP_PORT").unwrap_or_else(|_| "587".into()).parse()?;
    let smtp_user = std::env::var("SMTP_USER")?;
    let smtp_pass = std::env::var("SMTP_PASS")?;
    let smtp_from = std::env::var("SMTP_FROM").unwrap_or_else(|_| smtp_user.clone());

    let email = Message::builder()
        .from(smtp_from.parse()?)
        .to(to.parse()?)
        .subject(subject)
        .header(ContentType::TEXT_PLAIN)
        .body(body.to_string())?;

    let mailer = SmtpTransport::starttls_relay(&smtp_host)?
        .port(smtp_port)
        .credentials(Credentials::new(smtp_user, smtp_pass))
        .build();
    mailer.send(&email)?;
    Ok(())
}
