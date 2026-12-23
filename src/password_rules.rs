/// Password policy applied at registration and password reset.
///
/// Rules: 10-128 characters, at least one letter and one digit, must not contain the
/// username or the email's local part, and must not be a well-known weak password.
/// (Breach-list checking is intentionally not done.)
pub const MIN_LEN: usize = 10;
pub const MAX_LEN: usize = 128;

const COMMON: &[&str] = &[
    "password1", "password12", "password123", "password1234", "passw0rd123",
    "1234567890", "12345678910", "123456789a", "qwerty12345", "qwertyuiop1",
    "iloveyou123", "welcome123", "welcome1234", "admin12345", "letmein1234",
    "abc1234567", "abcd123456", "changeme123", "test123456", "monkey12345",
];

pub fn validate(password: &str, email: &str, username: &str) -> Result<(), String> {
    let len = password.chars().count();
    if len < MIN_LEN {
        return Err(format!("Password must be at least {MIN_LEN} characters."));
    }
    if len > MAX_LEN {
        return Err(format!("Password must be at most {MAX_LEN} characters."));
    }
    if !password.chars().any(|c| c.is_alphabetic()) || !password.chars().any(|c| c.is_ascii_digit()) {
        return Err("Password must contain at least one letter and one number.".into());
    }

    let lower = password.to_lowercase();
    if COMMON.contains(&lower.as_str()) {
        return Err("That password is too common. Please choose another.".into());
    }
    if lower.chars().all(|c| c == lower.chars().next().unwrap()) {
        return Err("Password cannot be a single repeated character.".into());
    }

    let username = username.trim().to_lowercase();
    if username.chars().count() >= 3 && lower.contains(&username) {
        return Err("Password must not contain your username.".into());
    }
    let local = email.trim().to_lowercase();
    let local = local.split('@').next().unwrap_or("");
    if local.chars().count() >= 3 && lower.contains(local) {
        return Err("Password must not contain your email address.".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(p: &str) -> bool { validate(p, "alice@example.com", "alice_w").is_ok() }

    #[test]
    fn accepts_reasonable_passwords() {
        assert!(ok("correct horse 7 battery"));
        assert!(ok("Tr0ub4dor&3xyz"));
    }

    #[test]
    fn enforces_length_and_classes() {
        assert!(!ok("short1"));
        assert!(!ok("onlylettersandmore"));
        assert!(!ok("12345678901234"));
        assert!(!ok(&format!("a1{}", "x".repeat(200))));
    }

    #[test]
    fn rejects_common_and_personal() {
        assert!(!ok("Password123"));
        assert!(!ok("xxALICE_Wxx99999"));
        assert!(!ok("alice-is-great-99"));
    }
}
