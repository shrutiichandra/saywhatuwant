-- Email verification and login lockout.

ALTER TABLE users ADD COLUMN email_verified_at TIMESTAMPTZ;

CREATE TABLE email_verifications (
    token_hash TEXT PRIMARY KEY,            -- SHA-256 of the emailed token
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    email TEXT NOT NULL,                    -- address being verified (new address on email change)
    expires_at TIMESTAMPTZ NOT NULL,
    used BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX ON email_verifications(user_id, created_at);

-- key is "user:<uuid>" for real accounts and "ident:<typed identifier>" for unknown ones,
-- so locking behaves identically whether or not the account exists.
CREATE TABLE login_lockouts (
    key TEXT PRIMARY KEY,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX ON login_lockouts(updated_at);
