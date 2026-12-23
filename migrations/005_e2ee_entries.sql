-- End-to-end encryption: the server stores only wrapped keys and entry ciphertext.

ALTER TABLE users
    ADD COLUMN kdf_salt BYTEA,              -- salt for the passphrase -> key-encryption-key derivation
    ADD COLUMN kdf_iterations INTEGER,      -- PBKDF2 iterations used by the browser
    ADD COLUMN wrapped_dek BYTEA,           -- data key wrapped by the passphrase-derived key
    ADD COLUMN recovery_wrapped_dek BYTEA;  -- data key wrapped by the recovery key

-- Every entry is private; the flag was never read.
ALTER TABLE posts DROP COLUMN is_private;
