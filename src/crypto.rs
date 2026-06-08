use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit, AeadCore, AeadInPlace,
    aead::OsRng,
};
use sha2::{Sha256, Digest};

pub type EncKey = [u8; 32];

pub fn derive_key(secret: &str) -> EncKey {
    let mut hasher = Sha256::new();
    hasher.update(secret.as_bytes());
    hasher.finalize().into()
}

pub fn encrypt(key: &EncKey, plaintext: &[u8]) -> Vec<u8> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce = ChaCha20Poly1305::generate_nonce(&mut OsRng);
    let mut buf = plaintext.to_vec();
    cipher.encrypt_in_place(&nonce, b"", &mut buf).expect("encryption failed");
    let mut out = nonce.to_vec();
    out.extend_from_slice(&buf);
    out
}

pub fn decrypt(key: &EncKey, data: &[u8]) -> Vec<u8> {
    assert!(data.len() > 12, "ciphertext too short");
    let (nonce_bytes, ciphertext) = data.split_at(12);
    let nonce = chacha20poly1305::Nonce::from_slice(nonce_bytes);
    let cipher = ChaCha20Poly1305::new(key.into());
    let mut buf = ciphertext.to_vec();
    cipher.decrypt_in_place(nonce, b"", &mut buf).expect("decryption failed");
    buf
}
