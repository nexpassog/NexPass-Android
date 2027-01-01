//! Proves that data written by the shipping app can be migrated.
#[allow(dead_code)]
#[path = "../../src-tauri/src/crypto.rs"]
mod app;

use nexpass_core::*;

#[test]
fn reads_data_encrypted_by_the_current_app() {
    let (material, key) = app::create_master_key("4821").unwrap();
    let old = app::encrypt("hunter2", &key).unwrap();
    let legacy = LegacyKey::derive("4821", &material.salt).unwrap();
    let plain = legacy.decrypt_b64(&old.ciphertext_b64, &old.nonce_b64).unwrap();
    assert_eq!(&*plain, b"hunter2");
}
