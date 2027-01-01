use nexpass_core::*;

const PW: &str = "correct horse battery";

#[test]
fn password_unlocks_the_same_key() {
    let v = create_vault(PW).unwrap();
    let sealed = v.key.seal("entry-1", b"secret").unwrap();
    let key = v.header.unlock(PW).unwrap();
    assert_eq!(&*key.open("entry-1", &sealed).unwrap(), b"secret");
}

#[test]
fn wrong_password_is_rejected() {
    let v = create_vault(PW).unwrap();
    assert_eq!(v.header.unlock("wrong password!").err(), Some(Error::Decrypt));
}

#[test]
fn pin_sized_password_is_rejected() {
    assert_eq!(create_vault("12345678901").err(), Some(Error::WeakPassword));
}

#[test]
fn recovery_key_restores_access_and_allows_new_password() {
    let v = create_vault(PW).unwrap();
    let sealed = v.key.seal("entry-1", b"secret").unwrap();
    let key = v.header.recover(&v.recovery_key).unwrap();
    let new = v.header.with_password(&key, "a brand new password").unwrap();
    assert!(new.unlock(PW).is_err());
    let key = new.unlock("a brand new password").unwrap();
    assert_eq!(&*key.open("entry-1", &sealed).unwrap(), b"secret");
    assert!(new.recover(&v.recovery_key).is_ok());
}

#[test]
fn ciphertext_cannot_be_moved_or_modified() {
    let v = create_vault(PW).unwrap();
    let mut sealed = v.key.seal("entry-1", b"secret").unwrap();
    assert!(v.key.open("entry-2", &sealed).is_err());
    *sealed.last_mut().unwrap() ^= 1;
    assert!(v.key.open("entry-1", &sealed).is_err());
    assert!(v.key.open("entry-1", &[0; 3]).is_err());
}
