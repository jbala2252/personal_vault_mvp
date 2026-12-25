//! Personal Digital Vault cryptographic primitive boundary.
//!
//! This crate composes maintained RustCrypto crates; it does not define a
//! cipher or KDF. ABI functions use caller-owned buffers and never allocate
//! secret output that the caller cannot release. Review and platform testing
//! are still required before production use.

use aes_gcm::{
    aead::{Aead, Payload},
    Aes256Gcm, KeyInit, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use rand::{rngs::OsRng, RngCore};
use sha2::Sha256;
use std::{panic::catch_unwind, slice};
use zeroize::Zeroize;

const ABI_VERSION: u32 = 2;
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const MAX_INPUT: usize = 64 * 1024 * 1024;
const ARGON_MEMORY_KIB: u32 = 64 * 1024;
const ARGON_ITERATIONS: u32 = 3;
const ARGON_LANES: u32 = 2;

#[no_mangle]
pub extern "C" fn pvault_abi_version() -> u32 { ABI_VERSION }

#[no_mangle]
pub extern "C" fn pvault_core_status() -> i32 { 0 }

/// Fill a caller-owned buffer with OS-CSPRNG bytes. Returns 0 on success.
#[no_mangle]
pub unsafe extern "C" fn pvault_random_bytes(out: *mut u8, out_len: usize) -> i32 {
    if out.is_null() || out_len == 0 || out_len > MAX_INPUT { return -1; }
    catch_unwind(|| {
        let output = slice::from_raw_parts_mut(out, out_len);
        OsRng.fill_bytes(output);
        0
    }).unwrap_or(-2)
}

/// Argon2id master-password KDF. Fixed parameters are versioned with the
/// envelope format; changing them requires a format/migration decision.
#[no_mangle]
pub unsafe extern "C" fn pvault_derive_kek(
    password: *const u8, password_len: usize,
    salt: *const u8, salt_len: usize,
    out_key: *mut u8, out_len: usize,
) -> i32 {
    if password.is_null() || salt.is_null() || out_key.is_null() ||
        password_len == 0 || password_len > 4096 || salt_len != 16 || out_len != KEY_LEN { return -1; }
    catch_unwind(|| {
        let password = slice::from_raw_parts(password, password_len);
        let salt = slice::from_raw_parts(salt, salt_len);
        let output = slice::from_raw_parts_mut(out_key, out_len);
        let params = match Params::new(ARGON_MEMORY_KIB, ARGON_ITERATIONS, ARGON_LANES, Some(KEY_LEN)) {
            Ok(value) => value, Err(_) => return -3,
        };
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        match argon.hash_password_into(password, salt, output) {
            Ok(()) => 0, Err(_) => { output.zeroize(); -4 }
        }
    }).unwrap_or(-2)
}

/// AES-256-GCM encrypt. Output is ciphertext || 16-byte authentication tag.
/// Nonce must be unique for each encryption under a given key.
#[no_mangle]
pub unsafe extern "C" fn pvault_aes256gcm_encrypt(
    key: *const u8, key_len: usize,
    nonce: *const u8, nonce_len: usize,
    aad: *const u8, aad_len: usize,
    plaintext: *const u8, plaintext_len: usize,
    output: *mut u8, output_capacity: usize,
    output_len: *mut usize,
) -> i32 {
    if key.is_null() || nonce.is_null() || output.is_null() || output_len.is_null() ||
       key_len != KEY_LEN || nonce_len != NONCE_LEN || plaintext_len > MAX_INPUT ||
       (plaintext_len > 0 && plaintext.is_null()) || (aad_len > 0 && aad.is_null()) ||
       output_capacity < plaintext_len.saturating_add(TAG_LEN) || output_capacity > MAX_INPUT + TAG_LEN || aad_len > 64 * 1024 { return -1; }
    catch_unwind(|| {
        let key = slice::from_raw_parts(key, key_len);
        let nonce = slice::from_raw_parts(nonce, nonce_len);
        let aad = if aad_len == 0 { &[][..] } else { slice::from_raw_parts(aad, aad_len) };
        let plaintext = if plaintext_len == 0 { &[][..] } else { slice::from_raw_parts(plaintext, plaintext_len) };
        let cipher = match Aes256Gcm::new_from_slice(key) { Ok(v) => v, Err(_) => return -3 };
        let encrypted = match cipher.encrypt(Nonce::from_slice(nonce), Payload { msg: plaintext, aad }) {
            Ok(v) => v, Err(_) => return -4,
        };
        let out = slice::from_raw_parts_mut(output, output_capacity);
        out[..encrypted.len()].copy_from_slice(&encrypted);
        *output_len = encrypted.len();
        0
    }).unwrap_or(-2)
}

/// AES-256-GCM decrypt. Input is ciphertext || 16-byte authentication tag.
#[no_mangle]
pub unsafe extern "C" fn pvault_aes256gcm_decrypt(
    key: *const u8, key_len: usize,
    nonce: *const u8, nonce_len: usize,
    aad: *const u8, aad_len: usize,
    ciphertext: *const u8, ciphertext_len: usize,
    output: *mut u8, output_capacity: usize,
    output_len: *mut usize,
) -> i32 {
    if key.is_null() || nonce.is_null() || ciphertext.is_null() || output.is_null() || output_len.is_null() ||
       key_len != KEY_LEN || nonce_len != NONCE_LEN || ciphertext_len < TAG_LEN || ciphertext_len > MAX_INPUT ||
       output_capacity < ciphertext_len - TAG_LEN || output_capacity > MAX_INPUT || aad_len > 64 * 1024 || (aad_len > 0 && aad.is_null()) { return -1; }
    catch_unwind(|| {
        let key = slice::from_raw_parts(key, key_len);
        let nonce = slice::from_raw_parts(nonce, nonce_len);
        let aad = if aad_len == 0 { &[][..] } else { slice::from_raw_parts(aad, aad_len) };
        let ciphertext = slice::from_raw_parts(ciphertext, ciphertext_len);
        let cipher = match Aes256Gcm::new_from_slice(key) { Ok(v) => v, Err(_) => return -3 };
        let mut clear = match cipher.decrypt(Nonce::from_slice(nonce), Payload { msg: ciphertext, aad }) {
            Ok(v) => v, Err(_) => return -4,
        };
        let out = slice::from_raw_parts_mut(output, output_capacity);
        out[..clear.len()].copy_from_slice(&clear);
        *output_len = clear.len();
        clear.zeroize();
        0
    }).unwrap_or(-2)
}


/// Generate a fresh 256-bit data-encryption key (DEK).
#[no_mangle]
pub unsafe extern "C" fn pvault_generate_dek(out_key: *mut u8, out_len: usize) -> i32 {
    if out_key.is_null() || out_len != KEY_LEN { return -1; }
    catch_unwind(|| {
        let output = slice::from_raw_parts_mut(out_key, out_len);
        OsRng.fill_bytes(output);
        0
    }).unwrap_or(-2)
}

/// Wrap a 256-bit DEK using AES-256-GCM. The caller supplies a unique
/// 12-byte nonce and AAD. Output is ciphertext || authentication tag.
#[no_mangle]
pub unsafe extern "C" fn pvault_wrap_key(
    kek: *const u8, kek_len: usize,
    nonce: *const u8, nonce_len: usize,
    aad: *const u8, aad_len: usize,
    dek: *const u8, dek_len: usize,
    output: *mut u8, output_capacity: usize,
    output_len: *mut usize,
) -> i32 {
    if kek.is_null() || nonce.is_null() || dek.is_null() || output.is_null() || output_len.is_null() ||
       kek_len != KEY_LEN || nonce_len != NONCE_LEN || dek_len != KEY_LEN ||
       output_capacity < KEY_LEN + TAG_LEN || output_capacity > 4096 || aad_len > 1024 ||
       (aad_len > 0 && aad.is_null()) { return -1; }
    catch_unwind(|| {
        let kek = slice::from_raw_parts(kek, kek_len);
        let nonce = slice::from_raw_parts(nonce, nonce_len);
        let aad = if aad_len == 0 { &[][..] } else { slice::from_raw_parts(aad, aad_len) };
        let dek = slice::from_raw_parts(dek, dek_len);
        let cipher = match Aes256Gcm::new_from_slice(kek) { Ok(v) => v, Err(_) => return -3 };
        let wrapped = match cipher.encrypt(Nonce::from_slice(nonce), Payload { msg: dek, aad }) {
            Ok(v) => v, Err(_) => return -4,
        };
        let out = slice::from_raw_parts_mut(output, output_capacity);
        out[..wrapped.len()].copy_from_slice(&wrapped);
        *output_len = wrapped.len();
        0
    }).unwrap_or(-2)
}

/// Unwrap a 256-bit DEK. Authentication failure returns -4 and no key.
#[no_mangle]
pub unsafe extern "C" fn pvault_unwrap_key(
    kek: *const u8, kek_len: usize,
    nonce: *const u8, nonce_len: usize,
    aad: *const u8, aad_len: usize,
    wrapped: *const u8, wrapped_len: usize,
    output_dek: *mut u8, output_len: usize,
) -> i32 {
    if kek.is_null() || nonce.is_null() || wrapped.is_null() || output_dek.is_null() ||
       kek_len != KEY_LEN || nonce_len != NONCE_LEN || wrapped_len != KEY_LEN + TAG_LEN ||
       output_len != KEY_LEN || aad_len > 1024 || (aad_len > 0 && aad.is_null()) { return -1; }
    catch_unwind(|| {
        let kek = slice::from_raw_parts(kek, kek_len);
        let nonce = slice::from_raw_parts(nonce, nonce_len);
        let aad = if aad_len == 0 { &[][..] } else { slice::from_raw_parts(aad, aad_len) };
        let wrapped = slice::from_raw_parts(wrapped, wrapped_len);
        let output = slice::from_raw_parts_mut(output_dek, output_len);
        let cipher = match Aes256Gcm::new_from_slice(kek) { Ok(v) => v, Err(_) => return -3 };
        let mut clear = match cipher.decrypt(Nonce::from_slice(nonce), Payload { msg: wrapped, aad }) {
            Ok(v) => v, Err(_) => { output.zeroize(); return -4; }
        };
        if clear.len() != KEY_LEN { output.zeroize(); clear.zeroize(); return -5; }
        output.copy_from_slice(&clear);
        clear.zeroize();
        0
    }).unwrap_or(-2)
}

/// Derive a domain-separated 256-bit category key from a vault key.
#[no_mangle]
pub unsafe extern "C" fn pvault_derive_category_key(
    vault_key: *const u8, key_len: usize,
    context: *const u8, context_len: usize,
    out_key: *mut u8, out_len: usize,
) -> i32 {
    if vault_key.is_null() || context.is_null() || out_key.is_null() || key_len != KEY_LEN ||
       context_len == 0 || context_len > 256 || out_len != KEY_LEN { return -1; }
    catch_unwind(|| {
        let key = slice::from_raw_parts(vault_key, key_len);
        let info = slice::from_raw_parts(context, context_len);
        let output = slice::from_raw_parts_mut(out_key, out_len);
        let hk = Hkdf::<Sha256>::new(None, key);
        match hk.expand(info, output) { Ok(()) => 0, Err(_) => { output.zeroize(); -3 } }
    }).unwrap_or(-2)
}

#[no_mangle]
pub unsafe extern "C" fn pvault_zeroize(buffer: *mut u8, len: usize) {
    if !buffer.is_null() && len > 0 && len <= MAX_INPUT {
        let bytes = slice::from_raw_parts_mut(buffer, len);
        bytes.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abi_is_versioned() { assert_eq!(pvault_abi_version(), 2); }

    #[test]
    fn category_derivation_is_deterministic_and_domain_separated() {
        let key = [7u8; 32];
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        unsafe {
            assert_eq!(pvault_derive_category_key(key.as_ptr(), 32, b"documents".as_ptr(), 9, a.as_mut_ptr(), 32), 0);
            assert_eq!(pvault_derive_category_key(key.as_ptr(), 32, b"credentials".as_ptr(), 11, b.as_mut_ptr(), 32), 0);
        }
        assert_ne!(a, b);
    }


    #[test]
    fn dek_wrap_unwrap_authenticates_context() {
        let kek = [0x31u8; 32];
        let dek = [0x72u8; 32];
        let nonce = [0x19u8; 12];
        let aad = b"pvault:key-envelope:v1:credentials";
        let mut wrapped = [0u8; 48];
        let mut wrapped_len = 0usize;
        let mut recovered = [0u8; 32];
        unsafe {
            assert_eq!(pvault_wrap_key(kek.as_ptr(), 32, nonce.as_ptr(), 12,
                aad.as_ptr(), aad.len(), dek.as_ptr(), 32, wrapped.as_mut_ptr(),
                wrapped.len(), &mut wrapped_len), 0);
            assert_eq!(wrapped_len, 48);
            assert_eq!(pvault_unwrap_key(kek.as_ptr(), 32, nonce.as_ptr(), 12,
                aad.as_ptr(), aad.len(), wrapped.as_ptr(), wrapped_len,
                recovered.as_mut_ptr(), recovered.len()), 0);
            assert_eq!(recovered, dek);
            let wrong_aad = b"pvault:key-envelope:v1:documents";
            assert_eq!(pvault_unwrap_key(kek.as_ptr(), 32, nonce.as_ptr(), 12,
                wrong_aad.as_ptr(), wrong_aad.len(), wrapped.as_ptr(), wrapped_len,
                recovered.as_mut_ptr(), recovered.len()), -4);
            assert_eq!(recovered, [0u8; 32]);
        }
    }

    #[test]
    fn authenticated_encryption_round_trips_and_detects_tampering() {
        let key = [9u8; 32];
        let nonce = [3u8; 12];
        let aad = b"pvault:item:v1";
        let plaintext = b"synthetic test secret";
        let mut ciphertext = [0u8; 128];
        let mut ciphertext_len = 0usize;
        unsafe {
            assert_eq!(pvault_aes256gcm_encrypt(key.as_ptr(), 32, nonce.as_ptr(), 12,
                aad.as_ptr(), aad.len(), plaintext.as_ptr(), plaintext.len(),
                ciphertext.as_mut_ptr(), ciphertext.len(), &mut ciphertext_len), 0);
            let mut clear = [0u8; 128];
            let mut clear_len = 0usize;
            assert_eq!(pvault_aes256gcm_decrypt(key.as_ptr(), 32, nonce.as_ptr(), 12,
                aad.as_ptr(), aad.len(), ciphertext.as_ptr(), ciphertext_len,
                clear.as_mut_ptr(), clear.len(), &mut clear_len), 0);
            assert_eq!(&clear[..clear_len], plaintext);
            ciphertext[0] ^= 1;
            assert_eq!(pvault_aes256gcm_decrypt(key.as_ptr(), 32, nonce.as_ptr(), 12,
                aad.as_ptr(), aad.len(), ciphertext.as_ptr(), ciphertext_len,
                clear.as_mut_ptr(), clear.len(), &mut clear_len), -4);
            assert_eq!(clear, [0u8; 128]);
            assert_eq!(clear_len, 0);
        }
    }
}

#[cfg(test)]
mod phase9_tests {
    use super::*;

    #[test]
    fn abi_version_is_explicit() {
        assert_eq!(pvault_abi_version(), 2);
    }

    #[test]
    fn random_bytes_are_populated() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        let ra = unsafe { pvault_random_bytes(a.as_mut_ptr(), a.len()) };
        let rb = unsafe { pvault_random_bytes(b.as_mut_ptr(), b.len()) };
        assert_eq!(ra, 0);
        assert_eq!(rb, 0);
        assert_ne!(a, b);
    }

    #[test]
    fn aead_authenticates_ciphertext_and_aad() {
        let key = [7u8; 32];
        let nonce = [9u8; 12];
        let aad = b"pvault-test-record-v2";
        let plaintext = b"synthetic fixture only";
        let mut encrypted = [0u8; 128];
        let mut encrypted_len = 0usize;
        let status = unsafe { pvault_aes256gcm_encrypt(
            key.as_ptr(), key.len(), nonce.as_ptr(), nonce.len(), aad.as_ptr(), aad.len(),
            plaintext.as_ptr(), plaintext.len(), encrypted.as_mut_ptr(), encrypted.len(), &mut encrypted_len,
        ) };
        assert_eq!(status, 0);
        assert_eq!(encrypted_len, plaintext.len() + TAG_LEN);

        let mut clear = [0u8; 128];
        let mut clear_len = 0usize;
        let decrypt = unsafe { pvault_aes256gcm_decrypt(
            key.as_ptr(), key.len(), nonce.as_ptr(), nonce.len(), aad.as_ptr(), aad.len(),
            encrypted.as_ptr(), encrypted_len, clear.as_mut_ptr(), clear.len(), &mut clear_len,
        ) };
        assert_eq!(decrypt, 0);
        assert_eq!(&clear[..clear_len], plaintext);

        let wrong_aad = b"different-context";
        let aad_status = unsafe { pvault_aes256gcm_decrypt(
            key.as_ptr(), key.len(), nonce.as_ptr(), nonce.len(), wrong_aad.as_ptr(), wrong_aad.len(),
            encrypted.as_ptr(), encrypted_len, clear.as_mut_ptr(), clear.len(), &mut clear_len,
        ) };
        assert_eq!(aad_status, -4);

        encrypted[0] ^= 0x80;
        let tampered = unsafe { pvault_aes256gcm_decrypt(
            key.as_ptr(), key.len(), nonce.as_ptr(), nonce.len(), aad.as_ptr(), aad.len(),
            encrypted.as_ptr(), encrypted_len, clear.as_mut_ptr(), clear.len(), &mut clear_len,
        ) };
        assert_eq!(tampered, -4);
    }

    #[test]
    fn wrapped_dek_rejects_wrong_context() {
        let key = [3u8; 32];
        let nonce = [4u8; 12];
        let aad = b"record-123/category/password";
        let dek = [5u8; 32];
        let mut wrapped = [0u8; 48];
        let mut wrapped_len = 0usize;
        let status = unsafe { pvault_wrap_key(
            key.as_ptr(), 32, nonce.as_ptr(), 12, aad.as_ptr(), aad.len(), dek.as_ptr(), 32,
            wrapped.as_mut_ptr(), wrapped.len(), &mut wrapped_len,
        ) };
        assert_eq!(status, 0);
        assert_eq!(wrapped_len, 48);
        let wrong_aad = b"record-123/category/other";
        let mut output = [0u8; 32];
        let rejected = unsafe { pvault_unwrap_key(
            key.as_ptr(), 32, nonce.as_ptr(), 12, wrong_aad.as_ptr(), wrong_aad.len(),
            wrapped.as_ptr(), wrapped_len, output.as_mut_ptr(), output.len(),
        ) };
        assert_eq!(rejected, -4);
        assert_eq!(output, [0u8; 32]);
    }
}
