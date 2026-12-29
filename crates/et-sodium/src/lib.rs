//! Safe wrapper over libsodium `crypto_secretbox_easy`/`crypto_secretbox_open_easy`
//! (XSalsa20-Poly1305).
//!
//! This is the workspace's only FFI boundary: the workspace lint
//! `unsafe_code = "forbid"` is relaxed for exactly these two audited calls.
//! The EternalTerminal wire layout is libsodium's own: the 16-byte MAC tag is
//! prepended to the ciphertext, and this crate preserves that layout
//! byte-for-byte.

use std::sync::Arc;

/// XSalsa20-Poly1305 key length.
pub const KEYBYTES: usize = 32;
/// XSalsa20-Poly1305 nonce length.
pub const NONCEBYTES: usize = 24;
/// Prepended Poly1305 tag length.
pub const MACBYTES: usize = 16;

#[inline]
fn ensure_init() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        let rc = unsafe { libsodium_sys::sodium_init() };
        assert!(rc >= 0, "libsodium initialization failed");
    });
}

/// Zero-sized capability token proving `sodium_init()` has completed.
///
/// Hot-path callers (such as `CryptoHandler`) acquire this once on
/// construction so per-packet encrypt/decrypt calls skip the `Once` check.
#[derive(Clone, Copy, Debug)]
pub struct Initialized(());

/// Initialize libsodium once and return a token for zero-overhead hot-path
/// secretbox calls.
#[inline]
pub fn init() -> Initialized {
    ensure_init();
    Initialized(())
}

impl Initialized {
    /// Encrypt `plaintext` into caller-provided buffer `out`, writing the MAC
    /// tag prepended to the ciphertext. Returns the number of bytes written.
    ///
    /// # Panics
    /// Panics if `out.len() < plaintext.len() + MACBYTES`.
    #[inline]
    pub fn secretbox_into(
        self,
        out: &mut [u8],
        plaintext: &[u8],
        nonce: &[u8; NONCEBYTES],
        key: &[u8; KEYBYTES],
    ) -> usize {
        assert!(out.len() >= plaintext.len() + MACBYTES);
        let rc = unsafe {
            libsodium_sys::crypto_secretbox_easy(
                out.as_mut_ptr(),
                plaintext.as_ptr(),
                plaintext.len() as u64,
                nonce.as_ptr(),
                key.as_ptr(),
            )
        };
        debug_assert_eq!(rc, 0);
        plaintext.len() + MACBYTES
    }

    /// Decrypt a tag-prepended `ciphertext` into caller-provided buffer `out`.
    /// Returns `Some(plaintext_len)` on success, or `None` on failure or if
    /// buffers are insufficient.
    #[inline]
    pub fn secretbox_open_into(
        self,
        out: &mut [u8],
        ciphertext: &[u8],
        nonce: &[u8; NONCEBYTES],
        key: &[u8; KEYBYTES],
    ) -> Option<usize> {
        if ciphertext.len() < MACBYTES || out.len() < ciphertext.len() - MACBYTES {
            return None;
        }
        let pt_len = ciphertext.len() - MACBYTES;
        let rc = unsafe {
            libsodium_sys::crypto_secretbox_open_easy(
                out.as_mut_ptr(),
                ciphertext.as_ptr(),
                ciphertext.len() as u64,
                nonce.as_ptr(),
                key.as_ptr(),
            )
        };
        (rc == 0).then_some(pt_len)
    }

    /// Decrypt a tag-prepended `buffer` in place.
    /// Returns `Some(plaintext_len)` on success, or `None` on failure or if
    /// `buffer.len() < MACBYTES`. On success, `buffer[..plaintext_len]`
    /// contains the decrypted plaintext.
    #[inline]
    pub fn secretbox_open_in_place(
        self,
        buffer: &mut [u8],
        nonce: &[u8; NONCEBYTES],
        key: &[u8; KEYBYTES],
    ) -> Option<usize> {
        if buffer.len() < MACBYTES {
            return None;
        }
        let pt_len = buffer.len() - MACBYTES;
        let rc = unsafe {
            libsodium_sys::crypto_secretbox_open_easy(
                buffer.as_mut_ptr(),
                buffer.as_ptr(),
                buffer.len() as u64,
                nonce.as_ptr(),
                key.as_ptr(),
            )
        };
        (rc == 0).then_some(pt_len)
    }

    /// Encrypt `plaintext` directly into an uninitialized heap `Vec<u8>`,
    /// prepending `prefix` before the MAC+ciphertext without zero-filling first.
    #[inline]
    pub fn secretbox_with_prefix(
        self,
        prefix: &[u8],
        plaintext: &[u8],
        nonce: &[u8; NONCEBYTES],
        key: &[u8; KEYBYTES],
    ) -> Vec<u8> {
        let total_len = prefix
            .len()
            .checked_add(plaintext.len())
            .and_then(|n| n.checked_add(MACBYTES))
            .expect("secretbox frame length overflow");
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(prefix);
        let rc = unsafe {
            libsodium_sys::crypto_secretbox_easy(
                out.as_mut_ptr().add(prefix.len()),
                plaintext.as_ptr(),
                plaintext.len() as u64,
                nonce.as_ptr(),
                key.as_ptr(),
            )
        };
        debug_assert_eq!(rc, 0);
        unsafe {
            out.set_len(total_len);
        }
        out
    }

    /// Encrypt `plaintext` directly into a single-allocation uninitialized
    /// `Arc<[u8]>`, prepending `prefix` before the MAC+ciphertext without
    /// zero-filling or double-allocating an `Arc<Vec<u8>>`.
    #[inline]
    pub fn secretbox_with_prefix_arc(
        self,
        prefix: &[u8],
        plaintext: &[u8],
        nonce: &[u8; NONCEBYTES],
        key: &[u8; KEYBYTES],
    ) -> Arc<[u8]> {
        let total_len = prefix
            .len()
            .checked_add(plaintext.len())
            .and_then(|n| n.checked_add(MACBYTES))
            .expect("secretbox frame length overflow");
        let mut out = Arc::<[u8]>::new_uninit_slice(total_len);
        let dst = Arc::get_mut(&mut out)
            .expect("fresh Arc is unique")
            .as_mut_ptr()
            .cast::<u8>();
        unsafe {
            std::ptr::copy_nonoverlapping(prefix.as_ptr(), dst, prefix.len());
            let rc = libsodium_sys::crypto_secretbox_easy(
                dst.add(prefix.len()),
                plaintext.as_ptr(),
                plaintext.len() as u64,
                nonce.as_ptr(),
                key.as_ptr(),
            );
            debug_assert_eq!(rc, 0);
            out.assume_init()
        }
    }

    /// Encrypt `plaintext`, returning the MAC tag prepended to the ciphertext.
    #[inline]
    pub fn secretbox(
        self,
        plaintext: &[u8],
        nonce: &[u8; NONCEBYTES],
        key: &[u8; KEYBYTES],
    ) -> Vec<u8> {
        self.secretbox_with_prefix(&[], plaintext, nonce, key)
    }

    /// Decrypt a tag-prepended `ciphertext`. `None` when authentication fails.
    #[inline]
    pub fn secretbox_open(
        self,
        ciphertext: &[u8],
        nonce: &[u8; NONCEBYTES],
        key: &[u8; KEYBYTES],
    ) -> Option<Vec<u8>> {
        if ciphertext.len() < MACBYTES {
            return None;
        }
        let pt_len = ciphertext.len() - MACBYTES;
        let mut out = Vec::with_capacity(pt_len);
        let rc = unsafe {
            libsodium_sys::crypto_secretbox_open_easy(
                out.as_mut_ptr(),
                ciphertext.as_ptr(),
                ciphertext.len() as u64,
                nonce.as_ptr(),
                key.as_ptr(),
            )
        };
        if rc != 0 {
            return None;
        }
        unsafe {
            out.set_len(pt_len);
        }
        Some(out)
    }
}

/// Encrypt `plaintext` into caller-provided buffer `out`, writing the MAC tag prepended
/// to the ciphertext. Returns the number of bytes written.
///
/// # Panics
/// Panics if `out.len() < plaintext.len() + MACBYTES`.
pub fn secretbox_into(
    out: &mut [u8],
    plaintext: &[u8],
    nonce: &[u8; NONCEBYTES],
    key: &[u8; KEYBYTES],
) -> usize {
    init().secretbox_into(out, plaintext, nonce, key)
}

/// Decrypt a tag-prepended `ciphertext` into caller-provided buffer `out`.
/// Returns `Some(plaintext_len)` on success, or `None` on failure or if buffers are insufficient.
pub fn secretbox_open_into(
    out: &mut [u8],
    ciphertext: &[u8],
    nonce: &[u8; NONCEBYTES],
    key: &[u8; KEYBYTES],
) -> Option<usize> {
    init().secretbox_open_into(out, ciphertext, nonce, key)
}

/// Decrypt a tag-prepended `buffer` in place.
/// Returns `Some(plaintext_len)` on success, or `None` on failure or if `buffer.len() < MACBYTES`.
/// On success, `buffer[..plaintext_len]` contains the decrypted plaintext.
pub fn secretbox_open_in_place(
    buffer: &mut [u8],
    nonce: &[u8; NONCEBYTES],
    key: &[u8; KEYBYTES],
) -> Option<usize> {
    init().secretbox_open_in_place(buffer, nonce, key)
}

/// Encrypt `plaintext` directly into an uninitialized heap `Vec<u8>`, prepending `prefix`
/// before the MAC+ciphertext without zero-filling the output buffer first.
pub fn secretbox_with_prefix(
    prefix: &[u8],
    plaintext: &[u8],
    nonce: &[u8; NONCEBYTES],
    key: &[u8; KEYBYTES],
) -> Vec<u8> {
    init().secretbox_with_prefix(prefix, plaintext, nonce, key)
}

/// Encrypt `plaintext` directly into a single-allocation `Arc<[u8]>`,
/// prepending `prefix` before the MAC+ciphertext without zero-filling first.
pub fn secretbox_with_prefix_arc(
    prefix: &[u8],
    plaintext: &[u8],
    nonce: &[u8; NONCEBYTES],
    key: &[u8; KEYBYTES],
) -> Arc<[u8]> {
    init().secretbox_with_prefix_arc(prefix, plaintext, nonce, key)
}

/// Encrypt `plaintext`, returning the MAC tag prepended to the ciphertext.
pub fn secretbox(plaintext: &[u8], nonce: &[u8; NONCEBYTES], key: &[u8; KEYBYTES]) -> Vec<u8> {
    init().secretbox(plaintext, nonce, key)
}

/// Decrypt a tag-prepended `ciphertext`. `None` when authentication fails.
pub fn secretbox_open(
    ciphertext: &[u8],
    nonce: &[u8; NONCEBYTES],
    key: &[u8; KEYBYTES],
) -> Option<Vec<u8>> {
    init().secretbox_open(ciphertext, nonce, key)
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_tamper_rejection() {
        let key = [7u8; KEYBYTES];
        let nonce = [9u8; NONCEBYTES];
        let sodium = init();
        for len in [0usize, 1, 31, 32, 33, 1024, 64 * 1024] {
            let pt = vec![0xabu8; len];
            let ct = secretbox(&pt, &nonce, &key);
            assert_eq!(ct.len(), len + MACBYTES);
            assert_eq!(secretbox_open(&ct, &nonce, &key).unwrap(), pt);
            let mut tampered = ct.clone();
            let last = tampered.len() - 1;
            tampered[last] ^= 1;
            assert!(secretbox_open(&tampered, &nonce, &key).is_none());
            // Test secretbox_into and secretbox_open_into
            let mut out = vec![0u8; len + MACBYTES];
            assert_eq!(secretbox_into(&mut out, &pt, &nonce, &key), len + MACBYTES);
            assert_eq!(out, ct);
            let mut decrypted = vec![0u8; len];
            let dec_len = secretbox_open_into(&mut decrypted, &out, &nonce, &key);
            assert_eq!(dec_len, Some(len));
            assert_eq!(decrypted, pt);

            // Short output buffer rejects
            if len > 0 {
                let mut short_out = vec![0u8; len - 1];
                assert_eq!(
                    secretbox_open_into(&mut short_out, &out, &nonce, &key),
                    None
                );
            }

            // Test secretbox_open_in_place
            let mut in_place = ct.clone();
            let ip_len = secretbox_open_in_place(&mut in_place, &nonce, &key);
            assert_eq!(ip_len, Some(len));
            assert_eq!(&in_place[..len], &pt[..]);

            // Test single-allocation Arc<[u8]> with prefix (free fn and token)
            let prefix = [0u8, 0, 1, 2, 1, 7];
            let frame = secretbox_with_prefix_arc(&prefix, &pt, &nonce, &key);
            assert_eq!(&frame[..prefix.len()], &prefix);
            assert_eq!(&frame[prefix.len()..], &ct[..]);
            let frame_via_token = sodium.secretbox_with_prefix_arc(&prefix, &pt, &nonce, &key);
            assert_eq!(frame_via_token, frame);
            let empty_prefix = sodium.secretbox_with_prefix_arc(&[], &pt, &nonce, &key);
            assert_eq!(&empty_prefix[..], &ct[..]);
        }
    }
}
