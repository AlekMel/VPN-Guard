// SPDX-License-Identifier: GPL-3.0-only
use std::ptr::{null, null_mut};
use windows_sys::Win32::Security::Cryptography::*;

pub(super) struct Signer(BCRYPT_ALG_HANDLE, BCRYPT_KEY_HANDLE, pub(super) [u8; 64]);
impl Signer {
    pub(super) fn new() -> Self {
        let mut s = Self(null_mut(), null_mut(), [0; 64]);
        let mut bytes = [0; 72];
        let mut size = 0;
        // SAFETY: user mode, ephemeral CNG handles owned until Drop.
        // Synchronous outputs fit the stack buffers passed with exact sizes.
        unsafe {
            assert_eq!(
                BCryptOpenAlgorithmProvider(&mut s.0, BCRYPT_ECDSA_P256_ALGORITHM, null(), 0),
                0
            );
            assert_eq!(BCryptGenerateKeyPair(s.0, &mut s.1, 256, 0), 0);
            assert_eq!(BCryptFinalizeKeyPair(s.1, 0), 0);
            assert_eq!(
                BCryptExportKey(
                    s.1,
                    null_mut(),
                    BCRYPT_ECCPUBLIC_BLOB,
                    bytes.as_mut_ptr(),
                    72,
                    &mut size,
                    0
                ),
                0
            );
        }
        assert_eq!(size, 72);
        s.2.copy_from_slice(&bytes[8..]);
        s
    }
    pub(super) fn sign(&self, hash: [u8; 32]) -> [u8; 64] {
        let mut out = [0; 64];
        let mut size = 0;
        // SAFETY: user mode, borrowed live signing key and fixed stack buffers.
        unsafe {
            assert_eq!(
                BCryptSignHash(
                    self.1,
                    null(),
                    hash.as_ptr(),
                    32,
                    out.as_mut_ptr(),
                    64,
                    &mut size,
                    0
                ),
                0
            );
        }
        assert_eq!(size, 64);
        out
    }
}
impl Drop for Signer {
    fn drop(&mut self) {
        // SAFETY: user mode, release each initialized owned handle once.
        unsafe {
            if !self.1.is_null() {
                BCryptDestroyKey(self.1);
            }
            if !self.0.is_null() {
                BCryptCloseAlgorithmProvider(self.0, 0);
            }
        }
    }
}
