// SPDX-License-Identifier: GPL-3.0-only
//! Native Windows CNG. Only the public point and raw P1363 signatures escape.
use std::{
    ffi::c_void,
    io,
    ptr::{null, null_mut},
};
type Handle = *mut c_void;
#[link(name = "bcrypt")]
unsafe extern "system" {
    fn BCryptOpenAlgorithmProvider(
        out: *mut Handle,
        alg: *const u16,
        provider: *const u16,
        flags: u32,
    ) -> i32;
    fn BCryptCloseAlgorithmProvider(alg: Handle, flags: u32) -> i32;
    fn BCryptGenerateKeyPair(alg: Handle, out: *mut Handle, bits: u32, flags: u32) -> i32;
    fn BCryptFinalizeKeyPair(key: Handle, flags: u32) -> i32;
    fn BCryptDestroyKey(key: Handle) -> i32;
    fn BCryptExportKey(
        key: Handle,
        wrap: Handle,
        kind: *const u16,
        out: *mut u8,
        len: u32,
        written: *mut u32,
        flags: u32,
    ) -> i32;
    fn BCryptHash(
        alg: Handle,
        secret: *const u8,
        secret_len: u32,
        input: *const u8,
        n: u32,
        out: *mut u8,
        size: u32,
    ) -> i32;
    fn BCryptSignHash(
        key: Handle,
        padding: *const c_void,
        input: *const u8,
        n: u32,
        out: *mut u8,
        size: u32,
        written: *mut u32,
        flags: u32,
    ) -> i32;
}
fn status(rc: i32) -> io::Result<()> {
    if rc != 0 {
        return Err(io::Error::other(format!("CNG {rc:#x}")));
    }
    Ok(())
}
struct Algorithm(Handle);
impl Algorithm {
    fn new(name: &str) -> io::Result<Self> {
        let id: Vec<u16> = name.encode_utf16().chain([0]).collect();
        let mut h = null_mut();
        // SAFETY: user mode, terminated UTF-16 lives through synchronous open.
        status(unsafe { BCryptOpenAlgorithmProvider(&mut h, id.as_ptr(), null(), 0) })?;
        Ok(Self(h))
    }
}
impl Drop for Algorithm {
    fn drop(&mut self) {
        // SAFETY: user mode, unique successful open, key already released.
        unsafe {
            BCryptCloseAlgorithmProvider(self.0, 0);
        }
    }
}
pub struct Key {
    key: Handle,
    _provider: Algorithm,
    hash: Algorithm,
}
impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: user mode, key owned until here and provider still alive.
        unsafe {
            BCryptDestroyKey(self.key);
        }
    }
}
impl Key {
    pub fn new() -> io::Result<Self> {
        let hash = Algorithm::new("SHA256")?;
        let provider = Algorithm::new("ECDSA_P256")?;
        let mut key = null_mut();
        // SAFETY: user mode. Synchronous output is a single handle. Transfer
        // ownership before finalization so Drop also covers a failed finalize.
        status(unsafe { BCryptGenerateKeyPair(provider.0, &mut key, 256, 0) })?;
        let pair = Self {
            key,
            _provider: provider,
            hash,
        };
        // SAFETY: user mode, pair owns the newly generated key.
        status(unsafe { BCryptFinalizeKeyPair(pair.key, 0) })?;
        Ok(pair)
    }
    pub fn pin(&self) -> io::Result<String> {
        let kind: Vec<u16> = "ECCPUBLICBLOB\0".encode_utf16().collect();
        let mut buf = [0; 72];
        let mut n = 0;
        // SAFETY: user mode. Public blob only, live terminated kind and
        // fixed-size stack buffer with the same length passed to CNG.
        status(unsafe {
            BCryptExportKey(
                self.key,
                null_mut(),
                kind.as_ptr(),
                buf.as_mut_ptr(),
                72,
                &mut n,
                0,
            )
        })?;
        if n != 72 || &buf[..8] != b"ECS1\x20\0\0\0" {
            return Err(io::Error::other("unexpected public key"));
        }
        Ok(buf[8..].iter().map(|b| format!("{b:02x}")).collect())
    }
    fn digest(&self, data: &[u8]) -> io::Result<[u8; 32]> {
        let n = u32::try_from(data.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
        let mut out = [0; 32];
        // SAFETY: user mode, SHA-256 provider, disjoint slices valid for
        // the synchronous call. No secret is supplied.
        status(unsafe {
            BCryptHash(
                self.hash.0,
                null(),
                0,
                data.as_ptr(),
                n,
                out.as_mut_ptr(),
                32,
            )
        })?;
        Ok(out)
    }
    pub fn sign(&self, role: &str, token: &[u8; 16], body: &[u8]) -> io::Result<[u8; 64]> {
        let hash = self.digest(
            &[
                b"VG-DNS-1/journal/".as_slice(),
                role.as_bytes(),
                token,
                &self.digest(body)?,
            ]
            .concat(),
        )?;
        let mut signature = [0; 64];
        let mut n = 0;
        // SAFETY: user mode, live P-256 key and distinct fixed-size buffers
        // borrowed only for this call. ECDSA requires no padding pointer.
        status(unsafe {
            BCryptSignHash(
                self.key,
                null(),
                hash.as_ptr(),
                32,
                signature.as_mut_ptr(),
                64,
                &mut n,
                0,
            )
        })?;
        if n != 64 {
            return Err(io::Error::other("unexpected signature length"));
        }
        Ok(signature)
    }
}

#[cfg(test)]
#[test]
fn missing_provider_fails() {
    assert!(Algorithm::new("VG94-NO-SUCH-ALGORITHM").is_err());
}
