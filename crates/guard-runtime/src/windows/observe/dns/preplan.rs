// SPDX-License-Identifier: GPL-3.0-only
//! Passive pre-install observation. No device, DNS socket or policy change.
//! Only a trusted lab owner may supply the pins and the current profile.
//! This is evidence about ONE marker, never exclusive_dns or a permit.
use super::{Control, IpAddr, LinkKey, Ordering, STOP, Snapshot, SocketAddr, kext, sha256, watch};
use guard_policy::transition::ProofWindow;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Security::Cryptography::*;
#[cfg(test)]
mod tests;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Profile {
    pub fingerprint: [u8; 32],
    pub resolver: IpAddr,
    pub answer: [u8; 4],
    /// Separately enrolled P-256 public keys, X || Y in big endian.
    pub delivery: [u8; 64],
    pub isolation: [u8; 64],
}
pub struct Challenge {
    pub nonce: [u8; 16],
    pub context: [u8; 32],
}
impl Challenge {
    pub fn name(&self) -> String {
        format!("{:032x}.guard.test", u128::from_be_bytes(self.nonce))
    }
    fn statement(&self, domain: &[u8]) -> [u8; 32] {
        sha256(&[domain, &self.nonce, &self.context].concat())
    }
    /// Sign only after seeing the unique A query and the agreed answer.
    pub fn delivery(&self) -> [u8; 32] {
        self.statement(b"VG-DNS-1/resolver")
    }
    /// Require positive TUN request/reply, complete calibrated physical and
    /// alternate resolver coverage, zero leaks, losses or unknown events.
    pub fn isolation(&self) -> [u8; 32] {
        self.statement(b"VG-DNS-1/isolation")
    }
}
fn signed(pin: [u8; 64], hash: [u8; 32], signature: [u8; 64]) -> bool {
    let mut blob = [0; 72];
    blob[..4].copy_from_slice(&BCRYPT_ECDSA_PUBLIC_P256_MAGIC.to_le_bytes());
    blob[4..8].copy_from_slice(&32u32.to_le_bytes());
    blob[8..].copy_from_slice(&pin);
    let mut alg = null_mut();
    let mut key = null_mut();
    // SAFETY: user mode. Synchronous CNG calls borrow fixed-size buffers
    // for the stated lengths. Release each successfully created handle
    // once, key before provider. No persistent key or store is involved.
    unsafe {
        if BCryptOpenAlgorithmProvider(&mut alg, BCRYPT_ECDSA_P256_ALGORITHM, null(), 0) != 0 {
            return false;
        }
        let imported = BCryptImportKeyPair(
            alg,
            null_mut(),
            BCRYPT_ECCPUBLIC_BLOB,
            &mut key,
            blob.as_ptr(),
            72,
            0,
        ) == 0;
        let valid = imported
            && BCryptVerifySignature(key, null(), hash.as_ptr(), 32, signature.as_ptr(), 64, 0)
                == 0;
        if imported {
            BCryptDestroyKey(key);
        }
        BCryptCloseAlgorithmProvider(alg, 0);
        valid
    }
}
struct PendingPath {
    profile: Profile,
    snapshot: Snapshot,
    window: ProofWindow,
    challenge: Challenge,
}
fn unclaimed(c: &Control, w: ProofWindow, now: u64) -> bool {
    c.check_tunnel(w, now).is_ok() && c.check_claim(w, now).is_err()
}
impl PendingPath {
    fn start(profile: Profile, c: &Control, now: u64, deadline: u64, s: Snapshot) -> Option<Self> {
        let window = c.window(now, deadline).ok()?;
        let answer = std::net::Ipv4Addr::from(profile.answer);
        if !unclaimed(c, window, now)
            || profile.fingerprint == [0; 32]
            || profile.delivery == profile.isolation
            || [profile.delivery, profile.isolation].contains(&[0; 64])
            || answer.is_unspecified()
            || answer.is_loopback()
            || answer.is_multicast()
            || answer.is_broadcast()
            || s.digest == [0; 32]
            || s.servers.len() != 1
            || !s
                .view()
                .matches(c.epoch().network, SocketAddr::new(profile.resolver, 53))
        {
            return None;
        }
        let mut nonce = [0; 16];
        // SAFETY: user mode, system RNG writes exactly 16 live stack bytes.
        if unsafe {
            BCryptGenRandom(
                null_mut(),
                nonce.as_mut_ptr(),
                16,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        } != 0
        {
            return None;
        }
        let mut bytes = b"VG-DNS-1/path".to_vec();
        for v in [
            c.session(),
            c.epoch().network,
            c.epoch().policy,
            c.generation(),
            s.epoch,
            now,
            deadline,
        ] {
            bytes.extend(v.to_be_bytes());
        }
        bytes.extend(profile.fingerprint);
        bytes.extend(s.digest);
        bytes.extend(profile.answer);
        for key in s.tunnel {
            bytes.extend(key.device.to_be_bytes());
            bytes.extend(key.luid.to_be_bytes());
            bytes.extend(key.index.to_be_bytes());
            bytes.extend(key.compartment.to_be_bytes());
            bytes.push(key.prefix);
            bytes.extend(key.address.to_string().as_bytes());
            bytes.push(0);
        }
        bytes.extend(profile.resolver.to_string().as_bytes());
        Some(Self {
            profile,
            snapshot: s,
            window,
            challenge: Challenge {
                nonce,
                context: sha256(&bytes),
            },
        })
    }
    fn verify(
        self,
        reports: Option<[[u8; 64]; 2]>,
        current: impl FnOnce() -> Option<(Control, u64, Snapshot)>,
    ) -> Option<Marker> {
        let [delivery, isolation] = reports?;
        if !signed(self.profile.delivery, self.challenge.delivery(), delivery)
            || !signed(
                self.profile.isolation,
                self.challenge.isolation(),
                isolation,
            )
        {
            return None;
        }
        let (c, now, s) = current()?;
        if !unclaimed(&c, self.window, now)
            || self.snapshot.epoch != s.epoch
            || self.snapshot.digest != s.digest
            || self.snapshot.view() != s.view()
        {
            return None;
        }
        Some(Marker {
            operation: self,
            observed: now,
        })
    }
}
/// One-shot diagnostic. Recheck the live owner and routes at handoff.
#[must_use]
pub struct Marker {
    operation: PendingPath,
    observed: u64,
}
impl Marker {
    pub fn consume(self, current: impl FnMut() -> Option<(Control, Profile)>) -> Option<[u8; 32]> {
        let op = &self.operation;
        let sample = capture(op.snapshot.tunnel, op.profile, current)?;
        self.finish(sample)
    }
    fn finish(self, (c, now, s): (Control, u64, Snapshot)) -> Option<[u8; 32]> {
        let op = self.operation;
        (now >= self.observed
            && unclaimed(&c, op.window, now)
            && s.epoch == op.snapshot.epoch
            && s.digest == op.snapshot.digest
            && s.view() == op.snapshot.view())
        .then_some(op.challenge.context)
    }
}
fn capture(
    tunnel: [LinkKey; 2],
    expected: Profile,
    mut current: impl FnMut() -> Option<(Control, Profile)>,
) -> Option<(Control, u64, Snapshot)> {
    let s = Snapshot::capture(tunnel)?;
    let (c, profile) = current()?;
    let now = kext::interrupt_seconds();
    (profile == expected && watch::epoch() == Some(s.epoch) && !STOP.load(Ordering::Acquire))
        .then_some((c, now, s))
}
/// collect must be bounded by deadline, cancel on STOP and return None
/// for gaps. It must not grant an exception to make the marker reachable.
/// Signatures are fixed-width P1363 r||s over the two SHA-256 digests.
pub fn observe(
    tunnel: [LinkKey; 2],
    deadline: u64,
    mut current: impl FnMut() -> Option<(Control, Profile)>,
    collect: impl FnOnce(&Challenge) -> Option<[[u8; 64]; 2]>,
) -> Option<Marker> {
    let (initial, profile) = current()?;
    let window = initial.window(kext::interrupt_seconds(), deadline).ok()?;
    let (c, now, s) = capture(tunnel, profile, &mut current)?;
    if !unclaimed(&c, window, now) {
        return None;
    }
    let op = PendingPath::start(profile, &c, now, deadline, s)?;
    let reports = collect(&op.challenge);
    op.verify(reports, || capture(tunnel, profile, current))
}

pub mod local;
#[cfg(test)]
mod signer;
