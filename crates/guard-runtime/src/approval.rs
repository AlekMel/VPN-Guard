// SPDX-License-Identifier: GPL-3.0-only
//! A draft identifies reviewed static facts only. It never supplies live proof.
use super::*;
use guard_policy::flow::{ImageKey, Protocol};
use guard_vpn::admission::Plan;
use std::net::{IpAddr, SocketAddr};

type Digest = [u8; 32];
const ZERO: Digest = [0; 32];

#[derive(Clone, PartialEq, Eq)]
pub struct Image {
    pub path: String,
    pub volume: u64,
    pub file: u128,
    pub sha256: Digest,
    pub publisher: Digest,
}
impl Image {
    pub(crate) fn key(&self) -> ImageKey<'_> {
        ImageKey {
            path: &self.path,
            volume: self.volume,
            file: self.file,
            sha256: self.sha256,
            publisher: self.publisher,
            signed: true,
        }
    }
    fn put(&self, b: &mut Vec<u8>) {
        b.extend((self.path.len() as u16).to_le_bytes());
        b.extend(self.path.as_bytes());
        b.extend(self.volume.to_le_bytes());
        b.extend(self.file.to_le_bytes());
        b.extend(self.sha256);
        b.extend(self.publisher);
    }
    fn read(b: &mut &[u8]) -> Result<Self> {
        let len = u16::from_le_bytes(take(b)?) as usize;
        let (raw, rest) = b.split_at_checked(len).ok_or(Error::Invalid)?;
        *b = rest;
        let path = std::str::from_utf8(raw).map_err(|_| Error::Invalid)?;
        if !block_path(path) {
            return Err(Error::Invalid);
        }
        let s = Self {
            path: path.to_owned(),
            volume: u64::from_le_bytes(take(b)?),
            file: u128::from_le_bytes(take(b)?),
            sha256: take(b)?,
            publisher: take(b)?,
        };
        if s.volume == 0 || s.file == 0 || s.sha256 == ZERO || s.publisher == ZERO {
            return Err(Error::Invalid);
        }
        Ok(s)
    }
}

/// Single-user, single-entry TCP profile. The creator may be the carrier.
#[derive(Clone, PartialEq, Eq)]
pub struct Profile {
    pub user: Digest,
    pub rule: u64,
    pub app: Image,
    pub carrier: Image,
    pub creator: Image,
    pub peer: SocketAddr,
    pub physical: u128,
    pub tun: u128,
    pub driver: Digest,
    pub dns_profile: u64,
    pub dns: Digest,
}
impl Profile {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut b = b"VGP2".to_vec();
        b.extend(self.user);
        b.extend(self.rule.to_le_bytes());
        for image in [&self.app, &self.carrier, &self.creator] {
            image.put(&mut b);
        }
        match self.peer.ip() {
            IpAddr::V4(a) => {
                b.push(4);
                b.extend(a.octets());
            }
            IpAddr::V6(a) => {
                b.push(6);
                b.extend(a.octets());
            }
        }
        b.extend(self.peer.port().to_le_bytes());
        b.extend(self.physical.to_le_bytes());
        b.extend(self.tun.to_le_bytes());
        b.extend(self.driver);
        b.extend(self.dns_profile.to_le_bytes());
        b.extend(self.dns);
        b
    }
    pub(crate) fn decode(mut b: &[u8]) -> Result<Self> {
        if b.len() > 2048 || take::<4>(&mut b)? != *b"VGP2" {
            return Err(Error::Invalid);
        }
        let user = take(&mut b)?;
        let rule = u64::from_le_bytes(take(&mut b)?);
        let app = Image::read(&mut b)?;
        let carrier = Image::read(&mut b)?;
        let creator = Image::read(&mut b)?;
        let ip = match take(&mut b)? {
            [4] => IpAddr::from(take::<4>(&mut b)?),
            [6] => IpAddr::from(take::<16>(&mut b)?),
            _ => return Err(Error::Invalid),
        };
        let peer = SocketAddr::new(ip, u16::from_le_bytes(take(&mut b)?));
        let p = Self {
            user,
            rule,
            app,
            carrier,
            creator,
            peer,
            physical: u128::from_le_bytes(take(&mut b)?),
            tun: u128::from_le_bytes(take(&mut b)?),
            driver: take(&mut b)?,
            dns_profile: u64::from_le_bytes(take(&mut b)?),
            dns: take(&mut b)?,
        };
        if !b.is_empty()
            || user == ZERO
            || rule == 0
            || !guard_config::endpoint_candidate(ip)
            || peer.port() == 0
            || p.physical == 0
            || p.tun == 0
            || p.physical == p.tun
            || p.driver == ZERO
            || p.dns_profile == 0
            || p.dns == ZERO
            || [&p.carrier, &p.creator].iter().any(|i| {
                i.path.eq_ignore_ascii_case(&p.app.path)
                    || (i.volume, i.file) == (p.app.volume, p.app.file)
            })
        {
            return Err(Error::Invalid);
        }
        Ok(p)
    }
    pub fn fingerprint(&self) -> Result<Digest> {
        let b = self.encode();
        if Self::decode(&b)? != *self {
            return Err(Error::Invalid);
        }
        Ok(sha256(&b))
    }
    fn bound(&self, j: &Journal) -> bool {
        j.revision != 0
            && self.user == j.owner
            && j.current
                .lock_rule(&self.app.path, true)
                .is_ok_and(|r| r.image == self.app.sha256)
    }
    pub(crate) fn matches_carrier(&self, c: guard_policy::flow::FlowProof<'_>) -> bool {
        c.peer.protocol == Protocol::Tcp
            && self.peer == SocketAddr::new(c.peer.ip, c.peer.port)
            && c.owner.image == self.carrier.key()
            && c.link.device == self.physical
            && !c.owner.principal.sid.is_empty()
            && sha256(c.owner.principal.sid) == self.user
    }
    pub(crate) fn matches(&self, p: Plan<'_>) -> bool {
        self.rule == p.rule
            && self.matches_carrier(p.carrier)
            && p.owner.image == self.app.key()
            && p.dns_profile == self.dns_profile
            && p.dns_digest == self.dns
            && p.tun.iter().all(|t| {
                t.creator.image == self.creator.key()
                    && t.link.device == self.tun
                    && t.driver_digest == self.driver
            })
            && [p.owner, p.tun[0].creator, p.tun[1].creator]
                .iter()
                .all(|id| !id.principal.sid.is_empty() && sha256(id.principal.sid) == self.user)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Decision {
    pub revision: u64,
    pub sequence: u64,
    pub phase: Phase,
    pub fingerprint: Digest,
    pub owner: Digest,
    pub confirmed: bool,
    pub(crate) ticket: Digest,
}

#[derive(Clone)]
pub enum Action {
    Draft(Profile),
    Approve(Profile),
    Revoke,
}

#[derive(Default, Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Phase {
    #[default]
    Empty,
    Draft,
    Approved,
    Revoked,
}
impl Phase {
    pub(crate) fn read(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::Empty),
            1 => Ok(Self::Draft),
            2 => Ok(Self::Approved),
            3 => Ok(Self::Revoked),
            _ => Err(Error::Invalid),
        }
    }
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Record {
    pub phase: Phase,
    pub seq: u64,
    journal: Digest,
    pub profile: Digest,
    actor: Digest,
    pub(crate) dns_binding: Option<Digest>,
}
impl Record {
    /// Neither an in-place migration nor a downgrade is supported.
    /// Even a revoked record retains its format. Only an absent value is new.
    pub(crate) fn transition_to(self, target_bound: bool) -> Result<()> {
        if self != Self::default() && self.dns_binding.is_some() != target_bound {
            return Err(Error::Unsupported);
        }
        Ok(())
    }

    pub fn encode(self) -> Vec<u8> {
        let mut b = if self.dns_binding.is_some() {
            b"VGA3"
        } else {
            b"VGA2"
        }
        .to_vec();
        b.push(self.phase as u8);
        b.extend(self.seq.to_le_bytes());
        b.extend(self.journal);
        b.extend(self.profile);
        b.extend(self.actor);
        if let Some(binding) = self.dns_binding {
            b.extend(binding);
        }
        b.extend(sha256(&b));
        b
    }
    pub fn decode(mut b: &[u8]) -> Result<Self> {
        let bound = match (b.len(), b.get(..4)) {
            (141, Some(b"VGA2")) => false,
            (173, Some(b"VGA3")) => true,
            _ => return Err(Error::Storage),
        };
        let (body, checksum) = b.split_at(b.len() - 32);
        if sha256(body) != checksum {
            return Err(Error::Storage);
        }
        b = &body[4..];
        let r = Self {
            phase: Phase::read(take::<1>(&mut b)?[0])?,
            seq: u64::from_le_bytes(take(&mut b)?),
            journal: take(&mut b)?,
            profile: take(&mut b)?,
            actor: take(&mut b)?,
            dns_binding: if bound { Some(take(&mut b)?) } else { None },
        };
        if r.dns_binding == Some(ZERO)
            || r.seq == 0
            || r.phase == Phase::Empty
            || [r.journal, r.profile, r.actor].contains(&ZERO)
        {
            return Err(Error::Storage);
        }
        Ok(r)
    }
    pub fn ticket(self, j: &Journal, nonce: Digest) -> Digest {
        let mut data = self.encode();
        data.extend(sha256(&j.encode()));
        data.extend(nonce);
        sha256(&data)
    }
    pub fn next(self, j: &Journal, who: Digest, admin: bool, action: Action) -> Result<Self> {
        if self.dns_binding.is_some() && matches!(action, Action::Draft(_)) {
            return Err(Error::Conflict);
        }
        if who == ZERO || j.revision == 0 || (!admin && j.owner != who) {
            return Err(Error::Access);
        }
        let journal = sha256(&j.encode());
        let (phase, profile) = match action {
            Action::Draft(p) if who == j.owner && p.bound(j) => (Phase::Draft, p.fingerprint()?),
            Action::Approve(p)
                if admin
                    && p.bound(j)
                    && matches!(self.phase, Phase::Draft | Phase::Approved)
                    && self.journal == journal
                    && self.profile == p.fingerprint()? =>
            {
                (Phase::Approved, self.profile)
            }
            Action::Revoke if matches!(self.phase, Phase::Draft | Phase::Approved) => {
                (Phase::Revoked, self.profile)
            }
            _ => return Err(Error::Access),
        };
        Ok(Self {
            phase,
            seq: self.seq.checked_add(1).ok_or(Error::Conflict)?,
            actor: who,
            dns_binding: self.dns_binding,
            profile,
            journal,
        })
    }
    pub fn allows(self, j: &Journal, p: &Profile, active: Option<Self>) -> bool {
        self.phase == Phase::Approved
            && Some(self) == active
            && self.journal == sha256(&j.encode())
            && p.bound(j)
            && p.fingerprint() == Ok(self.profile)
    }
}

#[cfg(test)]
#[path = "approval_tests.rs"]
pub(crate) mod tests;
