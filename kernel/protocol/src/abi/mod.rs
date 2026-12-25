// SPDX-License-Identifier: GPL-3.0-only
mod records;
mod response;
mod sha256;
pub use records::{
    AppRecord, EndpointRecord, FlowClass, LinkRecord, Records, decode_records, section_digest,
};
pub use response::{Outcome, Reply, Response, decode_response, encode_response};
pub use sha256::sha256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub id: u64,
    pub revision: u64,
    pub apps: u16,
    pub links: u16,
    pub endpoints: u16,
}
impl Snapshot {
    /// VG-SNAP-1: fixed little-endian fields, no padding. The digest covers exactly these bytes.
    pub fn canonical(&self) -> [u8; 26] {
        let mut b = [0u8; 26];
        b[..4].copy_from_slice(b"VGS1");
        b[4..12].copy_from_slice(&self.id.to_le_bytes());
        b[12..20].copy_from_slice(&self.revision.to_le_bytes());
        b[20..22].copy_from_slice(&self.apps.to_le_bytes());
        b[22..24].copy_from_slice(&self.links.to_le_bytes());
        b[24..26].copy_from_slice(&self.endpoints.to_le_bytes());
        b
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    Capabilities,
    Prepare(Snapshot),
    Commit(u64),
    RevokeAll,
    Renew(u64),
    Status,
    Events { cursor: u64, limit: u32 },
}
impl Command {
    pub fn opcode(self) -> u16 {
        match self {
            Command::Capabilities => 1,
            Command::Prepare(_) => 2,
            Command::Commit(_) => 3,
            Command::RevokeAll => 4,
            Command::Renew(_) => 5,
            Command::Status => 6,
            Command::Events { .. } => 7,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub id: u64,
    pub session: u64,
    pub revision: u64,
    pub network: u64,
    pub command: Command,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Header,
    Length,
    Payload,
    State,
    Access,
}
type Result<T> = core::result::Result<T, Error>;
fn bytes<const N: usize>(b: &[u8], i: usize) -> Result<[u8; N]> {
    b.get(i..i.checked_add(N).ok_or(Error::Length)?)
        .and_then(|v| v.try_into().ok())
        .ok_or(Error::Length)
}
pub fn decode(b: &[u8]) -> Result<Request> {
    let w = |i| bytes(b, i).map(u16::from_le_bytes);
    let d = |i| bytes(b, i).map(u32::from_le_bytes);
    let q = |i| bytes(b, i).map(u64::from_le_bytes);
    if !(48..=65536).contains(&b.len()) || d(12)? as usize != b.len() {
        return Err(Error::Length);
    }
    if b[..4] != *b"VG01" || w(4)? != 1 || w(6)? != 0 || w(10)? != 0 || q(16)? == 0 {
        return Err(Error::Header);
    }
    let (id, session, revision, network) = (q(16)?, q(24)?, q(32)?, q(40)?);
    let op = w(8)?;
    if [session, revision, network]
        .iter()
        .any(|&v| (v == 0) != (op == 1))
    {
        return Err(Error::Header);
    }
    use Command::*;
    let command = match (op, b.len()) {
        (1, 48) => Capabilities,
        (2, n)
            if n >= 104
                && q(48)? > 0
                && q(56)? > revision
                && w(64)? <= 128
                && w(66)? <= 32
                && w(68)? <= 64
                && w(70)? == 0 =>
        {
            let s = Snapshot {
                id: q(48)?,
                revision: q(56)?,
                apps: w(64)?,
                links: w(66)?,
                endpoints: w(68)?,
            };
            if sha256(&s.canonical()) != bytes(b, 72)? {
                return Err(Error::Payload);
            }
            let (a, l, e) = (s.apps as usize, s.links as usize, s.endpoints as usize);
            if n != 104 + a * AppRecord::LEN + l * LinkRecord::LEN + e * EndpointRecord::LEN {
                return Err(Error::Payload);
            }
            decode_records(b, a, l, e)?;
            Prepare(s)
        }
        (3, 56) if q(48)? > 0 => Commit(q(48)?),
        (4, 56) if q(48)? == 0 => RevokeAll,
        (5, 56) if q(48)? > 0 => Renew(q(48)?),
        (6, 48) => Status,
        (7, 64) if (1..=65488).contains(&d(56)?) && d(60)? == 0 => Events {
            cursor: q(48)?,
            limit: d(56)?,
        },
        _ => return Err(Error::Payload),
    };
    Ok(Request {
        id,
        session,
        revision,
        network,
        command,
    })
}

/// The record section of a validated Prepare frame, parsed into owned records.
pub fn prepare_records(b: &[u8]) -> Result<Records> {
    match decode(b)?.command {
        Command::Prepare(s) => {
            decode_records(b, s.apps as usize, s.links as usize, s.endpoints as usize)
        }
        _ => Err(Error::Payload),
    }
}

fn head(r: &Request, b: &mut [u8; 104]) -> Result<(u8, usize)> {
    use Command::*;
    b[..4].copy_from_slice(b"VG01");
    b[4] = 1;
    for (dst, n) in b[16..48]
        .chunks_exact_mut(8)
        .zip([r.id, r.session, r.revision, r.network])
    {
        dst.copy_from_slice(&n.to_le_bytes());
    }
    Ok(match r.command {
        Capabilities => (1, 48),
        Prepare(s) => {
            b[48..56].copy_from_slice(&s.id.to_le_bytes());
            b[56..64].copy_from_slice(&s.revision.to_le_bytes());
            b[64..66].copy_from_slice(&s.apps.to_le_bytes());
            b[66..68].copy_from_slice(&s.links.to_le_bytes());
            b[68..70].copy_from_slice(&s.endpoints.to_le_bytes());
            b[72..104].copy_from_slice(&sha256(&s.canonical()));
            (2, 104)
        }
        Commit(v) | Renew(v) => {
            b[48..56].copy_from_slice(&v.to_le_bytes());
            (if matches!(r.command, Commit(_)) { 3 } else { 5 }, 56)
        }
        RevokeAll => (4, 56),
        Status => (6, 48),
        Events { cursor, limit } => {
            b[48..56].copy_from_slice(&cursor.to_le_bytes());
            b[56..60].copy_from_slice(&limit.to_le_bytes());
            (7, 64)
        }
    })
}

fn finish<'o>(frame: &[u8], out: &'o mut [u8]) -> Result<&'o [u8]> {
    decode(frame)?;
    let dest = out.get_mut(..frame.len()).ok_or(Error::Length)?;
    dest.copy_from_slice(frame);
    Ok(dest)
}

/// A Prepare with a nonempty record section must be encoded with [`encode_prepare`].
pub fn encode(r: Request, out: &mut [u8]) -> Result<&[u8]> {
    if let Command::Prepare(s) = r.command {
        if (s.apps, s.links, s.endpoints) != (0, 0, 0) {
            return Err(Error::Payload);
        }
    }
    let mut b = [0u8; 104];
    let (op, len) = head(&r, &mut b)?;
    b[8] = op;
    b[12..16].copy_from_slice(&(len as u32).to_le_bytes());
    finish(&b[..len], out)
}

pub fn encode_prepare<'o>(r: Request, rec: &Records, out: &'o mut [u8]) -> Result<&'o [u8]> {
    let Command::Prepare(s) = r.command else {
        return Err(Error::Payload);
    };
    if (s.apps as usize, s.links as usize, s.endpoints as usize)
        != (rec.apps.len(), rec.links.len(), rec.endpoints.len())
    {
        return Err(Error::Payload);
    }
    let total = 104 + rec.section_len();
    if total > 65536 {
        return Err(Error::Length);
    }
    let mut b = [0u8; 104];
    let (op, _) = head(&r, &mut b)?;
    b[8] = op;
    b[12..16].copy_from_slice(&(total as u32).to_le_bytes());
    let dest = out.get_mut(..total).ok_or(Error::Length)?;
    dest[..104].copy_from_slice(&b);
    let mut i = 104;
    for a in &rec.apps {
        dest[i..i + AppRecord::LEN].copy_from_slice(&a.canonical());
        i += AppRecord::LEN;
    }
    for l in &rec.links {
        dest[i..i + LinkRecord::LEN].copy_from_slice(&l.canonical());
        i += LinkRecord::LEN;
    }
    for e in &rec.endpoints {
        dest[i..i + EndpointRecord::LEN].copy_from_slice(&e.canonical());
        i += EndpointRecord::LEN;
    }
    decode(dest)?;
    Ok(dest)
}

/// Frame the synchronous result from the session state captured before dispatch.
pub fn transaction_response<'a>(
    request: &Request,
    session: u64,
    revision: u64,
    network: u64,
    outcome: Outcome<'a>,
) -> Response<'a> {
    let revision = match outcome {
        Outcome::Ok(Reply::Committed { revision, .. }) => revision,
        _ => revision,
    };
    Response {
        opcode: request.command.opcode(),
        request_id: request.id,
        session,
        revision,
        network,
        outcome,
    }
}
