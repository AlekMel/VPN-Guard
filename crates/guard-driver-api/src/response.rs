// SPDX-License-Identifier: GPL-3.0-only
use super::{Error, Result, bytes};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reply<'a> {
    Capabilities {
        build: u32,
        families: u16,
        max_apps: u16,
        max_links: u16,
        max_endpoints: u16,
        max_frame: u32,
        caps: u32,
    },
    Prepared {
        snapshot: u64,
        revision: u64,
        checksum: [u8; 32],
        section_digest: [u8; 32],
    },
    Committed {
        revision: u64,
        revoked: u64,
    },
    Revoked {
        number: u64,
    },
    Renewed {
        deadline: u64,
    },
    Status {
        deadline: u64,
        flags: u32,
    },
    Events {
        next_cursor: u64,
        lost: u32,
        data: &'a [u8],
    },
}
impl Reply<'_> {
    fn opcode(&self) -> u16 {
        match self {
            Reply::Capabilities { .. } => 1,
            Reply::Prepared { .. } => 2,
            Reply::Committed { .. } => 3,
            Reply::Revoked { .. } => 4,
            Reply::Renewed { .. } => 5,
            Reply::Status { .. } => 6,
            Reply::Events { .. } => 7,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome<'a> {
    Ok(Reply<'a>),
    Denied(u32),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Response<'a> {
    pub opcode: u16,
    pub request_id: u64,
    pub session: u64,
    pub revision: u64,
    pub network: u64,
    pub outcome: Outcome<'a>,
}

pub fn decode_response(b: &[u8]) -> Result<Response<'_>> {
    let w = |i| bytes(b, i).map(u16::from_le_bytes);
    let d = |i| bytes(b, i).map(u32::from_le_bytes);
    let q = |i| bytes(b, i).map(u64::from_le_bytes);
    if !(48..=65536).contains(&b.len()) || d(12)? as usize != b.len() {
        return Err(Error::Length);
    }
    let op = w(8)?;
    if b[..4] != *b"VG01"
        || w(4)? != 1
        || w(6)? != 0
        || w(10)? != 1
        || !(1..=7).contains(&op)
        || q(16)? == 0
        || q(24)? == 0
        || q(40)? == 0
        || (q(32)? == 0 && ![1, 6].contains(&op))
    {
        return Err(Error::Header);
    }
    let status = d(48).map_err(|_| Error::Payload)?;
    let outcome = if status == 0 {
        Outcome::Ok(match (op, b.len()) {
            (1, 72)
                if d(52)? == 0x0001_0000
                    && (1..=3).contains(&w(56)?)
                    && (1..=128).contains(&w(58)?)
                    && (1..=32).contains(&w(60)?)
                    && (1..=64).contains(&w(62)?)
                    && (48..=65536).contains(&d(64)?)
                    && d(68)? <= 1 =>
            {
                Reply::Capabilities {
                    build: d(52)?,
                    families: w(56)?,
                    max_apps: w(58)?,
                    max_links: w(60)?,
                    max_endpoints: w(62)?,
                    max_frame: d(64)?,
                    caps: d(68)?,
                }
            }
            (2, 132) if q(52)? > 0 && q(60)? > q(32)? => Reply::Prepared {
                snapshot: q(52)?,
                revision: q(60)?,
                checksum: bytes(b, 68)?,
                section_digest: bytes(b, 100)?,
            },
            (3, 68) if q(52)? > 0 && q(52)? == q(32)? => Reply::Committed {
                revision: q(52)?,
                revoked: q(60)?,
            },
            (4, 60) if q(52)? > 0 => Reply::Revoked { number: q(52)? },
            (5, 60) if q(52)? > 0 => Reply::Renewed { deadline: q(52)? },
            (6, 64) if d(60)? <= 3 && ((d(60)? & 1 != 0) == (q(52)? != 0)) => Reply::Status {
                deadline: q(52)?,
                flags: d(60)?,
            },
            (7, n) if n >= 68 && d(64)? <= 65468 && d(64)? as usize == n - 68 => Reply::Events {
                next_cursor: q(52)?,
                lost: d(60)?,
                data: &b[68..],
            },
            _ => return Err(Error::Payload),
        })
    } else {
        if b.len() != 52 || !(1..=5).contains(&status) {
            return Err(Error::Payload);
        }
        Outcome::Denied(status)
    };
    Ok(Response {
        opcode: op,
        request_id: q(16)?,
        session: q(24)?,
        revision: q(32)?,
        network: q(40)?,
        outcome,
    })
}

pub fn encode_response<'o>(r: &Response<'_>, out: &'o mut [u8]) -> Result<&'o [u8]> {
    let mut b = [0u8; 132];
    b[..4].copy_from_slice(b"VG01");
    b[4] = 1;
    b[8..10].copy_from_slice(&r.opcode.to_le_bytes());
    b[10] = 1;
    for (dst, n) in
        b[16..48]
            .chunks_exact_mut(8)
            .zip([r.request_id, r.session, r.revision, r.network])
    {
        dst.copy_from_slice(&n.to_le_bytes());
    }
    let len = match &r.outcome {
        Outcome::Denied(code) => {
            if !(1..=5).contains(code) {
                return Err(Error::Payload);
            }
            b[48..52].copy_from_slice(&code.to_le_bytes());
            52
        }
        Outcome::Ok(reply) => {
            if reply.opcode() != r.opcode {
                return Err(Error::Payload);
            }
            match reply {
                Reply::Capabilities {
                    build,
                    families,
                    max_apps,
                    max_links,
                    max_endpoints,
                    max_frame,
                    caps,
                } => {
                    b[52..56].copy_from_slice(&build.to_le_bytes());
                    b[56..58].copy_from_slice(&families.to_le_bytes());
                    b[58..60].copy_from_slice(&max_apps.to_le_bytes());
                    b[60..62].copy_from_slice(&max_links.to_le_bytes());
                    b[62..64].copy_from_slice(&max_endpoints.to_le_bytes());
                    b[64..68].copy_from_slice(&max_frame.to_le_bytes());
                    b[68..72].copy_from_slice(&caps.to_le_bytes());
                    72
                }
                Reply::Prepared {
                    snapshot,
                    revision,
                    checksum,
                    section_digest,
                } => {
                    b[52..60].copy_from_slice(&snapshot.to_le_bytes());
                    b[60..68].copy_from_slice(&revision.to_le_bytes());
                    b[68..100].copy_from_slice(checksum);
                    b[100..132].copy_from_slice(section_digest);
                    132
                }
                Reply::Committed { revision, revoked } => {
                    b[52..60].copy_from_slice(&revision.to_le_bytes());
                    b[60..68].copy_from_slice(&revoked.to_le_bytes());
                    68
                }
                Reply::Revoked { number } => {
                    b[52..60].copy_from_slice(&number.to_le_bytes());
                    60
                }
                Reply::Renewed { deadline } => {
                    b[52..60].copy_from_slice(&deadline.to_le_bytes());
                    60
                }
                Reply::Status { deadline, flags } => {
                    b[52..60].copy_from_slice(&deadline.to_le_bytes());
                    b[60..64].copy_from_slice(&flags.to_le_bytes());
                    64
                }
                Reply::Events {
                    next_cursor,
                    lost,
                    data,
                } => {
                    if data.len() > 65468 {
                        return Err(Error::Length);
                    }
                    b[52..60].copy_from_slice(&next_cursor.to_le_bytes());
                    b[60..64].copy_from_slice(&lost.to_le_bytes());
                    b[64..68].copy_from_slice(&(data.len() as u32).to_le_bytes());
                    let total = 68 + data.len();
                    b[12..16].copy_from_slice(&(total as u32).to_le_bytes());
                    let dest = out.get_mut(..total).ok_or(Error::Length)?;
                    dest[..68].copy_from_slice(&b[..68]);
                    dest[68..].copy_from_slice(data);
                    decode_response(dest)?;
                    return Ok(dest);
                }
            }
        }
    };
    b[12..16].copy_from_slice(&(len as u32).to_le_bytes());
    let frame = &b[..len];
    decode_response(frame)?;
    let dest = out.get_mut(..len).ok_or(Error::Length)?;
    dest.copy_from_slice(frame);
    Ok(dest)
}
