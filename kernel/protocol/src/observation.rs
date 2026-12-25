// SPDX-License-Identifier: GPL-3.0-only
//! VGOB v1. Shared x64 buffered IOCTL codec. No handles, pointers or packet data.
pub const IOCTL: u32 = 0x9c40_e00c;
pub const INPUT: usize = 96;
pub const OUTPUT: usize = 192;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Request {
    pub session: u64,
    pub network: u64,
    pub revision: u64,
    pub last: u64,
    pub deadline: u64,
    pub birth: u64,
    pub pid: u32,
    pub family: u8,
    pub port: u16,
    pub address: [u8; 16],
    pub id: u64,
}

fn number(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}
impl Request {
    pub fn encode(self) -> [u8; INPUT] {
        let mut b = [0; INPUT];
        b[..4].copy_from_slice(b"VGOB");
        b[4] = 1;
        b[6] = if self.id == 0 { 1 } else { 2 };
        for (dst, v) in b[8..56].chunks_exact_mut(8).zip([
            self.session,
            self.network,
            self.revision,
            self.last,
            self.deadline,
            self.birth,
        ]) {
            dst.copy_from_slice(&v.to_le_bytes());
        }
        b[56..60].copy_from_slice(&self.pid.to_le_bytes());
        b[60] = self.family;
        b[61] = 6;
        b[62..64].copy_from_slice(&self.port.to_le_bytes());
        b[64..80].copy_from_slice(&self.address);
        b[80..88].copy_from_slice(&self.id.to_le_bytes());
        b
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        let b: &[u8; INPUT] = b.try_into().ok()?;
        let q = Self {
            session: number(b, 8)?,
            network: number(b, 16)?,
            revision: number(b, 24)?,
            last: number(b, 32)?,
            deadline: number(b, 40)?,
            birth: number(b, 48)?,
            pid: u32::from_le_bytes(b[56..60].try_into().ok()?),
            family: b[60],
            port: u16::from_le_bytes(b[62..64].try_into().ok()?),
            address: b[64..80].try_into().ok()?,
            id: number(b, 80)?,
        };
        if q.pid == 0
            || q.port == 0
            || !matches!(q.family, 4 | 6)
            || q.address == [0; 16]
            || (q.family == 4) != (q.address[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255])
            || [
                q.session, q.network, q.revision, q.last, q.deadline, q.birth,
            ]
            .contains(&0)
            || &q.encode() != b
        {
            return None;
        }
        Some(q)
    }
}

/// A single pair, with a cursor local to this arm. The two WFP handles stay
/// in kernel memory. Return their generation counters scoped to this id.
#[derive(Clone, Copy, Default)]
pub struct Reply {
    pub id: u64,
    pub at: u64,
    pub stage: u64,
    pub local: [u8; 16],
    pub port: u16,
    pub compartment: u32,
    pub endpoint: u64,
    pub flow: u64,
    pub ale_at: u64,
    pub send_at: u64,
    pub bytes: u64,
    pub generation: u64,
}
impl Reply {
    pub fn encode(self, q: Request) -> [u8; OUTPUT] {
        let mut b = [0; OUTPUT];
        b[..INPUT].copy_from_slice(&q.encode());
        b[96..104].copy_from_slice(&self.id.to_le_bytes());
        b[104..112].copy_from_slice(&self.at.to_le_bytes());
        b[112..120].copy_from_slice(&self.stage.to_le_bytes());
        b[120..136].copy_from_slice(&self.local);
        b[136..138].copy_from_slice(&self.port.to_le_bytes());
        b[140..144].copy_from_slice(&self.compartment.to_le_bytes());
        for (dst, v) in b[144..].chunks_exact_mut(8).zip([
            self.endpoint,
            self.flow,
            self.ale_at,
            self.send_at,
            self.bytes,
            self.generation,
        ]) {
            dst.copy_from_slice(&v.to_le_bytes());
        }
        b
    }
    #[allow(dead_code)] // service side
    pub fn decode(b: &[u8], q: Request) -> Option<Self> {
        let b: &[u8; OUTPUT] = b.try_into().ok()?;
        if Request::decode(&b[..INPUT])? != q {
            return None;
        }
        let r = Self {
            id: number(b, 96)?,
            at: number(b, 104)?,
            stage: number(b, 112)?,
            local: b[120..136].try_into().ok()?,
            port: u16::from_le_bytes(b[136..138].try_into().ok()?),
            compartment: u32::from_le_bytes(b[140..144].try_into().ok()?),
            endpoint: number(b, 144)?,
            flow: number(b, 152)?,
            ale_at: number(b, 160)?,
            send_at: number(b, 168)?,
            bytes: number(b, 176)?,
            generation: number(b, 184)?,
        };
        if &r.encode(q) != b
            || r.id == 0
            || r.at.checked_add(3) != Some(q.deadline)
            || (q.id == 0 && r.stage != 0)
            || (q.id != 0 && r.id != q.id)
        {
            return None;
        }
        let valid = match r.stage {
            0 => b[120..].iter().all(|v| *v == 0),
            1 | 2 => {
                r.local != [0; 16]
                    && r.port != 0
                    && r.compartment != 0
                    && r.endpoint != 0
                    && r.flow != 0
                    && r.generation != 0
                    && (r.at..q.deadline).contains(&r.ale_at)
                    && if r.stage == 1 {
                        r.send_at == 0 && r.bytes == 0
                    } else {
                        r.bytes != 0 && (r.ale_at..q.deadline).contains(&r.send_at)
                    }
            }
            _ => false,
        };
        valid.then_some(r)
    }
}
