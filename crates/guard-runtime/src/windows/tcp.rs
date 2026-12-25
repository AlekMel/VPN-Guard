// SPDX-License-Identifier: GPL-3.0-only
//! A TCP bind observation can veto a plan. It cannot prove a WFP endpoint.
use super::*;
use std::{
    mem::offset_of,
    net::{IpAddr, SocketAddr},
};
use windows_sys::Win32::{
    NetworkManagement::IpHelper::*,
    Networking::WinSock::{AF_INET, AF_INET6},
};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Row {
    pub pid: u32,
    local: SocketAddr,
    pub(super) peer: SocketAddr,
    created: i64,
    established: bool,
}
impl Row {
    pub fn digest(self) -> [u8; 32] {
        let mut bytes = self.pid.to_le_bytes().to_vec();
        bytes.extend(self.created.to_le_bytes());
        for addr in [self.local, self.peer] {
            match addr.ip() {
                IpAddr::V4(v) => bytes.extend(v.octets()),
                IpAddr::V6(v) => bytes.extend(v.octets()),
            }
            bytes.extend(addr.port().to_be_bytes());
        }
        sha256(&bytes)
    }
}
fn port(v: u32) -> u16 {
    u16::from_be(v as u16)
}

pub(super) fn table(v6: bool) -> Option<Vec<Row>> {
    let family = if v6 { AF_INET6 } else { AF_INET };
    let mut len = 16384u32;
    for _ in 0..3 {
        if !(4..=4_194_304).contains(&len) {
            return None;
        }
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        let capacity = len;
        // SAFETY: user mode. Synchronous output into aligned owned storage of
        // at least len bytes. No Windows pointer outlives the call.
        match unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr().cast(),
                &mut len,
                0,
                family.into(),
                TCP_TABLE_OWNER_MODULE_CONNECTIONS,
                0,
            )
        } {
            ERROR_INSUFFICIENT_BUFFER => continue,
            0 if len <= capacity => {}
            _ => return None,
        }
        let count = buf[0] as u32 as usize;
        macro_rules! rows {
            ($table:ty, $row:ty) => {{
                let start = offset_of!($table, table);
                if start.checked_add(count.checked_mul(size_of::<$row>())?)? > len as usize {
                    return None;
                }
                // SAFETY: Windows x64 user mode. The matching SDK table offset
                // includes padding. Both row types are integer-only, aligned to
                // 8, range checked above, borrowed only until copied below.
                unsafe {
                    std::slice::from_raw_parts(buf.as_ptr().byte_add(start).cast::<$row>(), count)
                }
            }};
        }
        return Some(if v6 {
            rows!(MIB_TCP6TABLE_OWNER_MODULE, MIB_TCP6ROW_OWNER_MODULE)
                .iter()
                .map(|r| Row {
                    local: SocketAddr::new(r.ucLocalAddr.into(), port(r.dwLocalPort)),
                    peer: SocketAddr::new(r.ucRemoteAddr.into(), port(r.dwRemotePort)),
                    pid: r.dwOwningPid,
                    created: r.liCreateTimestamp,
                    established: r.dwState == MIB_TCP_STATE_ESTAB as u32
                        && r.dwLocalScopeId == 0
                        && r.dwRemoteScopeId == 0,
                })
                .collect()
        } else {
            rows!(MIB_TCPTABLE_OWNER_MODULE, MIB_TCPROW_OWNER_MODULE)
                .iter()
                .map(|r| Row {
                    local: SocketAddr::new(r.dwLocalAddr.to_ne_bytes().into(), port(r.dwLocalPort)),
                    peer: SocketAddr::new(
                        r.dwRemoteAddr.to_ne_bytes().into(),
                        port(r.dwRemotePort),
                    ),
                    pid: r.dwOwningPid,
                    created: r.liCreateTimestamp,
                    established: r.dwState == MIB_TCP_STATE_ESTAB as u32,
                })
                .collect()
        });
    }
    None
}

pub(super) fn stamp(
    rows: &[Row],
    pid: u32,
    birth: u64,
    local: SocketAddr,
    peer: SocketAddr,
) -> Option<[u8; 32]> {
    let mut matches = rows.iter().filter(|r| r.local == local && r.peer == peer);
    let r = matches.next()?;
    if matches.next().is_some()
        || !r.established
        || pid == 0
        || pid != r.pid
        || birth == 0
        || u64::try_from(r.created).ok()? < birth
        || local.is_ipv4() != peer.is_ipv4()
        || [local, peer].iter().any(|a| {
            a.port() == 0
                || a.ip().is_loopback()
                || a.ip().is_multicast()
                || a.ip().is_unspecified()
                || match a.ip() {
                    IpAddr::V4(v) => v.is_link_local() || v.is_broadcast(),
                    IpAddr::V6(v) => v.is_unicast_link_local() || v.to_ipv4_mapped().is_some(),
                }
        })
    {
        return None;
    }
    Some(r.digest())
}

// A profile supplies no local port. Never pick the first parallel connection.
pub(super) fn select(
    rows: &[Row],
    pid: u32,
    birth: u64,
    peer: SocketAddr,
) -> Option<(SocketAddr, [u8; 32])> {
    let mut candidates = rows
        .iter()
        .filter(|r| r.established && r.pid == pid && r.peer == peer);
    let local = candidates.next()?.local;
    if candidates.next().is_some() {
        return None;
    }
    Some((local, stamp(rows, pid, birth, local, peer)?))
}

pub(super) fn established() -> Option<Vec<Row>> {
    let mut rows = table(false)?;
    rows.extend(table(true)?);
    rows.retain(|r| r.established);
    rows.sort_unstable();
    Some(rows)
}

#[test]
fn duplicate_or_reused_tuple_cannot_pin_the_carrier() {
    assert_eq!(port(0xbb01), 443);
    for (local, peer) in [
        ("192.0.2.1:1234", "198.51.100.1:443"),
        ("[2001:db8::1]:1234", "[2001:db8::2]:443"),
    ] {
        let row = Row {
            pid: 42,
            created: 31,
            local: local.parse().unwrap(),
            peer: peer.parse().unwrap(),
            established: true,
        };
        let check = |rows: &[Row]| stamp(rows, 42, 30, row.local, row.peer);
        assert!(check(&[row]).is_some());
        assert_eq!(
            select(&[row], 42, 30, row.peer),
            Some((row.local, row.digest()))
        );
        let mut second = row;
        second.local.set_port(1235);
        assert!(select(&[row, second], 42, 30, row.peer).is_none());
        assert!(select(&[row], 43, 30, row.peer).is_none());
        assert!(select(&[row], 42, 32, row.peer).is_none());
        assert!(check(&[]).is_none());
        assert!(check(&[row, Row { pid: 43, ..row }]).is_none());
        for bad in [
            Row { pid: 43, ..row },
            Row { created: 29, ..row },
            Row {
                established: false,
                ..row
            },
            Row {
                peer: row.local,
                ..row
            },
        ] {
            assert!(check(&[bad]).is_none());
        }
        assert_ne!(check(&[row]), check(&[Row { created: 32, ..row }]));
    }
}
#[test]
#[ignore = "read-only Windows IP Helper integration"]
fn read_both_tcp_tables_without_opening_a_socket() {
    assert!(established().is_some());
}
