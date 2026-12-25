// SPDX-License-Identifier: GPL-3.0-only
//! Explicit lab-only guard.test observation. No automatic probe, fallback,
//! system resolver, admission or shared socket. A matching reply is not proof
//! that other DNS traffic took this path.
use super::{
    STOP, destinations, exact_link, kext, links, policy, route_source, sha256, table_digest, watch,
};
use guard_dns::tunnel::{Observation, Pending, ResolverPath};
use guard_policy::{
    flow::{LinkKey, Role},
    transition::Control,
};
use std::{
    net::{IpAddr, SocketAddr, UdpSocket},
    os::windows::io::AsRawSocket,
    sync::atomic::Ordering,
    time::Duration,
};
use windows_sys::Win32::Networking::WinSock::{
    IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, setsockopt,
};

#[cfg(test)]
mod tests;

#[derive(Clone)]
struct Snapshot {
    epoch: u64,
    digest: [u8; 32],
    tunnel: [LinkKey; 2],
    servers: Vec<ResolverPath>,
    alternate: bool,
}
impl Snapshot {
    fn view(&self) -> Observation<'_> {
        Observation {
            tunnel: self.tunnel.map(Some),
            resolvers: &self.servers,
            alternate_dns: self.alternate,
        }
    }
    fn capture(tunnel: [LinkKey; 2]) -> Option<Self> {
        let epoch = watch::epoch()?;
        let l = links([0; 16])?;
        let table = table_digest()?;
        let settings = policy()?.1;
        let mut bytes = [l.signature, l.dns, table, settings].concat();
        let adapter = exact_link(&l, tunnel[0])?;
        let binding = adapter.link;
        for (i, pair) in destinations().into_iter().enumerate() {
            let key = tunnel[i];
            if key.role != Role::Tunnel
                || key.address.is_ipv6() != (i == 1)
                || exact_link(&l, key)?.link != binding
            {
                return None;
            }
            for dst in pair {
                if route_source(&l, dst, None, Some(key.address), &mut bytes)?? != binding {
                    return None;
                }
            }
        }
        let mut servers = Vec::new();
        for &ip in &adapter.dns {
            let key = tunnel[usize::from(ip.is_ipv6())];
            let mut lookup = |bound| {
                (route_source(&l, ip, bound, Some(key.address), &mut bytes)?? == binding)
                    .then_some(key)
            };
            servers.push(ResolverPath {
                server: SocketAddr::new(ip, 53),
                selected: lookup(None),
                bound: lookup(Some(binding)),
            });
        }
        let alternate = l
            .entries
            .iter()
            .any(|a| a.up && a.link != binding && !a.dns.is_empty());
        let after = links([0; 16])?;
        if after.signature != l.signature
            || after.dns != l.dns
            || table_digest()? != table
            || policy()?.1 != settings
            || watch::epoch() != Some(epoch)
            || STOP.load(Ordering::Acquire)
        {
            return None;
        }
        Some(Self {
            epoch,
            digest: sha256(&bytes),
            tunnel,
            servers,
            alternate,
        })
    }
}

struct Probe {
    peer: SocketAddr,
    id: u16,
    answer: [u8; 4],
    deadline: u64,
}
enum Target {
    Tunnel,
    // Translate the fixture endpoint only in tests. No production loopback exception.
    #[cfg(test)]
    Loopback(SocketAddr),
}
impl Target {
    fn connect(self, key: LinkKey, peer: SocketAddr) -> Option<UdpSocket> {
        let socket = match self {
            Self::Tunnel => {
                let socket = UdpSocket::bind(SocketAddr::new(key.address, 0)).ok()?;
                let (level, option, index) = if peer.is_ipv4() {
                    (IPPROTO_IP, IP_UNICAST_IF, key.index.to_be_bytes())
                } else {
                    (IPPROTO_IPV6, IPV6_UNICAST_IF, key.index.to_ne_bytes())
                };
                // SAFETY: user mode. This call copies a four-byte interface
                // index from a live array. Only this owned socket is affected.
                if unsafe {
                    setsockopt(
                        socket.as_raw_socket() as usize,
                        level,
                        option,
                        index.as_ptr(),
                        4,
                    )
                } != 0
                {
                    return None;
                }
                socket.connect(peer).ok()?;
                if socket.peer_addr().ok()? != peer || socket.local_addr().ok()?.ip() != key.address
                {
                    return None;
                }
                socket
            }
            #[cfg(test)]
            Self::Loopback(server) => {
                // Tests can simulate either logical path over IPv4 loopback.
                assert!(server.ip().is_loopback());
                let socket = UdpSocket::bind((server.ip(), 0)).ok()?;
                socket.connect(server).ok()?;
                socket
            }
        };
        socket.set_nonblocking(true).ok()?;
        Some(socket)
    }
}

const LIMIT: Duration = Duration::from_secs(1);
const POLL: Duration = Duration::from_millis(50);

fn ticks() -> Duration {
    let mut time = 0;
    // SAFETY: user mode. The OS fills one live stack u64 synchronously.
    // Same sleep-inclusive clock as the lease, at subsecond precision.
    unsafe { windows_sys::Win32::System::WindowsProgramming::QueryInterruptTimePrecise(&mut time) };
    Duration::from_micros(time / 10)
}

fn exchange(
    p: Probe,
    target: Target,
    sample: impl FnMut() -> Option<(Control, u64, Snapshot)>,
) -> bool {
    run(p, target, sample, ticks, std::thread::sleep)
}

fn run(
    p: Probe,
    target: Target,
    mut sample: impl FnMut() -> Option<(Control, u64, Snapshot)>,
    clock: impl Fn() -> Duration,
    mut wait: impl FnMut(Duration),
) -> bool {
    // One absolute budget per operation. Slow synchronous snapshots can
    // overrun it, but must never cause a late send or a positive result.
    let start = clock();
    let mut last = start;
    let mut remaining = || {
        let now = clock();
        now.checked_sub(last)?;
        last = now;
        LIMIT
            .checked_sub(now.checked_sub(start)?)
            .filter(|v| !v.is_zero())
    };
    let Some((control, now, first)) = sample() else {
        return false;
    };
    let Some((mut pending, sent)) = Pending::begin(
        &control,
        now,
        p.deadline,
        first.view(),
        p.peer,
        p.id,
        p.answer,
    ) else {
        return false;
    };
    if remaining().is_none() {
        return false;
    }
    let Some(socket) = target.connect(first.tunnel[usize::from(p.peer.is_ipv6())], p.peer) else {
        return false;
    };
    let mut query = p.id.to_be_bytes().to_vec();
    query.extend_from_slice(b"\x01\0\0\x01\0\0\0\0\0\0\x05guard\x04test\0\0\x01\0\x01");
    let mut fresh = || {
        let (c, t, s) = sample()?;
        (s.epoch == first.epoch && s.digest == first.digest).then_some((c, t, s))
    };
    let Some((c, t, before)) = fresh() else {
        return false;
    };
    if !pending.refresh(&c, t, Some(before.view()))
        || remaining().is_none()
        || socket.send(&query).ok() != Some(query.len())
    {
        return false;
    }
    let mut packet = [0; 512];
    // Connected UDP filters the sender. The socket never escapes this operation.
    let (n, source) = loop {
        let Some(left) = remaining() else {
            return false;
        };
        match socket.recv_from(&mut packet) {
            Ok(reply) => break reply,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                wait(left.min(POLL));
                if remaining().is_none() {
                    return false;
                }
                let Some((c, t, current)) = fresh() else {
                    return false;
                };
                if !pending.refresh(&c, t, Some(current.view())) {
                    return false;
                }
            }
            Err(_) => return false,
        }
    };
    if socket.peer_addr().ok() != Some(source) {
        return false;
    }
    // Only the loopback test fixture translates the server address.
    #[cfg(test)]
    let source = if source.ip().is_loopback() {
        p.peer
    } else {
        source
    };
    let Some((c, t, after)) = fresh() else {
        return false;
    };
    pending.finish(&c, t, Some(after.view()), sent, source, &packet[..n]) && remaining().is_some()
}

/// Standalone lab process only. Keep the guard across all observations.
/// An existing service subscription must not be replaced or restarted.
#[must_use = "dropping the subscription invalidates observations"]
pub fn subscribe() -> Option<impl Drop> {
    if watch::epoch().is_some() {
        return None;
    }
    watch::Watch::start()
}

/// Explicit diagnostic for an independently authorized, controlled resolver.
/// Supply the latest trusted control at each read. Requires a live Windows
/// change subscription and an existing tunnel claim. Never starts either.
pub fn observe_marker(
    tunnel: [LinkKey; 2],
    server: IpAddr,
    answer: [u8; 4],
    deadline: u64,
    mut current: impl FnMut() -> Option<Control>,
) -> bool {
    use windows_sys::Win32::Security::Cryptography::{
        BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
    };
    let mut id = [0; 2];
    // SAFETY: system RNG writes exactly two bytes to this live stack buffer.
    if unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            id.as_mut_ptr(),
            2,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    } != 0
    {
        return false;
    }
    let p = Probe {
        peer: SocketAddr::new(server, 53),
        id: u16::from_be_bytes(id),
        answer,
        deadline,
    };
    exchange(p, Target::Tunnel, || {
        let start = kext::interrupt_seconds();
        let control = current()?;
        let window = control.window(start, deadline).ok()?;
        control.check_claim(window, start).ok()?;
        let snapshot = Snapshot::capture(tunnel)?;
        let control = current()?;
        let now = kext::interrupt_seconds();
        control.check_claim(window, now).ok()?;
        (watch::epoch() == Some(snapshot.epoch) && !STOP.load(Ordering::Acquire))
            .then_some((control, now, snapshot))
    })
}

#[cfg(any(test, feature = "lab-dns"))]
pub mod preplan;
