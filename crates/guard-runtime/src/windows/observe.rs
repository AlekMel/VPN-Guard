// SPDX-License-Identifier: GPL-3.0-only
//! Passive inventory has no network I/O. The separate dns adapter requires explicit invocation.
use super::*;
pub mod adapter_hints;
pub mod dns;
use crate::network::{Network, Pair, Tracker, Wifi};
use guard_dns::{PolicyHint, yandex};
use guard_policy::flow::{LinkKey, Protocol, Role};
use guard_vpn::monitor::{Binding, Path, Snapshot, classify};
use std::net::{IpAddr, SocketAddr};
use windows_sys::Win32::{
    NetworkManagement::{IpHelper::*, Ndis::*},
    Networking::WinSock::*,
    System::{Diagnostics::ToolHelp::*, Registry::*},
};

fn policy_value(name: &str) -> Option<Option<String>> {
    let path = wide(r"SOFTWARE\Policies\YandexBrowser");
    let mut value = [0u16; 2048];
    let mut len = size_of::<[u16; 2048]>() as u32;
    // SAFETY: user mode. Read only the 64-bit machine policy. UTF-16 buffers
    // are live through the synchronous call and the byte count is checked.
    let result = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            path.as_ptr(),
            wide(name).as_ptr(),
            RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
            null_mut(),
            value.as_mut_ptr().cast(),
            &mut len,
        )
    };
    match result {
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Some(None),
        0 if len >= 2 && len % 2 == 0 => {
            let s = value.get(..len as usize / 2)?.strip_suffix(&[0])?;
            if s.contains(&0) {
                return None;
            }
            Some(Some(String::from_utf16(s).ok()?))
        }
        _ => None,
    }
}
fn policy() -> Option<(PolicyHint, [u8; 32])> {
    let mode = policy_value("DnsOverHttpsMode")?;
    let template = policy_value("DnsOverHttpsTemplates")?;
    let hint = yandex(mode.as_deref(), template.as_deref());
    let mut data = Vec::new();
    for v in [mode, template] {
        data.push(u8::from(v.is_some()));
        data.extend(sha256(v.unwrap_or_default().as_bytes()));
    }
    Some((hint, sha256(&data)))
}
fn processes() -> Option<(u8, [u8; 32])> {
    // SAFETY: user mode. The snapshot and process handles have one owner.
    // Read names, PID and creation times only. No command lines or paths.
    unsafe {
        let h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if h == INVALID_HANDLE_VALUE {
            return None;
        }
        let h = Handle(h);
        let mut row: PROCESSENTRY32W = zeroed();
        row.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(h.0, &mut row);
        let mut seen = 0;
        let mut ids = Vec::new();
        let mut handles = Vec::new();
        while ok != 0 {
            let name = String::from_utf16_lossy(&row.szExeFile);
            let bit = match name.trim_end_matches('\0').to_ascii_lowercase().as_str() {
                "xray.exe" => 1,
                "sing-box.exe" => 2,
                "browser.exe" => 4,
                _ => 0,
            };
            if bit != 0 {
                seen |= bit;
                let p = OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
                    0,
                    row.th32ProcessID,
                );
                if p == 0 {
                    return None;
                }
                let p = Handle(p);
                let (mut birth, mut exit, mut kernel, mut user) =
                    (zeroed(), zeroed(), zeroed(), zeroed());
                if GetProcessTimes(p.0, &mut birth, &mut exit, &mut kernel, &mut user) == 0
                    || (birth.dwHighDateTime == 0 && birth.dwLowDateTime == 0)
                {
                    return None;
                }
                handles.push(p);
                ids.push((
                    bit,
                    row.th32ProcessID,
                    birth.dwHighDateTime,
                    birth.dwLowDateTime,
                ));
            }
            ok = Process32NextW(h.0, &mut row);
        }
        if GetLastError() != ERROR_NO_MORE_FILES {
            return None;
        }
        ids.sort_unstable();
        let mut bytes = Vec::new();
        let sockets = if seen & 3 != 0 {
            tcp::established()?
        } else {
            Vec::new()
        };
        for (bit, pid, hi, lo) in ids {
            bytes.push(bit);
            bytes.extend(pid.to_le_bytes());
            bytes.extend(hi.to_le_bytes());
            bytes.extend(lo.to_le_bytes());
            if bit <= 2 {
                let mut connections = Vec::new();
                let start = sockets.partition_point(|s| s.pid < pid);
                for socket in sockets[start..].iter().take_while(|s| s.pid == pid) {
                    connections.extend(socket.digest());
                }
                bytes.extend(sha256(&connections));
            }
        }
        if handles
            .iter()
            .any(|h| WaitForSingleObject(h.0, 0) != WAIT_TIMEOUT)
        {
            return None;
        }
        Some((seen, sha256(&bytes)))
    }
}
struct Adapter {
    link: Binding,
    up: bool,
    dns: Vec<IpAddr>,
    addresses: Vec<(IpAddr, u8)>,
}
struct Links {
    entries: Vec<Adapter>,
    signature: [u8; 32],
    dns: [u8; 32],
}
fn links(selected: [u8; 16]) -> Option<Links> {
    let mut len = 16384;
    for _ in 0..3 {
        if !(1..=4_194_304).contains(&len) {
            return None;
        }
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        let flags = GAA_FLAG_SKIP_ANYCAST
            | GAA_FLAG_SKIP_MULTICAST
            | GAA_FLAG_SKIP_FRIENDLY_NAME
            | GAA_FLAG_INCLUDE_ALL_INTERFACES;
        // SAFETY: Windows x64 user mode. Aligned live buffer owns the linked
        // lists and socket addresses. Only copied values leave this scope.
        unsafe {
            let mut p = buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
            match GetAdaptersAddresses(AF_UNSPEC as u32, flags, null(), p, &mut len) {
                ERROR_BUFFER_OVERFLOW => continue,
                0 => {}
                _ => return None,
            }
            let compartment = GetCurrentThreadCompartmentId();
            let mut entries = vec![];
            let mut signatures = vec![];
            let mut servers = vec![];
            while let Some(row) = p.as_ref() {
                p = row.Next;
                let mut iface: MIB_IF_ROW2 = zeroed();
                iface.InterfaceLuid = row.Luid;
                if GetIfEntry2(&mut iface) != 0 {
                    return None;
                }
                let guid =
                    std::mem::transmute::<windows_sys::core::GUID, [u8; 16]>(iface.InterfaceGuid);
                let link = Binding {
                    guid,
                    luid: row.Luid.Value,
                    index: iface.InterfaceIndex,
                    compartment,
                    kind: row.IfType,
                };
                if !link.valid()
                    || iface.Type != link.kind
                    || iface.OperStatus != row.OperStatus
                    || iface.InterfaceLuid.Value != link.luid
                {
                    return None;
                }
                let up = row.OperStatus == IfOperStatusUp;
                let mut bytes = guid.to_vec();
                bytes.extend(link.luid.to_le_bytes());
                bytes.extend(link.index.to_le_bytes());
                bytes.extend(compartment.to_le_bytes());
                bytes.extend(link.kind.to_le_bytes());
                bytes.push(u8::from(up));
                bytes.extend(row.Ipv4Metric.to_le_bytes());
                bytes.extend(row.Ipv6Metric.to_le_bytes());
                bytes.extend(std::mem::transmute::<windows_sys::core::GUID, [u8; 16]>(
                    row.NetworkGuid,
                ));
                let mut addresses = Vec::new();
                let mut addr = row.FirstUnicastAddress;
                while let Some(a) = addr.as_ref() {
                    bytes.push(a.OnLinkPrefixLength);
                    let raw = socket_bytes(a.Address)?;
                    let preferred = a.DadState == IpDadStatePreferred
                        && a.ValidLifetime != 0
                        && a.PreferredLifetime != 0;
                    bytes.push(u8::from(preferred));
                    bytes.push(raw.len() as u8);
                    bytes.extend(&raw);
                    if preferred {
                        addresses.push((parse_ip(&raw)?, a.OnLinkPrefixLength));
                    }
                    addr = a.Next
                }
                signatures.push(sha256(&bytes));
                let mut d = row.FirstDnsServerAddress;
                let mut dns = guid.to_vec();
                let mut resolvers = Vec::new();
                while let Some(r) = d.as_ref() {
                    let address = socket_bytes(r.Address)?;
                    if resolvers.len() >= 16 {
                        return None;
                    }
                    resolvers.push(parse_ip(&address)?);
                    dns.push(address.len() as u8);
                    dns.extend(address);
                    d = r.Next
                }
                if dns.len() > 16 {
                    servers.push(sha256(&dns))
                }
                entries.push(Adapter {
                    link,
                    up,
                    dns: resolvers,
                    addresses,
                });
            }
            signatures.sort_unstable();
            servers.sort_unstable();
            let mut bytes = selected.to_vec();
            bytes.extend(signatures.concat());
            return Some(Links {
                entries,
                signature: sha256(&bytes),
                dns: sha256(&servers.concat()),
            });
        }
    }
    None
}
// SAFETY: caller supplies an IP Helper address whose backing buffer is still alive.
unsafe fn socket_bytes(socket: SOCKET_ADDRESS) -> Option<Vec<u8>> {
    if socket.lpSockaddr.is_null() || !matches!(socket.iSockaddrLength, 16 | 28) {
        return None;
    }
    // SAFETY: user mode. Address length checked for IPv4/IPv6. Copy only IP bytes.
    unsafe {
        let p = socket.lpSockaddr;
        match ((*p).sa_family, socket.iSockaddrLength) {
            (AF_INET, 16) => Some(
                (*p.cast::<SOCKADDR_IN>())
                    .sin_addr
                    .S_un
                    .S_addr
                    .to_ne_bytes()
                    .to_vec(),
            ),
            (AF_INET6, 28) => Some((*p.cast::<SOCKADDR_IN6>()).sin6_addr.u.Byte.to_vec()),
            _ => None,
        }
    }
}
fn parse_ip(raw: &[u8]) -> Option<IpAddr> {
    Some(match raw.len() {
        4 => IpAddr::from(<[u8; 4]>::try_from(raw).ok()?),
        _ => IpAddr::from(<[u8; 16]>::try_from(raw).ok()?),
    })
}
fn ip(a: SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: user mode, match the initialized family tag from IP Helper.
    unsafe {
        match a.si_family {
            AF_INET => Some(IpAddr::from(a.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes())),
            AF_INET6 => Some(IpAddr::from(a.Ipv6.sin6_addr.u.Byte)),
            _ => None,
        }
    }
}
// A changed route outside the sample destinations must still invalidate the
// observation. Ignore volatile ages, keep prefix, source interface and next hop.
fn table_digest() -> Option<[u8; 32]> {
    // SAFETY: user mode. Read NumEntries initialized rows before releasing the
    // API-owned allocation exactly once, including on an unsupported family.
    unsafe {
        let mut table = null_mut();
        if GetIpForwardTable2(AF_UNSPEC, &mut table) != 0 || table.is_null() {
            return None;
        }
        let result = (|| {
            let count = (*table).NumEntries as usize;
            if count > 65536 {
                return None;
            }
            let rows = std::slice::from_raw_parts(
                std::ptr::addr_of!((*table).Table).cast::<MIB_IPFORWARD_ROW2>(),
                count,
            );
            let mut hashes = Vec::with_capacity(count);
            for row in rows {
                if row.ValidLifetime == 0 {
                    continue;
                }
                let mut b = row.InterfaceLuid.Value.to_le_bytes().to_vec();
                b.extend(row.InterfaceIndex.to_le_bytes());
                b.extend(row.Metric.to_le_bytes());
                b.extend(row.Protocol.to_le_bytes());
                b.push(row.DestinationPrefix.PrefixLength);
                for addr in [ip(row.DestinationPrefix.Prefix)?, ip(row.NextHop)?] {
                    match addr {
                        IpAddr::V4(a) => {
                            b.push(4);
                            b.extend(a.octets())
                        }
                        IpAddr::V6(a) => {
                            b.push(6);
                            b.extend(a.octets())
                        }
                    }
                }
                hashes.push(sha256(&b))
            }
            hashes.sort_unstable();
            Some(sha256(&hashes.concat()))
        })();
        FreeMibTable(table.cast());
        result
    }
}
fn route(
    links: &Links,
    dst: IpAddr,
    bound: Option<Binding>,
    data: &mut Vec<u8>,
) -> Option<Option<Binding>> {
    route_source(links, dst, bound, None, data)
}
fn route_source(
    links: &Links,
    dst: IpAddr,
    bound: Option<Binding>,
    expected: Option<IpAddr>,
    data: &mut Vec<u8>,
) -> Option<Option<Binding>> {
    // SAFETY: synchronous user-mode table lookups, no sockets or DNS. Input tag
    // matches the initialized address, output rows are used only on success.
    unsafe {
        let mut target: SOCKADDR_INET = zeroed();
        match dst {
            IpAddr::V4(a) => {
                target.Ipv4.sin_family = AF_INET;
                target.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(a.octets());
            }
            IpAddr::V6(a) => {
                target.Ipv6.sin6_family = AF_INET6;
                target.Ipv6.sin6_addr.u.Byte = a.octets();
            }
        }
        let mut index = 0;
        let missing = |rc| {
            matches!(
                rc,
                ERROR_NOT_FOUND | ERROR_NETWORK_UNREACHABLE | ERROR_HOST_UNREACHABLE
            )
        };
        if let Some(b) = bound {
            index = b.index
        } else {
            let rc = GetBestInterfaceEx((&target as *const SOCKADDR_INET).cast(), &mut index);
            if missing(rc) {
                data.push(0);
                return Some(None);
            }
            if rc != 0 || index == 0 {
                return None;
            }
        }
        let mut row: MIB_IPFORWARD_ROW2 = zeroed();
        let mut src = zeroed();
        let rc = GetBestRoute2(null(), index, null(), &target, 0, &mut row, &mut src);
        if missing(rc) {
            data.push(0);
            return Some(None);
        }
        if rc != 0 || row.InterfaceIndex != index || row.ValidLifetime == 0 || row.Loopback != 0 {
            return None;
        }
        let adapter = links
            .entries
            .iter()
            .find(|a| a.up && a.link.luid == row.InterfaceLuid.Value && a.link.index == index)?;
        if bound.is_some_and(|b| b != adapter.link) {
            return None;
        }
        let source = ip(src)?;
        if expected.is_some_and(|ip| ip != source) {
            return None;
        }
        if source.is_ipv4() != dst.is_ipv4() || source.is_unspecified() || source.is_loopback() {
            return None;
        }
        data.push(1);
        data.extend(adapter.link.guid);
        data.extend(row.InterfaceLuid.Value.to_le_bytes());
        data.extend(row.Metric.to_le_bytes());
        data.push(row.DestinationPrefix.PrefixLength);
        for address in [source, ip(row.NextHop)?, ip(row.DestinationPrefix.Prefix)?] {
            match address {
                IpAddr::V4(a) => data.extend(a.octets()),
                IpAddr::V6(a) => data.extend(a.octets()),
            }
        }
        Some(Some(adapter.link))
    }
}
// A forced route alone says nothing about the path a system resolver
// would choose. Reject scoped/ambiguous targets rather than guessing a zone.
fn resolvers_match(
    link: Binding,
    servers: &[IpAddr],
    mut lookup: impl FnMut(IpAddr, Option<Binding>) -> Option<Binding>,
) -> bool {
    !servers.is_empty()
        && servers.iter().all(|&ip| {
            !ip.is_loopback()
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && match ip {
                    IpAddr::V4(v) => !v.is_broadcast() && !v.is_link_local(),
                    IpAddr::V6(v) => !v.is_unicast_link_local() && v.to_ipv4_mapped().is_none(),
                }
                && lookup(ip, None) == Some(link)
                && lookup(ip, Some(link)) == Some(link)
        })
}
fn family(
    links: &Links,
    pair: [IpAddr; 2],
    bound: Option<Binding>,
    data: &mut Vec<u8>,
) -> (Path, Option<Binding>) {
    let [a, b] = pair.map(|dst| route(links, dst, bound, data));
    let (Some(a), Some(b)) = (a, b) else {
        return (Path::Unknown, None);
    };
    let path = classify(a, b);
    (path, a.filter(|_| path == Path::Virtual))
}
fn destinations() -> [[IpAddr; 2]; 2] {
    let v4 = [
        IpAddr::from([192, 0, 2, 1]),
        IpAddr::from([198, 51, 100, 1]),
    ];
    let v6 = [
        IpAddr::from([0x2001u16, 0xdb8, 0, 0, 0, 0, 0, 1]),
        IpAddr::from([0x2001u16, 0xdb8, 0xabcd, 0, 0, 0, 0, 1]),
    ];
    [v4, v6]
}

fn exact_link(links: &Links, key: LinkKey) -> Option<&Adapter> {
    let mut found = links
        .entries
        .iter()
        .filter(|a| a.up && a.addresses.iter().any(|(ip, _)| *ip == key.address));
    let a = found.next()?;
    let b = a.link;
    if found.next().is_some()
        || !b.valid()
        || key.scope != 0
        || b.guid != key.device.to_le_bytes()
        || b.luid != key.luid
        || b.index != key.index
        || b.compartment != key.compartment
        || !a.addresses.contains(&(key.address, key.prefix))
        || match key.role {
            Role::Tunnel => !b.virtual_candidate(),
            Role::Physical => !matches!(b.kind, IF_TYPE_ETHERNET_CSMACD | IF_TYPE_IEEE80211),
        }
    {
        return None;
    }
    Some(a)
}

// This is an observation of OS DNS settings and route choices. The profile's
// qualified DNS digest is separate and still needs independent attestation.
type ProfileRoutes = ([u8; 32], [u8; 32], Option<[IpAddr; 2]>);
pub(super) fn profile_routes(profile: &approval::Profile, source: IpAddr) -> Option<ProfileRoutes> {
    let l = links([0; 16])?;
    let unique = |device: u128| {
        let mut rows = l
            .entries
            .iter()
            .filter(|a| a.up && a.link.guid == device.to_le_bytes());
        let a = rows.next()?;
        rows.next().is_none().then_some(a)
    };
    let physical = unique(profile.physical)?;
    let tun = unique(profile.tun)?;
    if !matches!(
        physical.link.kind,
        IF_TYPE_ETHERNET_CSMACD | IF_TYPE_IEEE80211
    ) || !tun.link.virtual_candidate()
        || !physical.addresses.iter().any(|(a, _)| *a == source)
        || l.entries.iter().any(|a| {
            a.up && ((a.link != tun.link && !a.dns.is_empty())
                || (a.link != physical.link && a.addresses.iter().any(|(ip, _)| *ip == source)))
        })
    {
        return None;
    }
    let mut paths = l.signature.to_vec();
    paths.extend(table_digest()?);
    if route_source(&l, profile.peer.ip(), None, Some(source), &mut paths)?? != physical.link {
        return None;
    }
    for pair in destinations() {
        for dst in pair {
            if !tun
                .addresses
                .iter()
                .any(|(ip, _)| ip.is_ipv4() == dst.is_ipv4())
                || route(&l, dst, None, &mut paths)?? != tun.link
            {
                return None;
            }
        }
    }
    let mut dns = l.dns.to_vec();
    dns.extend(policy()?.1);
    if !resolvers_match(tun.link, &tun.dns, |ip, bound| {
        route(&l, ip, bound, &mut dns).flatten()
    }) {
        return None;
    }
    // Keep diagnostics for legacy configurations. DNP1 needs exactly two
    // resolvers from this same route-checked snapshot, independent of order.
    let pair = <[IpAddr; 2]>::try_from(tun.dns.as_slice())
        .ok()
        .map(|mut pair| {
            pair.sort_unstable();
            pair
        });
    Some((sha256(&paths), sha256(&dns), pair))
}

// Only a veto. profile_routes already bound the physical GUID and source.
pub(super) fn carrier_link(key: LinkKey) -> Option<()> {
    (key.role == Role::Physical).then_some(())?;
    exact_link(&links([0; 16])?, key)?;
    Some(())
}

// Negative evidence only. Windows process creation and TCP bind timestamps
// are FILETIME, independent of both driver process keys and lease seconds.
pub(super) fn local_stamp(
    p: guard_vpn::admission::Plan<'_>,
    pins: &mut instance::Pins,
) -> Option<[u8; 32]> {
    let epoch = watch::epoch()?;
    let c = p.carrier;
    if !c.outbound || c.peer.protocol != Protocol::Tcp || c.link.role != Role::Physical {
        return None;
    }
    let mut bytes = epoch.to_le_bytes().to_vec();
    pins.check(p)?;
    let mut handles = Vec::new();
    for id in [c.owner, p.owner, p.tun[0].creator, p.tun[1].creator] {
        let h = kext::identify(id.process.pid, id.image.path, sha256(id.principal.sid))?;
        if h.session() != id.principal.session {
            return None;
        }
        bytes.extend(h.created().to_le_bytes());
        handles.push(h);
    }
    bytes.extend(tcp::stamp(
        &tcp::table(c.peer.ip.is_ipv6())?,
        c.owner.process.pid,
        handles[0].created(),
        SocketAddr::new(c.link.address, c.source_port),
        SocketAddr::new(c.peer.ip, c.peer.port),
    )?);
    let links = links([0; 16])?;
    bytes.extend(links.signature);
    bytes.extend(links.dns);
    bytes.extend(policy()?.1);
    bytes.extend(table_digest()?);
    let physical = exact_link(&links, c.link)?.link;
    if route_source(&links, c.peer.ip, None, Some(c.link.address), &mut bytes)?? != physical {
        return None;
    }
    let mut tunnels = Vec::new();
    for (i, pair) in destinations().into_iter().enumerate() {
        let key = p.tun[i].link;
        if key.role != Role::Tunnel || key.address.is_ipv6() != (i == 1) {
            return None;
        }
        let adapter = exact_link(&links, key)?;
        for dst in pair {
            if route_source(&links, dst, None, Some(key.address), &mut bytes)?? != adapter.link {
                return None;
            }
        }
        if !resolvers_match(adapter.link, &adapter.dns, |ip, bound| {
            route(&links, ip, bound, &mut bytes).flatten()
        }) {
            return None;
        }
        tunnels.push(adapter.link);
    }
    if links
        .entries
        .iter()
        .any(|a| a.up && !a.dns.is_empty() && !tunnels.contains(&a.link))
        || handles.iter().any(|h| !h.alive())
        || STOP.load(Ordering::Acquire)
        || watch::epoch() != Some(epoch)
    {
        return None;
    }
    pins.check(p)?;
    if watch::epoch() != Some(epoch) {
        return None;
    }
    Some(sha256(&bytes))
}

pub(super) fn observe(m: &mut Tracker, revision: u64, rules: &Policy) -> Network {
    m.select_revision(revision);
    let selected = rules.adapter;
    let vpn_rules = rules.rules.iter().filter(|r| r.mode == 1).count() as u8;
    #[cfg(test)]
    if let Some(sample) = fixture::sample(m, revision) {
        return sample;
    }
    let start = watch::epoch();
    let policy = policy();
    let cores = processes();
    let mut n = Network {
        revision,
        serial: 0,
        event: Default::default(),
        v4: Path::Unknown,
        v6: Path::Unknown,
        wifi: Wifi::Unknown,
        doh: policy.map_or(PolicyHint::Unknown, |v| v.0),
        cores: cores.map_or(8, |v| v.0),
        virtual_dns: 0,
        dns_routes: 0,
        pair: Pair::Missing,
        vpn_rules,
        alternate_dns: false,
        changes: Default::default(),
    };
    let mut candidates = [None; 2];
    let snapshot = (|| {
        let epoch = start?;
        let l = links(selected)?;
        let table = table_digest()?;
        let mut data = table.to_vec();
        data.extend(epoch.to_le_bytes());
        let [v4, v6] = destinations();
        let (p4, d4) = family(&l, v4, None, &mut data);
        let (p6, d6) = family(&l, v6, None, &mut data);
        n.v4 = p4;
        n.v6 = p6;
        candidates = [d4, d6];
        for (i, candidate) in candidates.iter().enumerate() {
            let Some(link) = *candidate else { continue };
            let servers = &l.entries.iter().find(|a| a.link == link)?.dns;
            if !servers.is_empty() {
                n.virtual_dns |= 1 << i
            }
            if i == 1 && d4 == d6 {
                n.dns_routes |= (n.dns_routes & 1) << 1;
                continue;
            }
            if resolvers_match(link, servers, |ip, bound| {
                route(&l, ip, bound, &mut data).flatten()
            }) {
                n.dns_routes |= 1 << i;
            }
        }
        n.alternate_dns = l
            .entries
            .iter()
            .any(|a| a.up && !a.dns.is_empty() && !candidates.contains(&Some(a.link)));
        data.extend([n.dns_routes, u8::from(n.alternate_dns)]);
        n.wifi = if selected == [0; 16] {
            Wifi::Unset
        } else {
            match l
                .entries
                .iter()
                .find(|a| a.link.guid == selected && a.link.kind == IF_TYPE_IEEE80211)
            {
                None => Wifi::Missing,
                Some(a) if !a.up => Wifi::Down,
                Some(a) => Wifi::from_paths(
                    family(&l, v4, Some(a.link), &mut data).0,
                    family(&l, v6, Some(a.link), &mut data).0,
                ),
            }
        };
        if p4 == Path::Unknown || p6 == Path::Unknown || n.wifi == Wifi::Unknown {
            return None;
        }
        // Reject a mixed read across a routing, policy or adapter transition.
        let after = links(selected)?;
        if after.signature != l.signature
            || after.dns != l.dns
            || Some(table) != table_digest()
            || policy != self::policy()
            || cores != processes()
            || watch::epoch() != Some(epoch)
        {
            return None;
        }
        let mut dns = l.dns.to_vec();
        dns.extend(policy.map_or([0; 32], |p| p.1));
        Some(Snapshot {
            interfaces: l.signature,
            routes: sha256(&data),
            dns: sha256(&dns),
            cores: cores.map_or([0; 32], |c| c.1),
        })
    })();
    if snapshot.is_some() {
        n.pair = m.compare(revision, candidates)
    }
    m.finish(snapshot, n)
}

#[cfg(test)]
mod fixture {
    use super::*;
    use std::{
        io::{self, BufRead, Write},
        sync::atomic::AtomicU8,
    };

    static STEP: AtomicU8 = AtomicU8::new(u8::MAX);

    pub(super) fn sample(m: &mut Tracker, revision: u64) -> Option<Network> {
        let step = STEP.load(Ordering::Acquire);
        if step > 9 {
            return None;
        }
        let down = matches!(step, 1 | 2);
        let original = Binding {
            guid: [1; 16],
            luid: 1,
            index: 2,
            compartment: 1,
            kind: 53,
        };
        let replacement = Binding {
            guid: [2; 16],
            luid: 2,
            ..original
        };
        let pair = match step {
            1 | 2 | 4 => [None, None],
            6 => [Some(replacement); 2],
            7 => [Some(original), Some(replacement)],
            _ => [Some(original); 2],
        };
        let matches = resolvers_match(original, &[IpAddr::from([192, 0, 2, 53])], |_, bound| {
            Some(if step == 8 && bound.is_none() {
                replacement
            } else {
                original
            })
        });
        let fallback = step >= 2;
        let path = if down { Path::Other } else { Path::Virtual };
        let n = Network {
            revision,
            serial: 0,
            event: Default::default(),
            v4: path,
            v6: path,
            wifi: Wifi::Unset,
            doh: yandex(
                Some(if fallback { "automatic" } else { "secure" }),
                Some("https://resolver.invalid/query"),
            ),
            cores: if down { 0 } else { 1 },
            virtual_dns: if down { 0 } else { 3 },
            pair: m.compare(revision, pair),
            vpn_rules: 0,
            alternate_dns: step == 9,
            dns_routes: if down || !matches { 0 } else { 3 },
            changes: Default::default(),
        };
        let snap = Snapshot {
            interfaces: [down as u8; 32],
            routes: [if step >= 6 { step } else { down as u8 }; 32],
            dns: [if step == 8 { 2 } else { fallback as u8 }; 32],
            cores: [down as u8; 32],
        };
        Some(m.finish((step != 4).then_some(snap), n))
    }

    /// Dedicated test executable only. No SCM, no machine journal, no lab writes.
    #[test]
    #[ignore = "driven by tools/test_desktop.py via stdin"]
    fn network_fixture_server() {
        assert!(std::env::var_os("VG_NETWORK_FIXTURE").is_some());
        let pid = std::process::id();
        let server = Server {
            pipe: create(Some(pid)).unwrap(),
            store: storage::Store::preview(std::env::current_dir().unwrap()).unwrap(),
            preview: Some(process_user().unwrap()),
            readonly: true,
            mode: AccessMode::Journal,
        };
        std::thread::spawn(|| {
            for line in io::stdin()
                .lock()
                .lines()
                .map_while(std::result::Result::ok)
            {
                let Ok(step @ 0..=9) = line.parse::<u8>() else {
                    break;
                };
                STEP.store(step, Ordering::Release);
                println!("step={step}");
                io::stdout().flush().unwrap();
            }
            STOP.store(true, Ordering::Release);
        });
        server.serve().unwrap();
    }
}

#[test]
fn resolver_must_follow_the_exact_tunnel_without_forcing_a_route() {
    let tun = Binding {
        guid: [1; 16],
        luid: 42,
        index: 9,
        compartment: 1,
        kind: 53,
    };
    let other = Binding { luid: 43, ..tun };
    let ip = IpAddr::from([192, 0, 2, 53]);
    assert!(resolvers_match(tun, &[ip], |_, _| Some(tun)));
    assert!(!resolvers_match(tun, &[ip], |_, forced| {
        if forced.is_some() {
            Some(tun)
        } else {
            Some(other)
        }
    }));
    assert!(!resolvers_match(tun, &[], |_, _| Some(tun)));
    assert!(!resolvers_match(
        tun,
        &[ip, IpAddr::from([127, 0, 0, 1])],
        |_, _| Some(tun)
    ));
    assert!(!resolvers_match(
        tun,
        &[ip, IpAddr::from([192, 0, 2, 54])],
        |dst, _| (dst == ip).then_some(tun)
    ));
}

#[test]
fn tunnel_requires_the_same_up_adapter_and_preferred_prefix() {
    let key = LinkKey {
        device: 1,
        luid: 2,
        index: 3,
        compartment: 4,
        address: [192, 0, 2, 1].into(),
        prefix: 24,
        scope: 0,
        network: 5,
        role: Role::Tunnel,
    };
    let adapter = || Adapter {
        link: Binding {
            guid: key.device.to_le_bytes(),
            luid: 2,
            index: 3,
            compartment: 4,
            kind: 53,
        },
        up: true,
        dns: vec![],
        addresses: vec![(key.address, 24)],
    };
    let mut links = Links {
        entries: vec![adapter()],
        signature: [0; 32],
        dns: [0; 32],
    };
    assert!(exact_link(&links, key).is_some());
    for stale in [
        LinkKey { device: 9, ..key },
        LinkKey { luid: 9, ..key },
        LinkKey { index: 9, ..key },
        LinkKey {
            compartment: 9,
            ..key
        },
        LinkKey { prefix: 16, ..key },
        LinkKey { scope: 1, ..key },
        LinkKey {
            role: Role::Physical,
            ..key
        },
    ] {
        assert!(exact_link(&links, stale).is_none());
    }
    links.entries.push(adapter());
    assert!(exact_link(&links, key).is_none());
    links.entries.pop();
    links.entries[0].up = false;
    assert!(exact_link(&links, key).is_none());
    links.entries[0].up = true;
    links.entries[0].addresses.clear();
    assert!(exact_link(&links, key).is_none());
}

#[test]
#[ignore = "read-only Windows IP Helper integration"]
fn local_read_only_windows_sources_and_subscription_lifetime() {
    let watch = watch::Watch::start().expect("IP Helper registration");
    let first = watch::epoch().unwrap();
    let l = links([0; 16]).unwrap();
    // An absent route is a valid result. No destination is contacted.
    for dst in destinations().into_iter().flatten() {
        assert!(route(&l, dst, None, &mut Vec::new()).is_some());
    }
    assert!(table_digest().is_some());
    assert!(processes().is_some());
    drop(watch);
    assert_eq!(watch::epoch(), None);
    let _next = watch::Watch::start().unwrap();
    assert!(watch::epoch().unwrap() > first);
}
