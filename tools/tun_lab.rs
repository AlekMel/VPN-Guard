// SPDX-License-Identifier: GPL-3.0-only
//! Disposable Private lab only. No proxy, default route, OS DNS or internet endpoint.
//! Test: rustc --edition 2024 --test tools/tun_lab.rs
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket},
    thread,
    time::{Duration, Instant},
};
#[path = "tun_binding.rs"]
mod binding;

const CLIENT: [IpAddr; 2] = [
    // Keep 192.0.2.1 free for the service's route lookup.
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 5)),
    IpAddr::V6(Ipv6Addr::new(0xfd94, 0, 0, 0, 0, 0, 0, 1)),
];
const SERVER: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
    IpAddr::V6(Ipv6Addr::new(0xfd94, 0, 0, 0, 0, 0, 0, 2)),
];
pub(crate) const OUTER: u16 = 49173;
pub(crate) const ECHO: u16 = 49174;
fn octets(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v) => v.octets().to_vec(),
        IpAddr::V6(v) => v.octets().to_vec(),
    }
}
#[test]
fn round_trip() {
    for i in 0..2 {
        for port in [53, ECHO] {
            let mut b = vec![0; if i == 0 { 20 } else { 40 }];
            b[0] = if i == 0 { 0x45 } else { 0x60 };
            let q = payload(i, port, 384, false);
            let packet = encode(b, i, 50500, port, &q, false);
            let (reply, _, _) = respond(&packet).unwrap();
            let off = if i == 0 { 20 } else { 40 };
            assert_eq!(&reply[off + 8..], payload(i, port, 384, true));
            assert_eq!(udp_checksum(i, &reply[off..], true), 0);
            if i == 0 {
                assert_eq!(checksum(&reply[..20]), 0)
            }
            assert!(respond(&reply).is_none());
            for n in 0..packet.len() {
                assert!(respond(&packet[..n]).is_none());
            }
            for n in [off - 1, off + 2, packet.len() - 1] {
                let mut bad = packet.clone();
                bad[n] ^= 1;
                assert!(respond(&bad).is_none());
            }
        }
    }
}
#[test]
fn no_external_peer() {
    for a in [
        "127.0.0.1",
        "10.0.0.1",
        "example.org",
        "::1",
        "169.254.255.1",
    ] {
        assert!(peer(a).is_err());
    }
    assert!(peer("169.254.8.4").is_ok())
}

pub(crate) fn peer(arg: &str) -> io::Result<Ipv4Addr> {
    arg.parse::<Ipv4Addr>()
        .ok()
        .filter(|x| x.is_link_local() && !matches!(x.octets()[2], 0 | 255))
        .ok_or_else(|| io::ErrorKind::InvalidInput.into())
}
#[test]
fn same_id_different_runs_cannot_match() {
    let a = "0123456789abcdef0123456789abcdef";
    let b = "1123456789abcdef0123456789abcdef";
    for i in 0..2 {
        for port in [53, ECHO] {
            for reply in [false, true] {
                let p = tagged(i, port, 401, reply, Some(a));
                assert_ne!(p, tagged(i, port, 401, reply, Some(b)));
                assert_ne!(p, tagged(i, port, 401, reply, None));
                assert_eq!(&p[..2], &401u16.to_be_bytes());
                assert!(p.windows(32).any(|w| w == a.as_bytes()));
            }
        }
    }
}

static RUN: std::sync::OnceLock<String> = std::sync::OnceLock::new();
pub(crate) fn arguments() -> io::Result<Vec<String>> {
    let mut args: Vec<_> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|s| s == "--run") {
        let token = args.get(1).ok_or(io::ErrorKind::InvalidInput)?;
        if token.len() != 32
            || !token
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
            || token.bytes().all(|c| c == b'0')
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        RUN.set(token.clone())
            .map_err(|_| io::ErrorKind::AlreadyExists)?;
        println!("RUN token={token}");
        args.drain(..2);
    }
    Ok(args)
}
pub(crate) fn run_token() -> Option<&'static str> {
    #[cfg(test)]
    if let Some(token) = option_env!("VG94_TEST_NONCE") {
        assert_eq!(token.len(), 32);
        return Some(token);
    }
    RUN.get().map(String::as_str)
}
pub(crate) fn payload(i: usize, port: u16, id: u16, answer: bool) -> Vec<u8> {
    tagged(i, port, id, answer, run_token())
}
pub(crate) fn tagged(i: usize, port: u16, id: u16, answer: bool, token: Option<&str>) -> Vec<u8> {
    let mut b = id.to_be_bytes().to_vec();
    if port == ECHO {
        b.extend_from_slice(b"VPNGuard94");
        if let Some(t) = token {
            b.extend(t.bytes());
        }
        return b;
    }
    b.extend_from_slice(&[
        if answer { 0x85 } else { 1 },
        0,
        0,
        1,
        0,
        answer as u8,
        0,
        0,
        0,
        0,
    ]);
    if let Some(t) = token {
        b.push(32);
        b.extend(t.bytes());
    }
    b.extend_from_slice(b"\x05guard\x04test\x00");
    let ty = if i == 0 { 1 } else { 28 };
    b.extend_from_slice(&[0, ty, 0, 1]);
    if answer {
        let addr = octets(SERVER[i]);
        b.extend_from_slice(&[192, 12, 0, ty, 0, 1, 0, 0, 0, 1, 0, addr.len() as u8]);
        b.extend(addr);
    }
    b
}
fn checksum(b: &[u8]) -> u16 {
    let mut sum: u32 = b
        .chunks(2)
        .map(|p| u16::from_be_bytes([p[0], p.get(1).copied().unwrap_or_default()]) as u32)
        .sum();
    while sum > 65535 {
        sum = (sum & 65535) + (sum >> 16);
    }
    !(sum as u16)
}
fn udp_checksum(i: usize, data: &[u8], reply: bool) -> u16 {
    let (src, dst) = ends(i, reply);
    let mut b = octets(src);
    b.extend(octets(dst));
    if i == 1 {
        b.extend([0; 4]);
    }
    b.extend([0, 17]);
    b.extend((data.len() as u16).to_be_bytes());
    b.extend(data);
    checksum(&b)
}
fn ends(i: usize, reply: bool) -> (IpAddr, IpAddr) {
    if reply {
        (SERVER[i], CLIENT[i])
    } else {
        (CLIENT[i], SERVER[i])
    }
}
pub(crate) fn encode(
    mut b: Vec<u8>,
    i: usize,
    from: u16,
    to: u16,
    data: &[u8],
    reply: bool,
) -> Vec<u8> {
    let h = b.len();
    let (src, dst) = ends(i, reply);
    b.extend(from.to_be_bytes());
    b.extend(to.to_be_bytes());
    b.extend(((data.len() + 8) as u16).to_be_bytes());
    b.extend([0, 0]);
    b.extend(data);
    let sum = udp_checksum(i, &b[h..], reply);
    b[h + 6..h + 8].copy_from_slice(&if sum == 0 { 65535 } else { sum }.to_be_bytes());
    let len = b.len() as u16;
    if i == 0 {
        b[2..4].copy_from_slice(&len.to_be_bytes());
        b[8] = 64;
        b[9] = 17;
        b[12..16].copy_from_slice(&octets(src));
        b[16..20].copy_from_slice(&octets(dst));
        let sum = checksum(&b[..20]);
        b[10..12].copy_from_slice(&sum.to_be_bytes());
    } else {
        b[4..6].copy_from_slice(&(len - 40).to_be_bytes());
        b[6] = 17;
        b[7] = 64;
        b[8..24].copy_from_slice(&octets(src));
        b[24..40].copy_from_slice(&octets(dst));
    }
    b
}
fn word(b: &[u8], n: usize) -> u16 {
    u16::from_be_bytes([b[n], b[n + 1]])
}
pub(crate) fn respond(b: &[u8]) -> Option<(Vec<u8>, u16, u16)> {
    let (i, h) = match b.first()? {
        0x45 if b.len() >= 30
            && b[9] == 17
            && word(b, 2) as usize == b.len()
            && word(b, 6) & 0xbfff == 0
            && b[12..16] == octets(CLIENT[0])
            && b[16..20] == octets(SERVER[0]) =>
        {
            (0, 20)
        }
        0x60..=0x6f
            if b.len() >= 50
                && b[6] == 17
                && word(b, 4) as usize + 40 == b.len()
                && b[8..24] == octets(CLIENT[1])
                && b[24..40] == octets(SERVER[1]) =>
        {
            (1, 40)
        }
        _ => return None,
    };
    let src = word(b, h);
    let port = word(b, h + 2);
    let id = word(b, h + 8);
    if src < 1024
        || !matches!(port, 53 | ECHO)
        || word(b, h + 4) as usize != b.len() - h
        || b[h + 8..] != payload(i, port, id, false)
    {
        return None;
    }
    let mut head = vec![0; h];
    head[0] = if i == 0 { 0x45 } else { 0x60 };
    Some((
        encode(head, i, port, src, &payload(i, port, id, true), true),
        port,
        id,
    ))
}
fn observer(local: Ipv4Addr, remote: Ipv4Addr) -> io::Result<()> {
    let s = UdpSocket::bind((local, OUTER))?;
    let mut packet = [0; 512];
    println!("READY private UDP {OUTER}");
    loop {
        let (n, from) = s.recv_from(&mut packet)?;
        if from.ip() == remote
            && let Some((reply, port, id)) = respond(&packet[..n])
        {
            println!("RX inner IPv{} port={port} id={id}", packet[0] >> 4);
            s.send_to(&reply, from)?;
        }
    }
}
#[test]
fn readiness_requires_concurrent_addresses_and_preserves_denial() {
    let mut trace = Vec::new();
    assert!(
        !address_pair_ready(|ip| {
            trace.push(ip);
            if ip.is_ipv4() {
                Ok(())
            } else {
                Err(io::Error::from_raw_os_error(10049))
            }
        })
        .unwrap()
    );
    assert_eq!(trace, CLIENT);
    assert!(address_pair_ready(|_| Ok(())).unwrap());
    assert_eq!(
        address_pair_ready::<()>(|_| Err(io::Error::from_raw_os_error(5)))
            .unwrap_err()
            .raw_os_error(),
        Some(5)
    );
}
// Hold both binds together. Never retry a denied operation or a measurement.
fn address_pair_ready<T>(mut bind: impl FnMut(IpAddr) -> io::Result<T>) -> io::Result<bool> {
    let mut held = Vec::with_capacity(2);
    for ip in CLIENT {
        match bind(ip) {
            Ok(socket) => held.push(socket),
            Err(e)
                if e.raw_os_error() == Some(10049)
                    || e.kind() == io::ErrorKind::AddrNotAvailable =>
            {
                return Ok(false);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}
fn ready() -> io::Result<()> {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(20) {
        if address_pair_ready(|ip| UdpSocket::bind((ip, 0)))? {
            println!(
                "Both test addresses bound after {} ms",
                start.elapsed().as_millis()
            );
            return Ok(());
        }
        thread::sleep(Duration::from_millis(200));
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "test addresses not ready",
    ))
}
fn probe(phase: u16) -> io::Result<()> {
    let mut ok = 0;
    for i in 0..2 {
        for port in [53, ECHO] {
            let result = (|| -> io::Result<bool> {
                let s = UdpSocket::bind((CLIENT[i], 0))?;
                s.set_read_timeout(Some(Duration::from_secs(2)))?;
                s.connect((SERVER[i], port))?;
                s.send(&payload(i, port, phase, false))?;
                let mut b = [0; 256];
                let n = s.recv(&mut b)?;
                Ok(b[..n] == payload(i, port, phase, true))
            })();
            println!("id={phase} {} port={port}: {result:?}", SERVER[i]);
            if matches!(result, Ok(true)) {
                ok += 1
            }
        }
    }
    println!("MATCH {ok}/4");
    if ok != 4 {
        return Err(io::Error::other("incomplete probe"));
    }
    Ok(())
}

#[cfg(any(windows, test))]
fn with_session<A, S>(
    adapter: A,
    start: impl FnOnce(&A) -> io::Result<S>,
    run: impl FnOnce(&S, &A) -> io::Result<()>,
) -> io::Result<()> {
    let session = start(&adapter)?;
    let result = run(&session, &adapter);
    drop(session);
    drop(adapter);
    result
}

#[cfg(windows)]
thread_local! { static STAGE: std::cell::Cell<&'static str> = const { std::cell::Cell::new("unknown") }; }
#[cfg(windows)]
fn last_stage() -> &'static str {
    STAGE.with(|s| s.get())
}

// A callback can also arrive from the library's background threads. Do not retain
// message contents or let another thread's message classify this StartSession.
#[cfg(windows)]
unsafe extern "system" fn note_error(level: u32, _: u64, line: *const u16) {
    if level != 2 || line.is_null() {
        return;
    }
    let mut buf = [0u8; 192];
    for (i, dst) in buf.iter_mut().enumerate() {
        // SAFETY: user mode. Wintun supplies a live NUL-terminated UTF-16 line
        // for the callback. Stop at NUL, never take a slice past the terminator.
        let c = unsafe { *line.add(i) };
        if c == 0 {
            break;
        }
        *dst = u8::try_from(c).unwrap_or(0xff);
    }
    let mut label = "unknown";
    for (needle, name) in [
        ("Failed to register rings", "register"),
        ("Failed to open adapter device object", "open"),
        ("Failed to create send event", "send_event"),
        ("Failed to create receive event", "receive_event"),
        ("Failed to allocate ring memory", "allocation"),
    ] {
        if buf.windows(needle.len()).any(|s| s == needle.as_bytes()) {
            label = name;
            break;
        }
    }
    let _ = STAGE.try_with(|s| s.set(label));
}

#[cfg(windows)]
fn tunnel(peers: Option<(Ipv4Addr, Ipv4Addr)>) -> io::Result<()> {
    with_adapter(peers, None, false)
}

#[cfg(all(windows, vg_joint_trace))]
#[path = "joint_ipc.rs"]
mod joint_ipc;

#[cfg(windows)]
fn with_adapter(
    peers: Option<(Ipv4Addr, Ipv4Addr)>,
    joint: Option<&mut dyn FnMut(u64) -> io::Result<()>>,
    reopen: bool,
) -> io::Result<()> {
    use std::{ffi::c_void, path::Path, ptr};
    if std::fs::read_to_string(r"C:\VG73\isolated94.txt")?.trim() != "VG94-PRIVATE-RESTORED"
        || peers.is_some_and(|(local, remote)| local == remote)
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    #[cfg(vg_joint_trace)]
    let mut trace = {
        // Only the joint CLI has a run marker. No standalone fallback.
        if joint.is_none() {
            return Err(io::Error::other("expected joint mode"));
        }
        let run = std::env::args()
            .nth(3)
            .ok_or_else(|| io::Error::other("missing run"))?;
        joint_ipc::Client::connect(&run)?
    };
    let stage = |where_: &str, e: io::Error| io::Error::new(e.kind(), format!("{where_}: {e}"));
    let socket = if let Some((local, remote)) = peers {
        let s = UdpSocket::bind((local, 0)).map_err(|e| stage("outer bind", e))?;
        s.connect((remote, OUTER))
            .map_err(|e| stage("outer connect", e))?;
        s.set_read_timeout(Some(Duration::from_millis(750)))?;
        Some(s)
    } else {
        None
    };
    type H = *mut c_void;
    type Close = unsafe extern "system" fn(H);
    struct Owned(H, Close, Option<&'static str>);
    impl Drop for Owned {
        fn drop(&mut self) {
            // SAFETY: user mode. Unique adapter/session dropped once, session before adapter, DLL stays loaded.
            unsafe { (self.1)(self.0) }
            if let Some(tag) = self.2 {
                let _ = std::io::Write::write_fmt(&mut io::stdout(), format_args!("{tag}\n"));
            }
        }
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryExW(name: *const u16, file: H, flags: u32) -> H;
        fn GetProcAddress(module: H, name: *const u8) -> H;
    }
    let path: Vec<_> = r"C:\VG73\wintun.dll".encode_utf16().chain([0]).collect();
    // SAFETY: user mode, NUL-terminated absolute path verified before launch in the disposable guest.
    // Dependencies restricted to System32. This short-lived process pins the module until exit.
    let dll = unsafe { LoadLibraryExW(path.as_ptr(), ptr::null_mut(), 0x800) };
    if dll.is_null() {
        return Err(stage("LoadLibraryExW", io::Error::last_os_error()));
    }
    macro_rules! sym {
        ($name:literal, $ty:ty) => {{
            // SAFETY: user mode, static NUL-terminated exported name, live module.
            let p = unsafe { GetProcAddress(dll, concat!($name, "\0").as_ptr()) };
            if p.is_null() {
                return Err(stage($name, io::Error::last_os_error()));
            }
            // SAFETY: x64 Win32, exact WINAPI signature from Wintun 0.14.1 wintun.h.
            unsafe { std::mem::transmute::<H, $ty>(p) }
        }};
    }
    type Logger = unsafe extern "system" fn(u32, u64, *const u16);
    let set_logger = sym!("WintunSetLogger", unsafe extern "system" fn(Logger));
    // SAFETY: user mode. Static callback and library remain live until process exit.
    unsafe {
        set_logger(note_error);
    }
    let create = sym!(
        "WintunCreateAdapter",
        unsafe extern "system" fn(*const u16, *const u16, *const c_void) -> H
    );
    let close = sym!("WintunCloseAdapter", Close);
    let start = sym!("WintunStartSession", unsafe extern "system" fn(H, u32) -> H);
    let end = sym!("WintunEndSession", Close);
    let receive = sym!(
        "WintunReceivePacket",
        unsafe extern "system" fn(H, *mut u32) -> *const u8
    );
    let release = sym!(
        "WintunReleaseReceivePacket",
        unsafe extern "system" fn(H, *const u8)
    );
    let allocate = sym!(
        "WintunAllocateSendPacket",
        unsafe extern "system" fn(H, u32) -> *mut u8
    );
    let send = sym!("WintunSendPacket", unsafe extern "system" fn(H, *const u8));
    let name: Vec<_> = "VG94".encode_utf16().chain([0]).collect();
    // SAFETY: user mode. Both UTF-16 inputs outlive the call, optional GUID omitted.
    let raw = unsafe { create(name.as_ptr(), name.as_ptr(), ptr::null()) };
    if raw.is_null() {
        return Err(stage("WintunCreateAdapter", io::Error::last_os_error()));
    }
    let adapter = Owned(
        raw,
        close,
        joint.is_some().then_some("CREATOR_HANDLE_CLOSED"),
    );
    let mut reopened = None;
    let mut luid = 0u64;
    if joint.is_some() {
        let get_luid = sym!(
            "WintunGetAdapterLUID",
            unsafe extern "system" fn(H, *mut u64)
        );
        // SAFETY: user mode. Live adapter and aligned NET_LUID output on x64.
        unsafe { get_luid(adapter.0, &mut luid) };
        if luid == 0 {
            return Err(io::Error::other("missing Wintun LUID"));
        }
        #[cfg(vg_joint_trace)]
        trace.event(b'C', luid)?;
        println!("ADAPTER_CREATED pid={} luid={luid}", std::process::id());
        if reopen {
            let open = sym!(
                "WintunOpenAdapter",
                unsafe extern "system" fn(*const u16) -> H
            );
            // SAFETY: user mode. Same live UTF-16 name, creator handle still retained.
            let second = unsafe { open(name.as_ptr()) };
            if second.is_null() {
                return Err(stage("WintunOpenAdapter", io::Error::last_os_error()));
            }
            let second = Owned(second, close, Some("OPEN_HANDLE_CLOSED"));
            let mut observed = 0;
            // SAFETY: user mode. Independent live handle and aligned NET_LUID output.
            unsafe { get_luid(second.0, &mut observed) };
            println!("ADAPTER_OPENED pid={} luid={observed}", std::process::id());
            if observed != luid {
                return Err(io::Error::other("reopened another adapter"));
            }
            #[cfg(vg_joint_trace)]
            trace.event(b'O', observed)?;
            reopened = Some(second);
        }
    }
    // Only the standalone Private tunnel owns this measurement. Do not
    // change the joint trace or use its optional reopened adapter here.
    let diagnostic = joint.is_some();
    let stop = Path::new(r"C:\VG73\stop94");
    let binding = if !diagnostic && peers.is_some() {
        if stop.try_exists()? {
            return Err(io::Error::other("stale stop marker"));
        }
        let get = sym!(
            "WintunGetAdapterLUID",
            unsafe extern "system" fn(H, *mut u64)
        );
        let snapshot = move |held: &Owned| {
            binding::snapshot(|| {
                let mut value = 0;
                // SAFETY: user mode. The creator handle and DLL are held for
                // this synchronous call. The aligned NET_LUID is writable.
                unsafe { get(held.0, &mut value) };
                value
            })
        };
        let id = snapshot(&adapter)?;
        id.record("CREATE");
        Some((id, snapshot))
    } else {
        None
    };
    #[cfg(vg_joint_trace)]
    let mut announced = false;
    let result = with_session(
        (reopened, adapter),
        |(other, created)| {
            let adapter = other.as_ref().unwrap_or(created);
            if let Some((id, snapshot)) = &binding {
                id.verify(snapshot(created))?;
            }
            STAGE.with(|s| s.set("unknown"));
            // SAFETY: user mode, live adapter and power-of-two capacity in supported range.
            let raw = unsafe { start(adapter.0, 0x100000) };
            if raw.is_null() {
                let e = io::Error::last_os_error();
                eprintln!(
                    "WintunStartSession stage={} win32={:?}",
                    last_stage(),
                    e.raw_os_error()
                );
                // In the offline diagnostic only, let the guest sample the live
                // PnP object before releasing it. Never repeat a denied call.
                if peers.is_none() {
                    thread::sleep(Duration::from_secs(3));
                }
                return Err(e);
            }
            Ok(Owned(raw, end, diagnostic.then_some("SESSION_ENDED")))
        },
        |session, (_, created)| {
            if let Some(run) = joint {
                #[cfg(vg_joint_trace)]
                {
                    trace.event(if reopen { b'o' } else { b'S' }, luid)?;
                    announced = true;
                }
                return joint_started(reopen, luid, run);
            }
            let Some(s) = socket else {
                println!("SESSION_STARTED");
                thread::sleep(Duration::from_secs(2));
                return Ok(());
            };
            let (held, snapshot) = binding
                .as_ref()
                .ok_or_else(|| io::Error::other("missing held adapter"))?;
            let verify = || held.verify(snapshot(created));
            verify()?;
            held.record("START");
            println!("READY VG94");
            let started = Instant::now();
            while started.elapsed() < Duration::from_secs(1200) && !stop.try_exists()? {
                let mut size = 0;
                // SAFETY: user mode. Single consumer, live session and stack size output.
                let p = unsafe { receive(session.0, &mut size) };
                if p.is_null() {
                    let e = io::Error::last_os_error();
                    if e.raw_os_error() != Some(259) {
                        return Err(e);
                    }
                    thread::sleep(Duration::from_millis(5));
                    continue;
                }
                // SAFETY: user mode, borrowed ring packet valid through release. Only an owned copy escapes.
                let b = unsafe {
                    let copy = if size <= 512 {
                        std::slice::from_raw_parts(p, size as usize).to_vec()
                    } else {
                        Vec::new()
                    };
                    release(session.0, p);
                    copy
                };
                let Some((expected, port, id)) = respond(&b) else {
                    continue;
                };
                if Path::new(r"C:\VG73\stall94").exists() {
                    println!("HOLD {port} {id}");
                    continue;
                }
                verify()?;
                s.send(&b)?;
                let mut buf = [0; 512];
                let n = match s.recv(&mut buf) {
                    Ok(n) => n,
                    Err(e) => {
                        println!("outer {e}");
                        continue;
                    }
                };
                if buf[..n] != expected {
                    continue;
                }
                verify()?;
                // SAFETY: user mode, live session, bounded length. Fill exactly n bytes before transferring ownership once.
                unsafe {
                    let dst = allocate(session.0, n as u32);
                    if dst.is_null() {
                        return Err(io::Error::last_os_error());
                    }
                    ptr::copy_nonoverlapping(buf.as_ptr(), dst, n);
                    send(session.0, dst);
                }
                verify()?;
                let event = format!("RX {} port={port} id={id}", b[0] >> 4);
                if run_token().is_some() {
                    held.record(&event);
                } else {
                    println!("{event}");
                }
            }
            if !stop.try_exists()? || started.elapsed() >= Duration::from_secs(1200) {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "missing timely stop",
                ));
            }
            verify()?;
            held.record("BEFORE_END");
            Ok(())
        },
    );
    // with_session drops the session and both handles before returning.
    // End is a retrospective client claim, never a live ownership lease.
    #[cfg(vg_joint_trace)]
    if announced {
        trace.finish(luid)?;
    }
    println!("ADAPTER_CLOSED success={}", result.is_ok());
    if result.is_ok() {
        if let Some((id, _)) = binding {
            id.record("COMPLETE");
        }
    }
    result
}
#[cfg(windows)]
#[allow(dead_code)] // Standalone tun_lab does not use the joint entry point.
pub(crate) fn joint_session(
    reopen: bool,
    mut run: impl FnMut(u64) -> io::Result<()>,
) -> io::Result<()> {
    with_adapter(None, Some(&mut run), reopen)
}

#[cfg(windows)]
fn joint_started(
    reopen: bool,
    luid: u64,
    run: impl FnOnce(u64) -> io::Result<()>,
) -> io::Result<()> {
    let source = if reopen { "OPEN" } else { "CREATE" };
    println!(
        "SESSION_STARTED via={source} pid={} luid={luid} tun_delivery=UNMEASURED",
        std::process::id()
    );
    if reopen {
        println!("OPEN_ONLY no_create_credit TCP=NOT_ATTEMPTED");
        return Err(io::Error::other("negative control: reopened handle"));
    }
    run(luid)
}

#[cfg(all(test, windows))]
#[test]
fn opened_handle_cannot_trigger_tcp() {
    assert!(joint_started(true, 17, |_| panic!("unexpected TCP")).is_err());
    assert!(
        joint_started(false, 17, |luid| {
            assert_eq!(luid, 17);
            Ok(())
        })
        .is_ok()
    );
}

fn main() -> io::Result<()> {
    let args = arguments()?;
    match args.as_slice() {
        [mode, base] if mode == "check-hold" => {
            use std::io::Read;
            let token = run_token().ok_or(io::ErrorKind::InvalidInput)?;
            let mut log = String::new();
            if io::stdin().take(65537).read_to_string(&mut log)? > 65536 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            binding::review(
                &log,
                token,
                base.parse().map_err(|_| io::ErrorKind::InvalidInput)?,
            )?;
            println!("LOCAL_SERIES token={token} base={base} isolation=UNVERIFIED NO_GRANT");
            Ok(())
        }
        [mode, local, remote] if mode == "observer" => observer(peer(local)?, peer(remote)?),
        #[cfg(windows)]
        [mode, local, remote] if mode == "tunnel" => tunnel(Some((peer(local)?, peer(remote)?))),
        #[cfg(windows)]
        [mode] if mode == "cycle" => tunnel(None),
        [mode] if mode == "ready" => ready(),
        [mode, id] if mode == "probe" => {
            probe(id.parse().map_err(|_| io::ErrorKind::InvalidInput)?)
        }
        _ => Err(io::ErrorKind::InvalidInput.into()),
    }
}
#[cfg(test)]
mod lifecycle_tests {
    use super::*;
    use std::cell::RefCell;

    struct Handle<'a>(&'a RefCell<Vec<&'static str>>, &'static str);
    impl Drop for Handle<'_> {
        fn drop(&mut self) {
            self.0.borrow_mut().push(self.1);
        }
    }

    #[test]
    fn repeat_and_stop_on_denial() {
        let log = RefCell::new(Vec::new());
        for case in ["success", "read error", "denied", "success"].repeat(25) {
            log.borrow_mut().clear();
            let result = with_session(
                Handle(&log, "close"),
                |a| {
                    a.0.borrow_mut().push("start");
                    if case == "denied" {
                        return Err(io::Error::from_raw_os_error(5));
                    }
                    Ok(Handle(&log, "end"))
                },
                |s, _| {
                    s.0.borrow_mut().push("read");
                    if case == "read error" {
                        return Err(io::Error::from_raw_os_error(31));
                    }
                    Ok(())
                },
            );
            if case == "denied" {
                assert_eq!(result.unwrap_err().raw_os_error(), Some(5));
                assert_eq!(*log.borrow(), ["start", "close"]);
            } else {
                assert_eq!(
                    result.err().and_then(|e| e.raw_os_error()),
                    (case == "read error").then_some(31)
                );
                assert_eq!(*log.borrow(), ["start", "read", "end", "close"]);
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn only_known_stages_are_logged() {
        for (msg, stage) in [
            ("Failed to register rings: 5", "register"),
            ("Failed to open adapter device object", "open"),
            ("opaque", "unknown"),
        ] {
            let buf: Vec<_> = msg.encode_utf16().chain([0]).collect();
            // SAFETY: user mode. Test buffer stays live for this synchronous callback.
            unsafe { note_error(2, 0, buf.as_ptr()) };
            assert_eq!(last_stage(), stage);
        }
    }
}
