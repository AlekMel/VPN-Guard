// SPDX-License-Identifier: GPL-3.0-only
//! Lab only. Use two disposable Hyper-V guests with a single Private adapter each.
use std::{
    io::{self, Read, Write},
    net::*,
    thread,
    time::Duration,
};
const PORT: u16 = 49173;
const WAIT: Duration = Duration::from_secs(2);

#[test]
fn rejects_external_and_unscoped() {
    assert!(pair("169.254.9.4", "fe80::a", 5).is_some());
    for (a, b, i) in [
        ("192.0.2.1", "fe80::a", 1),
        ("169.254.0.1", "::1", 1),
        ("169.254.1.1", "fe80::1", 0),
        ("example.org", "fe80::1", 2),
        ("169.254.2.1", "2001:db8::1", 1),
    ] {
        assert!(pair(a, b, i).is_none());
    }
}
#[test]
fn timing_modes_are_bounded() {
    assert_eq!(timing("short"), Some((1, 5)));
    assert_eq!(timing("cycles"), Some((2, 25)));
    assert_eq!(timing("stress"), None);
}
#[test]
fn invalid_receipts() {
    assert!(valid(b"VG73-A1-T4", b"T4"));
    for m in [b"VG73-A1-T6", b"VG73-B9-T4", b"VG73-C1-T4", b"VG73-A1-U4"] {
        assert!(!valid(m, b"T4"));
    }
}
#[test]
fn held_tags_are_distinct_and_family_scoped() {
    assert!(valid(b"VG73-A5-H4", b"H4"));
    assert!(!valid(b"VG73-A5-H4", b"T4"));
    assert!(!valid(b"VG73-B6-H6", b"H4"));
    assert!(next_phase("5", 5));
    assert!(!next_phase("5", 6));
    assert!(!next_phase("99", 9));
}
fn pair(a: &str, b: &str, index: u32) -> Option<[SocketAddr; 2]> {
    let v4 = a.parse::<Ipv4Addr>().ok()?;
    let v6 = b.parse::<Ipv6Addr>().ok()?;
    if !v4.is_link_local()
        || matches!(v4.octets()[2], 0 | 255)
        || !v6.is_unicast_link_local()
        || index == 0
    {
        return None;
    }
    Some([
        SocketAddr::new(v4.into(), PORT),
        SocketAddrV6::new(v6, PORT, 0, index).into(),
    ])
}
fn valid(b: &[u8], kind: &[u8]) -> bool {
    b.len() == 10
        && &b[..5] == b"VG73-"
        && matches!(b[5], b'A' | b'B')
        && (b'1'..=b'8').contains(&b[6])
        && b[7] == b'-'
        && &b[8..] == kind
}
fn local(peer: SocketAddr) -> bool {
    match peer.ip() {
        IpAddr::V4(v) => v.is_link_local(),
        IpAddr::V6(v) => v.is_unicast_link_local(),
    }
}
fn next_phase(input: &str, phase: u8) -> bool {
    (5..=8).contains(&phase) && input.as_bytes() == [b'0' + phase]
}
#[test]
fn separate_stress_counters() {
    assert_eq!(stress_bucket(b"VG73-A2-T4"), Some(0));
    assert_eq!(stress_bucket(b"VG73-B2-T6"), Some(3));
    assert_eq!(stress_bucket(b"VG73-B7-T6"), None);
    assert_eq!(stress_bucket(b"VG73-A2-U4"), None);
}
fn stress_bucket(b: &[u8]) -> Option<usize> {
    if !(valid(b, b"T4") || valid(b, b"T6")) || b[6] != b'2' {
        return None;
    }
    Some(2 * usize::from(b[5] == b'B') + usize::from(b[9] == b'6'))
}
fn timing(mode: &str) -> Option<(u8, u64)> {
    match mode {
        "short" => Some((1, 5)),
        "cycles" => Some((2, 25)),
        _ => None,
    }
}
fn clock_ms() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
}
fn timed(addrs: [SocketAddr; 2], role: &str, phase: u8, seconds: u64) {
    thread::scope(|scope| {
        for dst in addrs {
            scope.spawn(move || {
                let tag = format!("VG73-{role}{phase}-T{}", if dst.is_ipv4() { 4 } else { 6 });
                let mut counts = std::collections::BTreeMap::new();
                let start = std::time::Instant::now();
                let first = clock_ms();
                while start.elapsed() < Duration::from_secs(seconds) {
                    let mut op = "connect";
                    let at = clock_ms();
                    let result = (|| -> io::Result<()> {
                        let mut s = TcpStream::connect_timeout(&dst, WAIT)?;
                        op = "configure";
                        s.set_read_timeout(Some(WAIT))?;
                        s.set_write_timeout(Some(WAIT))?;
                        op = "write";
                        s.write_all(tag.as_bytes())?;
                        op = "read";
                        let mut reply = [0; 10];
                        s.read_exact(&mut reply)?;
                        if reply != tag.as_bytes() {
                            return Err(io::ErrorKind::InvalidData.into());
                        }
                        Ok(())
                    })();
                    let end = clock_ms();
                    let key = match result {
                        Ok(()) => "echo".to_string(),
                        Err(e) => format!("{op}/{:?}/{}", e.kind(), e.raw_os_error().unwrap_or(-1)),
                    };
                    let count = counts.entry(key.clone()).or_insert(0);
                    *count += 1;
                    println!("TRY {tag} {at} {end} {key}");
                    thread::sleep(Duration::from_millis(100));
                }
                for (key, n) in counts {
                    println!("SUM {tag} {first} {} {key} {n}", clock_ms());
                }
            });
        }
    });
}
fn stress(addrs: [SocketAddr; 2], role: &str) {
    thread::scope(|scope| {
        for dst in addrs {
            scope.spawn(move || {
                let tag = format!("VG73-{role}2-T{}", if dst.is_ipv4() { 4 } else { 6 });
                let (mut ok, mut denied, mut other) = (0, 0, 0);
                let start = std::time::Instant::now();
                while start.elapsed() < Duration::from_secs(25) {
                    match probe(dst, &tag, true) {
                        Ok(()) => ok += 1,
                        Err(e) if e.raw_os_error() == Some(10013) => denied += 1,
                        Err(_) => other += 1,
                    }
                    thread::sleep(Duration::from_millis(100));
                }
                println!("{tag} ECHO={ok} DENIED={denied} OTHER={other}");
            });
        }
    });
}
fn tcp_echo(mut s: TcpStream, family: &[u8]) -> io::Result<()> {
    if !local(s.peer_addr()?) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    s.set_read_timeout(Some(WAIT))?;
    s.set_write_timeout(Some(WAIT))?;
    let mut b = [0; 10];
    s.read_exact(&mut b)?;
    if valid(&b, family) {
        use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
        static COUNTS: [AtomicUsize; 4] = [const { AtomicUsize::new(0) }; 4];
        if let Some(i) = stress_bucket(&b) {
            let n = COUNTS[i].fetch_add(1, Relaxed) + 1;
            if i < 2 || n % 50 == 0 {
                println!("RX {} total={n}", String::from_utf8_lossy(&b));
            }
        } else {
            println!(
                "RX {} A4/A6/B4/B6={:?}",
                String::from_utf8_lossy(&b),
                COUNTS.each_ref().map(|n| n.load(Relaxed))
            );
        }
        return s.write_all(&b);
    }
    let role = b[5];
    s.set_read_timeout(Some(Duration::from_secs(900)))?;
    for phase in 5..=8 {
        if phase > 5 {
            s.read_exact(&mut b)?;
        }
        if !valid(&b, &[b'H', family[1]]) || b[5] != role || b[6] != b'0' + phase {
            return Err(io::ErrorKind::InvalidData.into());
        }
        println!("RX {}", String::from_utf8_lossy(&b));
        s.write_all(&b)?;
    }
    Ok(())
}
// Use each socket exactly once per phase. A failed operation never causes
// a new connection. Echoes include the phase to reject delayed replies.
fn held(addrs: [SocketAddr; 2], role: &str) -> io::Result<()> {
    let mut sockets = Vec::new();
    for dst in addrs {
        let s = TcpStream::connect_timeout(&dst, WAIT)?;
        s.set_read_timeout(Some(WAIT))?;
        s.set_write_timeout(Some(WAIT))?;
        sockets.push((s, if dst.is_ipv4() { 4 } else { 6 }));
    }
    let start = std::time::Instant::now();
    for phase in 5..=8 {
        while !std::fs::read_to_string("phase.txt").is_ok_and(|s| next_phase(s.trim(), phase)) {
            if start.elapsed() > Duration::from_secs(900) {
                return Err(io::ErrorKind::TimedOut.into());
            }
            thread::sleep(Duration::from_millis(200));
        }
        for (s, family) in &mut sockets {
            let tag = format!("VG73-{role}{phase}-H{family}");
            let mut reply = [0; 10];
            match s
                .write_all(tag.as_bytes())
                .and_then(|_| s.read_exact(&mut reply))
            {
                Ok(()) if reply == tag.as_bytes() => println!("{tag} ECHO"),
                Ok(()) => println!("{tag} WRONG"),
                Err(e) => println!("{tag} ERR {}", e.raw_os_error().unwrap_or(-1)),
            }
        }
        io::stdout().flush()?;
    }
    Ok(())
}
fn serve(addrs: [SocketAddr; 2]) -> io::Result<()> {
    let mut listeners = vec![];
    for addr in addrs {
        let tcp = TcpListener::bind(addr)?;
        let udp = UdpSocket::bind(addr)?;
        let (t, u) = if addr.is_ipv4() {
            (b"T4", b"U4")
        } else {
            (b"T6", b"U6")
        };
        listeners.push((tcp, udp, t, u));
    }
    println!("READY TCP UDP IPv4 IPv6 on {PORT}");
    for (tcp, udp, t, u) in listeners {
        thread::spawn(move || {
            for incoming in tcp.incoming() {
                let Ok(s) = incoming else { break };
                thread::spawn(move || {
                    let _ = tcp_echo(s, t);
                });
            }
            std::process::exit(2)
        });
        thread::spawn(move || {
            let mut b = [0; 64];
            while let Ok((n, peer)) = udp.recv_from(&mut b) {
                if local(peer) && valid(&b[..n], u) {
                    println!("RX {}", String::from_utf8_lossy(&b[..n]));
                    let _ = udp.send_to(&b[..n], peer);
                }
            }
            std::process::exit(2)
        });
    }
    loop {
        thread::park()
    }
}
fn probe(dst: SocketAddr, tag: &str, tcp: bool) -> io::Result<()> {
    let mut reply = [0; 11];
    let n = if tcp {
        let mut s = TcpStream::connect_timeout(&dst, WAIT)?;
        s.set_read_timeout(Some(WAIT))?;
        s.set_write_timeout(Some(WAIT))?;
        s.write_all(tag.as_bytes())?;
        s.read_exact(&mut reply[..10])?;
        10
    } else {
        let s = UdpSocket::bind(if dst.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" })?;
        s.set_read_timeout(Some(WAIT))?;
        s.connect(dst)?;
        s.send(tag.as_bytes())?;
        s.recv(&mut reply)?
    };
    if &reply[..n] != tag.as_bytes() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}
fn main() -> io::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.as_slice() == ["stamp"] {
        println!("{}", clock_ms());
        return Ok(());
    }
    let [mode, v4, v6, idx] = &args[..] else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    let addrs = pair(v4, v6, idx.parse().unwrap_or(0)).ok_or(io::ErrorKind::InvalidInput)?;
    if mode == "listen" {
        return serve(addrs);
    }
    let exe = std::env::current_exe()?;
    let role = match exe.file_name().and_then(|s| s.to_str()) {
        Some("a.exe") => "A",
        Some("b.exe") => "B",
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    if let Some((phase, seconds)) = timing(mode) {
        timed(addrs, role, phase, seconds);
        return Ok(());
    }
    if mode == "stress" {
        stress(addrs, role);
        return Ok(());
    }
    if mode == "hold" {
        return held(addrs, role);
    }
    if mode.len() != 1 || !(b'1'..=b'8').contains(&mode.as_bytes()[0]) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut failed = false;
    for dst in addrs {
        for tcp in [true, false] {
            let tag = format!(
                "VG73-{role}{mode}-{}{}",
                if tcp { "T" } else { "U" },
                if dst.is_ipv4() { 4 } else { 6 }
            );
            match probe(dst, &tag, tcp) {
                Ok(()) => println!("{tag} ECHO"),
                Err(e) => {
                    failed = true;
                    println!("{tag} ERR {}", e.raw_os_error().unwrap_or(-1))
                }
            }
        }
    }
    if failed {
        std::process::exit(3)
    }
    Ok(())
}
