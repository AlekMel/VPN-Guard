// SPDX-License-Identifier: GPL-3.0-only
//! Single controlled attempt. No production authorization path.
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    thread,
    time::{Duration, Instant},
};

#[cfg(not(test))]
pub const ENDPOINT: &str = "93.184.216.34:443";
#[cfg(not(test))]
const SOURCE: &str = "93.184.216.33";
const LIMIT: Duration = Duration::from_secs(2);

#[link(name = "api-ms-win-core-realtime-l1-1-1", kind = "raw-dylib")]
unsafe extern "system" {
    fn QueryInterruptTimePrecise(t: *mut u64);
}
pub(crate) fn clock() -> u64 {
    let mut t = 0;
    // SAFETY: user mode. Synchronous call writes a single live stack u64.
    unsafe { QueryInterruptTimePrecise(&mut t) };
    t
}

#[derive(Clone, Default)]
pub struct Window {
    arm: Option<(u64, u64)>,
    read: Option<(u64, u64)>,
    invalid: bool,
    floor: u64,
}
impl Window {
    #[cfg(vg_owner_sync)]
    #[allow(dead_code)]
    pub(crate) fn after(floor: u64) -> Self {
        Self {
            floor,
            invalid: floor == 0,
            ..Self::default()
        }
    }

    #[cfg(any(test, not(vg_run_id)))]
    pub fn accept(&mut self, data: &[u8], service: u32, carrier: u32) -> bool {
        if service == 0 || carrier == 0 || data.get(..4) != Some(service.to_le_bytes().as_slice()) {
            return false;
        }
        let Some(tail) = data.get(4..).and_then(|b| b.strip_prefix(b"VGTC1 ")) else {
            return false;
        };
        let Some(text) = tail
            .iter()
            .position(|&b| b == 0)
            .and_then(|n| std::str::from_utf8(&tail[..n]).ok())
        else {
            self.invalid = true;
            return false;
        };
        let fields = text.split(' ').collect::<Vec<_>>();
        let [pid, kind, a, b] = fields.as_slice() else {
            self.invalid = true;
            return false;
        };
        if pid.parse::<u32>() != Ok(carrier) {
            return false;
        }
        let (Ok(a), Ok(b)) = (a.parse::<u64>(), b.parse::<u64>()) else {
            self.invalid = true;
            return false;
        };
        self.record(kind, a, b)
    }
    pub(crate) fn record(&mut self, kind: &str, a: u64, b: u64) -> bool {
        if self.invalid || a <= self.floor || b < a || a / 10_000_000 != b / 10_000_000 {
            self.invalid = true;
            return false;
        }
        if !matches!(kind, "ARM" | "READ") {
            self.invalid = true;
            return false;
        }
        println!("{kind} begin={a} end={b} elapsed_100ns={}", b - a);
        match (kind, self.arm, self.read) {
            ("ARM", None, None) => {
                self.arm = Some((a, b));
                true
            }
            ("READ", Some((start, end)), None)
                if a > end && start / 10_000_000 == b / 10_000_000 =>
            {
                self.read = Some((a, b));
                false
            }
            _ => {
                self.invalid = true;
                false
            }
        }
    }
    #[cfg(vg_run_id)]
    #[allow(dead_code)]
    pub(crate) fn final_at(&self, at: u64, now: u64) -> bool {
        !self.invalid
            && matches!((self.arm,self.read),(Some((start,_)),Some((_,end))) if
          end<=at && at<=now && now-start<20_000_000)
    }
    pub fn contains(&self, t: u64) -> bool {
        !self.invalid && matches!((self.arm,self.read),(Some((_,a)),Some((b,_))) if a<t && t<b)
    }
    #[cfg(not(test))]
    pub fn fresh(&self) -> bool {
        self.fresh_at(clock())
    }
    pub(crate) fn fresh_at(&self, now: u64) -> bool {
        !self.invalid
            && self.read.is_none()
            && self.arm.is_some_and(|(_, end)| {
                now / 10_000_000 == end / 10_000_000 && now >= end && now - end < 750_000
            })
    }
}
pub fn token(s: &str) -> [u8; 32] {
    assert!(
        s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()) && s.bytes().any(|b| b != b'0')
    );
    s.as_bytes().try_into().unwrap()
}
pub fn attempt(peer: SocketAddr, nonce: [u8; 32]) -> (u64, bool) {
    let start = clock();
    let result = TcpStream::connect_timeout(&peer, LIMIT);
    let end = clock();
    let echoed = match result {
        Err(e) => {
            println!(
                "CONNECT begin={start} end={end} error={:?} kind={:?}",
                e.raw_os_error(),
                e.kind()
            );
            false
        }
        Ok(mut s) => {
            println!("CONNECT begin={start} end={end} ok");
            let mut answer = [0; 32];
            let echo = s
                .set_write_timeout(Some(LIMIT))
                .and_then(|_| s.set_read_timeout(Some(LIMIT)))
                .and_then(|_| s.write_all(&nonce))
                .and_then(|_| s.read_exact(&mut answer));
            let matched = echo.is_ok() && answer == nonce;
            println!("echo={matched} end={}", clock());
            matched
        }
    };
    (start, echoed)
}
pub fn receive(listener: TcpListener, nonce: [u8; 32], expected: std::net::IpAddr) -> bool {
    listener.set_nonblocking(true).unwrap();
    println!("LISTEN");
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(45) {
        match listener.accept() {
            Ok((mut s, addr)) => {
                if addr.ip() != expected {
                    return false;
                }
                println!("ACCEPT at={}", clock());
                let mut input = [0; 32];
                if s.set_nonblocking(false)
                    .and_then(|_| s.set_read_timeout(Some(LIMIT)))
                    .and_then(|_| s.set_write_timeout(Some(LIMIT)))
                    .and_then(|_| s.read_exact(&mut input))
                    .is_err()
                    || input != nonce
                {
                    return false;
                }
                println!("RX at={}", clock());
                return s.write_all(&input).is_ok();
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(5))
            }
            Err(_) => return false,
        }
    }
    false
}

#[cfg(not(test))]
pub fn private_peer() -> SocketAddr {
    // Fixed disposable Hyper-V guest, only its single directly connected /30.
    // The operator verifies the Private switch separately before every run.
    assert!(std::process::Command::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
        .args(["-NoProfile","-NonInteractive","-Command",r#"$ErrorActionPreference='Stop';
        $id=(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters').VirtualMachineId;
        if([guid]$id -ne [guid](Get-Content 'C:\VG73\tcp-guest.id' -Raw).Trim()){exit 1};
        $n=@(Get-NetAdapter | Where-Object Status -eq Up);
        $a=@(Get-NetIPAddress -IPAddress 93.184.216.33 -AddressFamily IPv4);
        $r=@(Find-NetRoute -RemoteIPAddress 93.184.216.34|Where-Object DestinationPrefix);
        if($n.Count -ne 1 -or $a.Count -ne 1 -or $a[0].PrefixLength -ne 30 -or $a[0].InterfaceIndex -ne $n[0].ifIndex -or
           $r.Count -ne 1 -or $r[0].DestinationPrefix -ne '93.184.216.32/30' -or $r[0].NextHop -ne '0.0.0.0' -or
           $r[0].InterfaceIndex -ne $n[0].ifIndex -or (Get-NetRoute|Where-Object DestinationPrefix -in '0.0.0.0/0','::/0')){exit 2}"#])
        .status().unwrap().success());
    ENDPOINT.parse().unwrap()
}
#[cfg(not(test))]
pub fn observer(nonce: [u8; 32]) {
    assert!(receive(
        TcpListener::bind(ENDPOINT).unwrap(),
        nonce,
        SOURCE.parse().unwrap()
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    fn event(w: &mut Window, s: &str) -> bool {
        let mut b = 1u32.to_le_bytes().to_vec();
        b.extend(format!("VGTC1 {s}\0").bytes());
        w.accept(&b, 1, 2)
    }
    #[test]
    fn one_arm_matching_process_and_strict_window() {
        let mut w = Window::default();
        assert!(!event(&mut w, "3 ARM 10 20"));
        assert!(event(&mut w, "2 ARM 10 20"));
        assert!(!w.contains(21));
        assert!(!event(&mut w, "2 READ 30 40"));
        assert!(w.contains(21));
        assert!(!w.contains(20) && !w.contains(30));
        assert!(!event(&mut w, "2 ARM 41 42"));
        assert!(!w.contains(21));
        for s in [
            "2 READ 30 10000000",
            "2 READ 30 29",
            "2 READ 20 30",
            "2 OTHER 30 40",
        ] {
            let mut w = Window::default();
            assert!(event(&mut w, "2 ARM 10 20"));
            assert!(!event(&mut w, s));
            assert!(!w.contains(21));
        }
    }
    #[test]
    fn delayed_worker_cannot_reuse_arm() {
        let mut w = Window::default();
        assert!(event(&mut w, "2 ARM 10 20"));
        assert!(!w.fresh_at(19));
        assert!(w.fresh_at(750019));
        assert!(!w.fresh_at(750020));
        assert!(!event(&mut w, "2 READ 30 40"));
        assert!(!w.fresh_at(41));
        let mut w = Window::default();
        assert!(event(&mut w, "2 ARM 9999998 9999999"));
        assert!(!w.fresh_at(10000000));
        assert!(!event(&mut w, "2 ARM 9999998 9999999"));
        assert!(!w.fresh_at(9999999));
    }
    #[test]
    #[cfg_attr(vg_owner_sync, ignore)]
    fn coordinated_loopback() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let n = token("00112233445566778899aabbccddeeff");
        let rx = thread::spawn(move || receive(l, n, addr.ip()));
        let mut w = Window::default();
        let start = clock();
        assert!(event(&mut w, &format!("2 ARM {start} {start}")));
        let worker = thread::spawn(move || attempt(addr, n));
        thread::sleep(Duration::from_millis(75));
        let end = clock();
        assert!(!event(&mut w, &format!("2 READ {end} {end}")));
        let (t, echoed) = worker.join().unwrap();
        assert!(echoed);
        assert!(rx.join().unwrap());
        assert!(t > start && t < end);
        assert_eq!(w.contains(t), start / 10_000_000 == end / 10_000_000);
    }
    #[test]
    #[cfg_attr(vg_owner_sync, ignore)]
    fn wrong_echo_fails_control_even_when_tcp_connected() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let n = token("00112233445566778899aabbccddeeff");
        let worker = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(LIMIT)).unwrap();
            let mut input = [0; 32];
            stream.read_exact(&mut input).unwrap();
            assert_eq!(input, n);
            input[0] ^= 1;
            stream.write_all(&input).unwrap();
        });
        let (_, echoed) = attempt(addr, n);
        worker.join().unwrap();
        assert!(!echoed);
    }
}
