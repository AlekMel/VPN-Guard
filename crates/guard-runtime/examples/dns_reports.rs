// SPDX-License-Identifier: GPL-3.0-only
//! Explicit lab-only process harness. No service, DNS settings or device.
#[cfg(windows)]
#[path = "../src/windows/observe/dns/preplan/signer.rs"]
mod signer;
#[cfg(not(windows))]
fn main() {
    panic!("requires Windows CNG");
}
#[cfg(windows)]
fn main() {
    lab::run();
}

#[cfg(windows)]
mod lab {
    use super::signer::Signer;
    use guard_runtime::dns::preplan::{
        Challenge,
        local::{Endpoints, Event, Report},
    };
    use std::{
        io::{Read, Write},
        net::{Ipv4Addr, SocketAddr, UdpSocket},
        process::{Child, Command, Stdio},
        sync::mpsc::{self, Receiver},
        time::{Duration, Instant},
    };
    use windows_sys::Win32::Security::Cryptography::{
        BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
    };

    fn address(port: u16) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, port))
    }
    fn socket() -> UdpSocket {
        let s = UdpSocket::bind(address(0)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s
    }
    fn query(c: &Challenge, step: u8) -> Vec<u8> {
        let mut bytes = vec![c.nonce[0], step, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        match step {
            0 => bytes.extend(b"\x04open"),
            1 => (),
            2 => bytes.extend(b"\x05close"),
            _ => unreachable!(),
        }
        for label in c.name().split('.') {
            bytes.push(label.len() as u8);
            bytes.extend(label.as_bytes());
        }
        bytes.extend(b"\0\0\x01\0\x01");
        bytes
    }
    fn answer(mut packet: Vec<u8>, alternate: bool) -> Vec<u8> {
        packet[2] = 0x81;
        packet[3] = 0x80;
        packet[7] = 1;
        packet.extend(b"\xc0\x0c\0\x01\0\x01\0\0\0\0\0\x04\xc0\0\x02");
        packet.push(if alternate { 8 } else { 7 });
        packet
    }
    fn exchange(s: &UdpSocket, port: u16, packet: Vec<u8>, alt: bool) {
        assert_eq!(s.send_to(&packet, address(port)).unwrap(), packet.len());
        let mut buf = [0; 512];
        let (n, peer) = s.recv_from(&mut buf).unwrap();
        assert_eq!(peer, address(port));
        assert_eq!(&buf[..n], answer(packet, alt));
    }
    fn source(alternate: bool) {
        let s = socket();
        let port = s.local_addr().unwrap().port();
        let key = Signer::new();
        let mut out = std::io::stdout().lock();
        out.write_all(&port.to_be_bytes()).unwrap();
        out.write_all(&key.2).unwrap();
        out.flush().unwrap();
        let mut input = [0; 50];
        std::io::stdin().read_exact(&mut input).unwrap();
        let client = u16::from_be_bytes(input[..2].try_into().unwrap());
        assert!(client != 0 && client != port);
        let c = Challenge {
            nonce: input[2..18].try_into().unwrap(),
            context: input[18..].try_into().unwrap(),
        };
        let mut event = if alternate {
            Event::Calibrated
        } else {
            Event::Delivered
        };
        let mut step = if alternate { 0 } else { 1 };
        loop {
            let mut buf = [0; 512];
            let (n, peer) = s.recv_from(&mut buf).unwrap();
            assert_eq!(peer, address(client));
            let packet = &buf[..n];
            if alternate && step == 2 && event == Event::Calibrated && packet == query(&c, 1) {
                event = Event::CrossDelivery;
            } else {
                assert_eq!(packet, query(&c, step));
                step += 2;
            }
            let response = answer(packet.to_vec(), alternate);
            assert_eq!(s.send_to(&response, peer).unwrap(), response.len());
            if step > 2 {
                break;
            }
        }
        out.write_all(&[match event {
            Event::Delivered => 1,
            Event::Calibrated => 2,
            Event::CrossDelivery => 3,
        }])
        .unwrap();
        out.write_all(&key.sign(event.digest(&c, client, port)))
            .unwrap();
        out.flush().unwrap();
    }
    struct Source {
        child: Child,
        frames: Receiver<Vec<u8>>,
        port: u16,
        pin: [u8; 64],
    }
    impl Drop for Source {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
    impl Source {
        fn start(role: &str) -> Self {
            let mut child = Command::new(std::env::current_exe().unwrap())
                .arg(role)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut pipe = child.stdout.take().unwrap();
            let (tx, frames) = mpsc::sync_channel(2);
            let mut s = Self {
                child,
                frames,
                port: 0,
                pin: [0; 64],
            };
            std::thread::spawn(move || {
                for n in [66, 65] {
                    let mut frame = vec![0; n];
                    if pipe.read_exact(&mut frame).is_err() || tx.send(frame).is_err() {
                        return;
                    }
                }
            });
            let hello = s.frames.recv_timeout(Duration::from_secs(5)).unwrap();
            s.port = u16::from_be_bytes(hello[..2].try_into().unwrap());
            s.pin.copy_from_slice(&hello[2..]);
            s
        }
        fn begin(&mut self, client: u16, c: &Challenge) {
            let mut input = self.child.stdin.take().unwrap();
            input.write_all(&client.to_be_bytes()).unwrap();
            input.write_all(&c.nonce).unwrap();
            input.write_all(&c.context).unwrap();
        }
        fn report(&self, until: Instant) -> Option<Report> {
            let frame = self
                .frames
                .recv_timeout(until.checked_duration_since(Instant::now())?)
                .ok()?;
            let event = match frame[0] {
                1 => Event::Delivered,
                2 => Event::Calibrated,
                3 => Event::CrossDelivery,
                _ => return None,
            };
            Some(Report {
                event,
                signature: frame[1..].try_into().ok()?,
            })
        }
    }
    fn trial(expected: Option<Event>) {
        let s = socket();
        let client = s.local_addr().unwrap().port();
        let mut a = Source::start("primary");
        let mut b = Source::start("alternate");
        assert_ne!(a.child.id(), b.child.id());
        let endpoints = Endpoints {
            client,
            servers: [a.port, b.port],
            pins: [a.pin, b.pin],
        };
        assert_ne!(a.pin, b.pin);
        let mut random = [0; 48];
        // SAFETY: user mode. System RNG fills one live 48-byte stack buffer.
        assert_eq!(
            unsafe {
                BCryptGenRandom(
                    std::ptr::null_mut(),
                    random.as_mut_ptr(),
                    48,
                    BCRYPT_USE_SYSTEM_PREFERRED_RNG,
                )
            },
            0
        );
        // Standalone random trial ID. Never synthesize a service Control.
        let c = Challenge {
            nonce: random[..16].try_into().unwrap(),
            context: random[16..].try_into().unwrap(),
        };
        let until = Instant::now() + Duration::from_secs(5);
        a.begin(client, &c);
        b.begin(client, &c);
        exchange(&s, b.port, query(&c, 0), true);
        exchange(&s, a.port, query(&c, 1), false);
        if expected == Some(Event::CrossDelivery) {
            exchange(&s, b.port, query(&c, 1), true);
        }
        if expected.is_some() {
            exchange(&s, b.port, query(&c, 2), true);
        } else {
            // Only our own fixture, while waiting for the closing query.
            b.child.kill().unwrap();
            b.child.wait().unwrap();
        }
        let first = a.report(until).expect("missing resolver report");
        let second = b.report(until);
        assert_eq!(second.is_some(), expected.is_some());
        let result = endpoints.check(&c, [Some(first), second]);
        assert!(Instant::now() < until);
        assert_eq!(result, expected);
        println!(
            "resolver PID {} alternate PID {} report pair {:?} isolation unverified",
            a.child.id(),
            b.child.id(),
            result
        );
    }
    pub fn run() {
        match std::env::args().nth(1).as_deref() {
            Some("primary") => source(false),
            Some("alternate") => source(true),
            Some("--self-test") => {
                trial(Some(Event::Calibrated));
                trial(Some(Event::CrossDelivery));
                trial(None);
            }
            _ => panic!("expected --self-test"),
        }
    }
}
