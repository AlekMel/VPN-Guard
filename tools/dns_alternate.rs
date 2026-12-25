// SPDX-License-Identifier: GPL-3.0-only
//! Separate addressed-only DNS fixture. Never forwards or uses OS DNS.
#[cfg(test)]
#[path = "dns_alternate_tests.rs"]
mod tests;
#[allow(dead_code)]
#[path = "tun_lab.rs"]
mod tun;
use std::{
    io,
    net::{Ipv4Addr, UdpSocket},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
struct Trial {
    base: u16,
    token: String,
    masks: [u8; 3],
    repeats: u32,
    late: bool,
    rejected: u32,
}
impl Trial {
    fn new(base: u16, token: &str) -> io::Result<Self> {
        if !(1..=65533).contains(&base)
            || token.len() != 32
            || !token.bytes().all(|c| c.is_ascii_hexdigit())
            || token.bytes().all(|c| c == b'0')
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(Self {
            base,
            token: token.to_ascii_lowercase(),
            masks: [0; 3],
            repeats: 0,
            late: false,
            rejected: 0,
        })
    }
    fn message(&self, step: usize, family: usize, response: bool) -> Vec<u8> {
        let mut bytes = tun::tagged(
            family,
            53,
            self.base + step as u16,
            response,
            if step == 1 { tun::run_token() } else { None },
        );
        if step != 1 {
            let mut labels = if step == 0 {
                b"\x04open".to_vec()
            } else {
                b"\x05close".to_vec()
            };
            labels.push(32);
            labels.extend(self.token.bytes());
            bytes.splice(12..12, labels);
        }
        if response {
            // Different A and AAAA RDATA from the VG94 resolver.
            *bytes.last_mut().unwrap() = 8;
        }
        bytes
    }
    fn receive(&mut self, buf: &[u8]) -> Option<Vec<u8>> {
        let id = u16::from_be_bytes(buf.get(..2)?.try_into().ok()?);
        let step = usize::from(id.checked_sub(self.base)?);
        if step > 2 {
            return None;
        }
        let family = (0..2).find(|&f| buf == self.message(step, f, false))?;
        let bit = 1 << family;
        if self.masks[step] & bit != 0 {
            self.repeats = self.repeats.saturating_add(1);
            return None;
        }
        if self.masks[step + 1..].iter().any(|&v| v != 0) {
            self.late = true;
        }
        self.masks[step] |= bit;
        Some(self.message(step, family, true))
    }
    fn status(&self) -> &'static str {
        if self.late {
            "LATE"
        } else if self.masks[1] != 0 {
            "CROSS_DELIVERY"
        } else if self.masks != [3, 0, 3] {
            "NO_CONTROL"
        } else if self.repeats != 0 || self.rejected != 0 {
            "UNEXPECTED"
        } else {
            "CALIBRATED"
        }
    }
}
fn watch(
    socket: UdpSocket,
    guest: Ipv4Addr,
    mut t: Trial,
    limit: Duration,
    tail: Duration,
) -> io::Result<Trial> {
    let mut end = Instant::now() + limit;
    let mut closing = false;
    let mut buf = [0; 512];
    println!(
        "READY ALT base={} token={} local={} guest={guest}",
        t.base,
        t.token,
        socket.local_addr()?
    );
    while let Some(left) = end.checked_duration_since(Instant::now()) {
        if left.is_zero() {
            break;
        }
        socket.set_read_timeout(Some(left.min(Duration::from_millis(250))))?;
        let (n, from) = match socket.recv_from(&mut buf) {
            Ok(v) => v,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e),
        };
        if Instant::now() >= end {
            break;
        }
        if from.ip() != guest {
            continue;
        }
        let Some(reply) = t.receive(&buf[..n]) else {
            t.rejected = t.rejected.saturating_add(1);
            continue;
        };
        let ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_millis();
        println!(
            "ALT_RX id={} type={} peer={from} unix_ms={ms}",
            u16::from_be_bytes([buf[0], buf[1]]),
            buf[n - 3]
        );
        if from.port() < 1024 {
            t.rejected = t.rejected.saturating_add(1);
            continue;
        }
        if socket.send_to(&reply, from)? != reply.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        if t.masks[2] == 3 && !closing {
            end = end.min(Instant::now() + tail);
            closing = true;
        }
    }
    Ok(t)
}
fn probe(socket: &UdpSocket, t: &Trial, step: usize) -> io::Result<()> {
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    for family in 0..2 {
        let q = t.message(step, family, false);
        if socket.send(&q)? != q.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        let mut reply = [0; 512];
        let n = socket.recv(&mut reply)?;
        if reply[..n] != t.message(step, family, true) {
            return Err(io::ErrorKind::InvalidData.into());
        }
    }
    Ok(())
}
pub(crate) fn main() -> io::Result<()> {
    let args = tun::arguments()?;
    let [mode, base, token, observer, guest] = args.as_slice() else {
        return Err(io::Error::other(
            "watch|open|close|duplicate BASE TOKEN ALT_IP GUEST_IP",
        ));
    };
    let t = Trial::new(
        base.parse().map_err(|_| io::ErrorKind::InvalidInput)?,
        token,
    )?;
    if tun::run_token().is_some_and(|v| v != t.token) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let alt = tun::peer(observer)?;
    let client = tun::peer(guest)?;
    let primary = Ipv4Addr::new(169, 254, 184, 77);
    if alt == client || alt == primary || client == primary {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let marker = std::env::current_exe()?.with_file_name("isolated94.txt");
    if std::fs::read_to_string(marker)?.trim() != "VG94-PRIVATE-RESTORED" {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    if mode == "watch" {
        let socket = UdpSocket::bind((alt, 53))?;
        let r = watch(
            socket,
            client,
            t,
            Duration::from_secs(240),
            Duration::from_secs(8),
        )?;
        println!(
            "ALT base={} token={} masks={},{},{} repeats={} late={} rejected={} result={} isolation=UNVERIFIED",
            r.base,
            r.token,
            r.masks[0],
            r.masks[1],
            r.masks[2],
            r.repeats,
            r.late,
            r.rejected,
            r.status()
        );
        if r.status() != "CALIBRATED" {
            return Err(io::Error::other(r.status()));
        }
    } else {
        let step = match mode.as_str() {
            "open" => 0,
            "duplicate" => 1,
            "close" => 2,
            _ => return Err(io::ErrorKind::InvalidInput.into()),
        };
        let s = UdpSocket::bind((client, 0))?;
        s.connect((alt, 53))?;
        probe(&s, &t, step)?;
        println!(
            "ALT_CLIENT base={} token={} mode={mode} local={} peer={} match=2/2 isolation=UNVERIFIED",
            t.base,
            t.token,
            s.local_addr()?,
            s.peer_addr()?
        );
    }
    Ok(())
}
