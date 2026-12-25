// SPDX-License-Identifier: GPL-3.0-only
//! Separate Private observer. Only the addressed VG94 endpoint, no forwarding.
#[cfg(test)]
#[path = "tun_observer_tests.rs"]
mod tests;
#[allow(dead_code)]
#[path = "tun_lab.rs"]
mod tun;
use std::{
    io,
    net::{Ipv4Addr, UdpSocket},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

struct Series {
    base: u16,
    masks: [u8; 3],
    last: usize,
    repeats: u32,
    late: bool,
    rejected: u32,
}
impl Series {
    fn new(base: u16) -> io::Result<Self> {
        if base == 0 || base.checked_add(2).is_none() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(Self {
            base,
            masks: [0; 3],
            last: 0,
            repeats: 0,
            late: false,
            rejected: 0,
        })
    }
    fn record(&mut self, id: u16, bit: u8) -> bool {
        let Some(slot) = id.checked_sub(self.base).filter(|n| *n < 3) else {
            return false;
        };
        let slot = slot as usize;
        if slot < self.last {
            self.late = true;
        }
        if self.masks[slot] & bit != 0 {
            self.repeats = self.repeats.saturating_add(1);
            return false;
        }
        self.masks[slot] |= bit;
        if slot < self.last {
            return false;
        }
        self.last = slot;
        true
    }
    fn receive(&mut self, packet: &[u8]) -> Option<Vec<u8>> {
        let (response, port, id) = tun::respond(packet)?;
        let v = packet[0] >> 4;
        let bit = 1 << (2 * u8::from(v == 6) + u8::from(port == tun::ECHO));
        let h = if v == 4 { 20 } else { 40 };
        let src = u16::from_be_bytes([packet[h], packet[h + 1]]);
        let accepted = self.record(id, bit);
        let ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()?
            .as_millis();
        println!(
            "RX inner IPv{v} port={port} id={id} src={src} unix_ms={ms} reply_planned={accepted}"
        );
        accepted.then_some(response)
    }
    fn result(&self) -> &'static str {
        match self.masks {
            _ if self.repeats != 0 => "REPEAT",
            _ if self.late => "OUT_OF_ORDER",
            _ if self.rejected != 0 => "UNEXPECTED",
            [15, 15, 15] => "DELIVERED",
            [15, 0, 15] => "NO_TARGET_RX",
            [15, _, 15] => "PARTIAL",
            _ => "NO_CONTROL",
        }
    }
}
fn pair(local: &str, remote: &str) -> io::Result<(Ipv4Addr, Ipv4Addr)> {
    let l = tun::peer(local)?;
    let r = tun::peer(remote)?;
    if l == r {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok((l, r))
}
fn listen(
    socket: UdpSocket,
    remote: Ipv4Addr,
    mut s: Series,
    limit: Duration,
    tail: Duration,
) -> io::Result<Series> {
    let mut end = Instant::now() + limit;
    let mut closing = false;
    let mut packet = [0; 512];
    let mut peer = None;
    println!(
        "READY private UDP {} remote={remote} phases={},{},{} isolation=UNVERIFIED",
        socket.local_addr()?,
        s.base,
        s.base + 1,
        s.base + 2
    );
    while let Some(left) = end.checked_duration_since(Instant::now()) {
        if left.is_zero() {
            break;
        }
        socket.set_read_timeout(Some(left.min(Duration::from_millis(250))))?;
        let (n, from) = match socket.recv_from(&mut packet) {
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
        if from.ip() != remote {
            continue;
        }
        if from.port() < 1024 || peer.is_some_and(|p| p != from) {
            s.rejected = s.rejected.saturating_add(1);
            continue;
        }
        let Some(reply) = s.receive(&packet[..n]) else {
            s.rejected = s.rejected.saturating_add(1);
            continue;
        };
        if peer.is_none() {
            println!("OUTER peer={from}");
            peer = Some(from);
        }
        if socket.send_to(&reply, from)? != reply.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        if s.masks[2] == 15 && !closing {
            closing = true;
            end = end.min(Instant::now() + tail);
        }
    }
    Ok(s)
}
pub(crate) fn main() -> io::Result<()> {
    let args = tun::arguments()?;
    let (mode, local, remote) = match args.as_slice() {
        [mode, ..] if args.len() == 2 => (mode, "169.254.184.77", "169.254.79.45"),
        [mode, _, local, remote] => (mode, local.as_str(), remote.as_str()),
        _ => return Err(io::Error::other("check|series BASE [OBSERVER_IP GUEST_IP]")),
    };
    if !matches!(mode.as_str(), "check" | "series") {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let s = Series::new(args[1].parse().map_err(|_| io::ErrorKind::InvalidInput)?)?;
    let (l, r) = pair(local, remote)?;
    let marker = std::env::current_exe()?.with_file_name("isolated94.txt");
    if std::fs::read_to_string(marker)?.trim() != "VG94-PRIVATE-RESTORED" {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let socket = UdpSocket::bind((l, tun::OUTER))?;
    println!(
        "BOUND {} guest={r} isolation=UNVERIFIED",
        socket.local_addr()?
    );
    if mode == "check" {
        return Ok(());
    }
    let s = listen(
        socket,
        r,
        s,
        Duration::from_secs(180),
        Duration::from_secs(2),
    )?;
    println!(
        "VG94 base={} masks={:x},{:x},{:x} repeats={} late={} rejected={} result={} isolation=UNVERIFIED",
        s.base,
        s.masks[0],
        s.masks[1],
        s.masks[2],
        s.repeats,
        s.late,
        s.rejected,
        s.result()
    );
    if s.result() != "DELIVERED" {
        return Err(io::Error::other(s.result()));
    }
    Ok(())
}
