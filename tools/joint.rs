// SPDX-License-Identifier: GPL-3.0-only
//! Single B/B lifecycle diagnostic. The standalone programs keep their own CLIs.
#[allow(dead_code)]
mod guest_instance_tags;
#[allow(dead_code)]
mod tun_lab;
use std::io;

fn parse(args: &[String]) -> io::Result<(bool, u32, [u8; 32])> {
    let bad = || io::Error::other("expected joint SCM_PID RUN32");
    let [mode, pid, nonce] = args else {
        return Err(bad());
    };
    let pid = pid.parse::<u32>().map_err(|_| bad())?;
    if !matches!(mode.as_str(), "joint" | "reopen")
        || pid == 0
        || pid == std::process::id()
        || nonce.len() != 32
        || !nonce
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        || nonce.bytes().all(|b| b == b'0')
    {
        return Err(bad());
    }
    Ok((
        mode == "reopen",
        pid,
        guest_instance_tags::tcp_window::token(nonce),
    ))
}

fn measure(
    luid: u64,
    expected: u32,
    route: impl Fn() -> Option<u32>,
    watch: impl FnOnce(&dyn Fn() -> bool) -> bool,
) -> io::Result<()> {
    let stable = || expected != 0 && route() == Some(expected);
    if luid == 0 || !stable() {
        return Err(io::Error::other("missing adapter or route changed"));
    }
    println!(
        "TCP_CANDIDATE pid={} luid={luid} owner=UNVERIFIED",
        std::process::id()
    );
    if !watch(&stable) || !stable() {
        return Err(io::Error::other("incomplete TCP window or route changed"));
    }
    Ok(())
}

#[cfg(not(test))]
fn main() -> io::Result<()> {
    use guest_instance_tags::tcp_window;
    use std::{fs, os::windows::fs::OpenOptionsExt, path::Path, process::Command};
    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn GetBestInterface(dest: u32, index: *mut u32) -> u32;
    }
    let (reopen, pid, nonce) = parse(&std::env::args().skip(1).collect::<Vec<_>>())?;
    if std::env::current_exe()? != Path::new(r"C:\Program Files\VGProbe\joint.exe")
        || fs::read_to_string(r"C:\VG73\isolated94.txt")?.trim() != "VG94-PRIVATE-RESTORED"
        || fs::read_to_string(r"C:\VG73\joint.run")?.trim().as_bytes() != nonce
    {
        return Err(io::Error::other("guest or run mismatch"));
    }
    let peer = tcp_window::private_peer();
    let std::net::IpAddr::V4(ip) = peer.ip() else {
        return Err(io::Error::other("expected IPv4"));
    };
    let route = move || {
        let mut idx = 0;
        // SAFETY: user mode. IPv4 bytes in network order and live aligned ULONG output.
        let rc = unsafe { GetBestInterface(u32::from_ne_bytes(ip.octets()), &mut idx) };
        (rc == 0 && idx != 0).then_some(idx)
    };
    let expected = route().ok_or_else(|| io::Error::other("no Private interface"))?;
    // Deny writes/deletion through session close. Guest directory ACLs are a prerequisite.
    let _dll = fs::OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(r"C:\VG73\wintun.dll")?;
    let status = Command::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", r#"$ErrorActionPreference='Stop'
        foreach($p in 'C:\VG73','C:\VG73\wintun.dll'){
          if((Get-Item -LiteralPath $p).Attributes -band [IO.FileAttributes]::ReparsePoint){exit 1}
        }
        if((Get-FileHash -LiteralPath 'C:\VG73\wintun.dll' -Algorithm SHA256).Hash -ne 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce'){exit 2}
        if(Get-NetAdapter -IncludeHidden | Where-Object Name -eq VG94){exit 3}
        if(Get-CimInstance Win32_PnPEntity | Where-Object {$_.Present -and $_.Service -eq 'wintun'}){exit 4}
        exit 0"#]).status()?;
    if !status.success() || route() != Some(expected) {
        return Err(io::Error::other("preflight failed"));
    }
    println!(
        "RUN token={} service={pid} interface={expected}",
        String::from_utf8_lossy(&nonce)
    );
    tun_lab::joint_session(reopen, |luid| {
        measure(luid, expected, route, |stable| {
            stable()
                && guest_instance_tags::watch(pid, Some((peer, nonce)), move || {
                    route() == Some(expected)
                })
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    #[test]
    fn only_a_fixed_marker_and_service() {
        let token = "1234567890abcdef1234567890abcdef";
        let valid = format!("joint 987654 {token}");
        assert!(
            parse(&["reopen".into(), "987654".into(), token.into()])
                .unwrap()
                .0
        );
        for cmd in [
            "joint 0 1234567890abcdef1234567890abcdef",
            "joint 1 00000000000000000000000000000000",
            "joint 1 hello",
            "control 1 1234567890abcdef1234567890abcdef",
            &format!("{valid} extra"),
            &format!("joint {} {token}", std::process::id()),
        ] {
            assert!(parse(&cmd.split_whitespace().map(String::from).collect::<Vec<_>>()).is_err());
        }
        assert!(
            parse(
                &valid
                    .split_whitespace()
                    .map(String::from)
                    .collect::<Vec<_>>()
            )
            .is_ok()
        );
    }
    #[test]
    fn adapter_before_attempt_and_route_through_read() {
        for (luid, idx) in [(0, Some(3)), (4, None), (4, Some(7))] {
            assert!(measure(luid, 3, || idx, |_| panic!("unexpected ARM")).is_err());
        }
        let idx = Cell::new(Some(3));
        assert!(
            measure(
                4,
                3,
                || idx.get(),
                |check| {
                    idx.set(Some(7));
                    assert!(!check());
                    true
                }
            )
            .is_err()
        );
        assert!(measure(4, 3, || Some(3), |_| false).is_err());
        assert!(measure(4, 3, || Some(3), |check| check()).is_ok());
    }
}
