// SPDX-License-Identifier: GPL-3.0-only
//! Windows lab only. Spawn this same EXE to collect bounded native stdout.
//! No caller-supplied executable, log file or private key.
#![allow(
    clippy::duplicate_mod,
    reason = "Both standalone CLI roots include their own tun_lab and run in separate child processes"
)]
#[path = "dns_alternate.rs"]
mod alternate;
#[path = "dns_source_cng.rs"]
mod cng;
#[path = "tun_observer.rs"]
mod vg;

use cng::Key;
use std::{
    fs::File,
    io::{self, BufRead, BufReader, Read, Write},
    net::Ipv4Addr,
    path::Path,
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};
const GUEST: &str = "169.254.79.45";

fn now() -> io::Result<u128> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_millis())
}
fn line() -> io::Result<String> {
    let mut s = String::new();
    io::stdin().lock().take(128).read_line(&mut s)?;
    Ok(s.trim().to_owned())
}
fn nonce(token: &str) -> io::Result<[u8; 16]> {
    if token.len() != 32
        || !token
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut bytes = [0; 16];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(&token[2 * i..2 * i + 2], 16)
            .map_err(|_| io::ErrorKind::InvalidInput)?;
    }
    if bytes == [0; 16] {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(bytes)
}
struct Run {
    token: String,
    base: u16,
    alt: Ipv4Addr,
}
impl Run {
    fn envelope(
        &self,
        k: &Key,
        role: &str,
        start: u128,
        stop: u128,
        code: i32,
        log: &[u8],
    ) -> io::Result<Vec<u8>> {
        let prefix = format!("RUN token={}\n", self.token);
        if stop < start
            || log.len() > 65536
            || !log.is_ascii()
            || !log.starts_with(prefix.as_bytes())
            || !log.ends_with(b"\n")
        {
            return Err(io::Error::other("invalid observation"));
        }
        let mut body = format!(
            "{role} {} {} {} {start} {stop} {code}\n",
            self.token, self.base, self.alt
        )
        .into_bytes();
        body.extend(log);
        let mut out = k.sign(role, &nonce(&self.token)?, &body)?.to_vec();
        out.extend(body);
        Ok(out)
    }
    fn collect(&self, k: &Key, role: &str, folder: &Path) -> io::Result<()> {
        let mut cmd = Command::new(std::env::current_exe()?);
        cmd.args(["--run", &self.token]);
        match role {
            "vg" => {
                cmd.arg("series").arg(self.base.to_string());
            }
            "alt" | "open" | "close" => {
                cmd.arg(if role == "alt" { "watch" } else { role })
                    .arg(self.base.to_string())
                    .arg(&self.token)
                    .arg(self.alt.to_string())
                    .arg(GUEST);
            }
            _ => return Err(io::ErrorKind::InvalidInput.into()),
        }
        let mut output = File::create_new(folder.join(format!("{role}.sig")))?;
        let start = now()?;
        let mut child = cmd.stdin(Stdio::null()).stdout(Stdio::piped()).spawn()?;
        let mut log = Vec::new();
        let mut input = BufReader::new(child.stdout.take().unwrap().take(65537));
        let capture = (|| -> io::Result<()> {
            loop {
                let pos = log.len();
                if input.read_until(b'\n', &mut log)? == 0 {
                    break;
                }
                if log.len() > 65536 {
                    return Err(io::Error::other("oversize journal"));
                }
                io::stdout().write_all(&log[pos..])?;
            }
            Ok(())
        })();
        if capture.is_err() {
            let _ = child.kill();
        }
        let status = child.wait()?;
        capture?;
        let code = status.code().ok_or(io::ErrorKind::Interrupted)?;
        let bytes = self.envelope(k, role, start, now()?, code, &log)?;
        output.write_all(&bytes)?;
        output.sync_all()?;
        if code != 0 {
            return Err(io::Error::other("source failed, inspect negative report"));
        }
        Ok(())
    }
}
fn main() -> io::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|s| s == "--run") {
        return match args.get(2).map(String::as_str) {
            Some("series") if args.len() == 4 => vg::main(),
            Some("watch" | "open" | "close") if args.len() == 7 && args[6] == GUEST => {
                alternate::main()
            }
            _ => Err(io::ErrorKind::InvalidInput.into()),
        };
    }
    if args == ["check"] {
        let k = Key::new()?;
        k.pin()?;
        k.sign("check", &[0; 16], b"component check")?;
        println!("CNG P-256 SHA256 available. No network test.");
        return Ok(());
    }
    let [role, folder, base, alt] = args.as_slice() else {
        return Err(io::Error::other("check | vg|alt|guest OUT BASE ALT_IP"));
    };
    let folder = Path::new(folder);
    let base: u16 = base.parse().map_err(|_| io::ErrorKind::InvalidInput)?;
    let address: Ipv4Addr = alt.parse().map_err(|_| io::ErrorKind::InvalidInput)?;
    if !matches!(role.as_str(), "vg" | "alt" | "guest")
        || !folder.is_dir()
        || !(1..=65533).contains(&base)
        || !address.is_link_local()
        || matches!(address.octets()[2], 0 | 255)
        || matches!(alt.as_str(), GUEST | "169.254.184.77")
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    if std::fs::read_to_string(std::env::current_exe()?.with_file_name("isolated94.txt"))?.trim()
        != "VG94-PRIVATE-RESTORED"
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let key = Key::new()?;
    println!("{role} {}", key.pin()?);
    println!("Registered run nonce:");
    io::stdout().flush()?;
    let token = line()?;
    nonce(&token)?;
    let run = Run {
        token,
        base,
        alt: address,
    };
    if role == "guest" {
        run.collect(&key, "open", folder)?;
        println!("After VG94 trial type close:");
        io::stdout().flush()?;
        if line()? != "close" {
            return Err(io::ErrorKind::Interrupted.into());
        }
        run.collect(&key, "close", folder)
    } else {
        run.collect(&key, role, folder)
    }
}

#[cfg(test)]
#[path = "dns_source_tests.rs"]
mod tests;
