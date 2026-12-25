// SPDX-License-Identifier: GPL-3.0-only
use super::{
    probe,
    store::{Draft, Mode, Store, data_dir},
};
use guard_runtime::{Error, Policy, Request, Rule, Status, request};

pub fn endpoint(args: &[String]) -> Result<Option<u32>, Error> {
    match args {
        [] => Ok(None),
        [flag] if flag == "--admin" => Ok(None),
        [flag, pid] if flag == "--console" => pid
            .parse()
            .ok()
            .filter(|v| *v != 0)
            .map(Some)
            .ok_or(Error::Invalid),
        _ => Err(Error::Invalid),
    }
}
pub(crate) fn target() -> Result<Option<u32>, Error> {
    endpoint(&std::env::args().skip(1).collect::<Vec<_>>())
}
fn guid(s: &str) -> Result<[u8; 16], Error> {
    if s.is_empty() {
        return Ok([0; 16]);
    }
    if s.len() != 36 || !s.is_ascii() || ![8, 13, 18, 23].iter().all(|i| s.as_bytes()[*i] == b'-') {
        return Err(Error::Invalid);
    }
    let hex = s.replace('-', "");
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::Invalid);
    }
    let mut bytes = u128::from_str_radix(&hex, 16)
        .map_err(|_| Error::Invalid)?
        .to_be_bytes();
    bytes[..4].reverse();
    bytes[4..6].reverse();
    bytes[6..8].reverse();
    if bytes == [0; 16] {
        return Err(Error::Invalid);
    }
    Ok(bytes)
}
pub(crate) fn prepare(d: &Draft) -> Result<Policy, Error> {
    let mut rules = Vec::new();
    for r in &d.rules {
        if r.hold {
            return Err(Error::Invalid);
        }
        let (id, hash, _) = probe::inspect(&r.path, false).ok_or(Error::Invalid)?;
        if id != r.id || hash != r.hash {
            return Err(Error::Invalid);
        }
        let mut image = [0; 32];
        for (i, b) in image.iter_mut().enumerate() {
            *b = u8::from_str_radix(&hash[i * 2..i * 2 + 2], 16).map_err(|_| Error::Invalid)?;
        }
        rules.push(Rule {
            path: guard_driver_api::sha256(r.path.to_lowercase().as_bytes()),
            file: id,
            image,
            mode: match r.mode {
                Mode::Vpn => 1,
                Mode::Direct => 2,
                Mode::Block => 3,
            },
        });
    }
    let adapter = guid(&d.wifi)?;
    if rules.iter().any(|r| r.mode == 2)
        && !probe::Probe::read()
            .wifi
            .iter()
            .any(|a| a.2 == d.wifi && a.1)
    {
        return Err(Error::Invalid);
    }
    Ok(Policy { adapter, rules })
}
pub fn command(console: Option<u32>, op: &str, rev: u64) -> Result<Status, Error> {
    let req = match op {
        "save" => {
            let data = data_dir(console.is_some())
                .and_then(Store::open)
                .map_err(|_| Error::Storage)?
                .data;
            Request::Save(rev, prepare(&data)?)
        }
        "revoke" => Request::Revoke(rev),
        "restore" => Request::Restore(rev),
        "apply" => Request::Apply(rev),
        #[cfg(feature = "lab-wfp")]
        "lab-deny-install" => Request::Lab(rev, guard_runtime::Barrier::Install),
        #[cfg(feature = "lab-wfp")]
        "lab-deny-check" => Request::Lab(rev, guard_runtime::Barrier::Check),
        #[cfg(feature = "lab-wfp")]
        "lab-deny-remove" => Request::Lab(rev, guard_runtime::Barrier::Remove),
        #[cfg(feature = "lab-wfp")]
        "lab-deny-empty" => Request::Lab(rev, guard_runtime::Barrier::CheckEmpty),
        _ => return Err(Error::Invalid),
    };
    request(console, &req)
}

/// Run sibling binaries under the current account. The dedicated preview directory
/// and PID-qualified pipe cannot select the SCM endpoint.
pub fn preview() -> std::io::Result<()> {
    use std::{
        io::{self, BufRead, BufReader, Read},
        process::{Command, Stdio},
    };
    let exe = std::env::current_exe()?;
    let dir = data_dir(true)?;
    let mut server = Command::new(exe.with_file_name("guard-service.exe"))
        .arg("--managed")
        .arg(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let result = (|| {
        let mut line = String::new();
        let output = server
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("stdout"))?;
        BufReader::new(output.take(128)).read_line(&mut line)?;
        let pid = server.id();
        if line.trim() != format!("VPN Guard preview PID {pid}") {
            return Err(io::Error::other(
                "Проверьте, не запущена ли другая тестовая копия.",
            ));
        }
        let mut gui = exe.with_file_name("VPN Guard.exe");
        if !gui.exists() {
            gui = exe.with_file_name("guard-ui.exe")
        }
        let mut child = Command::new(gui)
            .arg("--console")
            .arg(pid.to_string())
            .stdin(Stdio::null())
            .spawn()?;
        println!("preview {pid} {}", child.id());
        if !child.wait()?.success() {
            return Err(io::Error::other("Ошибка окна VPN Guard."));
        }
        Ok(())
    })();
    drop(server.stdin.take());
    let status = server.wait()?;
    result?;
    if !status.success() {
        return Err(io::Error::other("Ошибка тестового процесса."));
    }
    Ok(())
}
#[test]
fn raw_guid_order_and_explicit_console_only() {
    assert_eq!(
        guid("00112233-4455-6677-8899-aabbccddeeff"),
        Ok(0x33221100554477668899aabbccddeeffu128.to_be_bytes())
    );
    assert!(guid("00000000-0000-0000-0000-000000000000").is_err());
    assert_eq!(
        endpoint(&["--console".into(), "0".into()]),
        Err(Error::Invalid)
    );
    assert_eq!(endpoint(&[]), Ok(None));
}

pub fn block(console: Option<u32>, op: &str, rev: u64, path: &str) -> Result<Status, Error> {
    use guard_runtime::Barrier;
    let (make, op) = if let Some(action) = op.strip_prefix("vpn-lock-") {
        (
            Request::VpnLock as fn(u64, Barrier, String) -> Request,
            action,
        )
    } else {
        (
            Request::Block as fn(u64, Barrier, String) -> Request,
            op.strip_prefix("block-")
                .or_else(|| {
                    if cfg!(feature = "lab-wfp") {
                        op.strip_prefix("lab-block-")
                    } else {
                        None
                    }
                })
                .ok_or(Error::Invalid)?,
        )
    };
    let action = match op {
        "install" => Barrier::Install,
        "check" => Barrier::Check,
        "remove" => Barrier::Remove,
        "empty" => Barrier::CheckEmpty,
        _ => return Err(Error::Invalid),
    };
    request(console, &make(rev, action, path.into()))
}
