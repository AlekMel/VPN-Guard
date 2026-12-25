// SPDX-License-Identifier: GPL-3.0-only
//! Guest-only supervisor. --test launches copies of this test binary only.
#[allow(dead_code)]
mod joint_ipc;
use joint_ipc::*;
use std::{
    fs::File,
    io,
    os::windows::io::{AsRawHandle, FromRawHandle},
    process::{Child, Command},
    time::{Duration, Instant},
};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateNamedPipeW(
        name: *const u16,
        access: u32,
        mode: u32,
        count: u32,
        out: u32,
        input: u32,
        timeout: u32,
        sa: *const (),
    ) -> *mut ();
    fn ConnectNamedPipe(pipe: *mut (), overlapped: *mut ()) -> i32;
}
#[link(name = "bcrypt")]
unsafe extern "system" {
    fn BCryptGenRandom(alg: *mut (), buf: *mut u8, len: u32, flags: u32) -> i32;
}

struct Trial {
    pipe: File,
    challenge: String,
    run: [u8; 32],
    reopen: bool,
}
impl Trial {
    fn new(run: &str, reopen: bool) -> io::Result<Self> {
        let mut bytes = [0u8; 16];
        // SAFETY: user mode. System RNG writes exactly the stack buffer length.
        ensure(
            unsafe { BCryptGenRandom(std::ptr::null_mut(), bytes.as_mut_ptr(), 16, 2) } == 0,
            "random",
        )?;
        let challenge = format!("{:032x}", u128::from_le_bytes(bytes));
        token(&challenge)?;
        let wide: Vec<_> = name(&challenge).encode_utf16().chain([0]).collect();
        // SAFETY: user mode. Live terminated name, non-inheritable handle,
        // first duplex instance, reject remote clients, no overlapped I/O.
        let raw = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                0x80003,
                8 | NOWAIT,
                1,
                512,
                512,
                0,
                std::ptr::null(),
            )
        };
        if raw as isize == -1 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: sole owner of the valid handle just returned. File closes it.
        let pipe = unsafe { File::from_raw_handle(raw.cast()) };
        Ok(Self {
            pipe,
            challenge,
            run: token(run)?,
            reopen,
        })
    }

    fn launch(&self, cmd: &mut Command) -> io::Result<Child> {
        cmd.env(ENV, format!("{}/{}", std::process::id(), self.challenge))
            .spawn()
    }

    fn connected(&self, child: &mut Child, deadline: Instant) -> io::Result<()> {
        loop {
            ensure(
                child.try_wait()?.is_none(),
                "client exited before connection",
            )?;
            // SAFETY: live synchronous user-mode handle. In NOWAIT mode
            // only ERROR_PIPE_CONNECTED proves a connected client.
            let waiting =
                unsafe { ConnectNamedPipe(self.pipe.as_raw_handle().cast(), std::ptr::null_mut()) };
            if waiting == 0 {
                match io::Error::last_os_error().raw_os_error() {
                    Some(535) => break,
                    Some(536) => (),
                    _ => return Err(io::Error::other("connect failed")),
                }
            }
            pause(deadline)?;
        }
        peer(&self.pipe, child.id(), true)
    }

    fn check(mut self, child: &mut Child, limit: Duration) -> io::Result<u64> {
        let deadline = Instant::now() + limit;
        self.connected(child, deadline)?;
        let expected = if self.reopen {
            &b"COoE"[..]
        } else {
            &b"CSE"[..]
        };
        let id = token(&self.challenge)?;
        let mut luid = 0;
        for (i, &op) in expected.iter().enumerate() {
            peer(&self.pipe, child.id(), true)?;
            let mut data = [0; SIZE];
            receive(&mut self.pipe, &mut data, deadline)?;
            // The retained child handle pins this process instance. Never
            // accept a self-declared PID or continue on a replacement pipe.
            peer(&self.pipe, child.id(), true)?;
            ensure(child.try_wait()?.is_none(), "dead client")?;
            if i == 0 {
                luid = u64::from_le_bytes(data[70..].try_into().unwrap());
            }
            let seq = (i + 1) as u8;
            ensure(
                luid != 0 && data == frame(&self.run, &id, seq, op, luid),
                "unexpected event",
            )?;
            send(&mut self.pipe, &[seq])?;
        }
        let mut receipt = [0];
        receive(&mut self.pipe, &mut receipt, deadline)?;
        ensure(receipt == *b"!", "missing End receipt")?;
        // No success on End alone. Require channel close, no trailing
        // bytes and the expected termination of this same process.
        loop {
            ensure(Instant::now() < deadline, "missing EOF")?;
            match available(&self.pipe) {
                Ok(0) => pause(deadline)?,
                Err(e) if e.raw_os_error() == Some(109) => break,
                _ => return Err(io::Error::other("trailing data or read failure")),
            }
        }
        loop {
            ensure(Instant::now() < deadline, "missing exit")?;
            if let Some(status) = child.try_wait()? {
                ensure(
                    status.code() == Some(if self.reopen { 1 } else { 0 }),
                    "unexpected client status",
                )?;
                return Ok(luid);
            }
            pause(deadline)?;
        }
    }
}

#[cfg(not(test))]
fn main() -> io::Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [mode, pid, run] = args.as_slice() else {
        return Err(io::Error::other("joint|reopen SCM_PID RUN32"));
    };
    ensure(
        matches!(mode.as_str(), "joint" | "reopen") && pid.parse::<u32>().is_ok_and(|v| v > 0),
        "bad arguments",
    )?;
    let reopen = mode == "reopen";
    let trial = Trial::new(run, reopen)?;
    ensure(
        std::fs::read_to_string(r"C:\VG73\isolated94.txt")?.trim() == "VG94-PRIVATE-RESTORED"
            && std::fs::read_to_string(r"C:\VG73\joint.run")?.trim() == run,
        "guest or run mismatch",
    )?;
    let mut cmd = Command::new(r"C:\Program Files\VGProbe\joint.exe");
    cmd.args([mode, pid, run]);
    let mut child = trial.launch(&mut cmd)?;
    println!(
        "SUPERVISED pid={} TUN_UNKNOWN SESSION_UNKNOWN NO_GRANT",
        child.id()
    );
    let result = trial.check(&mut child, Duration::from_secs(90));
    println!("TUN_UNKNOWN SESSION_UNKNOWN NO_GRANT");
    let luid = result?;
    let via = if reopen { "OPEN_NEGATIVE" } else { "CREATE" };
    println!(
        "CLIENT_REPORT_COMPLETE pid={} luid={luid} via={via}",
        child.id()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Stdio;
    const RUN: &str = "1234567890abcdef1234567890abcdef";
    fn helper(case: &str) -> Command {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args(["--exact", "tests::synthetic", "--ignored"])
            .env("VG_TEST_CASE", case)
            .stdout(Stdio::null());
        cmd
    }
    #[test]
    #[ignore = "spawned as an independent local pipe peer"]
    fn synthetic() {
        let case = std::env::var("VG_TEST_CASE").unwrap();
        if case == "idle" {
            std::thread::sleep(Duration::from_millis(350));
            return;
        }
        let mut c = Client::connect(RUN).unwrap_or_else(|_| std::process::exit(11));
        let mut s = &b"CSE"[..];
        match case.as_str() {
            "open" | "wrong-mode" => s = b"COoE",
            "open-only" => s = b"OoE",
            "false-start" => s = b"COSE",
            "missing" => s = b"CS",
            "skip" => s = b"CE",
            "duplicate" => s = b"CSSE",
            "stale-run" => c.run[0] = b'9',
            "old-channel" => c.id[0] ^= 1,
            "cut" => {
                send(&mut c.pipe, b"VGJ1").unwrap();
                return;
            }
            "stall" => {
                std::thread::sleep(Duration::from_millis(450));
                return;
            }
            _ => (),
        }
        for (i, &op) in s.iter().enumerate() {
            if case == "repeat-seq" && i == 1 {
                let b = frame(&c.run, &c.id, 1, op, 43);
                send(&mut c.pipe, &b).unwrap();
                std::thread::sleep(Duration::from_millis(80));
                return;
            }
            let luid = if case == "zero" {
                0
            } else if case == "switch" && i > 0 {
                44
            } else {
                43
            };
            let result = if op == b'E' && case != "no-receipt" {
                c.finish(luid)
            } else {
                c.event(op, luid)
            };
            if result.is_err() {
                std::process::exit(12)
            }
        }
        if case == "extra" {
            send(&mut c.pipe, b"E").unwrap();
        }
        drop(c);
        if matches!(case.as_str(), "open" | "bad-exit") {
            std::process::exit(1)
        }
    }
    fn run(case: &str, reopen: bool) -> io::Result<u64> {
        let t = Trial::new(RUN, reopen)?;
        let mut child = t.launch(&mut helper(case))?;
        let limit = Duration::from_millis(if case == "stall" { 200 } else { 3000 });
        let result = t.check(&mut child, limit);
        child.wait()?;
        result
    }
    #[test]
    fn both_handle_origins() {
        assert_eq!(run("create", false).unwrap(), 43);
        assert_eq!(run("open", true).unwrap(), 43);
    }
    #[test]
    fn reject_invalid_reports() {
        for case in [
            "wrong-mode",
            "open-only",
            "false-start",
            "missing",
            "skip",
            "duplicate",
            "stale-run",
            "old-channel",
            "cut",
            "stall",
            "repeat-seq",
            "zero",
            "switch",
            "extra",
            "no-receipt",
            "bad-exit",
        ] {
            let err = run(case, matches!(case, "open-only" | "false-start")).unwrap_err();
            let reason = match case {
                "cut" | "missing" | "no-receipt" => continue, // EOF or broken pipe
                "bad-exit" => "unexpected client status",
                "extra" => "trailing data or read failure",
                "stall" => "channel timeout",
                _ => "unexpected event",
            };
            assert_eq!(err.to_string(), reason, "{case}");
        }
    }
    #[test]
    fn no_resume_after_start() {
        let mut t = Trial::new(RUN, false).unwrap();
        let mut child = t.launch(&mut helper("missing")).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        t.connected(&mut child, deadline).unwrap();
        for (i, &op) in b"CS".iter().enumerate() {
            let seq = (i + 1) as u8;
            let mut data = [0; SIZE];
            receive(&mut t.pipe, &mut data, deadline).unwrap();
            assert_eq!(
                data,
                frame(&t.run, &token(&t.challenge).unwrap(), seq, op, 43)
            );
            send(&mut t.pipe, &[seq]).unwrap();
        }
        assert!(child.wait().unwrap().success());
        // A second process given the same run and channel cannot reconnect:
        // the first and only instance has never been disconnected for reuse.
        let mut other = t.launch(&mut helper("create")).unwrap();
        assert_eq!(other.wait().unwrap().code(), Some(11));
    }
    #[test]
    fn replacement_process_same_luid() {
        let t = Trial::new(RUN, false).unwrap();
        let mut original = t.launch(&mut helper("idle")).unwrap();
        let mut replacement = t.launch(&mut helper("create")).unwrap();
        let err = t.check(&mut original, Duration::from_secs(2)).unwrap_err();
        original.wait().unwrap();
        replacement.wait().unwrap();
        assert_eq!(err.to_string(), "pipe process mismatch");
    }
    #[test]
    fn wrong_server_pid() {
        let trial = Trial::new(RUN, false).unwrap();
        let mut child = helper("create")
            .env(ENV, format!("0/{}", trial.challenge))
            .spawn()
            .unwrap();
        assert_eq!(child.wait().unwrap().code(), Some(11));
    }
    #[test]
    fn lost_verifier_at_start() {
        let mut t = Trial::new(RUN, false).unwrap();
        let mut child = t.launch(&mut helper("create")).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        t.connected(&mut child, deadline).unwrap();
        for (i, &op) in b"CS".iter().enumerate() {
            let mut data = [0; SIZE];
            receive(&mut t.pipe, &mut data, deadline).unwrap();
            assert_eq!(
                data,
                frame(&t.run, &token(&t.challenge).unwrap(), (i + 1) as u8, op, 43)
            );
            if i == 0 {
                send(&mut t.pipe, &[1]).unwrap();
            }
        }
        drop(t);
        assert_eq!(child.wait().unwrap().code(), Some(12));
    }
    #[test]
    fn lost_verifier() {
        let t = Trial::new(RUN, false).unwrap();
        let mut child = t.launch(&mut helper("create")).unwrap();
        drop(t);
        assert!(matches!(child.wait().unwrap().code(), Some(11 | 12)));
    }
}
