// SPDX-License-Identifier: GPL-3.0-only
//! One inherited pair of anonymous pipes per owner/watch pair. No shared files for readiness.
use std::{
    io::{self, BufRead, Read, Write},
    process::{Child, Command, Stdio},
    sync::mpsc::{self, Receiver},
    time::Duration,
};
fn bad() -> io::Error {
    io::Error::other("owner/watch synchronization lost")
}

pub struct Peer {
    child: Child,
    run: String,
    signals: Receiver<String>,
    reader: Option<std::thread::JoinHandle<()>>,
}
impl Peer {
    pub fn spawn(cmd: &mut Command, run: &str, timeout: Duration) -> io::Result<Self> {
        if run.len() != 32
            || !run
                .bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
            || run.bytes().all(|c| c == b'0')
        {
            return Err(bad());
        }
        let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
        let stdout = child.stdout.take().ok_or_else(bad)?;
        let (tx, signals) = mpsc::channel();
        let reader = std::thread::spawn(move || {
            for line in io::BufReader::new(stdout).lines().map_while(Result::ok) {
                if line.starts_with("PREPARED ") || line.starts_with("READY") {
                    if tx.send(line).is_err() {
                        break;
                    }
                } else {
                    println!("{line}");
                }
            }
        });
        let mut peer = Self {
            child,
            run: run.into(),
            signals,
            reader: Some(reader),
        };
        peer.expect(&format!("PREPARED {} {run}", peer.child.id()), timeout)?;
        Ok(peer)
    }
    fn expect(&mut self, expected: &str, timeout: Duration) -> io::Result<()> {
        if self.signals.recv_timeout(timeout).map_err(|_| bad())? != expected
            || self.child.try_wait()?.is_some()
        {
            return Err(bad());
        }
        Ok(())
    }
    pub fn child(&self) -> &Child {
        &self.child
    }
    pub fn release(&mut self, timeout: Duration) -> io::Result<()> {
        let id = self.child.id();
        if self.child.try_wait()?.is_some() || self.signals.try_recv().is_ok() {
            return Err(bad());
        }
        self.child
            .stdin
            .as_mut()
            .ok_or_else(bad)?
            .write_all(format!("START {id} {}\n", self.run).as_bytes())?;
        self.expect(&format!("READY {id} {}", self.run), timeout)?;
        Ok(())
    }
    pub fn drained(&mut self) -> io::Result<()> {
        // Only after the process handle signalled. Reject extra handshake frames.
        self.reader
            .take()
            .ok_or_else(bad)?
            .join()
            .map_err(|_| bad())?;
        if self.signals.try_recv().is_ok() {
            return Err(bad());
        }
        Ok(())
    }
    pub fn announce(&self) {
        println!("READY watch={} run={} NO_GRANT", self.child.id(), self.run);
    }
    pub fn cancel(&mut self) {
        drop(self.child.stdin.take());
    }
    #[cfg(test)]
    pub fn finish(&mut self) -> io::Result<std::process::ExitStatus> {
        self.child.wait()
    }
}
impl Drop for Peer {
    fn drop(&mut self) {
        // EOF cancels a preflight waiter as well as a running watcher.
        drop(self.child.stdin.take());
    }
}

pub fn wait_start(run: &str, timeout: Duration) -> io::Result<()> {
    let id = std::process::id();
    println!("PREPARED {id} {run}");
    io::stdout().flush()?;
    let expected = format!("START {id} {run}\n");
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if std::time::Instant::now() >= deadline {
            return Err(bad());
        }
        match pending() {
            Some(n) if n as usize == expected.len() => break,
            Some(n) if (n as usize) < expected.len() => {
                std::thread::sleep(Duration::from_millis(5))
            }
            _ => return Err(bad()),
        }
    }
    let mut line = vec![0; expected.len()];
    io::stdin().read_exact(&mut line)?;
    if line != expected.as_bytes() || !connected() {
        return Err(bad());
    }
    Ok(())
}

pub fn ready(run: &str) -> io::Result<()> {
    if !connected() {
        return Err(bad());
    }
    println!("READY {} {run}", std::process::id());
    io::stdout().flush()
}

pub fn connected() -> bool {
    pending() == Some(0)
}
fn pending() -> Option<u32> {
    use std::os::windows::io::AsRawHandle;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn PeekNamedPipe(
            h: *mut std::ffi::c_void,
            buf: *mut u8,
            len: u32,
            read: *mut u32,
            available: *mut u32,
            left: *mut u32,
        ) -> i32;
    }
    let null = std::ptr::null_mut();
    let mut bytes = 0;
    // SAFETY: user mode. Synchronous query on borrowed stdin. No data buffer,
    // a single live DWORD output. Only EOF or unexpected extra input can follow.
    let ok = unsafe {
        PeekNamedPipe(
            io::stdin().as_raw_handle(),
            std::ptr::null_mut(),
            0,
            null,
            &mut bytes,
            null,
        )
    };
    (ok != 0).then_some(bytes)
}
