// SPDX-License-Identifier: GPL-3.0-only
//! One local pipe per trial. Diagnostic claims only. No driver handles.
use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    time::{Duration, Instant},
};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn PeekNamedPipe(
        h: *mut (),
        data: *mut (),
        size: u32,
        read: *mut u32,
        available: *mut u32,
        left: *mut u32,
    ) -> i32;
    fn GetNamedPipeClientProcessId(h: *mut (), pid: *mut u32) -> i32;
    fn GetNamedPipeServerProcessId(h: *mut (), pid: *mut u32) -> i32;
    fn SetNamedPipeHandleState(
        h: *mut (),
        mode: *const u32,
        max: *const u32,
        time: *const u32,
    ) -> i32;
}

pub const ENV: &str = "VG_JOINT_PIPE_V1";
pub const SIZE: usize = 78;
pub const NOWAIT: u32 = 1;

pub fn ensure(ok: bool, why: &'static str) -> io::Result<()> {
    if ok {
        Ok(())
    } else {
        Err(io::Error::other(why))
    }
}

pub fn token(s: &str) -> io::Result<[u8; 32]> {
    ensure(
        s.len() == 32
            && s.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            && s.bytes().any(|b| b != b'0'),
        "invalid token",
    )?;
    Ok(s.as_bytes().try_into().unwrap())
}

pub fn name(id: &str) -> String {
    format!(r"\\.\pipe\VGJoint-{id}")
}

pub fn peer(file: &File, expected: u32, client: bool) -> io::Result<()> {
    let mut pid = 0;
    // SAFETY: user mode. Borrow holds the pipe open and PID output is stack-local.
    let ok = unsafe {
        let handle = file.as_raw_handle().cast();
        if client {
            GetNamedPipeClientProcessId(handle, &mut pid)
        } else {
            GetNamedPipeServerProcessId(handle, &mut pid)
        }
    };
    ensure(
        ok != 0 && pid != 0 && pid == expected,
        "pipe process mismatch",
    )
}

pub fn pause(deadline: Instant) -> io::Result<()> {
    ensure(Instant::now() < deadline, "channel timeout")?;
    std::thread::sleep(Duration::from_millis(3));
    Ok(())
}

// Both ends are byte-mode PIPE_NOWAIT. Never accept a short write.
pub fn send(file: &mut File, data: &[u8]) -> io::Result<()> {
    ensure(file.write(data)? == data.len(), "short write")
}
// A zero-length NOWAIT read does not prove disconnect.
pub fn available(file: &File) -> io::Result<u32> {
    let mut count = 0;
    let null = std::ptr::null_mut();
    // SAFETY: synchronous user-mode query, borrowed handle, no payload
    // buffer and a single stack-local DWORD for the number of bytes.
    if unsafe {
        PeekNamedPipe(
            file.as_raw_handle().cast(),
            std::ptr::null_mut(),
            0,
            null,
            &mut count,
            null,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(count)
}

pub fn receive(file: &mut File, buf: &mut [u8], deadline: Instant) -> io::Result<()> {
    let mut pos = 0;
    while pos < buf.len() {
        ensure(Instant::now() < deadline, "channel timeout")?;
        if available(file)? == 0 {
            pause(deadline)?;
            continue;
        }
        match file.read(&mut buf[pos..]) {
            Ok(0) => return Err(io::Error::other("channel lost")),
            Ok(n) => pos += n,
            Err(e) if e.raw_os_error() == Some(232) => pause(deadline)?,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub fn frame(run: &[u8; 32], id: &[u8; 32], seq: u8, op: u8, luid: u64) -> [u8; SIZE] {
    let mut b = [0; SIZE];
    b[..4].copy_from_slice(b"VGJ1");
    b[4..36].copy_from_slice(run);
    b[36..68].copy_from_slice(id);
    b[68] = seq;
    b[69] = op;
    b[70..].copy_from_slice(&luid.to_le_bytes());
    b
}

pub struct Client {
    pub pipe: File,
    pub run: [u8; 32],
    pub id: [u8; 32],
    server: u32,
    seq: u8,
}

impl Client {
    pub fn connect(run: &str) -> io::Result<Self> {
        let config = std::env::var(ENV).map_err(|_| io::Error::other("missing verifier"))?;
        let (pid, id) = config
            .split_once('/')
            .ok_or_else(|| io::Error::other("bad verifier"))?;
        let server = pid
            .parse()
            .map_err(|_| io::Error::other("bad server PID"))?;
        let challenge = token(id)?;
        // SECURITY_IDENTIFICATION prevents the server acting as the caller.
        let pipe = OpenOptions::new()
            .read(true)
            .write(true)
            .security_qos_flags(0x10000)
            .open(name(id))?;
        peer(&pipe, server, false)?;
        // SAFETY: user mode, owned pipe, live DWORD and optional parameters omitted.
        if unsafe {
            SetNamedPipeHandleState(
                pipe.as_raw_handle().cast(),
                &NOWAIT,
                std::ptr::null(),
                std::ptr::null(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            pipe,
            run: token(run)?,
            id: challenge,
            server,
            seq: 0,
        })
    }

    pub fn finish(&mut self, luid: u64) -> io::Result<()> {
        self.event(b'E', luid)?;
        // Receipt after the End ACK, also required for expected exit 1 in reopen.
        send(&mut self.pipe, b"!")
    }

    pub fn event(&mut self, op: u8, luid: u64) -> io::Result<()> {
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or_else(|| io::Error::other("sequence overflow"))?;
        peer(&self.pipe, self.server, false)?;
        send(
            &mut self.pipe,
            &frame(&self.run, &self.id, self.seq, op, luid),
        )?;
        let mut ack = [0];
        receive(
            &mut self.pipe,
            &mut ack,
            Instant::now() + Duration::from_secs(2),
        )?;
        ensure(ack == [self.seq], "bad ack")
    }
}
