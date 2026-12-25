// SPDX-License-Identifier: GPL-3.0-only
//! Disposable isolated Windows guest only. Emit only known diagnostic tags for the SCM PID.
#[cfg(all(vg_owner_sync, any(not(test), vg_run_id)))]
#[allow(dead_code)]
mod owner_gate;
#[path = "tcp_window.rs"]
pub(crate) mod tcp_window;
#[cfg(all(vg_run_id, not(vg_owner_sync)))]
compile_error!("vg_run_id needs vg_owner_sync");
#[cfg(all(vg_run_id, test))]
mod run_tests;
#[cfg(vg_run_id)]
mod run_window;
const TAGS: &[(&str, &str)] = &[
    ("reset only", "RESET_ONLY"),
    ("instance verified, no ALE, reset verified", "NO_ALE"),
    ("ALE only, reset verified", "ALE_ONLY"),
    ("ALE and STREAM observed, reset verified", "PAIRED"),
    ("instance only, revoked, TCP unconfirmed", "INSTANCE_ONLY"),
    (
        "preconnect unconfirmed, reset verified",
        "PRECONNECT_REJECTED",
    ),
    (
        "transport instance observed and revoked",
        "INSTANCE_REVOKED",
    ),
    (
        "transport instance unconfirmed, reset verified",
        "INSTANCE_REJECTED",
    ),
];
#[cfg(any(test, not(vg_run_id)))]
fn label(data: &[u8], pid: u32) -> Option<&'static str> {
    if pid == 0 || data.get(..4)? != pid.to_le_bytes() {
        return None;
    }
    let text = data[4..].split(|b| *b == 0).next()?;
    if text.len() + 4 >= data.len() {
        return None;
    }
    let known = text.strip_prefix(b"VPN Guard: ")?;
    TAGS.iter().find(|t| known == t.0.as_bytes()).map(|t| t.1)
}
#[test]
fn rejects_other_sources_and_partial_messages() {
    let mut p = 1u32.to_le_bytes().to_vec();
    p.extend_from_slice(b"VPN Guard: reset only");
    assert_eq!(label(&p, 1), None);
    p.push(0);
    assert_eq!(label(&p, 2), None);
    assert_eq!(label(&p, 1), Some("RESET_ONLY"));
    p[6] = b'?';
    assert_eq!(label(&p, 1), None);
}
#[cfg(not(test))]
fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if let [role, nonce] = args.as_slice()
        && role == "observe"
    {
        return tcp_window::observer(tcp_window::token(nonce));
    }
    let control = args.first().is_some_and(|arg| arg == "control") && args.len() == 2;
    let pid = if control {
        std::process::id()
    } else {
        args[0].parse::<u32>().unwrap()
    };
    assert_ne!(pid, 0);
    let tcp = args.len() == 2;
    assert!(args.len() <= 2);
    assert_eq!(
        std::env::current_exe().unwrap(),
        std::path::Path::new(if tcp {
            r"C:\Program Files\VGProbe\watch.exe"
        } else {
            r"C:\VG73\watch.exe"
        })
    );
    let launch = tcp.then(|| (tcp_window::private_peer(), tcp_window::token(&args[1])));
    assert_eq!(
        std::fs::read_to_string(r"C:\VG73\isolated94.txt")
            .unwrap()
            .trim(),
        "VG94-PRIVATE-RESTORED"
    );
    if control {
        let (peer, nonce) = launch.unwrap();
        if !tcp_window::attempt(peer, nonce).1 {
            std::process::exit(3)
        }
        return;
    }
    #[cfg(vg_owner_sync)]
    {
        assert!(tcp);
        owner_gate::wait_start(&args[1], std::time::Duration::from_secs(30)).unwrap();
    }
    #[cfg(vg_owner_sync)]
    let live = || {
        owner_gate::connected()
            && std::path::Path::new(r"C:\VG73\owner.cancel")
                .try_exists()
                .is_ok_and(|exists| !exists)
    };
    #[cfg(not(vg_owner_sync))]
    let live = || true;
    if !watch(pid, launch, live) {
        std::process::exit(2)
    }
}

#[cfg(not(test))]
pub(crate) fn watch(
    pid: u32,
    launch: Option<(std::net::SocketAddr, [u8; 32])>,
    route: impl Fn() -> bool + Copy + Send + 'static,
) -> bool {
    // SAFETY: caller provides an aligned view with at least four initialized bytes.
    unsafe fn bytes_pid(p: *const u8) -> u32 {
        unsafe { p.cast::<u32>().read_volatile() }
    }
    #[cfg(not(vg_owner_sync))]
    let mut window = tcp_window::Window::default();
    #[cfg(vg_owner_sync)]
    let mut window;
    let mut task = None;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    let pending = Arc::new(AtomicBool::new(true));
    #[cfg(vg_run_id)]
    let mut reader = run_window::Reader::new(launch.unwrap().1, pid, std::process::id());
    let mut final_tag = None;
    use std::{
        ffi::c_void,
        ptr,
        time::{Duration, Instant},
    };
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateEventW(a: *const c_void, b: i32, c: i32, n: *const u16) -> isize;
        fn CreateFileMappingW(
            h: isize,
            a: *const c_void,
            b: u32,
            c: u32,
            d: u32,
            n: *const u16,
        ) -> isize;
        fn MapViewOfFile(h: isize, a: u32, b: u32, c: u32, d: usize) -> *mut u8;
        fn GetLastError() -> u32;
        fn SetEvent(h: isize) -> i32;
        fn WaitForSingleObject(h: isize, t: u32) -> u32;
        fn UnmapViewOfFile(p: *mut u8) -> i32;
        fn CloseHandle(h: isize) -> i32;
    }
    let wide = |s: &str| {
        format!(r"Global\DBWIN_{s}")
            .encode_utf16()
            .chain([0])
            .collect::<Vec<_>>()
    };
    // SAFETY: user mode. New auto-reset events and a page-sized mapping use
    // default ACLs. Abort on collision. Only copy volatile bytes between data
    // and ready, never retain a pointer into the mapping or print its payload.
    unsafe {
        let ready = CreateEventW(ptr::null(), 0, 0, wide("BUFFER_READY").as_ptr());
        assert!(ready != 0 && GetLastError() != 183);
        let data = CreateEventW(ptr::null(), 0, 0, wide("DATA_READY").as_ptr());
        assert!(data != 0 && GetLastError() != 183);
        let file = CreateFileMappingW(-1, ptr::null(), 4, 0, 4096, wide("BUFFER").as_ptr());
        assert!(file != 0 && GetLastError() != 183);
        let p = MapViewOfFile(file, 4, 0, 0, 4096);
        assert!(!p.is_null());
        let started = Instant::now();
        #[cfg(vg_owner_sync)]
        {
            window = tcp_window::Window::after(tcp_window::clock());
            assert!(route());
        }
        #[cfg(not(vg_owner_sync))]
        println!("READY");
        #[cfg(vg_owner_sync)]
        let mut first = true;
        while started.elapsed() < Duration::from_secs(25) {
            assert_ne!(SetEvent(ready), 0);
            #[cfg(vg_owner_sync)]
            if first {
                first = false;
                owner_gate::ready(std::str::from_utf8(&launch.unwrap().1).unwrap()).unwrap();
            }
            let wait = loop {
                let remaining = Duration::from_secs(25).saturating_sub(started.elapsed());
                #[cfg(vg_owner_sync)]
                if !route() || remaining.is_zero() {
                    break 258;
                }
                #[cfg(vg_owner_sync)]
                let remaining = remaining.min(Duration::from_millis(50));
                let status = WaitForSingleObject(data, remaining.as_millis() as u32);
                #[cfg(vg_owner_sync)]
                if status == 258 {
                    continue;
                }
                break status;
            };
            if wait != 0 || started.elapsed() >= Duration::from_secs(25) {
                break;
            }
            let mut bytes = [0u8; 160];
            for (i, b) in bytes.iter_mut().enumerate() {
                if i == 4 && bytes_pid(p) != pid {
                    break;
                }
                *b = p.add(i).read_volatile();
            }
            #[cfg(vg_run_id)]
            let arm = match reader.accept(&mut window, &bytes, tcp_window::clock(), route()) {
                run_window::Signal::Arm => true,
                run_window::Signal::Abort => break,
                run_window::Signal::Final(tag) => {
                    final_tag = Some(tag);
                    break;
                }
                run_window::Signal::Ignore => false,
            };
            #[cfg(not(vg_run_id))]
            let arm = window.accept(&bytes, pid, std::process::id());
            if let Some((peer, nonce)) = launch
                && arm
                && route()
                && window.fresh()
            {
                let armed = window.clone();
                let open = Arc::clone(&pending);
                task = Some(std::thread::spawn(move || {
                    (route() && armed.fresh() && open.load(Ordering::Acquire))
                        .then(|| tcp_window::attempt(peer, nonce))
                }));
            } else if task.is_some() && !window.fresh() {
                pending.store(false, Ordering::Release);
            }
            #[cfg(not(vg_run_id))]
            if let Some(tag) = label(&bytes, pid) {
                final_tag = Some(tag);
                if launch.is_none() {
                    println!("{tag}");
                }
                break;
            }
        }
        pending.store(false, Ordering::Release);
        UnmapViewOfFile(p);
        for h in [ready, data, file] {
            CloseHandle(h);
        }
    }
    if launch.is_some() {
        let attempt = task.and_then(|t| t.join().unwrap());
        let inside = attempt.is_some_and(|(start, _)| window.contains(start));
        println!("connect_started_in_window={inside}");
        #[cfg(not(vg_run_id))]
        {
            println!("TIMING_ONLY uncorrelated_tag ALE=? STREAM=? NO_GRANT");
            return route()
                && inside
                && matches!(final_tag, Some("NO_ALE" | "ALE_ONLY" | "PAIRED"));
        }
        #[cfg(vg_run_id)]
        {
            let matched = route() && inside && final_tag.is_some();
            let called = attempt.is_some();
            let tag = final_tag.filter(|_| matched).unwrap_or("UNKNOWN");
            println!(
                "run={} correlated={matched} connect_api_called={called} untrusted_service_tag={tag} ALE=? STREAM=? NO_GRANT",
                std::str::from_utf8(&launch.unwrap().1).unwrap()
            );
            return matched;
        }
    }
    true
}
