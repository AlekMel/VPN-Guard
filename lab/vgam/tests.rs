// SPDX-License-Identifier: GPL-3.0-only
// rustc --test, Windows x64 only. No device handle or network.
#[path = "../../kernel/driver/src/app_measure.rs"]
#[allow(dead_code)] // callback history is internal to the WDK backend
mod app_measure;
#[cfg(not(feature = "lab-vgam"))]
pub mod client;
#[cfg(feature = "lab-vgam")]
use crate::windows::client;
use app_measure::{Backend, Sample};
use client::{Application, Partial, exchange, process_stamp};
use std::{
    cell::Cell,
    fs::File,
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsHandle, AsRawHandle},
    },
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

struct Fake {
    process: u64,
    file: u64,
    sid: [u8; 32],
    sample: Cell<Sample>,
}
impl Backend for Fake {
    type Object = u64;
    type Token = u64;
    fn process(&self, h: u64) -> Option<u64> {
        (h == self.process).then_some(h)
    }
    fn file(&self, h: u64) -> Option<u64> {
        (h == self.file).then_some(h)
    }
    fn sample(&self, _: &u64, _: &u64) -> Option<Sample> {
        Some(self.sample.get())
    }
    fn primary(&self, _: &u64) -> Option<u64> {
        Some(1)
    }
    fn same(&self, a: &u64, b: &u64) -> bool {
        a == b
    }
    fn sid(&self, _: &u64) -> Option<[u8; 32]> {
        Some(self.sid)
    }
}

#[test]
#[ignore]
fn child_wait() {
    assert_eq!(std::env::var("VGAM_TEST").as_deref(), Ok("1"));
    std::io::stdin().read_line(&mut String::new()).unwrap();
}

fn spawn_child() -> Child {
    Command::new(std::env::current_exe().unwrap())
        .args(["child_wait", "--ignored"])
        .env("VGAM_TEST", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap()
}

#[test]
fn held_pair() {
    #[cfg(feature = "lab-vgam")]
    let _exclusive = crate::windows::measurement_lock();
    assert_eq!(app_measure::IOCTL, client::IOCTL);
    let mut child = spawn_child();
    let mut stop = child.stdin.take();
    let file = File::options()
        .read(true)
        .share_mode(1)
        .open(std::env::current_exe().unwrap())
        .unwrap();
    let process = child.as_handle();
    let (pid, created) = process_stamp(process).unwrap();
    assert_eq!(pid, child.id());
    let app = Application {
        process,
        file: &file,
        pid,
        created,
        sid_digest: [9; 32],
        expected: None,
    };
    // Only the two handle values and PID/time are real. No kernel facts inferred.
    let os = Fake {
        process: process.as_raw_handle() as u64,
        file: file.as_raw_handle() as u64,
        sid: app.sid_digest,
        sample: Cell::new(Sample {
            order: None,
            pid: pid as usize,
            created: created as i64,
            key: 42,
            alive: true,
            loaded: 11,
            held: 11,
        }),
    };
    let until = Instant::now() + Duration::from_secs(10);
    let read = |b: &[u8; 88], out: &mut [u8; 32]| {
        *out = app_measure::read(b, &os, || true)?.0;
        Some(out.len())
    };
    #[cfg(feature = "lab-vgam")]
    for (carrier, lost, partial) in [(7, false, true), (42, false, false), (7, true, false)] {
        let log = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let mut session =
            super::Session::open(super::diagnostic_tests::wire(log.clone(), 0)).unwrap();
        session.reset().unwrap();
        let observed = session
            .diagnose(|_, q| {
                assert_eq!(q.phase, super::Phase::BeforePrepare);
                log.borrow_mut().push(99);
                let result = exchange(
                    app,
                    until,
                    || true,
                    |b, out| {
                        let n = read(b, out)?;
                        (!lost).then_some(n)
                    },
                );
                let distinct = client::distinct(result, carrier).is_some();
                assert_eq!(distinct, partial);
                // Return only the independently sampled carrier key to diagnose.
                distinct.then_some(carrier)
            })
            .unwrap();
        assert_eq!(observed, partial);
        assert_eq!(*log.borrow(), [1, 4, 6, 6, 99, 4, 6]);
    }
    let mut stale = [0; 32];
    let partial = exchange(
        app,
        until,
        || true,
        |b, out| {
            let n = read(b, out)?;
            stale = *out;
            Some(n)
        },
    )
    .unwrap();
    assert_eq!(partial.start_key.get(), 42);
    assert_eq!((Partial::OBSERVED, Partial::UNKNOWN), (7, 56));
    let again = Application {
        expected: Some(partial.start_key),
        ..app
    };
    let repeated = exchange(again, until, || true, read).unwrap();
    assert_eq!(repeated.start_key, partial.start_key);
    assert_ne!(repeated.nonce, partial.nonce);
    let known = client::fresh().unwrap();
    let matched = client::tagged(
        Some(known),
        again,
        until,
        || true,
        |b, out| {
            assert_eq!(&b[8..16], &known.get().to_le_bytes());
            read(b, out)
        },
    )
    .unwrap();
    assert_eq!(matched.nonce, known);
    assert!(
        exchange(
            again,
            until,
            || true,
            |_, out| {
                *out = stale;
                Some(32)
            }
        )
        .is_none()
    );
    for i in 0..32 {
        assert!(
            exchange(
                again,
                until,
                || true,
                |b, out| {
                    let n = read(b, out)?;
                    out[i] ^= 1;
                    Some(n)
                }
            )
            .is_none()
        );
    }
    for n in [None, Some(0), Some(31), Some(33)] {
        assert!(
            exchange(
                app,
                until,
                || true,
                |b, out| {
                    read(b, out)?;
                    n
                }
            )
            .is_none()
        );
    }
    assert!(
        exchange(
            app,
            until,
            || true,
            |b, out| {
                read(b, out)?;
                out[16..24].fill(0);
                Some(32)
            }
        )
        .is_none()
    );
    // A replacement process cannot reuse the original PID/time, even with
    // the same executable. A different file handle is refused by this backend.
    let mut other = spawn_child();
    let swapped = Application {
        process: other.as_handle(),
        ..again
    };
    assert!(exchange(swapped, until, || true, |_, _| panic!("reused process")).is_none());
    let (other_pid, other_time) = process_stamp(other.as_handle()).unwrap();
    assert!(
        exchange(
            Application {
                pid: other_pid,
                created: other_time,
                ..swapped
            },
            until,
            || true,
            read
        )
        .is_none()
    );
    drop(other.stdin.take());
    assert!(other.wait().unwrap().success());
    let another = file.try_clone().unwrap();
    assert!(
        exchange(
            Application {
                file: &another,
                ..app
            },
            until,
            || true,
            read
        )
        .is_none()
    );

    for close in 1..=3 {
        let mut step = 0;
        assert!(
            exchange(
                app,
                until,
                || true,
                |b, out| {
                    *out = app_measure::read(b, &os, || {
                        step += 1;
                        step != close
                    })?
                    .0;
                    Some(32)
                }
            )
            .is_none()
        );
        assert_eq!(step, close);
    }
    let short = Instant::now() + Duration::from_millis(50);
    let mut replied = false;
    assert!(
        exchange(
            app,
            short,
            || true,
            |b, out| {
                let n = read(b, out)?;
                replied = true;
                while let Some(left) = short.checked_duration_since(Instant::now()) {
                    std::thread::sleep(left);
                }
                Some(n)
            }
        )
        .is_none()
    );
    assert!(replied);
    let current = Cell::new(true);
    assert!(
        exchange(
            app,
            until,
            || current.get(),
            |b, out| {
                let n = read(b, out)?;
                current.set(false);
                Some(n)
            }
        )
        .is_none()
    );
    assert!(exchange(app, until, || false, |_, _| panic!()).is_none());
    assert!(exchange(app, Instant::now(), || true, |_, _| panic!()).is_none());
    for bad in [
        Application {
            pid: pid + 1,
            ..app
        },
        Application {
            created: created + 1,
            ..app
        },
        Application {
            sid_digest: [0; 32],
            ..app
        },
    ] {
        assert!(exchange(bad, until, || true, |_, _| panic!()).is_none());
    }
    assert!(
        exchange(
            Application {
                sid_digest: [8; 32],
                ..app
            },
            until,
            || true,
            read
        )
        .is_none()
    );
    let first = os.sample.get();
    for changed in [
        Sample { key: 43, ..first },
        Sample {
            alive: false,
            ..first
        },
        Sample {
            loaded: 12,
            ..first
        },
        Sample {
            created: first.created + 1,
            ..first
        },
    ] {
        os.sample.set(changed);
        assert!(exchange(again, until, || true, read).is_none());
    }
    os.sample.set(first);
    // Exit after the handler has replied but before the client consumes it.
    assert!(
        exchange(
            again,
            until,
            || true,
            |b, out| {
                let n = read(b, out)?;
                drop(stop.take());
                for _ in 0..200 {
                    if process_stamp(process).is_none() {
                        return Some(n);
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                panic!("child did not exit")
            }
        )
        .is_none()
    );
    assert!(child.wait().unwrap().success());
}

// app_load's model uses the driver's own fixed-size process table.
#[cfg(not(feature = "lab-vgam"))]
#[allow(dead_code)]
#[path = "../../kernel/driver/src/instance.rs"]
mod instance;
