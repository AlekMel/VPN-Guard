// SPDX-License-Identifier: GPL-3.0-only
use super::*;

const RUN: &str = "0123456789abcdef0123456789abcdef";

#[test]
fn round_trips_and_rechecks() {
    let id = read(|| 7, |_| Ok((Guid([1; 4]), 12, 7, 7))).unwrap();
    for change in 0..7 {
        let mut calls = 0;
        let result = read(
            || {
                calls += 1;
                if change == 0 && calls > 1 { 8 } else { 7 }
            },
            |_| match change {
                1 => Ok((Guid([0; 4]), 12, 7, 7)),
                2 => Ok((id.guid, 0, 7, 7)),
                3 => Ok((id.guid, 12, 8, 7)),
                4 => Ok((id.guid, 12, 7, 8)),
                5 => Ok((Guid([3; 4]), 12, 7, 7)),
                _ => Err(io::Error::other("missing")),
            },
        );
        assert!(id.verify(result).is_err());
    }
    assert!(id.verify(Ok(Id { index: 13, ..id })).is_err());
    assert_eq!(
        Guid([0x00112233, 0x66774455, 0xbbaa9988, 0xffeeddcc]).to_string(),
        "00112233-4455-6677-8899-aabbccddeeff"
    );
}

#[test]
fn same_run_complete_series_only() {
    let id = Id {
        luid: 7,
        index: 12,
        guid: Guid([1; 4]),
    };
    let mut lines = vec![
        format!("RUN token={RUN}"),
        id.line(RUN, "CREATE"),
        id.line(RUN, "START"),
        "READY VG94".into(),
    ];
    for phase in 301..=303 {
        for family in [4, 6] {
            for port in [53, super::super::ECHO] {
                lines.push(id.line(RUN, &format!("RX {family} port={port} id={phase}")));
            }
        }
    }
    lines.extend([
        id.line(RUN, "BEFORE_END"),
        "ADAPTER_CLOSED success=true".into(),
        id.line(RUN, "COMPLETE"),
    ]);
    let log = lines.join("\n") + "\n";
    assert!(review(&log, RUN, 301).is_ok());
    assert!(review(&log, RUN, 302).is_err());
    assert!(review(log.trim_end(), RUN, 301).is_err());
    for i in 0..lines.len() {
        let mut short = lines.clone();
        short.remove(i);
        assert!(review(&(short.join("\n") + "\n"), RUN, 301).is_err());
        if lines[i].contains(RUN) {
            for (a, b) in [
                (RUN, "11111111111111111111111111111111"),
                ("index=12", "index=15"),
                ("luid=7", "luid=8"),
            ] {
                if !lines[i].contains(a) {
                    continue;
                }
                let mut bad = lines.clone();
                bad[i] = lines[i].replace(a, b);
                assert!(review(&(bad.join("\n") + "\n"), RUN, 301).is_err());
            }
        }
    }
    assert!(review(&(log.clone() + &log), RUN, 301).is_err());
    assert!(review(&log.replace("success=true", "success=false"), RUN, 301).is_err());
}

#[test]
fn loss_stops_trial_and_preserves_end_close() {
    use super::super::with_session;
    use std::cell::{Cell, RefCell};
    struct Pin<'a>(&'a RefCell<Vec<&'static str>>, &'static str);
    impl Drop for Pin<'_> {
        fn drop(&mut self) {
            self.0.borrow_mut().push(self.1);
        }
    }
    for fail in 0..=6 {
        let log = RefCell::new(Vec::new());
        let next = Cell::new(0);
        let id = read(|| 7, |_| Ok((Guid([1; 4]), 12, 7, 7))).unwrap();
        let verify = || {
            let i = next.get();
            next.set(i + 1);
            id.verify(read(
                || 7,
                |_| Ok((id.guid, if i == fail { 13 } else { 12 }, 7, 7)),
            ))
        };
        let result = with_session(
            Pin(&log, "close"),
            |a| {
                verify()?;
                a.0.borrow_mut().push("start");
                Ok(Pin(&log, "end"))
            },
            |_, a| {
                for _ in 0..5 {
                    assert!(std::ptr::eq(a.0, &log));
                    verify()?;
                }
                Ok(())
            },
        );
        assert_eq!(result.is_ok(), fail == 6);
        if fail == 0 {
            assert_eq!(*log.borrow(), ["close"]);
        } else {
            assert_eq!(*log.borrow(), ["start", "end", "close"]);
        }
    }
}
