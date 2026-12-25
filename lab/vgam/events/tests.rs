// SPDX-License-Identifier: GPL-3.0-only
use super::*;

fn fixture() -> Window {
    let mut w = Window::default();
    for i in [0, 2, 1, 3] {
        w.put(i, 42, 10 + i as i64 * 5);
    }
    w
}
#[test]
fn missing_events_example_and_loss_matrix() {
    let mut w = fixture();
    w.points[1] = None;
    w.points[2] = None;
    let mut r = Report::default();
    let (result, live) = r.attempt(true, || false, || Ok(()));
    result.unwrap();
    let losses = r.finish(live, || true, || stopped(true, [0; 3]), |_| Some(0), || 0);
    assert_eq!(
        r.line(&w.why()),
        "VGMR1 DIAG start=ok client=ok marks=INPUT,MAPPED live=ok disable=ok stop=ok drain=ok close=ok loss=0/0/0"
    );
    assert_eq!(w.result(true, losses), None);

    let values = [0, 1, u32::MAX];
    for a in values {
        for b in values {
            for c in values {
                let counts = [a, b, c];
                let mut report = Report::default();
                let losses =
                    report.finish(true, || true, || stopped(true, counts), |_| Some(0), || 0);
                let display = counts.map(|n| match n {
                    0 => "0",
                    1 => "1",
                    _ => "?",
                });
                assert!(
                    report
                        .line("ok")
                        .ends_with(&format!("loss={}", display.join("/")))
                );
                assert_eq!(fixture().result(true, losses).is_some(), counts == [0; 3]);
            }
        }
    }
}

#[test]
fn failed_client_and_cleanup_do_not_hide_missing_points_or_loss() {
    let mut r = Report::default();
    let (result, live) = r.attempt(true, || false, || Err(Error::Unverified));
    assert!(result.is_err());
    let counts = r.finish(
        live,
        || false,
        || stopped(false, [u32::MAX, 1, 0]),
        |_| Some(5),
        || 5,
    );
    assert!(counts.is_none());
    let mut w = Window::default();
    w.put(0, 42, 10);
    assert_eq!(
        r.line(&w.why()),
        "VGMR1 DIAG start=ok client=fail marks=INPUT,MAPPED,AFTER_RESET live=ok disable=fail stop=ok drain=fail close=fail loss=?/1/0"
    );
}

#[test]
fn generation_order_only() {
    let good = fixture();
    assert_eq!(good.result(true, Some([0; 3])), Some(42));
    for i in 0..4 {
        for replacement in [
            None,
            Some((0, 10)),
            Some((43, 10 + i as i64 * 5)),
            Some((42, 0)),
        ] {
            let mut w = good;
            w.points[i] = replacement;
            assert_eq!(w.result(true, Some([0; 3])), None);
        }
        let mut w = good;
        w.put(i, 42, 10 + i as i64 * 5);
        assert!(w.result(true, Some([0; 3])).is_none());
    }
    for i in 1..4 {
        for delta in [-1, 0, 1] {
            let mut w = good;
            w.points[i] = Some((42, 10 + (i as i64 - 1) * 5 + delta));
            assert!(w.result(true, Some([0; 3])).is_none());
        }
    }
}
#[test]
fn stop_drain_and_completion_required() {
    for losses in [None, Some([1, 0, 0]), Some([0, 1, 0]), Some([0, 0, 1])] {
        assert!(fixture().result(true, losses).is_none());
    }
    for bad in 0..=5 {
        let mut flags = [true; 5];
        if bad < 5 {
            flags[bad] = false;
        }
        let calls = std::cell::RefCell::new(String::new());
        let mut report = Report::default();
        let losses = report.finish(
            flags[0],
            || {
                calls.borrow_mut().push('D');
                flags[1]
            },
            || {
                calls.borrow_mut().push('S');
                Stop {
                    code: if flags[2] { 0 } else { 5 },
                    ..stopped(true, [0; 3])
                }
            },
            |cancel| {
                assert_eq!(cancel, bad == 2);
                calls.borrow_mut().push('J');
                Some(u32::from(!flags[3]))
            },
            || {
                calls.borrow_mut().push('C');
                u32::from(!flags[4])
            },
        );
        assert_eq!(calls.into_inner(), if bad == 2 { "DSCJ" } else { "DSJC" });
        assert_eq!(fixture().result(true, losses), (bad == 5).then_some(42));
    }
    assert!(fixture().result(false, Some([0; 3])).is_none());
}
#[test]
fn exact_descriptor() {
    let d = EVENT_DESCRIPTOR {
        Id: 1,
        Version: 1,
        Channel: 0,
        Level: 4,
        Opcode: 0,
        Task: 0,
        Keyword: 1,
    };
    for id in [1, 2] {
        let mut w = Window::default();
        w.event(
            &PROVIDER,
            &EVENT_DESCRIPTOR { Id: id, ..d },
            15,
            &42u64.to_le_bytes(),
        );
        assert_eq!(w.points[id as usize], Some((42, 15)));
    }
    for bad in [
        EVENT_DESCRIPTOR { Id: 5, ..d },
        EVENT_DESCRIPTOR { Version: 0, ..d },
        EVENT_DESCRIPTOR { Channel: 1, ..d },
        EVENT_DESCRIPTOR { Level: 3, ..d },
        EVENT_DESCRIPTOR { Opcode: 1, ..d },
        EVENT_DESCRIPTOR { Task: 1, ..d },
        EVENT_DESCRIPTOR { Keyword: 3, ..d },
    ] {
        let mut w = fixture();
        w.event(&PROVIDER, &bad, 15, &[1; 8]);
        assert!(w.descriptor);
    }
    for b in [&[0; 8][..], &[1; 7], &[1; 9]] {
        let mut w = Window::default();
        w.event(&PROVIDER, &d, 15, b);
        assert!(w.length || w.tag);
    }
    let mut w = Window::default();
    w.event(&GUID::from_u128(0), &d, 15, &[1; 8]);
    assert!(w.descriptor);
}

#[test]
fn callback_can_arrive_after_reset_in_reverse_order() {
    // SAFETY: user-mode fixture. All-zero C record is valid storage. The
    // payload stays live through each synchronous direct callback invocation.
    let mut r: EVENT_RECORD = unsafe { zeroed() };
    let mut data = 42u64.to_le_bytes();
    r.UserDataLength = 8;
    r.UserData = data.as_mut_ptr().cast();
    r.EventHeader.ProviderId = PROVIDER;
    r.EventHeader.EventDescriptor.Version = 1;
    r.EventHeader.EventDescriptor.Level = 4;
    r.EventHeader.EventDescriptor.Keyword = 1;
    WINDOW.lock().unwrap().put(0, 42, 10);
    WINDOW.lock().unwrap().put(3, 42, 25);
    for id in [2, 1, 1] {
        r.EventHeader.EventDescriptor.Id = id;
        r.EventHeader.TimeStamp = 10 + i64::from(id) * 5;
        let already = WINDOW.lock().unwrap().points[1].is_some();
        // SAFETY: initialized user-mode fixture and eight live payload bytes above.
        unsafe { record(&mut r) };
        let observed = WINDOW.lock().unwrap().result(true, Some([0; 3]));
        assert_eq!(observed, (id == 1 && !already).then_some(42));
    }
    assert!(!REJECT.load(Ordering::Acquire));
    r.UserDataLength = 9;
    // SAFETY: length mismatch is rejected before the pointer is read.
    r.UserData = std::ptr::null_mut();
    unsafe { record(&mut r) };
    assert!(WINDOW.lock().unwrap().length);
}
#[test]
fn combined_reasons_and_redaction() {
    let mut w = Window::default();
    w.put(0, 0xdeadbeef, 20);
    w.put(1, 43, 19);
    w.put(1, 43, 19);
    w.put(3, 43, 20);
    let mut d: EVENT_DESCRIPTOR = unsafe {
        // SAFETY: integer-only synthetic descriptor.
        zeroed()
    };
    d.Id = 1;
    w.event(&PROVIDER, &d, 0, &[0; 7]);
    assert_eq!(
        w.why(),
        "MAPPED,descriptor,length,duplicate,tag,order,adjacent"
    );
    assert_eq!(Window::default().why(), "BEFORE,INPUT,MAPPED,AFTER_RESET");
    let mut w = fixture();
    w.put(1, 0, 0);
    assert_eq!(w.why(), "duplicate,tag,qpc");
    assert_eq!(fixture().why(), "ok");
    let mut w = fixture();
    w.points[2] = Some((42, 15));
    assert_eq!(w.why(), "order");
    assert!(w.result(true, Some([0; 3])).is_none());
}
#[test]
fn summary_and_loss_states() {
    let mut report = Report::default();
    assert_eq!(
        report.line("INPUT"),
        "VGMR1 DIAG start=? client=? marks=INPUT live=? disable=? stop=? drain=? close=? loss=?/?/?"
    );
    report.start = "ok";
    report.client = Some(true);
    let losses = report.finish(
        true,
        || true,
        || stopped(true, [0, u32::MAX, 2]),
        |_| Some(0),
        || 0,
    );
    assert!(fixture().result(true, losses).is_none());
    assert_eq!(
        report.line("ok"),
        "VGMR1 DIAG start=ok client=ok marks=ok live=ok disable=ok stop=ok drain=ok close=ok loss=0/?/2"
    );
    let mut report = Report::default();
    report.start = "enable";
    let losses = report.finish(
        false,
        || false,
        || stopped(false, [0; 3]),
        |_| Some(0),
        || 5,
    );
    assert!(losses.is_none());
    assert_eq!(
        report.line("ok"),
        "VGMR1 DIAG start=enable client=? marks=ok live=fail disable=fail stop=ok drain=ok close=fail loss=0/0/0"
    );
}

#[test]
fn start_and_client_outcomes() {
    for (enabled, early, exited, ok, stage, client) in [
        (false, false, false, false, "enable", None),
        (true, true, false, false, "early", None),
        (true, false, true, true, "ok", Some(true)),
        (true, false, false, false, "ok", Some(false)),
        (true, false, false, true, "ok", Some(true)),
    ] {
        let mut calls = 0;
        let mut first = true;
        let mut report = Report::default();
        let (result, live) = report.attempt(
            enabled,
            || {
                if std::mem::take(&mut first) {
                    early
                } else {
                    exited
                }
            },
            || {
                calls += 1;
                ok.then_some(()).ok_or(Error::Unverified)
            },
        );
        assert_eq!(report.start, stage);
        assert_eq!(report.client, client);
        assert_eq!(calls, usize::from(client.is_some()));
        assert_eq!(live, client.is_some() && !exited);
        assert_eq!(result.is_ok(), ok);
    }
    for stage in ["used", "nonce", "session", "reader", "thread"] {
        let r = Report {
            start: stage,
            ..Report::default()
        };
        assert_eq!(
            r.line("ok"),
            format!(
                "VGMR1 DIAG start={stage} client=? marks=ok live=? disable=? stop=? drain=? close=? loss=?/?/?"
            )
        );
    }
}
#[test]
fn each_loss_and_failed_cleanup() {
    for i in 0..3 {
        for value in [0, 1, u32::MAX] {
            let mut r = Report::default();
            let mut c = [0; 3];
            c[i] = value;
            let losses = r.finish(true, || true, || stopped(true, c), |_| Some(0), || 0);
            let shown = r.line("ok");
            let field = shown
                .split("loss=")
                .nth(1)
                .unwrap()
                .split('/')
                .nth(i)
                .unwrap();
            assert_eq!(
                field,
                match value {
                    0 => "0",
                    1 => "1",
                    _ => "?",
                }
            );
            assert_eq!(fixture().result(true, losses).is_some(), value == 0);
        }
    }
    for stop in [
        Stop {
            code: 5,
            ..stopped(true, [0; 3])
        },
        stopped(true, [0; 3]),
    ] {
        let mut r = Report::default();
        assert!(r.finish(true, || false, || stop, |_| None, || 5).is_none());
        assert_eq!(r.stop_label(), if stop.code != 0 { "fail" } else { "ok" });
        assert_eq!(
            r.drain,
            if stop.code != 0 {
                "cancel-fail"
            } else {
                "fail"
            }
        );
        assert_eq!((r.disable, r.close), (Some(false), Some(5)));
    }
}
fn single(id: u16, tag: u64, t: i64) -> Window {
    let mut w = Window::default();
    w.put(0, 42, 10);
    w.put(3, 42, 25);
    emit(&mut w, id, tag, t);
    w
}
fn emit(w: &mut Window, id: u16, tag: u64, t: i64) {
    let d = EVENT_DESCRIPTOR {
        Id: id,
        Version: 1,
        Channel: 0,
        Level: 4,
        Opcode: 0,
        Task: 0,
        Keyword: 1,
    };
    w.event(&PROVIDER, &d, t, &tag.to_le_bytes());
}
#[test]
fn client_reset_loss_and_callback_gate_negative_diagnosis() {
    for (id, name) in [(3, "no_stamp"), (4, "mapping_unconfirmed")] {
        for missing_reset in [false, true] {
            for failed in [false, true] {
                for rejected in [false, true] {
                    for counts in [
                        None,
                        Some([0; 3]),
                        Some([u32::MAX, 0, 0]),
                        Some([0, u32::MAX, 0]),
                        Some([0, 0, u32::MAX]),
                    ] {
                        let mut w = single(id, 42, 15);
                        if missing_reset {
                            w.points[3] = None;
                        }
                        let mut r = Report::default();
                        let client = if failed {
                            Err(Error::Unavailable)
                        } else {
                            Ok(())
                        };
                        let outcome = r.decide(client, rejected, w, counts);
                        assert_eq!(
                            outcome,
                            Err(if failed {
                                Error::Unavailable
                            } else {
                                Error::Unverified
                            })
                        );
                        let clean =
                            !failed && !rejected && !missing_reset && counts == Some([0; 3]);
                        assert_eq!(r.reason, clean.then_some(name));
                    }
                }
            }
        }
    }
}

#[test]
fn negative_is_specific_only_in_one_verified_window() {
    for (id, reason) in [(3, "no_stamp"), (4, "mapping_unconfirmed")] {
        let w = single(id, 42, 15);
        assert_eq!(w.negative_reason(true, Some([0; 3])), Some(reason));
        assert!(w.result(true, Some([0; 3])).is_none());
        for losses in [
            None,
            Some([1, 0, 0]),
            Some([0, 2, 0]),
            Some([0, 0, u32::MAX]),
        ] {
            assert!(w.negative_reason(true, losses).is_none());
        }
        assert!(w.negative_reason(false, Some([0; 3])).is_none());
        for t in [0, 9, 10, 11, 24, 25, 26] {
            assert!(
                single(id, 42, t)
                    .negative_reason(true, Some([0; 3]))
                    .is_none()
            );
        }
        for tag in [0, 43] {
            assert!(
                single(id, tag, 15)
                    .negative_reason(true, Some([0; 3]))
                    .is_none()
            );
        }
        for slot in [0, 3] {
            let mut bad = w;
            bad.points[slot] = None;
            assert!(bad.negative_reason(true, Some([0; 3])).is_none());
        }
        for extra in [1, 2, 3, 4, 5] {
            let mut bad = w;
            emit(&mut bad, extra, 42, 19);
            assert!(bad.negative_reason(true, Some([0; 3])).is_none());
            assert!(bad.result(true, Some([0; 3])).is_none());
        }
        let mut mixed = fixture();
        emit(&mut mixed, id, 42, 22);
        assert!(mixed.negative_reason(true, Some([0; 3])).is_none());
        assert!(mixed.result(true, Some([0; 3])).is_none());
        for d in [true, false] {
            let mut bad = w;
            bad.descriptor = d;
            bad.length = !d;
            assert!(bad.negative_reason(true, Some([0; 3])).is_none());
        }
    }
    let mut silent = Window::default();
    silent.put(0, 42, 10);
    silent.put(3, 42, 25);
    assert!(silent.negative_reason(true, Some([0; 3])).is_none());
    assert!(fixture().negative_reason(true, Some([0; 3])).is_none());
}

fn stopped(valid: bool, losses: [u32; 3]) -> Stop {
    Stop {
        code: 0,
        fields: [u32::from(valid), EVENT_TRACE_REAL_TIME_MODE, 0],
        losses,
    }
}
#[test]
fn context_is_evidence_not_a_stop_error() {
    for (i, key) in ["ClientContext", "LogFileMode", "EnableFlags"]
        .iter()
        .enumerate()
    {
        for value in [7, u32::MAX] {
            let mut s = stopped(true, [0; 3]);
            s.fields[i] = value;
            let order = std::cell::RefCell::new(String::new());
            let mut r = Report::default();
            let losses = r.finish(
                true,
                || true,
                || s,
                |cancel| {
                    assert!(!cancel);
                    order.borrow_mut().push('J');
                    Some(0)
                },
                || {
                    order.borrow_mut().push('C');
                    0
                },
            );
            assert_eq!(order.into_inner(), "JC");
            assert!(r.decide(Ok(()), false, fixture(), losses).is_err());
            let expected = if value == 7 { "7/fail" } else { "?/?" };
            assert!(r.details().contains(&format!("{key}={expected}")));
            assert!(r.details().contains("STOP=0 ProcessTrace=0 CloseTrace=0"));
        }
    }
}
#[test]
fn interrupt_is_never_a_drain() {
    for code in [0, 5] {
        for close in [0, 7007, 6] {
            for process in [Some(0), Some(1223), None] {
                let mut r = Report::default();
                let losses = r.finish(
                    true,
                    || true,
                    || Stop {
                        code,
                        ..stopped(true, [0; 3])
                    },
                    |cancel| {
                        assert_eq!(cancel, code != 0);
                        process
                    },
                    || close,
                );
                assert_eq!(
                    fixture().result(true, losses),
                    (code == 0 && process == Some(0) && close == 0).then_some(42)
                );
                assert_eq!(r.line("ok").contains("close=pending"), close == 7007);
                assert_eq!(r.details().contains("ClientContext=?/?"), code != 0);
                assert_eq!(r.details().contains("ProcessTrace=?"), process.is_none());
                assert_eq!(
                    r.details().contains("ProcessTrace=1223"),
                    process == Some(1223)
                );
                assert_eq!(r.details().contains("CloseTrace=7007"), close == 7007);
            }
        }
    }
}
#[test]
fn interrupted_reader_has_a_bounded_wait() {
    let (release, wait) = std::sync::mpsc::channel();
    let reader = thread::spawn(move || {
        wait.recv().unwrap();
        1223
    });
    assert!(!wait_for_exit(&reader, std::time::Duration::ZERO));
    release.send(()).unwrap();
    assert!(wait_for_exit(&reader, std::time::Duration::from_secs(2)));
    assert_eq!(reader.join().unwrap(), 1223);
}

#[test]
fn public_start_and_stop_at_control_boundary() {
    let name: Vec<_> = "VGMR1-Lab-0000000000000001\0".encode_utf16().collect();
    let mut start = Properties::start();
    assert_eq!(start.p.LogFileNameOffset, 0);
    assert_eq!(
        start.p.LoggerNameOffset as usize,
        size_of::<EVENT_TRACE_PROPERTIES>()
    );
    assert_eq!(start.p.Wnode.ClientContext, 1);
    assert_eq!(start.p.Wnode.Flags, WNODE_FLAG_TRACED_GUID);
    assert_eq!(start.p.LogFileMode, EVENT_TRACE_REAL_TIME_MODE);
    assert!(same(&start.p.Wnode.Guid, &GUID::from_u128(0)));
    let guid = GUID::from_u128(123);
    start.p.Wnode.Guid = guid;
    for case in [
        "unchanged",
        "no_name",
        "no_mode",
        "no_clock",
        "no_loss",
        "4201",
        "clock",
        "mode",
        "flags",
        "wrong_name",
        "ok",
    ] {
        let session = Session {
            handle: CONTROLTRACE_HANDLE { Value: 55 },
            guid: start.p.Wnode.Guid,
            name: &name,
        };
        let calls = std::cell::RefCell::new(String::new());
        let mut r = Report::default();
        let counts = r.finish(
            true,
            || true,
            || {
                session.stop_with(|h, n, b, op| {
                    calls.borrow_mut().push('S');
                    assert_eq!(h.Value, 55);
                    assert!(n.is_null());
                    assert_eq!(op, EVENT_TRACE_CONTROL_STOP);
                    assert_eq!(b.p.Wnode.BufferSize as usize, size_of::<Properties>());
                    assert!(same(&b.p.Wnode.Guid, &guid));
                    assert_eq!(
                        b.p.LoggerNameOffset as usize,
                        std::mem::offset_of!(Properties, logger)
                    );
                    assert_eq!(
                        b.p.LogFileNameOffset as usize,
                        std::mem::offset_of!(Properties, file)
                    );
                    assert!(b.logger.iter().chain(&b.file).all(|v| *v == 0));
                    assert_eq!(
                        (
                            b.p.Wnode.Flags,
                            b.p.Wnode.ClientContext,
                            b.p.LogFileMode,
                            b.p.EnableFlags
                        ),
                        (0, 0, 0, 0)
                    );
                    assert_eq!(
                        [b.p.EventsLost, b.p.LogBuffersLost, b.p.RealTimeBuffersLost],
                        [u32::MAX; 3]
                    );
                    if case == "unchanged" {
                        return 0;
                    }
                    if case != "no_name" {
                        b.logger[..name.len()].copy_from_slice(&name)
                    }
                    if case == "wrong_name" {
                        b.logger[0] += 1
                    }
                    b.p.Wnode.ClientContext = match case {
                        "no_clock" => 0,
                        "clock" => 2,
                        _ => 1,
                    };
                    b.p.LogFileMode = match case {
                        "no_mode" => 0,
                        "mode" => EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_PRIVATE_LOGGER_MODE,
                        _ => EVENT_TRACE_REAL_TIME_MODE,
                    };
                    if case == "flags" {
                        b.p.EnableFlags = 1
                    }
                    b.p.EventsLost = 0;
                    b.p.LogBuffersLost = 0;
                    if case != "no_loss" {
                        b.p.RealTimeBuffersLost = 0
                    }
                    if case == "4201" { 4201 } else { 0 }
                })
            },
            |cancel| {
                assert_eq!(cancel, case == "4201");
                calls.borrow_mut().push('J');
                Some(0)
            },
            || {
                calls.borrow_mut().push('C');
                if case == "4201" { 7007 } else { 0 }
            },
        );
        assert_eq!(
            calls.into_inner(),
            if case == "4201" { "SCJ" } else { "SJC" }
        );
        assert_eq!(
            r.decide(Ok(()), false, fixture(), counts).ok(),
            (case == "ok").then_some(42),
            "{case}"
        );
        assert!(!r.details().contains("EnableFlags=0/ok"));
        match case {
            "unchanged" | "4201" => {
                assert!(
                    r.details()
                        .contains("ClientContext=?/? LogFileMode=?/? EnableFlags=?/?")
                );
                assert!(r.line("ok").ends_with("loss=?/?/?"));
            }
            "no_loss" => assert!(r.line("ok").ends_with("loss=0/0/?")),
            "ok" => assert!(r.details().contains("EnableFlags=0/non-system")),
            "flags" => assert!(r.details().contains("EnableFlags=1/fail")),
            _ => {}
        }
    }
}
