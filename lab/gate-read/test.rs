// SPDX-License-Identifier: GPL-3.0-only
// Only appended to the dns-mixed named pipe fixture.
fn scope() -> gate_note::Scope {
    let (j, p) = approval::tests::fixture();
    gate_note::Scope {
        owner: j.owner,
        profile: p.fingerprint().unwrap(),
        path: j.current.rules[0].path,
        session: [7; 32],
        epoch: 3,
    }
}

pub(super) fn observe(d: &mut enrollment::Session) -> Option<gate_note::Scope> {
    let s = scope();
    let select = Path::new("select");
    if d.gate.note.is_none() || Path::new("new-sample").exists() || select.exists() {
        let which = fs::read_to_string(select).unwrap_or_default();
        if select.exists() {
            fs::remove_file(select).unwrap();
        }
        d.gate.poll(&d.active, || {
            use enrollment::plan::Stop::*;
            Err(match which.as_str() {
                "process" => ApplicationUnverified,
                "proof" => IndependentEvidenceMissing,
                _ => MultipleApplications,
            })
        });
        d.gate.note = gate_note::Sample::capture(
            Some(s),
            Some(s),
            kext::interrupt_ticks(),
            d.gate.last_stop(),
        );
    }
    let mut live = s;
    if Path::new("session").exists() {
        live.session = [8; 32];
    }
    if Path::new("epoch").exists() {
        live.epoch += 1;
    }
    if Path::new("changed").exists() {
        live.profile = [1; 32];
    }
    if Path::new("late").exists() {
        thread::sleep(Duration::from_millis(850));
    }
    Some(live)
}

#[test]
fn gate_read() {
    use gate_note::{GateReason, gate_note};
    let (j, p) = approval::tests::fixture();
    let fp = p.fingerprint().unwrap();
    let path = &p.app.path;
    let read = || gate_note(j.revision, path, |_| Some(fp));
    let mark = |name: &str| fs::write(name, []).unwrap();
    let clear = |name: &str| fs::remove_file(name).unwrap();
    let peer = Peer::start();
    assert!(read().is_none());
    mark("elevated-fixture");
    let note = read().unwrap();
    assert_eq!(note.reason(), Some(GateReason::MultipleApplications));
    assert!(gate_note(2, path, |_| Some(fp)).is_none());
    assert!(gate_note(1, &p.carrier.path, |_| Some(fp)).is_none());
    assert!(gate_note(1, path, |_| Some([2; 32])).is_none());
    for name in [
        "foreign",
        "session",
        "epoch",
        "changed",
        "legacy",
        "new-sample",
    ] {
        mark(name);
        assert!(read().is_none(), "{name}");
        clear(name);
    }
    let once = std::cell::Cell::new(false);
    assert!(
        gate_note(1, path, |_| {
            if once.replace(true) {
                mark("session");
            }
            Some(fp)
        })
        .is_none()
    );
    assert!(once.get());
    clear("session");
    assert!(read().is_some());
    for (name, expected) in [
        ("process", GateReason::ApplicationUnverified),
        ("proof", GateReason::IndependentEvidenceMissing),
    ] {
        fs::write("select", name).unwrap();
        assert_eq!(read().unwrap().reason(), Some(expected));
    }
    let calls = std::cell::Cell::new(0);
    assert!(
        gate_note(1, path, |_| {
            calls.set(calls.get() + 1);
            Some(if calls.get() == 1 { fp } else { [9; 32] })
        })
        .is_none()
    );
    assert_eq!(calls.get(), 2);
    mark("late");
    assert!(read().is_none());
    clear("late");
    thread::sleep(Duration::from_millis(2100));
    assert!(note.reason().is_none());
    assert!(read().is_none());
    drop(peer);
    assert!(read().is_none());
    assert_eq!(fs::read_to_string("writes").unwrap(), "intent\n");
    eprintln!(
        "Gate read: admin + owner, app, revision, profile, session, epoch, legacy, late, expiry, disconnect OK"
    );
}
