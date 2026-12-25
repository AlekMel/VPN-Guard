// SPDX-License-Identifier: GPL-3.0-only
#[test]
fn read_inputs() {
    use gate_note::{GateReason, gate_note};
    let p = enrollment::dns_policy::tests::input_profile();
    let fp = p.fingerprint().unwrap();
    let read = || gate_note(1, &p.app.path, |_| Some(fp)).and_then(|n| n.reason());
    let mark = |s: &str| fs::write(s, []).unwrap();
    let clear = |s: &str| fs::remove_file(s).unwrap();
    let _peer = Peer::start();
    for key in ["elevated-fixture", "manual", "install", "poll"] {
        mark(key);
    }
    assert_eq!(read(), Some(GateReason::NoManagedDns));
    clear("manual");
    mark("install");
    assert_eq!(read(), None);
    mark("poll");
    assert_eq!(read(), Some(GateReason::MissingTcpObservation));
    mark("reading");
    mark("poll");
    assert_eq!(read(), Some(GateReason::ResolverMismatch));
    for name in ["epoch", "foreign", "unknown"] {
        mark(name);
        assert_eq!(read(), None);
        clear(name);
    }
    clear("elevated-fixture");
    assert_eq!(read(), None);
    mark("elevated-fixture");
    let once = std::cell::Cell::new(false);
    assert!(
        gate_note(1, &p.app.path, |_| {
            if once.replace(true) {
                mark("poll");
            }
            Some(fp)
        })
        .is_none()
    );
    assert!(once.get());
    assert_eq!(read(), None); // refresh lost the observation and the session
    mark("install");
    mark("poll");
    assert_eq!(read(), Some(GateReason::ResolverMismatch));
    clear("dns");
    assert_eq!(read(), None);
    mark("install");
    mark("poll");
    mark("delay");
    assert_eq!(read(), None);
    assert!(Path::new("elapsed").exists());
}
