// SPDX-License-Identifier: GPL-3.0-only
use guard_vpn::monitor::*;
#[test]
fn route_changes_and_gaps_invalidate_the_sample() {
    let a = Snapshot {
        interfaces: [1; 32],
        routes: [2; 32],
        dns: [3; 32],
        cores: [4; 32],
    };
    let mut m = Monitor::default();
    assert_eq!(m.record(Some(a)), (1, Event::Initial));
    assert_eq!(m.record(Some(a)), (1, Event::Initial));
    let b = Snapshot {
        routes: [5; 32],
        ..a
    };
    assert_eq!(m.record(Some(b)), (2, Event::Routes));
    let c = Snapshot {
        interfaces: [6; 32],
        ..b
    };
    assert_eq!(m.record(Some(c)), (3, Event::Interfaces));
    let d = Snapshot { dns: [8; 32], ..c };
    assert_eq!(m.record(Some(d)), (4, Event::Dns));
    assert_eq!(m.record(Some(a)), (5, Event::Multiple));
    assert_eq!(m.record(None), (6, Event::Unavailable));
    assert_eq!(m.record(None), (6, Event::Unavailable));
    assert_eq!(m.record(Some(a)), (7, Event::Recovered));
    assert_eq!(
        m.record(Some(Snapshot {
            cores: [9; 32],
            ..a
        })),
        (8, Event::Cores)
    );
}
#[test]
fn virtual_type_alone_never_proves_the_route() {
    let a = Binding {
        luid: 1,
        index: 2,
        compartment: 3,
        guid: [4; 16],
        kind: 53,
    };
    assert_eq!(classify(None, None), Path::Missing);
    assert_eq!(classify(Some(a), None), Path::Partial);
    assert_eq!(classify(Some(a), Some(a)), Path::Virtual);
    for other in [
        Binding { index: 3, ..a },
        Binding { luid: 4, ..a },
        Binding {
            compartment: 8,
            ..a
        },
        Binding { guid: [5; 16], ..a },
    ] {
        assert_eq!(classify(Some(a), Some(other)), Path::Split);
    }
    let b = Binding { kind: 71, ..a };
    assert_eq!(classify(Some(b), Some(b)), Path::Other);
    let z = Binding { index: 0, ..a };
    assert_eq!(classify(Some(z), Some(z)), Path::Unknown);
}
