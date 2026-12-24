// SPDX-License-Identifier: GPL-3.0-only
use guard_driver_api::{AppRecord, EndpointRecord, FlowClass, LinkRecord, Records, Snapshot};
use guard_service::*;

fn admin() -> Caller {
    Caller {
        local: true,
        principal: 7,
        administrator: true,
    }
}
fn service() -> Model {
    Model::new(
        1,
        3,
        4,
        7,
        Snapshot {
            id: 9,
            revision: 5,
            apps: 1,
            links: 1,
            endpoints: 1,
        },
    )
    .unwrap()
    .with_records(Records {
        apps: vec![AppRecord {
            image_hash: [1; 32],
            sid_hash: [2; 32],
            class: FlowClass::Direct,
            autonomy: true,
        }],
        links: vec![LinkRecord {
            interface_guid: [3; 16],
            family: 4,
            priority: 0,
        }],
        endpoints: vec![EndpointRecord {
            address: [4; 16],
            port: 443,
            protocol: 6,
            family: 4,
        }],
    })
}

#[test]
fn doctor_has_no_side_effect_and_no_authority() {
    let mut m = service();
    let user = Caller {
        administrator: false,
        ..admin()
    };
    let before = m.doctor(user, 1).unwrap();
    assert_eq!(before.pending, None);
    for who in [
        user,
        Caller {
            principal: 8,
            ..admin()
        },
        Caller {
            local: false,
            ..admin()
        },
    ] {
        assert_eq!(m.submit(who, 3), Err(Failure::Access));
    }
    assert_eq!(m.doctor(user, 1).unwrap(), before);
    assert_eq!(
        m.doctor(
            Caller {
                local: false,
                ..user
            },
            1
        ),
        Err(Failure::Access)
    );
    assert_eq!(m.submit(admin(), 2), Err(Failure::Conflict));
    m.submit(admin(), 3).unwrap();
    assert_eq!(m.submit(admin(), 3), Err(Failure::Conflict));
    assert!(!m.doctor(user, 1).unwrap().active);
}

#[test]
fn every_interruption_loses_temporary_rights() {
    for stop in 0..=4 {
        let mut m = service();
        m.submit(admin(), 3).unwrap();
        for phase in 0..stop {
            assert!(!m.doctor(admin(), 1).unwrap().active);
            m.step(1).unwrap();
            assert_eq!(m.doctor(admin(), 1).unwrap().active, phase == 3);
        }
        m.restart(2, 2).unwrap();
        let state = m.doctor(admin(), 2).unwrap();
        assert!(!state.active);
        assert_eq!(state.pending, None);
        assert_eq!(state.revision, if stop >= 3 { 5 } else { 3 });
        assert_eq!(m.step(2), Err(Failure::Conflict));
    }
}

#[test]
fn uncertain_commit_requires_status_and_revalidation() {
    let mut m = service();
    m.submit(admin(), 3).unwrap();
    m.step(1).unwrap();
    m.step(1).unwrap();
    m.step(1).unwrap();
    let state = m.doctor(admin(), 1).unwrap();
    assert_eq!(state.pending, Some(Phase::Reconcile));
    assert_eq!(state.revision, 3);
    assert!(!state.active);
    assert_eq!(m.step(4), Err(Failure::Closed));
    assert!(!m.doctor(admin(), 4).unwrap().active);
    m.restart(2, 5).unwrap();
    assert_eq!(m.doctor(admin(), 5).unwrap().revision, 5);
    assert!(!m.doctor(admin(), 5).unwrap().active);
}

#[test]
fn stale_session_and_clock_close_the_model() {
    let mut m = service();
    m.submit(admin(), 3).unwrap();
    for _ in 0..4 {
        m.step(5).unwrap()
    }
    assert!(m.doctor(admin(), 7).unwrap().active);
    assert!(!m.doctor(admin(), 8).unwrap().active);
    assert_eq!(m.restart(1, 6), Err(Failure::Closed));
    assert!(!m.doctor(admin(), 6).unwrap().active);
    assert_eq!(m.submit(admin(), 5), Err(Failure::Closed));
}

#[test]
fn restart_does_not_restore_catalog_authority() {
    let mut m = service();
    m.submit(admin(), 3).unwrap();
    m.step(1).unwrap();
    m.restart(2, 2).unwrap();
    assert_eq!(m.submit(admin(), 3), Err(Failure::Closed));
}

#[test]
fn delayed_commit_at_preparation_deadline_is_refused() {
    let mut m = service();
    m.submit(admin(), 3).unwrap();
    m.step(1).unwrap();
    m.step(2).unwrap();
    assert_eq!(m.step(5), Err(Failure::Closed));
    m.restart(2, 6).unwrap();
    assert_eq!(m.doctor(admin(), 6).unwrap().revision, 3);
}
