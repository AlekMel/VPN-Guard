// SPDX-License-Identifier: GPL-3.0-only
use super::*;
thread_local! {pub(super) static SWITCH: std::cell::Cell<bool>=const{std::cell::Cell::new(false)};}

#[test]
fn channel() {
    let (j, mut p) = approval::tests::fixture();
    let dir = Path::new("receipt");
    let policy = dns::Policy::TunOnlyUdpTcp53 {
        number: 17,
        tunnel: p.tun,
        ipv4: [10, 0, 0, 53].into(),
        ipv6: "fd00::53".parse().unwrap(),
    };
    let case = std::env::var("MIX_CASE").unwrap();
    if !Path::new("intent").exists() {
        put("intent", &j.encode()).unwrap()
    }
    start();
    let before = snapshot();
    let first = profile_status().unwrap();
    let current = dns::review().unwrap();
    assert_eq!(before, snapshot());
    match case.as_str() {
        "prepare" => {
            dns::change(&current, dns::Change::Draft(policy)).unwrap();
            approve(policy);
            let d = change_profile(&first, Action::Draft(p.clone())).unwrap();
            let (r, _) =
                ops::change_tracked(ops::tracking_available().unwrap(), &d, Action::Revoke, dir)
                    .unwrap();
            change_profile(&r, Action::Draft(p.clone())).unwrap();
            assert!(snapshot().iter().all(Option::is_some));
        }
        "mixed" => {
            assert_eq!(
                dns::change(&current, dns::Change::Draft(policy)),
                Err(Error::Unsupported)
            );
            assert_eq!(before, snapshot());
            assert_eq!(
                change_profile(&first, Action::Draft(p.clone())).err(),
                Some(Error::Unsupported)
            );
            assert_eq!(before, snapshot());
            assert_eq!(ops::tracking_available().err(), Some(Error::Unsupported));
            if dir.exists() {
                let op = ops::Operation::decode(&fs::read(dir).unwrap()).unwrap();
                assert_eq!(
                    ops::operation_status(&first, op),
                    Ok(ops::Outcome::Recorded)
                );
                assert_eq!(
                    change_profile(&first, Action::Revoke).err(),
                    Some(Error::Unsupported)
                );
                assert_eq!(
                    dns::change(&current, dns::Change::Revoke),
                    Err(Error::Unsupported)
                );
            }
            assert_eq!(before, snapshot());
        }
        "switch" => {
            SWITCH.set(true);
            assert!(dns::change(&current, dns::Change::Draft(policy)).is_err());
            assert!(!SWITCH.get());
            assert_eq!(before, snapshot());
        }
        "compatible" => {
            dns::change(&current, dns::Change::Draft(policy)).unwrap();
            approve(policy);
            let selection = dns::review().unwrap();
            (p.dns_profile, p.dns) = dns::recheck(&selection, policy).unwrap();
            let draft = if first.phase == Phase::Empty {
                PIPE.with_borrow_mut(|slot| slot.as_mut().unwrap().lose = true);
                assert_eq!(
                    dns::bind_tcp(&selection, &first, &p).err(),
                    Some(Error::Unavailable)
                );
                let snap = snapshot();
                assert_eq!(
                    dns::bind_tcp(&selection, &first, &p).err(),
                    Some(Error::Conflict)
                );
                assert_eq!(snap, snapshot());
                let d = profile_status().unwrap();
                dns::check_tcp(&selection, &d, &p).unwrap();
                d
            } else {
                let snap = snapshot();
                assert_eq!(
                    dns::bind_tcp(&selection, &first, &p).err(),
                    Some(Error::Unsupported)
                );
                assert_eq!(snap, snapshot());
                change_profile(&first, Action::Draft(p.clone())).unwrap()
            };
            assert_eq!(draft.phase, Phase::Draft);
            assert!(!draft.confirmed);
            let (r, op) = ops::change_tracked(
                ops::tracking_available().unwrap(),
                &draft,
                Action::Revoke,
                Path::new("revoke"),
            )
            .unwrap();
            assert_eq!(r.phase, Phase::Revoked);
            let snap = snapshot();
            stop();
            start();
            let fresh = profile_status().unwrap();
            assert!(!fresh.confirmed);
            assert_eq!(fresh.phase, Phase::Revoked);
            assert_eq!(
                ops::operation_status(&fresh, op),
                Ok(ops::Outcome::Recorded)
            );
            assert_eq!(snap, snapshot());
        }
        _ => panic!(),
    }
    stop();
}
