// SPDX-License-Identifier: GPL-3.0-only
use super::*;

fn frame() -> Frame {
    let row = |id, kind, name: &str| Row {
        link: Binding {
            guid: [id; 16],
            luid: id.into(),
            index: id.into(),
            compartment: 1,
            kind,
        },
        name: name.into(),
        status: IfOperStatusUp,
        ipv4: true,
        ipv6: false,
    };
    Frame {
        epoch: 1,
        links: [1; 32],
        routes: [2; 32],
        dns: [3; 32],
        rows: vec![row(1, IF_TYPE_IEEE80211, "Wi-Fi"), row(2, 53, "Lab")],
    }
}

#[test]
fn no_default_and_no_cross_refresh() {
    let mut state = State::default();
    let first = state.replace(frame());
    let latest = state.replace(frame());
    assert_eq!(
        state.resolve(&first[0], &latest[1], Some(frame())),
        Err(Problem::Stale)
    );
    let latest = state.replace(frame());
    assert_eq!(
        state.resolve(&latest[1], &latest[0], Some(frame())),
        Err(Problem::WrongRole)
    );
    let latest = state.replace(frame());
    assert_eq!(
        state.resolve(&latest[0], &latest[1], Some(frame())),
        Ok((u128::from_le_bytes([1; 16]), u128::from_le_bytes([2; 16])))
    );
    assert_eq!(
        state.resolve(&latest[0], &latest[1], Some(frame())),
        Err(Problem::Stale)
    );
}

#[test]
fn revalidation_is_one_shot_even_on_failure() {
    let changes: &[fn(&mut Frame)] = &[
        |s| s.epoch += 1,
        |s| s.links[0] ^= 1,
        |s| s.routes[0] ^= 1,
        |s| s.dns[0] ^= 1,
        |s| {
            s.rows.pop();
        },
        |s| s.rows[0].link.guid = [4; 16],
        |s| s.rows[1].link.luid += 1,
        |s| s.rows[0].link.compartment += 1,
        |s| s.rows[0].link.index += 4,
        |s| s.rows[0].name.push('2'),
        |s| s.rows[0].status = 2,
        |s| s.rows[1].ipv6 = true,
    ];
    let mut state = State::default();
    for change in changes {
        let c = state.replace(frame());
        let mut next = frame();
        change(&mut next);
        assert_eq!(state.resolve(&c[0], &c[1], Some(next)), Err(Problem::Stale));
        assert_eq!(
            state.resolve(&c[0], &c[1], Some(frame())),
            Err(Problem::Stale)
        );
    }
    let c = state.replace(frame());
    assert_eq!(state.resolve(&c[0], &c[1], None), Err(Problem::Unavailable));
    assert_eq!(
        state.resolve(&c[0], &c[1], Some(frame())),
        Err(Problem::Stale)
    );
}

#[test]
fn duplicates_and_unusable_links() {
    let mut f = frame();
    f.rows[1].name = " wi-FI ".into();
    let mut state = State::default();
    let c = state.replace(f.clone());
    assert!(
        c.iter()
            .all(|v| v.problem() == Some(Problem::DuplicateName))
    );
    assert_eq!(
        state.resolve(&c[0], &c[1], Some(f)),
        Err(Problem::DuplicateName)
    );
    let mut f = frame();
    f.rows[1].link.index = 1;
    assert!(
        state
            .replace(f)
            .iter()
            .all(|v| v.problem() == Some(Problem::DuplicateIdentity))
    );
    let mut f = frame();
    f.rows[0].status = 2;
    f.rows[1].ipv4 = false;
    let c = state.replace(f);
    assert_eq!(c[0].problem(), Some(Problem::NotUp));
    assert_eq!(c[1].problem(), Some(Problem::NoFamily));
}

#[test]
fn roles_and_guid_layout() {
    let role = |kind| {
        super::role(Binding {
            kind,
            ..frame().rows[0].link
        })
    };
    assert_eq!(role(6), Some(Kind::Physical));
    assert_eq!(role(71), Some(Kind::Physical));
    assert_eq!(role(131), Some(Kind::Tun));
    assert_eq!(role(53), Some(Kind::Tun));
    assert_eq!(role(24), None);
    let mut f = frame();
    f.rows[0].link.guid = [
        0x44, 0x33, 0x22, 0x11, 0x66, 0x55, 0x88, 0x77, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0,
    ];
    let c = State::default().replace(f);
    assert_eq!(c[0].guid(), 0x00ffeeddccbbaa997788556611223344);
}

#[test]
#[ignore = "local passive Windows IP Helper only"]
fn local_without_identifiers() {
    let mut picker = Picker::start().expect("watch");
    let list = picker.refresh().expect("stable inventory");
    assert!(
        list.iter()
            .all(|c| c.guid() != 0 && c.luid() != 0 && c.index() != 0)
    );
    assert!(picker.current());
    println!(
        "physical={} tun={} selectable={}",
        list.iter().filter(|v| v.kind() == Kind::Physical).count(),
        list.iter().filter(|v| v.kind() == Kind::Tun).count(),
        list.iter().filter(|v| v.problem().is_none()).count()
    );
}

#[test]
fn availability_never_picks_first() {
    let mut f = frame();
    let mut state = State::default();
    assert_eq!(availability(&[], Kind::Tun), Availability::Missing);
    assert_eq!(
        availability(&state.replace(f.clone()), Kind::Physical),
        Availability::One
    );
    let mut another = f.rows[0].clone();
    another.link.guid = [3; 16];
    another.link.index = 3;
    another.link.luid = 3;
    another.name = "Ethernet".to_string();
    f.rows.push(another);
    f.rows[1].name = "invalid\u{202e}alias".into();
    let c = state.replace(f);
    assert_eq!(availability(&c, Kind::Physical), Availability::Multiple(2));
    assert_eq!(availability(&c, Kind::Tun), Availability::AllDisabled);
    assert_eq!(c[1].name(), "");
    assert_eq!(c[1].problem(), Some(Problem::MissingName));
}
