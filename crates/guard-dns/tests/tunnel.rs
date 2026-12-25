// SPDX-License-Identifier: GPL-3.0-only
use guard_dns::{
    marker_matches,
    tunnel::{Dispatch, Observation, Pending, ResolverPath},
};
use guard_policy::{
    Epoch,
    flow::{LinkKey, Role},
    transition::Control,
};
use std::net::SocketAddr;

const PACKET:&[u8]=b"\x00\x07\x81\x80\0\x01\0\x01\0\0\0\0\x05guard\x04test\0\0\x01\0\x01\xc0\x0c\0\x01\0\x01\0\0\0\0\0\x04\xc0\0\x02\x07";
const ANSWER: [u8; 4] = [192, 0, 2, 7];

fn setup() -> (Control, [LinkKey; 2], [ResolverPath; 2]) {
    let mut c = Control::new(
        1,
        2,
        Epoch {
            network: 3,
            policy: 4,
        },
    );
    c.establish(1, 20, true).unwrap();
    let v4 = LinkKey {
        device: 5,
        luid: 6,
        index: 7,
        compartment: 8,
        address: [192, 0, 2, 1].into(),
        prefix: 24,
        scope: 0,
        network: 3,
        role: Role::Tunnel,
    };
    let v6 = LinkKey {
        address: "2001:db8::1".parse().unwrap(),
        prefix: 64,
        ..v4
    };
    let route = |link, server| ResolverPath {
        server,
        selected: Some(link),
        bound: Some(link),
    };
    (
        c,
        [v4, v6],
        [
            route(v4, "192.0.2.53:53".parse().unwrap()),
            route(v6, "[2001:db8::53]:53".parse().unwrap()),
        ],
    )
}
fn sample(links: [LinkKey; 2], servers: &[ResolverPath]) -> Observation<'_> {
    Observation {
        tunnel: links.map(Some),
        resolvers: servers,
        alternate_dns: false,
    }
}
fn start<'a>(c: &Control, s: Observation<'a>) -> Option<(Pending<'a>, Dispatch<'a>)> {
    Pending::begin(c, 2, 10, s, "192.0.2.53:53".parse().unwrap(), 7, ANSWER)
}

#[test]
fn configured_and_even_forced_routes_are_insufficient() {
    let (c, l, servers) = setup();
    assert!(start(&c, sample(l, &[])).is_none());
    // DNS transport family is independent of the address type being resolved.
    assert!(start(&c, sample(l, &servers[..1])).is_some());
    for idx in 0..2 {
        let mut a = servers;
        a[idx].selected = None;
        assert!(start(&c, sample(l, &a)).is_none());
        a[idx].selected = Some(LinkKey {
            role: Role::Physical,
            ..l[idx]
        });
        assert!(start(&c, sample(l, &a)).is_none());
        a[idx].selected = Some(l[idx]);
        a[idx].bound = None;
        assert!(start(&c, sample(l, &a)).is_none());
        a[idx].bound = Some(l[1 - idx]);
        assert!(start(&c, sample(l, &a)).is_none());
    }
    let mut alt = sample(l, &servers);
    alt.alternate_dns = true;
    assert!(start(&c, alt).is_none());
}

#[test]
fn lost_family_or_replaced_tunnel_is_latched_even_after_return() {
    let (c, l, servers) = setup();
    let s = sample(l, &servers);
    for idx in 0..2 {
        let mut lost = s;
        lost.tunnel[idx] = None;
        let mut switched = s;
        switched.tunnel[idx] = Some(LinkKey { luid: 42, ..l[idx] });
        for next in [None, Some(lost), Some(switched)] {
            let (mut p, sent) = start(&c, s).unwrap();
            assert!(!p.refresh(&c, 3, next));
            assert!(!p.finish(&c, 4, Some(s), sent, servers[0].server, PACKET));
        }
    }
    let new = l.map(|x| LinkKey { device: 91, ..x });
    let mut routes = servers;
    for (r, link) in routes.iter_mut().zip(new) {
        r.selected = Some(link);
        r.bound = Some(link);
    }
    let (p, sent) = start(&c, s).unwrap();
    assert!(!p.finish(
        &c,
        4,
        Some(sample(new, &routes)),
        sent,
        servers[0].server,
        PACKET
    ));
}

#[test]
fn identical_wire_reply_is_stale_after_network_session_or_generation_change() {
    let (c, l, r) = setup();
    let s = sample(l, &r);
    let response = |current: &Control, now, peer: SocketAddr| {
        let (p, sent) = start(&c, s).unwrap();
        p.finish(current, now, Some(s), sent, peer, PACKET)
    };
    assert!(marker_matches(7, ANSWER, PACKET));
    assert!(response(&c, 3, r[0].server));
    assert!(!response(&c, 10, r[0].server));
    assert!(!response(&c, 3, r[1].server));
    for action in 0..4 {
        let mut changed = c;
        match action {
            0 => changed.network_change().unwrap(),
            1 => changed.restart(9),
            _ => (),
        }
        changed.establish(3, 20, action != 3).unwrap();
        assert!(!response(&changed, 4, r[0].server));
    }
}

#[test]
fn old_receive_operation_cannot_complete_a_new_query_with_same_dns_id() {
    let (mut c, mut l, mut r) = setup();
    let old = r;
    let (_, late) = start(&c, sample(l, &old)).unwrap();
    c.network_change().unwrap();
    c.establish(3, 20, true).unwrap();
    assert!(Pending::begin(&c, 4, 10, sample(l, &old), r[0].server, 7, ANSWER).is_none());
    for (link, route) in l.iter_mut().zip(&mut r) {
        link.network += 1;
        route.selected = Some(*link);
        route.bound = Some(*link);
    }
    let fresh = sample(l, &r);
    let send = |peer| Pending::begin(&c, 4, 10, fresh, peer, 7, ANSWER).unwrap();
    let (p, _) = send(r[0].server);
    assert!(!p.finish(&c, 5, Some(fresh), late, r[0].server, PACKET));
    for path in r {
        let (p, sent) = send(path.server);
        assert!(p.finish(&c, 5, Some(fresh), sent, path.server, PACKET));
    }
}

#[test]
fn dns_loss_or_time_reversal_cannot_be_undone_by_an_identical_sample() {
    let (c, l, r) = setup();
    let s = sample(l, &r);
    let mut broken = r;
    broken[1].selected = None;
    for (now, next) in [(4, sample(l, &broken)), (4, sample(l, &r[..1])), (2, s)] {
        let (mut p, sent) = start(&c, s).unwrap();
        assert!(p.refresh(&c, 3, Some(s)));
        assert!(!p.refresh(&c, now, Some(next)));
        assert!(!p.finish(&c, 5, Some(s), sent, r[0].server, PACKET));
    }
}
