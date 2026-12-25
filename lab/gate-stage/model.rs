// SPDX-License-Identifier: GPL-3.0-only
// Temporary offline test crate only. No handle or packet permissions.
use super::{Input, Source, Stop, enrollment, prepare_gate};
use crate::device::{Binding, Fault, InstanceRequest, Phase, Transport};
use guard_driver_api::{Command, Mock, Snapshot};
use guard_policy::{Epoch, flow::*, transition::*};
use guard_vpn::{
    Evidence, Reason, Tun,
    admission::{Catalog, Plan, Sample},
};
use std::{
    net::Ipv4Addr,
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicU8, Ordering},
    },
};

static CASE: AtomicU8 = AtomicU8::new(0);
static LOG: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());
fn mark(s: &'static str) {
    LOG.lock().unwrap().push(s);
}
pub(super) struct Wire(Mock, (), pub(super) enrollment::Channel);
pub(super) fn open(ch: enrollment::Channel) -> Wire {
    mark("open");
    Wire(
        Mock::new(
            1,
            4,
            4,
            Snapshot {
                id: 5,
                revision: 5,
                apps: 1,
                links: 2,
                endpoints: 1,
            },
        ),
        (),
        ch,
    )
}
impl Transport for Wire {
    fn now(&self) -> u64 {
        2
    }
    fn exchange(&mut self, frame: &[u8], out: &mut [u8]) -> Result<usize, Fault> {
        mark(match guard_driver_api::decode(frame).unwrap().command {
            Command::Capabilities => "caps",
            Command::RevokeAll => "revoke",
            Command::Status => "status",
            _ => panic!("no prepare or commit in this test"),
        });
        Ok(self.0.call(frame, 2, out).unwrap().len())
    }
    fn clear_local(&mut self) {
        self.2.invalidate();
    }
    fn observed(&mut self, x: Option<(Plan<'_>, Binding, u64)>) {
        assert!(x.is_none());
        self.2.observed(x);
    }
    fn bound_stamp(&mut self, p: Plan<'_>, b: Binding, end: u64) -> Option<[u8; 32]> {
        mark("stage");
        assert_eq!((b.session, b.network, b.revision, end), (1, 4, 5, 5));
        assert!(self.2.can_write(Some(4)));
        let stamp = self.2.check(p, b, end)?;
        assert_eq!(self.2.check(p, b, end), Some(stamp));
        Some(stamp)
    }
    fn probe_carrier(&mut self, id: Identity<'_>, q: InstanceRequest) -> Option<u64> {
        assert_eq!(id.process.pid, 7);
        assert!(q.phase == Phase::BeforePrepare);
        mark("probe");
        None
    }
}
struct Expected(Plan<'static>);
impl Catalog for Expected {
    fn check(&mut self, now: u64, c: &Control, p: &Plan<'_>) -> Result<(), Reason> {
        assert_eq!(now, 2);
        assert!(c.check_tunnel(p.carrier.window, now).is_ok());
        assert_eq!(*p, self.0);
        mark("catalog");
        Ok(())
    }
}
fn source(input: &Input) -> Option<Source<'static>> {
    static PROFILE: OnceLock<crate::approval::Profile> = OnceLock::new();
    let f = PROFILE.get_or_init(|| crate::approval::tests::fixture().1);
    let (c, mut live, mut p) = dual_fixture();
    p.rule = f.rule;
    p.owner.image = f.app.key();
    p.carrier.owner.image = f.carrier.key();
    p.carrier.peer.ip = f.peer.ip();
    for t in &mut p.tun {
        t.creator = p.carrier.owner;
        t.driver_digest = f.driver;
    }
    p.dns_profile = 17;
    p.dns_digest = enrollment::dns_policy::tests::expected_dns();
    assert_eq!(input.epoch, 4);
    let mut row = sample(p);
    for e in &mut row.paths {
        e.transport.dns_profile = Some(17);
    }
    let which = CASE.load(Ordering::Acquire);
    let mut key = ProcessKey {
        boot: 1,
        pid: 7,
        birth: 2,
    };
    let mut window = p.carrier.window;
    let event = &mut row.paths[1].transport;
    match which {
        3 => key.birth += 1, // PID reused
        4 => key.boot += 1,
        5 => window = c.window(1, 9).unwrap(),
        6 => event.flow.endpoint += 1,
        7 => event.unambiguous = false,
        8 => event.flow.owner.process.birth += 1,
        9 => row.paths[0].valid_until = 2,
        10 => {
            assert!(live.exit(key));
        }
        11 => p.carrier.link.index += 1,
        12 => p.carrier.link.compartment += 1,
        13 => p.carrier.link.luid += 1,
        14 => p.carrier.link.prefix += 1,
        15 => p.carrier.owner.principal.session += 1,
        16 => p.carrier.endpoint = 0,
        17 => p.carrier.link.network += 1,
        18 => p.carrier.class = Class::Direct,
        19 => p.carrier.link.role = Role::Tunnel,
        20 => row.paths[0].window = c.window(1, 9).unwrap(),
        21 => row.paths[0].observed_at = 3,
        22 => event.flow.source_port += 1,
        23 => p.carrier.owner.process.pid = 6,
        24 => p.carrier.owner.image.publisher[0] ^= 1,
        25 => p.carrier.owner.principal.sid = b"other",
        26 => p.carrier.peer.port += 1,
        27 => p.carrier.source_port += 1,
        28 => p.carrier.outbound = false,
        29 => p.carrier.peer.protocol = Protocol::Udp,
        32 => p.carrier.window = c.window(1, 2).unwrap(),
        33 => p.carrier.link.address = "192.0.2.9".parse().unwrap(),
        34 => p.carrier.link.device += 1,
        35 => event.public_destination = false,
        36 => p.carrier.link.scope = 1,
        37 => event.flow.window = c.window(1, 9).unwrap(),
        _ => {}
    }
    // Even matching external rows must not override local vetoes.
    if (11..=19).contains(&which)
        || (23..=29).contains(&which)
        || (32..=34).contains(&which)
        || which == 36
    {
        for e in &mut row.paths {
            e.transport.flow = p.carrier;
        }
    }
    let mut next = (which != 30).then_some((live, row));
    Some(prepare_gate(
        move |s, n, r, _| {
            assert_eq!((s, n, r), (1, 4, 5));
            mark("provider");
            Some((c, p.owner, p.carrier, p.tun))
        },
        move |held, _| {
            assert!(held.local_owner(dual_fixture().2.carrier.owner));
            (which != 31).then_some((key, window))
        },
        Expected(p),
        move || {
            mark("sample");
            match CASE.load(Ordering::Acquire) {
                1 => enrollment::dns_policy::tests::change_dns(),
                2 => std::fs::write("changed", []).unwrap(),
                _ => {}
            }
            next.take()
        },
    ))
}
#[test]
fn service_to_stage() {
    for case in 0..38 {
        if case == 3 {
            std::fs::remove_file("changed").unwrap();
        }
        if case == 1 {
            std::fs::remove_file("assembled").unwrap();
        }
        CASE.store(case, Ordering::Release);
        LOG.lock().unwrap().clear();
        let mut s = enrollment::dns_policy::tests::approved_service();
        s.poll();
        assert_eq!(
            s.gate.stopped_before_open(),
            Some(Stop::IndependentEvidenceMissing)
        );
        assert!(LOG.lock().unwrap().is_empty());
        s.gate.source = Some(source);
        s.poll();
        let result = s.gate.finish();
        let trace = LOG.lock().unwrap().clone();
        eprintln!("case {case}: {trace:?} {result:?}");
        assert!(s.active.note_scope(None).is_none());
        if case != 0 {
            assert_eq!(trace.last(), Some(&"status"));
            assert!(trace.ends_with(&["revoke", "status"]));
            assert!(!trace.contains(&"catalog") && !trace.contains(&"stage"));
            assert!(trace.iter().filter(|s| **s == "sample").count() <= 1);
            assert!(result.is_err());
            assert!(!std::path::Path::new("assembled").exists());
        } else {
            assert!(std::path::Path::new("assembled").exists());
            // Gate::drop performs a final clear after the explicit close.
            let trace_before_drop = trace.strip_suffix(&["revoke", "status", "status"]).unwrap();
            assert_eq!(
                trace_before_drop,
                [
                    "open", "caps", "provider", "sample", "revoke", "status", "status", "catalog",
                    "stage", "probe", "revoke", "status", "status"
                ]
            );
            assert_eq!(result, Err(crate::Error::Unverified));
        }
        s.poll();
        assert_eq!(s.gate.stopped_before_open(), Some(Stop::NoApproval));
        assert_eq!(*LOG.lock().unwrap(), trace);
    }
}
