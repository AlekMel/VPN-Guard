// SPDX-License-Identifier: GPL-3.0-only
//! A short-lived local veto. This cannot attest a WFP endpoint or DNS traffic.
use super::*;
use crate::{approval::Profile, device::Binding};
use enrollment::{dns_policy::Policy as DnsPolicy, plan::Stop};
use guard_vpn::admission::Plan;
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

#[derive(Clone, Copy, PartialEq, Eq)]
struct Sample {
    epoch: u64,
    socket: [u8; 32],
    routes: [u8; 32],
    dns: [u8; 32],
    resolvers: Option<[IpAddr; 2]>,
}
struct Window {
    sample: Sample,
    last: u64,
    until: u64,
    device: Option<(Binding, u64)>,
}

#[test]
fn loss_change_old_epoch_and_expiry_cannot_refresh_a_binding() {
    let s = Sample {
        epoch: 3,
        socket: [1; 32],
        routes: [2; 32],
        dns: [3; 32],
        resolvers: None,
    };
    let b = Binding {
        session: 6,
        network: 5,
        revision: 4,
        digest: [7; 32],
    };
    let fresh = || Window::new(s, 4, 4).unwrap();
    assert!(Window::new(Sample { dns: [0; 32], ..s }, 4, 4).is_none());
    assert!(
        Window::new(
            Sample {
                epoch: u64::MAX,
                ..s
            },
            4,
            4
        )
        .is_none()
    );
    assert!(Window::new(s, u64::MAX - 1, u64::MAX).is_none());
    assert!(Window::new(s, 4, 7).is_none());
    for stale in [
        None,
        Some(Sample { dns: [4; 32], ..s }),
        Some(Sample { epoch: 4, ..s }),
        Some(Sample {
            socket: [9; 32],
            ..s
        }),
        Some(Sample {
            routes: [8; 32],
            ..s
        }),
    ] {
        assert!(!fresh().refresh(stale, 5, 5));
    }
    assert!(!fresh().refresh(Some(s), 3, 5));
    assert!(!fresh().refresh(Some(s), 5, 7));
    let mut w = fresh();
    assert!(w.refresh(Some(s), 5, 5));
    assert!(w.bind(b, 8, 5));
    assert!(!w.bind(Binding { session: 7, ..b }, 8, 5));
    assert!(!w.bind(Binding { network: 6, ..b }, 8, 5));
    assert!(!w.bind(Binding { revision: 5, ..b }, 8, 5));
    assert!(!w.bind(
        Binding {
            digest: [8; 32],
            ..b
        },
        8,
        5
    ));
    assert!(!w.bind(b, 9, 6));
    assert!(w.refresh(Some(s), 6, 7));
    assert!(!w.refresh(Some(s), 7, 8));
    assert!(!w.bind(b, 8, 8));
}

impl Window {
    fn ready(&self, policy: DnsPolicy, epoch: u64, now: u64) -> std::result::Result<u64, Stop> {
        if self.sample.epoch != epoch {
            return Err(Stop::NetworkChanged);
        }
        if self.device.is_some() || !(self.last..self.until).contains(&now) {
            return Err(Stop::StaleTcp);
        }
        let DnsPolicy::TunOnlyUdpTcp53 { ipv4, ipv6, .. } = policy;
        if self.sample.resolvers != Some([IpAddr::V4(ipv4), IpAddr::V6(ipv6)]) {
            return Err(Stop::ResolverMismatch);
        }
        Ok(self.until)
    }

    fn new(sample: Sample, start: u64, end: u64) -> Option<Self> {
        let until = start.checked_add(3)?;
        (sample.epoch != 0
            && sample.epoch != u64::MAX
            && ![sample.socket, sample.routes, sample.dns].contains(&[0; 32])
            && (start..until).contains(&end))
        .then_some(Self {
            sample,
            last: end,
            until,
            device: None,
        })
    }
    fn refresh(&mut self, sample: Option<Sample>, start: u64, end: u64) -> bool {
        if start < self.last
            || end >= self.until
            || sample != Some(self.sample)
            || self.device.is_some_and(|(_, deadline)| end >= deadline)
        {
            return false;
        }
        let Some(next) = Self::new(self.sample, start, end) else {
            return false;
        };
        self.last = next.last;
        self.until = next.until;
        true
    }
    fn bind(&mut self, b: Binding, deadline: u64, now: u64) -> bool {
        if now < self.last
            || now >= deadline
            || deadline > self.until
            || b.session == 0
            || b.network == 0
            || b.revision == 0
            || b.digest == [0; 32]
        {
            return false;
        }
        *self.device.get_or_insert((b, deadline)) == (b, deadline)
    }
}

pub(super) struct Process {
    pid: u32,
    started: u64,
    session: u32,
    object: instance::Binding,
    image: barrier::HeldImage,
}
impl Process {
    pub(super) fn capture(process: kext::Candidate, image: &approval::Image) -> Option<Self> {
        let image = barrier::profile_image(image.key()).ok()?;
        Some(Self {
            pid: process.pid()?,
            started: process.created(),
            session: process.session(),
            object: instance::Binding::capture(process, &image.file)?,
            image,
        })
    }
    pub(super) fn query<T>(
        &self,
        call: impl FnOnce(u32, &kext::Candidate, &std::fs::File) -> Option<T>,
    ) -> Option<T> {
        self.object.query(&self.image.file, |candidate, file| {
            call(self.pid, candidate, file)
        })
    }
    // PID and session are only a veto. The independent provider must still
    // bind ProcessKey to the loaded section and kernel creation event.
    pub(super) fn local_owner(&self, id: guard_policy::flow::Identity<'_>) -> bool {
        self.pid == id.process.pid && self.session == id.principal.session
    }
    pub(super) fn current(
        &self,
        path: &str,
        user: [u8; 32],
        application: Option<&kext::AppFailure>,
    ) -> bool {
        let candidate = if let Some(reason) = application {
            kext::application(path, user, reason)
        } else {
            kext::identify(self.pid, path, user)
        };
        candidate.is_some_and(|p| self.object.matches(&p, &self.image.file))
    }
}

pub(super) struct Observation {
    processes: [Arc<Process>; 3],
    local: SocketAddr,
    window: Window,
}
impl Observation {
    fn sample(
        profile: &Profile,
        processes: &[Arc<Process>; 3],
        local: SocketAddr,
        reason: &kext::AppFailure,
    ) -> Option<Sample> {
        let epoch = watch::epoch()?;
        let owner = &processes[0];
        let (routes, dns, resolvers) = observe::profile_routes(profile, local.ip())?;
        let (address, socket) = tcp::select(
            &tcp::table(profile.peer.is_ipv6())?,
            owner.pid,
            owner.started,
            profile.peer,
        )?;
        for (p, (img, application)) in processes.iter().zip([
            (&profile.carrier, None),
            (&profile.app, Some(reason)),
            (&profile.creator, None),
        ]) {
            if p.session != owner.session || !p.current(&img.path, profile.user, application) {
                return None;
            }
        }
        if local != address || watch::epoch() != Some(epoch) || STOP.load(Ordering::Acquire) {
            return None;
        }
        Some(Sample {
            epoch,
            socket,
            routes,
            dns,
            resolvers,
        })
    }

    pub(super) fn capture(profile: &Profile, reason: &kext::AppFailure) -> Option<Self> {
        let owner = kext::candidate(&profile.carrier.path, profile.user)?;
        let (local, socket) = tcp::select(
            &tcp::table(profile.peer.is_ipv6())?,
            owner.pid()?,
            owner.created(),
            profile.peer,
        )?;
        // Avoid hashing and verifying large images on each poll when no
        // qualifying interface or DNS route is present.
        let epoch = watch::epoch()?;
        let initial = observe::profile_routes(profile, local.ip())?;
        let app = kext::application(&profile.app.path, profile.user, reason)?;
        let carrier = Arc::new(Process::capture(owner, &profile.carrier)?);
        let creator = if profile.creator == profile.carrier {
            Arc::clone(&carrier)
        } else {
            Arc::new(Process::capture(
                kext::candidate(&profile.creator.path, profile.user)?,
                &profile.creator,
            )?)
        };
        let processes = [
            carrier,
            Arc::new(Process::capture(app, &profile.app)?),
            creator,
        ];
        let start = kext::interrupt_seconds();
        let sample = Self::sample(profile, &processes, local, reason)?;
        if sample.epoch != epoch
            || (sample.routes, sample.dns, sample.resolvers) != initial
            || sample.socket != socket
            || Self::sample(profile, &processes, local, reason)? != sample
        {
            return None;
        }
        let window = Window::new(sample, start, kext::interrupt_seconds())?;
        Some(Self {
            processes,
            local,
            window,
        })
    }

    pub(super) fn gate_input(
        &self,
        policy: DnsPolicy,
        epoch: u64,
    ) -> std::result::Result<(SocketAddr, u64), Stop> {
        let until = self
            .window
            .ready(policy, epoch, kext::interrupt_seconds())?;
        self.carrier().ok_or(Stop::StaleTcp)?;
        Ok((self.local, until))
    }
    pub(super) fn application(&self) -> Option<Arc<Process>> {
        self.carrier()?;
        Some(Arc::clone(&self.processes[1]))
    }
    pub(super) fn carrier(&self) -> Option<Arc<Process>> {
        (self.processes[0].pid != self.processes[1].pid && self.window.device.is_none())
            .then(|| Arc::clone(&self.processes[0]))
    }
    pub(super) fn refresh(&mut self, profile: &Profile) -> bool {
        self.refresh_for_gate(profile, &kext::AppFailure::default())
    }
    pub(super) fn refresh_for_gate(
        &mut self,
        profile: &Profile,
        reason: &kext::AppFailure,
    ) -> bool {
        let start = kext::interrupt_seconds();
        let sample = Self::sample(profile, &self.processes, self.local, reason);
        self.window
            .refresh(sample, start, kext::interrupt_seconds())
    }
    pub(super) fn bind(
        &mut self,
        plan: Plan<'_>,
        binding: Binding,
        deadline: u64,
    ) -> Option<[u8; 32]> {
        let c = plan.carrier;
        let now = kext::interrupt_seconds();
        if self.local != SocketAddr::new(c.link.address, c.source_port)
            || !c
                .window
                .matches_device(binding.session, binding.network, binding.revision, now)
            || !c.window.covers_lease(now, deadline)
            || plan.tun[0].creator != plan.tun[1].creator
            || !self.window.bind(binding, deadline, now)
        {
            return None;
        }
        let mut data = b"VG01-local-TCP".to_vec();
        for (process, id) in self
            .processes
            .iter()
            .zip([c.owner, plan.owner, plan.tun[0].creator])
        {
            if !process.local_owner(id) {
                return None;
            }
            data.extend(process.pid.to_le_bytes());
            data.extend(process.started.to_le_bytes());
            data.extend(process.session.to_le_bytes());
        }
        let s = self.window.sample;
        for v in [
            s.epoch,
            binding.session,
            binding.network,
            binding.revision,
            deadline,
        ] {
            data.extend(v.to_le_bytes());
        }
        for digest in [s.socket, s.routes, s.dns, binding.digest] {
            data.extend(digest);
        }
        Some(sha256(&data))
    }
}

#[test]
fn gate_input_requires_exact_resolver_pair_and_fresh_tcp() {
    use enrollment::plan::Stop;
    let v4 = [10, 0, 0, 53].into();
    let v6 = "fd00::53".parse().unwrap();
    let policy = enrollment::dns_policy::Policy::TunOnlyUdpTcp53 {
        number: 17,
        tunnel: 42,
        ipv4: v4,
        ipv6: v6,
    };
    let pair = [IpAddr::V4(v4), IpAddr::V6(v6)];
    let sample = Sample {
        epoch: 3,
        socket: [1; 32],
        routes: [2; 32],
        dns: [3; 32],
        resolvers: Some(pair),
    };
    let w = Window::new(sample, 4, 4).unwrap();
    assert_eq!(w.ready(policy, 3, 4), Ok(7));
    assert_eq!(w.ready(policy, 4, 4), Err(Stop::NetworkChanged));
    for now in [3, 7, 8] {
        assert_eq!(w.ready(policy, 3, now), Err(Stop::StaleTcp));
    }
    for resolvers in [
        None,
        Some([pair[0], pair[0]]),
        Some([pair[0], "fd00::54".parse().unwrap()]),
    ] {
        let w = Window::new(
            Sample {
                resolvers,
                ..sample
            },
            4,
            4,
        )
        .unwrap();
        assert_eq!(w.ready(policy, 3, 4), Err(Stop::ResolverMismatch));
    }
}
