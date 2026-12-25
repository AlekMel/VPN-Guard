// SPDX-License-Identifier: GPL-3.0-only
//! Wire format contains labels and counts only. There is no "ready" bit.
use super::{Error, Result};
use guard_dns::PolicyHint;
use guard_vpn::monitor::{Binding, Event, Monitor, Path, Snapshot};

#[derive(Default, Clone, Copy, Debug, Eq, PartialEq)]
pub struct Changes {
    pub lost: u8,
    pub returned: u8,
    pub dns: bool,
}

/// Session-local comparison only. An initial observation is never trusted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum Pair {
    #[default]
    Missing,
    Split,
    Same,
    Replaced,
}

#[derive(Default)]
pub(crate) struct Tracker {
    revision: Option<u64>,
    pin: Option<Binding>,
    samples: Monitor,
    previous: Option<(u8, [u8; 32])>,
    missing: u8,
    changes: Changes,
    serial: u64,
}
fn mask(v4: Path, v6: Path) -> u8 {
    u8::from(v4 == Path::Virtual) | (u8::from(v6 == Path::Virtual) << 1)
}
impl Tracker {
    pub(crate) fn select_revision(&mut self, revision: u64) {
        if self.revision.is_some_and(|old| revision <= old) {
            return;
        }
        if self.revision.replace(revision).is_some() {
            self.pin = None;
            self.gap();
        }
    }
    pub(crate) fn compare(&mut self, revision: u64, links: [Option<Binding>; 2]) -> Pair {
        self.select_revision(revision);
        if self.revision != Some(revision) {
            return Pair::Missing;
        }
        let [Some(a), Some(b)] = links else {
            return Pair::Missing;
        };
        if !a.virtual_candidate() || !b.virtual_candidate() {
            return Pair::Missing;
        }
        if a != b {
            return Pair::Split;
        }
        let first = self.pin.get_or_insert(a);
        if *first == a {
            Pair::Same
        } else {
            Pair::Replaced
        }
    }
    pub(crate) fn gap(&mut self) {
        self.samples.record(None);
        self.previous = None;
        self.missing = 0;
        self.changes = Changes::default();
    }
    pub(crate) fn finish(&mut self, snapshot: Option<Snapshot>, mut n: Network) -> Network {
        self.select_revision(n.revision);
        // A delayed completion is a gap, never evidence for a newer policy.
        let snapshot = snapshot.filter(|_| self.revision == Some(n.revision));
        (n.serial, n.event) = self.samples.record(snapshot);
        if let Some(s) = snapshot {
            let current = mask(n.v4, n.v6);
            if self.serial != n.serial {
                if let Some((old, dns)) = self.previous {
                    self.changes = Changes {
                        lost: old & !current,
                        returned: current & self.missing,
                        dns: dns != s.dns,
                    };
                    self.missing = (self.missing | old) & !current;
                }
                self.previous = Some((current, s.dns));
            }
        } else {
            self.gap();
            n = n.unavailable();
        }
        self.serial = n.serial;
        n.changes = self.changes;
        n
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Wifi {
    Unknown,
    Unset,
    Missing,
    Down,
    NoRoute,
    V4,
    V6,
    Both,
    Partial,
}
impl Wifi {
    pub(crate) fn from_paths(v4: Path, v6: Path) -> Self {
        match (v4, v6) {
            (Path::Unknown, _) | (_, Path::Unknown) => Self::Unknown,
            (Path::Other, Path::Other) => Self::Both,
            (Path::Other, Path::Missing) => Self::V4,
            (Path::Missing, Path::Other) => Self::V6,
            (Path::Missing, Path::Missing) => Self::NoRoute,
            _ => Self::Partial,
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Network {
    pub revision: u64,
    pub serial: u64,
    pub event: Event,
    pub v4: Path,
    pub v6: Path,
    pub wifi: Wifi,
    pub doh: PolicyHint,
    pub cores: u8,
    pub virtual_dns: u8,
    pub dns_routes: u8,
    pub pair: Pair,
    pub vpn_rules: u8,
    pub alternate_dns: bool,
    pub changes: Changes,
}
impl Network {
    fn unavailable(self) -> Self {
        Self {
            event: Event::Unavailable,
            v4: Path::Unknown,
            v6: Path::Unknown,
            wifi: Wifi::Unknown,
            doh: PolicyHint::Unknown,
            virtual_dns: 0,
            dns_routes: 0,
            alternate_dns: false,
            pair: Pair::Missing,
            cores: 8,
            changes: Changes::default(),
            ..self
        }
    }

    pub(crate) fn encode(self) -> Vec<u8> {
        let mut b = b"VGN3".to_vec();
        b.extend(self.revision.to_le_bytes());
        b.extend(self.serial.to_le_bytes());
        b.extend([
            self.event as u8,
            self.v4 as u8,
            self.v6 as u8,
            self.wifi as u8,
            self.doh as u8,
            self.cores,
            self.virtual_dns,
            self.changes.lost | self.changes.returned << 2 | u8::from(self.changes.dns) << 4,
            self.dns_routes,
            self.pair as u8,
            self.vpn_rules,
            u8::from(self.alternate_dns),
        ]);
        b
    }
    pub(crate) fn decode(b: &[u8], revision: u64) -> Result<Self> {
        let bad = Error::Unavailable;
        if b.len() != 32
            || b[31] > 1
            || &b[..4] != b"VGN3"
            || b[4..12] != revision.to_le_bytes()
            || b[27] > 31
            || b[25] > 8
            || b[26] > 3
            || b[28] & !b[26] != 0
            || b[30] > 128
            || (revision == 0 && b[30] != 0)
        {
            return Err(bad);
        }
        let serial = u64::from_le_bytes(b[12..20].try_into().map_err(|_| bad)?);
        if serial == 0 {
            return Err(bad);
        }
        use Event::*;
        let event = *[
            Initial,
            Interfaces,
            Routes,
            Dns,
            Cores,
            Multiple,
            Event::Unavailable,
            Recovered,
        ]
        .get(b[20] as usize)
        .ok_or(bad)?;
        use Path::*;
        let path = |v: u8| {
            [Unknown, Missing, Partial, Split, Virtual, Other]
                .get(v as usize)
                .copied()
                .ok_or(bad)
        };
        let wifi = *[
            Wifi::Unknown,
            Wifi::Unset,
            Wifi::Missing,
            Wifi::Down,
            Wifi::NoRoute,
            Wifi::V4,
            Wifi::V6,
            Wifi::Both,
            Wifi::Partial,
        ]
        .get(b[23] as usize)
        .ok_or(bad)?;
        use PolicyHint as H;
        let doh = *[
            H::Unknown,
            H::Missing,
            H::Off,
            H::Fallback,
            H::Invalid,
            H::SecureTemplate,
        ]
        .get(b[24] as usize)
        .ok_or(bad)?;
        let v4 = path(b[21])?;
        let v6 = path(b[22])?;
        let changes = Changes {
            lost: b[27] & 3,
            returned: (b[27] >> 2) & 3,
            dns: b[27] & 16 != 0,
        };
        let current = mask(v4, v6);
        let pair = *[Pair::Missing, Pair::Split, Pair::Same, Pair::Replaced]
            .get(b[29] as usize)
            .ok_or(bad)?;
        if (pair != Pair::Missing) != (current == 3)
            || (matches!(pair, Pair::Same | Pair::Replaced)
                && (!matches!(b[28], 0 | 3) || !matches!(b[26], 0 | 3)))
            || changes.lost & current != 0
            || changes.returned & !current != 0
            || (matches!(event, Initial | Recovered | Event::Unavailable) && b[27] != 0)
            || (event == Event::Unavailable
                && (v4 != Unknown
                    || v6 != Unknown
                    || wifi != Wifi::Unknown
                    || doh != H::Unknown
                    || b[25] != 8
                    || b[31] != 0))
            || (event != Event::Unavailable
                && (v4 == Unknown || v6 == Unknown || wifi == Wifi::Unknown))
            || (changes.dns && !matches!(event, Dns | Multiple))
            || (event == Dns && !changes.dns)
        {
            return Err(bad);
        }
        if (b[26] & 1 != 0 && v4 != Virtual) || (b[26] & 2 != 0 && v6 != Virtual) {
            return Err(bad);
        }
        Ok(Self {
            revision,
            serial,
            event,
            v4,
            v6,
            wifi,
            doh,
            cores: b[25],
            virtual_dns: b[26],
            dns_routes: b[28],
            pair,
            vpn_rules: b[30],
            alternate_dns: b[31] != 0,
            changes,
        })
    }
    pub fn path(path: Path) -> &'static str {
        match path {
            Path::Unknown => "Ошибка чтения",
            Path::Missing => "Нет маршрута",
            Path::Partial => "Частичный маршрут",
            Path::Split => "Разные интерфейсы",
            Path::Virtual => "Виртуальный интерфейс",
            Path::Other => "Другой интерфейс",
        }
    }
    pub fn doh(self) -> &'static str {
        use PolicyHint::*;
        match self.doh {
            Unknown => "Нет данных",
            Missing => "Режим не задан",
            Off => "DoH выключен",
            Fallback => "Возможен обычный DNS",
            Invalid => "Проверить шаблон и режим",
            SecureTemplate => "secure и шаблон заданы",
        }
    }
    pub fn wifi(self) -> &'static str {
        use Wifi::*;
        match self.wifi {
            Unknown => "Нет данных",
            Unset => "Не выбран",
            Missing => "Адаптер не найден",
            Down => "Отключён",
            NoRoute => "Нет маршрута",
            V4 => "Маршрут IPv4",
            V6 => "Маршрут IPv6",
            Both => "Маршруты IPv4 и IPv6",
            Partial => "Неполная привязка",
        }
    }
    pub fn route_summary(self) -> &'static str {
        if self.event == Event::Unavailable {
            return "Нет данных о маршрутах";
        }
        match mask(self.v4, self.v6) {
            1 => "Виртуальный только IPv4",
            2 => "Виртуальный только IPv6",
            3 => "Виртуальные IPv4 и IPv6",
            _ => "Нет виртуальной пары",
        }
    }
    pub fn change(self) -> String {
        let family = |v| match v {
            1 => "IPv4",
            2 => "IPv6",
            _ => "IPv4/IPv6",
        };
        let mut parts = Vec::new();
        if self.changes.lost != 0 {
            parts.push(format!(
                "Потерян маршрут {} через вирт. адаптер",
                family(self.changes.lost)
            ))
        }
        if self.changes.returned != 0 {
            parts.push(format!(
                "{} снова через вирт. адаптер",
                family(self.changes.returned)
            ))
        }
        if self.changes.dns {
            parts.push("Изменение DNS".to_string())
        }
        if !parts.is_empty() {
            return parts.join(" · ");
        }
        use Event::*;
        match self.event {
            Initial => "Первое наблюдение",
            Interfaces => "Смена интерфейса",
            Routes => "Смена маршрута",
            Dns => "Изменение DNS",
            Cores => "Смена процессов",
            Multiple => "Несколько изменений",
            Unavailable => "Неполные данные",
            Recovered => "Чтение восстановлено",
        }
        .into()
    }
    pub fn processes(self) -> &'static str {
        if self.cores == 8 {
            return "Нет данных";
        }
        match self.cores & 3 {
            1 => "Xray",
            2 => "sing-box",
            3 => "Xray и sing-box",
            _ => "Не обнаружены",
        }
    }
    pub fn vpn_reason(self) -> &'static str {
        if self.event == Event::Unavailable {
            return "Нет данных о маршрутах";
        }
        match self.pair {
            Pair::Missing => "Нет общей пары IPv4 и IPv6",
            Pair::Split => "Разные интерфейсы IPv4 и IPv6",
            Pair::Replaced => "Виртуальный интерфейс заменён",
            Pair::Same if self.virtual_dns != 3 => "На интерфейсе нет DNS",
            Pair::Same if self.dns_routes != 3 => "Маршрут DNS не совпал",
            Pair::Same if self.alternate_dns => "Есть DNS на другом адаптере",
            Pair::Same if self.cores == 8 || self.cores & 3 == 0 => "Ядро не наблюдается",
            Pair::Same => "Нет доказательств VPN и DNS",
        }
    }
    pub fn dns_links(self) -> &'static str {
        if self.dns_routes != self.virtual_dns {
            return "Есть непроверенный путь";
        }
        if self.alternate_dns {
            return "Есть DNS вне пары";
        }
        match self.dns_routes {
            1 => "IPv4",
            2 => "IPv6",
            3 => "IPv4 и IPv6",
            _ => "Нет подтверждения",
        }
    }
    pub fn json(self) -> String {
        format!(
            r#"{{"revision":{},"sample_generation":{},"last_change":"{:?}","ipv4":"{:?}","ipv6":"{:?}","selected_wifi":"{:?}","yandex_machine_policy":"{:?}","core_names":{},"browser_name_seen":{},"virtual_route_dns_mask":{},"virtual_lost_mask":{},"virtual_returned_mask":{},"dns_changed":{},"dns_route_match_mask":{},"virtual_pair":"{:?}","vpn_rules":{},"other_adapter_dns":{},"vpn_permit":false,"doh_verified":false,"tun_verified":false}}"#,
            self.revision,
            self.serial,
            self.event,
            self.v4,
            self.v6,
            self.wifi,
            self.doh,
            if self.cores == 8 {
                "null".into()
            } else {
                (self.cores & 3).to_string()
            },
            if self.cores == 8 {
                "null".into()
            } else {
                (self.cores & 4 != 0).to_string()
            },
            self.virtual_dns,
            self.changes.lost,
            self.changes.returned,
            self.changes.dns,
            self.dns_routes,
            self.pair,
            self.vpn_rules,
            self.alternate_dns
        )
    }
}
#[test]
fn rejects_stale_partial_or_inconsistent_reply() {
    let n = Network {
        revision: 7,
        serial: 8,
        event: Event::Initial,
        v4: Path::Virtual,
        v6: Path::Missing,
        wifi: Wifi::Unset,
        doh: PolicyHint::Fallback,
        cores: 3,
        virtual_dns: 1,
        dns_routes: 0,
        pair: Pair::Missing,
        vpn_rules: 0,
        alternate_dns: false,
        changes: Changes::default(),
    };
    let mut tracker = Tracker::default();
    tracker.select_revision(8);
    let stale = tracker.finish(
        Some(Snapshot {
            interfaces: [1; 32],
            routes: [2; 32],
            dns: [3; 32],
            cores: [4; 32],
        }),
        n,
    );
    assert_eq!(stale.event, Event::Unavailable);
    assert_eq!(
        (stale.pair, stale.virtual_dns, stale.dns_routes),
        (Pair::Missing, 0, 0)
    );
    assert_eq!(Network::decode(&stale.encode(), n.revision), Ok(stale));
    let active = Network { vpn_rules: 1, ..n };
    let moved = Network {
        serial: 9,
        event: Event::Cores,
        ..active
    };
    let report = Review {
        network: moved,
        wfp_block: Some(true),
        process_seen: true,
        image_matches: true,
        driver: Driver::Named,
    };
    assert_eq!(report.checked(moved, false), Ok(report));
    assert_eq!(report.checked(active, true), Err(Error::Conflict));
    assert_eq!(
        report.checked(
            Network {
                revision: 6,
                ..active
            },
            false
        ),
        Err(Error::Conflict)
    );
    let partial = report.checked(active, false).unwrap();
    assert!(partial.image_matches && !partial.process_seen);
    assert_eq!((partial.wfp_block, partial.driver), (None, Driver::Unknown));
    assert_eq!(partial.network.event, Event::Unavailable);
    assert_eq!(Review::decode(&partial.encode(), 7), Ok(partial));
    assert!(partial.json().contains("NETWORK_UNAVAILABLE"));
    let mut b = n.encode();
    assert_eq!(Network::decode(&b, 7), Ok(n));
    let review = Review {
        network: Network { vpn_rules: 1, ..n },
        image_matches: true,
        wfp_block: Some(true),
        driver: Driver::Named,
        process_seen: true,
    };
    let bytes = review.encode();
    assert_eq!(Review::decode(&bytes, 7), Ok(review));
    let mut reset = bytes.clone();
    reset[38] = 4;
    assert_eq!(Review::decode(&reset, 7).unwrap().driver, Driver::Reset);
    for state in [0, 1] {
        reset[37] = state;
        assert!(Review::decode(&reset, 7).is_err());
    }
    assert!(Review::decode(&bytes, 8).is_err());
    for i in 0..bytes.len() {
        assert!(Review::decode(&bytes[..i], 7).is_err());
    }
    for (offset, value) in [
        (0, 0),
        (34, 0),
        (36, 2),
        (37, 3),
        (38, 5),
        (39, 2),
        (36, 0),
        (3, b'1'),
    ] {
        let mut malformed = bytes.clone();
        malformed[offset] = value;
        assert!(Review::decode(&malformed, 7).is_err());
    }
    assert!(Network::decode(&b, 8).is_err());
    for i in 0..b.len() {
        assert!(Network::decode(&b[..i], 7).is_err());
    }
    for (offset, invalid) in [(0, b'X'), (28, 2), (29, 2), (29, 4), (30, 129), (31, 2)] {
        let mut malformed = b.clone();
        malformed[offset] = invalid;
        assert!(Network::decode(&malformed, 7).is_err());
    }
    b[26] = 3;
    assert!(Network::decode(&b, 7).is_err());
    assert!(!n.json().contains("verified\":true"));
}
#[test]
fn pin_survives_gaps_but_never_crosses_policy_revisions() {
    let mut m = Tracker::default();
    let first = Binding {
        guid: [1; 16],
        luid: 1,
        index: 2,
        compartment: 1,
        kind: 53,
    };
    let second = Binding { luid: 2, ..first };
    assert_eq!(
        m.compare(1, [Some(Binding { kind: 71, ..first }); 2]),
        Pair::Missing
    );
    assert_eq!(m.compare(1, [Some(first); 2]), Pair::Same);
    m.gap();
    assert_eq!(m.compare(1, [Some(second); 2]), Pair::Replaced);
    assert_eq!(m.compare(1, [Some(first), Some(second)]), Pair::Split);
    assert_eq!(m.compare(1, [Some(first); 2]), Pair::Same);
    assert_eq!(m.compare(2, [Some(second); 2]), Pair::Same);
    // A delayed sample cannot reset the pin of the newer policy.
    assert_eq!(m.compare(1, [Some(first); 2]), Pair::Missing);
    assert_eq!(m.compare(2, [Some(first); 2]), Pair::Replaced);
}
#[test]
fn wifi_needs_a_complete_route_pair_for_each_reported_family() {
    assert_eq!(Wifi::from_paths(Path::Other, Path::Missing), Wifi::V4);
    assert_eq!(Wifi::from_paths(Path::Other, Path::Other), Wifi::Both);
    assert_eq!(Wifi::from_paths(Path::Partial, Path::Other), Wifi::Partial);
    assert_eq!(Wifi::from_paths(Path::Virtual, Path::Other), Wifi::Partial);
    assert_eq!(Wifi::from_paths(Path::Unknown, Path::Other), Wifi::Unknown);
}
#[test]
fn route_loss_dns_change_return_and_observation_gap_survive_ipc() {
    let mut m = Tracker::default();
    let mut sample = Network {
        revision: 5,
        serial: 0,
        event: Event::Initial,
        v4: Path::Virtual,
        v6: Path::Virtual,
        wifi: Wifi::Both,
        doh: PolicyHint::SecureTemplate,
        cores: 1,
        virtual_dns: 3,
        dns_routes: 0,
        pair: Pair::Split,
        vpn_rules: 1,
        alternate_dns: false,
        changes: Changes::default(),
    };
    let mut snap = Snapshot {
        interfaces: [1; 32],
        routes: [2; 32],
        dns: [3; 32],
        cores: [4; 32],
    };
    let mut read = |s, n| {
        let reply = m.finish(s, n).encode();
        let value = Network::decode(&reply, 5).unwrap();
        assert!(!value.json().contains("verified\":true"));
        value
    };
    assert_eq!(read(Some(snap), sample).changes, Changes::default());
    sample.pair = Pair::Missing;
    sample.v4 = Path::Other;
    sample.virtual_dns = 2;
    snap.routes = [5; 32];
    snap.dns = [6; 32];
    let loss = read(Some(snap), sample);
    assert_eq!(loss.changes.lost, 1);
    assert!(loss.changes.dns);
    assert!(loss.change().contains("IPv4"));
    assert_eq!(read(Some(snap), sample), loss);
    sample.doh = PolicyHint::Fallback;
    snap.dns = [7; 32];
    let dns = read(Some(snap), sample);
    assert_eq!(dns.event, Event::Dns);
    assert!(dns.doh().contains("обычный DNS"));
    sample.pair = Pair::Split;
    sample.v4 = Path::Virtual;
    snap.routes = [8; 32];
    let back = read(Some(snap), sample);
    assert_eq!(back.changes.returned, 1);
    assert!(back.change().contains("снова"));
    assert_eq!(back.virtual_dns, 2);
    sample.pair = Pair::Missing;
    sample.v6 = Path::Missing;
    sample.virtual_dns = 0;
    snap.routes = [9; 32];
    assert_eq!(read(Some(snap), sample).changes.lost, 2);
    let unknown = read(None, sample);
    assert_eq!(
        (unknown.v4, unknown.v6, unknown.doh),
        (Path::Unknown, Path::Unknown, PolicyHint::Unknown)
    );
    sample.pair = Pair::Split;
    sample.v6 = Path::Virtual;
    let resumed = read(Some(snap), sample);
    assert_eq!(resumed.event, Event::Recovered);
    assert_eq!(resumed.changes, Changes::default());
    for flags in [1, 4, 0x20, 0xff] {
        let mut b = resumed.encode();
        b[27] = flags;
        assert!(Network::decode(&b, 5).is_err());
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Driver {
    Unknown,
    Absent,
    Named,
    Conflict,
    Reset,
}
/// A diagnostic snapshot only. This frame cannot carry a permit, a trusted
/// process identity, or a request to weaken a persistent block.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Review {
    pub network: Network,
    pub image_matches: bool,
    pub wfp_block: Option<bool>,
    pub driver: Driver,
    pub process_seen: bool,
}
impl Review {
    // Two snapshots can straddle a real socket change. Only the anchored
    // file comparison is independent of the network in a read-only review.
    pub(crate) fn checked(self, before: Network, reset: bool) -> Result<Self> {
        if self.network == before {
            return Ok(self);
        }
        if reset
            || self.network.revision != before.revision
            || self.network.vpn_rules != before.vpn_rules
        {
            return Err(Error::Conflict);
        }
        Ok(Self {
            network: self.network.unavailable(),
            process_seen: false,
            driver: Driver::Unknown,
            wfp_block: None,
            image_matches: self.image_matches,
        })
    }

    pub(crate) fn encode(self) -> Vec<u8> {
        let mut b = b"VGQ2".to_vec();
        b.extend(self.network.encode());
        b.push(u8::from(self.image_matches));
        b.push(match self.wfp_block {
            None => 0,
            Some(false) => 1,
            Some(true) => 2,
        });
        b.push(self.driver as u8);
        b.push(u8::from(self.process_seen));
        b
    }
    pub(crate) fn decode(b: &[u8], revision: u64) -> Result<Self> {
        if b.len() != 40
            || b[39] > 1
            || b[39] > b[36]
            || (b[38] == 4 && (b[36] != 1 || b[37] != 2))
            || &b[..4] != b"VGQ2"
            || b[36] > 1
            || b[37] > 2
        {
            return Err(Error::Unavailable);
        }
        let network = Network::decode(&b[4..36], revision)?;
        if network.vpn_rules != 1 {
            return Err(Error::Unavailable);
        }
        Ok(Self {
            network,
            driver: match b[38] {
                0 => Driver::Unknown,
                1 => Driver::Absent,
                2 => Driver::Named,
                3 => Driver::Conflict,
                4 => Driver::Reset,
                _ => return Err(Error::Unavailable),
            },
            process_seen: b[39] == 1,
            image_matches: b[36] == 1,
            wfp_block: match b[37] {
                1 => Some(false),
                2 => Some(true),
                _ => None,
            },
        })
    }
    pub fn json(self) -> String {
        let mut missing = vec![
            "DRIVER_PROOF_MISSING",
            "PROCESS_PROOF_MISSING",
            "TRANSPORT_UNVERIFIED",
            "DNS_UNVERIFIED",
        ];
        if self.network.event == Event::Unavailable {
            missing.push("NETWORK_UNAVAILABLE")
        }
        if !self.image_matches {
            missing.push("IMAGE_UNVERIFIED")
        }
        if self.wfp_block != Some(true) {
            missing.push("BLOCK_NOT_CONFIRMED")
        }
        if self.network.pair != Pair::Same {
            missing.push("NO_STABLE_DUAL_TUN")
        }
        if self.network.dns_routes != 3 || self.network.alternate_dns {
            missing.push("DNS_ROUTE_UNVERIFIED")
        }
        let block = self
            .wfp_block
            .map_or("null", |v| if v { "true" } else { "false" });
        format!(
            r#"{{"vpn_permit":false,"device":"{:?}","process_candidate":{},"image_matches":{},"wfp_block":{},"network":{},"missing":{:?}}}"#,
            self.driver,
            self.process_seen,
            self.image_matches,
            block,
            self.network.json(),
            missing
        )
    }
    pub fn describe(self) -> String {
        let file = if self.image_matches {
            "ID, SHA-256 и путь совпали"
        } else {
            "файл не подтверждён"
        };
        let lock = match self.wfp_block {
            Some(true) => "4 запрета WFP подтверждены",
            Some(false) => "запреты WFP отсутствуют",
            None => "нет подтверждения WFP",
        };
        let device = match self.driver {
            Driver::Absent => "устройство отсутствует",
            Driver::Unknown => "нет данных",
            Driver::Named => "имя найдено, доверие не подтверждено",
            Driver::Conflict => "конфликт имени",
            Driver::Reset => "отзыв подтверждён, допуска нет",
        };
        let process = if self.process_seen {
            "найден по пути и SID, нет доказательства драйвера"
        } else {
            "не подтверждён"
        };
        format!(
            "Допуск через TUN закрыт.\nДрайвер • {device}\nПроцесс • {process}\n\nEXE • {file}\nWFP • {lock}\nIPv4 • {}\nIPv6 • {}\nDNS • {}\n{}\n\n{}",
            Network::path(self.network.v4),
            Network::path(self.network.v6),
            self.network.dns_links(),
            self.network.vpn_reason(),
            REQUIREMENTS
        )
    }
}
pub const REQUIREMENTS: &str = "Нужны подписанный драйвер с проверенной сессией, живой процесс с подтверждённым владельцем, единый TUN для IPv4 и IPv6, проверенный транспорт и контрольные ответы DNS без резервного выхода.\n\nЭта сборка не выдаёт сетевое разрешение. При возврате маршрута установленные запреты остаются.";
