// SPDX-License-Identifier: GPL-3.0-only
//! Loopback statements cannot be used as evidence of TUN isolation.
use super::{Challenge, signed};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Event {
    Delivered,
    Calibrated,
    CrossDelivery,
}

/// The only supported fixture is IPv4 loopback UDP, A records, TTL zero.
/// The main answer is 192.0.2.7 and the alternate answer is 192.0.2.8.
/// Calibrated only attests the opening and closing control exchanges.
impl Event {
    pub fn digest(self, c: &Challenge, client: u16, server: u16) -> [u8; 32] {
        let domain: &[u8] = match self {
            Self::Delivered => b"VG-DNS-1/local/resolver",
            Self::Calibrated => b"VG-DNS-1/local/calibration",
            Self::CrossDelivery => b"VG-DNS-1/local/cross",
        };
        c.statement(&[domain, &client.to_be_bytes(), &server.to_be_bytes()].concat())
    }
}
pub struct Report {
    pub event: Event,
    pub signature: [u8; 64],
}
pub struct Endpoints {
    pub client: u16,
    pub servers: [u16; 2],
    pub pins: [[u8; 64]; 2],
}
impl Endpoints {
    /// Diagnostic only. None includes missing observations and invalid reports.
    pub fn check(&self, c: &Challenge, reports: [Option<Report>; 2]) -> Option<Event> {
        let [first, second] = reports;
        let first = first?;
        let second = second?;
        if self.client == 0
            || self.servers.contains(&0)
            || self.servers.contains(&self.client)
            || self.servers[0] == self.servers[1]
            || self.pins[0] == self.pins[1]
            || first.event != Event::Delivered
            || second.event == Event::Delivered
        {
            return None;
        }
        let outcome = second.event;
        for (i, r) in [first, second].into_iter().enumerate() {
            if !signed(
                self.pins[i],
                r.event.digest(c, self.client, self.servers[i]),
                r.signature,
            ) {
                return None;
            }
        }
        Some(outcome)
    }
}
#[cfg(test)]
mod tests {
    use super::super::signer::Signer;
    use super::*;
    #[test]
    fn pin_role_operation_and_endpoints_are_not_interchangeable() {
        let a = Signer::new();
        let b = Signer::new();
        let mut endpoints = Endpoints {
            client: 1000,
            servers: [1001, 1002],
            pins: [a.2, b.2],
        };
        let c = Challenge {
            nonce: [1; 16],
            context: [2; 32],
        };
        let primary = || {
            Some(Report {
                event: Event::Delivered,
                signature: a.sign(Event::Delivered.digest(&c, 1000, 1001)),
            })
        };
        let alternate = || {
            Some(Report {
                event: Event::Calibrated,
                signature: b.sign(Event::Calibrated.digest(&c, 1000, 1002)),
            })
        };
        assert_eq!(
            endpoints.check(&c, [primary(), alternate()]),
            Some(Event::Calibrated)
        );
        assert!(endpoints.check(&c, [None, alternate()]).is_none());
        assert!(endpoints.check(&c, [primary(), None]).is_none());
        assert!(endpoints.check(&c, [alternate(), primary()]).is_none());
        let stale = Challenge {
            nonce: [3; 16],
            context: c.context,
        };
        assert!(endpoints.check(&stale, [primary(), alternate()]).is_none());
        let mut forged = alternate().unwrap();
        assert!(!crate::dns::preplan::signed(
            b.2,
            c.isolation(),
            forged.signature
        ));
        forged.event = Event::CrossDelivery;
        assert!(endpoints.check(&c, [primary(), Some(forged)]).is_none());
        endpoints.client += 3;
        assert!(endpoints.check(&c, [primary(), alternate()]).is_none());
        endpoints.client = 1000;
        endpoints.pins.swap(0, 1);
        assert!(endpoints.check(&c, [primary(), alternate()]).is_none());
        endpoints.pins = [a.2, a.2];
        assert!(endpoints.check(&c, [primary(), alternate()]).is_none());
    }
}
