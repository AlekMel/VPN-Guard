// SPDX-License-Identifier: GPL-3.0-only
// Only appended to the temporary copy of dns_policy::tests.
pub(in crate::windows) fn approved_service() -> super::super::Session {
    use crate::approval::Record;
    let (j, u, a, mut s, mut m, mut p) = tcp_fixture();
    p.physical = 55;
    let mut r = Record::default();
    let draft = tcp_command(&mut s, &mut m, &j, u, r, &p, 7);
    s.tcp_request(&j, r, u, &draft, &mut m, |new| {
        r = Record::decode(&new.encode())?;
        Ok(())
    })
    .unwrap();
    let frame = [
        b"VGQ2\x02".as_slice(),
        &r.ticket(&j, s.ticket_nonce.unwrap()),
        &p.encode(),
    ]
    .concat();
    std::fs::write("intent", j.encode()).unwrap();
    std::fs::write("dns", m.0.unwrap().encode().unwrap()).unwrap();
    s.apply(&j, r, a.id, true, &frame, |new| {
        std::fs::write("tcp", new.encode()).unwrap();
        Ok(())
    })
    .unwrap();
    s
}
pub(in crate::windows) fn expected_dns() -> [u8; 32] {
    sha256(&policy().encode().unwrap())
}
pub(in crate::windows) fn change_dns() {
    let mut row = Row::decode(&std::fs::read("dns").unwrap()).unwrap();
    let Policy::TunOnlyUdpTcp53 { ref mut ipv4, .. } = row.policy;
    *ipv4 = [10, 0, 0, 54].into();
    row.seq += 1;
    let bytes = row.encode().unwrap();
    assert!(Row::decode(&bytes).is_ok());
    std::fs::write("dns", bytes).unwrap();
}
