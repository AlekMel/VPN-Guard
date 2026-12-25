// SPDX-License-Identifier: GPL-3.0-only
// Appended only to the temporary dns_policy::tests.
pub(in crate::windows) fn install(target: &mut super::super::Session, manual: bool) {
    use crate::approval::{Action, Record};
    let (j, u, a, mut s, mut m, p) = tcp_fixture();
    let mut r = Record::default();
    if manual {
        s.policy = State::new();
        r = r.next(&j, u.id, false, Action::Draft(p.clone())).unwrap();
    } else {
        let draft = tcp_command(&mut s, &mut m, &j, u, r, &p, 7);
        s.tcp_request(&j, r, u, &draft, &mut m, |new| {
            r = Record::decode(&new.encode())?;
            Ok(())
        })
        .unwrap();
        std::fs::write("dns", m.0.unwrap().encode().unwrap()).unwrap();
    }
    let frame = [
        b"VGQ2\x02".as_slice(),
        &r.ticket(&j, s.ticket_nonce.unwrap()),
        &p.encode(),
    ]
    .concat();
    s.apply(&j, r, a.id, true, &frame, |new| {
        std::fs::write("tcp", new.encode()).unwrap();
        Ok(())
    })
    .unwrap();
    // Keep an old note for the session replacement negative case.
    s.gate.note = target.gate.note.take();
    *target = s;
}
pub(in crate::windows) fn input_profile() -> crate::approval::Profile {
    tcp_fixture().5
}
