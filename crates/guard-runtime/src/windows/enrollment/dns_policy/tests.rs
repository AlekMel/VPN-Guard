// SPDX-License-Identifier: GPL-3.0-only
use super::*;
fn request(op: u8, r: Option<&Review>, p: Option<Policy>) -> Vec<u8> {
    frame(op, r, p).unwrap()
}

#[test]
fn canonical_policy_vector() {
    let encoded = policy().encode().unwrap();
    assert_eq!(encoded.len(), 48);
    assert_eq!(
        sha256(&encoded).map(|v| format!("{v:02x}")).concat(),
        "b51382e1ee111568994c4c12b08571d834ea0fcf7824dbd7df8454fff87cd4d6"
    );
    for range in [4..12, 12..28, 28..32, 32..48] {
        let mut b = encoded.clone();
        b[range].fill(0);
        assert!(Policy::decode(&b).is_err());
    }
    let mut b = encoded.clone();
    b.push(0);
    assert!(Policy::decode(&b).is_err());
    b.pop();
    b[3] = b'2';
    assert!(Policy::decode(&b).is_err());
}

fn policy() -> Policy {
    Policy::TunOnlyUdpTcp53 {
        number: 17,
        tunnel: 42,
        ipv4: [10, 0, 0, 53].into(),
        ipv6: "fd00::53".parse().unwrap(),
    }
}

fn setup() -> (Journal, Caller, Caller, State, Memory) {
    let (j, _) = crate::approval::tests::fixture();
    let user = Caller {
        id: j.owner,
        admin: false,
    };
    let admin = Caller {
        id: [4; 32],
        admin: true,
    };
    (j, user, admin, State::new(), Memory(None))
}

struct Memory(Option<Row>);
impl Storage for Memory {
    fn load(&self) -> Result<Option<Row>> {
        Ok(self.0)
    }
    fn save(&mut self, old: Option<Row>, new: Row) -> Result<()> {
        assert!(self.0 == old);
        self.0 = Some(Row::decode(&new.encode()?)?);
        Ok(())
    }
}

fn query(s: &mut State, m: &mut Memory, j: &Journal, c: Caller) -> Review {
    Review::decode(&s.handle(j, c, &request(0, None, None), m, || {}).unwrap()).unwrap()
}
fn change(s: &mut State, m: &mut Memory, j: &Journal, c: Caller, op: u8) {
    let r = query(s, m, j, c);
    let b = request(op, Some(&r), (op != 3).then_some(policy()));
    s.handle(j, c, &b, m, || {}).unwrap();
    assert!(matches!(s.handle(j, c, &b, m, || {}), Err(Error::Conflict)));
}

#[test]
fn explicit_review_selection_and_revocation() {
    let (j, u, a, mut s, mut m) = setup();
    change(&mut s, &mut m, &j, u, 1);
    let draft = query(&mut s, &mut m, &j, u);
    assert!(!draft.confirmed);
    assert!(
        s.handle(
            &j,
            u,
            &request(2, Some(&draft), Some(policy())),
            &mut m,
            || {}
        )
        .is_err()
    );
    assert!(
        s.handle(
            &j,
            u,
            &request(4, Some(&draft), Some(policy())),
            &mut m,
            || {}
        )
        .is_err()
    );
    change(&mut s, &mut m, &j, a, 2);
    let selected = query(&mut s, &mut m, &j, u);
    let read = request(4, Some(&selected), Some(policy()));
    let response = s.handle(&j, u, &read, &mut m, || panic!()).unwrap();
    assert_eq!(
        pair(&response, policy()).unwrap(),
        (17, sha256(&policy().encode().unwrap()))
    );
    change(&mut s, &mut m, &j, u, 3);
    assert!(s.handle(&j, u, &read, &mut m, || {}).is_err());
    assert!(!query(&mut s, &mut m, &j, u).confirmed);
}

#[test]
fn stale_context_and_lost_rights() {
    let (mut j, u, a, mut s, mut m) = setup();
    change(&mut s, &mut m, &j, u, 1);
    change(&mut s, &mut m, &j, a, 2);
    let read = request(4, Some(&query(&mut s, &mut m, &j, a)), Some(policy()));
    assert!(
        s.handle(&j, Caller { admin: false, ..a }, &read, &mut m, || {})
            .is_err()
    );
    assert!(s.handle(&j, u, &read, &mut m, || {}).is_err());
    let mut restarted = State::new();
    assert!(!query(&mut restarted, &mut m, &j, u).confirmed);
    assert!(restarted.handle(&j, a, &read, &mut m, || {}).is_err());
    j.revision += 1;
    assert!(s.handle(&j, a, &read, &mut m, || {}).is_err());
    j.revision -= 1;
    assert!(!query(&mut s, &mut m, &j, u).confirmed);
}

#[test]
fn changed_policy_or_adapter_digest_cannot_stand_in() {
    let (j, u, a, mut s, mut m) = setup();
    change(&mut s, &mut m, &j, u, 1);
    let mut bytes = policy().encode().unwrap();
    let mut other = bytes.clone();
    *other.last_mut().unwrap() ^= 1;
    let changed = Policy::decode(&other).unwrap();
    let admin = query(&mut s, &mut m, &j, a);
    assert!(
        s.handle(
            &j,
            a,
            &request(2, Some(&admin), Some(changed)),
            &mut m,
            || {}
        )
        .is_err()
    );
    change(&mut s, &mut m, &j, a, 2);
    let selected = query(&mut s, &mut m, &j, u);
    let mut fake = request(4, Some(&selected), None);
    fake.extend(sha256(b"fixture adapter DNS"));
    assert!(s.handle(&j, u, &fake, &mut m, || {}).is_err());
    let read = request(4, Some(&selected), Some(policy()));
    m.0.as_mut().unwrap().policy = changed;
    assert!(s.handle(&j, u, &read, &mut m, || {}).is_err());
    assert!(!query(&mut s, &mut m, &j, u).confirmed);
    for n in 0..bytes.len() {
        assert!(Policy::decode(&bytes[..n]).is_err());
    }
    bytes[28..].fill(0);
    assert!(Policy::decode(&bytes).is_err());
}

#[test]
fn empty_or_different_journal_and_changed_owner_revoke() {
    for case in 0..3 {
        let (mut j, u, a, mut s, mut m) = setup();
        change(&mut s, &mut m, &j, u, 1);
        change(&mut s, &mut m, &j, a, 2);
        let read = request(4, Some(&query(&mut s, &mut m, &j, u)), Some(policy()));
        let original = j.clone();
        match case {
            0 => j.owner = a.id,
            1 => j.current.rules.clear(),
            _ => j.current.rules[0].file += 1,
        }
        assert!(s.handle(&j, u, &read, &mut m, || {}).is_err());
        assert!(!query(&mut s, &mut m, &original, u).confirmed);
    }
}

#[test]
fn lost_commit_or_changed_read_never_restores_live_state() {
    struct Uncertain(Option<Row>, std::cell::Cell<u8>);
    impl Storage for Uncertain {
        fn load(&self) -> Result<Option<Row>> {
            let n = self.1.get();
            self.1.set(n + 1);
            Ok(if n == 0 { self.0 } else { None })
        }
        fn save(&mut self, _: Option<Row>, _: Row) -> Result<()> {
            Err(Error::Storage)
        }
    }
    for op in [3, 4] {
        let (j, u, a, mut s, mut m) = setup();
        change(&mut s, &mut m, &j, u, 1);
        change(&mut s, &mut m, &j, a, 2);
        let r = query(&mut s, &mut m, &j, u);
        let mut unstable = Uncertain(m.0, 0.into());
        let b = request(op, Some(&r), (op == 4).then_some(policy()));
        assert!(s.handle(&j, u, &b, &mut unstable, || {}).is_err());
        assert!(!query(&mut s, &mut m, &j, u).confirmed);
    }
}

#[test]
fn adapter_hash_is_not_a_pair_even_in_a_well_formed_reply() {
    let mut reply = b"DND1".to_vec();
    reply.extend(17u64.to_le_bytes());
    reply.extend(sha256(b"fixture adapter DNS"));
    assert_eq!(pair(&reply, policy()), Err(Error::Conflict));
    let (j, u, a, mut s, mut m) = setup();
    change(&mut s, &mut m, &j, u, 1);
    change(&mut s, &mut m, &j, a, 2);
    let r = query(&mut s, &mut m, &j, u);
    let b = request(4, Some(&r), Some(policy()));
    let mut changed = b.clone();
    changed.push(0);
    assert!(s.handle(&j, u, &changed, &mut m, || {}).is_err());
    let last = *b.last().unwrap();
    changed.pop();
    *changed.last_mut().unwrap() = last ^ 1;
    assert!(s.handle(&j, u, &changed, &mut m, || {}).is_err());
    let first = s.handle(&j, u, &b, &mut m, || panic!()).unwrap();
    assert_eq!(first, s.handle(&j, u, &b, &mut m, || panic!()).unwrap());
}

fn tcp_fixture() -> (
    Journal,
    Caller,
    Caller,
    super::super::Session,
    Memory,
    super::super::Profile,
) {
    let (j, u, a, state, mut m) = setup();
    let mut s = super::super::Session::new();
    s.policy = state;
    change(&mut s.policy, &mut m, &j, u, 1);
    change(&mut s.policy, &mut m, &j, a, 2);
    let mut p = crate::approval::tests::fixture().1;
    p.dns_profile = 17;
    p.dns = sha256(&policy().encode().unwrap());
    p.tun = 42;
    (j, u, a, s, m, p)
}

fn tcp_command(
    s: &mut super::super::Session,
    m: &mut Memory,
    j: &Journal,
    u: Caller,
    r: crate::approval::Record,
    p: &crate::approval::Profile,
    op: u8,
) -> Vec<u8> {
    let review = query(&mut s.policy, m, j, u);
    let mut data = request(op, Some(&review), None);
    data.extend(r.ticket(j, s.ticket_nonce.unwrap()));
    data.extend(p.encode());
    data
}

#[test]
fn bound_draft_survives_loss_and_restart_without_manual_fallback() {
    use crate::approval::{Action, Record};
    let (j, u, a, mut s, mut m, p) = tcp_fixture();
    let old = Record::default();
    let mut saved = old;
    let data = tcp_command(&mut s, &mut m, &j, u, old, &p, 7);
    let lost = s.tcp_request(&j, old, u, &data, &mut m, |next| {
        saved = Record::decode(&next.encode())?;
        Err(Error::Storage)
    });
    assert!(matches!(lost, Err(Error::Storage)));
    assert!(saved.dns_binding.is_some());
    assert!(
        s.tcp_request(&j, saved, u, &data, &mut m, |_| panic!())
            .is_err()
    );
    let check = tcp_command(&mut s, &mut m, &j, u, saved, &p, 6);
    assert!(
        s.tcp_request(&j, saved, u, &check, &mut m, |_| panic!())
            .is_ok()
    );
    assert!(s.policy.accepts(&j, saved, &p));
    assert!(
        saved
            .next(&j, u.id, false, Action::Draft(p.clone()))
            .is_err()
    );
    let mut restarted = super::super::Session::new();
    assert!(!restarted.policy.accepts(&j, saved, &p));
    assert!(
        restarted
            .tcp_request(&j, saved, u, &check, &mut m, |_| panic!())
            .is_err()
    );
    // Even recreating an identical approved row with a reset sequence cannot
    // restore an earlier TCP binding across service sessions.
    let before = m.0;
    m.0 = None;
    change(&mut restarted.policy, &mut m, &j, u, 1);
    change(&mut restarted.policy, &mut m, &j, a, 2);
    assert!(m.0 == before);
    assert!(!restarted.policy.accepts(&j, saved, &p));
    let mut revoke = b"VGQ2\x03".to_vec();
    revoke.extend(saved.ticket(&j, restarted.ticket_nonce.unwrap()));
    restarted
        .apply(&j, saved, u.id, false, &revoke, |next| {
            saved = next;
            Ok(())
        })
        .unwrap();
    assert_eq!(saved.phase, Phase::Revoked);
    assert!(saved.next(&j, u.id, false, Action::Draft(p)).is_err());
    let mut corrupt = saved.encode();
    corrupt.truncate(141);
    assert!(Record::decode(&corrupt).is_err());
}

#[test]
fn stale_or_mismatched_selection_cannot_create_bound_draft() {
    use crate::approval::Record;
    for case in 0..7 {
        let (mut j, u, a, mut s, mut m, mut p) = tcp_fixture();
        let old = Record::default();
        match case {
            0 => p.dns_profile += 1,
            1 => p.dns[0] ^= 1,
            2 => p.tun += 1,
            _ => (),
        }
        let data = tcp_command(&mut s, &mut m, &j, u, old, &p, 7);
        match case {
            3 => j.revision += 1,
            4 => j.owner = a.id,
            5 => change(&mut s.policy, &mut m, &j, u, 3),
            6 => m.0 = None,
            _ => (),
        }
        assert!(
            s.tcp_request(&j, old, u, &data, &mut m, |_| panic!())
                .is_err()
        );
    }
}

#[test]
fn revoke_between_tcp_review_and_approval_then_rebind() {
    use crate::approval::Record;
    let (j, u, a, mut s, mut m, p) = tcp_fixture();
    let mut r = Record::default();
    let draft = tcp_command(&mut s, &mut m, &j, u, r, &p, 7);
    s.tcp_request(&j, r, u, &draft, &mut m, |new| {
        r = new;
        Ok(())
    })
    .unwrap();
    let mut approval = b"VGQ2\x02".to_vec();
    approval.extend(r.ticket(&j, s.ticket_nonce.unwrap()));
    approval.extend(p.encode());
    change(&mut s.policy, &mut m, &j, u, 3);
    assert!(matches!(
        s.apply(&j, r, a.id, true, &approval, |_| panic!()),
        Err(Error::Unverified)
    ));
    change(&mut s.policy, &mut m, &j, u, 1);
    change(&mut s.policy, &mut m, &j, a, 2);
    assert!(matches!(
        s.apply(&j, r, a.id, true, &approval, |_| panic!()),
        Err(Error::Unverified)
    ));
    let status = s
        .apply(&j, r, u.id, false, b"VGQ2\0", |_| panic!())
        .unwrap();
    assert!(!super::super::decode_reply(&status).unwrap().confirmed);
    assert!(query(&mut s.policy, &mut m, &j, u).confirmed);
    let next = tcp_command(&mut s, &mut m, &j, u, r, &p, 7);
    let first = r;
    s.tcp_request(&j, r, u, &next, &mut m, |new| {
        r = new;
        Ok(())
    })
    .unwrap();
    assert_ne!(first.dns_binding, r.dns_binding);
    assert_eq!(first.profile, r.profile);
    assert!(s.policy.accepts(&j, r, &p));
    assert!(matches!(
        s.apply(&j, r, a.id, true, &approval, |_| panic!()),
        Err(Error::Conflict)
    ));
}

#[test]
fn existing_vga2_and_retired_opcode_cannot_publish_or_rotate_tickets() {
    use crate::approval::{Action, Record};
    let (j, u, a, mut s, mut m, p) = tcp_fixture();
    let empty = Record::default();
    let draft = empty
        .next(&j, u.id, false, Action::Draft(p.clone()))
        .unwrap();
    let approved = draft
        .next(&j, a.id, true, Action::Approve(p.clone()))
        .unwrap();
    let revoked = approved.next(&j, u.id, false, Action::Revoke).unwrap();
    for r in [empty, draft, approved, revoked] {
        let before = (s.ticket_nonce, s.policy.salt, m.0);
        let old = tcp_command(&mut s, &mut m, &j, u, r, &p, 5);
        assert!(s.tcp_request(&j, r, u, &old, &mut m, |_| panic!()).is_err());
        let data = tcp_command(&mut s, &mut m, &j, u, r, &p, 7);
        // A pre-transition server routes unknown DNS subcommands to State::handle.
        assert!(s.policy.handle(&j, u, &data, &mut m, || panic!()).is_err());
        if r != empty {
            assert!(matches!(
                s.tcp_request(&j, r, u, &data, &mut m, |_| panic!()),
                Err(Error::Unsupported)
            ));
            assert_eq!(r.transition_to(true), Err(Error::Unsupported));
            assert!(r.transition_to(false).is_ok());
        }
        assert!(before == (s.ticket_nonce, s.policy.salt, m.0));
    }
}

mod transfer;

#[test]
fn legacy_never_migrates_or_falls_back() {
    use crate::approval::{Action, Record};
    let (j, u, _, mut s, mut m, p) = tcp_fixture();
    let r = Record::default()
        .next(&j, u.id, false, Action::Draft(p.clone()))
        .unwrap();
    let legacy = Record::decode(&r.encode()).unwrap();
    assert_eq!(&legacy.encode()[..4], b"VGA2");
    let request = tcp_command(&mut s, &mut m, &j, u, legacy, &p, 7);
    assert_eq!(
        s.tcp_request(&j, legacy, u, &request, &mut m, |_| panic!("legacy write")),
        Err(Error::Unsupported)
    );
    assert_eq!(legacy.encode(), r.encode());
    let mut req = PREFIX.to_vec();
    req.push(8);
    assert!(s.policy.handle(&j, u, &req, &mut m, || panic!()).is_err());
    req.extend(r.ticket(&j, s.ticket_nonce.unwrap()));
    assert_eq!(
        s.tcp_request(&j, r, u, &req, &mut m, |_| panic!()).unwrap(),
        b"DTM1\x01"
    );
    assert!(
        s.tcp_request(&j, Record::default(), u, &req, &mut m, |_| panic!())
            .is_err()
    );
    assert_eq!(tcp::decode_mode(b"DTB1"), Err(Error::Unsupported));
}
#[test]
fn clean_mode_bind_review_approve_revoke_and_read() {
    use crate::approval::{Action, Record};
    let (j, u, a, mut s, mut m, p) = tcp_fixture();
    let mut r = Record::default();
    let mode = |s: &mut super::super::Session, m: &mut Memory, r: Record| {
        let mut b = PREFIX.to_vec();
        b.push(8);
        b.extend(r.ticket(&j, s.ticket_nonce.unwrap()));
        assert!(s.policy.handle(&j, u, &b, m, || panic!()).is_err());
        tcp::decode_mode(&s.tcp_request(&j, r, u, &b, m, |_| panic!()).unwrap()).unwrap()
    };
    assert_eq!(mode(&mut s, &mut m, r), tcp::TcpMode::Empty);
    let b = tcp_command(&mut s, &mut m, &j, u, r, &p, 7);
    s.tcp_request(&j, r, u, &b, &mut m, |new| {
        r = Record::decode(&new.encode())?;
        Ok(())
    })
    .unwrap();
    assert_eq!(mode(&mut s, &mut m, r), tcp::TcpMode::Bound);
    assert_eq!(r.phase, Phase::Draft);
    assert!(r.next(&j, u.id, false, Action::Approve(p.clone())).is_err());
    let check = tcp_command(&mut s, &mut m, &j, a, r, &p, 6);
    s.tcp_request(&j, r, a, &check, &mut m, |_| panic!())
        .unwrap();
    r = Record::decode(
        &r.next(&j, a.id, true, Action::Approve(p.clone()))
            .unwrap()
            .encode(),
    )
    .unwrap();
    assert!(s.policy.accepts(&j, r, &p));
    assert_eq!(r.phase, Phase::Approved);
    r = Record::decode(&r.next(&j, u.id, false, Action::Revoke).unwrap().encode()).unwrap();
    assert_eq!(mode(&mut s, &mut m, r), tcp::TcpMode::Bound);
    assert_eq!(r.phase, Phase::Revoked);
    let check = tcp_command(&mut s, &mut m, &j, a, r, &p, 6);
    assert!(
        s.tcp_request(&j, r, a, &check, &mut m, |_| panic!())
            .is_err()
    );
}

// Test-only subprocess. The pipe carries fixture actions, never service addresses.
// Build and parse each actual frame locally with the production DNS codec.
#[test]
#[ignore = "paired with guard-ui private desktop DNS cycle"]
fn window_dns_peer() {
    use std::io::{BufRead, Write};
    if std::env::var("VG_DNS_PEER").as_deref() != Ok("fixture") {
        eprintln!("SKIP: peer only, run guard-ui profile_dns_cycle");
        return;
    }
    let (mut journal, user, admin, mut state, mut store) = setup();
    let mut last = None;
    let mut writes = 0;
    let mut attempts = 0;
    let mut checks = 0;
    println!("\nVG ready");
    std::io::stdout().flush().unwrap();
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        if line == "done" {
            assert_eq!((writes, attempts, checks), (3, 4, 2));
            let row = store.load().unwrap().unwrap();
            assert!(row.phase == Phase::Revoked && row.seq == 3 && state.live.is_none());
            println!("VG done");
            return;
        }
        let answer = match line.as_str() {
            "read" | "admin" => {
                let caller = if line == "admin" { admin } else { user };
                let request = negotiated(&frame(0, None, None).unwrap(), caller);
                let r = Review::decode(
                    &state
                        .handle(&journal, caller, &request, &mut store, || {})
                        .unwrap(),
                )
                .unwrap();
                let text = format!(
                    "{} {} {} {} {}",
                    r.phase() as u8,
                    r.revision,
                    r.sequence(),
                    r.current,
                    r.confirmed
                );
                if let Some(p) = r.policy() {
                    assert!(p == policy())
                }
                last = Some((r, caller));
                text
            }
            "revision" => {
                journal.revision += 1;
                "changed".into()
            }
            "draft" | "approve" | "revoke" | "check" => {
                let (r, caller) = last.take().unwrap();
                let op = match line.as_str() {
                    "draft" => 1,
                    "approve" => 2,
                    "revoke" => 3,
                    _ => 4,
                };
                let frame = frame(op, Some(&r), (op != 3).then_some(policy())).unwrap();
                let frame = negotiated(&frame, caller);
                if op != 4 {
                    attempts += 1;
                }
                match state.handle(&journal, caller, &frame, &mut store, || {}) {
                    Err(Error::Conflict) => "conflict".into(),
                    Ok(b) if op == 4 => {
                        checks += 1;
                        let (number, digest) = pair(&b, policy()).unwrap();
                        assert_eq!(number, 17);
                        digest.map(|x| format!("{x:02x}")).concat()
                    }
                    Ok(b) => {
                        assert_eq!(b, b"DNA1");
                        writes += 1;
                        "saved".into()
                    }
                    Err(e) => panic!("{e:?}"),
                }
            }
            _ => panic!("invalid fixture step"),
        };
        println!("VG {answer}");
        std::io::stdout().flush().unwrap();
    }
    panic!("incomplete DNS cycle")
}

// Exercise both ends of the negotiated profile channel over local message queues.
fn negotiated(data: &[u8], caller: Caller) -> Vec<u8> {
    use crate::windows::profile_wire;
    use std::sync::mpsc::channel;
    let identity = (caller.id, caller.admin);
    let (to_server, rx) = channel::<Vec<u8>>();
    let (to_client, answers) = channel::<Vec<u8>>();
    let worker = std::thread::spawn(move || {
        let first = rx.recv().unwrap();
        let body = profile_wire::server(first, identity, |ack| {
            to_client.send(ack.to_vec()).unwrap();
            Ok((rx.recv().unwrap(), identity))
        })
        .unwrap();
        to_client.send(body).unwrap();
    });
    let mut ready = false;
    let body = profile_wire::client(
        data,
        256,
        15000,
        || {
            ready = true;
            Ok(())
        },
        |request, _, _| {
            to_server.send(request.to_vec()).unwrap();
            Ok(answers
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap())
        },
    )
    .unwrap();
    worker.join().unwrap();
    assert_eq!(body, data);
    assert_eq!(ready, matches!(data[PREFIX.len()], 1..=3));
    body
}

#[test]
fn gate_input_requires_two_current_approvals() {
    use crate::approval::{Action, Record};
    let (mut j, u, a, mut s, mut m, mut p) = tcp_fixture();
    let mut r = Record::default();
    let draft = tcp_command(&mut s, &mut m, &j, u, r, &p, 7);
    s.tcp_request(&j, r, u, &draft, &mut m, |new| {
        r = Record::decode(&new.encode())?;
        Ok(())
    })
    .unwrap();
    assert!(s.policy.gate_policy(&j, r, &p).is_none());
    // Exercise the real record transition, not WinTrust or a machine approval.
    let approved = r.next(&j, a.id, true, Action::Approve(p.clone())).unwrap();
    assert!(s.policy.gate_policy(&j, approved, &p) == Some(policy()));
    // A validated pair plus a fixture socket still lacks independent proof.
    use crate::windows::enrollment::plan::{Input, Stop};
    s.gate.poll(&s.active, || {
        Ok(Input {
            profile: p.clone(),
            policy: s.policy.gate_policy(&j, approved, &p).unwrap(),
            local: "192.0.2.7:4040".parse().unwrap(),
            epoch: 3,
            session: [7; 32],
            until: 7,
        })
    });
    assert_eq!(
        s.gate.stopped_before_open(),
        Some(Stop::IndependentEvidenceMissing)
    );
    let mut unbound = approved;
    unbound.dns_binding = None;
    assert!(s.policy.gate_policy(&j, unbound, &p).is_none());
    let revoked = approved.next(&j, u.id, false, Action::Revoke).unwrap();
    assert!(s.policy.gate_policy(&j, revoked, &p).is_none());
    let original = p.dns;
    p.dns = sha256(b"adapter");
    assert!(s.policy.gate_policy(&j, approved, &p).is_none());
    p.dns = original;
    j.revision += 1;
    assert!(s.policy.gate_policy(&j, approved, &p).is_none());
    j.revision -= 1;
    assert!(State::new().gate_policy(&j, approved, &p).is_none());
    change(&mut s.policy, &mut m, &j, u, 3);
    assert!(s.policy.gate_policy(&j, approved, &p).is_none());
}
