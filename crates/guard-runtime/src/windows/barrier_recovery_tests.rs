// SPDX-License-Identifier: GPL-3.0-only
//! No BFE or file access. Use the same transaction, dispatch and path checks.
use super::*;

const FILE: &str = r"C:\Program Files\Example\deleted.exe";
const ROOT_TEST: &str = r"\device\harddiskvolume123";

#[derive(Default)]
struct Fake {
    fence: std::rc::Rc<std::cell::Cell<u64>>,
    scope: Scope,
    objects: [Option<Vec<u8>>; 6],
    before: Option<[Option<Vec<u8>>; 6]>,
    edits: Vec<usize>,
    offline: bool,
    fail: Option<usize>,
}
impl Backend for Fake {
    fn object_count(&self) -> usize {
        6
    }
    fn begin(&mut self) -> bool {
        self.before = Some(self.objects.clone());
        !self.offline
    }
    fn inspect(&mut self) -> Option<bool> {
        if self.offline {
            return None;
        }
        if self.objects.iter().all(Option::is_none) {
            return Some(false);
        }
        for (i, b) in self.objects.iter().enumerate() {
            let b = b.as_ref()?;
            if !(if i < 2 {
                b == self.scope.tag()
            } else {
                self.scope.accept_id(b)
            }) {
                return None;
            }
        }
        Some(true)
    }
    fn edit(&mut self, i: usize, add: bool) -> bool {
        self.edits.push(i);
        if self.fail == Some(i) {
            return false;
        }
        self.objects[i] = add.then(|| {
            if i < 2 {
                self.scope.tag().to_vec()
            } else {
                self.scope.app_id().to_vec()
            }
        });
        true
    }
    fn abort(&mut self) -> bool {
        self.objects = self.before.take().unwrap();
        true
    }
    fn commit(&mut self) -> bool {
        self.before = None;
        true
    }
    fn reopen_and_read(&mut self) -> Option<bool> {
        self.inspect()
    }
}
impl Inventory for Fake {
    fn scope(&mut self) -> &mut Scope {
        &mut self.scope
    }
    fn snapshot(&mut self) -> Option<bool> {
        self.inspect()
    }
}
fn journal(vpn: bool) -> Journal {
    Journal {
        revision: 3,
        owner: [7; 32],
        current: Policy {
            rules: vec![Rule {
                path: sha256(FILE.to_ascii_lowercase().as_bytes()),
                mode: if vpn { 1 } else { 3 },
                image: [1; 32],
                file: 1,
            }],
            ..Default::default()
        },
        ..Default::default()
    }
}
fn op(vpn: bool, action: Barrier) -> Request {
    if vpn {
        Request::VpnLock(3, action, FILE.into())
    } else {
        Request::Block(3, action, FILE.into())
    }
}
fn dispatch(b: &mut Fake, j: &Journal, q: Request, exists: bool) -> Result<Vec<u8>> {
    let q = Request::decode(&q.encode())?;
    authorize(j, &q, [7; 32], true)?;
    let fence = b.fence.clone();
    application(
        b,
        &q,
        j,
        ROOT_TEST,
        &fence,
        || Ok(()),
        |_, _, _| {
            if exists {
                Ok(())
            } else {
                Err(Error::Unverified)
            }
        },
    )
}
#[test]
fn journal_recovers_both_modes_after_file_and_draft_loss() {
    for vpn in [false, true] {
        let j = journal(vpn);
        let b = &mut Fake::default();
        let install = op(vpn, Barrier::Install);
        assert_eq!(
            dispatch(b, &j, install.clone(), false),
            Err(Error::Unverified)
        );
        dispatch(b, &j, install, true).unwrap();
        assert_eq!(b.edits, [0, 1, 2, 3, 4, 5]);
        let raw = dispatch(b, &j, Request::LockState(3), false).unwrap();
        let lock = decode_lock(&raw, 3).unwrap().unwrap();
        assert_eq!(lock.path, FILE.to_ascii_lowercase());
        assert_eq!(lock.vpn, vpn);
        assert!(decode_lock(&raw, 4).is_err());
        assert!(decode_lock(&raw[..14], 3).is_err());
        assert!(dispatch(b, &j, op(!vpn, Barrier::Remove), false).is_err());
        dispatch(b, &j, op(vpn, Barrier::Check), false).unwrap();
        dispatch(b, &j, op(vpn, Barrier::Remove), false).unwrap();
        assert_eq!(&b.edits[6..], &[5, 4, 3, 2, 1, 0]);
        dispatch(b, &j, op(vpn, Barrier::CheckEmpty), false).unwrap();
        assert_eq!(
            decode_lock(&dispatch(b, &j, Request::LockState(3), false).unwrap(), 3),
            Ok(None)
        );
    }
}
#[test]
fn recovery_never_removes_foreign_or_incomplete_objects() {
    let j = journal(true);
    for i in 0..6 {
        let mut b = Fake::default();
        dispatch(&mut b, &j, op(true, Barrier::Install), true).unwrap();
        b.edits.clear();
        let clean = b.objects.clone();
        b.fail = Some(i);
        assert_eq!(
            dispatch(&mut b, &j, op(true, Barrier::Remove), false),
            Err(Error::Rollback)
        );
        assert_eq!(clean, b.objects);
        b.fail = None;
        b.edits.clear();
        for bad in [
            None,
            Some(vec![0]),
            Some(id_for(ROOT_TEST, r"C:\Program Files\Other.exe")),
        ] {
            b.objects[i] = bad;
            let before = b.objects.clone();
            assert!(dispatch(&mut b, &j, Request::LockState(3), false).is_err());
            assert!(dispatch(&mut b, &j, op(true, Barrier::Remove), false).is_err());
            assert!(b.edits.is_empty());
            assert_eq!(before, b.objects);
        }
    }
}
#[test]
fn stale_and_unprivileged_recovery_never_starts() {
    let j = journal(false);
    for q in [Request::LockState(3), op(false, Barrier::Remove)] {
        assert_eq!(authorize(&j, &q, [6; 32], true), Err(Error::Access));
        assert_eq!(authorize(&j, &q, j.owner, false), Err(Error::Access));
        let mut newer = j.clone();
        newer.revision += 1;
        assert_eq!(authorize(&newer, &q, j.owner, true), Err(Error::Conflict));
    }
    let mut b = Fake {
        offline: true,
        ..Default::default()
    };
    assert_eq!(
        dispatch(&mut b, &j, Request::LockState(3), false),
        Err(Error::Inventory)
    );
    assert!(b.edits.is_empty());
}

#[test]
fn same_revision_cannot_rearm_after_removal() {
    for vpn in [false, true] {
        let j = journal(vpn);
        let b = &mut Fake::default();
        dispatch(b, &j, op(vpn, Barrier::Install), true).unwrap();
        dispatch(b, &j, op(vpn, Barrier::Remove), false).unwrap();
        assert_eq!(
            dispatch(b, &j, op(vpn, Barrier::Install), true),
            Err(Error::Conflict)
        );
        assert!(b.objects.iter().all(Option::is_none));
    }
}

impl Retired for std::rc::Rc<std::cell::Cell<u64>> {
    fn retired(&self) -> Result<u64> {
        Ok(self.get())
    }
    fn retire(&self, revision: u64) -> Result<()> {
        self.set(revision);
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Case {
    Owner,
    Other,
    Standard,
    LoseAdmin,
    Before,
    After,
}

// Real local transport and peer lookup. Inject the actor and privilege
// transition only here, never create accounts or open a filtering engine.
fn roundtrip(b: &mut Fake, j: &Journal, q: Request, case: Case) -> Result<Vec<u8>> {
    let pid = Some(std::process::id());
    let pipe = create(pid)?;
    let data = q.encode();
    std::thread::scope(|s| {
        let client = s.spawn(move || send_frame(pid, &data, 4096, 2500));
        let start = Instant::now();
        loop {
            // SAFETY: user mode. Live synchronous, nonblocking server pipe.
            if unsafe {
                ConnectNamedPipe(pipe.0, null_mut()) != 0 || GetLastError() == ERROR_PIPE_CONNECTED
            } {
                break;
            }
            assert!(start.elapsed() < Duration::from_secs(2));
            std::thread::sleep(Duration::from_millis(2));
        }
        let req = Request::decode(&read(&pipe, MAX_FRAME, 2000)?)?;
        assert_eq!(req, q);
        let peer = caller(&pipe)?;
        assert_eq!(peer.0, process_user()?);
        let disconnect = || {
            // SAFETY: user mode. Sole server of this test-only pipe.
            assert_ne!(unsafe { DisconnectNamedPipe(pipe.0) }, 0);
        };
        if case == Case::Before {
            disconnect();
        }
        let actor = if case == Case::Other {
            [9; 32]
        } else {
            j.owner
        };
        let calls = std::cell::Cell::new(0);
        let fence = b.fence.clone();
        let result = dispatch_lock(&req, j, actor, case != Case::Standard, || {
            application(
                b,
                &req,
                j,
                ROOT_TEST,
                &fence,
                || {
                    live_pipe(&pipe)?;
                    if caller(&pipe)? != peer || (case == Case::LoseAdmin && calls.get() > 0) {
                        return Err(Error::Access);
                    }
                    calls.set(calls.get() + 1);
                    Ok(())
                },
                |_, _, _| Ok(()),
            )
        });
        match case {
            Case::Before => assert_eq!(result, Err(Error::Unavailable)),
            Case::After => {
                result.unwrap();
                disconnect();
            }
            _ => write(&pipe, &result.unwrap_or_else(|e| reply(Err(e)).to_vec()))?,
        }
        client.join().unwrap()
    })
}
#[test]
fn pipe_recovery_is_scoped_and_never_replays_after_disconnect() {
    use Case::*;
    for vpn in [false, true] {
        let j = journal(vpn);
        let b = &mut Fake::default();
        let remove = op(vpn, Barrier::Remove);
        let install = op(vpn, Barrier::Install);
        let state = Request::LockState(3);
        let installed = roundtrip(b, &j, install.clone(), Owner).unwrap();
        acknowledge(&install, response(&installed).unwrap()).unwrap();
        let initial = b.objects.clone();
        b.edits.clear();
        assert_eq!(
            decode_lock(&roundtrip(b, &j, state.clone(), Owner).unwrap(), 3)
                .unwrap()
                .unwrap()
                .vpn,
            vpn
        );
        for case in [Other, Standard] {
            for q in [state.clone(), op(vpn, Barrier::Check), remove.clone()] {
                assert_eq!(
                    response(&roundtrip(b, &j, q, case).unwrap()),
                    Err(Error::Access)
                );
            }
        }
        assert_eq!(
            roundtrip(b, &j, remove.clone(), Before),
            Err(Error::Unavailable)
        );
        assert!(b.edits.is_empty());
        assert_eq!(
            response(&roundtrip(b, &j, remove.clone(), LoseAdmin).unwrap()),
            Err(Error::Access)
        );
        assert_eq!(initial, b.objects);
        assert_eq!(b.fence.get(), 0);
        assert!(
            decode_lock(&roundtrip(b, &j, state.clone(), Owner).unwrap(), 3)
                .unwrap()
                .is_some()
        );
        b.edits.clear();
        assert_eq!(
            roundtrip(b, &j, remove.clone(), After),
            Err(Error::Unavailable)
        );
        assert_eq!(
            decode_lock(&roundtrip(b, &j, state, Owner).unwrap(), 3),
            Ok(None)
        );
        assert_eq!(b.edits, [5, 4, 3, 2, 1, 0]);
        let b = &mut Fake {
            fence: b.fence.clone(),
            ..Default::default()
        };
        assert_eq!(
            response(&roundtrip(b, &j, install, Owner).unwrap()),
            Err(Error::Conflict)
        );
        let newer = j
            .change(&Request::Save(3, j.current.clone()), true, j.owner)
            .unwrap();
        let fresh = if vpn {
            Request::VpnLock(4, Barrier::Install, FILE.into())
        } else {
            Request::Block(4, Barrier::Install, FILE.into())
        };
        response(&roundtrip(b, &newer, fresh, Owner).unwrap()).unwrap();
        b.edits.clear();
        assert_eq!(
            response(&roundtrip(b, &newer, remove, Owner).unwrap()),
            Err(Error::Conflict)
        );
        assert_eq!(
            decode_lock(
                &roundtrip(b, &newer, Request::LockState(4), Owner).unwrap(),
                4
            )
            .unwrap()
            .unwrap()
            .vpn,
            vpn
        );
        assert!(b.edits.is_empty());
        assert_eq!(b.objects, initial);
    }
}

#[test]
fn dispatcher_refuses_foreign_peer_and_rolls_back_late_loss() {
    for vpn in [false, true] {
        let j = journal(vpn);
        let b = &mut Fake::default();
        dispatch(b, &j, op(vpn, Barrier::Install), true).unwrap();
        let before = b.objects.clone();
        let remove = op(vpn, Barrier::Remove);
        for q in [
            Request::LockState(3),
            op(vpn, Barrier::Check),
            remove.clone(),
        ] {
            for (actor, admin) in [([1; 32], true), (j.owner, false)] {
                assert_eq!(
                    dispatch_lock(&q, &j, actor, admin, || panic!(
                        "unauthorized backend access"
                    )),
                    Err(Error::Access)
                );
            }
        }
        let fence = b.fence.clone();
        let n = std::cell::Cell::new(0);
        let result = dispatch_lock(&remove, &j, j.owner, true, || {
            application(
                b,
                &remove,
                &j,
                ROOT_TEST,
                &fence,
                || {
                    n.set(n.get() + 1);
                    if n.get() == 3 {
                        Err(Error::Unavailable)
                    } else {
                        Ok(())
                    }
                },
                |_, _, _| -> Result<()> { panic!("removal reopened EXE") },
            )
        });
        assert_eq!(result, Err(Error::Unavailable));
        assert_eq!(before, b.objects);
        assert_eq!(fence.get(), 3);
        dispatch(b, &j, op(vpn, Barrier::Check), false).unwrap();
        dispatch(b, &j, remove.clone(), false).unwrap();
        assert!(b.objects.iter().all(Option::is_none));
        for (revision, count, writable) in [(3, 0, true), (3, 2, true), (4, 1, true), (3, 1, false)]
        {
            assert_eq!(
                acknowledge(
                    &remove,
                    Status {
                        revision,
                        count,
                        writable,
                        recoverable: false
                    }
                ),
                Err(Error::Unavailable)
            );
        }
    }
}
