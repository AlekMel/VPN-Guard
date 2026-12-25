// SPDX-License-Identifier: GPL-3.0-only
use super::*;
use crate::profile_operations::{
    Kind, Target,
    ledger::{Identity, execute, query},
};
use std::{fs, path::PathBuf};
const WHO: Identity = Identity {
    actor: [1; 32],
    owner: [1; 32],
    admin: true,
};
fn entry(n: u64, kind: Kind, outcome: Outcome) -> Entry {
    let mut id = [4; 16];
    id[..8].copy_from_slice(&n.to_be_bytes());
    Entry {
        actor: WHO.actor,
        receipt: Receipt {
            operation: Operation {
                id,
                target: Target {
                    kind,
                    owner: WHO.owner,
                    profile: [3; 32],
                    revision: 4,
                    sequence: 5,
                },
            },
            outcome,
        },
    }
}
fn claim(h: &History, kind: Kind) -> Entry {
    entry(h.next, kind, Outcome::PendingOrUnknown)
}
fn old(n: usize, outcome: Outcome) -> Vec<u8> {
    let mut b = b"VGL1".to_vec();
    for i in 0..n {
        // Occupy namespace 1, including the first candidate counter.
        let e = entry((1 << 48) + 1 + i as u64, Kind::Approve, outcome);
        b.extend(e.receipt.operation.encode());
        b.extend(e.actor);
        b.push(if outcome == Outcome::PendingOrUnknown {
            0
        } else {
            1
        });
    }
    b.extend(crate::sha256(&b));
    b
}
// Separate-process test starts with every V1 slot unresolved. Only the
// protected backend is substituted; generation, admission and encoding are real.
impl Backend for PathBuf {
    fn read(&self) -> Result<History> {
        if !self.exists() {
            fs::write(self, old(LIMIT, Outcome::PendingOrUnknown)).unwrap()
        }
        unpack(&fs::read(self).unwrap())
    }
    fn save(&mut self, h: &History) -> Result<()> {
        fs::write(&*self, pack(h)).unwrap();
        assert_eq!(&self.read()?, h);
        Ok(())
    }
}
struct Disk {
    bytes: Vec<u8>,
    fault: u8,
}
impl Backend for Disk {
    fn read(&self) -> Result<History> {
        unpack(&self.bytes)
    }
    fn save(&mut self, h: &History) -> Result<()> {
        if self.fault == 1 {
            return Err(Failure::Storage);
        }
        self.bytes = pack(h);
        if self.fault == 2 {
            return Err(Failure::Storage);
        }
        Ok(())
    }
}
#[test]
fn migrate_full_then_rotate_and_fence_old_ids() {
    let mut h = unpack(&old(LIMIT, Outcome::Recorded)).unwrap();
    assert_eq!(h.next >> 48, 2);
    let legacy = h.rows[0];
    let first = claim(&h, Kind::Revoke);
    h.insert(first).unwrap();
    assert_eq!(h.rows.len(), LIMIT);
    assert!(!h.rows.contains(&legacy));
    assert_eq!(
        h.insert(entry(
            prefix(legacy.receipt.operation.id),
            Kind::Revoke,
            Outcome::PendingOrUnknown
        )),
        Err(Failure::Conflict)
    );
    h.rows.last_mut().unwrap().receipt.outcome = Outcome::Recorded;
    let pinned = claim(&h, Kind::Approve);
    h.insert(pinned).unwrap();
    for _ in 0..2 * LIMIT {
        h.insert(claim(&h, Kind::Revoke)).unwrap();
        h.rows.last_mut().unwrap().receipt.outcome = Outcome::Rejected;
    }
    let mut disk = Disk {
        bytes: pack(&h),
        fault: 0,
    };
    assert_eq!(disk.read().unwrap().rows.len(), LIMIT);
    let mut store = Rolling(&mut disk);
    assert_eq!(
        query(&store, WHO, pinned.receipt.operation).unwrap(),
        pinned.receipt
    );
    for e in [legacy, first] {
        let op = e.receipt.operation;
        assert_eq!(query(&store, WHO, op), Err(Failure::Unknown));
        assert_eq!(
            execute(&mut store, WHO, op, op.target, || panic!(
                "evicted ID executed"
            )),
            Err(Failure::Conflict)
        );
    }
    let op = pinned.receipt.operation;
    assert_eq!(
        execute(
            &mut store,
            Identity {
                owner: [6; 32],
                ..WHO
            },
            op,
            op.target,
            || panic!()
        ),
        Err(Failure::Access)
    );
}
#[test]
fn reserve_for_revoke_never_discards_unresolved() {
    let mut h = unpack(&old(LIMIT - 1, Outcome::PendingOrUnknown)).unwrap();
    assert!(!h.offer().unwrap().1);
    h.insert(claim(&h, Kind::Approve)).unwrap();
    assert!(h.offer().unwrap().1);
    let before = h.clone();
    assert_eq!(h.insert(claim(&h, Kind::Approve)), Err(Failure::Storage));
    assert_eq!(h, before);
    h.insert(claim(&h, Kind::Revoke)).unwrap();
    assert_eq!(h.rows[..LIMIT], before.rows);
    assert_eq!(h.offer(), Err(Failure::Storage));
    assert_eq!(unpack(&pack(&h)).unwrap(), h);
    h.rows.last_mut().unwrap().receipt.outcome = Outcome::Recorded;
    h.insert(claim(&h, Kind::Revoke)).unwrap();
    assert_eq!(h.rows[..LIMIT], before.rows);
    assert_eq!(h.rows.len(), MAX_ROWS);
}
#[test]
fn failed_migration_or_lost_ack_does_not_run_mutation() {
    let initial = old(LIMIT, Outcome::Recorded);
    for fault in [1, 2] {
        let mut disk = Disk {
            bytes: initial.clone(),
            fault,
        };
        let op = claim(&disk.read().unwrap(), Kind::Revoke).receipt.operation;
        assert_eq!(
            execute(&mut Rolling(&mut disk), WHO, op, op.target, || panic!()),
            Err(Failure::Storage)
        );
        let mut restarted = Disk {
            bytes: disk.bytes,
            fault: 0,
        };
        if fault == 1 {
            assert_eq!(restarted.bytes, initial)
        } else {
            assert_eq!(
                execute(
                    &mut Rolling(&mut restarted),
                    WHO,
                    op,
                    op.target,
                    || panic!()
                )
                .unwrap()
                .outcome,
                Outcome::PendingOrUnknown
            );
        }
    }
}
#[test]
fn counter_exhaustion_and_corruption_fail_closed() {
    let mut h = History::migrate(vec![]).unwrap();
    h.next = u64::MAX - 1;
    assert!(h.offer().unwrap().1);
    assert_eq!(h.insert(claim(&h, Kind::Approve)), Err(Failure::Storage));
    h.insert(claim(&h, Kind::Revoke)).unwrap();
    assert_eq!(h.offer(), Err(Failure::Storage));
    let mut b = pack(&h);
    b[10] ^= 1;
    assert!(unpack(&b).is_err());
    h.next -= 1;
    assert!(unpack(&pack(&h)).is_err());
    h.next += 1;
    h.rows.push(h.rows[0]);
    assert!(unpack(&pack(&h)).is_err());
    assert!(unpack(&old(LIMIT + 1, Outcome::Recorded)).is_err());
    let mut version = old(1, Outcome::Recorded);
    version.truncate(version.len() - 32);
    version[3] = b'3';
    version.extend(crate::sha256(&version));
    assert!(unpack(&version).is_err());
}

#[test]
fn failure_finishing_and_stale_offer_after_restart() {
    for fault in [1, 2] {
        let mut disk = Disk {
            bytes: old(2, Outcome::Recorded),
            fault: 0,
        };
        let row = claim(&disk.read().unwrap(), Kind::Approve);
        Rolling(&mut disk).reserve(row).unwrap();
        let mut done = row;
        done.receipt.outcome = Outcome::Recorded;
        disk.fault = fault;
        assert_eq!(Rolling(&mut disk).finish(done), Err(Failure::Storage));
        let mut restarted = Disk {
            bytes: disk.bytes,
            fault: 0,
        };
        let mut store = Rolling(&mut restarted);
        let op = row.receipt.operation;
        let replay = execute(&mut store, WHO, op, op.target, || panic!("retry")).unwrap();
        assert_eq!(
            replay.outcome,
            if fault == 1 {
                Outcome::PendingOrUnknown
            } else {
                Outcome::Recorded
            }
        );
        let mut stale = op;
        stale.id[15] ^= 1;
        assert_eq!(
            execute(&mut store, WHO, stale, stale.target, || panic!(
                "stale offer"
            )),
            Err(Failure::Conflict)
        );
    }
}

fn saturated() -> History {
    let mut h = unpack(&old(LIMIT, Outcome::PendingOrUnknown)).unwrap();
    h.insert(claim(&h, Kind::Revoke)).unwrap();
    h
}
#[test]
fn archive_preserves_unresolved_replay_and_new_terminal_results() {
    let mut h = saturated();
    let original = h.clone();
    assert!(h.offer().is_err());
    h.archive_full().unwrap();
    assert_eq!(h.next, original.next);
    assert_eq!(h.archive, original.rows);
    assert!(h.rows.is_empty());
    assert_eq!(unpack(&pack(&h)).unwrap(), h);
    let op = h.archive.last().unwrap().receipt.operation;
    let new = claim(&h, Kind::Revoke).receipt.operation;
    let mut disk = Disk {
        bytes: pack(&h),
        fault: 0,
    };
    let mut store = Rolling(&mut disk);
    assert_eq!(
        execute(&mut store, WHO, op, op.target, || panic!("old command"))
            .unwrap()
            .outcome,
        Outcome::PendingOrUnknown
    );
    assert_eq!(
        query(
            &store,
            Identity {
                actor: [8; 32],
                ..WHO
            },
            op
        ),
        Err(Failure::Access)
    );
    assert_eq!(
        query(
            &store,
            Identity {
                owner: [8; 32],
                ..WHO
            },
            op
        ),
        Err(Failure::Access)
    );
    assert_eq!(
        execute(&mut store, WHO, new, new.target, || Outcome::Recorded)
            .unwrap()
            .outcome,
        Outcome::Recorded
    );
    assert_eq!(
        query(&store, WHO, op).unwrap().outcome,
        Outcome::PendingOrUnknown
    );
    assert_eq!(query(&store, WHO, new).unwrap().outcome, Outcome::Recorded);
    assert_eq!(disk.read().unwrap().archive, original.rows);
}
#[test]
fn no_archive_overwrite_or_premature_recovery() {
    let mut h = saturated();
    h.rows[1].receipt.outcome = Outcome::Rejected;
    assert!(h.archive_full().is_err());
    h.rows[1].receipt.outcome = Outcome::PendingOrUnknown;
    h.archive_full().unwrap();
    let saved = h.archive.clone();
    for _ in 0..MAX_ROWS {
        h.insert(claim(&h, Kind::Revoke)).unwrap();
    }
    assert!(h.archive_full().is_err());
    assert_eq!(h.archive, saved);
    assert_eq!(unpack(&pack(&h)).unwrap(), h);
    h.archive[0].receipt.outcome = Outcome::Recorded;
    assert!(unpack(&pack(&h)).is_err());
}

#[test]
fn archive_admin_version_and_failure_recovery() {
    use super::super::recovery::handle;
    use crate::Error;
    let review = b"VGQ2\x08AR1";
    let mut disk = Disk {
        bytes: pack(&saturated()),
        fault: 0,
    };
    assert_eq!(
        handle(
            review,
            Identity {
                admin: false,
                ..WHO
            },
            [3; 32],
            &mut disk
        ),
        Err(Error::Access)
    );
    assert_eq!(
        handle(b"VGQ2\x08AR0", WHO, [3; 32], &mut disk),
        Err(Error::Unsupported)
    );
    let before = disk.bytes.clone();
    let r = handle(review, WHO, [3; 32], &mut disk).unwrap();
    assert_eq!(r[5], 1);
    let mut commit = b"VGQ2\x09AR1".to_vec();
    commit.extend(&r[6..]);
    for who in [
        Identity {
            admin: false,
            ..WHO
        },
        Identity {
            owner: [6; 32],
            ..WHO
        },
    ] {
        assert_eq!(handle(&commit, who, [3; 32], &mut disk), Err(Error::Access));
    }
    assert_eq!(
        handle(
            &commit,
            Identity {
                actor: [7; 32],
                ..WHO
            },
            [3; 32],
            &mut disk
        ),
        Err(Error::Conflict)
    );
    assert_eq!(
        handle(&commit, WHO, [4; 32], &mut disk),
        Err(Error::Conflict)
    );
    disk.fault = 1;
    assert_eq!(
        handle(&commit, WHO, [3; 32], &mut disk),
        Err(Error::Unavailable)
    );
    assert_eq!(disk.bytes, before);
    disk.fault = 2;
    assert_eq!(
        handle(&commit, WHO, [3; 32], &mut disk),
        Err(Error::Unavailable)
    );
    let mut restarted = Disk {
        bytes: disk.bytes,
        fault: 0,
    };
    assert_eq!(handle(review, WHO, [4; 32], &mut restarted).unwrap()[5], 2);
    assert_eq!(
        handle(&commit, WHO, [3; 32], &mut restarted),
        Err(Error::Conflict)
    );
    assert_eq!(restarted.read().unwrap().archive, saturated().rows);
}

#[test]
fn archive_across_processes() {
    use super::super::recovery::handle;
    use std::process::Command;
    const CHILD: &str = "VG_ARCHIVE_TEST_ROLE";
    if let Some(role) = std::env::var_os(CHILD) {
        let dir = std::env::current_dir().unwrap();
        assert!(
            dir.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("archive-test-")
        );
        let mut path = dir.join("history");
        let review = handle(b"VGQ2\x08AR1", WHO, [3; 32], &mut path).unwrap();
        if role == "archive" {
            assert_eq!(review[5], 1);
            let mut commit = b"VGQ2\x09AR1".to_vec();
            commit.extend(&review[6..]);
            assert_eq!(handle(&commit, WHO, [3; 32], &mut path).unwrap()[5], 2);
        } else {
            assert_eq!(review[5], 2);
            let old = saturated();
            assert_eq!(path.read().unwrap().archive, old.rows);
            let op = old.rows.last().unwrap().receipt.operation;
            assert_eq!(
                execute(&mut Rolling(&mut path), WHO, op, op.target, || panic!(
                    "replay"
                ))
                .unwrap()
                .outcome,
                Outcome::PendingOrUnknown
            );
        }
        return;
    }
    // Keep both same-image workers outside the unique-process test.
    let _image = crate::windows::instance::TEST_LOCK.lock().unwrap();
    let dir = std::env::current_dir()
        .unwrap()
        .join(format!("archive-test-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("history");
    fs::write(&path, pack(&saturated())).unwrap();
    for role in ["archive", "restart"] {
        assert!(
            Command::new(std::env::current_exe().unwrap())
                .env(CHILD, role)
                .current_dir(&dir)
                .args([
                    "--exact",
                    "windows::enrollment::operations::registry::rotation::archive_across_processes"
                ])
                .status()
                .unwrap()
                .success()
        );
        assert_eq!(
            unpack(&fs::read(&path).unwrap()).unwrap().archive.len(),
            MAX_ROWS
        );
    }
    fs::remove_file(path).unwrap();
    fs::remove_dir(dir).unwrap();
}
