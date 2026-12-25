// SPDX-License-Identifier: GPL-3.0-only
use super::{
    ledger::{Files, Identity, Store, execute, query},
    *,
};
use std::{fs, path::PathBuf};
const WHO: Identity = Identity {
    owner: [1; 32],
    actor: [2; 32],
    admin: true,
};
const TARGET: Target = Target {
    owner: [1; 32],
    profile: [3; 32],
    revision: 4,
    sequence: 5,
    kind: Kind::Approve,
};
const OP: Operation = Operation {
    id: [9; 16],
    target: TARGET,
};
struct Fixture(PathBuf);
impl Fixture {
    fn new(name: &str) -> Self {
        let p = std::env::current_dir()
            .unwrap()
            .join(format!("ops-test-{}-{name}", std::process::id()));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
    fn store(&self) -> Files {
        Files(self.0.clone())
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        for e in fs::read_dir(&self.0).unwrap() {
            fs::remove_file(e.unwrap().path()).unwrap()
        }
        fs::remove_dir(&self.0).unwrap()
    }
}
#[test]
fn timeout_after_commit_and_read_only_restart() {
    let dir = Fixture::new("timeout");
    let handle = dir.0.join("client");
    let mut sent = 0;
    let result = client::submit(
        VERSION,
        TARGET,
        || Ok(OP.id),
        |b| client::remember(&handle, b),
        |op| {
            sent += 1;
            execute(&mut dir.store(), WHO, op, TARGET, || Outcome::Recorded)?;
            Err(Failure::Unknown)
        },
    );
    assert_eq!(result, Err(Failure::Unknown));
    assert_eq!(
        client::remember(&handle, &OP.encode()),
        Err(Failure::Storage)
    );
    let bytes = fs::read(handle).unwrap();
    assert_eq!(
        client::recover(VERSION, &bytes, WHO.owner, |op| query(
            &dir.store(),
            WHO,
            op
        )),
        Ok(Outcome::Recorded)
    );
    assert_eq!(
        execute(&mut dir.store(), WHO, OP, TARGET, || panic!("duplicate"))
            .unwrap()
            .outcome,
        Outcome::Recorded
    );
    assert_eq!(sent, 1);
}
#[test]
fn interrupted_before_result_is_never_replayed() {
    let dir = Fixture::new("interrupted");
    assert_eq!(query(&dir.store(), WHO, OP), Err(Failure::Unknown));
    execute(&mut dir.store(), WHO, OP, TARGET, || {
        Outcome::PendingOrUnknown
    })
    .unwrap();
    assert_eq!(
        execute(&mut dir.store(), WHO, OP, TARGET, || panic!("retry"))
            .unwrap()
            .outcome,
        Outcome::PendingOrUnknown
    );
    let mut row = dir.store().lookup(OP.id).unwrap().unwrap();
    row.receipt.outcome = Outcome::Recorded;
    dir.store().finish(row).unwrap();
    assert_eq!(
        query(&dir.store(), WHO, OP).unwrap().outcome,
        Outcome::Recorded
    );
    assert!(dir.store().finish(row).is_err());
}
#[test]
fn privilege_and_owner_are_live_checks_even_for_replays() {
    let dir = Fixture::new("access");
    let owner = Identity {
        actor: WHO.owner,
        admin: false,
        ..WHO
    };
    let outsider = Identity {
        admin: false,
        ..WHO
    };
    assert_eq!(
        execute(&mut dir.store(), owner, OP, TARGET, || panic!()),
        Err(Failure::Access)
    );
    execute(&mut dir.store(), WHO, OP, TARGET, || Outcome::Recorded).unwrap();
    for who in [
        owner,
        outsider,
        Identity {
            owner: [7; 32],
            ..WHO
        },
        Identity {
            actor: [8; 32],
            ..WHO
        },
    ] {
        assert_eq!(query(&dir.store(), who, OP), Err(Failure::Access));
        assert_eq!(
            execute(&mut dir.store(), who, OP, TARGET, || panic!()),
            Err(Failure::Access)
        );
    }
    let revoke = Operation {
        id: [8; 16],
        target: Target {
            kind: Kind::Revoke,
            ..TARGET
        },
    };
    assert_eq!(
        execute(
            &mut dir.store(),
            outsider,
            revoke,
            revoke.target,
            || panic!()
        ),
        Err(Failure::Access)
    );
    assert_eq!(
        execute(&mut dir.store(), owner, revoke, revoke.target, || {
            Outcome::Rejected
        })
        .unwrap()
        .outcome,
        Outcome::Rejected
    );
    assert_eq!(
        query(&dir.store(), owner, revoke).unwrap().outcome,
        Outcome::Rejected
    );
}
#[test]
fn id_cannot_be_rebound() {
    let dir = Fixture::new("binding");
    execute(&mut dir.store(), WHO, OP, TARGET, || Outcome::Recorded).unwrap();
    for target in [
        Target {
            kind: Kind::Revoke,
            ..TARGET
        },
        Target {
            sequence: 7,
            ..TARGET
        },
        Target {
            revision: 8,
            ..TARGET
        },
        Target {
            profile: [8; 32],
            ..TARGET
        },
    ] {
        let op = Operation { target, ..OP };
        assert_eq!(
            execute(&mut dir.store(), WHO, op, target, || panic!()),
            Err(Failure::Conflict)
        );
        assert_eq!(
            execute(&mut dir.store(), WHO, OP, target, || panic!()),
            Err(Failure::Conflict)
        );
        assert_eq!(
            client::recover(VERSION, &op.encode(), WHO.owner, |_| query(
                &dir.store(),
                WHO,
                OP
            )),
            Err(Failure::Conflict)
        );
    }
}
#[test]
fn legacy_disconnect_changed_owner_and_invalid_handles() {
    let bytes = OP.encode();
    assert_eq!(
        client::submit(0, TARGET, || panic!(), |_| panic!(), |_| panic!()),
        Err(Failure::Unsupported)
    );
    assert_eq!(
        client::recover(2, &bytes, WHO.owner, |_| panic!()),
        Err(Failure::Unsupported)
    );
    assert_eq!(
        client::recover(VERSION, &bytes, [8; 32], |_| panic!()),
        Err(Failure::Access)
    );
    assert_eq!(
        client::recover(VERSION, &bytes[..99], WHO.owner, |_| panic!()),
        Err(Failure::Invalid)
    );
    assert_eq!(
        client::recover(VERSION, &bytes, WHO.owner, |_| Err(Failure::Unknown)),
        Err(Failure::Unknown)
    );
    assert_eq!(
        client::submit(
            VERSION,
            TARGET,
            || Ok(OP.id),
            |_| Err(Failure::Storage),
            |_| panic!()
        ),
        Err(Failure::Storage)
    );
    assert_eq!(
        client::submit(VERSION, TARGET, || Ok([0; 16]), |_| panic!(), |_| panic!()),
        Err(Failure::Invalid)
    );
}
#[test]
fn damaged_claim_blocks_replay() {
    let dir = Fixture::new("torn");
    execute(&mut dir.store(), WHO, OP, TARGET, || {
        Outcome::PendingOrUnknown
    })
    .unwrap();
    let path = fs::read_dir(&dir.0)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    fs::write(path, b"broken").unwrap();
    assert_eq!(
        execute(&mut dir.store(), WHO, OP, TARGET, || panic!()),
        Err(Failure::Storage)
    );
}

#[test]
#[cfg(windows)]
fn client_ids_and_lost_finish() {
    assert_ne!(client::system_id().unwrap(), client::system_id().unwrap());
    let dir = Fixture::new("finish");
    let result = execute(&mut dir.store(), WHO, OP, TARGET, || {
        // Simulate interrupted publication of the result, after the action.
        fs::write(
            dir.0
                .join(format!("{:032x}.done", u128::from_be_bytes(OP.id))),
            b"torn",
        )
        .unwrap();
        Outcome::Recorded
    });
    assert_eq!(result, Err(Failure::Unknown));
    assert_eq!(
        execute(&mut dir.store(), WHO, OP, TARGET, || panic!("retry")),
        Err(Failure::Storage)
    );
}
