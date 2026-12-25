// SPDX-License-Identifier: GPL-3.0-only
use super::*;
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    process::{Command, Stdio},
};
const ROLE: &str = "VG_RECEIPTS_CHILD";
fn draft() -> Record {
    let mut b = b"VGA2".to_vec();
    b.push(Phase::Draft as u8);
    b.extend(1u64.to_le_bytes());
    b.extend([7; 32]);
    b.extend([8; 32]);
    b.extend([9; 32]);
    b.extend(sha256(&b));
    Record::decode(&b).unwrap()
}

// Child uses the production frame handler with a private file ledger.
// No service activation, real images, SCM or machine registry accesses.
fn server() {
    let root = std::env::current_dir().unwrap();
    assert!(
        root.file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("receipt-test-")
    );
    let file = root.join("decision");
    let mut r = if file.exists() {
        Record::decode(&fs::read(&file).unwrap()).unwrap()
    } else {
        draft()
    };
    let j = Journal {
        owner: [9; 32],
        revision: 1,
        ..Default::default()
    };
    let mut session = Session::new();
    let mut store = root.join("history");
    let mut input = std::io::stdin().lock();
    let mut size = [0; 4];
    while input.read_exact(&mut size).is_ok() {
        let n = u32::from_le_bytes(size) as usize;
        assert!(n <= MAX_FRAME);
        let mut frame = vec![0; n];
        input.read_exact(&mut frame).unwrap();
        let reply = if handles(&frame) {
            handle(
                &mut session,
                &j,
                r,
                caller(&j, j.owner, false),
                &frame,
                &mut store,
                |next| {
                    let mut f = fs::File::create_new(&file).unwrap(); // a second write fails this test
                    f.write_all(&next.encode()).unwrap();
                    r = next;
                    Ok(())
                },
            )
        } else {
            session.apply(&j, r, j.owner, false, &frame, |_| panic!("legacy mutation"))
        }
        .unwrap_or_else(|e| super::reply(Err(e)).to_vec());
        println!("\nFRAME {}", reply.len());
        std::io::stdout().write_all(&reply).unwrap();
        std::io::stdout().flush().unwrap();
    }
}
#[test]
fn separate_process_recovery() {
    if std::env::var_os(ROLE).is_some() {
        server();
        return;
    }
    // The identity test requires a unique process for this test image.
    let _image = crate::windows::instance::TEST_LOCK.lock().unwrap();
    let root = std::env::current_dir().unwrap().join(format!(
        "receipt-test-{}-{:x}",
        std::process::id(),
        u128::from_le_bytes(client::system_id().unwrap())
    ));
    fs::create_dir(&root).unwrap();
    let path = root.join("pending");
    let mut original = vec![];
    for restart in [false, true] {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "windows::enrollment::operations::tests::separate_process_recovery",
                "--nocapture",
            ])
            .env(ROLE, "1")
            .current_dir(&root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut tx = child.stdin.take().unwrap();
        let mut rx = BufReader::new(child.stdout.take().unwrap());
        let mut send = |data: &[u8]| -> Result<Vec<u8>> {
            tx.write_all(&(data.len() as u32).to_le_bytes()).unwrap();
            tx.write_all(data).unwrap();
            loop {
                let mut line = String::new();
                assert_ne!(rx.read_line(&mut line).unwrap(), 0);
                if let Some(size) = line.trim().strip_prefix("FRAME ") {
                    let mut b = vec![0; size.parse::<usize>().unwrap()];
                    rx.read_exact(&mut b).unwrap();
                    return Ok(b);
                }
            }
        };
        let d = decode_reply(&send(b"VGQ2\0").unwrap()).unwrap();
        if !restart {
            assert_eq!(
                probe(|_| Ok(reply(Err(Error::Invalid)).to_vec())).unwrap_err(),
                Error::Unsupported
            );
            assert_eq!(
                probe(|_| Err(Error::Unavailable)).unwrap_err(),
                Error::Unavailable
            );
            assert!(!path.exists());
            let tracking = probe(&mut send).unwrap();
            assert!(tracking.revoke_only);
            let result = submit(tracking, &d, Action::Revoke, |b, handle| {
                client::remember(&path, handle).map_err(error)?;
                let reply = send(b)?;
                if b.starts_with(SUBMIT) {
                    assert!(original.is_empty());
                    original = b.to_vec();
                    assert!(reply.starts_with(b"VGOR1"));
                    return Err(Error::Unavailable);
                }
                Ok(reply)
            });
            assert_eq!(result, Err(Error::Unavailable));
        } else {
            let op = Operation::decode(&fs::read(&path).unwrap()).unwrap();
            assert_eq!(d.sequence, 2);
            let offer = probe(&mut send).unwrap();
            assert!(offer.revoke_only);
            assert_ne!(op.id[..8], offer.prefix);
            assert_eq!(d.phase, Phase::Revoked);
            assert!(!d.confirmed);
            assert_eq!(lookup(op, &mut send), Ok(Outcome::Recorded));
            assert_eq!(decode(&send(&original).unwrap(), op), Ok(Outcome::Recorded));
            original[5 + 52] ^= 1;
            assert_eq!(decode(&send(&original).unwrap(), op), Err(Error::Conflict));
            let mut other = op;
            other.target.owner = [5; 32];
            assert_eq!(lookup(other, &mut send), Err(Error::Access));
            assert_eq!(decode_reply(&send(b"VGQ2\0").unwrap()).unwrap().sequence, 2);
        }
        drop(tx);
        assert!(child.wait().unwrap().success());
    }
    for f in fs::read_dir(&root).unwrap() {
        fs::remove_file(f.unwrap().path()).unwrap()
    }
    fs::remove_dir(&root).unwrap();
}

#[test]
fn rejects_malformed_and_unauthorized_before_reservation() {
    struct Never;
    impl registry::Backend for Never {
        fn read(&self) -> crate::profile_operations::Result<registry::History> {
            panic!("storage access")
        }
        fn save(&mut self, _: &registry::History) -> crate::profile_operations::Result<()> {
            panic!("storage access")
        }
    }
    let j = Journal {
        owner: [9; 32],
        revision: 1,
        ..Default::default()
    };
    let mut session = Session::new();
    let mut process = |frame: &[u8]| {
        handle(
            &mut session,
            &j,
            draft(),
            caller(&j, j.owner, false),
            frame,
            &mut Never,
            |_| panic!("mutation"),
        )
    };
    let op = Operation {
        id: [1; 16],
        target: Target {
            owner: j.owner,
            profile: [8; 32],
            revision: 1,
            sequence: 1,
            kind: Kind::Approve,
        },
    };
    assert_eq!(process(LEGACY), Err(Error::Unsupported));
    assert_eq!(
        probe(|_| Ok(b"VGOC1".to_vec())).unwrap_err(),
        Error::Unsupported
    );
    let mut b = SUBMIT.to_vec();
    b.extend(op.encode());
    assert_eq!(process(&b), Err(Error::Access));
    b[..5].copy_from_slice(QUERY);
    b.push(0);
    assert_eq!(process(&b), Err(Error::Invalid));
    assert_eq!(process(&b[..105]), Err(Error::Invalid));
    let mut r = encode(Receipt {
        operation: op,
        outcome: Outcome::Recorded,
    });
    r[6] ^= 1;
    assert_eq!(decode(&r, op), Err(Error::Unavailable));
}
