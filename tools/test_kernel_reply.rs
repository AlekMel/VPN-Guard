// SPDX-License-Identifier: GPL-3.0-only
// Compile the actual no_std kernel codec without WDK or a loaded driver.
#[allow(dead_code,unused_imports,clippy::all)]
#[rustfmt::skip]
#[path="../kernel/protocol/src/abi/mod.rs"]
mod abi;
#[test]
fn kernel_commit_header_is_the_committed_revision() {
    let req = abi::Request {
        id: 10,
        session: 3,
        revision: 4,
        network: 1,
        command: abi::Command::Commit(1),
    };
    let outcome = abi::Outcome::Ok(abi::Reply::Committed {
        revision: 5,
        revoked: 0,
    });
    let resp = abi::transaction_response(&req, 3, 4, 1, outcome);
    let mut buf = [0; 132];
    let frame = abi::encode_response(&resp, &mut buf).unwrap();
    let r = abi::decode_response(frame).unwrap();
    assert_eq!(
        (r.request_id, r.session, r.revision, r.network),
        (10, 3, 5, 1)
    );
}
