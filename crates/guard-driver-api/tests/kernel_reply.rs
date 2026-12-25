// SPDX-License-Identifier: GPL-3.0-only
use guard_driver_api as abi;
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
    let mut resp = abi::Response {
        opcode: req.command.opcode(),
        request_id: req.id,
        session: req.session,
        revision: req.revision,
        network: req.network,
        outcome,
    };
    let mut buf = [0; 132];
    assert_eq!(
        abi::encode_response(&resp, &mut buf),
        Err(abi::Error::Payload)
    );
    resp.revision = 5;
    let frame = abi::encode_response(&resp, &mut buf).unwrap();
    let r = guard_driver_api::decode_response(frame).unwrap();
    assert_eq!(
        (r.request_id, r.session, r.revision, r.network),
        (10, 3, 5, 1)
    );
}
