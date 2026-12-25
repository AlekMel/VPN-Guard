// SPDX-License-Identifier: GPL-3.0-only
//! One challenge and one profile mutation per authenticated connection.
//! The challenge is local to this exchange. Never cache it in Session.
use super::*;

const HELLO: &[u8] = b"VGQ2\xf0DNS2";
const ACK: &[u8] = b"VGC2";
const WRITE: &[u8] = b"VGQ2\xf1";
const HEADER: usize = WRITE.len() + 32;

fn read_only(b: &[u8]) -> bool {
    b == b"VGQ2\0"
        || b == b"VGQ2\x08AR1"
        || (b.starts_with(b"VGQ2\x05") && b.len() == 106)
        || matches!(b.strip_prefix(b"VGQ2DNS1"), Some([0 | 4 | 6 | 8, ..]))
}

pub(super) fn client(
    data: &[u8],
    limit: usize,
    timeout: u64,
    ready: impl FnOnce() -> Result<()>,
    mut exchange: impl FnMut(&[u8], usize, u64) -> Result<Vec<u8>>,
) -> Result<Vec<u8>> {
    if !data.starts_with(b"VGQ2") || read_only(data) {
        return exchange(data, limit, timeout);
    }
    if data.len() > MAX_FRAME - HEADER {
        return Err(Error::Invalid);
    }
    let answer = exchange(HELLO, ACK.len() + 32, timeout)?;
    let token = answer.strip_prefix(ACK).ok_or(Error::Unsupported)?;
    if token.len() != 32 || token == [0; 32] {
        return Err(Error::Unsupported);
    }
    let command = [WRITE, token, data].concat();
    ready()?;
    exchange(&command, limit, timeout)
}

type Identity = ([u8; 32], bool);
pub(super) fn server(
    first: Vec<u8>,
    identity: Identity,
    roundtrip: impl FnOnce(&[u8]) -> Result<(Vec<u8>, Identity)>,
) -> Result<Vec<u8>> {
    if read_only(&first) {
        return Ok(first);
    }
    if first != HELLO {
        return Err(Error::Unsupported);
    }
    let token = enrollment::nonce().ok_or(Error::Unavailable)?;
    let (b, who) = roundtrip(&[ACK, &token].concat())?;
    if who != identity {
        return Err(Error::Access);
    }
    let body = b
        .strip_prefix(WRITE)
        .and_then(|b| b.strip_prefix(token.as_slice()))
        .filter(|payload| payload.starts_with(b"VGQ2") && !read_only(payload))
        .ok_or(Error::Conflict)?;
    Ok(body.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_status_and_recovery_queries_can_skip_negotiation() {
        for raw in [
            b"VGQ2\x01".as_slice(),
            b"VGQ2\x02",
            b"VGQ2\x03",
            b"VGQ2\x04",
            b"VGQ2\x07",
            b"VGQ2\x09AR1",
            b"VGQ2DNS1\x01",
            b"VGQ2DNS1\x02",
            b"VGQ2DNS1\x03",
            b"VGQ2DNS1\x05",
            b"VGQ2DNS1\x07",
        ] {
            assert_eq!(
                server(raw.to_vec(), ([1; 32], false), |_| panic!()),
                Err(Error::Unsupported)
            );
            assert_eq!(
                client(
                    raw,
                    18,
                    1,
                    || panic!(),
                    |hello, _, _| {
                        assert_eq!(hello, HELLO);
                        Ok(reply(Err(Error::Invalid)).to_vec())
                    }
                ),
                Err(Error::Unsupported)
            );
        }
    }
    #[test]
    fn stale_challenge_or_changed_caller_never_dispatches() {
        let id = ([1; 32], false);
        let mut captured = vec![];
        let msg = b"VGQ2\x03".as_slice();
        assert_eq!(
            server(HELLO.to_vec(), id, |ack| {
                captured = [WRITE, &ack[ACK.len()..], msg].concat();
                Ok((captured.clone(), id))
            })
            .unwrap(),
            msg
        );
        assert!(server(captured.clone(), id, |_| panic!()).is_err());
        assert_eq!(
            server(HELLO.to_vec(), id, |_| Ok((captured, id))),
            Err(Error::Conflict)
        );
        assert_eq!(
            server(HELLO.to_vec(), id, |ack| Ok((
                [WRITE, &ack[ACK.len()..], msg].concat(),
                ([1; 32], true)
            ))),
            Err(Error::Access)
        );
    }

    #[test]
    fn malformed_ack_and_local_receipt_failure_send_no_mutation() {
        for token in [vec![0; 32], vec![1; 31], vec![1; 33], vec![1; 32]] {
            let mut frames = 0;
            let mut staged = false;
            let result = client(
                b"VGQ2\x07",
                107,
                100,
                || {
                    staged = true;
                    Err(Error::Storage)
                },
                |f, _, _| {
                    assert_eq!(f, HELLO);
                    frames += 1;
                    Ok([ACK, &token].concat())
                },
            );
            assert_eq!(frames, 1);
            let valid = token == [1; 32];
            assert_eq!(staged, valid);
            assert_eq!(
                result,
                Err(if valid {
                    Error::Storage
                } else {
                    Error::Unsupported
                })
            );
        }
    }

    #[test]
    fn mutation_envelope_never_exceeds_frame_limit() {
        let mut b = b"VGQ2".to_vec();
        b.resize(MAX_FRAME - HEADER, 1);
        let mut frames = 0;
        client(
            &b,
            18,
            1,
            || Ok(()),
            |f, _, _| {
                frames += 1;
                if frames == 1 {
                    assert_eq!(f, HELLO);
                    return Ok([ACK, &[1; 32]].concat());
                }
                assert_eq!(f.len(), MAX_FRAME);
                assert_eq!(&f[HEADER..], &b);
                Ok(vec![])
            },
        )
        .unwrap();
        assert_eq!(frames, 2);
        b.push(1);
        assert_eq!(
            client(&b, 18, 1, || panic!(), |_, _, _| panic!()),
            Err(Error::Invalid)
        );
    }
}
