// SPDX-License-Identifier: GPL-3.0-only
//! Windows x64, buffered transport instance observation. Not a VG01 operation.
pub(crate) const IOCTL_INSTANCE: u32 = 0x9C40_E008;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Phase {
    BeforePrepare = 0,
    BeforeCommit = 1,
    Active = 2,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InstanceRequest {
    pub phase: Phase,
    pub session: u64,
    pub network: u64,
    pub revision: u64,
    pub deadline: u64,
    pub last: u64,
    /// Kernel start key from phase zero. Never a model birth or a FILETIME.
    pub expected: u64,
}
impl InstanceRequest {
    pub(crate) fn encode(
        self,
        pid: u32,
        process: u64,
        file: u64,
        created: u64,
    ) -> Option<[u8; 80]> {
        if pid == 0
            || self.last == u64::MAX
            || process == file
            || [
                self.session,
                self.network,
                self.revision,
                self.deadline,
                self.last,
            ]
            .contains(&0)
            || [process, file, created]
                .iter()
                .any(|v| !(1..=i64::MAX as u64).contains(v))
            || (self.phase == Phase::BeforePrepare) != (self.expected == 0)
        {
            return None;
        }
        let mut frame = [0; 80];
        for (dst, word) in frame.chunks_exact_mut(8).zip([
            (u64::from(pid) << 32) | self.phase as u64,
            self.session,
            self.network,
            self.revision,
            self.deadline,
            self.last,
            process,
            file,
            created,
            self.expected,
        ]) {
            dst.copy_from_slice(&word.to_le_bytes());
        }
        Some(frame)
    }
    pub(crate) fn response(self, reply: &[u8]) -> Option<u64> {
        let key = u64::from_le_bytes(reply.try_into().ok()?);
        self.accepts(key).then_some(key)
    }
    pub(crate) fn accepts(self, key: u64) -> bool {
        key != 0
            && match self.phase {
                Phase::BeforePrepare => self.expected == 0,
                Phase::BeforeCommit | Phase::Active => self.expected == key,
            }
    }
}

#[test]
fn kernel_frame_is_exact_and_start_key_is_not_a_timestamp() {
    assert_eq!(IOCTL_INSTANCE, (40000 << 16) | (3 << 14) | (0x802 << 2));
    let q = InstanceRequest {
        phase: Phase::BeforePrepare,
        session: 11,
        network: 1,
        revision: 2,
        deadline: 13,
        last: 3,
        expected: 0,
    };
    let frame = q.encode(44, 100, 104, 987).unwrap();
    let expected = [44u64 << 32, 11, 1, 2, 13, 3, 100, 104, 987, 0];
    for (bytes, word) in frame.chunks_exact(8).zip(expected) {
        assert_eq!(bytes, word.to_le_bytes());
    }
    for bad in [
        (0, 100, 104, 987),
        (44, 0, 104, 987),
        (44, 100, 100, 987),
        (44, 100, u64::MAX, 987),
        (44, 100, 104, 0),
    ] {
        assert!(q.encode(bad.0, bad.1, bad.2, bad.3).is_none());
    }
    for bytes in [&[][..], &[0; 8], &[1; 7], &[1; 9]] {
        assert!(q.response(bytes).is_none());
    }
    let key = q.response(&45u64.to_le_bytes()).unwrap();
    let next = InstanceRequest {
        phase: Phase::BeforeCommit,
        expected: key,
        last: 4,
        ..q
    };
    assert!(
        InstanceRequest {
            expected: 0,
            ..next
        }
        .encode(44, 100, 104, 987)
        .is_none()
    );
    assert_eq!(next.response(&45u64.to_le_bytes()), Some(45));
    assert_eq!(next.response(&46u64.to_le_bytes()), None);
}
