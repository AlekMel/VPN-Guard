// SPDX-License-Identifier: GPL-3.0-only
//! A synchronous observation, never a capability. No user pointer crosses the ABI.
#[derive(Clone, Copy)]
pub(crate) struct Probe {
    pub phase: u32,
    pub pid: u32,
    pub session: u64,
    pub network: u64,
    pub revision: u64,
    pub deadline: u64,
    pub last: u64,
    pub process: u64,
    pub file: u64,
    pub created: u64,
    pub birth: u64,
}

impl Probe {
    pub fn parse(b: &[u8]) -> Option<Self> {
        let b: &[u8; 80] = b.try_into().ok()?;
        let word = |i: usize| u64::from_le_bytes(core::array::from_fn(|j| b[i * 8 + j]));
        let q = Self {
            phase: word(0) as u32,
            pid: (word(0) >> 32) as u32,
            session: word(1),
            network: word(2),
            revision: word(3),
            deadline: word(4),
            last: word(5),
            process: word(6),
            file: word(7),
            created: word(8),
            birth: word(9),
        };
        (q.phase <= 2
            && q.pid != 0
            && (1..=8).all(|i| word(i) != 0)
            && q.created <= i64::MAX as u64
            && q.process <= i64::MAX as u64
            && q.file <= i64::MAX as u64
            && q.process != q.file
            && (q.birth != 0 || q.phase == 0))
            .then_some(q)
    }

    pub fn matches(
        &self,
        pid: usize,
        created: i64,
        birth: u64,
        alive: bool,
        loaded: usize,
        held: usize,
    ) -> bool {
        alive
            && self.pid as usize == pid
            && created > 0
            && self.created == created as u64
            && birth != 0
            && (self.birth == birth || (self.phase == 0 && self.birth == 0))
            && loaded != 0
            && loaded == held
    }
}

// Bounded storage. A missed creation or collision can only lose evidence.
// A late exit must never delete a newer entry occupying the same slot.
pub(crate) struct Births<T, const N: usize>([Option<(u64, T)>; N]);
impl<T, const N: usize> Births<T, N> {
    pub const fn new() -> Self {
        Self([const { None }; N])
    }
    pub fn replace(&mut self, key: u64, value: T) -> Option<(u64, T)> {
        self.0[key as usize % N].replace((key, value))
    }
    pub fn get(&self, key: u64) -> Option<&T> {
        self.0[key as usize % N]
            .as_ref()
            .filter(|(k, _)| *k == key)
            .map(|(_, v)| v)
    }
    pub fn remove(&mut self, key: u64) -> Option<(u64, T)> {
        self.get(key)?;
        self.0[key as usize % N].take()
    }
    pub fn clear(&mut self) {
        self.0.fill_with(|| None);
    }
}
