// SPDX-License-Identifier: GPL-3.0-only
//! Stateless Windows measurement only. No policy or flow cache access.
#[path = "app_order.rs"]
pub(crate) mod order;
pub(crate) const IOCTL: u32 = 0x9c40_e010;
#[derive(Clone, Copy, PartialEq)]
pub(super) struct Sample {
    pub order: Option<order::Stamp>,
    pub pid: usize,
    pub created: i64,
    pub key: u64,
    pub alive: bool,
    pub loaded: usize,
    pub held: usize,
}
pub(super) trait Backend {
    type Object;
    type Token;
    fn process(&self, h: u64) -> Option<Self::Object>;
    fn file(&self, h: u64) -> Option<Self::Object>;
    fn sample(&self, p: &Self::Object, f: &Self::Object) -> Option<Sample>;
    fn primary(&self, p: &Self::Object) -> Option<Self::Token>;
    fn same(&self, a: &Self::Token, b: &Self::Token) -> bool;
    fn sid(&self, t: &Self::Token) -> Option<[u8; 32]>;
}
pub(super) fn read(
    b: &[u8],
    os: &impl Backend,
    mut current: impl FnMut() -> bool,
) -> Option<([u8; 32], Option<order::Stamp>)> {
    if b.len() != 88 || &b[..8] != b"VGAM\x01\x00\x58\x00" || !current() {
        return None;
    }
    let word = |i: usize| u64::from_le_bytes(core::array::from_fn(|j| b[8 * i + j]));
    let (nonce, pid, ph, fh, time, key) = (word(1), word(2), word(3), word(4), word(5), word(6));
    if nonce == 0
        || !(1..=u32::MAX as u64).contains(&pid)
        || ph == fh
        || [ph, fh, time]
            .iter()
            .any(|v| !(1..=i64::MAX as u64).contains(v))
        || b[56..] == [0; 32]
    {
        return None;
    }
    let p = os.process(ph)?;
    let f = os.file(fh)?;
    let mut first = os.sample(&p, &f)?;
    let before = first.order.take();
    if !first.alive
        || first.pid as u64 != pid
        || first.created as u64 != time
        || first.key == 0
        || (key != 0 && key != first.key)
        || first.loaded == 0
        || first.loaded != first.held
        || !current()
    {
        return None;
    }
    let t = os.primary(&p)?;
    if os.sid(&t)? != b[56..] || !os.same(&t, &os.primary(&p)?) {
        return None;
    }
    let mut second = os.sample(&p, &f)?;
    // Local order never changes the VGAM measurement or its unknown mask.
    let after = second.order.take();
    if second != first || !current() {
        return None;
    }
    let mut out = [0; 32];
    out[..8].copy_from_slice(b"VGAM\x01\x00\x20\x00");
    out[8..16].copy_from_slice(&nonce.to_le_bytes());
    out[16..24].copy_from_slice(&first.key.to_le_bytes());
    // Observed instance, creation stream and primary SID. Always unknown:
    // exact mapped image digest, independent approval and creation ordinal.
    out[24..28].copy_from_slice(&7u32.to_le_bytes());
    out[28..].copy_from_slice(&56u32.to_le_bytes());
    Some((out, before.filter(|stamp| Some(*stamp) == after)))
}
