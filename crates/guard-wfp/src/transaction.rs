// SPDX-License-Identifier: GPL-3.0-only
//! Fixed persistent deny set, in dependency order. A successful readback
//! confirms these objects only. It never asserts packet-level continuity.
pub const COUNT: usize = 10;
pub trait Backend {
    fn object_count(&self) -> usize {
        COUNT
    }
    fn begin(&mut self) -> bool;
    /// None means unknown, foreign or incomplete. Must run under the transaction.
    fn inspect(&mut self) -> Option<bool>;
    fn edit(&mut self, index: usize, add: bool) -> bool;
    fn abort(&mut self) -> bool;
    fn commit(&mut self) -> bool;
    /// Close the original session even after an unsuccessful abort/commit.
    fn reopen_and_read(&mut self) -> Option<bool>;
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure {
    RolledBack,
    Uncertain,
}
pub fn change(b: &mut impl Backend, add: bool) -> Result<(), Failure> {
    change_if(b, add, || true)
}
/// Run the final authorization after staging a real change, before commit.
/// A rejected guard must leave the previous inventory intact.
pub fn change_if(
    b: &mut impl Backend,
    add: bool,
    guard: impl FnOnce() -> bool,
) -> Result<(), Failure> {
    let count = b.object_count();
    if !(3..=COUNT).contains(&count) || !b.begin() {
        return Err(Failure::Uncertain);
    }
    let Some(before) = b.inspect() else {
        b.abort();
        b.reopen_and_read();
        return Err(Failure::Uncertain);
    };
    if before != add
        && (!(0..count).all(|n| b.edit(if add { n } else { count - 1 - n }, add))
            || b.inspect() != Some(add)
            || !guard())
    {
        let aborted = b.abort();
        let recovered = b.reopen_and_read();
        return Err(if aborted && recovered == Some(before) {
            Failure::RolledBack
        } else {
            Failure::Uncertain
        });
    }
    let committed = b.commit();
    if !committed {
        b.abort();
    }
    let actual = b.reopen_and_read();
    if committed && actual == Some(add) {
        Ok(())
    } else {
        Err(Failure::Uncertain)
    }
}
