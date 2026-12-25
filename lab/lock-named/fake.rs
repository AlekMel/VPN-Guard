// SPDX-License-Identifier: GPL-3.0-only
// Appended to the existing recovery_tests module in a private test executable.
thread_local! {
    static BFE: std::cell::RefCell<Fake> = Default::default();
}
pub(in crate::windows) fn seed() -> Vec<u8> {
    journal(false).encode()
}
pub(in crate::windows) fn empty() -> Result<()> {
    BFE.with_borrow_mut(|b| {
        b.scope = Scope::EmptyApplicationCheck;
        apply(b, Barrier::CheckEmpty, || Ok(()))
    })
}
pub(in crate::windows) fn run(
    q: &Request,
    j: &Journal,
    fence: &impl Retired,
    check: impl Fn() -> Result<()>,
) -> Result<Vec<u8>> {
    BFE.with_borrow_mut(|b| {
        let start = b.objects.clone();
        b.edits.clear();
        let reply = application(b, q, j, ROOT_TEST, fence, check, |path, _, _| {
            assert_eq!(path, FILE.to_ascii_lowercase());
            Ok(())
        });
        if matches!(q, Request::Block(_, Barrier::Remove, _)) {
            if reply.is_err() {
                assert_eq!(start, b.objects);
                assert!(b.edits.is_empty());
            } else {
                assert_eq!(b.edits, [5, 4, 3, 2, 1, 0]);
                assert!(b.objects.iter().all(Option::is_none));
            }
        }
        reply
    })
}
